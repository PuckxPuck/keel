package paging

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/go-jet/jet/v2/postgres"
	"github.com/go-jet/jet/v2/qrm"

	"github.com/PuckxPuck/keel/internal/kit/httpx"
)

// Request is what a list operation reads from its query parameters.
type Request struct {
	Limit  int
	Cursor string
	Sort   string
}

// Page is one page of a keyset list; Next is empty on the last page.
type Page[T any] struct {
	Items []T
	Next  string
}

// Trim turns the limit+1 rows a store fetched into a page and the cursor after its last row.
func Trim[T, R any](rows []T, limit int, sort Sort[T], filter any, k *Keyset, conv func(T) R) (Page[R], error) {
	more := len(rows) > limit
	if more {
		rows = rows[:limit]
	}
	page := Page[R]{Items: make([]R, len(rows))}
	for i, r := range rows {
		page.Items[i] = conv(r)
	}
	if !more || limit == 0 {
		return page, nil
	}
	last := rows[len(rows)-1]
	values := make([]*value, len(sort.keys))
	for i, key := range sort.keys {
		v, err := encodeValue(key.Value(last))
		if err != nil {
			return Page[R]{}, err
		}
		if v == nil && !key.Nullable {
			return Page[R]{}, fmt.Errorf("paging: sort %s read NULL from a key not marked Nullable", sort.key)
		}
		values[i] = v
	}
	hash, err := filterHash(filter)
	if err != nil {
		return Page[R]{}, err
	}
	if page.Next, err = k.encode(cursor{Sort: sort.key, Filter: hash, Values: values}); err != nil {
		return Page[R]{}, err
	}
	return page, nil
}

// List is the page as the list envelope; links.next is self with its cursor parameter replaced.
func (p Page[T]) List(limit int, self *url.URL) *httpx.List[T] {
	var links httpx.Links
	if p.Next != "" {
		next := *self
		q := next.Query()
		q.Set("cursor", p.Next)
		next.RawQuery = q.Encode()
		s := next.String()
		links.Next = &s
	}
	return httpx.ListOf(p.Items, httpx.ListMeta{Limit: limit}, links)
}

// MaxDepth is how deep a numbered list reads: no page starts past this row, and totals stop counting here.
const MaxDepth = 10000

// Offset is a numbered page, for lists that need page numbers; prefer keyset pages.
type Offset struct {
	Page  int
	Limit int
	Sort  string
}

// PageQuery is a numbered list's page and page size, embedded in an operation's input beside its sort
// and filters.
type PageQuery struct {
	Page  int `query:"page" minimum:"1" maximum:"10000" default:"1" doc:"The page number, from 1"`
	Limit int `query:"limit" enum:"25,50,100" default:"25" doc:"Rows per page"`
}

func (q PageQuery) Offset(sort string) Offset {
	return Offset{Page: q.Page, Limit: q.Limit, Sort: sort}
}

// Numbered is one page of a numbered list and the count of every row the list matches, which stops at
// MaxDepth (Capped is then true).
type Numbered[T any] struct {
	Items  []T
	Page   int
	Limit  int
	Total  int
	Capped bool
}

// Pages is how many pages the total fills; an empty list has none.
func (p Numbered[T]) Pages() int {
	if p.Limit < 1 {
		return 0
	}
	return (p.Total + p.Limit - 1) / p.Limit
}

// Convert maps the page's items and keeps its numbers.
func Convert[T, R any](p Numbered[T], conv func(T) R) Numbered[R] {
	out := Numbered[R]{Items: make([]R, len(p.Items)), Page: p.Page, Limit: p.Limit, Total: p.Total, Capped: p.Capped}
	for i, item := range p.Items {
		out.Items[i] = conv(item)
	}
	return out
}

// List is the page as the list envelope with meta.page, meta.pages and meta.total; links.next and
// links.prev are self with its page parameter replaced, set when that page exists.
func (p Numbered[T]) List(self *url.URL) *httpx.List[T] {
	page, pages, total := p.Page, p.Pages(), p.Total
	link := func(n int) *string {
		u := *self
		q := u.Query()
		q.Set("page", strconv.Itoa(n))
		u.RawQuery = q.Encode()
		s := u.String()
		return &s
	}
	var links httpx.Links
	if page < pages {
		links.Next = link(page + 1)
	}
	if page > 1 {
		links.Prev = link(min(page-1, max(pages, 1)))
	}
	meta := httpx.ListMeta{Limit: p.Limit, Total: &total, TotalCapped: p.Capped, Page: &page, Pages: &pages}
	return httpx.ListOf(p.Items, meta, links)
}

// ReadNumbered reads one numbered page in the caller's transaction: it counts the rows of count (a
// SELECT with the list's filters and no ORDER BY or LIMIT) up to MaxDepth, then calls read for the
// page's rows unless the page starts past the last one.
func ReadNumbered[T any](ctx context.Context, q qrm.Queryable, o Offset, count postgres.Statement, read func(limit, offset int64) ([]T, error)) (Numbered[T], error) {
	skip, err := o.Skip(MaxDepth)
	if err != nil {
		return Numbered[T]{}, err
	}
	total, capped, err := CappedTotal(ctx, q, count, MaxDepth)
	if err != nil {
		return Numbered[T]{}, err
	}
	page := Numbered[T]{Items: []T{}, Page: o.Page, Limit: o.Limit, Total: total, Capped: capped}
	if skip >= int64(total) {
		return page, nil
	}
	if page.Items, err = read(int64(o.Limit), skip); err != nil {
		return Numbered[T]{}, err
	}
	return page, nil
}

// Skip validates the page against maxDepth rows and returns the rows to skip.
func (o Offset) Skip(maxDepth int) (int64, error) {
	if o.Page < 1 || o.Limit < 1 {
		return 0, errors.New("paging: page and limit start at 1")
	}
	if o.Page > maxDepth/o.Limit {
		return 0, ErrTooDeep
	}
	return int64(o.Page-1) * int64(o.Limit), nil
}

// CappedTotal counts the rows of base (a SELECT without ORDER BY or LIMIT) up to limit, so a count
// never scans a whole large table. capped is true when there are more than limit rows.
func CappedTotal(ctx context.Context, q qrm.Queryable, base postgres.Statement, limit int) (total int, capped bool, err error) {
	query, args := base.Sql()
	query = strings.TrimSuffix(strings.TrimSpace(query), ";")
	rows, err := q.QueryContext(ctx, fmt.Sprintf("SELECT COUNT(*) FROM (%s LIMIT %d) AS capped", query, limit+1), args...)
	if err != nil {
		return 0, false, fmt.Errorf("count: %w", err)
	}
	defer func() { _ = rows.Close() }()
	if rows.Next() {
		if err := rows.Scan(&total); err != nil {
			return 0, false, fmt.Errorf("count: %w", err)
		}
	}
	if err := rows.Err(); err != nil {
		return 0, false, fmt.Errorf("count: %w", err)
	}
	if total > limit {
		return limit, true, nil
	}
	return total, false, nil
}
