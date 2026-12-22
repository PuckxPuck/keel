package users

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-jet/jet/v2/mysql"
	"github.com/go-jet/jet/v2/postgres"
	"github.com/go-jet/jet/v2/qrm"
	"github.com/google/uuid"

	"github.com/PuckxPuck/keel/internal/kit/clock"
	"github.com/PuckxPuck/keel/internal/kit/db"
	"github.com/PuckxPuck/keel/internal/kit/occ"
	"github.com/PuckxPuck/keel/internal/kit/paging"
)

const selectUser = "SELECT id, email, name, status, email_verified_at, created_at, updated_at, updated_by, version FROM users "

func insert(ctx context.Context, tx db.Transaction, u User) error {
	q := db.Rebind(tx.Dialect(), "INSERT INTO users (id, email, name, status, created_at, updated_at, version) VALUES (?, ?, ?, ?, ?, ?, ?)")
	if _, err := tx.Q().ExecContext(ctx, q, u.ID, u.Email, u.Name, string(u.Status), u.CreatedAt, u.UpdatedAt, u.Version); err != nil {
		if db.IsUniqueViolation(err) {
			return ErrEmailTaken
		}
		return fmt.Errorf("insert user: %w", err)
	}
	return nil
}

func Get(ctx context.Context, tx db.Transaction, id ID) (User, error) {
	u, _, err := one(ctx, tx, selectUser+"WHERE id = ?", id)
	return u, err
}

// getForUpdate reads the row as it is now, not as an earlier snapshot of tx saw it, and locks it.
func getForUpdate(ctx context.Context, tx db.Transaction, id ID) (User, error) {
	u, _, err := one(ctx, tx, selectUser+"WHERE id = ? FOR UPDATE", id)
	return u, err
}

// ByEmail finds a user by address; the address is normalised as on write and compared exactly.
func ByEmail(ctx context.Context, tx db.Transaction, email string) (User, error) {
	normalised, err := NormaliseEmail(email)
	if err != nil {
		return User{}, ErrNotFound
	}
	u, _, err := one(ctx, tx, selectUser+"WHERE email = ?", normalised)
	return u, err
}

func one(ctx context.Context, tx db.Transaction, query string, args ...any) (User, *uuid.UUID, error) {
	rows, err := tx.Q().QueryContext(ctx, db.Rebind(tx.Dialect(), query), args...)
	if err != nil {
		return User{}, nil, fmt.Errorf("load user: %w", err)
	}
	defer func() { _ = rows.Close() }()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return User{}, nil, err
		}
		return User{}, nil, ErrNotFound
	}
	var u User
	var status string
	var updatedBy sql.Null[uuid.UUID]
	var verified sql.NullTime
	if err := rows.Scan(&u.ID, &u.Email, &u.Name, &status, &verified, &u.CreatedAt, &u.UpdatedAt, &updatedBy, &u.Version); err != nil {
		return User{}, nil, fmt.Errorf("scan user: %w", err)
	}
	u.Status = Status(status)
	if verified.Valid {
		at := verified.Time.UTC()
		u.EmailVerifiedAt = &at
	}
	var by *uuid.UUID
	if updatedBy.Valid {
		by = &updatedBy.V
	}
	return u, by, rows.Err()
}

func setStatus(ctx context.Context, tx db.Transaction, id ID, version int, status Status, by *ID, now time.Time) (sql.Result, error) {
	q := db.Rebind(tx.Dialect(), "UPDATE users SET status = ?, updated_at = ?, updated_by = ?, version = version + 1 WHERE id = ? AND version = ?")
	return tx.Q().ExecContext(ctx, q, string(status), now, by, id, version)
}

// Touch moves the user's version for a change kept outside the users table (their second factor), at the
// version the caller read; a stale version is an occ.StaleError.
func Touch(ctx context.Context, tx db.Transaction, id ID, version int, by *ID) error {
	q := db.Rebind(tx.Dialect(), "UPDATE users SET updated_at = ?, updated_by = ?, version = version + 1 WHERE id = ? AND version = ?")
	res, err := tx.Q().ExecContext(ctx, q, clock.Business(ctx).Now().UTC().Truncate(time.Microsecond), by, id, version)
	if err != nil {
		return fmt.Errorf("touch user: %w", err)
	}
	return occ.Check(ctx, res, current(tx, id))
}

// current is a locking read, so on MySQL it reports the committed row rather than tx's snapshot.
func current(tx db.Transaction, id ID) func(ctx context.Context) (occ.Current, error) {
	return func(ctx context.Context) (occ.Current, error) {
		u, by, err := one(ctx, tx, selectUser+"WHERE id = ? FOR UPDATE", id)
		if errors.Is(err, ErrNotFound) {
			return occ.Current{}, ErrNotFound
		}
		if err != nil {
			return occ.Current{}, err
		}
		return occ.Current{Version: u.Version, ChangedBy: by, ChangedAt: u.UpdatedAt}, nil
	}
}

// MarkEmailVerified records that the user proved the address; a second call keeps the first time.
func MarkEmailVerified(ctx context.Context, tx db.Transaction, id ID, at time.Time) error {
	q := db.Rebind(tx.Dialect(), "UPDATE users SET email_verified_at = ? WHERE id = ? AND email_verified_at IS NULL")
	if _, err := tx.Q().ExecContext(ctx, q, at, id); err != nil {
		return fmt.Errorf("mark email verified: %w", err)
	}
	return nil
}

// BumpAccess moves the users' access version, in the transaction of a change to what they may do;
// sessions issued at an older version rotate and reload their principal on the next request.
func BumpAccess(ctx context.Context, tx db.Transaction, ids ...ID) error {
	q := db.Rebind(tx.Dialect(), "UPDATE users SET access_version = access_version + 1 WHERE id = ?")
	for _, id := range ids {
		if _, err := tx.Q().ExecContext(ctx, q, id); err != nil {
			return fmt.Errorf("bump access version: %w", err)
		}
	}
	return nil
}

// AccessVersion is the user's current access version.
func AccessVersion(ctx context.Context, tx db.Transaction, id ID) (int64, error) {
	rows, err := tx.Q().QueryContext(ctx, db.Rebind(tx.Dialect(), "SELECT access_version FROM users WHERE id = ?"), id)
	if err != nil {
		return 0, fmt.Errorf("load access version: %w", err)
	}
	defer func() { _ = rows.Close() }()
	if !rows.Next() {
		return 0, errors.Join(rows.Err(), ErrNotFound)
	}
	var v int64
	if err := rows.Scan(&v); err != nil {
		return 0, err
	}
	return v, rows.Err()
}

var (
	colID, colEmail, colName, colStatus = postgres.StringColumn("id"), postgres.StringColumn("email"), postgres.StringColumn("name"), postgres.StringColumn("status")
	colVerified, colCreatedAt           = postgres.TimestampzColumn("email_verified_at"), postgres.TimestampzColumn("created_at")
	colUpdatedAt, colVersion            = postgres.TimestampzColumn("updated_at"), postgres.IntegerColumn("version")
	userCols                            = []postgres.Column{colID, colEmail, colName, colStatus, colVerified, colCreatedAt, colUpdatedAt, colVersion}
	pgUsers, myUsers                    = postgres.NewTable("", "users", "", userCols...), mysql.NewTable("", "users", "", userCols...)
)

var byID = paging.Key[User]{Column: colID, Value: func(u User) any { return u.ID }}

// Sorts are the orders List supports. Only email has an index: an app whose users table grows large adds
// one for name and createdAt before listing by them.
var Sorts = paging.Sorts[User]{
	"name":      {{Column: colName, Value: func(u User) any { return u.Name }}, byID},
	"email":     {{Column: colEmail, Value: func(u User) any { return u.Email }}, byID},
	"createdAt": {{Column: colCreatedAt, Value: func(u User) any { return u.CreatedAt }}, byID},
}

// Filter narrows List: Q is part of a name or email address, Status one status; empty is any.
type Filter struct {
	Q      string `json:"q,omitempty"`
	Status Status `json:"status,omitempty"`
}

// bound is a raw bound value: postgres.String would add a cast MySQL cannot parse.
func bound(name string, v any) postgres.StringExpression {
	return postgres.StringExp(postgres.Raw(name, postgres.RawArgs{name: v}))
}

// List reads up to limit+1 users matching f and after (a paging.Keyset condition), for paging.Trim. The users table is
// global: with a tenant in the context under tenancy, only that tenant's members are listed.
func List(ctx context.Context, tx db.Transaction, f Filter, after postgres.BoolExpression, sort paging.Sort[User], limit int) ([]User, error) {
	return selectUsers(ctx, tx, filterWhere(ctx, tx, f).AND(after), sort.OrderBy(), int64(limit+1), 0)
}

// ListPage reads one numbered page of the users matching f in sort's order, of the same people as List.
func ListPage(ctx context.Context, tx db.Transaction, f Filter, sort paging.Sort[User], o paging.Offset) (paging.Numbered[User], error) {
	where := filterWhere(ctx, tx, f)
	var count postgres.Statement
	switch tx.Dialect() {
	case db.Postgres:
		count = postgres.SELECT(colID).FROM(pgUsers).WHERE(where)
	case db.MySQL:
		count = mysql.SELECT(colID).FROM(myUsers).WHERE(where)
	}
	return paging.ReadNumbered(ctx, tx.Q(), o, count, func(limit, offset int64) ([]User, error) {
		return selectUsers(ctx, tx, where, sort.OrderBy(), limit, offset)
	})
}

func filterWhere(ctx context.Context, tx db.Transaction, f Filter) postgres.BoolExpression {
	where := postgres.RawBool("TRUE")
	if tenant, ok := db.TenantOf(ctx); ok && tx.Tenancy() {
		where = postgres.RawBool("users.id IN (SELECT user_id FROM memberships WHERE tenant_id = #tenant)", postgres.RawArgs{"#tenant": tenant})
	}
	if f.Status != "" {
		where = where.AND(colStatus.EQ(bound("#status", string(f.Status))))
	}
	if q := strings.ToLower(strings.TrimSpace(f.Q)); q != "" {
		like := "%" + db.LikeEscape(q) + "%"
		where = where.AND(postgres.OR(postgres.LOWER(colName).LIKE(bound("#name", like)), colEmail.LIKE(bound("#email", like))))
	}
	return where
}

// ByIDs reads the users with ids, in no order; ids that name nobody are left out. It reads any tenant's
// people, so ids must come from rows the caller may see.
func ByIDs(ctx context.Context, tx db.Transaction, ids []ID) ([]User, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	in := make([]postgres.Expression, len(ids))
	for i, id := range ids {
		in[i] = id.Param()
	}
	return selectUsers(ctx, tx, colID.IN(in...), []postgres.OrderByClause{colID.ASC()}, int64(len(ids)), 0)
}

func selectUsers(ctx context.Context, tx db.Transaction, where postgres.BoolExpression, order []postgres.OrderByClause, limit, offset int64) ([]User, error) {
	projection := make([]postgres.Projection, len(userCols))
	for i, c := range userCols {
		projection[i] = c
	}
	var out []User
	var err error
	switch tx.Dialect() {
	case db.Postgres:
		err = postgres.SELECT(projection[0], projection[1:]...).FROM(pgUsers).WHERE(where).ORDER_BY(order...).LIMIT(limit).OFFSET(offset).QueryContext(ctx, tx.Q(), &out)
	case db.MySQL:
		err = mysql.SELECT(projection[0], projection[1:]...).FROM(myUsers).WHERE(where).ORDER_BY(order...).LIMIT(limit).OFFSET(offset).QueryContext(ctx, tx.Q(), &out)
	}
	if err != nil && !errors.Is(err, qrm.ErrNoRows) {
		return nil, fmt.Errorf("list users: %w", err)
	}
	for i := range out {
		if out[i].EmailVerifiedAt != nil {
			at := out[i].EmailVerifiedAt.UTC()
			out[i].EmailVerifiedAt = &at
		}
	}
	return out, nil
}
