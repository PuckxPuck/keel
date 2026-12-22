package audit_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/PuckxPuck/keel/internal/kit/audit"
	"github.com/PuckxPuck/keel/internal/kit/clock"
	"github.com/PuckxPuck/keel/internal/kit/db"
	"github.com/PuckxPuck/keel/internal/kit/ids"
	"github.com/PuckxPuck/keel/internal/kit/paging"
	"github.com/PuckxPuck/keel/internal/kit/testdb"
)

// List reads newest first, narrows by every filter it takes, pages with a cursor bound to its filter,
// and returns the images as stored, so a redacted field stays redacted.
func TestList_FiltersPagesAndKeepsRedaction(t *testing.T) {
	testdb.Each(t, func(t *testing.T, e *testdb.Engine) {
		rec := audit.New(audit.Options{})
		ann, bob := ids.New(), ids.New()
		entity := "thing-" + ids.New().String()[:8]
		first, second := ids.New().String(), ids.New().String()
		day := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
		write := func(actor uuid.UUID, at time.Time, action, id string) {
			ctx := audit.WithActor(t.Context(), audit.Actor{Type: audit.ActorUser, ID: &actor})
			ctx = clock.WithWall(ctx, clock.Fixed(at))
			require.NoError(t, db.InTx(ctx, e.DB(), func(ctx context.Context, tx db.Tx[db.Plain]) error {
				return rec.Record(ctx, tx, audit.Event{
					Action: action, Entity: entity, EntityID: id,
					Before: secret{Name: "a", Value: "old-value"}, After: secret{Name: "a", Value: "new-value"},
				})
			}))
		}
		write(ann, day, "thing.created", first)
		write(ann, day.Add(time.Hour), "thing.changed", first)
		write(bob, day.Add(48*time.Hour), "thing.changed", first)
		write(bob, day.Add(49*time.Hour), "thing.created", second)

		keys, err := paging.NewKeyset(e.Dialect(), bytes.Repeat([]byte("k"), 32))
		require.NoError(t, err)
		sort, err := audit.Newest.Resolve("-seq", "-seq")
		require.NoError(t, err)
		require.NoError(t, db.InTx(t.Context(), e.DB(), func(ctx context.Context, tx db.Tx[db.Plain]) error {
			page, err := audit.ListPage(ctx, tx, audit.Filter{Entity: entity}, sort, paging.Offset{Page: 2, Limit: 3})
			if err != nil {
				return err
			}
			assert.Equal(t, 4, page.Total)
			require.Len(t, page.Items, 1)
			assert.Equal(t, "thing.created", page.Items[0].Action, "the oldest entry is last")
			return nil
		}))
		list := func(f audit.Filter, cursor string, limit int) paging.Page[audit.Entry] {
			t.Helper()
			var page paging.Page[audit.Entry]
			require.NoError(t, db.InTx(t.Context(), e.DB(), func(ctx context.Context, tx db.Tx[db.Plain]) error {
				after, err := keys.After(cursor, sort, f)
				if err != nil {
					return err
				}
				rows, err := audit.List(ctx, tx, f, after, sort, limit)
				if err != nil {
					return err
				}
				page, err = paging.Trim(rows, limit, sort, f, keys, func(e audit.Entry) audit.Entry { return e })
				return err
			}, db.ReadOnly()))
			return page
		}
		actions := func(p paging.Page[audit.Entry]) []string {
			var out []string
			for _, e := range p.Items {
				out = append(out, e.Action+"@"+e.OccurredAt.Format("02T15"))
			}
			return out
		}

		all := list(audit.Filter{Entity: entity}, "", 10)
		assert.Equal(t, []string{"thing.created@12T13", "thing.changed@12T12", "thing.changed@10T13", "thing.created@10T12"}, actions(all), "newest first")
		require.NotEmpty(t, all.Items)
		assert.Contains(t, string(all.Items[0].After), "[redacted]")
		assert.NotContains(t, string(all.Items[0].After)+string(all.Items[0].Before), "-value", "the secret never comes back")

		assert.Len(t, list(audit.Filter{Entity: entity, EntityID: first}, "", 10).Items, 3)
		assert.Equal(t, []string{"thing.created@12T13"}, actions(list(audit.Filter{Entity: entity, ActorID: &bob, Action: "thing.created"}, "", 10)))
		from, to := day.Add(30*time.Minute), day.Add(48*time.Hour)
		assert.Equal(t, []string{"thing.changed@10T13"}, actions(list(audit.Filter{Entity: entity, From: &from, To: &to}, "", 10)), "from inclusive, to exclusive")

		f := audit.Filter{Entity: entity}
		page := list(f, "", 3)
		require.NotEmpty(t, page.Next)
		rest := list(f, page.Next, 3)
		assert.Equal(t, []string{"thing.created@10T12"}, actions(rest))
		assert.Empty(t, rest.Next)
		_, err = keys.After(page.Next, sort, audit.Filter{Entity: entity, Action: "thing.created"})
		assert.ErrorIs(t, err, paging.ErrCursorMismatch, "a cursor is bound to its filter")
	})
}
