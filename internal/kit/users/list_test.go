package users_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/PuckxPuck/keel/internal/kit/audit"
	"github.com/PuckxPuck/keel/internal/kit/db"
	"github.com/PuckxPuck/keel/internal/kit/ids"
	"github.com/PuckxPuck/keel/internal/kit/occ"
	"github.com/PuckxPuck/keel/internal/kit/paging"
	"github.com/PuckxPuck/keel/internal/kit/testdb"
	"github.com/PuckxPuck/keel/internal/kit/users"
)

func TestList_PagesFiltersAndEscapes(t *testing.T) {
	testdb.Each(t, func(t *testing.T, e *testdb.Engine) {
		svc := users.NewService(audit.New(audit.Options{}), allow{})
		tag := ids.New().String()[24:]
		inTx := func(fn func(ctx context.Context, tx db.Tx[db.Plain]) error) error {
			return db.InTx(t.Context(), e.DB(), fn)
		}
		made := map[string]users.User{}
		require.NoError(t, inTx(func(ctx context.Context, tx db.Tx[db.Plain]) error {
			for _, name := range []string{"Cy", "Ann", "50%_Bo"} {
				u, err := svc.Create(ctx, tx, users.NewUser{Email: ids.New().String() + "@example.test", Name: name + " " + tag})
				if err != nil {
					return err
				}
				made[name] = u
			}
			return nil
		}))
		keys, err := paging.NewKeyset(e.Dialect(), bytes.Repeat([]byte("k"), 32))
		require.NoError(t, err)

		for param, want := range map[string][]string{"name": {"50%_Bo", "Ann", "Cy"}, "-name": {"Cy", "Ann", "50%_Bo"}} {
			sort, err := users.Sorts.Resolve(param, "name")
			require.NoError(t, err)
			f, cursor, got := users.Filter{Q: tag}, "", []string{}
			for range want {
				require.NoError(t, inTx(func(ctx context.Context, tx db.Tx[db.Plain]) error {
					after, err := keys.After(cursor, sort, f)
					if err != nil {
						return err
					}
					rows, err := users.List(ctx, tx, f, after, sort, 1)
					if err != nil {
						return err
					}
					page, err := paging.Trim(rows, 1, sort, f, keys, func(u users.User) string { return u.Name })
					got, cursor = append(got, page.Items...), page.Next
					return err
				}))
			}
			assert.Empty(t, cursor)
			for i := range want {
				assert.Equal(t, want[i]+" "+tag, got[i], param)
			}
		}

		sort, err := users.Sorts.Resolve("name", "name")
		require.NoError(t, err)
		require.NoError(t, inTx(func(ctx context.Context, tx db.Tx[db.Plain]) error {
			page, err := users.ListPage(ctx, tx, users.Filter{Q: "50%_bo " + tag, Status: users.Active}, sort, paging.Offset{Page: 1, Limit: 25})
			if err != nil {
				return err
			}
			assert.Equal(t, 1, page.Total, "wildcards in the search are literal")
			none, err := users.ListPage(ctx, tx, users.Filter{Q: "a%n " + tag}, sort, paging.Offset{Page: 1, Limit: 25})
			if err != nil {
				return err
			}
			assert.Zero(t, none.Total)
			some, err := users.ByIDs(ctx, tx, []users.ID{made["Ann"].ID, users.ID(ids.New())})
			assert.Len(t, some, 1)
			return err
		}))

		ann := made["Ann"]
		touch := func() error {
			return inTx(func(ctx context.Context, tx db.Tx[db.Plain]) error {
				return users.Touch(ctx, tx, ann.ID, ann.Version, nil)
			})
		}
		require.NoError(t, touch())
		var stale *occ.StaleError
		require.ErrorAs(t, touch(), &stale, "the version moved")
	})
}
