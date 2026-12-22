package rbac_test

import (
	"context"
	"testing"

	"github.com/go-jet/jet/v2/postgres"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/PuckxPuck/keel/internal/kit/audit"
	"github.com/PuckxPuck/keel/internal/kit/db"
	"github.com/PuckxPuck/keel/internal/kit/ids"
	"github.com/PuckxPuck/keel/internal/kit/rbac"
	"github.com/PuckxPuck/keel/internal/kit/testdb"
	"github.com/PuckxPuck/keel/internal/kit/users"
)

func TestRoleLists_KeepToTheirRealm(t *testing.T) {
	testdb.Each(t, func(t *testing.T, e *testdb.Engine) {
		realm, other := "r"+ids.New().String()[24:], "r"+ids.New().String()[24:]
		rec := audit.New(audit.Options{})
		access := rbac.NewAccess(rec, rbac.Policy{AccessManage: manage}, map[string]*rbac.Catalogue{realm: catalogue, other: catalogue})
		require.NoError(t, db.InTx(t.Context(), e.DB(), func(ctx context.Context, tx db.Tx[db.Plain]) error {
			builtins := []rbac.Builtin{
				{Code: "admin", Name: "Zed", Permissions: []rbac.Code{manage, read}},
				{Code: "editor", Name: "Ed", Permissions: []rbac.Code{read}},
			}
			mine, err := access.Setup(ctx, tx, realm, builtins)
			require.NoError(t, err)
			theirs, err := access.Setup(ctx, tx, other, builtins)
			require.NoError(t, err)

			sort, err := rbac.RoleSorts.Resolve("name", "name")
			require.NoError(t, err)
			roles, err := rbac.ListRoles(ctx, tx, realm, postgres.RawBool("TRUE"), sort, 10)
			require.NoError(t, err)
			require.Len(t, roles, 2)
			assert.Equal(t, "Ed", roles[0].Name)
			assert.Equal(t, []rbac.Code{read}, roles[0].Permissions)
			assert.Len(t, roles[1].Permissions, 2)

			_, err = rbac.RoleIn(ctx, tx, realm, theirs[0].ID)
			require.ErrorIs(t, err, rbac.ErrRoleNotFound)

			u, err := users.NewService(rec, access).Create(ctx, tx, users.NewUser{Email: ids.New().String() + "@example.test", Name: "Ann"})
			require.NoError(t, err)
			for r, role := range map[string]rbac.Role{realm: mine[1], other: theirs[0]} {
				require.NoError(t, access.Grant(ctx, tx, rbac.System(r), rbac.UserRole{UserID: u.ID, RoleID: role.ID}))
			}
			held, err := rbac.RolesOfUsers(ctx, tx, realm, []users.ID{u.ID, users.ID(ids.New())})
			require.NoError(t, err)
			require.Len(t, held, 1)
			require.Len(t, held[u.ID], 1)
			assert.Equal(t, "editor", held[u.ID][0].Code)
			return nil
		}))
	})
}
