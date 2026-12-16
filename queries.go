package acl

import (
	"context"

	"go.laravel.com/db"
)

// AccessFor reads direct and inherited permissions for one authenticated user.
// The caller owns authentication and must supply a trusted user ID.
func AccessFor(ctx context.Context, userID int64) (Access, error) {
	ctx = db.Writer(ctx)
	user := User(userID)
	roles, err := RoleSlugs(ctx, user)
	if err != nil {
		return Access{}, err
	}
	direct, err := PermissionSlugs(ctx, user)
	if err != nil {
		return Access{}, err
	}
	inherited, err := inheritedPermissions(ctx, userID)
	if err != nil {
		return Access{}, err
	}
	return NewAccess(roles, direct, inherited), nil
}

func inheritedPermissions(ctx context.Context, userID int64) ([]string, error) {
	return db.Table("role_user").
		Join("permission_role", "permission_role.role_id", "=", "role_user.role_id").
		Join("permissions", "permissions.id", "=", "permission_role.permission_id").
		WhereEq("role_user.user_id", userID).OrderBy("role_user.id").OrderBy("permission_role.id").
		Pluck[string](db.Writer(ctx), "permissions.slug")
}

// Guest reads the guest role's permissions for anonymous view checks.
func Guest(ctx context.Context) (Access, error) {
	grants, err := db.Table("roles").
		Join("permission_role", "permission_role.role_id", "=", "roles.id").
		Join("permissions", "permissions.id", "=", "permission_role.permission_id").
		WhereEq("roles.slug", "guest").OrderBy("permission_role.id").
		Pluck[string](db.Writer(ctx), "permissions.slug")
	if err != nil {
		return Access{}, err
	}
	return GuestAccess(grants), nil
}

// userQuery allows the same scopes to compose with db.Table and model.Query.
type userQuery[Q any] interface{ WhereIn(string, any) Q }

// HavingRoles keeps users with any of the given role IDs, models, slugs or
// named string constants. As in PHP, an empty mixed filter leaves q unchanged.
// An invalid key yields no matches.
func HavingRoles[Q userQuery[Q]](q Q, roles ...any) Q {
	if len(roles) == 0 {
		return q
	}
	var ids []int64
	var slugs []string
	for _, key := range roles {
		id, slug, ok := splitKey(key, "roles")
		if !ok {
			return q.WhereIn("id", []int64{})
		}
		if id != 0 {
			ids = append(ids, id)
		} else {
			slugs = append(slugs, slug)
		}
	}
	if len(ids) == 0 {
		return HavingRolesBySlugs(q, slugs...)
	}
	selected := db.Table("role_user").Select("user_id").WhereIn("role_id", ids)
	if len(slugs) > 0 {
		selected = selected.UnionAll(usersBySlug(slugs))
	}
	return q.WhereIn("id", selected)
}

// HavingRolesBySlugs keeps users with at least one matching role slug.
// An empty slug list matches no users.
func HavingRolesBySlugs[Q userQuery[Q]](q Q, slugs ...string) Q {
	return q.WhereIn("id", usersBySlug(slugs))
}

func usersBySlug(slugs []string) *db.Query {
	return db.Table("role_user").Select("user_id").WhereIn("role_id", db.Table("roles").Select("id").WhereIn("slug", slugs))
}

// UsersWithRole scopes an application user query through role_user.
func UsersWithRole[Q userQuery[Q]](q Q, role Role) Q {
	return HavingRoles(q, role)
}

// UsersWithPermission scopes a user query to direct grants of a permission.
func UsersWithPermission[Q userQuery[Q]](q Q, permission Permission) Q {
	return q.WhereIn("id", db.Table("permission_user").Select("user_id").WhereEq("permission_id", permission.ID))
}
