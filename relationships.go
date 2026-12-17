package acl

import (
	"context"
	"fmt"
	"reflect"

	"go.laravel.com/db"
	"go.laravel.com/model"
)

// UserLinks is the relationship projection of an application user. It does
// not load, create or authenticate a user. Only the ID is required for writes.
type UserLinks struct {
	ID          int64                `json:"id"`
	Roles       []AssignedRole       `json:"roles,omitzero" model:"belongs_to_many,table=role_user,parent_column=user_id,related_column=role_id"`
	Permissions []AssignedPermission `json:"permissions,omitzero" model:"belongs_to_many,table=permission_user,parent_column=user_id,related_column=permission_id"`
}

// User selects the ACL relationships of an existing user.
func User(id int64) UserLinks { return UserLinks{ID: id} }

// RoleMember can receive a role, including the inverse side of permission_role.
type RoleMember interface{ UserLinks | Permission }

// PermissionTarget can receive a permission.
type PermissionTarget interface{ UserLinks | Role }

// RoleKey accepts a role model, integer ID or slug, including named string types.
type RoleKey interface{ Role | ~int | ~int64 | ~string }

// PermissionKey accepts a permission model, integer ID or slug.
type PermissionKey interface {
	Permission | ~int | ~int64 | ~string
}

func keyID(ctx context.Context, table string, key any) (int64, error) {
	id, slug, ok := splitKey(key, table)
	if !ok {
		return 0, fmt.Errorf("acl: invalid key for %s", table)
	}
	if id != 0 {
		return id, nil
	}
	return db.Table(table).WhereEq("slug", slug).Value[int64](db.Writer(ctx), "id")
}

// Use the underlying kind so type-safe string enums keep their slug, including
// numeric-looking strings. Integer keys always refer to primary keys.
func splitKey(key any, table string) (int64, string, bool) {
	switch row := key.(type) {
	case Role:
		return row.ID, "", table == "roles" && row.ID > 0
	case Permission:
		return row.ID, "", table == "permissions" && row.ID > 0
	}
	v := reflect.ValueOf(key)
	switch v.Kind() {
	case reflect.Int, reflect.Int64:
		return v.Int(), "", v.Int() > 0
	case reflect.String:
		return 0, v.String(), true
	}
	return 0, "", false
}

type pivot struct {
	table, owner, related string
	id                    int64
}

func rolePivot[M RoleMember](member M) pivot {
	if user, ok := any(member).(UserLinks); ok {
		return pivot{"role_user", "user_id", "role_id", user.ID}
	}
	return pivot{"permission_role", "permission_id", "role_id", any(member).(Permission).ID}
}

func permissionPivot[M PermissionTarget](target M) pivot {
	if user, ok := any(target).(UserLinks); ok {
		return pivot{"permission_user", "user_id", "permission_id", user.ID}
	}
	return pivot{"permission_role", "role_id", "permission_id", any(target).(Role).ID}
}

func (p pivot) rows() *db.Query {
	return db.Table(p.table).WhereEq(p.owner, p.id)
}

func (p pivot) slugs(ctx context.Context, table string) ([]string, error) {
	return p.rows().Join(table, table+".id", "=", p.table+"."+p.related).
		OrderBy(p.table + ".id").Pluck[string](db.Writer(ctx), table+".slug")
}

func attach[M any](ctx context.Context, m M, relation string, id int64, attributes []db.Values) error {
	switch len(attributes) {
	case 0:
		return model.AttachTo(ctx, &m, relation, id)
	case 1:
		return model.AttachWith(ctx, &m, map[int64]db.Values{id: attributes[0]}, relation)
	default:
		return fmt.Errorf("acl: provide a single set of pivot attributes")
	}
}

// AttachRole attaches a role to a user or permission, preserving duplicate rows.
func AttachRole[M RoleMember, K RoleKey](ctx context.Context, member M, role K, attributes ...db.Values) error {
	id, err := keyID(ctx, "roles", role)
	if err != nil {
		return err
	}
	return attach(ctx, member, "roles", id, attributes)
}

// RevokeRole strictly resolves a role and removes every matching pivot.
func RevokeRole[M RoleMember, K RoleKey](ctx context.Context, member M, role K) (int64, error) {
	id, err := keyID(ctx, "roles", role)
	if err != nil {
		return 0, err
	}
	return model.DetachFrom(ctx, &member, "roles", id)
}

// RevokeRoleBySlug ignores missing slugs. Empty input removes nothing.
func RevokeRoleBySlug[M RoleMember](ctx context.Context, member M, slugs ...string) (int64, error) {
	return rolePivot(member).rows().WhereIn("role_id", db.Table("roles").Select("id").WhereIn("slug", slugs)).Delete(ctx)
}

// RevokeAllRoles clears memberships for one user or inverse permission.
func RevokeAllRoles[M RoleMember](ctx context.Context, member M) (int64, error) {
	return rolePivot(member).rows().Delete(ctx)
}

// RoleSlugs returns the role slugs assigned to a user or permission in pivot order.
func RoleSlugs[M RoleMember](ctx context.Context, member M) ([]string, error) {
	return rolePivot(member).slugs(ctx, "roles")
}

// GrantPermission attaches a permission to a user or role. A missing slug is an error.
func GrantPermission[M PermissionTarget, K PermissionKey](ctx context.Context, target M, permission K, attributes ...db.Values) error {
	id, err := keyID(ctx, "permissions", permission)
	if err != nil {
		return err
	}
	return attach(ctx, target, "permissions", id, attributes)
}

// RevokePermission removes every direct grant of a single permission.
func RevokePermission[M PermissionTarget, K PermissionKey](ctx context.Context, target M, permission K) (int64, error) {
	id, err := keyID(ctx, "permissions", permission)
	if err != nil {
		return 0, err
	}
	return model.DetachFrom(ctx, &target, "permissions", id)
}

func permissionIDs(column string, values []string) *db.Query {
	return db.Table("permissions").Select("id").WhereIn(column, values)
}

func grantMatching[M PermissionTarget](ctx context.Context, target M, column string, values []string) error {
	return db.Transaction(ctx, func(tx context.Context) error {
		ids, err := permissionIDs(column, values).OrderBy("id").Pluck[int64](tx, "id")
		if err != nil || len(ids) == 0 {
			return err
		}
		return model.AttachTo(tx, &target, "permissions", ids...)
	})
}

// GrantPermissionBySlug grants each matching permission once in catalog order.
func GrantPermissionBySlug[M PermissionTarget](ctx context.Context, target M, slugs ...string) error {
	return grantMatching(ctx, target, "slug", slugs)
}

// GrantPermissionByResource grants permissions with a matching resource label.
func GrantPermissionByResource[M PermissionTarget](ctx context.Context, target M, resources ...string) error {
	return grantMatching(ctx, target, "resource", resources)
}

// RevokePermissionBySlug removes direct grants matching the supplied slugs.
func RevokePermissionBySlug[M PermissionTarget](ctx context.Context, target M, slugs ...string) (int64, error) {
	return permissionPivot(target).rows().WhereIn("permission_id", permissionIDs("slug", slugs)).Delete(ctx)
}

// RevokePermissionByResource removes direct grants matching the supplied resources.
func RevokePermissionByResource[M PermissionTarget](ctx context.Context, target M, resources ...string) (int64, error) {
	return permissionPivot(target).rows().WhereIn("permission_id", permissionIDs("resource", resources)).Delete(ctx)
}

// RevokeAllPermissions clears all direct grants for the target.
func RevokeAllPermissions[M PermissionTarget](ctx context.Context, target M) (int64, error) {
	return permissionPivot(target).rows().Delete(ctx)
}

// PermissionSlugs returns a role's grants or a user's direct grants, including duplicates.
func PermissionSlugs[M PermissionTarget](ctx context.Context, target M) (Grants, error) {
	return permissionPivot(target).slugs(ctx, "permissions")
}

// SyncRoles synchronizes roles atomically. Pass false to retain unlisted roles.
func SyncRoles[M RoleMember, K RoleKey](ctx context.Context, member M, keys []K, detaching ...bool) (model.Changes[int64], error) {
	return syncLinks(ctx, member, rolePivot(member), "roles", keys, detaching)
}

// SyncPermissions synchronizes direct grants. Pass false to retain unlisted grants.
func SyncPermissions[M PermissionTarget, K PermissionKey](ctx context.Context, target M, keys []K, detaching ...bool) (model.Changes[int64], error) {
	return syncLinks(ctx, target, permissionPivot(target), "permissions", keys, detaching)
}

func syncLinks[M, K any](ctx context.Context, owner M, p pivot, relation string, keys []K, detaching []bool) (model.Changes[int64], error) {
	return db.TransactionValue(ctx, func(tx context.Context) (model.Changes[int64], error) {
		var empty model.Changes[int64]
		ids := make([]int64, 0, len(keys))
		for _, key := range keys {
			id, err := keyID(tx, relation, key)
			if err != nil {
				return empty, err
			}
			ids = append(ids, id)
		}
		if len(detaching) == 0 || detaching[0] {
			return model.Sync(tx, &owner, relation, ids)
		}
		// Never pass an earlier snapshot of unrelated links to a replacing
		// sync. A concurrent grant or revocation must stay untouched.
		held, err := p.rows().WhereIn(p.related, ids).Pluck[int64](tx, p.related)
		if err != nil {
			return empty, err
		}
		seen := make(map[int64]bool, len(held))
		for _, id := range held {
			seen[id] = true
		}
		changes := model.Changes[int64]{Attached: []int64{}, Detached: []int64{}, Updated: []int64{}}
		for _, id := range ids {
			if !seen[id] {
				seen[id] = true
				changes.Attached = append(changes.Attached, id)
			}
		}
		if err := model.AttachTo(tx, &owner, relation, changes.Attached...); err != nil {
			return empty, err
		}
		return changes, nil
	})
}
