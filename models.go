package acl

import (
	"context"
	"time"

	"go.laravel.com/model"
)

// Role is the roles model. Use model.Create, model.Update and model.Delete to
// keep the policy catalog in sync with single-model writes.
type Role struct {
	ID          int64                `json:"id"`
	Name        string               `json:"name"`
	Slug        string               `json:"slug"`
	Description *string              `json:"description"`
	System      bool                 `json:"system"`
	CreatedAt   *time.Time           `json:"created_at"`
	UpdatedAt   *time.Time           `json:"updated_at"`
	Permissions []AssignedPermission `json:"permissions,omitzero" model:"belongs_to_many,table=permission_role,parent_column=role_id,related_column=permission_id"`
}

// Permission is the permissions model. A missing resource defaults to System.
type Permission struct {
	ID        int64          `json:"id"`
	Name      string         `json:"name"`
	Slug      string         `json:"slug"`
	Resource  string         `db:",default" json:"resource"`
	System    bool           `json:"system"`
	CreatedAt *time.Time     `json:"created_at"`
	UpdatedAt *time.Time     `json:"updated_at"`
	Roles     []AssignedRole `json:"roles,omitzero" model:"belongs_to_many,table=permission_role,parent_column=permission_id,related_column=role_id"`
}

// Pivot holds the timestamps on a membership or grant.
type Pivot struct {
	CreatedAt *time.Time `json:"created_at"`
	UpdatedAt *time.Time `json:"updated_at"`
}

// AssignedRole includes the role's pivot when loading a relationship.
type AssignedRole struct {
	Role
	Pivot Pivot `model:"join" json:"pivot"`
}

// AssignedPermission includes the permission's pivot when loading a relationship.
type AssignedPermission struct {
	Permission
	Pivot Pivot `model:"join" json:"pivot"`
}

// FindRoleBySlug returns a role or a *db.NotFoundError.
func FindRoleBySlug(ctx context.Context, slug string) (Role, error) {
	return model.Query[Role]().WhereEq("slug", slug).First(ctx)
}

// FindPermissionBySlug returns a permission or a *db.NotFoundError.
func FindPermissionBySlug(ctx context.Context, slug string) (Permission, error) {
	return model.Query[Permission]().WhereEq("slug", slug).First(ctx)
}
