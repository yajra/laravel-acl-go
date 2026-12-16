// Package acl provides role and permission checks compatible with yajra/laravel-acl.
package acl

import (
	"slices"
	"strings"
)

// Access is an immutable snapshot. Reload it after changing memberships or grants.
// The zero value represents a guest without permissions.
type Access struct {
	authenticated            bool
	roles, direct, inherited []string
}

// NewAccess builds the authenticated user's access from trusted, ordered slugs.
// The slices may include repeated pivot rows.
func NewAccess(roles, direct, inherited []string) Access {
	return Access{true, slices.Clone(roles), slices.Clone(direct), slices.Clone(inherited)}
}

// GuestAccess supplies the guest role's grants for CanAtLeast and view checks.
// A guest cannot pass an authenticated role or Gate check.
func GuestAccess(inherited []string) Access {
	return Access{inherited: slices.Clone(inherited)}
}

// RoleSlugs returns memberships in attachment order.
func (a Access) RoleSlugs() []string { return append([]string{}, a.roles...) }

// DirectPermissions returns the permissions assigned directly to the user.
func (a Access) DirectPermissions() []string { return append([]string{}, a.direct...) }

// RolePermissions returns the role grants in membership and grant order.
func (a Access) RolePermissions() []string { return append([]string{}, a.inherited...) }

// Permissions combines direct and inherited slugs, keeping the first occurrence.
func (a Access) Permissions() []string {
	out := make([]string, 0, len(a.direct)+len(a.inherited))
	seen := make(map[string]bool, cap(out))
	for _, list := range [][]string{a.direct, a.inherited} {
		for _, slug := range list {
			if !seen[slug] {
				out = append(out, slug)
				seen[slug] = true
			}
		}
	}
	return out
}

// HasRole checks if the authenticated user has any of the named roles.
func (a Access) HasRole(roles ...string) bool {
	return a.authenticated && overlaps(a.roles, roles)
}

// Role matches the scalar @role directive. The array form uses HasRole.
func (a Access) Role(slug string) bool {
	if !a.authenticated {
		return slug == "guest"
	}
	return a.HasRole(slug)
}

// Can checks a plain ability using direct and inherited grants. A Class@method
// slug names a policy handler and cannot be used as an ordinary ability.
func (a Access) Can(slug string) bool {
	return a.authenticated && !strings.Contains(slug, "@") &&
		(slices.Contains(a.direct, slug) || slices.Contains(a.inherited, slug))
}

// CanAtLeast checks inherited grants only, including the guest role for guests.
func (a Access) CanAtLeast(permissions ...string) bool {
	return overlaps(a.inherited, permissions)
}

// CanAccess accepts a role slug or an inherited permission slug.
func (a Access) CanAccess(slugs ...string) bool {
	return a.HasRole(slugs...) || a.CanAtLeast(slugs...)
}

// Grants lists a single role's permission slugs, including duplicate rows.
type Grants []string

// Can checks the scalar form of Role::can.
func (g Grants) Can(slug string) bool { return slices.Contains(g, slug) }

// CanAll checks the array form of Role::can. Count duplicate matching grants
// as PHP does, but never let a duplicate stand in for a missing permission.
func (g Grants) CanAll(permissions ...string) bool {
	for _, p := range permissions {
		if !g.Can(p) {
			return false
		}
	}
	count := 0
	for _, slug := range g {
		if slices.Contains(permissions, slug) {
			count++
		}
	}
	return count == len(permissions)
}

// CanAtLeast reports whether any requested permission is assigned.
func (g Grants) CanAtLeast(permissions ...string) bool { return overlaps(g, permissions) }

func overlaps(have, want []string) bool {
	for _, slug := range want {
		if slices.Contains(have, slug) {
			return true
		}
	}
	return false
}

// Owns mirrors HasRole::owns, which compares the user's key name ("id" by
// default) to the relation value. For numeric ownership compare IDs directly.
func Owns(keyName string, relation any) bool {
	name, ok := relation.(string)
	return ok && name == keyName
}

// ResourceAbility resolves a controller method to a dotted Gate ability.
// Overrides may add methods or replace defaults. Unknown methods return false.
func ResourceAbility(resource, method string, overrides map[string]string) (string, bool) {
	ability, ok := overrides[method]
	if !ok {
		switch method {
		case "index":
			ability = "viewAny"
		case "show":
			ability = "view"
		case "create", "store":
			ability = "create"
		case "edit", "update":
			ability = "update"
		case "destroy":
			ability = "delete"
		}
	}
	if resource == "" || ability == "" {
		return "", false
	}
	return resource + "." + ability, true
}
