package acl

import (
	"maps"
	"net/http"
	"slices"
	"strings"

	"go.laravel.com/auth"
	"go.laravel.com/web"
)

const (
	unauthorized = "You are not authorized to access this resource."
	forbidden    = "You are not allowed to view this content!"
)

func deny(r *web.Request) *web.Response {
	if r.IsAJAX() {
		return web.JSON(map[string]any{"error": map[string]any{
			"status_code": http.StatusUnauthorized,
			"code":        "INSUFFICIENT_PERMISSIONS",
			"description": unauthorized,
		}}).WithStatus(http.StatusUnauthorized)
	}
	return web.Abortf(http.StatusUnauthorized, unauthorized)
}

// RequireRole accepts a comma- or pipe-separated role string, or a list of
// literal slugs. A missing user receives the same 401 as a missing membership.
func RequireRole(roles ...string) web.Middleware {
	if len(roles) == 1 {
		roles = strings.Split(strings.ReplaceAll(roles[0], "|", ","), ",")
	}
	want := slices.Clone(roles)
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		id := userID(auth.ID(r))
		if id == 0 {
			return deny(r)
		}
		have, err := RoleSlugs(r, User(id))
		if err != nil {
			return web.Fail(err)
		}
		if !overlaps(have, want) {
			return deny(r)
		}
		return next(r)
	})
}

// RequirePermission checks one Gate ability, including direct permissions.
func RequirePermission(ability string) web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		ok, err := From(r).Can(r, ability)
		if err != nil {
			return web.Fail(err)
		}
		if !ok {
			return deny(r)
		}
		return next(r)
	})
}

// RequireAnyPermission accepts comma-separated or individual slugs. It checks
// inherited grants only. A guest or a missing grant receives a 403.
func RequireAnyPermission(permissions ...string) web.Middleware {
	if len(permissions) == 1 {
		permissions = strings.Split(permissions[0], ",")
	}
	want := slices.Clone(permissions)
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		id := userID(auth.ID(r))
		if id == 0 {
			return web.Abortf(http.StatusForbidden, forbidden)
		}
		have, err := inheritedPermissions(r, id)
		if err != nil {
			return web.Fail(err)
		}
		if !overlaps(have, want) {
			return web.Abortf(http.StatusForbidden, forbidden)
		}
		return next(r)
	})
}

// RequireResource authorizes the last component of a named resource route.
// For example posts.index requires posts.viewAny. Unknown actions deny access.
func RequireResource(resource string, overrides map[string]string) web.Middleware {
	custom := maps.Clone(overrides)
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		name := r.Route().Name
		action := name[strings.LastIndexByte(name, '.')+1:]
		ability, known := ResourceAbility(resource, action, custom)
		if !known {
			return web.Fail(auth.Allow(false))
		}
		ok, err := From(r).Can(r, ability)
		if err != nil {
			return web.Fail(err)
		}
		if !ok {
			return web.Fail(auth.Allow(false))
		}
		return next(r)
	})
}
