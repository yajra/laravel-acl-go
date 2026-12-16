package acl

import (
	"context"
	"slices"
	"strconv"
	"strings"

	"go.laravel.com/auth"
	"go.laravel.com/db"
)

// Policy implements a Class@method permission. The permission name is the
// public ability. A handler receives the checked user and any caller arguments.
type Policy func(ctx context.Context, userID int64, args ...any) (bool, error)

// userID only accepts canonical positive integer primary keys. In particular,
// a custom authentication identifier must not coerce to another user's key.
func userID(raw string) int64 {
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 || strconv.FormatInt(id, 10) != raw {
		return 0
	}
	return id
}

// Current loads the current user's roles and grants, or the guest role's grants.
func (s *Service) Current(ctx context.Context) (Access, error) {
	raw := auth.ID(ctx)
	if raw == "" {
		return Guest(ctx)
	}
	id := userID(raw)
	if id == 0 {
		return NewAccess(nil, nil, nil), nil
	}
	return accessFor(ctx, id, s.config.RoleOnly)
}

// Can checks a Gate ability on the current authenticated user. Guests are denied.
func (s *Service) Can(ctx context.Context, ability string, args ...any) (bool, error) {
	return s.Allows(ctx, userID(auth.ID(ctx)), ability, args...)
}

// Any checks Gate abilities, including direct grants. It differs from
// Access.CanAtLeast, which only examines grants inherited from roles.
func (s *Service) Any(ctx context.Context, abilities ...string) (bool, error) {
	id := userID(auth.ID(ctx))
	if id == 0 || len(abilities) == 0 {
		return false, nil
	}
	rows, err := s.Catalog(ctx)
	if err != nil {
		return false, err
	}
	for _, ability := range abilities {
		if ability == "" {
			continue
		}
		ok, err := s.allows(ctx, rows, id, ability)
		if err != nil || ok {
			return ok, err
		}
	}
	return false, nil
}

// Allows checks a Gate ability for an explicit trusted application user ID.
func (s *Service) Allows(ctx context.Context, id int64, ability string, args ...any) (bool, error) {
	if id <= 0 || ability == "" {
		return false, nil
	}
	rows, err := s.Catalog(ctx)
	if err != nil {
		return false, err
	}
	return s.allows(ctx, rows, id, ability, args...)
}

func (s *Service) allows(ctx context.Context, rows []Permission, id int64, ability string, args ...any) (bool, error) {
	// As with Gate::define, the last definition of an ability wins.
	for _, p := range slices.Backward(rows) {
		if strings.Contains(p.Slug, "@") {
			if p.Name != ability {
				continue
			}
			policy := s.config.Policies[p.Slug]
			if policy == nil {
				return false, nil
			}
			// Do not dispatch a stale handler after a permission was removed.
			active, err := db.Table("permissions").WhereEq("id", p.ID).WhereEq("name", p.Name).WhereEq("slug", p.Slug).Exists(db.Writer(ctx))
			if err != nil || !active {
				return false, err
			}
			allowed, err := policy(ctx, id, args...)
			return allowed && err == nil, err
		}
		if p.Slug == ability {
			return s.granted(ctx, id, p)
		}
	}
	return false, nil
}

// A single live query checks both paths. The writer avoids stale replica
// reads after revocation and retains the caller's transaction.
func (s *Service) granted(ctx context.Context, id int64, p Permission) (bool, error) {
	roles := db.Table("role_user").Select("role_id").WhereEq("user_id", id)
	grants := db.Table("permission_role").Select("permission_id").WhereIn("role_id", roles)
	if !s.config.RoleOnly {
		grants = grants.UnionAll(db.Table("permission_user").Select("permission_id").WhereEq("user_id", id))
	}
	return db.Table("permissions").WhereEq("id", p.ID).WhereEq("slug", p.Slug).WhereIn("id", grants).Exists(db.Writer(ctx))
}

// Ability adapts an ACL permission to Laravel's auth.Can, auth.Authorize and
// auth.AuthorizeFor. The user passed by Laravel is always the decision subject.
func Ability[U auth.Authenticatable](ability string, args ...any) auth.Ability[U] {
	args = slices.Clone(args)
	return func(ctx context.Context, user *U) error {
		if user == nil {
			return auth.Allow(false)
		}
		ok, err := From(ctx).Allows(ctx, userID((*user).AuthIdentifier()), ability, args...)
		if err != nil {
			return err
		}
		return auth.Allow(ok)
	}
}
