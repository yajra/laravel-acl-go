package acl

import (
	"context"
	"fmt"
	"html/template"
	"sync"

	"go.laravel.com/auth"
)

// A render may run several directives. Only this render shares a snapshot.
func (s *Service) viewFuncs(ctx context.Context) template.FuncMap {
	current := sync.OnceValues(func() (Access, error) { return s.Current(ctx) })
	return template.FuncMap{
		"aclRole": func(role any) (bool, error) {
			if auth.ID(ctx) == "" {
				slug, scalar := role.(string)
				return scalar && slug == "guest", nil
			}
			a, err := current()
			if err != nil {
				return false, err
			}
			switch v := role.(type) {
			case string:
				return a.Role(v), nil
			case []string:
				return a.HasRole(v...), nil
			default:
				return false, fmt.Errorf("aclRole expects a string or []string, got %T", role)
			}
		},
		"aclCanAtLeast": func(permission any) (bool, error) {
			a, err := current()
			if err != nil {
				return false, err
			}
			switch v := permission.(type) {
			case string:
				return a.CanAtLeast(v), nil
			case []string:
				return a.CanAtLeast(v...), nil
			default:
				return false, fmt.Errorf("aclCanAtLeast expects a string or []string, got %T", permission)
			}
		},
		"aclCan": func(ability string, args ...any) (bool, error) { return s.Can(ctx, ability, args...) },
	}
}
