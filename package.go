package acl

import (
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/model"
	"go.yajrabox.com/acl/migrations"
)

// Config holds package settings. New reads environment defaults before applying overrides.
type Config struct {
	// RoleOnly selects HasRole semantics for Gate checks instead of the
	// default HasRoleAndPermission semantics.
	RoleOnly bool
	// Policies maps Class@method slugs to explicit application handlers.
	Policies     map[string]Policy
	UsersTable   string
	Migrations   bool
	CacheEnabled bool
	CacheKey     string
	CacheTTL     time.Duration
}

// Package installs the ACL service, migrations and model event listeners.
type Package struct {
	configure []func(*Config)
}

var _ laravel.Package = (*Package)(nil)

// New constructs a package for laravel.Options.Packages.
func New(configure ...func(*Config)) *Package {
	return &Package{configure: slices.Clone(configure)}
}

// Service is scoped to one application. Grant and membership data stay in the database.
type Service struct {
	config           Config
	namedConnections []string
	catalogMu        sync.RWMutex
}

// From returns the service installed on the application carried by ctx.
func From(ctx context.Context) *Service {
	return laravel.ServicesOf[*Service](ctx)
}

var tableName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

// Register creates isolated settings on each call, including migration discovery.
func (p *Package) Register(app *laravel.Registrar) error {
	env := app.Env()
	cfg := Config{
		RoleOnly:     env.Bool("ACL_ROLE_ONLY", false),
		Policies:     make(map[string]Policy),
		UsersTable:   env.String("ACL_USERS_TABLE", "users"),
		Migrations:   env.Bool("ACL_MIGRATIONS", true),
		CacheEnabled: env.Bool("ACL_CACHE_ENABLED", true),
		CacheKey:     env.String("ACL_CACHE_KEY", "permissions.policies"),
		CacheTTL:     24 * time.Hour,
	}
	for _, change := range p.configure {
		change(&cfg)
	}
	if !tableName.MatchString(cfg.UsersTable) {
		return fmt.Errorf("acl: invalid ACL_USERS_TABLE %q", cfg.UsersTable)
	}
	if cfg.CacheEnabled && (strings.TrimSpace(cfg.CacheKey) == "" || cfg.CacheTTL <= 0) {
		return fmt.Errorf("acl: set a non-empty ACL_CACHE_KEY and positive CacheTTL")
	}
	for key, policy := range cfg.Policies {
		if !strings.Contains(key, "@") || policy == nil {
			return fmt.Errorf("acl: invalid policy %q, expected Class@method and a handler", key)
		}
	}
	cfg.Policies = maps.Clone(cfg.Policies)
	service := &Service{config: cfg}
	// Laravel shares the default pool with its DB_CONNECTION alias.
	database := app.Config().Database
	for name := range database.Connections {
		if name != database.Default {
			service.namedConnections = append(service.namedConnections, name)
		}
	}
	app.Services(service)
	app.ViewFuncs(service.viewFuncs)
	if cfg.Migrations {
		app.Migrations(migrations.For(cfg.UsersTable)...)
	}
	if cfg.CacheEnabled {
		listen[Role](app, service)
		listen[Permission](app, service)
	}
	return nil
}

// Laravel dispatches these listeners after the outer transaction commits.
func listen[T any](app *laravel.Registrar, s *Service) {
	app.Listeners(
		laravel.Listen(func(ctx context.Context, e model.Created[T]) error {
			if p, ok := any(e.Model).(Permission); ok && ctx.Value(batchedSlug{}) == p.Slug {
				return nil
			}
			return s.refresh(ctx)
		}),
		laravel.Listen(func(ctx context.Context, _ model.Updated[T]) error { return s.refresh(ctx) }),
		laravel.Listen(func(ctx context.Context, _ model.Deleted[T]) error { return s.refresh(ctx) }),
	)
}
