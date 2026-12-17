package acl_test

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/cache"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/mysql"
	"go.laravel.com/db/postgres"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/schema"
	"go.yajrabox.com/acl"
)

func check(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func usersTable(name string) db.Migration {
	return db.Migration{Name: "0001_01_01_000000_create_users_table", Run: func(ctx context.Context) error {
		return schema.Create(ctx, name, func(table *schema.Blueprint) {
			table.ID()
			table.String("name")
		})
	}}
}

func options() laravel.Options {
	return laravel.Options{
		Packages:   []laravel.Package{acl.New()},
		Drivers:    []db.Driver{sqlite.Driver, postgres.Driver, mysql.Driver},
		Migrations: []db.Migration{usersTable("users")},
	}
}

func newApp(t testing.TB, with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()
	defaults := []laraveltest.Option{laraveltest.Env(map[string]string{"DATABASE_URL": cmp.Or(os.Getenv("ACL_TEST_DATABASE_URL"), "sqlite::memory:"), "CACHE_STORE": "memory"}), laraveltest.RefreshDatabase}
	return laraveltest.New(t, options(), append(defaults, with...)...)
}

// Use real commits here. RefreshDatabase normally rolls the whole test back.
func committedApp(t testing.TB, with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()
	defaults := []laraveltest.Option{laraveltest.Env(map[string]string{"DATABASE_URL": "sqlite::memory:", "CACHE_STORE": "memory"})}
	client := laraveltest.New(t, options(), append(defaults, with...)...)
	client.Command("migrate").AssertSuccessful()
	return client
}

func TestInvalidCacheSettings(t *testing.T) {
	for _, change := range []func(*acl.Config){
		func(c *acl.Config) { c.CacheKey = " " },
		func(c *acl.Config) { c.CacheTTL = 0 },
	} {
		o := options()
		o.Config = laraveltest.Config()
		o.Env = config.NewEnv(nil)
		o.Packages = []laravel.Package{acl.New(change)}
		app, err := laravel.New(o)
		if app != nil {
			check(t, app.Close())
		}
		if err == nil || !strings.Contains(err.Error(), "ACL_CACHE_KEY") {
			t.Errorf("startup error = %v", err)
		}
	}
}

func TestPackageSettings(t *testing.T) {
	for _, tt := range []struct{ key, value string }{
		{"ACL_USERS_TABLE", "users; drop table roles"},
		{"ACL_CACHE_ENABLED", "sometimes"},
	} {
		o := options()
		o.Config = laraveltest.Config()
		o.Env = config.NewEnv(map[string]string{tt.key: tt.value})
		app, err := laravel.New(o)
		if app != nil {
			check(t, app.Close())
		}
		if err == nil || !strings.Contains(err.Error(), tt.key) {
			t.Errorf("%s startup error = %v", tt.key, err)
		}
	}
	o := options()
	o.Config = laraveltest.Config()
	for _, off := range []bool{false, true, false} {
		key := "true"
		if off {
			key = "false"
		}
		o.Env = config.NewEnv(map[string]string{"ACL_MIGRATIONS": key})
		list, err := laravel.Migrations(o)
		check(t, err)
		want := 6
		if off {
			want = 1
		}
		equal(t, len(list), want)
	}
}

func TestResourceParity(t *testing.T) {
	c := php(t)
	client := committedApp(t)
	ctx := client.Context()
	article, err := acl.CreateResource(ctx, "article", true)
	check(t, err)
	equal(t, len(article), 5)
	for _, p := range article {
		if !p.System {
			t.Fatalf("expected system permission %+v", p)
		}
	}
	posts, err := acl.CreateResource(ctx, "Posts")
	check(t, err)
	equal(t, len(posts), len(c.Resource))
	for i, p := range posts {
		if p.ID <= 0 || p.CreatedAt == nil || p.UpdatedAt == nil {
			t.Fatalf("missing record fields %+v", p)
		}
		p.ID, p.CreatedAt, p.UpdatedAt = 0, nil, nil
		equal(t, p, c.Resource[i])
	}
	again, err := acl.CreateResource(ctx, "POSTS", true)
	check(t, err)
	equal(t, len(again), c.Repeat)
	if again == nil {
		t.Fatal("expected an empty collection")
	}
	s := acl.From(ctx)
	rows, err := s.Catalog(ctx)
	check(t, err)
	equal(t, len(rows), c.CacheCount)
	equal(t, rows[5].System, false)
	check(t, model.Delete(ctx, &posts[1]))
	newRows, err := acl.CreateResource(ctx, "Posts", true)
	check(t, err)
	equal(t, len(newRows), 1)
	equal(t, newRows[0].Slug, "view-posts")
	equal(t, newRows[0].System, true)
	client.AssertDatabaseCount("permissions", 10).AssertNothingReported()
}

func TestPHPResourceLabels(t *testing.T) {
	ctx := newApp(t).Context()
	for _, label := range php(t).Labels {
		got, err := acl.CreateResource(ctx, label[0])
		check(t, err)
		if len(got) != 5 || got[0].Resource != label[1] || got[0].Slug != "viewAny-"+label[2] {
			t.Errorf("want %v, got %+v", label, got)
		}
	}
}

func TestModelCacheAndRollback(t *testing.T) {
	client := committedApp(t)
	ctx := client.Context()
	const key = "permissions.policies"
	cached := func() []acl.Permission {
		t.Helper()
		rows, ok, err := cache.Get[[]acl.Permission](ctx, key)
		check(t, err)
		if !ok {
			t.Fatal("no cached catalog")
		}
		return rows
	}
	p := acl.Permission{Name: "Publish", Slug: "publish"}
	check(t, model.Create(ctx, &p))
	equal(t, cached()[0].Resource, "System")
	equal(t, p.Resource, "System")
	_, err := acl.FindRoleBySlug(ctx, "missing")
	if !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing slug: %v", err)
	}
	_, err = acl.FindPermissionBySlug(ctx, "missing")
	if !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing slug: %v", err)
	}
	check(t, model.Update(ctx, &p, db.Values{"slug": "issue"}))
	equal(t, cached()[0].Slug, "issue")
	revert := errors.New("rollback")
	err = db.Transaction(ctx, func(tx context.Context) error {
		if _, err := acl.CreateResource(tx, "Images"); err != nil {
			return err
		}
		all, err := acl.From(tx).Catalog(tx)
		if err != nil {
			return err
		}
		equal(t, len(all), 6)
		equal(t, len(cached()), 1)
		return revert
	})
	if !errors.Is(err, revert) {
		t.Fatal(err)
	}
	equal(t, len(cached()), 1)
	client.AssertDatabaseCount("permissions", 1)
	check(t, cache.Put(ctx, key, "corrupt", time.Hour))
	all, err := acl.From(ctx).Catalog(ctx)
	check(t, err)
	equal(t, all[0].Slug, "issue")
	equal(t, cached()[0].Slug, "issue")
	check(t, cache.Forget(ctx, key))
	r := acl.Role{Name: "Editor", Slug: "editor"}
	check(t, model.Create(ctx, &r))
	equal(t, len(cached()), 1)
	check(t, model.Delete(ctx, &p))
	equal(t, cached(), []acl.Permission{})
	client.AssertNothingReported()
}

func TestCatalogConfiguration(t *testing.T) {
	for _, enabled := range []string{"true", "false"} {
		c := committedApp(t, laraveltest.Env(map[string]string{"ACL_CACHE_ENABLED": enabled, "ACL_CACHE_KEY": "custom.key"}))
		ctx := c.Context()
		_, err := acl.CreateResource(ctx, "Teams")
		check(t, err)
		rows, err := acl.From(ctx).Catalog(ctx)
		check(t, err)
		equal(t, len(rows), 5)
		ok, err := cache.Has(ctx, "custom.key")
		check(t, err)
		equal(t, ok, enabled == "true")
		ok, err = cache.Has(ctx, "permissions.policies")
		check(t, err)
		equal(t, ok, false)
	}
}

func TestCatalogHonorsCancellation(t *testing.T) {
	client := committedApp(t)
	ctx, cancel := context.WithCancel(client.Context())
	cancel()
	if _, err := acl.CreateResource(ctx, "Posts"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled write: %v", err)
	}
	if _, err := acl.From(ctx).Catalog(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled read: %v", err)
	}
	client.AssertDatabaseEmpty("permissions")
}

func TestCatalogIsolatedOnNamedConnection(t *testing.T) {
	t.Run("additional", func(t *testing.T) { checkNamedCatalog(t, "") })
	t.Run("named default", func(t *testing.T) { checkNamedCatalog(t, "primary") })
}

func checkNamedCatalog(t *testing.T, defaultName string) {
	t.Helper()
	c := committedApp(t, laraveltest.OptionFunc(func(_ testing.TB, o *laravel.Options) {
		o.Config.Database.Default = defaultName
		o.Config.Database.Connections = map[string]config.Connection{"tenant": {URL: "sqlite::memory:"}}
		if defaultName != "" {
			o.Config.Database.Connections[defaultName] = config.Connection{URL: "sqlite::memory:"}
		}
	}))
	ctx := c.Context()
	tenant := c.OnConnection("tenant").Context()
	list, err := laravel.Migrations(options())
	check(t, err)
	m := db.Migrator{DB: db.From(tenant), Migrations: list}
	_, err = m.Migrate(tenant)
	check(t, err)
	_, err = acl.CreateResource(ctx, "Posts")
	check(t, err)
	_, err = acl.CreateResource(tenant, "Teams")
	check(t, err)
	for _, tc := range []struct {
		ctx  context.Context
		want string
	}{{ctx, "Posts"}, {tenant, "Teams"}} {
		rows, err := acl.From(tc.ctx).Catalog(tc.ctx)
		check(t, err)
		equal(t, len(rows), 5)
		equal(t, rows[0].Resource, tc.want)
	}
	cached, ok, err := cache.Get[[]acl.Permission](ctx, "permissions.policies")
	check(t, err)
	equal(t, ok, true)
	equal(t, len(cached), 5)
	equal(t, cached[0].Resource, "Posts")
	if defaultName != "" {
		c.OnConnection(defaultName).AssertDatabaseCount("permissions", 5)
	}
}

func TestResourceRefreshesOnceAfterCommit(t *testing.T) {
	var loads, events int
	client := committedApp(t, laraveltest.OptionFunc(func(_ testing.TB, o *laravel.Options) {
		o.QueryListener = func(_ context.Context, q db.ExecutedQuery) {
			sql := strings.ToLower(q.SQL)
			if strings.HasPrefix(sql, "select ") && strings.Contains(sql, "permissions") && strings.Contains(sql, "order by") {
				loads++
			}
		}
		o.Listeners = []laravel.Listener{laravel.Listen(func(_ context.Context, _ model.Created[acl.Permission]) error {
			events++
			return nil
		})}
	}))
	ctx := client.Context()
	check(t, db.Transaction(ctx, func(tx context.Context) error {
		_, err := acl.CreateResource(tx, "Posts")
		equal(t, loads, 0)
		equal(t, events, 0)
		return err
	}))
	equal(t, events, 5)
	equal(t, loads, 1)
	_, err := acl.CreateResource(ctx, "Posts")
	check(t, err)
	equal(t, events, 5)
	equal(t, loads, 1)
	cached, ok, err := cache.Get[[]acl.Permission](ctx, "permissions.policies")
	check(t, err)
	if !ok || len(cached) != 5 {
		t.Fatalf("resource catalog = %v, hit = %v", cached, ok)
	}
}

func TestCustomUserTableAndCascades(t *testing.T) {
	client := newApp(t, laraveltest.Env(map[string]string{"ACL_USERS_TABLE": "accounts", "DATABASE_URL": "sqlite::memory:"}), laraveltest.OptionFunc(func(_ testing.TB, o *laravel.Options) {
		o.Migrations = []db.Migration{usersTable("accounts")}
	}))
	ctx := client.Context()
	user, err := db.Table("accounts").InsertGetID(ctx, db.Values{"name": "Ada"})
	check(t, err)
	r := acl.Role{Name: "Editor", Slug: "editor"}
	check(t, model.Create(ctx, &r))
	p := acl.Permission{Name: "Edit", Slug: "edit"}
	check(t, model.Create(ctx, &p))
	check(t, db.Table("role_user").Insert(ctx, db.Values{"user_id": user, "role_id": r.ID}))
	check(t, db.Table("permission_user").Insert(ctx, db.Values{"user_id": user, "permission_id": p.ID}))
	check(t, db.Table("permission_role").Insert(ctx, db.Values{"role_id": r.ID, "permission_id": p.ID}))
	_, err = db.Table("accounts").WhereEq("id", user).Delete(ctx)
	check(t, err)
	client.AssertDatabaseEmpty("role_user").AssertDatabaseEmpty("permission_user").AssertDatabaseCount("permission_role", 1)
	check(t, model.Delete(ctx, &r))
	client.AssertDatabaseEmpty("permission_role").AssertDatabaseCount("permissions", 1)
}

func TestDuplicateResourcesAndFailedSyncOnDriver(t *testing.T) {
	c := newApp(t)
	ctx := c.Context()
	want, _, _ := strings.Cut(cmp.Or(os.Getenv("ACL_TEST_DATABASE_URL"), "sqlite:"), ":")
	equal(t, db.From(ctx).Dialect().String(), want)
	u, role, posts := createPostsFixture(t, ctx)
	repeat, err := acl.CreateResource(ctx, "Posts")
	check(t, err)
	equal(t, len(repeat), 0)
	check(t, model.Delete(ctx, &posts[0]))
	one, err := acl.CreateResource(ctx, "Posts", true)
	check(t, err)
	equal(t, len(one), 1)
	equal(t, one[0].System, true)
	check(t, acl.AttachRole(ctx, u, role))
	check(t, acl.GrantPermission(ctx, role, posts[1]))
	bad := []int64{posts[2].ID, 99999999}
	if _, err := acl.SyncPermissions(ctx, role, bad); err == nil {
		t.Fatal("missing permission was accepted")
	}
	c.AssertDatabaseCount("permission_role", 1).AssertDatabaseHas("permission_role", db.Values{"role_id": role.ID, "permission_id": posts[1].ID})
	check(t, model.Delete(ctx, &role))
	c.AssertDatabaseEmpty("role_user").AssertDatabaseEmpty("permission_role")
}
