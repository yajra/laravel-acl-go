package acl_test

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/yajra/laravel-acl-go"
	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/cache"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

type identity struct{ id string }

func (u identity) AuthIdentifier() string  { return u.id }
func (identity) AuthPassword() string      { return "" }
func (identity) AuthRememberToken() string { return "" }
func signedIn(id int64) *identity          { return &identity{strconv.FormatInt(id, 10)} }

const page = `{{if aclRole "guest"}}guest{{end}}{{if aclRole .Roles}}group{{end}}{{if aclRole "editor"}}editor{{end}}{{if aclCanAtLeast .Permissions}}inherited{{end}}{{if aclCan "create-posts"}}allow{{end}}{{.Value}}`

func guardedRoutes(_ testing.TB, o *laravel.Options) {
	o.Views = fstest.MapFS{"access.html": {Data: []byte(page)}}
	o.Routes.Web = func(router *routing.Router, _ *config.Config) {
		pass := func(*web.Request) *web.Response { return web.Text("Pass") }
		router.Get("/role", pass).Middleware(acl.RequireRole("manager|editor"))
		router.Get("/comma", pass).Middleware(acl.RequireRole("manager,editor"))
		router.Get("/space", pass).Middleware(acl.RequireRole("manager, editor"))
		router.Get("/many", pass).Middleware(acl.RequireRole("manager", "editor"))
		router.Get("/permission", pass).Middleware(acl.RequirePermission("create-posts"))
		router.Get("/any", pass).Middleware(acl.RequireAnyPermission("missing,create-posts"))
		router.Get("/any-pipe", pass).Middleware(acl.RequireAnyPermission("missing|create-posts"))
		router.Get("/empty", pass).Middleware(acl.RequireAnyPermission())
		router.Get("/native", func(r *web.Request) *web.Response {
			if err := auth.Authorize(r, acl.Ability[identity]("create-posts")); err != nil {
				return web.Fail(err)
			}
			return pass(r)
		})
		router.Get("/view", func(r *web.Request) *web.Response {
			return web.View("access", map[string]any{
				"Roles": []string{"guest", "editor"}, "Permissions": []string{"missing", "create-posts"}, "Value": "<Ada>",
			})
		})
		custom := map[string]string{"show": "read"}
		protected := router.Middleware(acl.RequireResource("posts", custom))
		protected.Resource("posts", routing.Resource{Index: pass, Show: pass})
		protected.Get("/unknown", pass).Name("posts.unknown")
		custom["show"] = "viewAny"
	}
}

func TestMiddlewareAndViews(t *testing.T) {
	c := newApp(t, laraveltest.OptionFunc(guardedRoutes))
	ctx := c.Context()
	u, r, ps := createPostsFixture(t, ctx)
	want := php(t)
	ajax := c.WithHeader("X-Requested-With", "XMLHttpRequest")
	for route, d := range map[string]denial{"/role": want.Role, "/permission": want.Permission} {
		ajax.Get(route).AssertStatus(d.Status).AssertHeader("Content-Type", d.Type).AssertExactJSON(d.Body)
		c.Get(route).AssertStatus(d.Status)
		c.GetJSON(route).AssertStatus(d.Status).AssertJSONPath("message", "You are not authorized to access this resource.")
	}
	ajax.Get("/any").AssertStatus(want.Any.Status).AssertJSONPath("message", want.Any.Message)
	c.Get("/view").AssertOK().AssertSee("guest").AssertDontSee("group").AssertDontSee("inherited").AssertDontSeeHTML("<Ada>").AssertSeeHTML("&lt;Ada&gt;")
	guest := addRole(t, ctx, "guest")
	check(t, acl.GrantPermission(ctx, guest, ps[2]))
	c.Get("/view").AssertOK().AssertSee("guest").AssertSee("inherited").AssertDontSee("allow")
	c.Get("/any").AssertStatus(403)
	editor := c.ActingAs(signedIn(u.ID))
	editor.Get("/role").AssertStatus(401)
	editor.Get("/permission").AssertStatus(401)
	editor.Get("/native").AssertStatus(403)
	check(t, acl.AttachRole(ctx, u, editorRole))
	for _, route := range []string{"/role", "/comma", "/many"} {
		editor.Get(route).AssertOK().AssertSee("Pass")
	}
	editor.Get("/space").AssertStatus(401)
	check(t, acl.GrantPermission(ctx, u, ps[2]))
	editor.Get("/permission").AssertOK()
	editor.Get("/native").AssertOK()
	editor.Get("/any").AssertStatus(403)
	editor.Get("/view").AssertOK().AssertSee("group").AssertSee("editor").AssertSee("allow").AssertDontSee("guest").AssertDontSee("inherited")
	check(t, acl.GrantPermission(ctx, r, ps[2]))
	editor.Get("/any").AssertOK()
	editor.Get("/any-pipe").AssertStatus(403)
	editor.Get("/empty").AssertStatus(403)
	editor.Get("/view").AssertOK().AssertSee("inherited")
	_, err := acl.RevokeAllPermissions(ctx, u)
	check(t, err)
	editor.Get("/permission").AssertOK()
	_, err = acl.RevokeAllPermissions(ctx, r)
	check(t, err)
	editor.Get("/permission").AssertStatus(401)
	editor.Get("/any").AssertStatus(403)
	c.AssertNothingReported()
}

func TestResourceMiddleware(t *testing.T) {
	c := newApp(t, laraveltest.OptionFunc(guardedRoutes))
	ctx := c.Context()
	u, _, _ := createPostsFixture(t, ctx)
	check(t, acl.GrantPermissionByResource(ctx, u, "Posts"))
	editor := c.ActingAs(signedIn(u.ID))
	editor.Get("/posts").AssertStatus(403)
	for _, slug := range []string{"posts.viewAny", "posts.read"} {
		p := acl.Permission{Name: slug, Slug: slug}
		check(t, model.Create(ctx, &p))
		check(t, acl.GrantPermission(ctx, u, p))
		editor.Get("/posts").AssertOK()
		if slug == "posts.viewAny" {
			editor.Get("/posts/1").AssertStatus(403)
		}
	}
	editor.Get("/posts/1").AssertOK()
	editor.Get("/unknown").AssertStatus(403)
	c.Get("/posts").AssertStatus(403)
}

func TestGateAndExplicitSubject(t *testing.T) {
	c := committedApp(t)
	ctx := c.Context()
	u, r, ps := createPostsFixture(t, ctx)
	s := acl.From(ctx)
	other := addUser(t, ctx, "Grace")
	actor := c.ActingAs(signedIn(u.ID)).Context()
	check(t, acl.GrantPermission(ctx, u, ps[2]))
	ability := acl.Ability[identity]("create-posts")
	ok, err := auth.Can(actor, ability)
	check(t, err)
	equal(t, ok, true)
	ok, err = s.Any(actor, "missing", "create-posts")
	check(t, err)
	equal(t, ok, true)
	for _, user := range []*identity{nil, signedIn(other.ID), {id: "0" + strconv.FormatInt(u.ID, 10)}, {id: "invalid"}} {
		ok, err := auth.Allows(actor, user, ability)
		check(t, err)
		equal(t, ok, false)
	}
	check(t, acl.AttachRole(ctx, u, r))
	check(t, acl.GrantPermission(ctx, r, ps[2]))
	_, err = acl.RevokePermission(ctx, u, ps[2])
	check(t, err)
	ok, err = s.Can(actor, "create-posts")
	check(t, err)
	equal(t, ok, true)
	_, err = acl.RevokeRole(ctx, u, r)
	check(t, err)
	ok, err = s.Can(actor, "create-posts")
	check(t, err)
	equal(t, ok, false)
	canceled, cancel := context.WithCancel(actor)
	cancel()
	if ok, err = s.Can(canceled, "create-posts"); ok || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled decision %v, %v", ok, err)
	}
}

func TestRoleOnlyGate(t *testing.T) {
	client := newApp(t, laraveltest.Env(map[string]string{"ACL_ROLE_ONLY": "true"}))
	u, r, ps := createPostsFixture(t, client.Context())
	ctx := client.ActingAs(signedIn(u.ID)).Context()
	check(t, acl.GrantPermission(ctx, u, ps[2]))
	s := acl.From(ctx)
	ok, err := s.Can(ctx, "create-posts")
	check(t, err)
	equal(t, ok, false)
	a, err := s.Current(ctx)
	check(t, err)
	equal(t, a.Can("create-posts"), false)
	check(t, acl.AttachRole(ctx, u, r))
	check(t, acl.GrantPermission(ctx, r, ps[2]))
	ok, err = s.Can(ctx, "create-posts")
	check(t, err)
	equal(t, ok, true)
}

func TestAnyReadsOneCatalogAndChecksLiveGrants(t *testing.T) {
	var queries int
	client := newApp(t, laraveltest.Env(map[string]string{"ACL_CACHE_ENABLED": "false"}), laraveltest.OptionFunc(func(_ testing.TB, o *laravel.Options) {
		o.QueryListener = func(_ context.Context, _ db.ExecutedQuery) { queries++ }
	}))
	ctx := client.Context()
	ada, _, posts := createPostsFixture(t, ctx)
	check(t, acl.GrantPermission(ctx, ada, posts[2]))
	actor := auth.WithUser(ctx, signedIn(ada.ID))
	s := acl.From(ctx)
	queries = 0
	ok, err := s.Any(ctx, "create-posts")
	check(t, err)
	equal(t, ok, false)
	ok, err = s.Any(actor)
	check(t, err)
	equal(t, ok, false)
	equal(t, queries, 0)
	ok, err = s.Any(actor, "", "not-defined", "create-posts", "update-posts")
	check(t, err)
	equal(t, ok, true)
	equal(t, queries, 2) // one catalog, one grant query
	_, err = acl.RevokePermission(ctx, ada, posts[2])
	check(t, err)
	ok, err = s.Any(actor, "create-posts", "update-posts")
	check(t, err)
	equal(t, ok, false)
}

func TestConcurrentSubjectsAndRevocation(t *testing.T) {
	client := committedApp(t)
	ctx := client.Context()
	ada, role, posts := createPostsFixture(t, ctx)
	grace := addUser(t, ctx, "Grace")
	check(t, acl.AttachRole(ctx, ada, role))
	check(t, acl.GrantPermission(ctx, role, posts[2]))
	check(t, acl.GrantPermission(ctx, grace, posts[1]))
	s := acl.From(ctx)
	check(t, cache.Forget(ctx, "permissions.policies"))
	verify := func(revoked bool) {
		var group sync.WaitGroup
		for n := range 16 {
			group.Go(func() {
				user := ada
				if n%2 != 0 {
					user = grace
				}
				actor := auth.WithUser(ctx, signedIn(user.ID))
				rows, err := s.Catalog(actor)
				if err != nil || len(rows) != len(posts) || rows[2].Slug != "create-posts" {
					t.Errorf("catalog for %d: %v, %v", user.ID, rows, err)
					return
				}
				rows[2].Slug = "changed"
				for ability, want := range map[string]bool{
					"create-posts": user.ID == ada.ID && !revoked,
					"view-posts":   user.ID == grace.ID,
				} {
					got, err := s.Can(actor, ability)
					if err != nil || got != want {
						t.Errorf("user %d, %s: %t, %v, want %t", user.ID, ability, got, err, want)
					}
				}
			})
		}
		group.Wait()
	}
	verify(false)
	_, err := acl.RevokeRole(ctx, ada, role)
	check(t, err)
	verify(true)
}

func TestPolicyHandlers(t *testing.T) {
	const slug = `Yajra\Acl\Tests\PostPolicy@edit`
	sentinel := errors.New("cannot load post")
	handlers := map[string]acl.Policy{
		slug: func(ctx context.Context, id int64, args ...any) (bool, error) {
			if len(args) == 0 {
				return true, sentinel
			}
			return id == args[0], ctx.Err()
		},
	}
	client := committedApp(t, laraveltest.OptionFunc(func(_ testing.TB, o *laravel.Options) {
		o.Packages = []laravel.Package{acl.New(func(cfg *acl.Config) { cfg.Policies = handlers })}
	}))
	delete(handlers, slug)
	u := addUser(t, client.Context(), "Ada")
	ctx := client.ActingAs(signedIn(u.ID)).Context()
	p := acl.Permission{Name: "posts.edit", Slug: slug}
	check(t, model.Create(ctx, &p))
	s := acl.From(ctx)
	a, err := s.Can(ctx, p.Name, u.ID)
	check(t, err)
	b, err := s.Can(ctx, p.Name, u.ID+1)
	check(t, err)
	d, err := s.Can(ctx, slug)
	check(t, err)
	equal(t, []bool{a, b, d}, php(t).Policy)
	if ok, err := s.Can(ctx, p.Name); ok || !errors.Is(err, sentinel) {
		t.Fatalf("policy error %v %v", ok, err)
	}
	check(t, auth.Authorize(ctx, acl.Ability[identity](p.Name, u.ID)))
	ok, err := s.Can(client.Context(), p.Name, u.ID)
	check(t, err)
	equal(t, ok, false)
	missing := acl.Permission{Name: "approve", Slug: "Other@approve"}
	check(t, model.Create(ctx, &missing))
	check(t, acl.GrantPermission(ctx, u, missing))
	for _, name := range []string{missing.Name, missing.Slug} {
		ok, err = s.Can(ctx, name)
		check(t, err)
		equal(t, ok, false)
	}
	// Bulk SQL bypasses model listeners. A stale policy must not run.
	_, err = db.Table("permissions").WhereEq("id", p.ID).Delete(ctx)
	check(t, err)
	ok, err = s.Can(ctx, p.Name, u.ID)
	check(t, err)
	equal(t, ok, false)
	check(t, s.RefreshCatalog(ctx))
	rows, err := s.Catalog(ctx)
	check(t, err)
	equal(t, len(rows), 1)
}

func TestInvalidPolicy(t *testing.T) {
	o := options()
	o.Config = laraveltest.Config()
	o.Env = config.NewEnv(nil)
	o.Packages = []laravel.Package{acl.New(func(cfg *acl.Config) { cfg.Policies["invalid"] = nil })}
	_, err := laravel.New(o)
	if err == nil || !strings.Contains(err.Error(), "invalid policy") {
		t.Fatalf("startup error %v", err)
	}
}
