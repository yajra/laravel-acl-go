package acl_test

import (
	"os"
	"testing"

	"github.com/yajra/laravel-acl-go"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
)

// Exercise the PHP migrations and Eloquent rows as they stood after the last
// fixture transition. Nothing in this test runs a Go migration.
func TestExistingPHPDatabase(t *testing.T) {
	schema, err := os.ReadFile("testdata/laravel.sql")
	check(t, err)
	o := options()
	o.Migrations = nil
	c := laraveltest.New(t, o, laraveltest.Env(map[string]string{
		"DATABASE_URL": "sqlite::memory:", "ACL_MIGRATIONS": "false", "CACHE_STORE": "memory",
	}), laraveltest.OptionFunc(guardedRoutes))
	ctx := c.Context()
	_, err = db.Unprepared(ctx, string(schema))
	check(t, err)
	id, err := db.Table("users").WhereEq("email", "editor@example.com").Value[int64](ctx, "id")
	check(t, err)
	user := acl.User(id)
	check(t, model.Load(ctx, &user, "roles", "permissions"))
	equal(t, len(user.Roles), 1)
	equal(t, user.Roles[0].Slug, "editor")
	equal(t, len(user.Permissions), 2)
	if user.Roles[0].Pivot.CreatedAt == nil || user.Permissions[0].Pivot.UpdatedAt == nil {
		t.Fatal("missing PHP pivot timestamps")
	}
	editor := c.ActingAs(signedIn(id))
	actor := editor.Context()
	current, err := acl.From(actor).Current(actor)
	check(t, err)
	checkAccess(t, current, php(t).States[7])
	editor.Get("/role").AssertOK()
	editor.Get("/permission").AssertOK()
	editor.Get("/any").AssertOK()

	// Revoke the inherited path, then grant the same ability directly.
	role, err := acl.FindRoleBySlug(ctx, "editor")
	check(t, err)
	if !role.System || role.CreatedAt == nil || role.Description == nil || *role.Description != "editor role." {
		t.Fatalf("incomplete role from PHP: %+v", role)
	}
	n, err := acl.RevokePermission(ctx, role, "create-posts")
	check(t, err)
	equal(t, n, int64(1))
	editor.Get("/permission").AssertStatus(401)
	editor.Get("/any").AssertStatus(403)
	check(t, acl.GrantPermission(ctx, user, "create-posts"))
	editor.Get("/permission").AssertOK()
	editor.Get("/any").AssertStatus(403)
	ps, err := acl.CreateResource(ctx, "Posts")
	check(t, err)
	equal(t, len(ps), 0)
	ps, err = acl.CreateResource(ctx, "Invoices")
	check(t, err)
	equal(t, len(ps), 5)
	check(t, acl.GrantPermissionByResource(ctx, role, "Invoices"))
	ok, err := acl.From(actor).Can(actor, "create-invoices")
	check(t, err)
	equal(t, ok, true)
	c.AssertNothingReported()
}
