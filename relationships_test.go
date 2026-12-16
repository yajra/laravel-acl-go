package acl_test

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/yajra/laravel-acl-go"
	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
)

type roleSlug string
type permissionSlug string

const editorRole roleSlug = "editor"
const createPosts permissionSlug = "create-posts"

func addUser(t testing.TB, ctx context.Context, name string) acl.UserLinks {
	t.Helper()
	id, err := db.Table("users").InsertGetID(ctx, db.Values{"name": name})
	check(t, err)
	return acl.User(id)
}

func addRole(t testing.TB, ctx context.Context, name string) acl.Role {
	t.Helper()
	role := acl.Role{Name: name, Slug: name}
	check(t, model.Create(ctx, &role))
	return role
}

func createPostsFixture(t testing.TB, ctx context.Context) (acl.UserLinks, acl.Role, []acl.Permission) {
	t.Helper()
	posts, err := acl.CreateResource(ctx, "Posts")
	check(t, err)
	return addUser(t, ctx, "Ada"), addRole(t, ctx, "editor"), posts
}

func TestPHPDatabaseTransitions(t *testing.T) {
	replay(t, newApp(t))
}

func replay(t *testing.T, client *laraveltest.Client) {
	t.Helper()
	ctx := client.Context()
	c := php(t)
	_, err := acl.CreateResource(ctx, "article", true)
	check(t, err)
	user, role, posts := createPostsFixture(t, ctx)
	check(t, acl.AttachRole(ctx, user, role))
	actor := client.ActingAs(signedIn(user.ID)).Context()
	observe := func(i int) {
		t.Helper()
		want := c.States[i]
		a, err := acl.AccessFor(ctx, user.ID)
		check(t, err)
		checkAccess(t, a, want)
		allowed, err := acl.From(actor).Can(actor, "create-posts")
		check(t, err)
		equal(t, allowed, want.Can)
		userRows, err := db.Table("permission_user").WhereEq("user_id", user.ID).Count(ctx)
		check(t, err)
		roleRows, err := db.Table("permission_role").WhereEq("role_id", role.ID).Count(ctx)
		check(t, err)
		equal(t, userRows, want.UserRows)
		equal(t, roleRows, want.RoleRows)
	}
	check(t, acl.GrantPermissionBySlug(ctx, user, "missing"))
	observe(0)
	check(t, acl.GrantPermission(ctx, user, createPosts))
	observe(1)
	check(t, acl.GrantPermission(ctx, role, posts[2]))
	observe(2)
	n, err := acl.RevokePermission(ctx, user, posts[2].ID)
	check(t, err)
	equal(t, n, int64(1))
	observe(3)
	_, err = acl.RevokePermission(ctx, role, createPosts)
	check(t, err)
	observe(4)
	check(t, acl.GrantPermission(ctx, user, "create-posts"))
	check(t, acl.GrantPermission(ctx, user, posts[2]))
	observe(5)
	n, err = acl.RevokePermission(ctx, user, "create-posts")
	check(t, err)
	equal(t, int(n), c.Revoked)
	check(t, acl.GrantPermission(ctx, role, posts[2].ID))
	check(t, acl.GrantPermission(ctx, role, posts[2].ID))
	observe(6)
	g, err := acl.PermissionSlugs(ctx, role)
	check(t, err)
	equal(t, []bool{g.Can("create-posts"), g.CanAll("create-posts"), g.CanAll(), g.CanAtLeast()}, c.Duplicates)
	n, err = acl.RevokeAllPermissions(ctx, role)
	check(t, err)
	equal(t, n, int64(2))
	check(t, acl.GrantPermissionByResource(ctx, role, "Posts", "unknown", "Posts"))
	check(t, acl.GrantPermissionBySlug(ctx, user, "update-posts", "view-article"))
	observe(7)
	client.AssertNothingReported()
}

func TestSnapshotReadsOrderedPivotsInOneStatement(t *testing.T) {
	var queries []string
	client := newApp(t, laraveltest.OptionFunc(func(_ testing.TB, o *laravel.Options) {
		o.QueryListener = func(_ context.Context, q db.ExecutedQuery) { queries = append(queries, q.SQL) }
	}))
	ctx := client.Context()
	user, editor, posts := createPostsFixture(t, ctx)
	empty := addRole(t, ctx, "empty")
	for _, r := range []acl.Role{empty, editor, editor} {
		check(t, acl.AttachRole(ctx, user, r))
	}
	for _, p := range []acl.Permission{posts[2], posts[0]} {
		check(t, acl.GrantPermission(ctx, editor, p))
	}
	for _, p := range []acl.Permission{posts[4], posts[2], posts[2]} {
		check(t, acl.GrantPermission(ctx, user, p))
	}
	queries = nil
	a, err := acl.AccessFor(ctx, user.ID)
	check(t, err)
	equal(t, a.RoleSlugs(), []string{"empty", "editor", "editor"})
	equal(t, a.RolePermissions(), []string{"create-posts", "viewAny-posts", "create-posts", "viewAny-posts"})
	equal(t, a.DirectPermissions(), []string{"delete-posts", "create-posts", "create-posts"})
	equal(t, a.Permissions(), []string{"delete-posts", "create-posts", "viewAny-posts"})
	if len(queries) != 1 {
		t.Fatalf("snapshot used %d statements: %v", len(queries), queries)
	}
}

func TestStrictLookupsAndBulkOperations(t *testing.T) {
	client := newApp(t)
	ctx := client.Context()
	u, role, posts := createPostsFixture(t, ctx)
	missing := func(err error) {
		t.Helper()
		if !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("missing slug: %v", err)
		}
	}
	missing(acl.AttachRole(ctx, u, "missing"))
	missing(acl.GrantPermission(ctx, role, "missing"))
	_, err := acl.RevokePermission(ctx, u, "missing")
	missing(err)
	_, err = acl.RevokeRole(ctx, u, "missing")
	missing(err)
	check(t, acl.AttachRole(ctx, u, editorRole))
	check(t, acl.AttachRole(ctx, u, role.ID))
	n, err := acl.RevokeRoleBySlug(ctx, u)
	check(t, err)
	equal(t, n, int64(0))
	n, err = acl.RevokeRoleBySlug(ctx, u, "missing", "editor")
	check(t, err)
	equal(t, n, int64(2))
	check(t, acl.GrantPermissionByResource(ctx, u, "Posts"))
	n, err = acl.RevokePermissionBySlug(ctx, u, "view-posts", "unknown")
	check(t, err)
	equal(t, n, int64(1))
	n, err = acl.RevokePermission(ctx, u, posts[2])
	check(t, err)
	equal(t, n, int64(1))
	n, err = acl.RevokePermissionByResource(ctx, u, "Posts")
	check(t, err)
	equal(t, n, int64(3))
	client.AssertDatabaseEmpty("permission_user").AssertDatabaseEmpty("role_user")
}

func TestInverseAndTimestamps(t *testing.T) {
	client := newApp(t).FreezeSecond()
	ctx := client.Context()
	u, r, posts := createPostsFixture(t, ctx)
	check(t, acl.AttachRole(ctx, u, r))
	check(t, acl.AttachRole(ctx, posts[2], editorRole))
	roles, err := acl.RoleSlugs(ctx, posts[2])
	check(t, err)
	equal(t, roles, []string{"editor"})
	a, err := acl.AccessFor(ctx, u.ID)
	check(t, err)
	equal(t, a.Can("create-posts"), true)
	current, err := model.Query[acl.Role]().With("permissions").Find(ctx, r.ID)
	check(t, err)
	equal(t, len(current.Permissions), 1)
	link := current.Permissions[0]
	equal(t, link.Slug, "create-posts")
	if link.Pivot.CreatedAt == nil || link.Pivot.UpdatedAt == nil || !link.Pivot.CreatedAt.Equal(client.Now()) {
		t.Fatalf("missing pivot timestamps: %+v", link.Pivot)
	}
	p, err := model.Query[acl.Permission]().With("roles").Find(ctx, posts[2].ID)
	check(t, err)
	equal(t, p.Roles[0].Slug, "editor")
	past := client.Now().Add(-time.Hour)
	check(t, acl.GrantPermission(ctx, u, "view-posts", db.Values{"created_at": past}))
	client.AssertDatabaseHas("permission_user", db.Values{"user_id": u.ID, "permission_id": posts[1].ID, "created_at": past})
	n, err := acl.RevokeRole(ctx, posts[2], editorRole)
	check(t, err)
	equal(t, n, int64(1))
	client.AssertDatabaseEmpty("permission_role")
}

func TestSyncIsAtomic(t *testing.T) {
	client := committedApp(t)
	ctx := client.Context()
	u, r, posts := createPostsFixture(t, ctx)
	second := addRole(t, ctx, "writer")
	check(t, acl.AttachRole(ctx, u, r))
	changes, err := acl.SyncRoles(ctx, u, []acl.Role{second, second}, false)
	check(t, err)
	equal(t, changes, model.Changes[int64]{Attached: []int64{second.ID}, Detached: []int64{}, Updated: []int64{}})
	changes, err = acl.SyncRoles(ctx, u, []string{"writer", "editor", "writer"}, false)
	check(t, err)
	equal(t, changes, model.Changes[int64]{Attached: []int64{}, Detached: []int64{}, Updated: []int64{}})
	client.AssertDatabaseCount("role_user", 2)
	_, err = acl.SyncRoles(ctx, u, []int64{999999})
	if err == nil {
		t.Fatal("missing role accepted")
	}
	client.AssertDatabaseCount("role_user", 2)
	changes, err = acl.SyncRoles(ctx, u, []roleSlug{editorRole})
	check(t, err)
	equal(t, changes.Detached, []int64{second.ID})
	changes, err = acl.SyncRoles(ctx, posts[0], []int{int(r.ID)})
	check(t, err)
	equal(t, changes.Attached, []int64{r.ID})
	changes, err = acl.SyncPermissions(ctx, r, []acl.Permission{posts[1], posts[2], posts[1]})
	check(t, err)
	equal(t, changes.Attached, []int64{posts[1].ID, posts[2].ID})
	equal(t, changes.Detached, []int64{posts[0].ID})
	_, err = acl.SyncPermissions(ctx, r, []int64{posts[0].ID, 999999})
	if err == nil {
		t.Fatal("missing permission accepted")
	}
	grants, err := acl.PermissionSlugs(ctx, r)
	check(t, err)
	equal(t, grants, acl.Grants{"view-posts", "create-posts"})
	changes, err = acl.SyncPermissions(ctx, u, []string{"view-posts", "view-posts"})
	check(t, err)
	equal(t, changes.Attached, []int64{posts[1].ID})
	changes, err = acl.SyncPermissions(ctx, u, []string{"create-posts", "create-posts"}, false)
	check(t, err)
	equal(t, changes.Attached, []int64{posts[2].ID})
	_, err = acl.SyncPermissions(ctx, u, []int64{posts[0].ID, 999999}, false)
	if err == nil {
		t.Fatal("missing permission accepted during additive sync")
	}
	changes, err = acl.SyncPermissions(ctx, u, []int64{}, false)
	check(t, err)
	equal(t, len(changes.Detached), 0)
	client.AssertDatabaseCount("permission_user", 2)
	_, err = acl.SyncPermissions(ctx, u, []int64{})
	check(t, err)
	client.AssertDatabaseEmpty("permission_user")
	_, err = acl.RevokeAllRoles(ctx, u)
	check(t, err)
	client.AssertDatabaseEmpty("role_user")
}

type account struct {
	ID   int64
	Name string
}

func (account) TableName() string { return "users" }

func TestHavingRolesScopes(t *testing.T) {
	ctx := newApp(t).Context()
	ada, r, posts := createPostsFixture(t, ctx)
	grace := addUser(t, ctx, "Grace")
	lin := addUser(t, ctx, "Lin")
	writer := addRole(t, ctx, "writer")
	support := addRole(t, ctx, "support")
	check(t, acl.AttachRole(ctx, ada, r.ID))
	check(t, acl.AttachRole(ctx, ada, support))
	check(t, acl.AttachRole(ctx, grace, writer))
	check(t, acl.GrantPermission(ctx, lin, posts[0]))
	q := db.Table("users").OrderBy("id")
	ids := func(q *db.Query) []int64 {
		t.Helper()
		got, err := q.Pluck[int64](ctx, "id")
		check(t, err)
		return got
	}
	equal(t, ids(acl.HavingRoles(q, editorRole, writer.ID, support, "missing")), []int64{ada.ID, grace.ID})
	equal(t, ids(acl.HavingRoles(q.WhereEq("name", "Grace"), "editor", writer.ID)), []int64{grace.ID})
	equal(t, ids(acl.HavingRolesBySlugs(q, "support", "editor")), []int64{ada.ID})
	equal(t, ids(acl.UsersWithRole(q, writer)), []int64{grace.ID})
	equal(t, ids(acl.UsersWithPermission(q, posts[0])), []int64{lin.ID})
	equal(t, ids(acl.HavingRoles(q, "missing")), []int64{})
	equal(t, ids(acl.HavingRoles(q, posts[0])), []int64{})
	equal(t, []int{len(ids(acl.HavingRoles(q))), len(ids(acl.HavingRolesBySlugs(q)))}, php(t).EmptyScopes)
	found, err := acl.HavingRoles(model.Query[account]().WhereNe("id", grace.ID), writer, editorRole).Get(ctx)
	check(t, err)
	equal(t, found, []account{{ada.ID, "Ada"}})
}

func TestCombinedAndGuestPermissions(t *testing.T) {
	ctx := newApp(t).Context()
	u, manager, posts := createPostsFixture(t, ctx)
	support := addRole(t, ctx, "support")
	_, err := acl.CreateResource(ctx, "Users")
	check(t, err)
	for _, role := range []acl.Role{manager, support} {
		check(t, acl.GrantPermissionByResource(ctx, role, "Users"))
	}
	check(t, acl.AttachRole(ctx, u, manager))
	count := func() int {
		a, err := acl.AccessFor(ctx, u.ID)
		check(t, err)
		return len(a.Permissions())
	}
	equal(t, count(), 5)
	check(t, acl.GrantPermissionByResource(ctx, u, "Posts"))
	equal(t, count(), 10)
	check(t, acl.AttachRole(ctx, u, support))
	equal(t, count(), 10)
	a, err := acl.AccessFor(ctx, u.ID)
	check(t, err)
	if len(a.RolePermissions()) != 10 || !slices.Equal(a.Permissions()[:5], a.DirectPermissions()) {
		t.Fatal("permission order or deduplication")
	}
	before, err := acl.Guest(ctx)
	check(t, err)
	guest := addRole(t, ctx, "guest")
	check(t, acl.GrantPermission(ctx, guest, posts[2]))
	after, err := acl.Guest(ctx)
	check(t, err)
	equal(t, []bool{before.Role("guest"), before.HasRole("guest"), before.CanAtLeast("create-posts"), after.CanAtLeast("create-posts")}, php(t).Guest)
}

func TestWritesJoinCallerTransaction(t *testing.T) {
	client := committedApp(t)
	ctx := client.Context()
	u, r, posts := createPostsFixture(t, ctx)
	rollback := errors.New("rollback")
	err := db.Transaction(ctx, func(tx context.Context) error {
		if err := acl.AttachRole(tx, u, r); err != nil {
			return err
		}
		if _, err := acl.SyncPermissions(tx, r, posts); err != nil {
			return err
		}
		if err := acl.GrantPermissionBySlug(tx, u, "view-posts"); err != nil {
			return err
		}
		a, err := acl.AccessFor(tx, u.ID)
		if err != nil {
			return err
		}
		equal(t, a.Can("create-posts"), true)
		return rollback
	})
	if !errors.Is(err, rollback) {
		t.Fatal(err)
	}
	client.AssertDatabaseEmpty("permission_user").AssertDatabaseEmpty("role_user").AssertDatabaseEmpty("permission_role")
}
