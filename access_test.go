package acl_test

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"github.com/yajra/laravel-acl-go"
)

type state struct {
	Roles, Direct, Inherited, Combined []string
	Can, Any, Access                   bool
	HasRole                            bool `json:"has_role"`
	UserRows                           int  `json:"user_rows"`
	RoleRows                           int  `json:"role_rows"`
}

type denial struct {
	Status  int
	Type    string
	Body    map[string]any
	Message string
}

type contract struct {
	Role, Permission, Any   denial
	Policy                  []bool
	Resource                []acl.Permission
	Labels                  [][3]string
	Repeat                  int
	CacheCount              int `json:"cache_count"`
	Revoked                 int
	EmptyScopes             []int `json:"empty_scopes"`
	States                  []state
	Guest, Duplicates, Owns []bool
}

func php(t *testing.T) contract {
	t.Helper()
	data, err := os.ReadFile("testdata/php.json")
	if err != nil {
		t.Fatal(err)
	}
	var c contract
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.States) != 8 {
		t.Fatalf("incomplete PHP fixture with %d states", len(c.States))
	}
	return c
}

func equal[T any](t *testing.T, got, want T) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
}

func checkAccess(t *testing.T, a acl.Access, want state) {
	t.Helper()
	equal(t, a.RoleSlugs(), want.Roles)
	equal(t, a.DirectPermissions(), want.Direct)
	equal(t, a.RolePermissions(), want.Inherited)
	equal(t, a.Permissions(), want.Combined)
	equal(t, a.Can("create-posts"), want.Can)
	equal(t, a.CanAtLeast("missing", "create-posts"), want.Any)
	equal(t, a.CanAccess("create-posts"), want.Access)
	equal(t, a.HasRole("missing", "editor"), want.HasRole)
}

func TestPHPAccess(t *testing.T) {
	c := php(t)
	for _, want := range c.States {
		checkAccess(t, acl.NewAccess(want.Roles, want.Direct, want.Inherited), want)
	}
	p := "create-posts"
	guest := acl.GuestAccess(nil)
	withGrant := acl.GuestAccess([]string{p})
	equal(t, []bool{guest.Role("guest"), guest.HasRole("guest"), guest.CanAtLeast(p), withGrant.CanAtLeast(p)}, c.Guest)
	if withGrant.Can(p) || withGrant.HasRole("guest") {
		t.Fatal("guest passed an authenticated check")
	}
	g := acl.Grants{p, p}
	equal(t, []bool{g.Can(p), g.CanAll(p), g.CanAll(), g.CanAtLeast()}, c.Duplicates)
	if g.CanAll(p, "missing") {
		t.Fatal("duplicate grant hid a missing permission")
	}
	equal(t, []bool{acl.Owns("id", 3), acl.Owns("id", "id")}, c.Owns)
}

func TestAccessCopiesInputsAndOutputs(t *testing.T) {
	slugs := []string{"editor"}
	a := acl.NewAccess(slugs, slugs, slugs)
	slugs[0] = "root"
	for _, s := range [][]string{a.RoleSlugs(), a.DirectPermissions(), a.RolePermissions(), a.Permissions()} {
		s[0] = "root"
	}
	if !a.Role("editor") || !a.CanAccess("editor") || a.Can("root") || a.HasRole("root") || a.CanAtLeast("root") {
		t.Fatal("snapshot changed")
	}
	if a.HasRole() || a.CanAtLeast() || a.CanAccess() {
		t.Fatal("empty any-list matched")
	}
	if acl.NewAccess(nil, []string{"PostPolicy@view"}, nil).Can("PostPolicy@view") {
		t.Fatal("policy slug treated as a grant")
	}
}

func TestResourceAbility(t *testing.T) {
	for method, action := range map[string]string{
		"index": "viewAny", "show": "view", "create": "create", "store": "create",
		"edit": "update", "update": "update", "destroy": "delete",
	} {
		got, ok := acl.ResourceAbility("posts", method, nil)
		if !ok || got != "posts."+action {
			t.Fatalf("%s mapped to %q", method, got)
		}
	}
	custom := map[string]string{"index": "list", "publish": "publish", "destroy": ""}
	for _, method := range []string{"index", "publish"} {
		got, ok := acl.ResourceAbility("posts", method, custom)
		if !ok || got != "posts."+custom[method] {
			t.Errorf("bad override for %s", method)
		}
	}
	for _, method := range []string{"destroy", "unknown"} {
		if _, ok := acl.ResourceAbility("posts", method, custom); ok {
			t.Errorf("unexpected ability for %s", method)
		}
	}
}
