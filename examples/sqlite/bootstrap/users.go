package bootstrap

import (
	"context"
	"strconv"
	"time"

	"github.com/yajra/laravel-acl-go"
	"go.laravel.com/hash"
	"go.laravel.com/model"
	"go.laravel.com/schema"
	"go.laravel.com/str"
)

type User struct {
	ID            int64
	Name          string
	Email         string
	Password      string  `json:"-"`
	RememberToken *string `json:"-"`
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

func (u User) AuthIdentifier() string { return strconv.FormatInt(u.ID, 10) }
func (u User) AuthPassword() string   { return u.Password }
func (u User) AuthRememberToken() string {
	if u.RememberToken == nil {
		return ""
	}
	return *u.RememberToken
}

func createUsersTable(ctx context.Context) error {
	return schema.Create(ctx, "users", func(t *schema.Blueprint) {
		t.ID()
		t.String("name")
		t.String("email").Unique()
		t.String("password")
		t.RememberToken()
		t.Timestamps()
	})
}

func seed(ctx context.Context) error {
	contributor := User{Name: "Contributor", Email: "contributor@example.test"}
	editor := User{Name: "Editor", Email: "editor@example.test"}
	for _, user := range []*User{&contributor, &editor} {
		password, err := hash.Make(ctx, str.Random(32))
		if err != nil {
			return err
		}
		user.Password = password
		if err := model.Create(ctx, user); err != nil {
			return err
		}
	}

	if _, err := acl.CreateResource(ctx, "Posts"); err != nil {
		return err
	}
	if err := acl.GrantPermission(ctx, acl.User(contributor.ID), "create-posts"); err != nil {
		return err
	}

	role := acl.Role{Name: "Editor", Slug: "editor"}
	if err := model.Create(ctx, &role); err != nil {
		return err
	}
	if err := acl.GrantPermissionBySlug(ctx, role, "create-posts", "update-posts"); err != nil {
		return err
	}
	return acl.AttachRole(ctx, acl.User(editor.ID), role)
}
