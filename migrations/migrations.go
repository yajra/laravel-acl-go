// Package migrations defines the five ACL tables. The application owns users.
package migrations

import (
	"context"

	"go.laravel.com/db"
	"go.laravel.com/schema"
)

// For returns a new migration list referencing id on the given users table.
func For(users string) []db.Migration {
	return []db.Migration{
		{Name: "2026_12_16_100001_create_permissions_table", Run: permissions},
		{Name: "2026_12_16_100002_create_roles_table", Run: roles},
		{Name: "2026_12_16_100003_create_permission_role_table", Run: pivot("permission_role", "permission_id", "permissions", "role_id", "roles")},
		{Name: "2026_12_16_100004_create_role_user_table", Run: pivot("role_user", "role_id", "roles", "user_id", users)},
		{Name: "2026_12_16_100005_create_permission_user_table", Run: pivot("permission_user", "permission_id", "permissions", "user_id", users)},
	}
}

func permissions(ctx context.Context) error {
	return schema.Create(ctx, "permissions", func(t *schema.Blueprint) {
		t.ID()
		t.String("name").Length(50)
		t.String("slug").Unique()
		t.String("resource").Length(20).Default("System")
		t.Boolean("system").Default(false)
		t.Timestamps()
	})
}

func roles(ctx context.Context) error {
	return schema.Create(ctx, "roles", func(t *schema.Blueprint) {
		t.ID()
		t.String("name")
		t.String("slug").Unique()
		t.Text("description").Nullable()
		t.Boolean("system").Default(false)
		t.Timestamps()
	})
}

func pivot(table, left, leftTable, right, rightTable string) func(context.Context) error {
	return func(ctx context.Context) error {
		return schema.Create(ctx, table, func(t *schema.Blueprint) {
			t.ID()
			t.ForeignID(left).References(leftTable).CascadeOnDelete()
			t.ForeignID(right).References(rightTable).CascadeOnDelete()
			t.Timestamps()
			// Both directions are queried. Repeated grants are valid pivot rows.
			t.Index(left, right)
			t.Index(right, left)
		})
	}
}
