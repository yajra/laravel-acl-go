// Package bootstrap builds the example with its own users, sessions and SQLite database.
package bootstrap

import (
	"context"
	"embed"
	"io/fs"

	"github.com/yajra/laravel-acl-go"
	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
)

//go:embed views
var templates embed.FS

func New(url string) (*laravel.App, error) {
	views, err := fs.Sub(templates, "views")
	if err != nil {
		return nil, err
	}
	options := laravel.Options{
		Env: config.NewEnv(map[string]string{
			"APP_ENV": "local", "APP_DEBUG": "false", "APP_URL": url,
			"APP_KEY": crypt.GenerateKey(crypt.AES256CBC), "LOG_CHANNEL": "stderr",
			"SESSION_DRIVER": "memory", "CACHE_STORE": "memory", "DATABASE_URL": "sqlite::memory:",
		}),
		Packages:   []laravel.Package{acl.New()},
		Drivers:    []db.Driver{sqlite.Driver},
		Migrations: []db.Migration{{Name: "0001_01_01_000000_create_users_table", Run: createUsersTable}},
		Views:      views,
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Append(auth.Session[User]{})
		},
		Routes: laravel.Routes{Web: routes, Bare: assets},
	}
	migrations, err := laravel.Migrations(options)
	if err != nil {
		return nil, err
	}
	app, err := laravel.New(options)
	if err != nil {
		return nil, err
	}
	ctx := app.Context(context.Background())
	migrator := db.Migrator{DB: db.From(ctx), Migrations: migrations}
	if _, err = migrator.Migrate(ctx); err == nil {
		err = db.Transaction(ctx, seed)
	}
	if err != nil {
		app.Close()
		return nil, err
	}
	return app, nil
}
