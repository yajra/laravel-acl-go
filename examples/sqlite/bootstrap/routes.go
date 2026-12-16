package bootstrap

import (
	_ "embed"

	"github.com/yajra/laravel-acl-go"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

func routes(router *routing.Router, _ *config.Config) {
	router.Get("/", func(r *web.Request) *web.Response {
		name := "Guest"
		if user := auth.User[User](r); user != nil {
			name = user.Name
		}
		return web.View("index", map[string]any{"Profile": name}).WithHeader("Cache-Control", "no-store")
	})
	// These local-only sign-ins are deliberately limited to the two fixtures.
	router.Post("/sessions/contributor", signIn("contributor@example.test"))
	router.Post("/sessions/editor", signIn("editor@example.test"))
	router.Post("/sessions/guest", func(r *web.Request) *web.Response {
		if err := auth.Logout(r); err != nil {
			return web.Fail(err)
		}
		return web.Redirect("/")
	})

	router.Get("/checks/role", allowed).Middleware(acl.RequireRole("editor"))
	router.Get("/checks/permission", allowed).Middleware(acl.RequirePermission("create-posts"))
	router.Get("/checks/any", allowed).Middleware(acl.RequireAnyPermission("create-posts,update-posts"))
	router.Get("/checks/authorize", func(r *web.Request) *web.Response {
		if err := auth.Authorize(r, acl.Ability[User]("create-posts")); err != nil {
			return web.Fail(err)
		}
		return allowed(r)
	})
}

func signIn(email string) web.Handler {
	return func(r *web.Request) *web.Response {
		user, err := model.Query[User]().WhereEq("email", email).First(r)
		if err != nil {
			return web.Fail(err)
		}
		if err := auth.Login(r, &user, false); err != nil {
			return web.Fail(err)
		}
		return web.Redirect("/")
	}
}

func allowed(r *web.Request) *web.Response {
	return web.JSON(map[string]any{"allowed": true, "user": auth.User[User](r).Name})
}

//go:embed demo.css
var stylesheet string

//go:embed demo.js
var script string

func assets(router *routing.Router, _ *config.Config) {
	router.Get("/demo.css", func(*web.Request) *web.Response {
		return web.Text(stylesheet).WithHeader("Content-Type", "text/css; charset=utf-8")
	})
	router.Get("/demo.js", func(*web.Request) *web.Response {
		return web.Text(script).WithHeader("Content-Type", "text/javascript; charset=utf-8")
	})
}
