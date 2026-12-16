# Laravel ACL for Go

[![CI](https://github.com/yajra/laravel-acl-go/actions/workflows/ci.yml/badge.svg)](https://github.com/yajra/laravel-acl-go/actions/workflows/ci.yml)

Manage roles, grant permissions directly or through a role, and authorize requests in [Laravel for Go](https://github.com/laravel/go-framework/tree/v0.3.0). This module ports [yajra/laravel-acl 13.1.0](https://github.com/yajra/laravel-acl/tree/636ef430ea64110f62c435ba65214592a07d079d) to Go 1.27 and `go.laravel.com v0.3.0`.

## Try the example

```sh
git clone https://github.com/yajra/laravel-acl-go.git
cd laravel-acl-go/examples/sqlite
GOWORK=off go run .
```

Open [127.0.0.1:18352](http://127.0.0.1:18352/) and switch profiles. Select any route to inspect the actual HTTP status and JSON. The [example](examples/sqlite) runs on loopback with two passwordless demo accounts, Laravel sessions and an in-memory SQLite database. Restart to reset it. Keep the profile switcher out of deployed applications.

| Route check | Guest | Contributor with a direct grant | Editor with role grants |
| --- | ---: | ---: | ---: |
| `RequireRole("editor")` | 401 | 401 | 200 |
| `RequirePermission("create-posts")` | 401 | 200 | 200 |
| `RequireAnyPermission("create-posts,update-posts")` | 403 | 403 | 200 |
| `auth.Authorize` with `acl.Ability` | 403 | 200 | 200 |

## Install in a Laravel application

The library and example prefer Go 1.27.5. We observed an intermittent `database/sql` stall during migrations under the race detector on Go 1.27.0. Use a patched toolchain in your application too.

Until the first tag, install from `main`. A Go proxy can briefly serve an earlier commit after a push. Replace `main` with a commit hash to install a specific revision.

```sh
go get github.com/yajra/laravel-acl-go@main
```

Import `"github.com/yajra/laravel-acl-go"` in [bootstrap/app.go](examples/sqlite/bootstrap/app.go). Its package name is `acl`. Append the package before creating the application or collecting migrations.

```go
options.Packages = append(options.Packages, acl.New())
```

Keep your database driver, user model and authentication guard. For session authentication, the web middleware stack should include `m.Web.Append(auth.Session[models.User]{})`. Use the guard's canonical positive decimal user ID, matching the application's integer primary key.

- **New database** — Migrate the application's `users` table and its integer `id` before the ACL migrations beginning with `2026_12_16_100001`. Run `laravel migrate` to create `permissions`, `roles`, `permission_role`, `role_user` and `permission_user`.
- **Existing ACL database** — Set `ACL_MIGRATIONS=false` when the five tables already exist. Check that the application uses the same columns and pivot IDs as the [PHP schema](testdata/laravel.sql). Give each application's cache its own namespace or key. Refresh the Go catalog after out-of-process permission edits.

## Give an existing user the editor role

This seeder can run again without duplicating its links. It preserves other roles and grants. The transaction context carries the application's database connection and rolls back the changes together on failure.

```go
package access

import (
    "context"

    "github.com/yajra/laravel-acl-go"
    "go.laravel.com/db"
    "go.laravel.com/model"
)

func GrantEditor(ctx context.Context, userID int64) error {
    return db.Transaction(ctx, func(tx context.Context) error {
        role, _, err := model.FirstOrCreate[acl.Role](tx,
            db.Values{"slug": "editor"}, db.Values{"name": "Editor"})
        if err != nil {
            return err
        }
        if _, err := acl.CreateResource(tx, "Posts"); err != nil {
            return err
        }
        grants := []string{"create-posts", "update-posts"}
        if _, err := acl.SyncPermissions(tx, role, grants, false); err != nil {
            return err
        }
        _, err = acl.SyncRoles(tx, acl.User(userID), []acl.Role{role}, false)
        return err
    })
}
```

`acl.User(id)` addresses an existing user's relationships. It does not authenticate anyone. Pass a trusted ID obtained from the application. Use `acl.From(ctx).Allows(ctx, userID, "create-posts")` for an explicit subject or `acl.From(r).Can(r, "create-posts")` for the current request. Both return `(bool, error)`. Handle the error before using the decision.

## Authorize routes and views

Run the authentication guard before the ACL middleware. The [example routes](examples/sqlite/bootstrap/routes.go) show both middleware and native authorization.

```go
router.Get("/posts/create", create).Middleware(acl.RequirePermission("create-posts"))
router.Get("/review", review).Middleware(acl.RequireRole("editor|admin"))
```

| Call | Decision |
| --- | --- |
| `acl.RequireRole("editor,admin")` | Accepts any listed role. A single string also accepts pipes. |
| `acl.RequirePermission("create-posts")` | Checks a single Gate ability, including direct and inherited grants by default. |
| `acl.RequireAnyPermission("create-posts,update-posts")` | Checks inherited grants only. Takes a comma-separated string or individual slugs. |
| `acl.From(r).Any(r, "create-posts", "update-posts")` | Checks any Gate ability, including direct grants. |
| `auth.Authorize(r, acl.Ability[models.User]("create-posts"))` | Uses Laravel's authorization errors. The same ability works with `auth.Can`, `auth.Allows` and `auth.AuthorizeFor`. |

The first two middleware return 401 on denial. AJAX requests receive the PHP package's nested `INSUFFICIENT_PERMISSIONS` error. `RequireAnyPermission` returns 403. Keep separators free of extra spaces because slugs are matched literally.

In a Go HTML template, use the helpers below. The guest role can supply inherited permissions to the template. Guest users still fail authenticated middleware and Gate checks.

```html
{{if aclRole "guest"}}Sign in{{end}}
{{if aclRole "editor"}}Editor tools{{end}}
{{if aclCan "create-posts"}}Create post{{end}}
{{if aclCanAtLeast "update-posts"}}Edit through a role{{end}}
```

`aclRole` and `aclCanAtLeast` accept a string or a `[]string` from the view data. Only the scalar `aclRole "guest"` matches a signed-out visitor. Protect the underlying route even when its link is hidden.

### Resources and policy handlers

`acl.CreateResource(ctx, "Posts")` creates `viewAny-posts`, `view-posts`, `create-posts`, `update-posts` and `delete-posts` in that order. Pass `true` to mark new rows as system permissions. Duplicate slugs are skipped. Other write failures are returned to the caller. Check generated slugs for non-English labels when moving data between PHP and Go.

The PHP resource controller uses a separate **dotted** naming convention. Attach `acl.RequireResource("posts", nil)` to a named resource route group. Create the matching abilities explicitly. For example, `posts.index` requires `posts.viewAny`. Pass `map[string]string{"show": "read"}` to require `posts.read` for `posts.show`. Unknown actions are denied.

For a permission with name `posts.edit` and slug `PostPolicy@edit`, register an explicit handler under the exact slug. The handler makes the decision for the authenticated subject, independent of pivot grants. Missing handlers deny access.

```go
pkg := acl.New(func(c *acl.Config) {
    c.Policies["PostPolicy@edit"] = func(ctx context.Context, id int64, args ...any) (bool, error) {
        if len(args) != 1 {
            return false, nil
        }
        ownerID, ok := args[0].(int64)
        return ok && id == ownerID, ctx.Err()
    }
})
```

Register `pkg` as your ACL package and call `acl.From(r).Can(r, "posts.edit", post.UserID)` with the owner ID from the persisted post.

## Work with roles and permissions

Use `model.Create`, `model.Update` and `model.Delete` with `acl.Role` and `acl.Permission`. Find models with `acl.FindRoleBySlug` or `acl.FindPermissionBySlug`. Check missing records with `errors.Is(err, sql.ErrNoRows)`.

| Workflow | Go API |
| --- | --- |
| Attach a role to a user | `acl.AttachRole(ctx, user, "editor")` |
| Grant a single permission | `acl.GrantPermission(ctx, role, "create-posts")` or pass `user` for a direct grant |
| Grant a set | `acl.GrantPermissionBySlug(ctx, role, "create-posts", "update-posts")` or `acl.GrantPermissionByResource(ctx, role, "Posts")` |
| Revoke roles | `acl.RevokeRole`, `acl.RevokeRoleBySlug`, `acl.RevokeAllRoles` |
| Revoke grants | `acl.RevokePermission`, `acl.RevokePermissionBySlug`, `acl.RevokePermissionByResource`, `acl.RevokeAllPermissions` |
| Synchronize | `acl.SyncRoles`, `acl.SyncPermissions` return attached, detached and updated IDs. The default replaces the set. A final `false` only adds missing links. |
| Load relationships | `model.Load(ctx, &user, "roles", "permissions")`, `model.Query[acl.Role]().With("permissions")`, `model.Query[acl.Permission]().With("roles")` |
| Scope application users | `acl.HavingRoles(model.Query[models.User](), role, "editor")`, `acl.HavingRolesBySlugs`, `acl.UsersWithRole`, `acl.UsersWithPermission` |

- Single-key operations accept a persisted model value, `int`, `int64`, string slug or named string constant. Numeric strings are slugs. Sync takes a slice of one key type. A missing single slug returns an error. Bulk slug and resource operations ignore missing entries.
- Repeated attachments create duplicate rows. A single revoke removes every matching row. Optional `db.Values` on an attachment set pivot attributes. Relationships include pivot timestamps. Reload after writes. For the inverse relationship, pass a permission as the target of `AttachRole` or `SyncRoles`.
- `HavingRoles` with no keys leaves the query unchanged. `HavingRolesBySlugs` with no slugs matches no users. `UsersWithPermission` selects direct grants only.
- `acl.AccessFor(ctx, id)` reads an immutable snapshot in one statement. `Permissions()` combines direct and inherited slugs with duplicates removed. `CanAtLeast` and `CanAccess` use inherited permissions, and `CanAccess` also accepts roles. `Can` on a snapshot handles plain slugs. Use the application service for policies. Refresh the snapshot after changes.
- `acl.PermissionSlugs(ctx, role)` returns `acl.Grants` with `Can`, `CanAll` and `CanAtLeast`. Use `!` to negate a check. `CanAll` preserves PHP's matching-row count check and also requires every requested slug, so duplicate grants cannot substitute for missing ones.
- The legacy `acl.Owns` compares the **key name** with the relationship value, mirroring the PHP helper. For numeric ownership checks compare the actual IDs, as in the policy above.

## Configuration

Set environment defaults or pass a `func(*acl.Config)` to `acl.New`. The application owns the user model and driver. The Go role and permission models use the standard ACL tables.

| Variable | Default | Purpose |
| --- | --- | --- |
| `ACL_USERS_TABLE` | `users` | Table referenced by migration foreign keys |
| `ACL_MIGRATIONS` | `true` | Register the five ACL migrations |
| `ACL_ROLE_ONLY` | `false` | Exclude direct grants from the Gate and `Service.Current` |
| `ACL_CACHE_ENABLED` | `true` | Cache permission definitions |
| `ACL_CACHE_KEY` | `permissions.policies` | Key in Laravel's default cache store |

The Go catalog uses a configurable positive `Config.CacheTTL` of 24 hours. PHP uses `rememberForever`. Memberships and grants are read live from the writer. Open transactions read their own changes, and named connections bypass shared catalog reads. Model writes refresh the catalog after commit. After bulk or raw SQL changes to definitions, call `acl.From(ctx).RefreshCatalog(ctx)` and check its error. A rollback discards a scheduled refresh.

## Verification

Run these checks from the repository root. The nested example has a consumer-only replacement for the local module.

```sh
export GOWORK=off
gofmt -l $(git ls-files '*.go')
go mod tidy -diff
go mod verify
go vet ./...
go test ./...
go test -race ./...
(cd examples/sqlite && go mod tidy -diff && go mod verify && go vet ./... && go test -race ./...)
python3 -B -m unittest discover -s .github/scripts
```

CI also runs the driver tests against PostgreSQL, MariaDB and MySQL. To run them locally set `ACL_TEST_DATABASE_URL` to a disposable development database with permission to create test databases. Laravel's test harness migrates and resets test data.

[ParityTest.php](testdata/php/ParityTest.php) uses the original Testbench application to produce [the behavior fixtures](testdata/php.json) and [the SQLite schema and rows](testdata/laravel.sql). With both repositories checked out as siblings and PHP development dependencies installed, regenerate them from the PHP repository.

```sh
vendor/bin/phpunit ../laravel-acl-go/testdata/php/ParityTest.php
```

## Publishing

Pushes to `main` and pull requests run CI. To preview the first version locally, run `GITHUB_REPOSITORY=yajra/laravel-acl-go REQUESTED_TAG=v0.1.0 python3 -B .github/scripts/release.py plan`.

For an approved publication, dispatch **Actions → Publish Go module** on `main`. Supply a stable tag such as `v0.1.0` for the first release. Later runs can infer the next version from Conventional Commits. The workflow tests the planned commit before creating its tag and GitHub Release. Pushing a tag can immediately publish the Go module.

If a GitHub Release is missing for an existing tag, verify the tag and commit, then dispatch the workflow with that tag and `sync_only` enabled. This recovery skips CI and never creates or moves a tag.

[MIT license](LICENSE.md)
