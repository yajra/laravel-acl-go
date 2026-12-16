# Laravel ACL for Go

Role and permission checks ported from [yajra/laravel-acl 13.1.0](https://github.com/yajra/laravel-acl/tree/636ef430ea64110f62c435ba65214592a07d079d). Requires Go 1.27 and Laravel for Go v0.3.0.

Install with `go get github.com/yajra/laravel-acl-go@main`. Import `"github.com/yajra/laravel-acl-go"` as `acl` and append `acl.New()` to `laravel.Options.Packages` in `bootstrap/app.go`. Your application supplies its database driver and an integer `users.id` before the ACL migrations. Run `laravel migrate`.

Create permissions with `posts, err := acl.CreateResource(ctx, "Posts")`. The first call returns five rows from `viewAny-posts` through `delete-posts`. Subsequent calls only return new permissions. For individual roles and permissions use `model.Create`, `model.Update` and `model.Delete`. After a successful commit these refresh the metadata in `acl.From(ctx).Catalog(ctx)`. Run `acl.From(ctx).RefreshCatalog(ctx)` after a bulk or raw SQL edit.

## Run the SQLite example

From the checkout, run `cd examples/sqlite` followed by `GOWORK=off go run .`. Open [the local application](http://127.0.0.1:18352/) and choose Guest, Contributor or Editor. Select a route to see its HTTP status and response. The demo uses Laravel sessions, two passwordless local sign-ins and a fresh in-memory database on each start. Keep it on the loopback interface.

## Memberships and grants

Use `acl.User(id)` for a user from your application. Attach roles with `acl.AttachRole(ctx, user, role)`, then grant a slug with `acl.GrantPermission(ctx, role, "create-posts")`. To grant it directly, pass the user instead of the role. Both functions also accept an integer ID, slug or named string constant as their last required argument.

`acl.SyncRoles(ctx, user, roles)` and `acl.SyncPermissions(ctx, role, permissions)` replace existing links in a transaction. Pass `false` as the last argument to retain unlisted links. `acl.AccessFor(ctx, id)` returns an access snapshot. `acl.HavingRoles(model.Query[User](), role, "editor")` applies a mixed role filter to an existing query.

## Routes and views

Run the application's authentication guard before the ACL middleware. Use `route.Get("/posts/create", create).Middleware(acl.RequirePermission("create-posts"))` for a Gate check. `acl.RequireRole("editor|admin")` accepts either role. `acl.RequireAnyPermission("create-posts,update-posts")` checks inherited permissions only.

For a native policy use `auth.Authorize(r, acl.Ability[models.User]("create-posts"))`. Template helpers include `{{if aclRole "editor"}}`, `{{if aclCanAtLeast "create-posts"}}` and `{{if aclCan "create-posts"}}`.

## Access snapshots

```go
import "github.com/yajra/laravel-acl-go"

access := acl.NewAccess([]string{"editor"}, []string{"publish-posts"}, []string{"update-posts"})
access.HasRole("editor")          // true
access.Can("publish-posts")       // true
access.CanAtLeast("publish-posts") // false (role grants only)
```

Use trusted role and permission slugs. Rebuild the snapshot after a change. Run `go test ./...` to replay the PHP decisions. From the upstream Laravel ACL checkout with Composer dependencies installed, run `vendor/bin/phpunit ../laravel-acl-go/testdata/php/ParityTest.php` to regenerate the fixture.

[MIT license](LICENSE.md)

## Maintainers

CI runs on pull requests and pushes to `main`. Run the release planner tests offline with `python3 -B -m unittest discover -s .github/scripts`. Preview an initial version with `GITHUB_REPOSITORY=yajra/laravel-acl-go REQUESTED_TAG=v0.1.0 python3 -B .github/scripts/release.py plan`.

To publish an approved version, run **Actions → Publish Go module** manually on `main`. Enter a stable tag such as `v0.1.0` for the first release. Later releases can infer the next version from Conventional Commits. CI checks the planned commit before the workflow creates its tag and GitHub Release. The tag alone can publish the module.

If only the GitHub Release is missing, verify the existing tag and commit, then run the workflow with that tag and `sync_only` enabled. Recovery skips CI and never creates or moves tags.
