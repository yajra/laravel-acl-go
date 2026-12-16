# Laravel ACL for Go

Role and permission checks ported from [yajra/laravel-acl 13.1.0](https://github.com/yajra/laravel-acl/tree/636ef430ea64110f62c435ba65214592a07d079d). Requires Go 1.27.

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
