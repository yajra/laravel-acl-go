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
