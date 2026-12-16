# go.yajrabox.com

Cloudflare Pages runs [the Worker](public/_worker.js) in [advanced mode](https://developers.cloudflare.com/pages/functions/advanced-mode/).
The `yajrabox-go` project serves the package index. Its custom domain is
`go.yajrabox.com`, with a proxied CNAME to `yajrabox-go.pages.dev`.

To add a module, add its path and public HTTPS repository URL to the Worker,
add its installation command to [the index](public/index.html), and extend
the tests. Keep each module's `go.mod` and release checks in sync with its
[Go discovery prefix](https://go.dev/ref/mod#vcs-find).

From this directory, run the tests with Node.js and deploy with Wrangler
signed in to the YajraBox account. Only `public/` is uploaded.

```sh
node --test worker.test.mjs
wrangler pages deploy public --project-name yajrabox-go --branch main
curl -fsS 'https://go.yajrabox.com/acl/migrations?go-get=1'
curl -fsS 'https://go.yajrabox.com/datatables/editor?go-get=1'
```

For each package, the response should include its module root and Git repository
in the `go-import` tag. Check each path with `GOPROXY=direct go list -m`
using the revision that declares that module path. A normal browser visit to
a package URL opens the repository.
