import assert from "node:assert/strict";
import test from "node:test";
import worker from "./public/_worker.js";

function request(path, method = "GET", env = {}) {
  return worker.fetch(new Request("https://go.yajrabox.com" + path, { method }), env);
}

for (const [name, repo, child] of [
  ["acl", "laravel-acl-go", "migrations"],
  ["datatables", "laravel-datatables-go", "editor"],
]) {
  const source = "https://github.com/yajra/" + repo;
  test(`Go discovers the ${name} root from package paths`, async () => {
    for (const suffix of ["", "/", "/" + child, "/v2/subpackage"]) {
      const path = `/${name}${suffix}?go-get=1`;
      const response = await request(path);
      assert.equal(response.status, 200);
      assert.match(response.headers.get("Content-Type"), /^text\/html/);
      assert.equal(response.headers.get("Cache-Control"), "no-store");
      const tag = `<meta name="go-import" content="go.yajrabox.com/${name} git ${source}">`;
      assert.ok((await response.text()).includes("<head>" + tag + "</head>"));
      const head = await request(path, "HEAD");
      assert.equal(head.status, 200);
      assert.equal(await head.text(), "");
    }
  });

  test(`browsers see the fixed ${name} source URL`, async () => {
    const response = await request(`/${name}/${child}?next=https://invalid.example`);
    assert.equal(response.status, 302);
    assert.equal(response.headers.get("Location"), source);
    assert.equal(response.headers.get("Cache-Control"), "no-store");
  });
}

test("discovery never claims unknown module roots", async () => {
  for (const path of ["/", "/other", "/acl-extra", "/acl%2Fmigrations", "/constructor"]) {
    assert.equal((await request(path + "?go-get=1")).status, 404);
  }
  const post = await request("/acl?go-get=1", "POST");
  assert.equal(post.status, 405);
  assert.equal(post.headers.get("Allow"), "GET, HEAD");
});

test("the home page is served by Pages", async () => {
  const index = new Response("package index");
  const env = { ASSETS: { fetch: () => index } };
  assert.equal(await request("/", "GET", env), index);
});
