const repositories = new Map([
  ["acl", "https://github.com/yajra/laravel-acl-go"],
  ["datatables", "https://github.com/yajra/laravel-datatables-go"],
]);

export default {
  fetch(request, env) {
    const head = request.method === "HEAD";
    if (!head && request.method !== "GET") {
      return new Response(null, { status: 405, headers: { Allow: "GET, HEAD" } });
    }

    const url = new URL(request.url);
    const discovery = url.searchParams.get("go-get") === "1";
    if (url.pathname === "/" && !discovery) {
      return env.ASSETS.fetch(request);
    }

    // Go also looks up subpackages and verifies the prefix at the module root.
    const name = url.pathname.split("/")[1];
    const source = repositories.get(name);
    if (!source) {
      return new Response(null, { status: 404 });
    }

    // A browser redirect must never be cached as a Go discovery response.
    const headers = { "Cache-Control": "no-store" };
    if (!discovery) {
      return new Response(null, { status: 302, headers: { ...headers, Location: source } });
    }

    const tag = `<meta name="go-import" content="go.yajrabox.com/${name} git ${source}">`;
    return new Response(head ? null : `<!doctype html><html><head>${tag}</head></html>`, {
      headers: { ...headers, "Content-Type": "text/html; charset=utf-8" },
    });
  },
};
