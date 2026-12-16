const routes = [...document.querySelectorAll('[data-path]')];
const results = new Map();

function inspect(button) {
    for (const route of routes) {
        route.setAttribute('aria-pressed', route === button);
    }
    const result = results.get(button);
    document.querySelector('#endpoint').textContent = 'GET ' + button.dataset.path;
    document.querySelector('#status').textContent = result?.status ?? '';
    document.querySelector('#body').textContent = result?.body ?? 'Checking access…';
}

async function check(button) {
    const badge = button.querySelector('b');
    try {
        const response = await fetch(button.dataset.path, {
            cache: 'no-store',
            headers: { Accept: 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
        });
        const body = await response.text();
        const isJSON = response.headers.get('Content-Type')?.includes('application/json');
        results.set(button, {
            status: response.status + ' ' + response.statusText,
            body: isJSON ? JSON.stringify(JSON.parse(body), null, 2) : body,
            allowed: response.ok,
        });
        badge.textContent = response.status;
        badge.className = response.ok ? 'allowed' : 'denied';
    } catch {
        badge.textContent = 'Error';
        results.set(button, { status: 'Error', body: 'Could not load this response. Check the server and reload.' });
    }
    if (button.getAttribute('aria-pressed') === 'true') {
        inspect(button);
    }
}

for (const route of routes) {
    route.addEventListener('click', () => inspect(route));
}
inspect(routes.find(route => route.getAttribute('aria-pressed') === 'true'));
Promise.all(routes.map(check)).then(() => {
    const allowed = [...results.values()].filter(result => result.allowed).length;
    document.querySelector('#summary').textContent = allowed + ' of ' + routes.length + ' allowed';
});
