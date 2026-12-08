// Version selector in the menu bar. build.py prepends `const docsVersion`:
// the version of this book and the site root relative to its root.
(function () {
    'use strict';
    const buttons = document.querySelector('#menu-bar .right-buttons');
    if (!buttons || !window.fetch) {
        return;
    }
    // mdBook sets path_to_root on every page ("" on top-level pages, which
    // would resolve to the page itself, hence "."). Resolve it against the
    // base URI: 404.html carries <base href> because it is served at any path.
    const versionRoot = new URL(path_to_root || '.', document.baseURI);
    const siteRoot = new URL(docsVersion.siteRoot, versionRoot);
    const pagePath = location.pathname.startsWith(versionRoot.pathname)
        ? location.pathname.slice(versionRoot.pathname.length)
        : '';

    fetch(new URL('versions.json', siteRoot)).then(function (res) {
        if (!res.ok) {
            throw new Error('versions.json: ' + res.status);
        }
        return res.json();
    }).then(function (versions) {
        if (versions.length < 2) {
            return;
        }
        const select = document.createElement('select');
        select.className = 'version-select';
        select.title = '表示する版を選びます';
        select.setAttribute('aria-label', select.title);
        for (const v of versions) {
            const option = new Option(v.label, v.path);
            option.selected = v.version === docsVersion.version;
            select.add(option);
        }
        // Keep book.js from turning arrow keys into page navigation.
        select.addEventListener('keydown', function (e) {
            e.stopPropagation();
        });
        select.addEventListener('change', function () {
            const root = new URL(select.value, siteRoot);
            const page = new URL(pagePath, root);
            // Open the same page in the chosen version if it exists there,
            // otherwise that version's front page.
            fetch(page, { method: 'HEAD' }).then(function (res) {
                return res.ok ? page : root;
            }, function () {
                return root;
            }).then(function (dest) {
                location.href = dest.href;
            });
        });
        buttons.prepend(select);
    }).catch(function () {
        // Without versions.json (for example over file://) show no selector.
    });
})();
