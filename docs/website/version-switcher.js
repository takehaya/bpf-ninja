// Language switch and version selector in the menu bar. build.py prepends
// `const docsBook`: the version and language of this book, the languages of
// this version, the site root relative to the version root, and the map from
// the pages of this book to the same pages in the other language's book.
// Each version keeps its books in <version root>/<language>/.
(function () {
    'use strict';
    const buttons = document.querySelector('#menu-bar .right-buttons');
    if (!buttons) {
        return;
    }
    const LANG_KEY = 'bpf-ninja-docs-lang';
    const NAMES = { ja: '日本語', en: 'English' };
    const TEXT = {
        ja: {
            language: '表示する言語を選びます',
            missing: 'この版には英語のページがありません',
            version: '表示する版を選びます',
            main: 'main（開発版）',
        },
        en: {
            language: 'Choose the language',
            missing: 'This version has no pages in this language',
            version: 'Choose the version',
            main: 'main (development)',
        },
    }[docsBook.lang];

    // mdBook sets path_to_root on every page ("" on top-level pages, which
    // would resolve to the page itself, hence "."). Resolve it against the
    // base URI: 404.html carries <base href> because it is served at any path.
    const bookRoot = new URL(path_to_root || '.', document.baseURI);
    const versionRoot = new URL('../', bookRoot);
    const siteRoot = new URL(docsBook.siteRoot, versionRoot);
    const pagePath = location.pathname.startsWith(bookRoot.pathname)
        ? location.pathname.slice(bookRoot.pathname.length)
        : '';

    const controls = document.createElement('span');
    controls.className = 'docs-switches';
    buttons.prepend(controls);

    // Language switch: the current language, then a link to the same page in
    // the other language, or to its front page when the page has no
    // counterpart (for example the 404 page).
    const switcher = document.createElement('span');
    switcher.className = 'lang-switch';
    switcher.setAttribute('role', 'group');
    switcher.setAttribute('aria-label', TEXT.language);
    for (const lang of ['ja', 'en']) {
        let item;
        if (lang === docsBook.lang) {
            item = document.createElement('span');
            item.className = 'current';
            item.setAttribute('aria-current', 'true');
        } else if (docsBook.languages.includes(lang)) {
            item = document.createElement('a');
            const target = docsBook.pages[pagePath] || '';
            item.href = new URL(lang + '/' + target, versionRoot).href;
            item.hreflang = lang;
            item.addEventListener('click', function () {
                try {
                    localStorage.setItem(LANG_KEY, lang);
                } catch (e) {
                    // Without storage the root page uses the browser's languages.
                }
            });
        } else {
            item = document.createElement('span');
            item.className = 'unavailable';
            item.title = TEXT.missing;
        }
        item.lang = lang;
        item.textContent = NAMES[lang];
        switcher.append(item);
    }
    controls.append(switcher);

    if (!window.fetch) {
        return;
    }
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
        select.title = TEXT.version;
        select.setAttribute('aria-label', select.title);
        versions.forEach(function (v, i) {
            const option = new Option(v.version === 'main' ? TEXT.main : v.label, String(i));
            option.selected = v.version === docsBook.version;
            select.add(option);
        });
        // Keep book.js from turning arrow keys into page navigation.
        select.addEventListener('keydown', function (e) {
            e.stopPropagation();
        });
        select.addEventListener('change', function () {
            const v = versions[Number(select.value)];
            const root = new URL(v.path, siteRoot);
            // Releases built before the English book have Japanese only.
            const languages = v.languages || ['ja'];
            if (!languages.includes(docsBook.lang)) {
                location.href = new URL(languages[0] + '/', root).href;
                return;
            }
            const front = new URL(docsBook.lang + '/', root);
            const page = new URL(pagePath, front);
            // Open the same page in the chosen version if it exists there,
            // otherwise that version's front page in this language.
            fetch(page, { method: 'HEAD' }).then(function (res) {
                return res.ok ? page : front;
            }, function () {
                return front;
            }).then(function (dest) {
                location.href = dest.href;
            });
        });
        controls.prepend(select);
    }).catch(function () {
        // Without versions.json (for example over file://) show no selector.
    });
})();
