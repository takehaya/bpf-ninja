// Language switch and version selector in the menu bar. build.py prepends
// `const docsBook`: the version and language of this book, the languages of
// this version, the site root relative to the version root, the map from
// the pages of this book to the same pages in the other language's book, and
// the source file of each page. Each version keeps its books in
// <version root>/<language>/. Main and the newest releases are books on this
// site; any other revision opens on GitHub.

// The anchor GitHub gives each heading of a Markdown file, from the heading
// texts in order: lower case, keep letters, marks, decimal digits, "_", "-"
// and spaces, turn each space into "-", and number repeats -1, -2, ...
// A repeat skips a slug already taken: "foo", "foo", "foo-1" become foo,
// foo-1 and foo-1-1. mdBook's ids differ in a few cases: it keeps the case of
// non-ASCII letters, keeps other numbers such as "²", turns any white space,
// such as an ideographic space, into "-", and gives that last "foo-1" the
// id foo-1 a second time.
function githubAnchors(texts) {
    const used = new Map();
    return texts.map(text => {
        const base = text.toLowerCase()
            .replace(/[^\p{Alphabetic}\p{M}\p{Nd}\p{Pc}\p{Join_Control} -]/gu, '')
            .replace(/ /g, '-');
        let slug = base;
        while (used.has(slug)) {
            used.set(base, used.get(base) + 1);
            slug = base + '-' + used.get(base);
        }
        used.set(slug, 0);
        return slug;
    });
}

(function () {
    'use strict';
    const buttons = document.querySelector('#menu-bar .right-buttons');
    if (!buttons) {
        return;
    }
    const NAMES = { ja: '日本語', en: 'English' };
    const ja = docsBook.lang === 'ja';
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
            const translated = new URL(lang + '/' + target, versionRoot);
            if (pagePath && !target && pagePath !== 'index.html') translated.searchParams.set('missing', 'page');
            item.href = translated.href;
            item.hreflang = lang;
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

    const {commit, version} = docsBook;
    const github = 'https://github.com/takehaya/bpf-ninja/';
    const current = pagePath === 'index.html' || pagePath === '404.html' ? '' : pagePath;
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'version-select';
    button.setAttribute('aria-haspopup', 'dialog');
    button.setAttribute('aria-label', TEXT.version + ' (' + version + ')');
    button.title = TEXT.version;
    button.textContent = version;
    const hash = document.createElement('a');
    hash.href = github + 'commit/' + commit;
    hash.textContent = commit.slice(0, 8);
    hash.className = 'commit-hash';
    hash.title = (ja ? 'GitHub でコミットを開く ' : 'Open commit on GitHub ') + commit;
    controls.prepend(hash);
    controls.prepend(button);

    const dialog = document.createElement('dialog');
    dialog.className = 'versions-dialog';
    dialog.setAttribute('aria-labelledby', 'versions-title');
    dialog.innerHTML = `
      <div class="versions-heading"><h2 id="versions-title"></h2>
        <button type="button" class="close-versions">×</button></div>
      <div class="current-version"></div>
      <form class="version-lookup">
        <label for="version-ref"></label>
        <div><input id="version-ref" type="text" spellcheck="false" autocomplete="off" autocapitalize="none">
          <button type="submit"></button></div>
        <p role="status"></p>
      </form>
      <div class="version-list"></div>`;
    const find = selector => dialog.querySelector(selector);
    find('h2').textContent = ja ? 'バージョンを選ぶ' : 'Choose a version';
    find('.close-versions').ariaLabel = ja ? '閉じる' : 'Close';
    find('.close-versions').onclick = () => dialog.close();
    const status = find('[role=status]');
    const list = find('.version-list');
    const input = find('input');
    find('label').textContent = ja ? 'タグまたはコミットハッシュ' : 'Tag or commit hash';
    find('button[type=submit]').textContent = ja ? '開く' : 'Open';
    const copy = document.createElement('button');
    copy.type = 'button';
    copy.className = 'copy-permalink';
    copy.textContent = ja ? '固定URLをコピー' : 'Copy permalink';
    const pinned = hash.cloneNode(true);
    pinned.textContent = version + ' · ' + commit.slice(0, 8);
    find('.current-version').append(pinned, copy);
    document.body.append(dialog);
    dialog.addEventListener('keydown', event => event.stopPropagation());
    dialog.addEventListener('click', event => {
        if (event.target !== dialog) return;
        const box = dialog.getBoundingClientRect();
        if (event.clientX < box.left || event.clientX > box.right ||
            event.clientY < box.top || event.clientY > box.bottom) dialog.close();
    });

    const json = async url => {
        const response = await fetch(url, {cache: 'no-cache'});
        if (!response.ok) throw new Error('Missing version data');
        return response.json();
    };
    const unavailable = ja ? '版の情報を取得できません。再度お試しください。' :
        'Could not load version information. Please try again.';
    // The GitHub anchor of the heading that the #fragment names, or of the
    // last heading before the element it names, such as a figure. Raw HTML
    // headings have no anchor in either renderer.
    function headingAnchor() {
        let target;
        try {
            target = location.hash && document.getElementById(decodeURIComponent(location.hash.slice(1)));
        } catch {
            return '';
        }
        if (!target) return '';
        const headings = [...document.querySelectorAll('main :is(h1, h2, h3, h4, h5, h6)')]
            .filter(heading => heading.querySelector(':scope > a.header'));
        const index = headings.findLastIndex(heading => heading === target ||
            heading.compareDocumentPosition(target) & Node.DOCUMENT_POSITION_FOLLOWING);
        return index < 0 ? '' : githubAnchors(headings.map(heading => heading.textContent))[index];
    }
    // The key of this page in docsBook.sources, or '' on a 404 page, which
    // can be served at any path.
    const sourceKey = (() => {
        if (pagePath === '404.html' || !location.pathname.startsWith(bookRoot.pathname)) return '';
        try {
            return decodeURIComponent(pagePath) || 'index.html';
        } catch {
            return '';
        }
    })();
    const chapters = docsBook.outline.chapters;
    // This page's source file on GitHub at ref, or the tree at ref when the
    // page has no source.
    function githubURL(ref) {
        const source = Object.hasOwn(docsBook.sources, sourceKey) ? docsBook.sources[sourceKey] : '';
        if (!source) return new URL(github + 'tree/' + ref);
        // A typed hash may be the start of this book's commit.
        const here = /^[0-9a-f]{7,40}$/.test(ref) && commit.startsWith(ref);
        // At another revision a front page opens its folder: GitHub shows the
        // folder's README, and many revisions have the folder but no README.
        const front = !here && ['index.html', 'intro.html'].includes(sourceKey);
        const url = new URL(github + (front ? 'tree/' : 'blob/') + ref + '/' +
            (front ? source.replace(/\/[^/]*$/, '') : source));
        if (!Object.hasOwn(chapters, sourceKey)) url.hash = headingAnchor();
        // A chapter page is made from its heading in the outline. Other
        // revisions may number their chapters differently.
        else if (here) url.hash = githubAnchors(docsBook.outline.headings)[chapters[sourceKey]];
        return url;
    }
    // On main, the source file at the deployed commit; a release book keeps
    // its own address on this site.
    function permalink() {
        if (version === 'main') return githubURL(commit);
        const url = new URL(docsBook.lang + '/' + current, versionRoot);
        url.hash = location.hash;
        return url;
    }
    copy.onclick = async () => {
        const url = permalink();
        try {
            await navigator.clipboard.writeText(url.href);
            status.textContent = ja ? '固定URLをコピーしました。' : 'Permalink copied.';
        } catch {
            // Clipboard API requires a secure context and browser permission.
            const field = document.createElement('input');
            field.readOnly = true;
            field.value = url.href;
            field.ariaLabel = ja ? '固定URL' : 'Permalink';
            status.replaceChildren(field);
            field.select();
        }
    };

    async function change(v) {
        try {
            const lang = v.languages.includes(docsBook.lang) ? docsBook.lang : v.languages[0];
            const root = new URL(v.path, siteRoot);
            let dest = new URL(lang + '/' + current, root);
            let exists = true;
            if (current) {
                const index = await json(new URL('pages.json', root));
                exists = index.pages.some(row => row[lang] === lang + '/' + current);
            }
            if (exists) dest.hash = location.hash;
            else dest = new URL(lang + '/?missing=page', root);
            if (lang !== docsBook.lang) dest.searchParams.set('missing', 'language');
            dialog.close();
            location.assign(dest.href);
        } catch {
            status.textContent = unavailable;
            if (!dialog.open) dialog.showModal();
        }
    }
    const versions = json(new URL('versions.json', siteRoot)).catch(() => []);
    // versions.json also names the releases without a book. They open on
    // GitHub when typed and stay out of the list.
    const books = async () => (await versions).filter(row => !row.github);
    const missing = new URL(location.href).searchParams.get('missing');
    if (version !== 'main' || missing) {
        const note = document.createElement('aside');
        note.className = 'version-note';
        if (missing === 'page') {
            note.textContent = ja ? 'この版に同じ記事がないため、トップを表示しています。' :
                'This article is unavailable in this version. Showing its home page.';
        } else if (missing === 'language') {
            note.textContent = ja ? 'この版は日本語でのみ読めます。' : 'Only English is available in this version.';
        } else {
            note.textContent = ja ? version + ' のドキュメントです。' : 'Documentation for ' + version + '.';
        }
        if (version !== 'main') {
            const latest = document.createElement('a');
            latest.href = new URL(docsBook.lang + '/', siteRoot);
            latest.textContent = ja ? '最新版を開く' : 'View latest';
            latest.onclick = event => {
                event.preventDefault();
                change({path: '', languages: ['ja', 'en']});
            };
            note.append(latest);
        }
        document.querySelector('main')?.before(note);
    }

    function show(rows, value) {
        list.replaceChildren();
        for (const row of rows) {
            if (!row.version.toLowerCase().includes(value)) continue;
            const option = document.createElement('button');
            option.type = 'button';
            option.dataset.version = row.version;
            option.textContent = row.version === 'main' ? TEXT.main : row.label;
            if (row.version === version) option.setAttribute('aria-current', 'true');
            if (row === rows[1]) {
                const badge = document.createElement('span');
                badge.textContent = ja ? '最新リリース' : 'Latest release';
                option.append(badge);
            }
            const id = document.createElement('code');
            id.textContent = row.commit?.slice(0, 8);
            option.append(id);
            option.onclick = () => change(row);
            list.append(option);
        }
    }
    button.onclick = async () => {
        input.value = '';
        status.textContent = '';
        dialog.showModal();
        input.focus();
        const rows = await books();
        input.placeholder = (rows[1]?.version || 'main') + ' / ' + commit.slice(0, 8);
        show(rows, '');
        list.scrollTop = 0;
        if (!rows.length) status.textContent = unavailable;
    };
    const value = () => input.value.trim().toLowerCase();
    input.oninput = async () => {
        status.textContent = '';
        show(await books(), value());
    };
    find('form').onsubmit = async event => {
        event.preventDefault();
        const ref = value();
        const exact = (await versions).find(row => row.version === ref);
        if (exact && !exact.github) return change(exact);
        if (!exact && !/^[0-9a-f]{7,40}$/.test(ref)) {
            status.textContent = ja ? 'タグ名か、7〜40桁のコミットハッシュを入力してください。' :
                'Enter a tag or a 7–40 digit hexadecimal commit hash.';
            return;
        }
        // GitHub reports a commit that does not exist; this site has no list
        // of commits to check against.
        dialog.close();
        location.assign(githubURL(ref).href);
    };
})();
