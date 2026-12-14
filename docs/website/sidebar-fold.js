// Parts start open and chapters start closed. Remember a reader's changes,
// but always reveal the current page, including URLs with a fragment.
(function () {
    'use strict';
    function preferences(key) {
        try {
            return new Set(JSON.parse(localStorage.getItem(key) || '[]'));
        } catch (e) {
            return new Set();
        }
    }

    // Make long chapters navigable on small screens as well as on desktop.
    function pageContents() {
        const title = document.querySelector('main > h1');
        const headings = document.querySelectorAll('main > h2[id], main > .guide-body > h2[id]');
        if (!title || headings.length < 4 || location.pathname.endsWith('/print.html')) return;

        const contents = document.createElement('details');
        contents.className = 'page-contents';
        const summary = document.createElement('summary');
        summary.textContent = document.documentElement.lang === 'ja' ? 'このページの目次' : 'On this page';
        const list = document.createElement('ul');
        for (const heading of headings) {
            const item = document.createElement('li');
            const link = document.createElement('a');
            link.href = '#' + heading.id;
            link.textContent = heading.textContent;
            item.append(link);
            list.append(item);
        }
        contents.append(summary, list);
        title.after(contents);
    }

    function init() {
        // The old compiler guide kept sections 2–8 on this page. Use the
        // current book's links so a bookmark stays in its language and revision.
        const index = document.querySelector('main .compiler-index');
        if (index && location.pathname.endsWith('/dsl-internals.html')) {
            function followSection() {
                const section = location.hash.match(/^#([2-8])\d*-/)?.[1]
                    || (location.hash.startsWith('#mechanism-') ? '6' : null);
                if (!section) return;
                const link = index.querySelector('a[href*="#' + section + '-"]');
                if (!link) return;
                const target = new URL(link.href);
                target.hash = location.hash;
                target.search = location.search;
                location.replace(target);
            }
            window.addEventListener('hashchange', followSection);
            followSection();
        }
        // Retain the column names when a wide row stacks on a narrow screen.
        for (const table of document.querySelectorAll('main .guide-body table')) {
            const headings = table.tHead?.rows[0]?.cells;
            if (!headings || headings.length < 3) continue;
            for (const cell of table.querySelectorAll('tbody td')) {
                cell.dataset.label = headings[cell.cellIndex].textContent;
            }
            table.classList.add('stack-columns');
        }
        pageContents();
        const sidebar = document.getElementById('sidebar');
        if (!sidebar) return;

        const home = document.createElement('a');
        home.className = 'book-home';
        home.href = path_to_root + 'index.html';
        home.setAttribute('aria-label', document.querySelector('.menu-title').textContent);
        sidebar.prepend(home);

        const closedKey = 'bpf-ninja-docs-collapsed';
        const openKey = 'bpf-ninja-docs-expanded';
        const closed = preferences(closedKey);
        const open = preferences(openKey);
        const active = sidebar.querySelector('a.active') ||
            [...sidebar.querySelectorAll('.chapter a[href]')].find(a => a.pathname === location.pathname);
        if (active) {
            active.classList.add('active');
            active.setAttribute('aria-current', 'page');
        }

        for (const toggle of sidebar.querySelectorAll('li.chapter-item > a.toggle')) {
            const item = toggle.parentElement;
            const label = item.firstElementChild.textContent.trim();
            const part = item.parentElement.classList.contains('chapter');
            const stored = part ? closed : open;
            const defaultExpanded = part;
            // The nested list is in the next sibling, not inside the item.
            const current = item.contains(active) || item.nextElementSibling?.contains(active);
            item.classList.toggle('expanded', current || (part ? !closed.has(label) : open.has(label)));
            toggle.setAttribute('role', 'button');
            toggle.setAttribute('aria-label', label);
            toggle.setAttribute('aria-expanded', item.classList.contains('expanded'));
            toggle.addEventListener('keydown', function (event) {
                if (event.key === 'Enter' || event.key === ' ') {
                    event.preventDefault();
                    toggle.click();
                }
            });
            toggle.addEventListener('click', function () {
                // mdBook's own handler has already toggled the class.
                const expanded = item.classList.contains('expanded');
                toggle.setAttribute('aria-expanded', expanded);
                if (expanded === defaultExpanded) {
                    stored.delete(label);
                } else {
                    stored.add(label);
                }
                try {
                    localStorage.setItem(part ? closedKey : openKey, JSON.stringify([...stored]));
                } catch (e) {
                    // Without storage the choice lasts for this page only.
                }
            });
        }
        active?.scrollIntoView({ block: 'nearest' });
    }
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
