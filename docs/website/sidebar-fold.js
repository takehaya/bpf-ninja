// The sidebar starts fully expanded. This remembers which sections the
// reader collapsed, so that they stay collapsed on the next page. The
// sections that hold the current page are always shown.
(function () {
    'use strict';
    const KEY = 'bpf-ninja-docs-collapsed';
    let collapsed;
    try {
        collapsed = new Set(JSON.parse(localStorage.getItem(KEY) || '[]'));
    } catch (e) {
        return;
    }
    function label(item) {
        return item.firstElementChild.textContent.trim();
    }
    // mdBook renders a section as <li class="chapter-item"> followed by a
    // sibling <li> that holds the nested list.
    function holdsCurrentPage(item) {
        const children = item.nextElementSibling;
        return !!(children && children.querySelector('a.active'));
    }
    function init() {
        const sidebar = document.getElementById('sidebar');
        if (!sidebar) {
            return;
        }
        for (const toggle of sidebar.querySelectorAll('li.chapter-item > a.toggle')) {
            const item = toggle.parentElement;
            if (collapsed.has(label(item)) && !holdsCurrentPage(item)) {
                item.classList.remove('expanded');
            }
            toggle.addEventListener('click', function () {
                // Read the state after mdBook's own handler has toggled it.
                setTimeout(function () {
                    if (item.classList.contains('expanded')) {
                        collapsed.delete(label(item));
                    } else {
                        collapsed.add(label(item));
                    }
                    try {
                        localStorage.setItem(KEY, JSON.stringify([...collapsed]));
                    } catch (e) {
                        // Without storage the choice lasts for this page only.
                    }
                }, 0);
            });
        }
    }
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
