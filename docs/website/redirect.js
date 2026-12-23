// The site keeps books for main and the newest releases only. Earlier deploys
// also served commit/<sha>/ for every commit and <tag>/ for every release, so
// links to those addresses still exist. build.py inlines this script at the
// top of the root 404.html, which GitHub Pages serves for every missing path,
// and calls it with: the site's URL path, the repository, the releases that
// are not books any more, and for each language the source file of each page.
// A known page opens as its source file on GitHub at that revision, or as a
// folder when its source ends in "/"; any other address of such a revision
// opens the repository tree at it. Every other missing page stays the normal
// 404 page.
function redirectToGitHub(site, place) {
    'use strict';
    place = place || location;
    if (!place.pathname.startsWith(site.root)) return;
    const path = place.pathname.slice(site.root.length);
    const match = path.match(/^commit\/([0-9a-f]{7,40})(?:\/(.*))?$/) ||
        path.match(/^(v\d+\.\d+\.\d+)(?:\/(.*))?$/);
    if (!match || (match[1].startsWith('v') && !site.releases.includes(match[1]))) return;
    const ref = match[1];
    let rest = '';
    try {
        rest = decodeURIComponent(match[2] || '');
    } catch {
        // A malformed escape names no page; open the tree.
    }
    const page = rest.match(/^(ja|en)(?:\/(.*))?$/);
    const book = page && site.pages[page[1]] || {};
    const name = page && page[2] || 'index.html';
    const source = page && Object.hasOwn(book, name) ? book[name] : '';
    if (!source) return place.replace(site.repo + '/tree/' + ref);
    const kind = source.endsWith('/') ? '/tree/' : '/blob/';
    place.replace(site.repo + kind + ref + '/' + source.replace(/\/$/, '') + place.hash);
}
