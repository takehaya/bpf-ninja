"""Pages outside the books: the page map, the root page of a version, and
redirects from the URLs the site had before it had a book per language."""
from __future__ import annotations

import html
import json
import posixpath
from pathlib import Path

from outline import Outline

# Read by the root page and written by the language switch.
LANG_KEY = "bpf-ninja-docs-lang"
LANG_NAMES = {"ja": "日本語", "en": "English"}


def page_map(outlines: dict[str, Outline]) -> list[dict[str, str]]:
    """Corresponding pages, as paths inside each language's book, paired by
    position in the outlines: every page, every chapter page and the print
    page. "stub" lists the languages whose page is a generated stub."""
    columns = [o.pages() for o in outlines.values()]
    rows: list[dict] = []
    for pages in zip(*columns):
        row = {lang: page.staged_path[:-3] + ".html" for lang, page in zip(outlines, pages)}
        stubs = [lang for lang, page in zip(outlines, pages) if not page.exists]
        if stubs:
            row["stub"] = stubs
        rows.append(row)
    for chapters in zip(*(o.chapters() for o in outlines.values())):
        rows.append({lang: ch.staged_path[:-3] + ".html" for lang, ch in zip(outlines, chapters)})
    rows.append({lang: "print.html" for lang in outlines})
    return rows


def switch_targets(rows: list[dict], lang: str) -> dict[str, str]:
    """For the language switch of one book: its page paths mapped to the
    paths of the same pages in the other language's book."""
    others = [other for other in rows[0] if other not in (lang, "stub")]
    if not others:
        return {}
    return {row[lang]: row[others[0]] for row in rows}


def write_version_files(version_dir: Path, version: str, languages: list[str], rows: list[dict]) -> None:
    """Write pages.json and the root page of one version."""
    pages = [
        {key: value if key == "stub" else f"{key}/{value}" for key, value in row.items()}
        for row in rows
    ]
    (version_dir / "pages.json").write_text(
        json.dumps({"version": version, "languages": languages, "pages": pages},
                   ensure_ascii=False, indent=1) + "\n",
        encoding="utf-8",
    )
    (version_dir / "index.html").write_text(root_page(languages), encoding="utf-8")


def root_page(languages: list[str]) -> str:
    """A page that opens ja/ or en/. A language chosen with the language
    switch wins; otherwise Japanese when the browser lists it before English,
    else English. Without JavaScript it shows a link per language."""
    links = " / ".join(
        f'<a href="{lang}/" hreflang="{lang}" lang="{lang}">{LANG_NAMES[lang]}</a>'
        for lang in languages
    )
    alternates = "".join(
        f'<link rel="alternate" hreflang="{lang}" href="{lang}/">\n' for lang in languages
    )
    refresh = ""
    if len(languages) == 1:
        refresh = f'<meta http-equiv="refresh" content="0; url={languages[0]}/">\n'
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>bpf-ninja documentation</title>
{alternates}<script>
(function () {{
    var languages = {json.dumps(languages)};
    var lang = null;
    try {{
        lang = localStorage.getItem({json.dumps(LANG_KEY)});
    }} catch (e) {{
        // Storage may be disabled; fall back to the browser's languages.
    }}
    if (languages.indexOf(lang) < 0) {{
        lang = null;
        var preferred = navigator.languages || [navigator.language || ''];
        for (var i = 0; i < preferred.length && !lang; i++) {{
            var tag = String(preferred[i]).toLowerCase().split('-')[0];
            if (tag === 'ja' || tag === 'en') {{
                lang = tag;
            }}
        }}
    }}
    if (languages.indexOf(lang) < 0) {{
        lang = languages.indexOf('en') >= 0 ? 'en' : languages[0];
    }}
    location.replace(lang + '/' + location.hash);
}})();
</script>
{refresh}</head>
<body>
<p>bpf-ninja documentation: {links}</p>
</body>
</html>
"""


def redirect_page(target: str) -> str:
    """A page that sends the reader to target, keeping the #fragment."""
    attr = html.escape(target, quote=True)
    return f"""<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8">
<title>移動しました</title>
<link rel="canonical" href="{attr}">
<script>location.replace({json.dumps(target)} + location.hash);</script>
<meta http-equiv="refresh" content="0; url={attr}">
</head>
<body>
<p>このページは移動しました。<a href="{attr}">新しいページ</a>をご覧ください。</p>
</body>
</html>
"""


def write_legacy_redirects(site_dir: Path, list_file: Path) -> None:
    """Before the site had a book per language, the Japanese pages were at
    the site root. list_file names those pages; each gets a page at its old
    path that goes to ja/<same path>. A line "old new" sends a page that
    no longer exists to ja/<new>, the page that took over its subject."""
    count = 0
    for line in list_file.read_text(encoding="utf-8").splitlines():
        fields = line.split()
        if not fields:
            continue
        old, new = fields[0], fields[-1]
        if not (site_dir / "ja" / new).is_file():
            print(f"::warning::legacy URL {old} has no page ja/{new}; no redirect written", flush=True)
            continue
        dest = site_dir / old
        if dest.exists():
            raise FileExistsError(f"legacy URL {old} collides with a generated file")
        target = posixpath.relpath(f"ja/{new}", posixpath.dirname(old) or ".")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(redirect_page(target), encoding="utf-8")
        count += 1
    print(f"Redirects from old URLs: {count}")
