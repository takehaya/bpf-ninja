"""Pages outside the books: the page map, the root page of a version, the
404 page's redirects to GitHub, and redirects from the URLs the site had
before it had a book per language."""
from __future__ import annotations

import html
import json
import posixpath
import re
from pathlib import Path

from outline import CHAPTER_RE, OUTLINE_FILES, Outline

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


FRONT_PAGES = ("intro.html", "index.html")


def page_sources(outline: Outline) -> dict[str, str]:
    """The source file of each page of one book, as a path in the repository.
    A chapter page lists its chapter, so its source is the outline. A stub has
    no source in this language and is left out, as are pages the build writes
    itself, such as print.html."""
    sources = {page.staged_path[:-3] + ".html": page.repo_path
               for page in outline.pages() if page.exists}
    if outline.intro.exists:
        sources["index.html"] = outline.intro.repo_path
    for chapter in outline.chapters():
        sources[chapter.staged_path[:-3] + ".html"] = OUTLINE_FILES[outline.lang]
    return sources


def redirect_sources(sources: dict[str, str]) -> dict[str, str]:
    """page_sources for the 404 page, which opens old revisions. A front page
    names the folder of its source, ending in "/": GitHub shows a folder with
    its README, and many earlier revisions have the folder but no README."""
    return {page: posixpath.dirname(source) + "/" if page in FRONT_PAGES else source
            for page, source in sources.items()}


def outline_headings(outline: Outline, text: str) -> dict:
    """The heading texts of the outline file as GitHub renders them, and for
    each chapter page the position of its heading among them. The version
    selector turns them into GitHub's anchors with githubAnchors. GitHub
    drops an HTML comment such as <!-- page: part1-ch3 --> but keeps the
    space before it."""
    headings: list[str] = []
    positions: list[int] = []
    in_part = False
    for line in text.splitlines():
        stripped = line.strip()
        m_heading = re.match(r"#{1,6}\s+(.*)$", stripped)
        if not m_heading:
            continue
        if re.match(r"##\s+Part\s+\d+:", stripped):
            in_part = True
        elif in_part and CHAPTER_RE.match(stripped):
            positions.append(len(headings))
        headings.append(re.sub(r"<!--.*?-->|`", "", m_heading.group(1)))
    chapters = outline.chapters()
    if len(positions) != len(chapters):
        raise ValueError(f"{OUTLINE_FILES[outline.lang]}: chapter headings do not match the outline")
    return {"headings": headings,
            "chapters": {ch.staged_path[:-3] + ".html": pos for ch, pos in zip(chapters, positions)}}


def write_not_found(site_dir: Path, script: str, config: dict) -> None:
    """Make the root 404.html, which GitHub Pages serves for every missing
    path, send the old addresses of revisions without a book to GitHub before
    the page renders. config is the argument of redirectToGitHub in script."""
    page = site_dir / "404.html"
    content = page.read_text(encoding="utf-8")
    data = json.dumps(config, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    head = content.index("<head>") + len("<head>")
    inline = f"\n<script>\n{script.strip()}\nredirectToGitHub({data});\n</script>"
    page.write_text(content[:head] + inline + content[head:], encoding="utf-8")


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
    """Open English at a language-neutral URL, even after a switch to Japanese."""
    languages = sorted(languages, key=lambda lang: lang != "en")
    target = f"{languages[0]}/"
    links = " / ".join(
        f'<a href="{lang}/" hreflang="{lang}" lang="{lang}">{LANG_NAMES[lang]}</a>'
        for lang in languages
    )
    alternates = "".join(
        f'<link rel="alternate" hreflang="{lang}" href="{lang}/">\n' for lang in languages
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>bpf-ninja documentation</title>
{alternates}<script>location.replace({json.dumps(target)} + location.search + location.hash);</script>
<noscript><meta http-equiv="refresh" content="0; url={target}"></noscript>
</head>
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
