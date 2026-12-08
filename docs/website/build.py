#!/usr/bin/env python3
"""Build an mdBook documentation site for bpf-ninja from docs/OUTLINE.md."""
from __future__ import annotations

import html
import os
import posixpath
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote, unquote

ROOT = Path(__file__).resolve().parents[2]
REPO_URL = "https://github.com/takehaya/bpf-ninja"
REPO_BLOB_URL = f"{REPO_URL}/blob/main/"
REPO_TREE_URL = f"{REPO_URL}/tree/main/"

FIG_DEF_RE = re.compile(
    r'^!\[([^\]]*)\]\(([^)]*figures/svg/([^/)]+\.svg))\)\{([^}]*)\}\s*$'
)
FIG_REF_RE = re.compile(r'^(図)?\[-@fig:([\w-]+)\]$')
MD_LINK_RE = re.compile(r'^(!?)\[((?:[^\]`]|`+[^`]*?`+)*)\]\(([^)\s]+(?:\s+"[^"]*")?)\)$')
INLINE_TOKEN_RE = re.compile(
    r'(`+[^`]*?`+)'
    r'|(!?\[(?:[^\]`]|`+[^`]*?`+)*\]\([^)\s]+(?:\s+"[^"]*")?\))'
    r'|((?:図)?\[-@fig:[\w-]+\])'
)
FENCE_RE = re.compile(r'^\s*(`{3,}|~{3,})')


@dataclass
class PageEntry:
    title: str
    repo_path: str
    summary: str
    part_num: int
    staged_path: str


@dataclass
class ChapterGroup:
    title: str
    staged_path: str
    pages: list[PageEntry] = field(default_factory=list)


@dataclass
class PartEntry:
    number: int
    title: str
    chapters: list[ChapterGroup] = field(default_factory=list)
    pages: list[PageEntry] = field(default_factory=list)


def derive_staged_path(repo_path: str) -> str:
    p = Path(repo_path)
    parts = p.parts

    if repo_path == "docs/ja/README.md":
        return "intro.md"
    if len(parts) >= 3 and parts[0] == "docs" and parts[1] == "ja":
        rel = Path(*parts[2:])
        if rel.name == "README.md":
            return (rel.parent / "overview.md").as_posix()
        return rel.as_posix()
    if len(parts) >= 3 and parts[0] == "docs" and parts[1] == "publications":
        rel = Path(*parts[1:])
        if rel.name == "README.md":
            return (rel.parent / "overview.md").as_posix()
        return rel.as_posix()
    if len(parts) == 3 and parts[0] == "pkg" and parts[2].startswith("README"):
        return f"packages/{parts[1]}.md"
    if repo_path == "spec/lean/DECISIONS.md":
        return "spec/lean-decisions.md"

    clean = p.with_suffix(".md").as_posix()
    if clean.endswith("/README.md") or clean == "README.md":
        clean = clean[:-len("README.md")] + "overview.md"
    return clean


def parse_outline(outline_path: Path) -> tuple[str, PageEntry, list[PartEntry]]:
    lines = outline_path.read_text(encoding="utf-8").splitlines()
    book_title = "bpf-ninja ドキュメント"
    if lines and lines[0].startswith("# "):
        raw_title = lines[0][2:].strip()
        book_title = re.sub(r"構成$", "", raw_title).strip() or book_title

    intro: PageEntry | None = None
    parts: list[PartEntry] = []
    current_part: PartEntry | None = None
    current_chapter: ChapterGroup | None = None
    chapter_counter = 0

    for line in lines[1:]:
        stripped = line.strip()
        if not stripped:
            continue

        if current_part is None and intro is None:
            m_intro = re.match(r'^\[([^\]]+)\]\(([^)]+)\)$', stripped)
            if m_intro:
                repo_path = m_intro.group(2).strip()
                intro = PageEntry(
                    title=m_intro.group(1).strip(),
                    repo_path=repo_path,
                    summary="",
                    part_num=0,
                    staged_path=derive_staged_path(repo_path),
                )
                continue

        m_part = re.match(r'^##\s+Part\s+(\d+):\s+(.+)$', stripped)
        if m_part:
            current_part = PartEntry(
                number=int(m_part.group(1)),
                title=f"Part {m_part.group(1)}: {m_part.group(2).strip()}",
            )
            parts.append(current_part)
            current_chapter = None
            chapter_counter = 0
            continue

        m_ch = re.match(r'^###\s+(.+)$', stripped)
        if m_ch and current_part is not None:
            chapter_counter += 1
            current_chapter = ChapterGroup(
                title=m_ch.group(1).strip(),
                staged_path=f"part{current_part.number}-ch{chapter_counter}.md",
            )
            current_part.chapters.append(current_chapter)
            continue

        m_item = re.match(
            r'^-\s+\[([^\]]+)\]\(([^)]+)\)(?:\s*\|\s*(.*))?$', stripped
        )
        if m_item and current_part is not None:
            repo_path = m_item.group(2).strip()
            entry = PageEntry(
                title=m_item.group(1).strip(),
                repo_path=repo_path,
                summary=(m_item.group(3) or "").strip(),
                part_num=current_part.number,
                staged_path=derive_staged_path(repo_path),
            )
            if current_chapter is not None:
                current_chapter.pages.append(entry)
            else:
                current_part.pages.append(entry)
            continue

    if intro is None:
        raise ValueError("OUTLINE.md missing intro entry [title](path)")
    if not parts:
        raise ValueError("OUTLINE.md has no Part sections")

    all_pages = iter_all_pages(intro, parts)
    seen_repo: set[str] = set()
    seen_staged: set[str] = set()
    for page in all_pages:
        if not (ROOT / page.repo_path).is_file():
            raise FileNotFoundError(f"OUTLINE.md references missing file: {page.repo_path}")
        if page.repo_path in seen_repo:
            raise ValueError(f"Duplicate repo path in OUTLINE.md: {page.repo_path}")
        if page.staged_path in seen_staged:
            raise ValueError(f"Duplicate staged path derived: {page.staged_path} ({page.repo_path})")
        seen_repo.add(page.repo_path)
        seen_staged.add(page.staged_path)

    return book_title, intro, parts


def iter_all_pages(intro: PageEntry, parts: list[PartEntry]) -> list[PageEntry]:
    result = [intro]
    for part in parts:
        for page in part.pages:
            result.append(page)
        for ch in part.chapters:
            for page in ch.pages:
                result.append(page)
    return result


def scan_figures_in_markdown(md_text: str) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    fence: str | None = None
    for line in md_text.splitlines():
        m_fence = FENCE_RE.match(line)
        if m_fence:
            marker = m_fence.group(1)
            if fence is None:
                fence = marker
            elif marker[0] == fence[0] and len(marker) >= len(fence):
                fence = None
            continue
        if fence is not None:
            continue
        m_fig = FIG_DEF_RE.match(line)
        if m_fig:
            svg_name = m_fig.group(3)
            attrs = m_fig.group(4)
            m_id = re.search(r'#fig:([\w-]+)', attrs)
            if not m_id:
                raise ValueError(f"Figure missing #fig: id: {line}")
            found.append((m_id.group(1), svg_name))
    return found


def format_caption_html(caption: str) -> str:
    escaped = html.escape(caption, quote=False)
    return re.sub(r'`([^`]+)`', r'<code>\1</code>', escaped)


def render_figure_html(
    caption: str, rel_src: str, attrs: str, fig_num: str, fig_id: str
) -> str:
    style_attr = ""
    m_width = re.search(r'width=([0-9.]+)mm', attrs)
    if m_width:
        mm_val = float(m_width.group(1))
        px_val = int(round(mm_val * 4.4))
        style_attr = f' style="max-width: min(100%, {px_val}px);"'
    alt_escaped = html.escape(caption, quote=True)
    cap_html = format_caption_html(caption)
    return (
        f'<figure id="fig-{fig_id}" class="book-figure">\n'
        f'  <img src="{rel_src}" alt="{alt_escaped}" loading="lazy"{style_attr}>\n'
        f'  <figcaption><span class="fig-num">図 {fig_num}</span>{cap_html}</figcaption>\n'
        f'</figure>'
    )


def posix_relpath(target_staged: str, current_staged: str) -> str:
    cur_dir = posixpath.dirname(current_staged) or "."
    return posixpath.relpath(target_staged, cur_dir)


def rewrite_link_target(
    raw_target: str,
    orig_repo_path: str,
    current_staged: str,
    repo_to_staged: dict[str, str],
) -> str:
    target = raw_target.strip()
    title_suffix = ""
    m_title = re.match(r'^(\S+)(\s+"[^"]*")$', target)
    if m_title:
        target = m_title.group(1)
        title_suffix = m_title.group(2)

    if target.startswith("<") and target.endswith(">"):
        target = target[1:-1]

    if (
        not target
        or target.startswith("#")
        or target.startswith("http://")
        or target.startswith("https://")
        or target.startswith("mailto:")
    ):
        return raw_target

    if "#" in target:
        path_part, frag = target.split("#", 1)
        frag_suffix = f"#{frag}"
    else:
        path_part = target
        frag_suffix = ""

    if not path_part:
        return raw_target

    src_dir = (ROOT / orig_repo_path).parent
    resolved = (src_dir / unquote(path_part)).resolve()
    try:
        rel_repo = resolved.relative_to(ROOT).as_posix()
    except ValueError as exc:
        raise ValueError(
            f"{orig_repo_path}: link escapes repository root: {raw_target}"
        ) from exc

    if rel_repo in repo_to_staged:
        rel_staged = posix_relpath(repo_to_staged[rel_repo], current_staged)
        return f"{rel_staged}{frag_suffix}{title_suffix}"

    if resolved.is_dir():
        readme_rel = f"{rel_repo}/README.md" if rel_repo != "." else "README.md"
        if readme_rel in repo_to_staged:
            rel_staged = posix_relpath(repo_to_staged[readme_rel], current_staged)
            return f"{rel_staged}{frag_suffix}{title_suffix}"
        if rel_repo == ".":
            return f"{REPO_URL}{title_suffix}"
        return f"{REPO_TREE_URL}{rel_repo}{frag_suffix}{title_suffix}"

    if resolved.is_file():
        return f"{REPO_BLOB_URL}{rel_repo}{frag_suffix}{title_suffix}"

    raise FileNotFoundError(
        f"{orig_repo_path}: broken relative link target {raw_target!r} (resolved to {rel_repo})"
    )


def transform_inline_line(
    line: str,
    orig_repo_path: str,
    current_staged: str,
    fig_index: dict[str, tuple[str, str]],
    repo_to_staged: dict[str, str],
) -> str:
    def repl_token(match: re.Match[str]) -> str:
        code_span, md_link, fig_ref = match.group(1), match.group(2), match.group(3)
        if code_span is not None:
            return code_span
        if fig_ref is not None:
            m_fig = FIG_REF_RE.match(fig_ref)
            assert m_fig is not None
            prefix = m_fig.group(1) or ""
            fig_id = m_fig.group(2)
            if fig_id not in fig_index:
                raise ValueError(f"{orig_repo_path}: unknown figure reference @fig:{fig_id}")
            fig_num, target_staged = fig_index[fig_id]
            label = f"{prefix}{fig_num}" if prefix else fig_num
            if target_staged == current_staged:
                return f"[{label}](#fig-{fig_id})"
            rel_target = posix_relpath(target_staged, current_staged)
            return f"[{label}]({rel_target}#fig-{fig_id})"
        assert md_link is not None
        m_link = MD_LINK_RE.match(md_link)
        assert m_link is not None
        bang, label, target = m_link.group(1), m_link.group(2), m_link.group(3)
        if bang == "!":
            return md_link
        new_target = rewrite_link_target(
            target, orig_repo_path, current_staged, repo_to_staged
        )
        return f"[{label}]({new_target})"

    return INLINE_TOKEN_RE.sub(repl_token, line)


def transform_markdown(
    md_text: str,
    orig_repo_path: str,
    current_staged: str,
    fig_index: dict[str, tuple[str, str]],
    repo_to_staged: dict[str, str],
) -> str:
    out_lines: list[str] = []
    fence: str | None = None

    for line in md_text.splitlines():
        m_fence = FENCE_RE.match(line)
        if m_fence:
            marker = m_fence.group(1)
            if fence is None:
                fence = marker
            elif marker[0] == fence[0] and len(marker) >= len(fence):
                fence = None
            out_lines.append(line)
            continue

        if fence is not None:
            out_lines.append(line)
            continue

        m_fig = FIG_DEF_RE.match(line)
        if m_fig:
            caption = m_fig.group(1)
            svg_name = m_fig.group(3)
            attrs = m_fig.group(4)
            m_id = re.search(r'#fig:([\w-]+)', attrs)
            if not m_id:
                raise ValueError(f"{orig_repo_path}: figure missing #fig: id: {line}")
            fig_id = m_id.group(1)
            fig_num, _ = fig_index[fig_id]
            rel_src = posix_relpath(f"figures/svg/{svg_name}", current_staged)
            out_lines.append(
                render_figure_html(caption, rel_src, attrs, fig_num, fig_id)
            )
            continue

        out_lines.append(
            transform_inline_line(
                line,
                orig_repo_path,
                current_staged,
                fig_index,
                repo_to_staged,
            )
        )

    return "\n".join(out_lines) + "\n"


def normalize_and_verify_built_site(
    site_dir: Path,
    fig_index: dict[str, tuple[str, str]],
    referenced_svgs: set[str],
) -> None:
    html_files = sorted(site_dir.rglob("*.html"))
    assert html_files, "No HTML files generated in build/site"

    index_html = (site_dir / "index.html").read_text(encoding="utf-8")
    assert 'name="robots"' not in index_html or "noindex" not in index_html, (
        "Unexpected noindex meta tag in index.html"
    )
    robots_txt = (site_dir / "robots.txt").read_text(encoding="utf-8")
    assert "Disallow: /" not in robots_txt, "robots.txt must allow indexing"
    assert (site_dir / ".nojekyll").is_file(), "Missing .nojekyll"

    ids_by_page: dict[str, set[str]] = {}
    collapsed_id_map: dict[str, dict[str, str]] = {}
    all_fig_anchors: set[str] = set()
    errors: list[str] = []

    for html_path in html_files:
        rel_html = html_path.relative_to(site_dir).as_posix()
        if rel_html == "print.html":
            continue
        content = html_path.read_text(encoding="utf-8")
        stripped_code = re.sub(r'<(pre|code)\b[^>]*>.*?</\1>', "", content, flags=re.S)
        for token in ("[-@fig:", "{#fig:"):
            if token in stripped_code:
                errors.append(f"{rel_html}: leftover figure syntax {token!r}")

        page_ids = set(re.findall(r'\bid="([^"]+)"', content))
        ids_by_page[rel_html] = page_ids
        cmap: dict[str, str] = {}
        for pid in page_ids:
            collapsed = re.sub(r'-+', '-', pid)
            cmap.setdefault(collapsed, pid)
        collapsed_id_map[rel_html] = cmap
        for pid in page_ids:
            if pid.startswith("fig-"):
                all_fig_anchors.add(pid)

    expected_fig_anchors = {f"fig-{fid}" for fid in fig_index}
    missing_figs = sorted(expected_fig_anchors - all_fig_anchors)
    if missing_figs:
        errors.append(f"Missing figure anchors in HTML: {missing_figs[:10]}")

    for svg_name in sorted(referenced_svgs):
        if not (site_dir / "figures" / "svg" / svg_name).is_file():
            errors.append(f"Missing copied SVG in build/site/figures/svg/{svg_name}")

    href_re = re.compile(r'href="([^"]+)"')
    for html_path in html_files:
        rel_html = html_path.relative_to(site_dir).as_posix()
        if rel_html in ("print.html", "404.html"):
            continue
        content = html_path.read_text(encoding="utf-8")
        changed = False

        def check_and_fix_href(match: re.Match[str]) -> str:
            nonlocal changed
            href = match.group(1)
            if (
                href.startswith("http://")
                or href.startswith("https://")
                or href.startswith("mailto:")
                or href.startswith("javascript:")
                or href.startswith("data:")
            ):
                return match.group(0)

            if "#" in href:
                page_part, raw_frag = href.split("#", 1)
            else:
                page_part, raw_frag = href, ""

            if not page_part:
                target_rel = rel_html
            else:
                if page_part.startswith("/"):
                    return match.group(0)
                cur_dir = posixpath.dirname(rel_html)
                joined = posixpath.normpath(
                    posixpath.join(cur_dir, unquote(page_part)) if cur_dir else unquote(page_part)
                )
                if not (site_dir / joined).is_file():
                    errors.append(f"{rel_html}: broken internal href {href!r}")
                    return match.group(0)
                if not joined.endswith(".html"):
                    return match.group(0)
                target_rel = joined

            if not raw_frag:
                return match.group(0)

            frag = unquote(raw_frag)
            target_ids = ids_by_page.get(target_rel, set())
            if frag in target_ids:
                return match.group(0)

            collapsed = re.sub(r'-+', '-', frag)
            mapped = collapsed_id_map.get(target_rel, {}).get(collapsed)
            if mapped:
                changed = True
                encoded = quote(mapped, safe="-_.:")
                new_href = f"{page_part}#{encoded}" if page_part else f"#{encoded}"
                return f'href="{new_href}"'

            errors.append(
                f"{rel_html}: broken anchor {href!r} (target={target_rel}, fragment={frag!r})"
            )
            return match.group(0)

        new_content = href_re.sub(check_and_fix_href, content)
        if changed:
            html_path.write_text(new_content, encoding="utf-8")

    if errors:
        sys.exit("\n".join(errors))


def main() -> None:
    book_title, intro, parts = parse_outline(ROOT / "docs" / "OUTLINE.md")
    all_pages = iter_all_pages(intro, parts)
    repo_to_staged = {page.repo_path: page.staged_path for page in all_pages}

    work_dir = ROOT / "build" / "mdbook-work"
    src_dir = work_dir / "src"
    site_dir = ROOT / "build" / "site"

    if work_dir.exists():
        shutil.rmtree(work_dir)
    if site_dir.exists():
        shutil.rmtree(site_dir)
    src_dir.mkdir(parents=True)

    raw_texts = {
        page.repo_path: (ROOT / page.repo_path).read_text(encoding="utf-8")
        for page in all_pages
    }

    # Pass 1: Index all figures in reading order
    fig_index: dict[str, tuple[str, str]] = {}
    fig_counters: dict[int, int] = {}
    referenced_svgs: set[str] = set()

    for page in all_pages:
        for fig_id, svg_name in scan_figures_in_markdown(raw_texts[page.repo_path]):
            if fig_id in fig_index:
                raise ValueError(f"Duplicate figure id: {fig_id}")
            svg_src = ROOT / "docs" / "figures" / "svg" / svg_name
            if not svg_src.is_file():
                raise FileNotFoundError(
                    f"{page.repo_path}: missing SVG {svg_src.relative_to(ROOT)} (run `make figures`)"
                )
            fig_counters[page.part_num] = fig_counters.get(page.part_num, 0) + 1
            fig_index[fig_id] = (
                f"{page.part_num}.{fig_counters[page.part_num]}",
                page.staged_path,
            )
            referenced_svgs.add(svg_name)

    # Copy referenced SVGs into src/figures/svg/
    if referenced_svgs:
        svg_dest_dir = src_dir / "figures" / "svg"
        svg_dest_dir.mkdir(parents=True, exist_ok=True)
        for svg_name in sorted(referenced_svgs):
            shutil.copy2(
                ROOT / "docs" / "figures" / "svg" / svg_name,
                svg_dest_dir / svg_name,
            )

    # Pass 2: Stage transformed Markdown files
    for page in all_pages:
        rendered = transform_markdown(
            raw_texts[page.repo_path],
            page.repo_path,
            page.staged_path,
            fig_index,
            repo_to_staged,
        )
        dest = src_dir / page.staged_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(rendered, encoding="utf-8")

    # Generate chapter overview landing pages
    for part in parts:
        for ch in part.chapters:
            ch_lines = [
                f"# {ch.title}",
                "",
                "## この章の構成",
                "",
                "| ページ | 概要 |",
                "|---|---|",
            ]
            for page in ch.pages:
                rel_link = posix_relpath(page.staged_path, ch.staged_path)
                ch_lines.append(f"| [{page.title}]({rel_link}) | {page.summary} |")
            ch_lines.append("")
            dest = src_dir / ch.staged_path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text("\n".join(ch_lines), encoding="utf-8")

    # Copy custom CSS
    shutil.copy2(ROOT / "docs" / "website" / "custom.css", work_dir / "custom.css")

    # Write SUMMARY.md. Each part is a draft chapter (it has no page of its
    # own) so that mdBook renders a fold toggle for it; `# Part` headings
    # cannot be folded.
    summary_lines = [
        "# Summary",
        "",
        f"[{intro.title}]({intro.staged_path})",
        "",
    ]
    for part in parts:
        summary_lines.append(f"- [{part.title}]()")
        for page in part.pages:
            summary_lines.append(f"  - [{page.title}]({page.staged_path})")
        for ch in part.chapters:
            summary_lines.append(f"  - [{ch.title}]({ch.staged_path})")
            for page in ch.pages:
                summary_lines.append(f"    - [{page.title}]({page.staged_path})")
    summary_lines.append("")
    (src_dir / "SUMMARY.md").write_text("\n".join(summary_lines), encoding="utf-8")

    site_url = os.environ.get("MDBOOK_SITE_URL", "/")
    if not site_url.endswith("/"):
        site_url += "/"

    book_toml = f'''[book]
title = "{book_title}"
authors = ["Takeru Hayasaka"]
language = "ja"
src = "src"

[build]
build-dir = "{site_dir}"
create-missing = false

[output.html]
no-section-label = true
site-url = "{site_url}"
git-repository-url = "{REPO_URL}"
additional-css = ["custom.css"]
default-theme = "light"
preferred-dark-theme = "navy"

[output.html.fold]
enable = true
level = 0

[output.html.search]
enable = true
limit-results = 30
'''
    (work_dir / "book.toml").write_text(book_toml, encoding="utf-8")

    subprocess.run(["mdbook", "build", str(work_dir)], check=True)

    (site_dir / "robots.txt").write_text("User-agent: *\nAllow: /\n", encoding="utf-8")
    (site_dir / ".nojekyll").write_text("", encoding="utf-8")

    normalize_and_verify_built_site(site_dir, fig_index, referenced_svgs)
    print(
        f"mdBook build complete: {len(all_pages)} pages, "
        f"{len(fig_index)} figures -> {site_dir.relative_to(ROOT)}/"
    )


if __name__ == "__main__":
    main()
