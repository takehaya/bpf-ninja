#!/usr/bin/env python3
"""Check Japanese and English documentation pages for ASD-STE100-inspired prose density.

Measures paragraph length, list-item length, table-cell length, and single-sentence
length outside fenced code blocks. Inline code spans and Markdown link targets are
normalized so long CLI flags, filter expressions, or URLs do not cause false positives.

With no paths given, checks every hand-written page listed in docs/OUTLINE.md and
docs/OUTLINE.en.md (skipping generated references and frozen publications). Pass one
or more paths to check only those files. With --strict, any reported violation fails.
"""
from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path

from outline import has_outline, parse_outline

SKIP_PREFIXES = (
    "docs/ja/cli/generated/",
    "docs/en/cli/generated/",
    "docs/publications/",
    "spec/lean/",
    "docs/en/spec/",
    "tools/regionval/",
)

FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
HEADING_RE = re.compile(r"^#{1,6}\s")
FIG_DEF_RE = re.compile(
    r"^!\[([^\]]*)\]\(([^)]*figures/svg/([^/)]+\.svg))\)\{([^}]*)\}\s*$"
)
HTML_COMMENT_RE = re.compile(r"^\s*<!--.*-->\s*$")
TABLE_SEP_RE = re.compile(r"^\|?(?:\s*:?-{3,}:?\s*\|)+\s*$")
LIST_ITEM_RE = re.compile(r"^(\s*)(?:[-*+]|\d+\.)\s+(.*)$")
BLOCKQUOTE_RE = re.compile(r"^>\s?(.*)$")

FIG_REF_RE = re.compile(r"(図)?\[-@fig:[\w-]+\]")
MD_LINK_RE = re.compile(r"!?\[((?:[^\]`]|`+[^`]*?`+)*)\]\([^)\s]+(?:\s+\"[^\"]*\")?\)")
CODE_SPAN_RE = re.compile(r"(`+)(.+?)\1")
BOLD_RE = re.compile(r"\*\*[^*\n]+\*\*")
DISALLOWED_SYMBOL_RE = re.compile(r"[—―…“”‘’「」『』]")
JA_BAAI_DESU_RE = re.compile(r"場合です。(?:\s|$)")
DANGEROUS_DEVNULL_RE = re.compile(r"(?:^|[\s`\"'])(?:-w|--write)(?:=|\s+)/dev/null\b")
RAW_MD_LINK_RE = re.compile(r"(?<!\!)\[((?:[^\]`]|`+[^`]*?`+)*)\]\(([^)\s]+(?:\s+\"[^\"]*\")?)\)")
RAW_MD_LABEL_RE = re.compile(r"\.md(?:\s*§[\d.]+)?$")
EN_JA_DECISIONS_TARGET_RE = re.compile(r"(?:^|/)spec/lean/DECISIONS\.md(?:#|$)")

# Protect abbreviations and decimal/version numbers before splitting English sentences.
EN_ABBREV_RE = re.compile(
    r"\b(?:e\.g|i\.e|vs|cf|etc|Fig|Sec|No|al|dr|mr|ms|st)\.",
    re.IGNORECASE,
)
EN_DECIMAL_RE = re.compile(r"(?<=\d)\.(?=\d)")
EN_SENT_SPLIT_RE = re.compile(r"[.!?](?:\s+|$)")


@dataclass(frozen=True)
class Limits:
    para_sents: int
    para_size: int
    item_sents: int
    item_size: int
    cell_sents: int
    cell_size: int
    sent_size: int
    section_paras: int
    section_size: int
    section_item_size: int
    unit: str


LIMITS: dict[str, Limits] = {
    "ja": Limits(
        para_sents=6,
        para_size=320,
        item_sents=4,
        item_size=240,
        cell_sents=4,
        cell_size=220,
        sent_size=110,
        section_paras=7,
        section_size=1800,
        section_item_size=700,
        unit="chars",
    ),
    "en": Limits(
        para_sents=6,
        para_size=120,
        item_sents=4,
        item_size=90,
        cell_sents=4,
        cell_size=80,
        sent_size=30,
        section_paras=7,
        section_size=700,
        section_item_size=280,
        unit="words",
    ),
}


@dataclass(frozen=True)
class Block:
    kind: str  # "para", "item", "cell"
    line: int
    text: str


@dataclass(frozen=True)
class Violation:
    path: str
    line: int
    kind: str
    reasons: tuple[str, ...]
    preview: str


def infer_lang(path: str) -> str:
    norm = path.replace("\\", "/")
    if norm.startswith("docs/ja/") or "/docs/ja/" in norm:
        return "ja"
    if norm.endswith(".ja.md") or norm.endswith("/DECISIONS.md") or norm == "spec/lean/DECISIONS.md":
        return "ja"
    return "en"


def split_table_row(line: str) -> list[str]:
    """Split a Markdown table row into cells on unescaped '|' outside inline code."""
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|") and not s.endswith("\\|"):
        s = s[:-1]

    cells: list[str] = []
    buf: list[str] = []
    i = 0
    in_code: int = 0
    while i < len(s):
        ch = s[i]
        if ch == "`":
            j = i
            while j < len(s) and s[j] == "`":
                j += 1
            ticks = j - i
            if in_code == 0:
                in_code = ticks
            elif in_code == ticks:
                in_code = 0
            buf.append(s[i:j])
            i = j
            continue
        if in_code == 0 and ch == "\\" and i + 1 < len(s) and s[i + 1] == "|":
            buf.append("|")
            i += 2
            continue
        if in_code == 0 and ch == "|":
            cells.append("".join(buf).strip())
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    cells.append("".join(buf).strip())
    return cells


def extract_blocks(text: str) -> list[Block]:
    """Extract prose paragraphs, list items, and table cells outside fenced code blocks."""
    blocks: list[Block] = []
    fence: str | None = None
    in_html_comment = False
    cur_kind: str | None = None
    cur_line = 0
    cur_lines: list[str] = []

    def flush() -> None:
        nonlocal cur_kind, cur_line, cur_lines
        if cur_kind is not None and cur_lines:
            blocks.append(Block(cur_kind, cur_line, " ".join(cur_lines).strip()))
        cur_kind = None
        cur_line = 0
        cur_lines = []

    for lineno, raw_line in enumerate(text.splitlines(), 1):
        m_fence = FENCE_RE.match(raw_line)
        if fence is None:
            if m_fence:
                flush()
                fence = m_fence.group(1)
                continue
        else:
            if (
                m_fence
                and m_fence.group(1)[0] == fence[0]
                and len(m_fence.group(1)) >= len(fence)
                and not raw_line.strip()[len(m_fence.group(1)):]
            ):
                fence = None
            continue

        stripped = raw_line.strip()
        if in_html_comment:
            if "-->" in stripped:
                in_html_comment = False
            continue
        if stripped.startswith("<!--"):
            flush()
            if "-->" not in stripped:
                in_html_comment = True
            continue
        if HTML_COMMENT_RE.match(raw_line):
            flush()
            continue

        if not stripped:
            flush()
            continue

        if HEADING_RE.match(stripped) or FIG_DEF_RE.match(stripped):
            flush()
            continue

        if stripped.startswith("|") and stripped.endswith("|"):
            flush()
            if TABLE_SEP_RE.match(stripped):
                continue
            for cell in split_table_row(stripped):
                if cell:
                    blocks.append(Block("cell", lineno, cell))
            continue

        if stripped.startswith("<") and stripped.endswith(">"):
            flush()
            continue

        m_list = LIST_ITEM_RE.match(raw_line)
        if m_list:
            flush()
            cur_kind = "item"
            cur_line = lineno
            cur_lines = [m_list.group(2).strip()]
            continue

        m_quote = BLOCKQUOTE_RE.match(stripped)
        if m_quote:
            body = m_quote.group(1).strip()
            if not body:
                flush()
                continue
            if cur_kind != "para":
                flush()
                cur_kind = "para"
                cur_line = lineno
            cur_lines.append(body)
            continue

        if cur_kind == "item" and raw_line.startswith((" ", "\t")):
            cur_lines.append(stripped)
            continue

        if cur_kind == "para":
            cur_lines.append(stripped)
        else:
            flush()
            cur_kind = "para"
            cur_line = lineno
            cur_lines = [stripped]

    flush()
    return blocks


def normalize_text(text: str, lang: str) -> str:
    """Normalize inline code, links, and figure refs so syntax overhead does not skew counts."""
    s = FIG_REF_RE.sub("図1" if lang == "ja" else "Figure 1", text)
    # Strip link targets while preserving visible labels (handles nested code spans in labels).
    s = MD_LINK_RE.sub(r"\1", s)
    # Replace inline code spans with a fixed short placeholder.
    s = CODE_SPAN_RE.sub("CODE", s)
    return " ".join(s.split())


def split_sentences(norm_text: str, lang: str) -> list[str]:
    if not norm_text:
        return []
    if lang == "ja":
        parts = [p.strip() for p in norm_text.split("。") if p.strip()]
        return parts
    masked = EN_ABBREV_RE.sub(lambda m: m.group(0).replace(".", "\u0000"), norm_text)
    masked = EN_DECIMAL_RE.sub("\u0000", masked)
    parts = [p.replace("\u0000", ".").strip() for p in EN_SENT_SPLIT_RE.split(masked) if p.strip()]
    return parts


def measure(norm_text: str, lang: str) -> int:
    if lang == "ja":
        return len(norm_text)
    return len(norm_text.split())


def extract_headings(text: str) -> list[tuple[int, str]]:
    """Extract (1-based line number, heading text) for ATX headings outside fenced code blocks."""
    headings: list[tuple[int, str]] = []
    fence: str | None = None
    for lineno, raw_line in enumerate(text.splitlines(), 1):
        m_fence = FENCE_RE.match(raw_line)
        if fence is None:
            if m_fence:
                fence = m_fence.group(1)
                continue
            stripped = raw_line.strip()
            if HEADING_RE.match(stripped):
                headings.append((lineno, stripped))
        else:
            if (
                m_fence
                and m_fence.group(1)[0] == fence[0]
                and len(m_fence.group(1)) >= len(fence)
                and not raw_line.strip()[len(m_fence.group(1)):]
            ):
                fence = None
    return headings


def check_text(text: str, path: str, lang: str | None = None) -> list[Violation]:
    lang = lang or infer_lang(path)
    limits = LIMITS[lang]
    violations: list[Violation] = []
    for lineno, raw_line in enumerate(text.splitlines(), 1):
        if DANGEROUS_DEVNULL_RE.search(raw_line):
            preview = raw_line.strip()[:72] + ("..." if len(raw_line.strip()) > 72 else "")
            violations.append(
                Violation(
                    path=path,
                    line=lineno,
                    kind="line",
                    reasons=("dangerous -w /dev/null (use --null-output)",),
                    preview=preview,
                )
            )
    blocks = extract_blocks(text)

    for block in blocks:
        norm = normalize_text(block.text, lang)
        if not norm:
            continue
        sents = split_sentences(norm, lang)
        sent_count = len(sents)
        block_size = measure(norm, lang)
        max_sent_size = max((measure(s, lang) for s in sents), default=0)

        if block.kind == "para":
            max_sents, max_size = limits.para_sents, limits.para_size
        elif block.kind == "item":
            max_sents, max_size = limits.item_sents, limits.item_size
        else:
            max_sents, max_size = limits.cell_sents, limits.cell_size

        reasons: list[str] = []
        if BOLD_RE.search(norm):
            reasons.append("bold emphasis (**...**)")
        m_sym = DISALLOWED_SYMBOL_RE.search(norm)
        if m_sym:
            reasons.append(f"disallowed symbol ({m_sym.group(0)})")
        if lang == "ja" and block.kind == "item" and JA_BAAI_DESU_RE.search(norm):
            reasons.append("unnatural list-item copula (場合です。)")
        for m_link in RAW_MD_LINK_RE.finditer(block.text):
            raw_label = m_link.group(1).strip()
            clean_label = CODE_SPAN_RE.sub(r"\2", raw_label).strip()
            raw_target = m_link.group(2).split()[0]
            if RAW_MD_LABEL_RE.search(clean_label):
                reasons.append(f"raw .md filename in link label ({clean_label})")
                break
            if lang == "en" and EN_JA_DECISIONS_TARGET_RE.search(raw_target):
                reasons.append("English page links to JA spec/lean/DECISIONS.md (use lean-decisions.md)")
                break
        if sent_count > max_sents:
            reasons.append(f"{sent_count} sentences > {max_sents}")
        if block_size > max_size:
            reasons.append(f"{block_size} {limits.unit} > {max_size}")
        if max_sent_size > limits.sent_size:
            reasons.append(f"longest sentence {max_sent_size} {limits.unit} > {limits.sent_size}")

        if reasons:
            preview = block.text[:72] + ("..." if len(block.text) > 72 else "")
            violations.append(
                Violation(
                    path=path,
                    line=block.line,
                    kind=block.kind,
                    reasons=tuple(reasons),
                    preview=preview,
                )
            )

    # Leaf-section density check: prose/list volume between consecutive ATX headings.
    headings = extract_headings(text)
    if not headings or headings[0][0] > 1:
        headings = [(1, "(document start)")] + headings
    prose_blocks = [b for b in blocks if b.kind in ("para", "item")]
    for idx, (h_line, h_text) in enumerate(headings):
        next_line = headings[idx + 1][0] if idx + 1 < len(headings) else 10**9
        sec_blocks = [b for b in prose_blocks if h_line <= b.line < next_line]
        para_count = sum(1 for b in sec_blocks if b.kind == "para")
        sec_size = sum(measure(normalize_text(b.text, lang), lang) for b in sec_blocks)
        item_size = sum(
            measure(normalize_text(b.text, lang), lang)
            for b in sec_blocks
            if b.kind == "item"
        )
        sec_reasons: list[str] = []
        if para_count > limits.section_paras:
            sec_reasons.append(f"{para_count} paragraphs > {limits.section_paras}")
        if sec_size > limits.section_size:
            sec_reasons.append(f"{sec_size} {limits.unit} > {limits.section_size}")
        if item_size > limits.section_item_size:
            sec_reasons.append(
                f"list volume {item_size} {limits.unit} > {limits.section_item_size}"
            )
        if sec_reasons:
            preview = h_text[:72] + ("..." if len(h_text) > 72 else "")
            violations.append(
                Violation(
                    path=path,
                    line=h_line,
                    kind="section",
                    reasons=tuple(sec_reasons),
                    preview=preview,
                )
            )

    return violations


def collect_outline_pages(src_root: Path) -> list[tuple[Path, str, str]]:
    pages: list[tuple[Path, str, str]] = []
    seen: set[str] = set()
    for lang in ("ja", "en"):
        if not has_outline(src_root, lang):
            continue
        outline = parse_outline(src_root, lang)
        for page in outline.pages():
            if not page.exists:
                continue
            if any(page.repo_path.startswith(p) for p in SKIP_PREFIXES):
                continue
            if page.repo_path in seen:
                continue
            seen.add(page.repo_path)
            pages.append((src_root / page.repo_path, page.repo_path, lang))
    return pages


def collect_target_pages(src_root: Path, raw_paths: list[str]) -> list[tuple[Path, str, str]]:
    if not raw_paths:
        return collect_outline_pages(src_root)
    pages: list[tuple[Path, str, str]] = []
    for raw in raw_paths:
        p = Path(raw)
        full = p if p.is_absolute() else (src_root / p)
        if not full.is_file():
            full = p.resolve()
        if not full.is_file():
            raise FileNotFoundError(f"file not found: {raw}")
        try:
            rel = full.resolve().relative_to(src_root.resolve()).as_posix()
        except ValueError:
            rel = raw
        pages.append((full, rel, infer_lang(rel)))
    return pages


def format_report(violations: list[Violation], summary: bool) -> list[str]:
    if not violations:
        return ["  no violations"]
    if summary:
        counts: dict[str, int] = {}
        for v in violations:
            counts[v.path] = counts.get(v.path, 0) + 1
        lines = [f"  {len(violations)} violations across {len(counts)} files:"]
        for path, count in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
            lines.append(f"    {count:3d}  {path}")
        return lines
    lines = [f"  {len(violations)} violations:"]
    for v in violations:
        reason_str = ", ".join(v.reasons)
        lines.append(f"  {v.path}:{v.line} [{v.kind}] {reason_str}")
        lines.append(f"    {v.preview}")
    return lines


def run(src_root: Path, strict: bool, label: str = "") -> None:
    """Print the prose-density report for src_root; raise with strict when non-empty."""
    targets = collect_outline_pages(src_root)
    if not targets:
        return
    violations: list[Violation] = []
    for full, rel, lang in targets:
        violations.extend(check_text(full.read_text(encoding="utf-8"), rel, lang))
    head = f"Prose density{f' ({label})' if label else ''}:"
    print("\n".join([head] + format_report(violations, summary=False)), flush=True)
    if strict and violations:
        raise ValueError("prose density violations (--strict)")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "paths",
        nargs="*",
        help="optional Markdown file paths to check instead of all outline pages",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="fail with exit status 1 when any density violation is found",
    )
    parser.add_argument(
        "--summary",
        action="store_true",
        help="print per-file violation counts instead of line-by-line details",
    )
    args = parser.parse_args(argv)

    src_root = Path(__file__).resolve().parents[2]
    try:
        targets = collect_target_pages(src_root, args.paths)
    except (FileNotFoundError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 1

    violations: list[Violation] = []
    for full, rel, lang in targets:
        text = full.read_text(encoding="utf-8")
        violations.extend(check_text(text, rel, lang))

    print("Prose density:")
    for line in format_report(violations, args.summary):
        print(line)

    if args.strict and violations:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
