#!/usr/bin/env python3
"""Compare the Japanese and English documentation page by page.

Fails when docs/OUTLINE.md and docs/OUTLINE.en.md differ in shape. Otherwise
prints a report: pages that exist in only one language, and for pages that
exist in both, differences in the number of headings per level and in the
fenced code blocks (compared byte for byte, in order). With --strict, any
reported difference is a failure.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from outline import Outline, check_files, check_shape, has_outline, parse_outline

FENCE_RE = re.compile(r'^\s*(`{3,}|~{3,})')
HEADING_RE = re.compile(r'^(#{1,6})\s')


def scan(text: str) -> tuple[dict[int, int], list[str]]:
    """Count ATX headings per level and collect fenced code blocks (the
    opening line, the body and the closing line) outside of fences."""
    headings: dict[int, int] = {}
    blocks: list[str] = []
    fence: str | None = None
    current: list[str] = []
    for line in text.splitlines(keepends=True):
        m_fence = FENCE_RE.match(line)
        if fence is None:
            if m_fence:
                fence = m_fence.group(1)
                current = [line]
                continue
            m_head = HEADING_RE.match(line)
            if m_head:
                level = len(m_head.group(1))
                headings[level] = headings.get(level, 0) + 1
            continue
        current.append(line)
        if m_fence and m_fence.group(1)[0] == fence[0] and len(m_fence.group(1)) >= len(fence) \
                and not line.strip()[len(m_fence.group(1)):]:
            blocks.append("".join(current))
            fence = None
    if fence is not None:
        blocks.append("".join(current))
    return headings, blocks


def compare(src_root: Path, ja: Outline, en: Outline) -> list[str]:
    """Return the report lines; an empty list means no differences."""
    only: list[str] = []
    diffs: list[str] = []
    for jp, ep in zip(ja.pages(), en.pages()):
        if not (jp.exists and ep.exists):
            have, lack = ("ja", "en") if jp.exists else ("en", "ja")
            page = jp if jp.exists else ep
            only.append(f"  {have} only: {page.repo_path} (no {lack} page)")
            continue
        if jp.repo_path == ep.repo_path:
            continue
        jh, jb = scan((src_root / jp.repo_path).read_text(encoding="utf-8"))
        eh, eb = scan((src_root / ep.repo_path).read_text(encoding="utf-8"))
        notes: list[str] = []
        for level in sorted(set(jh) | set(eh)):
            if jh.get(level, 0) != eh.get(level, 0):
                notes.append(f"h{level}: ja {jh.get(level, 0)}, en {eh.get(level, 0)}")
        differing = [str(i + 1) for i, (a, b) in enumerate(zip(jb, eb)) if a != b]
        if len(jb) != len(eb) or differing:
            note = f"code blocks: ja {len(jb)}, en {len(eb)}"
            if differing:
                shown = ", ".join(differing[:10]) + (", ..." if len(differing) > 10 else "")
                note += f"; differing in order: #{shown}"
            notes.append(note)
        if notes:
            diffs.append(f"  {jp.repo_path} <-> {ep.repo_path}")
            diffs.extend(f"    {n}" for n in notes)
    report: list[str] = []
    if only:
        report += [f"Pages in one language only ({len(only)}):"] + only
    if diffs:
        report += ["Pages in both languages that differ in structure:"] + diffs
    return report


def run(src_root: Path, strict: bool, label: str = "") -> None:
    """Check the outlines of src_root and print the report. Raises on a shape
    mismatch, and with strict also on any reported difference."""
    if not has_outline(src_root, "en"):
        return
    ja = parse_outline(src_root, "ja")
    en = parse_outline(src_root, "en")
    check_shape(ja, en)
    check_files({"ja": ja, "en": en})
    report = compare(src_root, ja, en)
    head = f"Language parity{f' ({label})' if label else ''}:"
    print("\n".join([head] + (report or ["  no differences"])), flush=True)
    if strict and report:
        raise ValueError("language parity differences (--strict)")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--strict", action="store_true",
                        help="fail when the report lists any difference")
    args = parser.parse_args()
    try:
        run(Path(__file__).resolve().parents[2], args.strict)
    except (ValueError, FileNotFoundError) as exc:
        sys.exit(str(exc))


if __name__ == "__main__":
    main()
