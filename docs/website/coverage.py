#!/usr/bin/env python3
"""Report the commands and flags that no hand-written Japanese guide mentions.

Reads docs/ja/cli/generated/commands.md, the generated command reference,
and collects every subcommand and every flag name and alias. A flag counts
as mentioned when a hand-written page of Parts 1 and 2 of docs/OUTLINE.md
names it as --name or -x in its text; a subcommand counts as mentioned when
such a page has its name in an inline code span, such as `set schema`.
Fenced code blocks do not count: a flag that appears only in an example
command is not explained. The generated pages under docs/ja/cli/generated/
are not hand-written and do not count either.

Prints the report; with --strict, a non-empty report is a failure.
"""
from __future__ import annotations

import argparse
import html
import re
import sys
from pathlib import Path

from outline import parse_outline

REFERENCE = "docs/ja/cli/generated/commands.md"
GENERATED_DIR = "docs/ja/cli/generated/"
PARTS = (1, 2)
ROOT_COMMAND = "bpf-ninja"

FENCE_RE = re.compile(r'^\s*(`{3,}|~{3,})')
HEADING_RE = re.compile(r'^## (bpf-ninja(?: [\w-]+)*)\s*$')
ROW_RE = re.compile(r'^\|\s*<code>([^<]*)</code>\s*\|')
CODE_SPAN_RE = re.compile(r'(`+)(.+?)\1')


def prose(text: str) -> str:
    """The text of a page outside fenced code blocks."""
    kept: list[str] = []
    fence: str | None = None
    for line in text.splitlines():
        m_fence = FENCE_RE.match(line)
        if m_fence:
            marker = m_fence.group(1)
            if fence is None:
                fence = marker
                continue
            if marker[0] == fence[0] and len(marker) >= len(fence):
                fence = None
                continue
        if fence is None:
            kept.append(line)
    return "\n".join(kept)


def read_reference(path: Path) -> tuple[list[str], dict[str, list[str]]]:
    """The subcommand paths (without the root command) and, for each flag
    spelling (--name or -x), the commands that define it."""
    commands: list[str] = []
    flags: dict[str, list[str]] = {}
    command = None
    for line in prose(path.read_text(encoding="utf-8")).splitlines():
        m_head = HEADING_RE.match(line)
        if m_head:
            command = m_head.group(1)
            if command != ROOT_COMMAND:
                commands.append(command[len(ROOT_COMMAND) + 1:])
            continue
        m_row = ROW_RE.match(line)
        if m_row and command is not None:
            for name in html.unescape(m_row.group(1)).split(","):
                name = name.strip()
                spelled = f"-{name}" if len(name) == 1 else f"--{name}"
                flags.setdefault(spelled, []).append(command)
    if not commands and not flags:
        raise ValueError(f"{path}: no commands or flags found")
    return commands, flags


def mentions_flag(text: str, flag: str) -> bool:
    return re.search(rf'(?<![\w-]){re.escape(flag)}(?![\w-])', text) is not None


def mentions_command(spans: list[str], command: str) -> bool:
    words = r'\s+'.join(re.escape(w) for w in command.split())
    pattern = re.compile(rf'(?:^|[\s"\'/]){words}(?![\w-])')
    return any(pattern.search(span) for span in spans)


def report(src_root: Path) -> list[str]:
    """Return the report lines; an empty list means every subcommand and
    flag is mentioned."""
    commands, flags = read_reference(src_root / REFERENCE)
    outline = parse_outline(src_root, "ja")
    texts: list[str] = []
    for part in outline.parts:
        if part.number not in PARTS:
            continue
        for page in part.pages + [p for ch in part.chapters for p in ch.pages]:
            if page.exists and not page.repo_path.startswith(GENERATED_DIR):
                texts.append(prose((src_root / page.repo_path).read_text(encoding="utf-8")))
    spans = [m.group(2) for text in texts for m in CODE_SPAN_RE.finditer(text)]
    missing_commands = [c for c in commands if not mentions_command(spans, c)]
    missing_flags = [f for f in flags if not any(mentions_flag(t, f) for t in texts)]
    lines: list[str] = []
    if missing_commands:
        lines.append(f"Subcommands no guide names in code ({len(missing_commands)}):")
        lines.extend(f"  {ROOT_COMMAND} {c}" for c in missing_commands)
    if missing_flags:
        lines.append(f"Flags no guide mentions ({len(missing_flags)}):")
        lines.extend(f"  {f} ({', '.join(flags[f])})" for f in missing_flags)
    return lines


def run(src_root: Path, strict: bool, label: str = "") -> None:
    """Print the report for src_root. Raises with strict when it is not
    empty. A tree without the generated reference has nothing to check."""
    if not (src_root / REFERENCE).is_file():
        return
    lines = report(src_root)
    head = f"Command and flag coverage of the Japanese guides{f' ({label})' if label else ''}:"
    print("\n".join([head] + (lines or ["  every subcommand and flag is mentioned"])), flush=True)
    if strict and lines:
        raise ValueError("commands or flags that no guide mentions (--strict)")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--strict", action="store_true",
                        help="fail when the report lists anything")
    args = parser.parse_args()
    try:
        run(Path(__file__).resolve().parents[2], args.strict)
    except (ValueError, FileNotFoundError) as exc:
        sys.exit(str(exc))


if __name__ == "__main__":
    main()
