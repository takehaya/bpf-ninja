#!/usr/bin/env python3
"""Unit tests for docs/website/density.py."""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WEBSITE_DIR = ROOT / "docs" / "website"
if str(WEBSITE_DIR) not in sys.path:
    sys.path.insert(0, str(WEBSITE_DIR))

import density  # noqa: E402


class TestDocDensity(unittest.TestCase):
    def test_fenced_code_and_long_inline_code_ignored(self) -> None:
        md = (
            "# Title\n\n"
            "Use `CGO_ENABLED=1 go build -tags enable_libpcap ./cmd/bpf-ninja --very-long-flag-example` "
            "and see [the guide](https://example.com/a/very/long/url/that/should/not/count).\n\n"
            "```bash\n"
            "one. two. three. four. five. six. seven. eight. nine. ten.\n"
            "```\n"
        )
        self.assertEqual(density.check_text(md, "docs/en/sample.md", "en"), [])

    def test_seven_sentence_paragraph_fails(self) -> None:
        md = "One. Two. Three. Four. Five. Six. Seven.\n"
        violations = density.check_text(md, "docs/en/sample.md", "en")
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0].kind, "para")
        self.assertTrue(any("7 sentences > 6" in r for r in violations[0].reasons))

    def test_long_english_sentence_fails(self) -> None:
        words = " ".join(["word"] * 31) + "."
        violations = density.check_text(words + "\n", "docs/en/sample.md", "en")
        self.assertEqual(len(violations), 1)
        self.assertTrue(any("longest sentence 31 words > 30" in r for r in violations[0].reasons))

    def test_long_japanese_sentence_fails(self) -> None:
        sent = "あ" * 111 + "。"
        violations = density.check_text(sent + "\n", "docs/ja/sample.md", "ja")
        self.assertEqual(len(violations), 1)
        self.assertTrue(any("longest sentence 111 chars > 110" in r for r in violations[0].reasons))

    def test_abbreviations_and_decimals_do_not_split_sentences(self) -> None:
        md = "For e.g. Linux 6.8 and v3.1, see Sec. 2.1 for details.\n"
        self.assertEqual(density.check_text(md, "docs/en/sample.md", "en"), [])

    def test_list_item_and_table_cell_limits(self) -> None:
        md = (
            "- One. Two. Three. Four. Five.\n\n"
            "| Col |\n"
            "|---|\n"
            "| One. Two. Three. Four. Five. |\n"
        )
        violations = density.check_text(md, "docs/en/sample.md", "en")
        self.assertEqual([v.kind for v in violations], ["item", "cell"])

    def test_bold_and_disallowed_symbols_flagged_outside_code(self) -> None:
        md = (
            "- **Label**: Plain explanation.\n\n"
            "Use `**bold**` and `—` inside code spans safely.\n\n"
            "Do not use em dash — here.\n\n"
            "かぎ括弧の「例」です。\n"
        )
        violations = density.check_text(md, "docs/ja/sample.md", "ja")
        self.assertEqual(len(violations), 3)
        self.assertTrue(any("bold emphasis" in r for r in violations[0].reasons))
        self.assertTrue(any("disallowed symbol (—)" in r for r in violations[1].reasons))
        self.assertTrue(any("disallowed symbol (「)" in r for r in violations[2].reasons))

    def test_cli_strict_exit_codes(self) -> None:
        script = WEBSITE_DIR / "density.py"
        with tempfile.TemporaryDirectory() as tmp:
            clean = Path(tmp) / "clean.md"
            clean.write_text("# Clean\n\nShort sentence. Second sentence.\n", encoding="utf-8")
            bad = Path(tmp) / "bad.md"
            bad.write_text("One. Two. Three. Four. Five. Six. Seven.\n", encoding="utf-8")

            ok = subprocess.run(
                [sys.executable, str(script), "--strict", str(clean)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)

            fail = subprocess.run(
                [sys.executable, str(script), "--strict", str(bad)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(fail.returncode, 1, fail.stdout + fail.stderr)

    def test_run_helper_strict_behavior(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs" / "ja").mkdir(parents=True)
            (root / "docs" / "ja" / "README.md").write_text("# Intro\n\n概要です。\n", encoding="utf-8")
            (root / "docs" / "OUTLINE.md").write_text(
                "# Book\n\n[Intro](docs/ja/README.md)\n\n## Part 1: Guide\n\n- [Sample](docs/ja/sample.md) | summary\n",
                encoding="utf-8",
            )
            page = root / "docs" / "ja" / "sample.md"
            page.write_text("# Sample\n\n短い文です。\n", encoding="utf-8")
            density.run(root, strict=True, label="test")

            page.write_text("# Sample\n\n**太字**: 短い文です。\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                density.run(root, strict=True, label="test")

    def test_heavy_leaf_section_and_baai_desu_flagged(self) -> None:
        paras = "\n\n".join(f"Paragraph {i}." for i in range(1, 9))
        md_en = f"# Title\n\n## Big section\n\n{paras}\n"
        vs_en = density.check_text(md_en, "docs/en/sample.md", "en")
        self.assertEqual([v.kind for v in vs_en], ["section"])
        self.assertTrue(any("8 paragraphs > 7" in r for r in vs_en[0].reasons))

        md_ja = "# 見出し\n\n- 対象関数が関数ポインターとして使われている場合です。\n"
        vs_ja = density.check_text(md_ja, "docs/ja/sample.md", "ja")
        self.assertEqual([v.kind for v in vs_ja], ["item"])
        self.assertTrue(any("場合です。" in r for r in vs_ja[0].reasons))

    def test_section_list_volume_flagged_and_short_toc_allowed(self) -> None:
        # 10 short TOC bullets stay well below the list volume cap.
        toc_ja = "# 目次\n\n" + "\n".join(f"- 項目 {i} の案内" for i in range(1, 11)) + "\n"
        self.assertEqual(density.check_text(toc_ja, "docs/ja/sample.md", "ja"), [])

        # Dense multi-sentence bullet wall exceeding 700 JA chars is flagged.
        ja_item = "- " + "あ" * 90 + "。" + "い" * 90 + "。"
        wall_ja = "# 題\n\n## 長い箇条書き\n\n" + "\n".join([ja_item] * 4) + "\n"
        vs_ja = density.check_text(wall_ja, "docs/ja/sample.md", "ja")
        self.assertEqual([v.kind for v in vs_ja], ["section"])
        self.assertTrue(any("list volume" in r and "> 700" in r for r in vs_ja[0].reasons))

        # Dense English bullet wall exceeding 280 words is flagged.
        en_item = "- " + " ".join(["word"] * 25) + ". " + " ".join(["term"] * 25) + "."
        wall_en = "# Title\n\n## Long bullets\n\n" + "\n".join([en_item] * 6) + "\n"
        vs_en = density.check_text(wall_en, "docs/en/sample.md", "en")
        self.assertEqual([v.kind for v in vs_en], ["section"])
        self.assertTrue(any("list volume" in r and "> 280" in r for r in vs_en[0].reasons))

    def test_dangerous_devnull_raw_md_labels_and_cross_lang_decisions_flagged(self) -> None:
        md_devnull = "# Bench\n\n```sh\nsudo bpf-ninja -i eth0 -w /dev/null\n```\n"
        vs_dn = density.check_text(md_devnull, "docs/en/sample.md", "en")
        self.assertEqual([v.kind for v in vs_dn], ["line"])
        self.assertTrue(any("-w /dev/null" in r for r in vs_dn[0].reasons))

        md_raw = "# Ref\n\nSee [`dsl-types.md` §5.4](./dsl-types.md#54-coercion).\n"
        vs_raw = density.check_text(md_raw, "docs/en/sample.md", "en")
        self.assertEqual(len(vs_raw), 1)
        self.assertTrue(any("raw .md filename" in r for r in vs_raw[0].reasons))

        md_en_ja = "# Ref\n\nSee [Lean decisions](../../spec/lean/DECISIONS.md).\n"
        vs_ej = density.check_text(md_en_ja, "docs/en/sample.md", "en")
        self.assertEqual(len(vs_ej), 1)
        self.assertTrue(any("spec/lean/DECISIONS.md" in r for r in vs_ej[0].reasons))

        # Japanese pages linking to spec/lean/DECISIONS.md with a title label are valid.
        md_ja_ok = "# 参照\n\n[Kunai 意味論の決定台帳](../../spec/lean/DECISIONS.md) を参照してください。\n"
        self.assertEqual(density.check_text(md_ja_ok, "docs/ja/sample.md", "ja"), [])


if __name__ == "__main__":
    unittest.main()
