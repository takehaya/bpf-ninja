#!/usr/bin/env python3
"""Unit tests for docs/website/build.py link rewriting and markdown staging."""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WEBSITE_DIR = ROOT / "docs" / "website"
if str(WEBSITE_DIR) not in sys.path:
    sys.path.insert(0, str(WEBSITE_DIR))

import build  # noqa: E402


class TestWebsiteBuild(unittest.TestCase):
    def test_figure_links_to_full_size_svg_from_nested_chapter(self) -> None:
        for lang, label in (("ja", "拡大"), ("en", "Enlarge")):
            with self.subTest(lang=lang):
                rendered = build.transform_markdown(
                    '![A & `B`](../../figures/svg/path.svg){#fig:path width=155mm}',
                    f"docs/{lang}/cli/capture.md",
                    "cli/capture.md",
                    {"path": ("1.1", "cli/capture.md")},
                    build.Links(lang=lang, own={}),
                    build.Source(root=ROOT, ref="main"),
                )
                self.assertIn('id="fig-path"', rendered)
                self.assertIn('href="../figures/svg/path.svg"', rendered)
                self.assertIn('src="../figures/svg/path.svg"', rendered)
                self.assertIn('alt="A &amp; `B`"', rendered)
                self.assertIn("A &amp; <code>B</code>", rendered)
                self.assertIn(label, rendered)
                self.assertNotIn("max-width", rendered)

    def test_package_dir_links_go_to_github_tree_not_other_language_book(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pkg" / "injectcheck").mkdir(parents=True)
            (root / "pkg" / "injectcheck" / "README.md").write_text("# injectcheck\n", encoding="utf-8")
            (root / "pkg" / "injectcheck" / "README.ja.md").write_text("# injectcheck\n", encoding="utf-8")
            (root / "docs" / "ja" / "adr").mkdir(parents=True)
            (root / "docs" / "ja" / "adr" / "README.md").write_text("# ADR\n", encoding="utf-8")
            (root / "docs" / "ja" / "architecture").mkdir(parents=True)

            src = build.Source(root=root, ref="main")
            ja_links = build.Links(
                lang="ja",
                own={
                    "pkg/injectcheck/README.ja.md": "packages/injectcheck.md",
                    "docs/ja/adr/README.md": "adr/README.md",
                },
                other_lang="en",
                other={"pkg/injectcheck/README.md": "packages/injectcheck.md"},
            )
            en_links = build.Links(
                lang="en",
                own={"pkg/injectcheck/README.md": "packages/injectcheck.md"},
                other_lang="ja",
                other={"pkg/injectcheck/README.ja.md": "packages/injectcheck.md"},
            )

            # Code directory links must point to GitHub tree in both JA and EN.
            ja_pkg = build.rewrite_link_target(
                "../../../pkg/injectcheck/",
                "docs/ja/architecture/README.md",
                "architecture/README.md",
                ja_links,
                src,
            )
            self.assertEqual(ja_pkg, f"{build.REPO_URL}/tree/main/pkg/injectcheck")

            en_pkg = build.rewrite_link_target(
                "../../../pkg/injectcheck/",
                "docs/en/architecture/README.md",
                "architecture/README.md",
                en_links,
                src,
            )
            self.assertEqual(en_pkg, f"{build.REPO_URL}/tree/main/pkg/injectcheck")

            # docs/ directory links still resolve to their in-book README.md.
            ja_adr = build.rewrite_link_target(
                "../adr/",
                "docs/ja/architecture/README.md",
                "architecture/README.md",
                ja_links,
                src,
            )
            self.assertEqual(ja_adr, "../adr/README.md")

    def test_transform_markdown_strips_github_language_toggle_above_h1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = build.Source(root=root, ref="main")
            links = build.Links(lang="ja", own={})

            ja_src = "[English version is available](./README.md).\n\n# kunai\n\n本文です。\n"
            rendered = build.transform_markdown(
                ja_src, "pkg/kunai/README.ja.md", "packages/kunai.md", {}, links, src
            )
            self.assertTrue(rendered.startswith("# kunai\n"), rendered)

            en_src = "[日本語](README.ja.md)\n\n# pkg/injectcheck\n\nBody.\n"
            rendered_en = build.transform_markdown(
                en_src, "pkg/injectcheck/README.md", "packages/injectcheck.md", {}, links, src
            )
            self.assertTrue(rendered_en.startswith("# pkg/injectcheck\n"), rendered_en)


if __name__ == "__main__":
    unittest.main()
