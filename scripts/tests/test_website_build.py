#!/usr/bin/env python3
"""Unit tests for docs/website/build.py link rewriting and markdown staging."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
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
    def test_lean_and_vector_links_use_the_selected_commit(self):
        sha = "0123456789" * 4
        targets = ("spec/lean/Kunai/Laws.lean#L82-L90",
                   "pkg/kunai/dsltest/spec_vectors_test.go")
        for ref in ("main", "v1.2.3"):
            for target in targets:
                link = build.rewrite_link_target(
                    "../../" + target, "docs/ja/dsl-semantics.md", "dsl-semantics.md",
                    build.Links(lang="ja", own={}), build.Source(ROOT, ref, sha))
                self.assertEqual(link, f"{build.REPO_URL}/blob/{sha}/{target}")

    def test_proof_links_highlight_the_named_theorems(self):
        # A file can still exist after edits have moved the proof to another line.
        laws = (ROOT / "spec/lean/Kunai/Laws.lean").read_text().splitlines()
        for lang in ("ja", "en"):
            page = (ROOT / f"docs/{lang}/dsl-semantics.md").read_text()
            spans = re.findall(r"Kunai/Laws\.lean#L(\d+)-L(\d+)", page)
            names = []
            for first, last in spans:
                start, end = int(first) - 1, int(last)
                self.assertLess(start, end)
                self.assertRegex(laws[start], r"^theorem \w+", f"{lang}: L{first}")
                self.assertTrue(laws[end - 1].strip())
                self.assertFalse(laws[end].strip(), f"{lang}: incomplete proof at L{last}")
                names.append(laws[start].split()[1])
            self.assertEqual(names, ["opt_eq_range", "bracket_eq_where",
                                     "tcp_dport_bracket_iff_where", "bracket_iff_where_eval"])

    def test_semantics_examples(self):
        # Full filters on the two pages must be the exact DSL printed by Lean.
        # TestSpecASTRoundTrip checks the corresponding ASTs with the Go parser.
        path = ROOT / "pkg/kunai/dsltest/testdata/spec_vectors.json"
        vectors = {v["id"]: v for v in json.loads(path.read_text())}
        examples = {
            "where-div-by-zero-literal": "illTyped",
            "where-mod-by-zero-literal": "illTyped",
            "where-div-by-zero-dynamic": "accept",
            "where-mod-by-zero-dynamic": "accept",
            "quant-self-edge-opt": "accept",
            "quant-self-edge-range": "accept",
            "pred-cmp": "accept",
            "where-dport-lt": "accept",
            "srv6-within-scratch-window": "accept",
        }
        for name, kind in examples.items():
            self.assertEqual(vectors[name]["goStatus"], "ok", name)
            self.assertEqual(vectors[name]["expected"]["kind"], kind, name)
        for lang in ("ja", "en"):
            page = (ROOT / f"docs/{lang}/dsl-semantics.md").read_text()
            filters = re.findall(r"`(eth/[^`\n]+)`", page)
            self.assertCountEqual(filters, [vectors[name]["expr"] for name in examples], lang)

    def test_tunnel_help_excerpts_match_generated_protocol_reference(self):
        example = re.compile(r"^```sh\n\./bpf-ninja --dsl-help (\w+)\n```\n\n```text\n(.+?)\n```",
                             re.MULTILINE | re.DOTALL)
        for lang in ("ja", "en"):
            book = ROOT / "docs" / lang
            page = (book / "examples/tunnel-filters.md").read_text()
            reference = (book / "cli/generated/protocols.md").read_text()
            excerpts = example.findall(page)
            self.assertCountEqual([name for name, _ in excerpts], ["vxlan", "gtp", "srv6"], lang)
            for name, lines in excerpts:
                with self.subTest(lang=lang, protocol=name):
                    output = reference.split(f"## {name}\n\n```text\n", 1)[1].split("```", 1)[0]
                    self.assertIn(f"\n{lines}\n", "\n" + output)

    def test_asset_urls_follow_content_in_nested_and_print_pages(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            book = Path(tmp)
            (book / "cli").mkdir()
            (book / "figures/svg").mkdir(parents=True)
            for asset in build.VERSIONED_ASSETS:
                (book / asset).write_text(asset, encoding="utf-8")
            diagram = book / "figures/svg/path.svg"
            page = book / "cli/capture.html"
            printer = book / "print.html"
            urls = []
            for data in (b"first", b"second"):
                diagram.write_bytes(data)
                page.write_text(
                    '<link href="../custom.css"><script src="../toc.js"></script>'
                    '<a href="../figures/svg/path.svg"><img src="../figures/svg/path.svg"></a>'
                    '<a href="capture.html#figure">link</a><link href="../highlight.css">',
                    encoding="utf-8",
                )
                printer.write_text('<img src="cli/../figures/svg/path.svg">', encoding="utf-8")
                build.version_asset_urls(book, {"path.svg"})
                rendered = page.read_text(encoding="utf-8")
                self.assertIn('href="../custom.css?v=', rendered)
                self.assertIn('src="../toc.js?v=', rendered)
                self.assertIn('href="capture.html#figure"', rendered)
                self.assertIn('href="../highlight.css"', rendered)
                url = printer.read_text(encoding="utf-8").split('"')[1].removeprefix("cli/")
                self.assertIn("path.svg?v=", url)
                self.assertEqual(rendered.count(url), 2)
                urls.append(url)
            self.assertNotEqual(urls[0], urls[1])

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


class TestVersionHistory(unittest.TestCase):
    def test_tags_resolve_to_commits_in_release_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def git(*args):
                return build.history.git(root, *args)

            git("init", "-q")
            git("config", "user.email", "docs@example.org")
            git("config", "user.name", "Docs test")
            git("commit", "--allow-empty", "-qm", "first")
            first = git("rev-parse", "HEAD")
            git("tag", "v0.9.0")
            git("commit", "--allow-empty", "-qm", "second")
            second = git("rev-parse", "HEAD")
            git("tag", "-a", "v0.10.0", "-m", "annotated release")
            git("tag", "v0.11.0-rc1")
            tags = build.history.releases(root)
            self.assertEqual(list(tags.items()), [("v0.10.0", second), ("v0.9.0", first)])

    def test_snapshot_reads_only_regular_approved_articles_at_requested_sha(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            docs = root / "docs/ja"
            docs.mkdir(parents=True)
            guide = docs / "handtest.md"
            guide.write_text("first")
            (docs / "extra.md").write_text("unlisted")
            (docs / "alias.md").symlink_to("extra.md")
            build.history.git(root, "init", "-q")
            build.history.git(root, "add", "docs")
            build.history.git(root, "-c", "user.name=Test", "-c", "user.email=docs@example.org",
                              "commit", "-qm", "initial")
            guide.write_text("second")
            self.assertEqual(build.history.snapshot(root, "HEAD", {"docs/ja/handtest.md", "docs/ja/alias.md"}),
                             {"docs/ja/handtest.md": build.history.git(root, "rev-parse", "HEAD:docs/ja/handtest.md")})

    def test_nested_permalink_and_short_redirect(self):
        sha = "0123456789" * 4
        pages = {
            "intro.html": ("Home", "docs/ja/README.md", "intro"),
            "cli/capture.html": ("<Capture>", "docs/ja/cli/capture.md", "article"),
        }
        with tempfile.TemporaryDirectory() as tmp:
            site = Path(tmp)
            build.history.write_reader(site, f"commit/{sha}", sha, sha, {"books": {"ja": pages}},
                                       "history/reader.js", True)
            url = f"commit/{sha}/ja/cli/capture.html"
            page = (site / url).read_text()
            self.assertIn('src="../../../../history/reader.js"', page)
            self.assertIn('href="../../../../ja/css/variables.css"', page)
            self.assertIn(f'data-commit="{sha}"', page)
            self.assertIn('&lt;Capture&gt;', page)
            self.assertIn(f"/blob/{sha}/docs/ja/cli/capture.md", page)
            alias = (site / f"commit/{sha[:8]}/ja/cli/capture.html").read_text()
            self.assertIn(f"../../../{sha}/ja/cli/capture.html", alias)
            self.assertIn("location.hash", alias)
            self.assertTrue((site / f"commit/{sha}/ja/index.html").is_file())

    @unittest.skipUnless(shutil.which("node"), "requires Node.js")
    def test_archive_applies_one_theme_before_loading_the_reader(self):
        page = build.history.entry("ja", "handtest.html", "v0.34.2", "a" * 40, "Test",
                                   "docs/ja/handtest.md", "../", "history/reader.js")
        subprocess.run(["node", "-e", r"""
const assert = require('assert').strict;
const head = require('fs').readFileSync(0, 'utf8').split('<script defer')[0];
const init = head.match(/<script>([\s\S]*?)<\/script>/)[1];
function check(dark, saved, expected) {
    const classes = new Set(head.match(/<html [^>]*class="([^"]*)"/)[1].split(' '));
    const classList = {add: (...names) => names.forEach(name => classes.add(name))};
    require('vm').runInNewContext(init, {
        document: {documentElement: {classList}}, window: {},
        matchMedia: () => ({matches: dark}),
        localStorage: {getItem: key => key === 'mdbook-theme' ? saved : null},
    });
    const themes = ['light', 'rust', 'coal', 'navy', 'ayu'];
    assert.deepEqual(themes.filter(name => classes.has(name)), [expected]);
}
check(true, null, 'navy');
check(false, null, 'light');
check(true, 'unknown', 'navy');
for (const theme of ['light', 'rust', 'coal', 'navy', 'ayu']) check(theme === 'light', theme, theme);
"""], input=page, text=True, check=True)

    def test_figure_markers_in_examples_remain_literal(self):
        line = "![Example](../../figures/svg/test.svg){#fig:example}"
        result = build.archive_markdown(f"{line}\n```sh\n{line}\n```\n", "ja")
        self.assertEqual(result.count('<figure id="fig-example"'), 1)
        self.assertIn(f"```sh\n{line}\n```", result)

    def test_public_pages_follow_the_source_of_the_language(self):
        paths = build.history.public_pages(ROOT)
        self.assertEqual(paths["ja"]["docs/ja/README.md"], "intro.html")
        self.assertEqual(paths["en"]["docs/capture-lifecycle.md"], "capture-lifecycle.html")
        self.assertEqual(paths["ja"]["docs/ja/handtest.md"], paths["en"]["docs/en/handtest.md"])

    def test_kunai_chapters_keep_published_paths_in_both_books(self):
        for lang in ("ja", "en"):
            with self.subTest(lang=lang):
                book = build.parse_outline(ROOT, lang)
                kunai = next(part for part in book.parts if part.title == "Part 2: Kunai")
                self.assertEqual(kunai.pages[0].staged_path, "dsl-introduction.md")
                chapters = {page.staged_path: chapter.staged_path
                            for chapter in book.chapters() for page in chapter.pages}
                self.assertEqual(chapters["dsl-usage.md"], "part1-ch3.md")
                self.assertEqual(chapters["dsl-internals.md"], "part3-ch2.md")
                self.assertEqual(chapters["inject-call-and-capture.md"], "part1-ch4.md")
                self.assertEqual(chapters["examples/capture-recipes.md"], "part1-ch5.md")
                self.assertEqual(chapters["typed-injection.md"], "part3-ch3.md")
                self.assertEqual(chapters["dsl-grammar.md"], kunai.chapters[1].staged_path)
                self.assertEqual(chapters["packages/kunai.md"], kunai.chapters[2].staged_path)
                self.assertFalse(any("<!--" in ch.title for ch in book.chapters()))

    @unittest.skipUnless(shutil.which("node"), "requires Node.js")
    def test_compiler_bookmarks_follow_the_selected_book(self):
        # The section links are relative on main and absolute in the archive.
        script = (WEBSITE_DIR / "sidebar-fold.js").read_text()
        subprocess.run(["node", "-e", r"""
const assert = require('node:assert/strict');
const script = require('node:fs').readFileSync(0, 'utf8');
function check(root, hash, expected, split = true) {
    const page = new URL(root + 'dsl-internals.html?test=1#' + hash);
    const links = {5: 'dsl-conditions', 6: 'dsl-walk', 8: 'dsl-limits'};
    const index = {querySelector(selector) {
        const section = selector.match(/#([2-8])-/)[1];
        return {href: root + links[section] + '.html#' + section + '-title'};
    }};
    const document = {
        querySelector: selector => split && selector === 'main .compiler-index' ? index : null,
        querySelectorAll: () => [], getElementById: () => null,
    };
    let target;
    page.replace = url => { target = url.href; };
    require('node:vm').runInNewContext(script, {
        URL, document, location: page, window: {addEventListener() {}},
    });
    assert.equal(target, expected ? root + expected + '.html?test=1' + page.hash : undefined);
}
const ja = 'https://example.org/bpf-ninja/ja/';
const en = 'https://example.org/bpf-ninja/commit/12345678/en/';
check(ja, '55-any-と-all-を展開する', 'dsl-conditions');
check(en, '55-expand-any-and-all', 'dsl-conditions');
check(en, 'mechanism-8-a-region-counted-by-parsercounter', 'dsl-walk');
check(ja, '82-filterminprefix-を求める', 'dsl-limits');
check(ja, '12-パッケージの役割を知る');
check(en, '55-expand-any-and-all', null, false);
"""], input=script, text=True, check=True)

    def test_moved_chapter_cannot_overwrite_another_chapter(self):
        text = """# Book outline
[Home](docs/en/README.md)
## Part 1: Usage
### First
### Second <!-- page: part1-ch1 -->
"""
        with self.assertRaisesRegex(ValueError, "Duplicate chapter path.*part1-ch1"):
            build.history.parse_text(text, "en", lambda path: True)


if __name__ == "__main__":
    unittest.main()
