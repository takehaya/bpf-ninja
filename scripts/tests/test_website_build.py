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
import outline  # noqa: E402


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

    def test_page_sources_name_the_file_each_page_shows(self):
        ja = build.sitepages.page_sources(build.parse_outline(ROOT, "ja"))
        en = build.sitepages.page_sources(build.parse_outline(ROOT, "en"))
        self.assertEqual(ja["intro.html"], "docs/ja/README.md")
        self.assertEqual(ja["index.html"], "docs/ja/README.md")
        self.assertEqual(en["capture-lifecycle.html"], "docs/capture-lifecycle.md")
        self.assertEqual(ja["handtest.html"], "docs/ja/handtest.md")
        self.assertEqual(en["part1-ch3.html"], "docs/OUTLINE.en.md")
        self.assertEqual(ja["part1-ch3.html"], "docs/OUTLINE.md")
        self.assertNotIn("print.html", ja)

    def test_page_sources_leave_out_stubs(self):
        text = """# Book outline
[Home](docs/en/README.md)
## Part 1: Usage
- [Present](docs/en/present.md) | here
- [Missing](docs/en/missing.md) | not yet
"""
        book = outline.parse_text(text, "en", lambda path: "missing" not in path)
        self.assertEqual(build.sitepages.page_sources(book), {
            "intro.html": "docs/en/README.md", "index.html": "docs/en/README.md",
            "present.html": "docs/en/present.md",
        })

    def test_old_front_pages_open_their_folder(self):
        sources = {"intro.html": "docs/en/README.md", "index.html": "docs/en/README.md",
                   "overview.html": "docs/en/cli/README.md"}
        self.assertEqual(build.sitepages.redirect_sources(sources), {
            "intro.html": "docs/en/", "index.html": "docs/en/", "overview.html": "docs/en/cli/README.md",
        })

    def test_chapter_pages_find_their_outline_heading(self):
        for lang, path in outline.OUTLINE_FILES.items():
            with self.subTest(lang=lang):
                book = build.parse_outline(ROOT, lang)
                found = build.sitepages.outline_headings(book, (ROOT / path).read_text())
                for chapter in book.chapters():
                    position = found["chapters"][chapter.staged_path[:-3] + ".html"]
                    self.assertEqual(found["headings"][position].strip(), chapter.title)

    @unittest.skipUnless(shutil.which("node"), "requires Node.js")
    def test_chapter_anchor_keeps_the_space_before_a_comment(self):
        # GitHub's renderer gives these headings the anchors below.
        text = """# Book outline
[Home](docs/en/README.md)
## Part 1: Usage
### Kunai guides <!-- page: part1-ch3 -->
### Plain
"""
        book = outline.parse_text(text, "en", lambda path: True)
        found = build.sitepages.outline_headings(book, text)
        self.assertEqual(found["chapters"], {"part1-ch3.html": 2, "part1-ch2.html": 3})
        script = "const docsBook = {};\n" + (WEBSITE_DIR / "version-switcher.js").read_text()
        subprocess.run(["node", "-e", r"""
const assert = require('node:assert/strict');
const [script, headings] = require('node:fs').readFileSync(0, 'utf8').split('\0');
const context = {document: {querySelector: () => null}};
require('node:vm').runInNewContext(script, context);
assert.deepEqual(Array.from(context.githubAnchors(JSON.parse(headings))),
    ['book-outline', 'part-1-usage', 'kunai-guides-', 'plain']);
"""], input=script + "\0" + json.dumps(found["headings"]), text=True, check=True)

    def test_retired_guides_keep_their_published_paths(self):
        pages = build.history.legacy_pages()
        self.assertEqual(pages["ja"]["cli/overview.html"], "docs/ja/cli/README.md")
        self.assertEqual(pages["en"]["inject-walkthrough.html"], "docs/en/inject-walkthrough.md")

    def test_not_found_page_runs_the_redirect_first(self):
        with tempfile.TemporaryDirectory() as tmp:
            site = Path(tmp)
            (site / "404.html").write_text("<!DOCTYPE HTML>\n<html><head><title>x</title></head></html>")
            build.sitepages.write_not_found(site, "function redirectToGitHub(site) {}\n",
                                            {"root": "/bpf-ninja/", "pages": {"ja": {"a</script>": "b"}}})
            page = (site / "404.html").read_text()
            self.assertTrue(page.startswith("<!DOCTYPE HTML>\n<html><head>\n<script>\nfunction redirectToGitHub"))
            self.assertIn('redirectToGitHub({"root":"/bpf-ninja/","pages":{"ja":{"a<\\/script>":"b"}}});', page)
            self.assertEqual(page.count("</script>"), 1)

    @unittest.skipUnless(shutil.which("node"), "requires Node.js")
    def test_not_found_page_sends_old_addresses_to_github(self):
        script = (WEBSITE_DIR / "redirect.js").read_text()
        subprocess.run(["node", "-e", r"""
const assert = require('node:assert/strict');
const context = {};
require('node:vm').runInNewContext(require('node:fs').readFileSync(0, 'utf8'), context);
const repo = 'https://github.com/takehaya/bpf-ninja';
const site = {
    root: '/bpf-ninja/', repo, releases: ['v0.20.0'],
    pages: {
        ja: {'intro.html': 'docs/ja/', 'index.html': 'docs/ja/',
             'cli/capture.html': 'docs/ja/cli/capture.md'},
        en: {'handtest.html': 'docs/en/handtest.md', 'index.html': 'docs/en/'},
    },
};
function go(pathname, hash = '') {
    let target = null;
    context.redirectToGitHub(site, {pathname, hash, replace: url => { target = url; }});
    return target;
}
const sha = '5903107f5b9d58d36b6c36f0414333a6abd07ecc';
assert.equal(go('/bpf-ninja/commit/5903107f/en/handtest.html', '#prerequisites'),
    repo + '/blob/5903107f/docs/en/handtest.md#prerequisites');
assert.equal(go('/bpf-ninja/commit/' + sha + '/ja/cli/capture.html'),
    repo + '/blob/' + sha + '/docs/ja/cli/capture.md');
assert.equal(go('/bpf-ninja/commit/5903107f/ja/'), repo + '/tree/5903107f/docs/ja');
assert.equal(go('/bpf-ninja/commit/5903107f/ja/intro.html', '#x'), repo + '/tree/5903107f/docs/ja#x');
assert.equal(go('/bpf-ninja/commit/5903107f/en'), repo + '/tree/5903107f/docs/en');
assert.equal(go('/bpf-ninja/commit/5903107f/'), repo + '/tree/5903107f');
assert.equal(go('/bpf-ninja/commit/5903107f'), repo + '/tree/5903107f');
assert.equal(go('/bpf-ninja/commit/5903107f/ja/print.html', '#x'), repo + '/tree/5903107f');
assert.equal(go('/bpf-ninja/commit/5903107f/en/constructor'), repo + '/tree/5903107f');
assert.equal(go('/bpf-ninja/commit/5903107f/en/%E0%A4%A'), null);
assert.equal(go('/bpf-ninja/commit/5903107f/%65n/%68andtest.html'), repo + '/blob/5903107f/docs/en/handtest.md');
assert.equal(go('/bpf-ninja/commit/%35903107f/en/handtest.html'), repo + '/blob/5903107f/docs/en/handtest.md');
assert.equal(go('/bpf-ninja/%76%30.20.0/'), repo + '/tree/v0.20.0');
assert.equal(go('/%62pf-ninja/commit/5903107f/en/handtest.html', '#prerequisites'),
    repo + '/blob/5903107f/docs/en/handtest.md#prerequisites');
assert.equal(go('/%62pf-ninja/v0.20.0/'), repo + '/tree/v0.20.0');
assert.equal(go('/bpf-ninja/commit/5903107f/history/abc.json'), repo + '/tree/5903107f');
assert.equal(go('/bpf-ninja/v0.20.0/en/handtest.html', '#0-build'),
    repo + '/blob/v0.20.0/docs/en/handtest.md#0-build');
assert.equal(go('/bpf-ninja/v0.20.0/'), repo + '/tree/v0.20.0');
// A release that is a book, a missing page of a book, and other addresses
// keep the 404 page.
assert.equal(go('/bpf-ninja/v0.35.0/en/missing.html'), null);
assert.equal(go('/bpf-ninja/en/missing.html'), null);
assert.equal(go('/bpf-ninja/commit/590310/en/handtest.html'), null);
assert.equal(go('/bpf-ninja/commit/5903107G/en/handtest.html'), null);
assert.equal(go('/bpf-ninja/commits.json'), null);
assert.equal(go('/other/commit/5903107f/en/handtest.html'), null);
"""], input=script, text=True, check=True)

    @unittest.skipUnless(shutil.which("node"), "requires Node.js")
    def test_permalink_anchors_follow_github(self):
        # Expected anchors are those GitHub's renderer gave these headings.
        script = "const docsBook = {};\n" + (WEBSITE_DIR / "version-switcher.js").read_text()
        subprocess.run(["node", "-e", r"""
const assert = require('node:assert/strict');
const context = {document: {querySelector: () => null}};
require('node:vm').runInNewContext(require('node:fs').readFileSync(0, 'utf8'), context);
const cases = [
    ['Test XDP capture manually', 'test-xdp-capture-manually'],
    ['0. Build', '0-build'],
    ['Part 1: fentry and fexit', 'part-1-fentry-and-fexit'],
    ['5.5 any と all を展開する', '55-any-と-all-を展開する'],
    ['Äpfel Über', 'äpfel-über'],
    ['全角\u3000スペース', '全角スペース'],
    ['A_b-c  double', 'a_b-c--double'],
    ['x² Ⅻ ①', 'x-ⅻ-'],
    ['--snaplen と -s（短縮形）', '--snaplen-と--s短縮形'],
    ['foo', 'foo'],
    ['foo', 'foo-1'],
    ['foo-1', 'foo-1-1'],
    ['Ｆｕｌｌ ＡＢＣ', 'ｆｕｌｌ-ａｂｃ'],
    ['emoji 🎉 :tada: done', 'emoji--tada-done'],
    ['a & b < c > "d" \'e\'', 'a--b--c--d-e'],
    ['tab\there', 'tabhere'],
    ['3.1 bpf_map ', '31-bpf_map-'],
];
assert.deepEqual(Array.from(context.githubAnchors(cases.map(c => c[0]))), cases.map(c => c[1]));
"""], input=script, text=True, check=True)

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
        # A bookmark stays in the book it was opened in, on main or a release.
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
const en = 'https://example.org/bpf-ninja/v0.35.0/en/';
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
            outline.parse_text(text, "en", lambda path: True)

    def test_chapter_introduction_renders_above_page_table(self):
        text = """# Book outline
[Home](docs/en/README.md)
## Part 1: Usage
### 1. First chapter

### 2. Packet capture and counting

Start with [capture](en/cli/capture.md) to save packets.
Use [counting](en/cli/stat.md) with `--stat` for numbers.

Both can run together.

- [Capture](docs/en/cli/capture.md) | save packets
- [Stat](docs/en/cli/stat.md) | count calls
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in ("docs/en/README.md", "docs/en/cli/capture.md", "docs/en/cli/stat.md"):
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("# Page\n", encoding="utf-8")
            book = outline.parse_text(text, "en", lambda p: (root / p).is_file())
            self.assertEqual(book.chapters()[0].intro, "")
            self.assertEqual(
                book.chapters()[1].intro.strip(),
                "Start with [capture](en/cli/capture.md) to save packets.\n"
                "Use [counting](en/cli/stat.md) with `--stat` for numbers.\n\n"
                "Both can run together.",
            )
            links = build.Links(lang="en", own={p.repo_path: p.staged_path for p in book.pages()})
            src = build.Source(root=root, ref="main")
            ch1_md = build.chapter_markdown(book.chapters()[0], "en", {}, links, src)
            self.assertEqual(
                ch1_md,
                "# 1. First chapter\n\n## In this chapter\n\n| Page | Summary |\n|---|---|\n",
            )
            ch2_md = build.chapter_markdown(book.chapters()[1], "en", {}, links, src)
            self.assertEqual(
                ch2_md,
                "# 2. Packet capture and counting\n\n"
                "Start with [capture](cli/capture.md) to save packets.\n"
                "Use [counting](cli/stat.md) with `--stat` for numbers.\n\n"
                "Both can run together.\n\n"
                "## In this chapter\n\n"
                "| Page | Summary |\n"
                "|---|---|\n"
                "| [Capture](cli/capture.md) | save packets |\n"
                "| [Stat](cli/stat.md) | count calls |\n",
            )


if __name__ == "__main__":
    unittest.main()
