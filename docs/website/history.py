"""Release tags, and the page addresses that earlier deploys published.

The site keeps full books for main and the newest releases only. Any other
revision is read on GitHub. Earlier deploys also published every commit and
every older release under the same page paths as the books, so the 404 page
needs to know which source file each of those paths showed.
"""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

from outline import derive_staged_path

# Retired guides that predate the current outlines. Earlier deploys published
# them for the revisions that had them.
LEGACY = (
    "ja/cli/README.md", "ja/dsl-overview.md", "ja/dsl-walkthrough.md",
    "ja/examples/README.md", "ja/kunai-codegen-deepdive.md",
    "ja/kunai-dsl-deepdive.md", "ja/research/README.md",
    "en/bpf-syscall-hook-design.md", "en/inject-walkthrough.md",
    "en/lookup-site-injection.md",
)
TAG = re.compile(r"v(\d+)\.(\d+)\.(\d+)")


def git(root: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", root, *args], text=True).strip()


def releases(root: Path) -> dict[str, str]:
    """Resolve both annotated and lightweight tags. Ignore non-release refs."""
    names = git(root, "tag", "--list", "v*", "--sort=-version:refname").splitlines()
    return {name: git(root, "rev-parse", f"refs/tags/{name}^{{commit}}")
            for name in names if TAG.fullmatch(name)}


def legacy_pages() -> dict[str, dict[str, str]]:
    """The page path of each retired guide inside its language's book."""
    pages: dict[str, dict[str, str]] = {"ja": {}, "en": {}}
    for rel in LEGACY:
        path = "docs/" + rel
        pages[rel[:2]][derive_staged_path(path)[:-3] + ".html"] = path
    return pages
