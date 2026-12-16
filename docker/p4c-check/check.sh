#!/usr/bin/env bash
# Iterate /work/pkg/kunai/protocols/*.p4 and run p4test in
# --parse-only mode against each one. Prepends `#include <core.p4>`
# to a tmp copy first so p4test can resolve the built-in `packet_in`
# type (vocab files don't carry the include themselves so p4lite
# stays minimal).

set -euo pipefail

# CI can restore markers from an older image. Include the actual compiler
# and this wrapper in the key, including when running from a local cache.
CACHE_VERSION=$(sha256sum "$(command -v p4test)" "$0" | sha256sum | cut -d' ' -f1)
CACHE_DIR=/work/.p4c-cache
mkdir -p "$CACHE_DIR"

failed=0
for f in /work/pkg/kunai/protocols/*.p4; do
    h=$(sha256sum "$f" | awk '{print $1}')
    marker="$CACHE_DIR/${h}.${CACHE_VERSION}.ok"
    if [ -f "$marker" ]; then
        echo "=== $f (cached) ==="
        continue
    fi
    echo "=== $f ==="
    tmp=$(mktemp --suffix=.p4)
    { echo "#include <core.p4>"; cat "$f"; } > "$tmp"
    if p4test --parse-only --Werror "$tmp"; then
        touch "$marker"
    else
        echo "FAIL: $f"
        failed=$((failed + 1))
    fi
    rm -f "$tmp"
done

if [ "$failed" -ne 0 ]; then
    echo "$failed file(s) failed p4c parse-check"
    exit 1
fi
echo "All vocab files passed p4c --parse-only"
