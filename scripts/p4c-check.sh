#!/usr/bin/env bash
# Build the local p4c-check Docker image and run it against the repo.
#
# docker/p4c-check/Dockerfile pins the compiler. The wrapper prepends
# the core.p4 include to each vocabulary file before calling p4test.
#
# Usage:    ./scripts/p4c-check.sh
# Env:      P4C_CHECK_IMAGE  (default: bpf-ninja-p4c-check:local)
# Requires: docker

set -euo pipefail

REPO=$(cd "$(dirname "$0")/.." && pwd)
IMG="${P4C_CHECK_IMAGE:-bpf-ninja-p4c-check:local}"

if ! command -v docker >/dev/null 2>&1; then
    echo "error: docker not found in PATH" >&2
    exit 1
fi

docker build -t "$IMG" "$REPO/docker/p4c-check"

docker run --rm -v "$REPO:/work" "$IMG"
