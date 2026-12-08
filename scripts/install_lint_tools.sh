#!/bin/bash
set -euo pipefail

echo "Installing lint tools required by lefthook..."

if ! command -v apt-get >/dev/null 2>&1; then
    echo "Error: This script requires apt-get (Debian-based systems only)"
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/libs/install_utils.sh"

mkdir -p "${HOME}/.local/bin"
export GOBIN="${HOME}/.local/bin"
export PATH="${GOBIN}:${PATH}"
# The tools below may need a newer Go than go.mod declares. setup-go v6+
# sets GOTOOLCHAIN=local in CI, so let `go install` fetch what each asks for.
export GOTOOLCHAIN=auto

# Pinned: golangci-lint lints the whole module, so a new release with
# stricter checks would fail CI on code a change did not touch. Bump
# them deliberately, with `golangci-lint run ./...` clean.
LEFTHOOK_VERSION="v2.1.15"
GOLANGCI_LINT_VERSION="v2.15.0"

echo "Updating package list..."
sudo apt-get update -qq

install_tool "lefthook" "go install github.com/evilmartians/lefthook/v2@${LEFTHOOK_VERSION}"
install_tool "yamllint" "sudo apt-get install -y yamllint"
install_tool "jq" "sudo apt-get install -y jq"
install_tool "dos2unix" "sudo apt-get install -y dos2unix"
install_tool "clang-format" "sudo apt-get install -y clang-format"
install_tool "golangci-lint" "go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@${GOLANGCI_LINT_VERSION}"
# cccc is a release binary, pinned by version and digest in install_cccc.sh.
install_tool "cccc" "${SCRIPT_DIR}/install_cccc.sh"

echo ""
echo "All lint tools have been installed."
echo "Run 'lefthook install' to set up the git hooks."
