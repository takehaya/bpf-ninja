#!/bin/bash
# Installs the pinned cccc release (https://github.com/moznion/cccc) into
# ~/.local/bin. cccc measures cognitive complexity; lefthook runs it with the
# limit in cccc.toml.
set -euo pipefail

# Pinned: a new release may score the same code differently, which would fail
# the check on code a change did not touch. Bump the version and the digests
# together, with `cccc .` clean.
CCCC_VERSION="v1.10.2"

case "$(uname -s)-$(uname -m)" in
    Linux-x86_64)
        target="x86_64-unknown-linux-musl"
        sha256="acb6affdb32aadb5ed99e9fabb93bde07e1ada88b9040fd8e199b8aa85d5ab3a"
        ;;
    Linux-aarch64)
        target="aarch64-unknown-linux-musl"
        sha256="6c69475ddbc5bcde34d22ea6d44c724668581b72980a0281c60408e4019c34c4"
        ;;
    *)
        echo "install_cccc: no pinned cccc build for $(uname -s) $(uname -m)" >&2
        exit 1
        ;;
esac

archive="cccc-${CCCC_VERSION}-${target}.tar.gz"
url="https://github.com/moznion/cccc/releases/download/${CCCC_VERSION}/${archive}"
dest="${HOME}/.local/bin"

tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT

curl -fsSL --retry 3 -o "${tmp}/${archive}" "${url}"
echo "${sha256}  ${tmp}/${archive}" | sha256sum --check --quiet -
tar -xzf "${tmp}/${archive}" -C "${tmp}" cccc
mkdir -p "${dest}"
install -m 0755 "${tmp}/cccc" "${dest}/cccc"
