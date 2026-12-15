#!/bin/sh
set -eu
cd "$(dirname "$0")"
mkdir -p build
"${CLANG:-clang}" -O2 -g -target bpf -Wall -Werror -c lwt/lwt_prog.c -o build/lwt_prog.o
