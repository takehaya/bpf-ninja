#!/bin/sh
set -eu
cd "$(dirname "$0")"
mkdir -p build
"${CLANG:-clang}" -O2 -g -target bpf -Wall -Werror -c lwt/lwt_prog.c -o build/lwt_prog.o
"${CLANG:-clang}" -O2 -g -target bpf -Wall -Werror -c flow-dissector/flow_dissector.c -o build/flow_dissector.o
"${CLANG:-clang}" -O2 -g -target bpf -Wall -Werror -c sk-reuseport/sk_reuseport.c -o build/sk_reuseport.o
