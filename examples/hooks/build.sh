#!/bin/sh
set -eu
cd "$(dirname "$0")"
mkdir -p build
"${CLANG:-clang}" -O2 -g -target bpf -Wall -Werror -c xdp/xdp_prog.c -o build/xdp_prog.o
"${CLANG:-clang}" -O2 -g -target bpf -Wall -Werror -c tc/tc_prog.c -o build/tc_prog.o
"${CLANG:-clang}" -O2 -g -target bpf -Wall -Werror -c cgroup-skb/cgroup_skb_prog.c -o build/cgroup_skb_prog.o
"${CLANG:-clang}" -O2 -g -target bpf -Wall -Werror -c netfilter/netfilter_prog.c -o build/netfilter_prog.o
"${CLANG:-clang}" -O2 -g -target bpf -Wall -Werror -c lwt/lwt_prog.c -o build/lwt_prog.o
"${CLANG:-clang}" -O2 -g -target bpf -Wall -Werror -c flow-dissector/flow_dissector.c -o build/flow_dissector.o
"${CLANG:-clang}" -O2 -g -target bpf -Wall -Werror -c sk-reuseport/sk_reuseport.c -o build/sk_reuseport.o
"${CLANG:-clang}" -O2 -g -target bpf -Wall -Werror -c socket-filter/socket_filter.c -o build/socket_filter.o
"${CLANG:-clang}" -O2 -g -target bpf -Wall -Werror -c sock-ops/sock_ops.c -o build/sock_ops.o
"${CLANG:-clang}" -O2 -g -target bpf -Wall -Werror -c sk-skb/sk_skb.c -o build/sk_skb.o
"${CLANG:-clang}" -O2 -g -target bpf -Wall -Werror -c sk-msg/sk_msg.c -o build/sk_msg.o
"${GO:-go}" build -o build/nf_trigger netfilter/trigger.go
