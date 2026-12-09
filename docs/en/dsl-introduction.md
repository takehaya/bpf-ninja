# Introduction to the Kunai filter DSL

Kunai is the filter DSL that selects the packets bpf-ninja captures.
It is the default filter syntax of bpf-ninja, and you pass the expression as the last positional argument of the command.
With the tcpdump syntax of `--cbpf`, multi-level encapsulations such as GTP-U, MPLS, VXLAN and SRv6 can only be written by computing byte offsets by hand.
In Kunai, you write such packets as the protocols stack up, in order.
You can also write conditions that walk variable-length structures, such as a chain of IPv6 extension headers, and conditions such as "any SRv6 segment matches".

To filter on function arguments or struct members, use `--arg-filter`, which has its own syntax separate from Kunai.
See [Filter on arguments and members](arg-member-filter.md) for how to write it.

## Try the smallest example

You can check an expression by compiling it, without loading any BPF.
This needs neither root nor a target program.

```sh
./bpf-ninja --dump-asm filter 'eth/ipv4/tcp[dport==443]'
```

The expression matches packets stacked as Ethernet, IPv4 and TCP, in that order, whose TCP destination port is 443.
If it compiles, the generated eBPF instructions are printed to standard output.

## A short tour of the syntax

Layers are joined with `/`, and the fields of each layer are compared inside `[...]`.
Comparisons and arithmetic across layers go after `where`, and `capture` sets the length to save.
When the same protocol appears twice, labels such as `@inner` tell them apart.

```
# 基本: encapsulation 階層を chain で表現
eth/ipv4/udp/vxlan/eth/ipv4@inner/tcp[dport==80]

# chain quantifier (+ * ?) で「0 個以上」「1 個以上」を表現
eth/vlan?/ipv4/tcp                                   # VLAN tag は optional
eth/mpls+/ipv4/tcp                                   # MPLS stack は 1 段以上
eth/mpls{1,4}/ipv4/tcp                               # MPLS stack 1-4 段

# alternation
eth/(ipv4|ipv6)/tcp                                  # IPv4 でも IPv6 でも

# where 句で arithmetic / boolean / IP literal compare
eth/ipv4@outer/udp/gtp/ipv4@inner/tcp where outer.total_length == inner.total_length + 36
eth/ipv6/tcp where ipv6.dst == fc00::/16
eth/ipv4/tcp where (ipv4.src == 10.0.0.0/8 or ipv4.src == 192.168.0.0/16) and tcp.dport == 443

# capture: パケットの何バイトを userspace に渡すか
eth/ipv4/tcp[dport==443] capture headers+128                    # ヘッダ + 128B
eth/ipv6/srv6/tcp capture absolute 256                          # 先頭 256B 固定

# aux header: GTP opt / IPv6 ext / SRv6 segments / TCP options
eth/ipv4/udp/gtp/ipv4/tcp where gtp.opt.next_ext == 0           # GTP optional header の field
eth/ipv6/srv6/tcp where srv6.segments[0].addr == fc00::1        # SRv6 segments[N]
eth/ipv6/srv6/tcp where any(srv6.segments.addr == fc00::1)      # ∃ 量化
eth/ipv4/tcp where tcp.options.MSS.value == 1460                # TCP option lookup

# action atom (fexit attach 時): XDP の return code で絞り込み
eth/ipv4/tcp where action == XDP_DROP
```

The groups in the block show:

- a chain that follows the encapsulation layers;
- chain quantifiers: `?` makes the VLAN tag optional, `+` means one or more MPLS labels, and `{1,4}` one to four;
- alternation: IPv4 or IPv6;
- `where` clauses with arithmetic, boolean operators and comparisons with IP literals;
- the `capture` clause, which sets how many bytes of the packet go to user space: the headers plus 128 bytes, or a fixed 256 bytes from the start;
- aux headers: a field of the GTP optional header, SRv6 `segments[N]`, an existential `any(...)` and a TCP option lookup;
- the `action` atom, which filters on the XDP return code when attached with fexit.

The `action` at the end is the verdict the program returned. The verdict is known only at exit, so it works only with `--mode exit`.
To find the protocols and fields you can use, see `--dsl-help` and [All bundled protocols](cli/generated/protocols.md).

## What it compiles to

```
filter expr  →  AST  →  IR (vocab 解決済)  →  asm.Instructions  →  cilium/ebpf load
   ↑                ↑                              ↑
   one-liner       parser                          codegen
                   (pkg/kunai/parser/)          (pkg/kunai/codegen/)
```

Kunai parses the expression into a syntax tree, resolves the protocols, the fields and the conditions for moving from a parent to a child against the vocabulary in `pkg/kunai/protocols/*.p4`, checks the types, and then compiles it into eBPF instructions.
The vocabulary is written in p4lite, a subset of P4-16.
The generated instructions are cilium/ebpf `asm.Instructions`: an eBPF subprogram that assumes neither XDP nor tc.
bpf-ninja embeds it in an fentry or fexit program for XDP, tc, cgroup-skb or netfilter, or in the XDP program of `--mode xdp`, and loads it into the kernel.
Fixed chains work on Linux 5.8 and later.
The quantifiers `+` and `*`, `{n,m}` with an upper bound above 4, variable-length headers and alternation use `bpf_loop` and bpf2bpf calls, so they need Linux 5.17 or later.
The requirements of each feature are in [Prerequisites in the README](../../README.md#prerequisites).

## Limits

Kunai expressions are limited in what they can read and in the kernels they run on.

- At entry and exit, the filter can read only the first 512 bytes of the packet. For details, see [Only the first 512 bytes of a packet can be read](dsl-usage.md#only-the-first-512-bytes-of-a-packet-can-be-read).
- cgroup-skb and netfilter packets start at L3, so start the expression with `ipv4/...` or `ipv6/...`.
- `action` works only at exit. Writing it in an entry expression is a compile error.
- The tcpdump syntax of `--cbpf` works only in a build with libpcap.

## Choose what to read next

| Goal | Page |
|---|---|
| Write filter expressions for the CLI | [bpf-ninja DSL usage guide](dsl-usage.md) |
| Check tunnel expressions before loading | [Check expressions for tunnel contents](examples/tunnel-filters.md) |
| Look up the exact grammar | [Kunai DSL and p4lite grammar reference](dsl-grammar.md) |
| Look up the rules for types, operators and errors | [Type rules, operations and errors](dsl-types.md) |
| Read the abstract syntax, typing rules and operational semantics | [Formal semantics of the Kunai DSL](dsl-semantics.md) |
| Look up the bundled protocols and fields | [All bundled protocols](cli/generated/protocols.md) |
| Add a new protocol | [Add a new protocol in P4: vocabulary authoring guide](dsl-vocab-authoring.md) |
| Use it as a Go library | [Kunai Go library API](../../pkg/kunai/README.md) |
| Look up what a host passes in and gets back | [Kunai host ABI reference](host-abi-reference.md) |
| Read the compiler implementation | [Compilation pipeline and code generation](dsl-internals.md), [The vocabulary loader and the test infrastructure](internals/kunai-vocab-and-testing.md) |
| Read why the vocabulary uses P4-16 | [Why the vocabulary uses P4-16](kunai-overview-article.md) |
| See the performance compared with cbpfc | [Kunai filter performance benchmark](dsl-benchmark.md) |
