# Introduction to the Kunai filter DSL

Kunai is the filter DSL that selects the packets bpf-ninja captures.
It is the default filter syntax of bpf-ninja, and you pass the expression as the last positional argument of the `bpf-ninja` command.
With the tcpdump syntax of `--cbpf`, multi-level encapsulations such as GTP-U, MPLS, VXLAN and SRv6 can only be written by computing byte offsets by hand.
In Kunai, you write such packets in the order the protocols are stacked.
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
# Basics: a chain follows the encapsulation layers
eth/ipv4/udp/vxlan/eth/ipv4@inner/tcp[dport==80]

# Chain quantifiers (+ * ?) for optional and repeated layers
eth/vlan?/ipv4/tcp                                   # VLAN tag is optional
eth/mpls+/ipv4/tcp                                   # one or more MPLS labels
eth/mpls{1,4}/ipv4/tcp                               # 1 to 4 MPLS labels

# alternation
eth/(ipv4|ipv6)/tcp                                  # IPv4 or IPv6

# where clause: arithmetic, boolean, IP literal compare
eth/ipv4@outer/udp/gtp/ipv4@inner/tcp where outer.total_length == inner.total_length + 36
eth/ipv6/tcp where ipv6.dst == fc00::/16
eth/ipv4/tcp where (ipv4.src == 10.0.0.0/8 or ipv4.src == 192.168.0.0/16) and tcp.dport == 443

# capture: how many bytes of the packet go to user space
eth/ipv4/tcp[dport==443] capture headers+128                    # headers + 128B
eth/ipv6/srv6/tcp capture absolute 256                          # fixed first 256B

# aux header: GTP opt / IPv6 ext / SRv6 segments / TCP options
eth/ipv4/udp/gtp/ipv4/tcp where gtp.opt.next_ext == 0           # GTP optional header field
eth/ipv6/srv6/tcp where srv6.segments[0].addr == fc00::1        # SRv6 segments[N]
eth/ipv6/srv6/tcp where any(srv6.segments.addr == fc00::1)      # existential (∃)
eth/ipv4/tcp where tcp.options.MSS.value == 1460                # TCP option lookup

# action atom (fexit attach): filter on the XDP return code
eth/ipv4/tcp where action == XDP_DROP
```

The `action` at the end is the verdict the program returned. The verdict is known only at exit, so it works only with `--mode exit`.
To find the protocols and fields you can use, see `--dsl-help` and [All bundled protocols](cli/generated/protocols.md).

## What it compiles to

Figure [-@fig:dsl-compile-overview] shows the stages of compilation.

![The stages through which a Kunai expression becomes instructions](../figures/svg/kunai-compile-pipeline.svg){#fig:dsl-compile-overview width=140mm}

| Value in the figure | What it is |
|---|---|
| `expr string` | The one-line expression. |
| `*ast.Filter` | The syntax tree of the expression. `parser.Parse` in `pkg/kunai/parser` builds it. |
| `*ir.Program` | The IR with the vocabulary resolved. `resolve.ResolveWithOptions` in `pkg/kunai/resolve` builds it. |
| `codegen.Output` | Holds the `asm.Instructions`. `codegen.Gen` in `pkg/kunai/codegen` builds it, and the host loads it into the kernel with cilium/ebpf. |

Kunai parses the expression into a syntax tree and resolves the protocols, the fields and the conditions for moving from a parent to a child against the vocabulary in `pkg/kunai/protocols/*.p4`. It then checks the types and compiles the expression into eBPF instructions.
The vocabulary is written in p4lite, a subset of P4-16.
The generated instructions are cilium/ebpf `asm.Instructions`: an eBPF subprogram that assumes neither XDP nor tc.
bpf-ninja embeds it in an fentry or fexit program for XDP, tc, cgroup-skb or netfilter, or in the XDP program of `--mode xdp`, and loads it into the kernel.
Fixed chains work on Linux 5.8 and later.
The quantifiers `+` and `*` and `{n,m}` with an upper bound above 4 on a fixed-length layer, variable-length headers and alternation use `bpf_loop` and bpf2bpf calls, so they need Linux 5.17 or later.
The requirements of each feature are in [Requirements for capturing packets](getting-started.md#requirements-for-capturing-packets).

## Limits

Kunai expressions are limited in what they can read and in the kernels they run on.

- At entry and exit, the filter can read only the first 512 bytes of the packet. In `--mode xdp`, only a chain of fixed-length layers can read past them. For details, see [Only the first 512 bytes of a packet can be read](dsl-usage.md#only-the-first-512-bytes-of-a-packet-can-be-read).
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
