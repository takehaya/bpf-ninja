# <span class="kunai-mark" aria-hidden="true"></span>Introduction to the Kunai filter DSL

Kunai is the default packet filter language in bpf-ninja.
List protocols from the outermost header inward and put each condition on the header it checks.
For example, `eth/ipv4/tcp[dport==443]` selects TCP packets with destination port 443 inside Ethernet and IPv4.

<div class="kunai-paths">

<span>Write filters</span>
[Examples](dsl-usage.md) [Grammar](dsl-grammar.md) [Types and errors](dsl-types.md)

<span>Use Go</span>
[Library API](../../pkg/kunai/README.md) [Host ABI](host-abi-reference.md)

</div>

See [Kunai capabilities and limits](dsl-support.md) for examples of supported and unsupported expressions.

Pass the filter as the last argument to `bpf-ninja`.
Kunai computes the offsets for headers inside VXLAN or GTP-U tunnels.
It can also follow IPv6 extension headers and search the segment list in SRv6.

To filter on function arguments or struct members, see [how to use `--arg-filter`](arg-member-filter.md).

## Try the smallest example

You can check an expression by compiling it without loading any BPF.
This needs neither root nor a target program.

```sh
./bpf-ninja --dump-asm filter 'eth/ipv4/tcp[dport==443]'
```

The expression matches packets stacked as Ethernet, IPv4 and TCP, in that order, with TCP destination port 443.
If it compiles, the generated eBPF instructions are printed to standard output.

## A short tour of the syntax

Layers are joined with `/`, and each layer's fields are compared inside `[...]`.
Comparisons and arithmetic across layers go after `where`, and `capture` sets the length to save.
When the same protocol appears twice, labels such as `@inner` tell the two apart.

```
# Basics: a chain follows the encapsulation layers
eth/ipv4/udp/vxlan/eth/ipv4@inner/tcp[dport==80]

# Chain quantifiers (+ * ?) for optional and repeated layers
eth/vlan?/ipv4/tcp                                   # VLAN tag is optional
eth/mpls+/ipv4/tcp                                   # one or more MPLS labels
eth/mpls{1,4}/ipv4/tcp                               # 1 to 4 MPLS labels

# alternation
eth/(ipv4|ipv6)/tcp                                  # IPv4 or IPv6

# Named constants and flag checks
eth/ipv4/icmp[type==ECHO_REQUEST]                    # field enum constant
eth/ipv4/tcp where tcp.flags & (SYN | ACK) == SYN    # initial SYN packet

# where clause: arithmetic, boolean, IP literal compare
eth/ipv4@outer/udp/gtp/ipv4@inner/tcp where outer.total_length == inner.total_length + 36
eth/ipv6/tcp where ipv6.dst == fc00::/16
eth/ipv4/tcp where (ipv4.src == 10.0.0.0/8 or ipv4.src == 192.168.0.0/16) and tcp.dport == 443

# capture: how many bytes of the packet go to user space
eth/ipv4/tcp[dport==443] capture headers+128                    # headers + 128B
eth/ipv6/srv6/tcp capture absolute 256                          # fixed first 256B

# aux header: GTP opt / IPv6 ext / SRv6 segments / TCP options
eth/ipv4/udp/gtp/ipv4/tcp where gtp.opt.next_ext == NONE        # GTP optional header field
eth/ipv6/srv6/tcp where srv6.segments[0].addr == fc00::1        # SRv6 segments[N]
eth/ipv6/srv6/tcp where any(srv6.segments.addr == fc00::1)      # existential (∃)
eth/ipv4/tcp where tcp.options.MSS.value == 1460                # TCP option lookup

# action atom (fexit attach): filter on the XDP return code
eth/ipv4/tcp where action == XDP_DROP
```

The `action` at the end is the verdict the program returned. The verdict is known only at exit, so `action` works only with `--mode exit`.
To find the protocols, fields, and named constants you can use, see `--dsl-help` and [All bundled protocols](cli/generated/protocols.md).

## What it compiles to

Figure [-@fig:dsl-compile-overview] shows the stages of compilation.

![The stages through which a Kunai expression becomes instructions](../figures/svg/kunai-compile-pipeline.svg){#fig:dsl-compile-overview width=140mm}

| Value in the figure | What it is |
|---|---|
| `expr string` | The one-line expression. |
| `*ast.Filter` | The syntax tree of the expression. `parser.Parse` in `pkg/kunai/parser` builds it. |
| `*ir.Program` | The IR with the vocabulary resolved. `resolve.ResolveWithOptions` in `pkg/kunai/resolve` builds it. |
| `codegen.Output` | Holds the `asm.Instructions`. `codegen.Gen` in `pkg/kunai/codegen` builds it, and the host loads it into the kernel with cilium/ebpf. |

Kunai parses the expression into a syntax tree and resolves its protocols, fields, and parent-to-child conditions against the vocabulary in `pkg/kunai/protocols/*.p4`.
It then checks the types and compiles the result into eBPF instructions.
The vocabulary is written in p4lite, a subset of P4-16.

The generated instructions are cilium/ebpf `asm.Instructions`: an eBPF subprogram that assumes no specific hook.
bpf-ninja embeds it in an fentry or fexit observer for any of the 11 supported hook kinds, or in `--mode xdp`, and loads it into the kernel.

Fixed chains work on Linux 5.8 and later.
Fixed-layer quantifiers (`+`, `*`, and `{n,m}` above 4), variable-length headers, and alternation use `bpf_loop` and bpf2bpf calls, so they need Linux 5.17 or later.
The requirements of each feature are in [Requirements for capturing packets](getting-started.md#requirements-for-capturing-packets).

## Limits

Kunai expressions have limits on what they can read and on which kernels they run.

- At entry and exit, the filter can read only the first 512 bytes of the packet. In `--mode xdp`, only a chain of fixed-length layers can read past them. For details, see [Only the first 512 bytes of a packet can be read](dsl-usage.md#only-the-first-512-bytes-of-a-packet-can-be-read).
- L3-start hooks (`cgroup-skb`, `netfilter`, `lwt`, `flow-dissector`, `sk-reuseport`, `sock-ops`) start at the IP header, so begin with `ipv4/...` or `ipv6/...`.
- L7 payload hooks (`sk-skb`, `sk-msg`) have no L2/L3 header; write layer-less predicates such as `where action == SK_PASS`.
- `action` works only at exit. Writing it in an entry expression is a compile error.
- The tcpdump syntax of `--cbpf` works only in a build with libpcap.

## Choose what to read next

| Goal | Page |
|---|---|
| Write filter expressions for the CLI | [Writing filter expressions with examples](dsl-usage.md) |
| Check tunnel expressions before loading | [Filters for tunnels and stacked headers](examples/tunnel-filters.md) |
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
