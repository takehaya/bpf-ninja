[日本語版あり](./README.ja.md).

# kunai

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="../../docs/icons/kunai/logo-b.svg">
    <img src="../../docs/icons/kunai/logo-w.svg" width="280" alt="kunai">
  </picture>
</p>

`kunai` is a small Go library that compiles a one-line packet-filter DSL into eBPF instructions portable across targets, using P4-flavoured vocabulary files to describe protocol headers.

The library was extracted from [bpf-ninja](https://github.com/takehaya/bpf-ninja) and powers its default DSL filter mode, but the core `pkg/kunai` package is self-contained. It has no XDP-specific dependencies, because the optional XDP adapter lives in the separate `host/xdp` sub-package. You can wire it into any tracing, fentry, fexit, tc, or userspace BPF host that exposes a contiguous packet-bytes window.

> The status is pre-1.0. The public API is centred on `Compile`, with supporting ABI, help and host-adapter symbols listed under Versioning & stability below, and it may shift as the surface stabilises. Expect breaking changes between minor versions until 1.0.

## What it does

Given an expression such as:

```text
eth/ipv4/udp/vxlan/eth/ipv4/tcp[dport==443]
eth/ipv4/icmp[type==ECHO_REQUEST]                                       # named field constant
eth/ipv4/tcp where tcp.flags & (SYN | ACK) == SYN                       # flag check
eth/ipv4@outer/udp/gtp/ipv4@inner/tcp where outer.dst == 0xc0a80101
eth/mpls{1,8}/ipv4/tcp where tcp.dport == 80 capture absolute 128
eth/ipv4/udp/gtp[opt.next_ext == NONE]/ipv4/tcp                         # auxiliary header field
eth/ipv6/srv6/tcp where any(srv6.segments.addr == fc00::1)              # aux header stack quantifier
eth/ipv4/tcp where tcp.options.MSS.value == 1460                        # TCP option lookup
```

`kunai.Compile` returns:

- A main eBPF instruction stream that writes `1` (accept) or `0` (reject) into `R2`.
- Optional bpf2bpf callback subprograms, used internally when a filter lowers to `bpf_loop`: quantifiers (`+`, `*`, `{n,m>4}`) on a fixed-length layer, parser-machine self-loops, and `any`/`all` walks above `staticAuxCap`.
- A `CaptureInfo` describing how many bytes of each packet the host should pass to perf-buffer or ring-buffer output.
- An `Extractions` list naming the packet fields the filter staged into stack slots for `field in @set` predicates, plus a `Warnings` list of non-fatal compile notices.

The output is target-agnostic: it assumes only a contiguous packet window between two registers and a small set of working registers. Callers wrap it in a host-specific prologue that loads packet pointers, copies into a scratch buffer, and so on. See the [`codegen/codegen.go`](./codegen/codegen.go) package doc for the exact ABI.

## Installation

```bash
go get github.com/takehaya/bpf-ninja/pkg/kunai
```

Requires Go 1.26+.

## Quick start

```go
package main

import (
    "fmt"

    "github.com/cilium/ebpf"
    "github.com/cilium/ebpf/asm"
    "github.com/takehaya/bpf-ninja/pkg/kunai"
    "github.com/takehaya/bpf-ninja/pkg/kunai/codegen"
)

func main() {
    // Zero Capabilities: target-agnostic filter (no action atoms).
    // For an XDP fexit attach point, import pkg/kunai/host/xdp and
    // pass xdp.FexitCapabilities() instead.
    out, err := kunai.Compile("eth/ipv4/tcp[dport==443]", codegen.Capabilities{})
    if err != nil {
        panic(err)
    }

    // out.Main is the filter body. Wrap it with your host's prologue
    // (load R0=packet_start, R1=packet_end, R9=pkt_len, then jump in)
    // and trailing `Mov.Imm(R0, 0); Return()` for the BPF program.
    prog := asm.Instructions{
        // ... host-specific prologue setting R0/R1/R9 ...
    }
    prog = append(prog, out.Main...)
    prog = append(prog, out.Callbacks...) // bpf_loop callbacks (BTF-tagged)

    fmt.Printf("filter is %d insns + %d callback insns; capture cap = %d bytes\n",
        len(out.Main), len(out.Callbacks), out.Capture.MaxCapLen)

    _ = ebpf.ProgramSpec{}.Type
}
```

For a complete worked example that attaches to XDP fentry/fexit and captures perf events, see [`internal/program/program.go`](https://github.com/takehaya/bpf-ninja/blob/main/internal/program/program.go) in the parent bpf-ninja repo.

## Architecture

The pipeline is `expr → AST → IR → asm.Instructions`.
A hand-written recursive-descent parser builds the AST.
The IR holds vocabulary-resolved layer instances and binds every field reference to a concrete `*vocab.ProtocolSpec`.
Codegen lowers the IR to [cilium/ebpf](https://github.com/cilium/ebpf) `asm.Instructions`, with verifier-safe bounds checks at every layer boundary.

Quantifiers (`+`, `*`, `{n,m>4}`) on a fixed-length layer and parser-machine self-loops emit a `bpf_loop` helper call into a bpf2bpf subprogram, which requires Linux 5.17.
A repeated variable-length layer (`ipv4+`, `ipv6*`) unrolls to `MAX_DEPTH` parser machines instead of a bpf_loop chain.
Each machine's own option or extension walk keeps the 5.17 requirement where it applies.

Predicate codegen stays within the BPF_END byte-swap family, so it does not require BSWAP (`0xd7`, 6.6+).
CI gates the matrix on 6.1, 6.6, 6.12, 6.15, 6.18, 7.0, 7.1, 7.2, and 7.3-rc4 (`vimto`).
Chains without quantifiers or parser-machine self-loops can run on even older kernels.

The formal EBNF lives in [Kunai DSL and p4lite grammar reference](../../docs/en/dsl-grammar.md), and the register, stack, and `Capabilities` contract lives in [Kunai host ABI reference](../../docs/en/host-abi-reference.md).
Code-level entry points are `pkg/kunai/codegen/codegen.go` for the compile pipeline and ABI, and `pkg/kunai/vocab/p4lite/` for the strict P4-16 subset parser.
Variable-length header codegen is split for review readability across `parser_state.go`, `parser_trail.go`, `parser_select.go`, and `parser_loop.go` under `pkg/kunai/codegen/`.

## API

The public surface is intentionally small.
It includes the compilation and help entry points in `kunai`, the ABI and error types in `codegen`, `lexer`, and `resolve`, and the adapters under `host/`.
The full list appears under Versioning & stability below.
Other exported sub-packages such as `ast`, `ir`, `parser`, and `vocab` are semi-internal.
They exist to type internal stages or load custom vocabulary files at runtime, not as a general programming surface.

```go
// kunai
func Compile(expr string, caps codegen.Capabilities) (codegen.Output, error)

// codegen: three phase-scoped groups composed into a thin aggregate.
type Capabilities struct {
    Lex  LexCaps  // parser: label reservation
    Lang LangCaps   // resolver + codegen: action / set atom
    Host HostLayout // codegen: host packet-layout facts
}

type LexCaps struct {
    // ReservedLabels: symbol names @label cannot collide with.
    // nil → derived from Lang.Action keys by Compile.
    ReservedLabels map[string]bool
}

type LangCaps struct {
    // Action: symbolic name → integer for `where action == NAME`.
    // nil disables action atoms (the resolver rejects them).
    Action map[string]int32
    // ActionFetcher emits insns that load the action u32 into R3.
    // Required iff Action is non-nil.
    ActionFetcher ActionFetcher
    // PacketLenFetcher emits insns that load the packet length u32 into dst
    // for `pkt_len()`. When nil, codegen reads R9 with Mov32.
    PacketLenFetcher PacketLenFetcher
    // SetSlots resolves a `field in @set` predicate to the R10 stack
    // slot that holds the extracted field. nil disables `in @set`.
    SetSlots SetSlotResolver
}

type HostLayout struct {
    // VlanInMetadata: the kernel pre-extracted the outer VLAN tag into
    // skb metadata (tc), so a mandatory outer vlan/qinq layer is a type
    // error; an optional one compiles and reads whatever tag is left.
    VlanInMetadata bool
    // PacketStartsAtL3: the packet window begins at the network header
    // (cgroup-skb, netfilter, lwt, flow-dissector, sk-reuseport, sock-ops),
    // so the resolver warns on an `eth/...` chain root.
    PacketStartsAtL3 bool
    // PacketStartsAtPayload: the buffer holds L7 stream payload bytes
    // (sk-skb, sk-msg), so layer-less `where ...` filters are allowed and
    // L2 chain-root warnings are suppressed.
    PacketStartsAtPayload bool
}

type ActionFetcher interface {
    EmitFetch(dst asm.Register) asm.Instructions
}

type PacketLenFetcher interface {
    EmitFetch(dst asm.Register) asm.Instructions
}

type Output struct {
    Main        asm.Instructions
    Callbacks   asm.Instructions // bpf2bpf subprograms (if any)
    Capture     CaptureInfo
    Extractions []ExtractSlot    // stack slots staged for `in @set` map lookups
    Warnings    []string         // non-fatal resolver / codegen notices
    WireFrame   bool             // the filter parses the frame as on the wire (false when the host keeps the outer VLAN tag in metadata)
}
type CaptureInfo struct {
    MaxCapLen       int  // 0 = caller default (host falls back to its DefaultCapLen)
    FilterMinPrefix int  // bytes the filter actually reads (0 = caller fallback)
    NoPacketRead    bool // true when the filter reads no packet bytes (skip scratch copy)
    CaptureAll      bool // a `capture all` clause: capture at least the host default
}
```

### CaptureInfo fields

`MaxCapLen` is the number of payload bytes the host should reserve in the ringbuf and copy from the packet.
A non-zero value comes from an explicit `capture` clause; for `eth/ipv4/tcp`, `capture headers` gives 54 B, `capture headers+64` gives 118 B, and `capture absolute 96` gives 96 B.

When the DSL omits the `capture` clause entirely, the value stays at zero and the host should fall back to its own default.
`bpf-ninja` uses `DefaultCapLen = 1500`, capturing frames of up to 1500 bytes in full and truncating longer frames.
The no-clause case is sugar for `capture all`.
Users who want higher throughput from smaller ringbuf reservations must opt in with `capture headers`, or shrink the value via the host's CLI `--snaplen`.

`CaptureAll` is set when the filter has a `capture all` clause; `MaxCapLen` then holds the largest of the other clauses, 0 when there is none.
The host should capture its default length, or `MaxCapLen` when that is longer: `capture all capture headers` must not shrink to 54 B.

`FilterMinPrefix` is the maximum byte offset the compiled filter reads from the packet.
It combines the chain's natural header prefix sum with the rightmost field end of the merged where-clause.
bpf-ninja's tracing host (`filterScanLen` in `internal/program/program.go`) uses it to size the `bpf_probe_read_kernel` read into its per-CPU scratch map.
Filters whose layers are all fixed-length, such as `eth/vlan[tci==100]` at 18 B, avoid copying the conservative `ScratchBufSize` on every packet.

Zero means the analyser gave up and the host should fall back to the full scratch read.
It does so when a layer is quantified, when a layer's offset is known only at run time, or when a layer has a parser machine or flag-gated optional fields.
The bundled `ipv4`, `ipv6`, and `tcp` have parser machines, so `eth/ipv4/tcp where tcp.dport == 443` gives 0.
`FilterMinPrefix` is independent of `MaxCapLen`: the scratch-read optimisation always applies, whether or not the user opted into the ringbuf-reservation optimisation via `capture headers`.

`NoPacketRead` is true when the compiled filter never reads packet bytes, such as a layer-less `where action == SK_DROP` or a constant-false filter.
Tracing hosts use it to skip both the per-CPU scratch map lookup and `bpf_probe_read_kernel` on every packet.

### Host capabilities

The host wires kunai to its BPF attach point by constructing a `Capabilities` value. The kunai core ships no host-specific helpers; canonical adapters live under [`host/`](./host/) for all 11 hook kinds: `host/xdp`, `host/tc`, `host/cgroupskb`, `host/netfilter`, `host/lwt`, `host/flowdissector`, `host/skreuseport`, `host/socketfilter`, `host/sockops`, `host/skskb`, and `host/skmsg`. For an XDP fexit attach point:

```go
import xdphost "github.com/takehaya/bpf-ninja/pkg/kunai/host/xdp"

caps := xdphost.FexitCapabilities()
out, err := kunai.Compile(expr, caps)
```

At a tc attach point, the kernel has already moved the outer VLAN tag into skb metadata.
`tc.EntryCapabilities` and `tc.FexitCapabilities` declare `HostLayout.VlanInMetadata`.
The filter therefore reads the bytes as the kernel holds them, and a mandatory outer `vlan` or `qinq` layer fails with `ErrVlanInMetadata`.
A host that puts the tag back after the MAC addresses, as on the wire, uses `tc.WireEntryCapabilities` or `tc.WireFexitCapabilities` instead.
The compiled `Output.WireFrame` then tells the host to do so, as bpf-ninja does with `--tc-vlan-reinsert`.

Other hosts (userspace `BPF_PROG_TEST_RUN`, custom tracing) supply their own `ActionFetcher` and symbolic-name map by adding a `host/<name>/` package alongside `host/xdp/`. See [`codegen/caps.go`](./codegen/caps.go) for the `Capabilities` / `ActionFetcher` contract and the [`codegen/codegen.go`](./codegen/codegen.go) package doc for the runFilter ABI the host wraps.

### Error types

Each phase returns its errors as-is. Recognise them with `errors.As`/`errors.Is`:

- Lexer / parser errors are `*lexer.SyntaxError`.
- Resolver errors are `*resolve.ResolveError`, an alias of `lexer.SyntaxError` with file/line/col preserved.
- Codegen errors include `codegen.ErrNotImplemented` for valid DSL that the MVP codegen does not yet emit. Use `errors.Is(err, codegen.ErrNotImplemented)` to distinguish it from a bug. `codegen.ErrVlanInMetadata` is a type error for a mandatory `vlan` or `qinq` layer on hosts that keep the VLAN tag in skb metadata (`HostLayout.VlanInMetadata`). It does not wrap `ErrNotImplemented`.

## Bundled vocabulary

The library ships with 42 built-in protocol definitions.
They are `eth`, `vlan`, `qinq`, `cw`, `mpls`, `ipv4`, `ipv6`, `tcp`, `udp`, `icmp`, `icmp6`, `gre`, `esp`, `vxlan`, `geneve`, `gtp`, `srv6`, `pfcp`, `sctp`, `arp`, `nsh`, `erspan`, and `igmp`.

It also includes `ah`, `pim`, `vrrp`, `rarp`, `pppoed`, `pppoes`, `llc`, `snap`, `stp`, `isis`, `lldp`, `lacp`, `bfd`, `dns`, `wireguard`, `ospf`, `dhcp`, `bgp`, and `quic`.
They live as `.p4` files under [`protocols/`](./protocols/) and are embedded at build time with `//go:embed`.

To add a protocol, drop a `<name>.p4` file into `protocols/` and follow the dispatch-constant naming convention. The loader's regex tables in [`pkg/kunai/vocab/loader.go`](./vocab/loader.go) (search for the `classifyConsts` and `re*` regexes) are the authoritative reference. Any malformed name is rejected at startup.

The `.p4` files use a strict subset of P4-16 syntax: they pass the official `p4c --parse-only`, and CI verifies that on every change. See `docker/p4c-check/` in the parent repo for the test harness. Field named constants are also declared with standard P4-16 `enum bit<N>`.

Vocabulary parsing is memoised: `dslvocab.Bundled()` in `pkg/kunai/dslvocab/` wraps `vocab.Load` with `sync.Once`.
The 42 `.p4` files are parsed once per process, and every later `kunai.Compile()` call reuses the cached `ProtocolSpec` map.
There is no persistent on-disk or build-time cache.
Parsing the bundled set takes microseconds, far less than loading a BPF program, so the in-memory cache is enough.

## Versioning & stability

The public API covers these symbols:

- `kunai` functions: `kunai.Compile`, the custom-vocab variant `kunai.CompileWithVocab`, and the `--dsl-help` helpers `kunai.SyntaxHelp`, `kunai.ExamplesHelp`, `kunai.WriteProtocolCatalogue`, and `kunai.WriteProtocolHelp`.
- `codegen` types: `codegen.Capabilities` with `LexCaps`, `LangCaps`, `HostLayout`, and `SetSlotResolver`, plus `codegen.ActionFetcher`. It also includes `codegen.Output`, `CaptureInfo`, `ExtractSlot`, the host wrapper helper `codegen.MainFilterFuncBTF`, and the source-position-aware `codegen.PositionedError`.
- Adapters and errors: the 11 `host/*` adapter packages under [`host/`](./host/), and the error types listed above.

Stability rules:

- Everything else (AST nodes, IR types, vocab loader internals, parser internals, the `dslvocab.Bundled` cache) may change without notice.
- `pkg/kunai/dsltest` (the gopacket-based packet-level harness) is experimental until 1.0: its `Runner` API and packet builders may change without notice. Pin a tagged version if downstream tests depend on it.
- The protocol vocabulary is treated as part of the public surface: adding new protocols is non-breaking, while renaming or removing one is a breaking change. New protocol names also become reserved against `@label` names.

## Related projects

- [bpf-ninja](https://github.com/takehaya/bpf-ninja): non-invasive BPF observability tool across 11 network and tunnel hook kinds that is the primary consumer of this package.
- [cilium/ebpf](https://github.com/cilium/ebpf): the BPF assembler / loader the codegen targets.
- [cloudflare/cbpfc](https://github.com/cloudflare/cbpfc): alternative classical-BPF (tcpdump syntax) compiler, used by bpf-ninja when `--cbpf` is set (legacy fallback).
- [p4lang/p4c](https://github.com/p4lang/p4c): official P4 compiler, used in CI to verify our `.p4` vocab files stay within P4-16.

## License

Same as the parent bpf-ninja repository.
