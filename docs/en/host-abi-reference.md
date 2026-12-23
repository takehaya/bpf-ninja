# Kunai host ABI reference

This page is a reference for a host that embeds a Kunai filter in its own BPF program: what the host passes to the compiler and what it gets back.
It is for developers writing an adapter for a new host, and for developers working on `internal/program` or `internal/hook` in bpf-ninja.
The compiler's internal processing is described in [the Kunai compiler pipeline](dsl-internals.md), and using it as a Go library is described in [the Kunai Go library API](../../pkg/kunai/README.md).

## 1. The overall contract

The contract between a host and the compiler has two parts: values exchanged at compile time, and registers and stack at run time.
Figure [-@fig:kunai-host-abi] shows the compile-time values and where the host places the instructions it receives inside its wrapper.

![What a host passes to kunai.Compile, what it gets back, and where the parts go in the wrapper](../figures/svg/kunai-host-abi.svg){#fig:kunai-host-abi width=140mm}

The host builds the `Lex`, `Lang`, and `Host` parts of `codegen.Capabilities` and passes them to `kunai.Compile` together with the expression.
`kunai.Compile` returns a `codegen.Output`.
The host lays out the wrapper's instructions in the order shown in the figure, from top to bottom.

| Part of the figure | Provided by | Content |
|---|---|---|
| packet window | host | Prepares the range of bytes the filter reads. Puts the start in R0 and one past the last readable byte in R1. |
| `Main` | kunai | The body of the filter. Puts the result in R2 and arrives at the `filter_result` label. |
| `filter_result` | host | Branches on R2, which is 1 for accept and 0 for reject. |
| set lookups, capture | host | Looks up the sets and captures. |
| last `Return` | host | The host's final `Return`. |
| `Callbacks` | kunai | The host puts them after its last `Return`. |

`Capture`, `Extractions`, `Warnings`, and `WireFrame` are values, not instructions; the host reads them while building the wrapper.
The bpf-ninja tracing wrapper copies the start of the packet to a scratch buffer before setting R0 and R1. The XDP native wrapper points them directly at packet memory.

| Contract | Content | Section |
|---|---|---|
| `codegen.Capabilities` | Tells the compiler which atoms the host supports and the shape of the packet. | §2 |
| Adapters in `pkg/kunai/host` | Return `Capabilities` for 11 hook kinds. | §3 |
| `codegen.ErrVlanInMetadata` | A type error on a host that keeps the VLAN tag in metadata. | §4 |
| `codegen.Output` | Returns the instructions and the values the host uses at run time. | §5 |
| Registers | What the registers mean at the entry and exit of the filter. | §6 |
| Stack | The stack ranges the host and kunai use. | §7 |
| Scratch window | The upper limit on the packet length the filter can read. | §8 |

An adapter only returns `Capabilities`; it builds no part of the wrapper. The only instructions it supplies are those of its `FexitFetcher`, which codegen places inside `Main`.
The wrapper that copies the packet belongs to the host; in bpf-ninja, it lives in `internal/program` and `internal/hook`.
§9 gives the details.

## 2. Build the Capabilities

This section describes each item of `Capabilities` in `codegen/caps.go`.
`Capabilities` has three groups, each read by one stage.

| Group | Type | Read by |
|---|---|---|
| `Lex` | `LexCaps` | parser |
| `Lang` | `LangCaps` | resolver and codegen |
| `Host` | `HostLayout` | resolver and codegen |

The zero value of `Capabilities` produces a filter with no action atoms or sets, assuming a packet that starts at Ethernet with VLAN tags in its bytes.
The compiler only reads the `Action` and `ReservedLabels` maps and calls the methods of `ActionFetcher`, `PacketLenFetcher`, and `SetSlots`.
Several goroutines can share one value as long as nothing modifies the maps and those implementations are safe for concurrent calls.

### 2.1 Reserve labels with LexCaps

`LexCaps.ReservedLabels` is the set of names an expression cannot use as `@label`.
When it is nil, `kunai.Compile` builds the set from the keys of `Lang.Action`.
On a host whose actions include `XDP_DROP`, for example, the label `@XDP_DROP` is unavailable.
When `Lang.Action` is also nil, nothing is reserved.

### 2.2 Pass actions and sets with LangCaps

`LangCaps` carries the expression building blocks the host provides.

| Field | Type | Meaning |
|---|---|---|
| `Action` | `map[string]int32` | The NAME in `where action == NAME` and the integer to compare against. When nil, the resolver rejects action atoms. |
| `ActionFetcher` | `ActionFetcher` | Returns instructions that read the action value into R3. Required when `Action` is not nil. |
| `PacketLenFetcher` | `PacketLenFetcher` | Returns instructions that load the packet length as a u32 into `dst` for `pkt_len()`. When nil, codegen reads R9 with `Mov32`. |
| `SetSlots` | `SetSlotResolver` | Returns the stack slot where the field of `field in @set` is written. When nil, codegen rejects `in @set` with `ErrNotImplemented`. |

`HasActionAtoms` returns true when both `Action` and `ActionFetcher` are non-nil, and `HasSetAtoms` returns true when `SetSlots` is non-nil.

`EmitFetch(dst)` on an `ActionFetcher` returns instructions that read the action value into `dst` as a u32.
Codegen calls `EmitFetch(asm.R3)` and then compares the result with `Action[NAME]` using `JNE.Imm32`.
The comparison is 32-bit, so a negative action value matches on its lower 32 bits.

`EmitFetch(dst)` on a `PacketLenFetcher` loads the packet length into `dst` as a zero-extended u32.
Because multiple `pkt_len()` calls can appear in one filter, it may modify only `dst` (`R3`) and scratch `R2` and must use relative offsets rather than named jump symbols.

`SetSlotResolver` has two methods:

| Method | Meaning |
|---|---|
| `HasSet(setName)` | Reports whether the host has a set of that name. |
| `SlotFor(setName, fieldName)` | Returns the offset from R10 at which the key field is written, along with its size in bytes. `ok` is false when the set or the field does not exist. |

The slot `SlotFor` returns, from the offset for the returned size, must lie in the host range from -48 up to 0.
It must be aligned to its size, or to 8 bytes for a 16-byte field, and must not share a byte with the slot of another key field.
The slot is written while the filter runs and read by the host after it finishes, so codegen reports an error for any other slot.
The size it returns must match the width of the packet field.
§5.3 describes the value codegen writes to the slot.

### 2.3 Describe the packet with HostLayout

`HostLayout` describes the shape of the packet bytes the host presents to the filter.

| Field | Meaning |
|---|---|
| `VlanInMetadata` | The kernel moved the outer VLAN tag into skb metadata, so the bytes the filter reads contain no tag. When true, an expression that requires an outer vlan or qinq layer gives `ErrVlanInMetadata`. |
| `PacketStartsAtL3` | The packet bytes start at the L3 header. The generated offsets do not change; only the direction of the resolver's warning does. |
| `PacketStartsAtPayload` | The captured bytes are L7 stream payload with no L2/L3 header (`DLT_USER0`). Packet-layer chains are rejected; only layer-less `where` / `capture` clauses are accepted. |

When `PacketStartsAtL3` is false, a chain that does not start with `eth` triggers a warning.
When it is true, a chain that starts with `eth` triggers a warning.
Warnings go to `Output.Warnings`, and compilation does not fail.

## 3. Compare the 11 host adapters

This section compares all 11 adapters under `pkg/kunai/host` (covering 15 `ebpf.ProgramType`s).
Each adapter provides `Actions`, `FexitFetcher`, and functions that return `Capabilities`.

| Package | Hook (Context struct / Link type) | `Actions` | Function | `Lang` | `HostLayout` |
|---|---|---|---|---|---|
| `host/xdp` | `xdp` (`struct xdp_buff *` / `LINKTYPE_ETHERNET` 1) | `XDP_ABORTED` 0, `XDP_DROP` 1, `XDP_PASS` 2, `XDP_TX` 3, `XDP_REDIRECT` 4 | `FexitCapabilities` | `Actions` and `FexitFetcher` | zero value |
| `host/tc` | `tc` (`struct sk_buff *` / `LINKTYPE_ETHERNET` 1) | `TC_ACT_UNSPEC` -1, `TC_ACT_OK` 0 to `TC_ACT_TRAP` 8 | `FexitCapabilities` / `EntryCapabilities` | `Actions`+`FexitFetcher` / empty | `VlanInMetadata` |
| | | | `WireFexitCapabilities` / `WireEntryCapabilities` | `Actions`+`FexitFetcher` / empty | zero value |
| `host/cgroupskb` | `cgroup-skb` (`struct sk_buff *` / `LINKTYPE_RAW` 101) | `SK_DROP` 0, `SK_PASS` 1 | `FexitCapabilities` / `EntryCapabilities` | `Actions`+`FexitFetcher` / empty | `VlanInMetadata`, `PacketStartsAtL3` |
| `host/netfilter` | `netfilter` (`struct bpf_nf_ctx *` / `LINKTYPE_RAW` 101) | `NF_DROP` 0, `NF_ACCEPT` 1 | `FexitCapabilities` / `EntryCapabilities` | `Actions`+`FexitFetcher` / empty | `VlanInMetadata`, `PacketStartsAtL3` |
| `host/lwt` | `lwt` (`struct sk_buff *` / `LINKTYPE_RAW` 101; `LWTIn`, `LWTOut`, `LWTXmit`, `LWTSeg6Local`) | `BPF_OK` 0, `BPF_DROP` 2, `BPF_REDIRECT` 7, `BPF_LWT_REROUTE` 128 | `FexitCapabilities` / `EntryCapabilities` | `Actions`+`FexitFetcher` / empty | `VlanInMetadata`, `PacketStartsAtL3` |
| `host/flowdissector` | `flow-dissector` (`struct bpf_flow_dissector *` / `LINKTYPE_RAW` 101) | `BPF_OK` 0, `BPF_DROP` 2, `BPF_FLOW_DISSECTOR_CONTINUE` 129 | `FexitCapabilities` / `EntryCapabilities` | `Actions`+`FexitFetcher` / empty | `VlanInMetadata`, `PacketStartsAtL3` |
| `host/skreuseport` | `sk-reuseport` (`struct sk_reuseport_kern *` / `LINKTYPE_RAW` 101) | `SK_DROP` 0, `SK_PASS` 1 | `FexitCapabilities` / `EntryCapabilities` | `Actions`+`FexitFetcher` / empty | `VlanInMetadata`, `PacketStartsAtL3` |
| `host/socketfilter` | `socket-filter` (`struct sk_buff *` / `LINKTYPE_ETHERNET` 1) | `SKF_DROP` 0, `SKF_PASS` 1 (non-zero collapsed) | `FexitCapabilities` / `EntryCapabilities` | `Actions`+`FexitFetcher` / empty | `VlanInMetadata` |
| `host/sockops` | `sock-ops` (`struct bpf_sock_ops_kern *` / `LINKTYPE_RAW` 101) | `SOCK_OPS_ZERO` 0, `SOCK_OPS_NONZERO` 1 (non-zero collapsed) | `FexitCapabilities` / `EntryCapabilities` | `Actions`+`FexitFetcher` / empty | `VlanInMetadata`, `PacketStartsAtL3` |
| `host/skskb` | `sk-skb` (`struct sk_buff *` / `DLT_USER0` 147) | `SK_DROP` 0, `SK_PASS` 1 (non-zero collapsed) | `FexitCapabilities` / `EntryCapabilities` | `Actions`+`FexitFetcher` / empty | `PacketStartsAtPayload` |
| `host/skmsg` | `sk-msg` (`struct sk_msg *` / `DLT_USER0` 147) | `SK_DROP` 0, `SK_PASS` 1 | `FexitCapabilities` / `EntryCapabilities` | `Actions`+`FexitFetcher` / empty | `PacketStartsAtPayload` |

### 3.1 Hook scope and caveats

`SK_LOOKUP`, `CGROUP_SOCK`, `CGROUP_SOCK_ADDR`, and `CGROUP_SOCKOPT` carry only socket or tuple metadata without a packet buffer.
They are intentionally not registered as packet-capture hooks.

`socket-filter` defaults to `LINKTYPE_ETHERNET` (1), matching `AF_PACKET`/`SOCK_RAW` sockets where `skb->data` starts at L2.
On `AF_PACKET`/`SOCK_DGRAM` or `AF_INET` sockets where `skb->data` starts at L3/L4, the captured bytes do not carry an Ethernet header.

In `sock-ops`, packet-carrying RX or established callbacks (such as `PARSE_HDR_OPT_CB`) have a valid `skb` with `network_header` set.
Those callbacks are captured starting at L3 (`skb->head + skb->network_header`).
Packetless callbacks (`STATE_CB`, `RTT_CB`, and similar) and pre-IP TX callbacks (`HDR_OPT_LEN_CB`, `WRITE_HDR_OPT_CB`, where `network_header` is not yet populated) are skipped cleanly by the prologue (`PrologueCanExit`).

In `sk-msg`, before the target program calls `bpf_msg_pull_data`, `msg->data == msg->data_end` (`caplen == 0`, `orig_len == msg->sg.size`).
`fentry` still emits the zero-payload record, and `fexit` after `bpf_msg_pull_data` captures the full pulled payload bytes.

For `socket-filter`, `sock-ops`, and `sk-skb`, `CollapseNonZeroAction` collapses non-zero entry returns to `1` (`SKF_PASS`, `SOCK_OPS_NONZERO`, `SK_PASS`).
Exit captures therefore emit at most two pcap-ng verdict interfaces.
When `--func` targets a subfunction, collapsing is disabled and raw return values are preserved.

### 3.2 Capabilities and ActionFetcher

At fentry no action has been observed yet, so `EntryCapabilities` leaves `Lang` empty.
`host/xdp` has no `EntryCapabilities`; bpf-ninja's `internal/hook` uses the zero value of `Capabilities` for XDP fentry.

All 11 `FexitFetcher`s return the same instructions.
They read the pointer to the tracing argument array from stack offset -48, then a u32 at offset 8 of that array.
This assumes the fexit of a function with one argument, whose return value is the second entry of the argument array.
A host that attaches to functions with a different number of arguments must pass its own `ActionFetcher`.

The tc `Wire*Capabilities` are for a host that writes the outer VLAN tag back from metadata into the bytes the filter reads.
They set `VlanInMetadata` to false, so vlan and qinq layers read the same as on other hosts.
Such a host must pass the filter bytes with the tag restored immediately after the MAC addresses.

bpf-ninja does not pick an adapter directly; it uses the `EntryCaps` and `FexitCaps` of the `Hook` in `internal/hook`.
`compileFilterWithSlots` in `internal/program/program.go` completes the `Capabilities` as follows, then calls `kunai.Compile`:

1. It looks up the `Hook` with `hook.ByProgramType` from the target program's type, then calls `FexitCaps` for fexit or `EntryCaps` for fentry.
2. For fexit, it replaces `Lang.ActionFetcher` with `savedReturnFetcher`. This fetcher reads a u32 at stack offset -12, the return value the prologue located from the BTF prototype and copied there.
3. When `TCVlanReinsert` is true (`--tc-vlan-reinsert`) and the hook has `OuterVlanTag`, it sets `Host.VlanInMetadata` to false.
4. For a capture that uses packet sets, it puts `pktSetSlots` in `Lang.SetSlots`.

The XDP native path of `--mode xdp` has the same shape as fentry and compiles with the zero value of `Capabilities`.

## 4. Handle ErrVlanInMetadata

This section lists the expressions that are type errors on a host that keeps the VLAN tag in metadata.
On such a host, where `HostLayout.VlanInMetadata` is true, an expression that requires an outer VLAN tag layer fails with `codegen.ErrVlanInMetadata`.
`checkHostLayerSupport` returns this error in the first check of `codegen.Gen`.
It does not wrap `ErrNotImplemented`, so `errors.Is` can tell the two apart.

An outer tag layer is a vlan or qinq layer that follows the root `eth` with only tag layers in between.
A tag inside a tunnel lives in the packet bytes, so the rule does not cover it.
A chain whose root is not `eth`, such as an `ipv4/...` chain on cgroup-skb or netfilter, has no outer tag layer and never gets this error.

| Expression | Result on a host where `VlanInMetadata` is true |
|---|---|
| `eth/vlan/ipv4/tcp` | `ErrVlanInMetadata`. |
| `eth/qinq/vlan?/ipv4` | `ErrVlanInMetadata`, because qinq is required. |
| `eth/(vlan\|qinq)/ipv4` | `ErrVlanInMetadata`, because an alternation cannot be skipped. |
| `eth/vlan?/ipv4/tcp`, `eth/vlan*/ipv4` | Compiles. On a frame with one tag, the vlan layer reads as absent. |
| `eth/ipv4/udp/vxlan/eth/vlan/ipv4` | Compiles. |

The error message names the layer and suggests two fixes: make the layer optional, or use a host that puts the tag back.
bpf-ninja adds a hint pointing to `--tc-vlan-reinsert` when this error occurs.

## 5. Receive the Output

This section describes each field of `codegen.Output` and how a host uses it.

| Field | Type | Content |
|---|---|---|
| `Main` | `asm.Instructions` | The body of the filter. The host places it inside its wrapper. |
| `Callbacks` | `asm.Instructions` | The bpf2bpf subprograms that bpf_loop calls. Empty when there are none. |
| `Capture` | `CaptureInfo` | The length to copy and the length the filter reads. |
| `Extractions` | `[]ExtractSlot` | The slots where fields were written for `in @set`. |
| `Warnings` | `[]string` | Warnings from the resolver and codegen. |
| `WireFrame` | `bool` | Whether the filter assumes the bytes of the frame as on the wire. |

The method `Output.Instructions()` returns `Main` and `Callbacks` joined.
When you load without a wrapper, you can use this sequence unchanged.

### 5.1 Join Main and Callbacks

`Main` puts the result in R2 when it reaches the `filter_result` label.
The host attaches the `filter_result` label to one of its own instructions.
bpf-ninja's `runFilter` places `JEq R2, 0, exit` right after `Main` and attaches `filter_result` to it.

`Callbacks` must be outside the control flow of main.
The host places `Callbacks` after its own last `Return`.
When `Callbacks` is not empty, the kernel also requires BTF func_info for the outer program, so the host attaches the `btf.Func` from `codegen.MainFilterFuncBTF(name)` to its own first instruction.
bpf-ninja's `finishProgram` attaches that `btf.Func`, with the name `bpf_ninja_filter`, and appends `Callbacks` after it places the `exit` label and `Return`.
Codegen has already attached each callback's own `btf.Func` to its first instruction.

### 5.2 Read CaptureInfo

`CaptureInfo` has the values below.
[The Kunai compiler pipeline, §8](dsl-limits.md#8-estimate-the-capture-length) explains how they are computed.

| Field | Meaning | When 0 |
|---|---|---|
| `MaxCapLen` | The length to copy from the packet and output, derived from the capture clause. | There is no capture clause, or it is `capture all`. The host uses its own default. |
| `FilterMinPrefix` | The length of the start of the packet that the filter reads to decide. | The analysis gave up. The host copies the whole scratch window. |
| `CaptureAll` | A `capture all` clause is present, so the host captures the whole packet: its own default length, or `MaxCapLen` when that is longer. | false: there is no `capture all` clause. |

When `MaxCapLen` is 0, bpf-ninja uses `DefaultCapLen`, 1500 bytes, and `SnaplenOverride` from `--snaplen` takes precedence when set.
With `CaptureAll`, bpf-ninja uses `DefaultCapLen` unless `MaxCapLen` is longer.
The tracing path's `filterScanLen` uses `FilterMinPrefix`: it copies that length when the value is in the range 1 to 512, and 512 bytes otherwise.
When `ObserverPrefetch` is true (`--observer-prefetch`), it always copies 512 bytes.
The XDP native path does not copy the packet, so it does not use `FilterMinPrefix`.

### 5.3 Receive set keys through Extractions

`field in @set` does not look up a map inside the filter.
Codegen only writes the field to the slot that `SetSlotResolver.SlotFor` returned; the host looks up the map after the filter and decides there.
Kunai therefore knows nothing about maps, FDs, or BTF.

For each slot it wrote, an `ExtractSlot` holds:

| Field | Meaning |
|---|---|
| `SetName` | The name of the set. |
| `FieldName` | The name of the key field, the same as the field name in the expression. |
| `StackOff` | The offset from R10 that was written. |
| `StoreSize` | The number of bytes written. |

The value written to the slot depends on the width of the field:

- For a 1-, 2-, 4-, or 8-byte field, codegen reads network-order bytes from the packet, converts them with `asm.HostTo(asm.BE, ...)`, and stores the result in host byte order. `setmap.BuildKey` builds keys with `binary.NativeEndian`, so the two match.
- A 3-, 5-, 6-, or 7-byte field, or a slice covering that many bytes, is zero-extended to 4 or 8 bytes in host byte order (`StoreSize` is 4 or 8). When a primary field has that many bytes left in its header, one load and shift suffice. Tail fields, aux fields, and slices use two exact-range loads and widen in a register.
- For a 16-byte field, codegen writes the bytes as they are on the wire, in two stores of 8 bytes each.

These cases are errors:

- The host did not pass `SetSlots`. This is `ErrNotImplemented`.
- `HasSet` is false, or the `ok` of `SlotFor` is false.
- The slot is in kunai's region, or its size differs from the width of the key.
- The same key field of the same set is written twice.
- `in @set` appears inside an alternative of an alternation. This is a resolver error.

`pktSetSlots` in bpf-ninja's `internal/program/setslots.go` assigns keys to the 16 bytes from -24 to -40.
The wrapper zeroes the region with `emitPktSetKeyZeroing` before the filter and looks up each set with `emitPktSetLookups` after it.
When a lookup misses, nothing is captured.

### 5.4 Read Warnings and WireFrame

`Warnings` is a list of non-fatal notes that bpf-ninja prints on standard error.
It holds warnings about the root of the chain and about unreachable layers or alternatives.
The wording is not fixed, so do not parse it in a program.

`WireFrame` is `!caps.Host.VlanInMetadata`.
When it is true, the filter assumes the outer VLAN tag is in the frame bytes.
A host that keeps the VLAN tag in metadata passes bytes with the tag put back only to filters whose `WireFrame` is true.
On bpf-ninja's tc path, `buildFilterBody` checks `WireFrame` and uses `wireFrameCopy`.

## 6. Keep registers intact at the filter boundary

This section states the register contract at the entry and exit of `Main`.
The authoritative source is the package doc of `codegen/codegen.go`.

| Register | Entry | Inside `Main` | Exit |
|---|---|---|---|
| R0 | Start of the packet window: the scratch buffer on a tracing host, the packet memory on XDP native. | Used by kunai. | Undefined. |
| R1 | One past the last readable byte. | Upper limit for bounds checks. | Undefined. |
| R2 | Not needed. | Also used to hold constants. | 1 for accept, 0 for reject. |
| R3, R4, R5 | Not needed. | Used by kunai. | Undefined. |
| R6, R7, R8 | Host values. | Not read or written. | Same as at entry. |
| R9 | Readable packet length. | Read by `pkt_len()` when `PacketLenFetcher` is nil; never written. | Same as at entry. |
| R10 | Stack. | Uses the ranges of §7. | Unchanged. |

`Main` does not call bpf2bpf functions.
The only helper it may call is `bpf_loop`; after the call it reloads R0 and R1 from the ctx on the stack, and R4 as well during a layer walk.
`TestGolden` in `pkg/kunai/dsltest` checks that, for every golden filter, `Main` does not write R6 to R9 and does not call bpf2bpf functions.
`TestZeroCapsIsHostAgnostic` in `pkg/kunai` checks that a filter compiled with the zero value of `Capabilities` does not refer to R6 to R9 and does not touch slots shallower than `KunaiStackTop`.

`Callbacks` are called by bpf_loop in a separate frame.
A callback may use R6 and R7 internally, but the BPF calling convention preserves the caller's values.

bpf-ninja's tracing wrapper puts the context in R6, the start of the packet in R7, `orig_len` in R8, and the readable packet length in R9 before it runs the filter.
R8 keeps `orig_len` across the filter, and the wrapper then writes it to the capture metadata.
This contract matches `Hook.PacketPrologue` in `internal/hook`, and [the capture data path](capture-datapath.md#build-and-attach-a-capture) has a table of it too.

## 7. Share the stack

This section shows how the host and kunai divide the stack.
The boundary is `codegen.KunaiStackTop`, -56.
Kunai's shallowest slot is the 8 bytes from -56, so the host range starts at -48.

| Range | Owner | Use |
|---|---|---|
| -48 to 0 | host | Host values stay live while the filter runs. Kunai reaches them only through the instructions of the host-supplied `ActionFetcher` and the slots returned by `SetSlotResolver`. |
| -56 to -512 | kunai | Kunai uses this range while the filter runs. The layout is described in [the Kunai compiler pipeline, §4.4](dsl-codegen.md#44-check-the-stack-layout). |

The host may use slots deeper than -56 temporarily, but only before the filter runs.
Once the filter starts, those values are overwritten.
bpf-ninja builds the keys for argument-based sets in a region starting at -120 and completes those lookups before the filter.

bpf-ninja keeps the tag at -8, the fexit return value at -12, and the pointer to the argument array at -48 live across the filter.
Packet set keys go in the range -24 to -40.
The full table is in [the capture data path](capture-datapath.md#build-and-attach-a-capture) and in the eBPF program generation comment in `internal/program/program.go`.

A cBPF filter from `--cbpf` follows the same boundary.
`internal/program/filter_pcap.go` sets the cbpfc `StackOffset` from `KunaiStackTop`, which puts the scratch memory deeper than -56.

## 8. Provide the 512-byte scratch window

This section states the upper limit on the packet length the filter can read and the size of the scratch buffer the host provides.
`codegen.ScratchBufSize` is 512.
A tracing host copies the start of the packet into a per-CPU scratch buffer before the filter and passes that range in R0 and R1.
bpf-ninja's `runFilter` copies the smaller of R9 and the scan length.
The scan length is `FilterMinPrefix` when that value falls in the range 1 to 512, and 512 otherwise.

On every host, a variable-length walk stops its cursor at this value.
A packet is rejected when its walk, or a read after it, goes past 512 bytes.
A fixed-length layer that goes past 512 bytes also fails the bounds check against R1 on a host that copies to scratch.
The [BPF comparison tests](dsl-semantics.md#testing-the-read-limit-with-srv6) set Lean's `Host.filterBytes` to `codegen.ScratchBufSize`.

bpf-ninja's scratch buffer is a PerCPUArray map named `ninja_<label>_sc`, created by `createScratch`, with a 512-byte value.
The tests in `pkg/kunai/dsltest` also use a map of the same `ScratchBufSize`.

## 9. Where the packet-copying wrapper lives

This section lists the bpf-ninja wrapper functions that handle the work before and after the filter.
An adapter returns only `Capabilities`, so all of this lives on the host side.

| Task | Location |
|---|---|
| Prepare R6 to R9 and stack offset -48 from the context. | `Hook.PacketPrologue` in `internal/hook` |
| Read the outer VLAN tag from metadata. | `Hook.OuterVlanTag` in `internal/hook` |
| Return the `Capabilities` for each hook. | `Hook.EntryCaps` and `Hook.FexitCaps` in `internal/hook` |
| Finalize the `Capabilities` and call `kunai.Compile`. | `compileFilterWithSlots` in `internal/program/program.go` |
| Lay out the tag, the argument conditions, the sets, the filter, and the packet set lookups. | `buildFilterBody` in `internal/program/program.go` |
| Get the scratch buffer, copy the start of the packet with `bpf_probe_read_kernel`, set R0 and R1, and place `Main`. | `runFilter` in `internal/program/program.go` |
| Copy the frame with the outer VLAN tag put back. | `wireFrameCopy` in `internal/program/program.go` |
| On XDP native, point R0 and R1 directly at the packet memory and place `Main`. | `runFilterDirect` in `internal/program/program_xdp.go` |
| Place `exit`, append `Callbacks`, and attach the BTF. | `finishProgram` in `internal/program/program.go` |
| Assign the packet set slots and look them up. | `pktSetSlots` in `internal/program/setslots.go` |

The smallest wrapper, used by the tests, is `buildXDPWrapper` in `pkg/kunai/dsltest/runner.go`.
As an XDP program, it copies the packet to the scratch buffer with `bpf_xdp_load_bytes` and runs the filter under the same register contract.
The details are in [the vocabulary loader and the test infrastructure](internals/kunai-vocab-and-testing.md#32-run-packets-with-the-dsltest-runner).

## Related documents

- [The Kunai compiler pipeline](dsl-internals.md) covers the processing up to the `Output`.
- [The Kunai Go library API](../../pkg/kunai/README.md) explains how to use `Compile`.
- [The capture data path](capture-datapath.md) shows what the bpf-ninja wrapper does before and after the filter.
- [`codegen/caps.go`](../../pkg/kunai/codegen/caps.go) and [`codegen/codegen.go`](../../pkg/kunai/codegen/codegen.go) are the authoritative source for the contract.
