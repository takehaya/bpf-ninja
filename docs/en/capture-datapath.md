# Follow the capture data path from the kernel hook to the output file

This page walks through the code from the moment a kernel hook selects a packet until it is written to an output file, one stage at a time.
It is for developers who change the capture path and need to find what each stage does and where its code lives.
For the user-facing operation, see the [capture guide](cli/capture.md) and the [output guide](cli/output.md); for a map of the whole code base, see the [architecture overview](architecture/README.md).

## The overall flow

A packet passes through five stages in order.
Figure [-@fig:capture-datapath-stages] shows the path from the hook to the output, with each stage numbered.

![The five stages a packet passes through from the hook to the output](../figures/svg/capture-datapath-stages.svg){#fig:capture-datapath-stages width=150mm}

| Stage | Name | What it does |
|---:|---|---|
| 1 | Filter | Evaluates the argument conditions, the set lookups, and the kunai or cBPF expression. |
| 2 | Ring write | Reserves space, writes the metadata, the record block and the packet, and submits. |
| 3 | Per-CPU rings | An `ARRAY_OF_MAPS` looks up the `RingBuf` of each CPU slot. |
| 4 | Reader | One goroutine per shard reads the ring and hands batches to a sink. |
| 5 | Writer | Writes to pcap-ng shard files, to standard output, or to raw-dump files. |

The path starts at a function of the target program or, with `--mode xdp`, at a netdev.
On a function, fentry and fexit observers run; on a netdev, an XDP program runs.
Stage 5 also has paths for `--split-by-tag` and `--null-output`; the table in [Write the output in stage 5](#write-the-output-in-stage-5) lists them.

For a single-mode capture, stages 1 and 2 are a single BPF program that runs in the kernel.
`pkg/kunai` generates only the instructions for the stage 1 expression.
`internal/program` adds the context reads, the set lookups and the stage 2 writes around them.
Stage 3 is an eBPF Map, and stages 4 and 5 run in user space.

In the code, a capture that decides at both entry and exit is called a gated capture.
A gated capture splits stages 1 and 2 into two programs, one for fentry and one for fexit.

The following table maps each mechanism to its code and to the section of this page that covers it.

| Mechanism | Code | Section |
|---|---|---|
| From the CLI to loading the probe | [observer.go](../../cmd/bpf-ninja/observer.go), [program.go](../../internal/program/program.go) | [Build and attach a capture](#build-and-attach-a-capture) |
| Context and verdict of each hook kind | [internal/hook](../../internal/hook/) | [Read the packet for each hook kind](#read-the-packet-for-each-hook-kind) |
| Context of static functions and its proof | [static_ctx.go](../../internal/program/static_ctx.go), [static_xdp.go](../../internal/program/static_xdp.go), [internal/ctxflow](../../internal/ctxflow/) | [Read the context of a static function with helpers](#read-the-context-of-a-static-function-with-helpers) |
| Filter gate | [program.go](../../internal/program/program.go), [program_xdp.go](../../internal/program/program_xdp.go) | [Evaluate the filter in stage 1](#evaluate-the-filter-in-stage-1) |
| Set keys and tags | [setslots.go](../../internal/program/setslots.go), [program.go](../../internal/program/program.go) | [Build set keys and carry the tag](#build-set-keys-and-carry-the-tag) |
| Ring writes and `RawSample` | [program.go](../../internal/program/program.go), [capture.go](../../internal/capture/capture.go) | [Write the record to the ring in stage 2](#write-the-record-to-the-ring-in-stage-2) |
| Record block | [internal/record](../../internal/record/), [internal/recordbuild](../../internal/recordbuild/), [record.go](../../internal/program/record.go) | [Write the decision data into the record block](#write-the-decision-data-into-the-record-block) |
| Gated capture | [gated.go](../../internal/program/gated.go) | [Decide at both entry and exit](#decide-at-both-entry-and-exit) |
| Per-CPU rings | [sharded_ringbuf.go](../../internal/program/sharded_ringbuf.go), [cpu.go](../../internal/program/cpu.go) | [Split into per-CPU rings in stage 3](#split-into-per-cpu-rings-in-stage-3) |
| Reader | [internal/capture](../../internal/capture/), [fastrb](../../internal/capture/fastrb/) | [Read the rings in stage 4](#read-the-rings-in-stage-4) |
| Writers and layouts | [output.go](../../internal/output/output.go), [fastpcapng.go](../../internal/output/fastpcapng.go) | [Write the output in stage 5](#write-the-output-in-stage-5) |
| Split writer and byte caps | [split_shards.go](../../cmd/bpf-ninja/split_shards.go), [bytecap.go](../../cmd/bpf-ninja/bytecap.go), [lifecycle.go](../../cmd/bpf-ninja/lifecycle.go) | [Split the files by tag](#split-the-files-by-tag) |
| Merge | [merge.go](../../internal/output/merge.go), [hookmerge.go](../../internal/output/hookmerge.go), [splitpath.go](../../internal/output/splitpath.go) | [Merge the shard files](#merge-the-shard-files) |
| raw-dump | [raw_dump.go](../../internal/output/raw_dump.go), [raw_dump_inmem.go](../../internal/output/raw_dump_inmem.go), [convert.go](../../cmd/bpf-ninja/convert.go) | [Write records unchanged with raw-dump](#write-records-unchanged-with-raw-dump) |
| Counters and status | [export_stats.go](../../internal/program/export_stats.go), [accounting.go](../../cmd/bpf-ninja/accounting.go) | [Collect the counters in capture status](#collect-the-counters-in-capture-status) |
| Stop and tag barrier | [program.go](../../internal/program/program.go), [tag_barrier.go](../../internal/program/tag_barrier.go), [session.go](../../internal/capture/session.go), [finalize.go](../../cmd/bpf-ninja/finalize.go) | [Keep the stop order](#keep-the-stop-order) |
| Following reloaded programs | [follow.go](../../internal/program/follow.go), [follower_lock.go](../../internal/program/follower_lock.go), [follow.go in cmd](../../cmd/bpf-ninja/follow.go), [internal/follow](../../internal/follow/) | [Attach observers to reloaded programs](#attach-observers-to-reloaded-programs) |
| Tail call guard | [tailcall_guard.go](../../internal/program/tailcall_guard.go), [tailcall_guard.go in pkg/inject](../../pkg/inject/tailcall_guard.go) | [Check the tail call guard](#check-the-tail-call-guard) |

## Build and attach a capture

This section shows the order of calls that turns the CLI arguments into BPF programs and maps.

A tracing capture starts in `observerRun.capture` or, with [`--stat`](cli/stat.md) and `-w PATH`, in `observerRun.stat`.
Each builds one `program.Stage` per `--mode` with `captureStages` and calls the loader that `captureLoadProbe` selects.
The loader is `program.LoadMultiPointRecord` or `program.LoadMultiPointRecordFollow`.
The second is selected for captures that follow reloaded programs and reserves a snapshot key for followers.
With `--mode xdp`, `runXDPNative` calls `program.LoadXDPNative`.
Every path passes the resulting `*program.Probe` to `runCaptureLoop`.

### Loader call order and builder selection

Both loaders call `loadMultiPointRecord`, which works in this order:

1. `checkCaptureShape` checks the combination of targets, stages, filters and record layouts. With two stages the capture is a gated capture, and `gatedStages` orders them entry first, exit second.
2. `sharedTargetHook` finds the `*hook.Hook` that all targets share. `checkIdentHook` rejects `--record-ident` if that hook cannot identify a packet buffer.
3. `compileStages` compiles the filter once per stage. All targets share the result.
4. `createShardedRingbuf` creates the rings, and `initExportStats` creates the counter map.
5. `createGatedHold`, `createScratch`, `createRecordSnapshot` and `createSetGate` create only the helper maps that are needed.
6. `attachTargets` checks argument positions for all targets before calling `attachTarget` for each one. For each stage, `attachTarget` builds the instructions with `attachPlan.observerInsns` and loads them with `loadTracingProbe`. After the last load it attaches them with `attachLoadedProbe`.

`observerInsns` selects the builder according to the following table.

| Condition | Builder |
|---|---|
| `--stat` | `buildStatInsns` |
| Entry of a gated capture | `buildGatedEntryInsns` |
| Exit of a gated capture | `buildGatedExitInsns` |
| Capture with a record layout | `buildRecordingInsns` |
| Anything else | `buildTracingInsnsForHook` |

`buildTracingInsnsForHook` calls `buildRecordingInsns` with a nil record layout.
With `--stat -w PATH`, [`buildStatInsns`](../../internal/program/stat.go) updates all tables before `emitStatCapture` checks `ninja_capture_on` and writes the record through `captureWithRecord`.
Without `-w`, `observerRun.stat` uses `LoadStat` and the observer stops after counting.
All targets share the filter and the maps; only the instructions are built per target.
The per-target differences are the argument offsets, the way the context of a static function is read, and the position of the fexit return value.

Before loading, `loadTracingProbe` checks the helper calls in the instructions with `checkObserverHelpers`.
An observer may call only the helpers on that function's list, so a change that uses a new helper must also update the list.
[Helpers that generated observers may call](observer-helpers.md) gives the list and what the check covers.
The program names are `bpf_ninja_entry` and `bpf_ninja_exit`.

Before it loads anything for a target, `attachTarget` calls `checkTracedTailCallTarget`, which [Check the tail call guard](#check-the-tail-call-guard) describes.
When `attachTarget` returns a target with a reason, that target is skipped and the capture continues with the others.
An error without a reason fails the whole load.
If no target can be attached, the load fails with `no target attached`.
The results go into `Probe.TargetDiagnostics` and `Probe.AttachedTargetIndices`.

For a flow-dissector `--mode exit` capture, `attachFlowDissectorNhoffEntry` attaches a companion fentry, `bpf_ninja_nhoff`, to the same function before the stage's fexit.
The fentry saves the L3 offset in the map `ninja_fd_nhoff` before the target changes `flow_keys->nhoff`, and the fexit uses the saved value.
The fentry goes first because nothing may be loaded for a function of a tail-calling program after its fexit is attached; see [Check the tail call guard](#check-the-tail-call-guard).

The saved value does not depend on the attach order.
The fentry sets `valid` to 0 and then writes the ctx pointer, the L3 offset and `valid = 1`.
The fexit uses the value only when the ctx pointer matches and `valid` is 1, and then sets `valid` back to 0.
Otherwise it takes the L3 offset from the skb's network header.

### Created maps, registers, and stack slots

A capture creates the following maps.
`<label>` is one of `entry`, `exit`, `gated` and `xdp`.

| Map name | Type | Created by | Purpose |
|---|---|---|---|
| `ninja_<label>_rb_outer` | `ArrayOfMaps` | `createShardedRingbuf` | Looks up the inner ring by CPU number. |
| `ninja_<label>_rb_in` | `RingBuf` | `createShardedRingbuf` | The ring of one shard. |
| `ninja_stats` | `PerCPUArray` | `initExportStats` | Holds the export counters. |
| `ninja_<label>_sc` | `PerCPUArray` | `createScratch` | Holds the copy of the packet head that the filter reads. The value is `scratchBufSize`, 512 bytes. |
| `ninja_<label>_rec` | `PerCPUArray` | `createRecordSnapshot` | Holds the snapshot of the values that `--record filter` compared. |
| `ninja_closed` | `Hash` | `initTagBarrier` | Holds the tombstones of closed tags. |
| `ninja_gated_hold` | `PerCPUArray` | `createGatedHold` | The hold slots of a gated capture. |
| `ninja_hold_stop` | `Array` | `createGatedHold` | A flag that tells fentry to stop writing holds. |

All tracing instruction sequences share the following register convention.
The contract of `hook.Hook.PacketPrologue` defines it.

| Register | Content |
|---|---|
| R6 | Pointer to the context. |
| R7 | Start of the packet. |
| R8 | `orig_len`. In XDP native mode, `data_end`. |
| R9 | Length of the readable packet. For hooks that see an `sk_buff`, the length of the linear head. |

The following table lists the named stack slots.
Some slots reuse the same offset at different times; before you change one, check the live ranges in the eBPF program generation comment of `program.go`.

| Constant | Offset | Purpose |
|---|---|---|
| `tagSlot` | -8 | Holds the tag of the matched set. |
| `savedReturnSlot` | -12 | Holds the return value read at fexit. |
| `wakeFlagSlot` | -24 | Holds the flag passed to submit. |
| `reservedSlot` | -32 | Holds the pointer to the reserved space. |
| `pktSetKeyFloor` to `pktSetKeyTop` | -40 to -24 | Holds the set keys taken from the packet. |
| `codegen.KunaiStackTop` | -56 | Below this, kunai uses the stack while the expression runs. |
| `recordValidSlot` | -64 | Collects the valid bits of the entry record block. |
| `gatedOrigLenStash` | -72 | Saves `orig_len` at the entry of a gated capture. |
| `identSlots` | -96 to -80 | With `--record-ident`, holds the two words of the ident block until they are written into the reserved space. |
| `setKeyBase` | -120 | Holds the set key built from arguments. |
| `argMemberTmp` | -128 | Temporary space for reading pointer arguments. |

The pointer to the tracing argument array is saved at -48.

## Read the packet for each hook kind

The hook registry gathers what differs between kinds of target program into one `hook.Hook`.
Callers look it up with `hook.ByProgramType` or `hook.ByName`, so they do not branch on the program type in many places.

A `Hook` has the following fields.

| Field | Content |
|---|---|
| `Kind`, `ProgTypes` | The name of the hook and the matching `ebpf.ProgramType` values. |
| `PacketPrologue` | Returns the instructions that set up R6 to R9 from the context. |
| `OuterVlanTag` | Returns the instructions that read the outer VLAN tag from the `sk_buff` metadata. Only tc has it. |
| `EntryCaps`, `FexitCaps` | Return the kunai capabilities passed to the fentry and fexit compilations. |
| `Identity` | Returns the instructions that read the packet identity. |
| `Actions` | Maps verdict values to pcap-ng interface names. |
| `LinkType` | The pcap-ng link type. |

The following table shows how the 11 hook kinds differ.

| `Kind` | `ProgTypes` | `args[0]` | Packet range | Identity | `LinkType` |
|---|---|---|---|---|---|
| `xdp` | `XDP` | `struct xdp_buff *` | `data` at offset 0 and `data_end` at offset 8 | `data_hard_start` at offset 24 | `LinkTypeEthernet` |
| `tc` | `SchedCLS`, `SchedACT` | `struct sk_buff *` | `data`, `len` and `data_len`, found through BTF | The `sk_buff` pointer | `LinkTypeEthernet` |
| `cgroup-skb` | `CGroupSKB` | `struct sk_buff *` | Same as tc | The `sk_buff` pointer | `LinkTypeRaw` |
| `netfilter` | `Netfilter` | `struct bpf_nf_ctx *` | Reads `ctx->skb`, then the same as tc | The `ctx->skb` pointer | `LinkTypeRaw` |
| `lwt` | `LWTIn`, `LWTOut`, `LWTXmit`, `LWTSeg6Local` | `struct sk_buff *` | Same as tc | The `sk_buff` pointer | `LinkTypeRaw` |
| `flow-dissector` | `FlowDissector` | `struct bpf_flow_dissector *` | L3 window from `skb` or `[data + nhoff, data_end)` | `ctx->data` | `LinkTypeRaw` |
| `sk-reuseport` | `SkReuseport` | `struct sk_reuseport_kern *` | Reads `ctx->skb` (skip NULL/empty), reconstructs L3 | The `ctx->skb` pointer | `LinkTypeRaw` |
| `socket-filter` | `SocketFilter` | `struct sk_buff *` | Same as tc | The `sk_buff` pointer | `LinkTypeEthernet` |
| `sock-ops` | `SockOps` | `struct bpf_sock_ops_kern *` | Reads `skb`/`syn_skb` (skip TX/empty), reconstructs L3 | The context pointer | `LinkTypeRaw` |
| `sk-skb` | `SkSKB` | `struct sk_buff *` | Same as tc | The `sk_buff` pointer | `LinkType(147)` |
| `sk-msg` | `SkMsg` | `struct sk_msg *` | `data`, `data_end`, and `sg.size`, found through BTF | The context pointer | `LinkType(147)` |

The instructions hard-code the `xdp_buff` offsets.
Kernel struct offsets (`sk_buff`, `bpf_nf_ctx`, `bpf_flow_dissector`, `sk_reuseport_kern`, `bpf_sock_ops_kern`, `sk_msg`) change between kernel versions, so they are read from kernel BTF at run time.
`SkBuffPacketOffsets` and `SkBuffL3Offsets` in [skbuff_btf.go](../../internal/hook/skbuff_btf.go) cache `sk_buff` offsets with `sync.Once`, and each wrapper hook caches its own BTF offsets the same way.
`skBuffVlanOffsets` finds the VLAN members.
`findMember` walks anonymous unions and structs, and on kernels that have the `vlan_present` bit it also records that bit's position.

For hooks that see an `sk_buff`, R9 is the length of the linear head, `len - data_len`.
Bytes in frags are not captured, but they count toward the length because R8, `orig_len`, holds `len`.
For an XDP tracing hook, R8 is `data_end - data` and does not count multi-buffer frags.
L3-start hooks (`cgroup-skb`, `netfilter`, `lwt`, `flow-dissector`, `sk-reuseport`, `sock-ops`) use `LinkTypeRaw` (101), while L7 sockmap hooks (`sk-skb`, `sk-msg`) use `DLT_USER0` (147).

### Verdicts and hook matching

At exit, `Actions` gives the interface name of each verdict in the output.
Signed verdicts are kept as u32 bit patterns, so `TC_ACT_UNSPEC` is `0xffffffff`.

| Hook | Verdict values and interface names |
|---|---|
| xdp | 0 to 4 map to `xdp:ABORTED`, `xdp:DROP`, `xdp:PASS`, `xdp:TX`, and `xdp:REDIRECT`. |
| tc | -1 maps to `tc:TC_ACT_UNSPEC`. 0 to 4 map to `tc:TC_ACT_OK`, `tc:TC_ACT_RECLASSIFY`, `tc:TC_ACT_SHOT`, `tc:TC_ACT_PIPE`, and `tc:TC_ACT_STOLEN`. 5 to 8 map to `tc:TC_ACT_QUEUED`, `tc:TC_ACT_REPEAT`, `tc:TC_ACT_REDIRECT`, and `tc:TC_ACT_TRAP`. |
| cgroup-skb | 0 and 1 map to `cgroup-skb:SK_DROP` and `cgroup-skb:SK_PASS`. |
| netfilter | 0 and 1 map to `netfilter:NF_DROP` and `netfilter:NF_ACCEPT`. |
| lwt | 0, 2, 7, 128 map to `lwt:BPF_OK`, `lwt:BPF_DROP`, `lwt:BPF_REDIRECT`, and `lwt:BPF_LWT_REROUTE`. |
| flow-dissector | 0, 2, 129 map to `flow-dissector:BPF_OK`, `flow-dissector:BPF_DROP`, and `flow-dissector:BPF_FLOW_DISSECTOR_CONTINUE`. |
| sk-reuseport | 0 and 1 map to `sk-reuseport:SK_DROP` and `sk-reuseport:SK_PASS`. |
| socket-filter | 0 and non-zero collapse to `socket-filter:SKF_DROP` and `socket-filter:SKF_PASS` (unless raw return via `--func`). |
| sock-ops | 0 and non-zero collapse to `sock-ops:SOCK_OPS_ZERO` and `sock-ops:SOCK_OPS_NONZERO` (unless raw return via `--func`). |
| sk-skb, sk-msg | 0 and 1 map to `sk-skb:SK_DROP`/`SK_PASS` and `sk-msg:SK_DROP`/`SK_PASS`; `sk-skb` collapses non-zero `stream_parser` returns. |

`sharedTargetHook` requires all targets to belong to the same `*Hook`.
`SchedCLS` and `SchedACT` belong to the same tc hook, so they can be mixed.
A mix of different hooks fails with `mixed target hooks`.
`attach.Target.EffectiveHookType` returns the hook type of a target.

`--mode xdp` does not use the registry's prologue.
`loadXDPPacketPointers` reads `data` and `data_end` from `xdp_md` and uses those values, which the verifier treats as packet pointers, unchanged.
For the output settings, it uses the hook that `hook.ByName(hook.KindXDP)` returns.

## Read the context of a static function with helpers

When you attach to a static function, the kernel may discard the function's prototype and treat `args[0]` as a scalar.
The mechanism in this section then reads the context with `bpf_probe_read_kernel` and checks separately that the value it reads is the context.

`Probe.staticTarget` checks whether the BTF linkage of the target function is `btf.StaticFunc`.
If it is, `staticNeedsProbeRead` loads a small tracing program that contains only the hook's `PacketPrologue`, without attaching it.
If the verifier log contains `R6 invalid mem access 'scalar'`, direct reads are not possible.
This decision is made per target, not per kernel version.

For a target that cannot be read directly, `staticProbeReadHook` copies the hook and replaces its prologue and identity.

| Hook | Replacement function | How it reads |
|---|---|---|
| xdp | `staticXDPHook` | Copies the first 16 bytes of `xdp_buff` to the stack and takes `data` and `data_end` from them. For the identity, `probeReadIdentity` reads offset 24. |
| tc, cgroup-skb, lwt, socket-filter, sk-skb | `staticTCHook` | `staticSkbPrologue` batches `data`, `len` and `data_len` into aligned spans. The identity stays the `sk_buff` pointer. |
| netfilter | `staticNFHook` | Reads `skb` from `bpf_nf_ctx` first, then the same as tc. The identity is also read with a helper. |
| flow-dissector | `staticFlowDissectorHook` | Reads `data`, `data_end`, `skb`, and `flow_keys->nhoff` with helpers and normalizes to L3. |
| sk-reuseport | `staticSkReuseportHook` | Reads `ctx->skb` (skipping NULL or zero-length skbs) and reconstructs L3 via `head + network_header`. |
| sock-ops | `staticSockOpsHook` | Skips pre-IP TX callbacks, reads `skb` or `syn_skb`, and reconstructs L3 via `head + network_header`. |
| sk-msg | `staticSkMsgHook` | Reads `data`, `data_end`, and `sg.size` from `sk_msg` with helpers. |

A call in which a helper fails jumps to `exit` and writes nothing.
On this path fexit cannot find the position of the return value from BTF, so `stageReturnOffset` returns `fexitReturnViaHelper` and `loadSavedReturn` reads the return value with `bpf_get_func_ret`.
`OuterVlanTag` of `staticTCHook` returns an error, so `--tc-vlan-reinsert` filters cannot be used on this path.
The exit of a gated capture restores the depth and consumes the hold before the prologue. The prologue can fail.
`deferPrologue` in `buildGatedExitInsns` chooses this order.

Once the kernel has discarded the prototype, the verifier no longer checks what `args[0]` holds.
Reading some other pointer as the context would write unrelated kernel memory out as a packet, so `staticCtxProbeRead` requires a proof of the context from `checkStaticCtxArgForTarget`.

- `checkStaticCtxArg` reads the translated instructions of the target with `target.Info()` and `info.Instructions()`. If it cannot read them, it refuses the target.
- `hidesHelperIDs` refuses dumps in which the helper IDs are hidden as 0 on hosts other than amd64.
- `ctxflow.CallsRefusal` checks that every call to the target function passes the context as the first argument, and returns a string with the reason when this cannot be shown.

`Prove` in `internal/ctxflow` tracks, for each BTF function, where the context is.
It keeps a state for each of R0 to R9 and for each 8-byte stack slot from fp-8 to fp-512.
For the entry function and global functions, it starts from the context argument in BTF.
A static function is proven only if all its direct callers are proven and, at each call, the register of the context argument holds the context.
The proof stops at arguments passed on the stack, indirect jumps, calls that do not reach the start of a function, and control flow that leaves the function.

For `Generated` targets, which are hooks that `inject-run` generated, `skipGeneratedCtxProof` skips this proof.
It then leaves one diagnostic with the reason `attach.TargetStaticCtxUnchecked`.
A target whose proof or check fails gets the reason `attach.TargetStaticCtxRefused`, and only that target is skipped.

## Evaluate the filter in stage 1

Stage 1 decides whether to write the packet.
A mismatch on any condition jumps to the `exit` label and ends the program without writing anything.

`buildFilterGate` places the hook's `PacketPrologue`.
At fexit, `loadSavedReturn` then copies the return value to `savedReturnSlot`.
After that, `buildFilterBody` emits instructions in this order:

1. `emitTagSlotZero` sets `tagSlot` to 0.
2. `buildArgFilter` evaluates the `--arg-filter` conditions on the argument array.
3. `emitSetFilters` builds set keys from the arguments and looks them up.
4. `emitPktSetKeyZeroing` clears the key buffer for the packet.
5. `runFilter` copies the head of the packet to scratch and runs the instructions of the expression.
6. `emitPktSetLookups` looks up the sets with the values that the expression wrote into the key buffer.

A tracing program cannot read packet memory as a scalar, so `runFilter` copies the head of the packet into the value of the scratch map with `bpf_probe_read_kernel`.
The copy length is the smaller of R9 and `scanLen`.
`filterScanLen` sets `scanLen`.
It uses `codegen.Output.Capture.FilterMinPrefix` when that value is between 1 and `scratchBufSize`, and `scratchBufSize` otherwise.
`--observer-prefetch` sets `ObserverPrefetch` and makes the program always read `scratchBufSize` bytes.

The instructions of the expression receive the start of scratch in R0 and its end in R1, put the result in R2, and arrive at the `filter_result` label.
If R2 is 0, they jump to `exit`.
For a stage with an empty expression, `runFilter` emits no instructions, and if no stage has an expression, the scratch map is not created either.

### Expression compilation and hook differences

`compileFilterWithSlots` compiles the expression.
For the DSL it passes the hook's `EntryCaps` or `FexitCaps` to `kunai.Compile`.
At fexit it puts `savedReturnFetcher` into `ActionFetcher`, so `action` in an expression reads `savedReturnSlot`.
`--cbpf` uses `compileCBPF`; this path exists only in builds with the `enable_libpcap` build tag.

`fexitPrototypeOffset` finds the position of the fexit return value from the BTF prototype.
The function must take 1 to 5 integer or pointer arguments, the first of which is a pointer, and return a 32-bit integer.
The return value sits in the tracing argument array at an offset of 8 times the number of arguments.

`--tc-vlan-reinsert` sets `TCVlanReinsert`.
The expression is then compiled against the wire frame.
`wireFrameCopy` builds a copy in scratch with the 4-byte VLAN tag inserted after the MAC addresses.
The bytes of the packet that is written out do not change.

With `--mode xdp`, `runFilterDirect` puts R7 in R0 and R8 in R1, and the expression runs directly on packet memory.

### Build set keys and carry the tag

A set lookup builds the key on the stack and then looks up the pinned map.
There are two ways to build the key, depending on where the values come from.

#### Build keys from arguments

`emitSetFilters` handles keys built from arguments.

- The key buffer is 64 bytes starting at `setKeyBase`; its size is `setmap.MaxKeySize`. This area is used only before `runFilter`.
- For a set where `keyHasGaps` is true, some padding is not covered by any field, so the buffer is cleared first.
- `emitIntArgLoad` reads integer arguments, and `emitArgMemberLoad` reads members behind pointers. The latter gets the pointer with `bpf_get_func_arg` and reads the member with `bpf_probe_read_kernel`.
- Each value is written to `setKeyBase + FieldOff` with a width of `FieldSize`.

#### Build keys from the packet

`pktSetSlots` in [setslots.go](../../internal/program/setslots.go) handles keys built from the packet.
This type implements `codegen.SetSlotResolver` and gives kunai only stack offsets.

- When kunai compiles `layer[field in @NAME]` in the DSL, it calls `SlotFor`.
- `SlotFor` allocates a key buffer the first time it sees a set. It allocates downward from `pktSetKeyTop`, -24, at the alignment that `keyAlign` returns.
- The lower bound of the area is `pktSetKeyFloor`, -40, so the keys of all sets together can take at most 16 bytes. Beyond that, `allocErr` returns an error.
- A scalar set has a key of one field, so it matches even when the DSL field name differs from the key's field name.
- The instructions of the expression write the extracted field at that offset. After the expression, `emitPktSetLookups` looks up each set in the order of `referencedSets`.

#### Run the lookup and carry the tag

On both paths, `emitSetLookup` does the lookup itself:

1. It calls `bpf_map_lookup_elem` and jumps to `exit` on NULL.
2. For a set whose value has a state field, an entry with a nonzero state counts as a mismatch. 0 is `setmap.StateActive`.
3. It reads the tag from offset 0 of the value and writes it to `tagSlot`. It reads 1, 2, 4 or 8 bytes; for a value of any other width it writes 0.

Multiple lookups are combined with AND.
Every matching lookup overwrites `tagSlot`, so the tag of the last lookup that ran remains.
The argument sets run first, in the order of `TargetFilters.Sets`, then the packet sets in the order they appear in the expression.

The tag reaches the metadata by this path:

```
first bytes of the set value  →  tagSlot (stack -8)  →  metadata offset 16 (u32)  →  capture.Packet.Tag
```

The epilogue writes the low 32 bits of `tagSlot` to the metadata.
The entry of a gated capture copies the tag into `holdTag` of the hold, and `captureFromHold` writes that value into the entry record.
The exit record gets `tagSlot` of the exit stage.
In user space, `--split-by-tag` uses this value to choose the output file.

## Write the record to the ring in stage 2

Stage 2 writes a packet that passed the filter to the ring as one record.
`captureWithRecord` builds this epilogue for tracing, and `captureXDPNative` for `--mode xdp`.
`captureWithRingbuf` calls `captureWithRecord` without a record block.

The epilogue runs in this order:

1. It takes the time with `bpf_ktime_get_ns` and saves it on the stack. In XDP native mode, when `--rx-hwts` has resolved `HWTimestampKfuncID`, it calls `bpf_xdp_metadata_rx_timestamp` first and goes on to `bpf_ktime_get_ns` only when that returns nonzero.
2. It takes the CPU number with `bpf_get_smp_processor_id`, and `emitShardedRBReserve` looks up the inner ring in the outer map with that number.
3. `emitWakeFlag` chooses the flag to pass to submit.
4. `bpf_ringbuf_reserve` reserves `metadataSize + identSize() + record block size + maxCapLen` bytes. The ident block adds 16 bytes with `--record-ident`.
5. For a `--record` capture, `emitRecordBlock` writes the record block.
6. It writes each field of the metadata.
7. It copies `min(R9, maxCapLen)` bytes of the packet into the space. Tracing uses `bpf_probe_read_kernel`, and XDP native uses `bpf_xdp_load_bytes`.
8. `bpf_ringbuf_submit` makes the space visible to the reader.

The reserve length is passed as an immediate.
The `caplen` field of the metadata carries the length that was copied.
The epilogue uses reserve and submit instead of `bpf_ringbuf_output` to avoid the internal memcpy that `bpf_ringbuf_output` does.

`maxCapLen` is `codegen.Output.Capture.MaxCapLen`.
If the DSL has a `capture` clause, it is that length; otherwise it is 0 and `DefaultCapLen`, 1500, is used.
`--snaplen` overrides this value through `SnaplenOverride`.
For the entry of a gated capture, `createGatedHold` takes the length from the entry stage.

`ringbufSubmitFlag` loads the submit flag.
`emitWakeFlag` reads the size of the ring and the amount of pending data with `bpf_ringbuf_query`.
When this record makes the pending amount cross a multiple of a quarter of the ring, it puts `BPF_RB_FORCE_WAKEUP` in `wakeFlagSlot`; otherwise it puts `BPF_RB_NO_WAKEUP` there.
`--no-wakeup` sets `capture.NoWakeup`, which skips the query and always passes `BPF_RB_NO_WAKEUP`.
The flag is never 0.
With 0, the kernel would queue a wakeup every time the reader caught up.

Failure paths jump to counter labels.
A NULL from the outer map lookup goes to `rb_lookup_fail`, a NULL from reserve to `rb_fail`, and a failed packet copy to `rb_copy_fail`.
`rb_copy_fail` discards the space with `bpf_ringbuf_discard` and falls through to `rb_copy_count` to count the failure.
`emitExportTerminals` places these labels.

A `--mode xdp` program returns `XDP_PASS` after writing.
`--bench-drop` sets `XDPNativeBenchDrop` and changes the return value to `XDP_DROP`.

### Read the RawSample layout

A record in the ring is called a `RawSample`.
It is defined in [capture.go](../../internal/capture/capture.go), and `ParseRawSample` converts it to a `capture.Packet`.

```
RawSample = [ metadata 32 byte ] [ ident block 16 byte ] [ record block ] [ packet (caplen byte) ] [ unused rest ]
```

The following table lists the metadata fields.
All multi-byte fields are in host byte order, and the reader reads them with `binary.NativeEndian`.

| offset | size | field | Content |
|:------:|:----:|:------|:-----|
| 0 | 8 | `kernel_ts_ns` | The value of `bpf_ktime_get_ns`. In the entry record of a gated capture, the entry time stored in the hold. |
| 8 | 4 | `action` | At fexit, the return value of the target. A lone fentry writes 0, and XDP native writes 2, `XDP_PASS`. |
| 12 | 1 | `mode` | In the low 6 bits, 0 is entry, 1 is exit and 2 is XDP native. `ModeRecordFlag`, `0x80`, means that a record block follows, and `ModeIdentFlag`, `0x40`, an ident block. |
| 13 | 1 | `site_id` | In a `--record` capture, a number from 1 to 255 given to each target. 0 otherwise. |
| 14 | 2 | `caplen` | The number of valid packet bytes that follow. |
| 16 | 4 | `tag` | The tag of the matched set. 0 when no set matched. |
| 20 | 8 | `packet_id` | In a gated capture, the ID that links the entry and exit records. 0 otherwise. |
| 28 | 4 | `orig_len` | The length of the packet before the snaplen cut. |

- `capture.MetadataSize` and `metadataSize` in `internal/program` are both 32. `TestMetadataSizeMatchesCapture` checks that they agree.
- Of the reserved space, the producer writes only the metadata, the ident and record blocks and `caplen` bytes of packet. `ParseRawSample` turns only the `caplen` range into `Packet.Data`.
- `ParseRawSample` returns an error for a record that is too short or whose `mode` is greater than 2. The reader counts these as `Malformed`.
- The entry record of a gated capture is written after the exit decision, so its `action` holds the final return value.

### Write the packet's identity into the ident block

With `--record-ident`, every record has an ident block of two 64-bit words, the kernel addresses that identify the packet's buffer.
[ident.go](../../internal/program/ident.go) writes it.

| `Hook.IdentNames` | First word | Second word |
|---|---|---|
| `data_hard_start` (xdp) | `xdp_buff->data_hard_start` | 0 |
| `skb`, `head` (the hooks of an `sk_buff`) | The address of the `sk_buff` | `skb->head`, or 0 if it could not be read |

- `emitIdentStash` reads the words into `identSlots` after the filter and before the reserve, and `emitIdentCopy` writes them into the record. At the entry of a gated capture they go into the hold.
- With `--stat -w PATH`, packet values can occupy the same two stack slots at offsets -96 and -88. The observer reads the identity only after all tables have consumed those values and the capture switch is on.
- The writer puts them in the `opt_comment` of each EPB, as `data_hard_start=0x...` or `skb=0x... head=0x...`.
- A hook for which `IdentNames` is nil, which includes flow-dissector, sock-ops and sk-msg, refuses the flag.
- Without the flag, no program contains these instructions and no record has the block.

### Write the decision data into the record block

The record block holds the values of hook arguments and members, recorded together with the packet.
Only records of targets with `--record` enabled have one, and the writer turns it into a pcap-ng comment.

#### Fix the layout and block format

The layout is fixed per target when the probe is loaded.
`recordRequest.layouts` calls `recordbuild.Build` for each target and builds a `record.Layout`.

- The default of `--record` is `filter`. Without the flag, only `Generated` targets, which are hooks that `inject-run` generated, record.
- `buildFilter` lists the `--arg-filter` conditions and the fields of the set keys without duplicates. There can be at most `record.MaxFields`, 32 fields.
- `buildEntry` records the hook arguments named `site`, `info`, `status`, `ret`, `key`, `arg` and `value`. Keys and values are truncated to the number of bytes given by `--record-max`.
- A layout whose longest comment exceeds `record.MaxCommentBytes` is not used. With an explicit `--record`, this is an error.
- Nothing is recorded with `--mode xdp`, `--arg-echo`, a gated capture, `--raw-dump` or `--dump-asm`. `recordRequest.unsupported` refuses an explicit `--record` in these cases.

[internal/record](../../internal/record/) defines the shape of the block.

```
common header (record.HeaderSize = 8 byte)
  0  u16  len       length of the whole block, header included
  2  u8   version   record.BlockVersion
  3  u8   kind      record.KindFilter or record.KindEntry
  4  u32  valid     bits for the fields that could be read

KindFilter   from 8, one u64 per field, in the order of Layout.Fields
KindEntry    8  u32  site
            12  u16  key_len
            14  u16  value_len
            16  u64  status
            24  key bytes, then value bytes
```

#### Write the block in the kernel

On the kernel side, `emitRecordBlock` in [record.go](../../internal/program/record.go) writes it.

- `captureWithRecord` adds the size of the block to the reserve length, and `recordMode` sets `capture.ModeRecordFlag` in `mode`.
- A filter block records exactly the values the filter compared. `emitSnapStore` copies each value to `ninja_<label>_rec` at the moment of the comparison, and `emitRecordBlock` copies it from there into the block. Each field is read once, and both the condition and the set key use that value.
- An entry block reads the arguments after the reserve. It reads through pointers with `bpf_probe_read_kernel`, collects the bits of the fields it could read in `recordValidSlot`, and writes them to `valid`.

The site id is meaningful only inside the capture.
It is the target index plus 1, and `checkCaptureShape` limits a capture to 255 targets.
It is a different value from the pc that `--site` of `inject-run` uses.
In a recording capture, targets without a layout also write their own site id.

#### Turn the block into a comment in user space

User space processes the block in this order:

1. After the metadata, `ParseRawSample` reads 16 bytes into `Packet.Ident` if `ModeIdentFlag` is set. With `ModeRecordFlag`, the next u16 gives the length of the block for `Packet.Record`. The packet follows the block.
2. `recordOutput` switches the output to the hook layout and creates one interface per target.
3. `Writer.recordComment` selects the layout by `SiteID`, and `Layout.AppendComment` turns the block into a sequence of `NAME=VALUE`.
4. `FastNgWriter.WriteHookPacket` writes that string as the `opt_comment` of the EPB.

In an exit capture, `Config.RecordReturn` is set and the comment starts with `return=0x` followed by the return value in 8 hex digits.
[Record the decision state with each packet](inject-hook-capture.md#record-the-decision-state-with-each-packet) describes the comment format.

## Decide at both entry and exit

A gated capture writes only packets that match both the entry expression and the exit expression.
The entry packet cannot go to the ring before the decision, so fentry keeps it in a per-CPU hold slot and fexit writes it after deciding.

`gatedStages` checks these conditions:

- There is exactly one entry stage and one exit stage.
- The target is one function.

In a gated capture, `attachTarget` loads both programs and then attaches fexit first.
This keeps fentry from taking a depth or writing holds while no program consumes them.
With fentry attached first, a busy target loses records at the start, and the capture ends as `incomplete`.

### Hold map layout and fentry and fexit steps

The hold is a `PerCPUArray` named `ninja_gated_hold`.
It has `holdSlots` entries; `holdSlots` is a variable initialized to the constant `maxHoldSlots`, 10, so tests can lower the limit.
The index is the depth of nested calls on that CPU.
Each slot starts with `holdHdr` (232 bytes) and, with `--record-ident`, a 16-byte ident block.
`holdBytes()` gives their combined size. The entry bytes follow unless `--emit exit` is set.

The main fields of a slot are:

| Constant | Content |
|---|---|
| `holdTs` | The entry time. It becomes the time of the entry record. |
| `holdFrame` | The packet identity read at entry. |
| `holdCapLen`, `holdOrigLen` | The number of bytes copied, and the packet length at entry. |
| `holdValid` | Set when fentry has written the slot and fexit has not consumed it yet. |
| `holdTag` | The tag of the set matched by the entry stage. |
| `holdSeq` | A per-CPU sequence number that becomes the low part of the packet id. |
| `holdCopyErr` | The return value of the helper that copied the entry packet. |
| `holdInv` | The number of the call that wrote this hold. |
| `holdExitLen` | The packet length at exit. |
| `holdDepth`, `holdNextSeq`, `holdNextInv`, `holdEnterJ`, `holdEnterI` | Used only in slot 0: the depth, the sequence numbers, and the entry jiffies and call number for each depth. |

#### Save the entry in the hold in fentry

`buildGatedEntryInsns` for fentry runs in this order:

1. If the entry of the innermost open depth is more than 1 jiffy old, it resets the depth to 0 and counts `statHoldResync`. This handles an fexit that was skipped and never restored the depth.
2. Whether or not the packet matches, it takes one depth before the filter. It numbers the call and records the entry jiffies and the number in `holdEnterJ` and `holdEnterI`.
3. It runs `buildFilterGate` and `emitTagBarrier`.
4. If the `ninja_hold_stop` flag is set, it ends without writing.
5. If the depth exceeds `holdSlots`, it counts `statHoldOverflow` and ends.
6. If the slot is still valid, it counts `statHoldOverwrite` and then overwrites it.
7. It writes the time, the identity, the lengths, the tag and the numbers, and, unless `--emit exit` is given, copies the packet with `bpf_probe_read_kernel`.

#### Match and write records in fexit

`buildGatedExitInsns` for fexit runs in this order:

1. It gives back one depth. If the depth is 0, fentry did not run, so it ends.
2. It looks up the slot of that depth and ends if `holdValid` is 0. Otherwise it first sets it to 0, consuming the slot.
3. If `holdInv` differs from its own call number or `holdFrame` differs from its own identity, it jumps to `hold_unpaired` and counts `statHoldUnpaired`.
4. It evaluates the exit expression with `buildFilterBody`.
5. It checks the exit tag with `emitTagBarrier`, then checks the hold's tag in the same map.
6. Unless `--emit exit` is given, it checks `holdCopyErr` and counts a nonzero value as `copy_fail`.
7. It builds the packet id as `cpu << packetIDCPUShift | seq`. `cpu` is the CPU number, `seq` is the sequence number at offset `holdSeq` of the hold slot, and `packetIDCPUShift` is 48.
8. It writes records according to `--emit`. `captureFromHold` writes the entry record, with `mode` 0, from the hold, and `captureWithRingbuf` writes the exit record, with `mode` 1.

The identity is the value that `Hook.Identity` reads, and it is the same at the entry and the exit of one call.
By default the kernel uses it only for matching. With `--record-ident`, it also goes into the first word of the ident block.

The entry record and the exit record have the same `packet_id` and the same `action`, and go into the same shard, entry first.
`ParseEmit` turns `--emit` into `EmitBoth`, `EmitEntry` or `EmitExit`.

### Hold counters

There are four hold counters.

| status field | Constant | When it counts |
|---|---|---|
| `hold_overwrite` | `statHoldOverwrite` | fentry overwrote a slot that was still valid. |
| `hold_unpaired` | `statHoldUnpaired` | fexit consumed a hold written by another call. Holds still valid after the stop are added too. |
| `hold_depth_overflow` | `statHoldOverflow` | The depth of a call that matched at entry exceeded `holdSlots`. |
| `hold_depth_resync` | `statHoldResync` | fentry restarted a stale depth from 0. |

`Probe.residualHolds` counts the holds left after the stop.
[How images are held and lost](cli/gated-capture.md#how-images-are-held-and-lost) describes what they mean to the user.

## Split into per-CPU rings in stage 3

Each CPU slot has its own ring.
The BPF program writes only to the shard of the CPU it runs on, and one reader runs per shard.

`createShardedRingbuf` builds the following:

- The outer map is an `ArrayOfMaps` with as many entries as `possibleCPUSlots` returns.
- `possibleCPUSlots` reads `/sys/devices/system/cpu/possible` and returns the highest CPU ID plus 1. This includes gaps in the IDs and offline CPUs, so a CPU that comes online during the capture also has a shard.
- The inner maps are `RingBuf`s, one per slot. `shardRingbufSize` sets their size: `RingbufSize` divided by the number of slots, at least 64 KiB, rounded down to a power of two.
- `RingbufSize` comes from `--ringbuf-size` in MiB; the default is 64 MiB.

The BPF program looks up the outer map with the value of `bpf_get_smp_processor_id` as the key, and reserves and submits on the inner ring it gets.
`emitShardedRBReserve` emits this lookup.

Creating the inner maps and the `Put` into the outer map both run in parallel, one goroutine per slot.
When a map whose values are maps is updated, the kernel waits for an RCU grace period before the syscall returns.
Issuing the updates in parallel overlaps these waits and shortens the total.
The measurements are in [Attach under heavy load and RCU findings](attach-under-load-rcu-finding.md).

After setup, the BPF program only looks up the outer map and never changes it.
User space updates the outer map only in `Probe.Barrier`.
`Barrier` puts the same inner map into slot 0 again and uses the grace-period wait of that update as a wait for running BPF programs to finish.
Neither the contents nor the path changes.

`--arg-echo` does not use these rings.
`LoadArgEcho` creates a single ring of its own.

## Read the rings in stage 4

The reader starts one goroutine per shard, turns records into batches of `capture.Packet`, and hands them to a sink.
There are two implementations, and `captureControl.startShardReader` chooses between them depending on `--fast-reader`.

| Item | default reader | fast reader |
|---|---|---|
| Type | `capture.Reader` | `capture.FastShardedReader` |
| Start | `NewShardedReader`, `RunShards` | `NewFastShardedReader`, `RunShardsFast` |
| How it reads | `ringbuf.Reader.ReadInto` of `cilium/ebpf` | [fastrb](../../internal/capture/fastrb/) mmaps the ring directly and reads it. |
| How it waits | A 2 ms deadline | `epoll_wait`, at most 50 ms |
| One batch | At most `batchSize`, 256 records | All committed records |

After each record, the default reader sets the deadline in the past and keeps reading without waiting.
When the ring is empty or 256 records have been read, it hands the batch to the sink.

The fast reader's `fastrb.Reader.ReadBatch` processes all records from the consumer position to the producer position at once.
It stops at a record whose busy bit is set, skips discarded records, and writes the consumer position once at the end.
It waits in one of three ways:

- Normally it waits in `epoll_wait` for at most 50 milliseconds, `shardWaitMs`. Because the producer wakes the reader only at each quarter of the ring, batches smaller than a quarter of the ring are drained within this 50 ms limit.
- With `--no-wakeup` the producer never wakes it, so it checks the ring every `shardPollTimeoutMs`, 1 ms.
- With `--busy-poll` it repeats `ReadBatch` without waiting.

On stop, a write to an eventfd wakes all shards.
`--no-wakeup`, `--busy-poll` and `--rx-cores` require `--fast-reader`; `applyReaderFlags` checks this.

### CPU assignment, timestamps, and buffers

`readerCPUs` and `planReaderCPUs` choose the CPUs for the readers.

- If the shard number is a CPU that the process is allowed to use, the reader is pinned to that CPU. Otherwise it is assigned to the allowed CPUs in turn.
- `--rx-cores N` sets `SplitCoreRX` and uses only the allowed CPUs whose ID is N or higher. If there is no such CPU, startup fails with an error.
- A reader that fails to pin keeps reading with the affinity it inherited. It increments `SessionStats.AffinityFailures` and prints a warning once.
- `--no-cpu-affinity` sets `DisableCPUAffinity` and skips pinning.

Every shard always has one reader, so packets that arrive on an unexpected CPU are read too.

`ParseRawSample` builds the time by adding `WallOffsetNs` to `kernel_ts_ns`.
`WallOffsetNs` is the difference between the wall clock and `CLOCK_MONOTONIC`, measured once when the package is initialized.
With `--legacy-timestamp`, the time is replaced with `time.Now()` at the moment the reader reads the record.
When `--rx-hwts` resolves the kfunc, `WallOffsetNs` is set to 0.
A file marked `clock=rx-hwts` can mix NIC receive times with unadjusted `bpf_ktime_get_ns` values for packets that lack a hardware timestamp.
The file does not distinguish the two sources per packet.

`Packet.Data` and `Packet.Record` returned by `ParseRawSample` point into the buffer that was read.
The next read overwrites that buffer.
`batchBuilder.add` therefore copies the bytes into a per-shard arena and repoints the slices to the arena before it adds them to the batch.
`batchBuilder.flush` calls the sink and then rewinds the arena for reuse.
The sink must finish with `Data` within the call, by writing or copying it.

The reader also publishes the ring positions.
`fastrb.Cursor` mmaps the consumer and producer pages of the ring read-only.
After the sink returns, each shard records the consumer position with `shardSession.acknowledge`.
`shardSession.Barrier` uses these records to tell whether the records up to a given point have gone through the sink.
[Keep the stop order](#keep-the-stop-order) shows how it is used.

`ensureAsyncPreemptDisabled` re-executes the process with `GODEBUG=asyncpreemptoff=1` when it starts.
This keeps asynchronous preemption from taking time from the reader loops.
`--no-async-preempt-off` turns this off.

## Write the output in stage 5

The sink writes each batch to the output.
`captureLoopSharded` chooses the output, and the pcap-ng writers are in [internal/output](../../internal/output/).

`captureLoopSharded` chooses the path according to the following table.

| Condition | Path | How it writes |
|---|---|---|
| `--raw-dump` | `captureLoopShardedRaw` | Writes the bytes of each record to a raw file per shard. |
| `--split-by-tag` | `captureLoopShardedSplit` | Writes to a pcap-ng per pair of shard and tag. |
| `--null-output` | `pumpShards` | Writes nothing and counts `nullRecords`. |
| No `-w` | `pumpShards` | All shards write to standard output through one writer, serialized with `sharedMu`. |
| `-w path` | `pumpShards` | Each shard writes to its own `path.cpu<N>` without a lock. |

The sink of `pumpShards` checks `-c` and `--max-bytes` before writing.
`claimPackets` shares what remains of `-c` among the shards, and records beyond it are counted in `captureControl.limited`.
The first write failure is recorded in `outputFailure` and stops the capture.

### Choose the pcap-ng layout and the writer

`output.NewWriter` chooses the layout from `output.Config` and creates a writer that fits it.
There are four layouts.

| Layout | Condition in `Config` | Interfaces | EPB options | Initialized by |
|---|---|---|---|---|
| plain | None of the others | One | None (`opt_comment` with `--record-ident`) | `NewFastNgWriter` or `pcapgo.NewNgWriter` |
| per verdict | `IsFexit` | One per verdict in `Actions` | None (`opt_comment` with `--record-ident`) | `initExitMode`, or `initVerdicts` when EPBs can have options |
| multi-point | `MultiPoint` | One per verdict, plus `<HookName>:entry` | `epb_packetid` (and `opt_comment` with `--record-ident`) | `initVerdicts` |
| hook | `Hooks` is not empty | One per site | `opt_comment` | `initHooks` |

The default writer depends on the layout.

- plain uses `FastNgWriter`. With the environment variable `BPF_NINJA_FAST_PCAPNG=0`, it uses `pcapgo.NgWriter` of gopacket.
- The per-verdict layout uses `pcapgo.NgWriter`.
- multi-point and hook always use `FastNgWriter`, because it is the only writer that can write EPB options. For the same reason, so do the other two with `--record-ident` and in a merge.

Every layout writes `Config.SessionComment` as the comment of the section header.
`observerRun.sessionComment` builds it from the clock of the timestamps and from the targets attached at the start; [session.go](../../internal/output/session.go) defines its form.

`observerRun.outputConfig` builds the `Config`.
`outputConfigFor` copies the hook's `LinkType` and `Actions`.
For a gated capture it sets `MultiPoint`, and if there is a `--record` layout, `recordOutput` switches to the hook layout.
For an exit with `--func`, it sets `RawReturn`, and the interface name becomes `return:0x` followed by the value in 8 hex digits.

Each layout assigns packets to interfaces as follows:

- The per-verdict layout chooses the interface from `Packet.Action` with `ifaceIDForAction`. For a value that is not in `Actions`, it adds an interface named `<HookName>:UNKNOWN(<n>)` on the spot.
- multi-point looks at `Packet.Mode` in `ifaceIDForPacket` and writes entry records to the entry interface. Everything else is chosen by verdict. Every EPB gets `Packet.PacketID` as `epb_packetid`.
- hook uses `Packet.SiteID - 1` as the interface number. The `if_description` of the interface is `bpf-ninja capture site_id=<n>`. `recordOutput` sets `NoRunIDs`, so records whose packet id is 0 are written without `epb_packetid`.

`FastNgWriter` builds EPBs itself.
`WritePacket` calls `Write` for the header, the packet, the padding and the trailer, in that order.
A `-w` file has a 1 MiB `bufio.Writer` in front of it, so these `Write` calls are written together.
`origLength` sets the Original Packet Length of the EPB: the larger of `orig_len` and the captured length.

The standard output writer has a goroutine that calls `Flush` every `stdoutFlushInterval`, 1 ms.
A file writer flushes periodically only when `EnablePeriodicFlush` was called.
`Writer.remember` keeps the first write or flush failure, and every later write returns the same error.

### Split the files by tag

`--split-by-tag` writes each metadata tag to a separate pcap-ng.
The implementation is `splitShards` in [split_shards.go](../../cmd/bpf-ninja/split_shards.go).

- `writeShard` splits a batch into runs of the same tag and calls `writeRun` for each run.
- Each shard has a map from tag to `tagShard`, which only that shard's goroutine touches. The write path has no lock.
- A file is opened the first time a tag is seen. Its name is `<stem>.cpu<shard>.<tag><ext>`, built by `output.TagShardPath`.
- Each opened writer gets `EnablePeriodicFlush(time.Second)`.
- Runs of a finalized tag or of a tag that reached its cap are not written and are counted in `limited`.

`--split-by-tag` works only in a capture with one `--mode`; `validateModeCombination` checks this.

### Limit the bytes of output

A byte cap stops the output based on the number of pcap-ng bytes written.
`byteCaps` in [bytecap.go](../../cmd/bpf-ninja/bytecap.go) holds the state.

- The value counted is `Writer.LastBatchBytes`. The writer computes the size of a batch with `EPBSize`, `EPBSizeID` and `HookEPBSize`.
- `--max-bytes` becomes `totalLimit`. `addTotal` adds to the total, and once `totalReached` is true, the sink stops writing and the poll loop stops the capture.
- The per-tag limit is read from `max_bytes` in the set value. It applies only with `--split-by-tag` and when some set has a value with this field.
- `effectiveLimits` merges the entries that share a tag into one limit. If any of them has no limit, the tag is unlimited; otherwise the largest value is used.
- `addTag` sets `capped` on a tag that reached its limit. `capped` is never cleared. `capReached` closes that shard's writer.
- The bytes are added per run after a successful write, so the limit can be exceeded by up to one batch.

`capLifecycle.tick` in [lifecycle.go](../../cmd/bpf-ninja/lifecycle.go) updates the limits and cleans up.
The `pumpShards` loop runs every 10 ms and calls `tick` once every 100 iterations.
`tick` works in this order:

1. `refreshLimits` reads the limits again from the set entries.
2. `parkCapped` sets the state of the entries of capped tags to `setmap.StateCapped`.
3. `finalizeQuiesced` advances the tag finalizer.
4. `exitReady` checks the exit condition of `--exit-when-capped`.

`--max-bytes` cannot be used with `--raw-dump` or `--null-output`; `validateOutputFlags` refuses it.
The user-facing description is in the [output guide](cli/output.md).

### Merge the shard files

After a `-w` capture stops, its shard files are merged into one file in time order.
`runCaptureLoop` calls the merge after the capture loop.
There are three merge paths.

| Path | Entry point | Input | How it reads |
|---|---|---|---|
| Merge with gopacket | `MergeShardFiles` | `path.cpu<N>` of the plain, per-verdict and multi-point layouts | Reads the packets again with `pcapgo.NgReader`, and their options with `epbOptions`. |
| Block-preserving merge | `mergeHookFiles` | Shards of the hook layout | Copies EPBs as whole blocks. |
| Per-tag merge | `MergeTagShards`, `MergeOneTagShards` | Shards of `--split-by-tag` | Uses one of the two above for each tag. |

All three go through `mergeFiles`. When the caller supplies no hook table, `detectHookLayout` checks the first interface of each shard.
If its `if_description` starts with `hookDescriptionPrefix`, the shard is taken to be in the hook layout and the merge goes to `mergeHookFiles`.

The three paths have the following in common:

- Each shard is in time order, so a k-way merge with `mergeHeap` puts the whole output in time order.
- A known hook layout checks blocks as it copies them. Otherwise `validatePcapBlocks` checks framing before layout detection. Missing shards are skipped.
- The output is written to `<output>.merging` and renamed on success. A failure leaves no partial file.
- The merge keeps a bpf-ninja capture comment only if each input has a single section and the comments match.
- The shard files are kept.

#### Merge behavior per path

The merge with gopacket reads the packets again with `shardMerge` and writes them with `Writer.writeMerged`.

- `NgReader` does not return EPB options. `epbOptions` in [epb_options.go](../../internal/output/epb_options.go) reads the same file beside it, one packet at a time. The merge copies little-endian EPB options up to 1 MiB, including `epb_packetid` and `opt_comment`. Mixed link types or an early end of the option stream fail the merge.
- In the per-verdict and multi-point layouts, interfaces are matched by name, not by number, because each shard may have numbered the interfaces it added differently. `ifaceIDByName` does the matching.
- When merging exits with an empty `Actions`, `seedExitLayout` uses the interface table of the first shard. `bpf-ninja merge --fexit` is this case.

The block-preserving merge keeps the `opt_comment` and `epb_packetid` of the hook layout.

- The interface table of each shard must match, byte for byte, the one that `initHooks` builds from the same `Config`.
- `readHookBlock` reads the blocks, and `checkHookOptions` checks the order of the options.
- Either all EPBs being merged have `epb_packetid` or none do.

The per-tag merge is in [splitpath.go](../../internal/output/splitpath.go).

- `MergeTagShards` finds the files that match `<stem>.cpu<N>.<tag><ext>` in the output directory with a regular expression and merges each tag into `<stem>.<tag><ext>`, the path from `TagMergedPath`. The merge at stop and `bpf-ninja merge` use it.
- `MergeOneTagShards` merges a single tag. `--finalize-on-del` uses it while the capture runs.
- At stop, `MergeTagShards` uses `skip` to pass over the tags already merged while the capture ran.

Standard output, `--raw-dump` and `--null-output` are not merged.

### Write records unchanged with raw-dump

`--raw-dump` writes the bytes of the records to a file per shard without converting them to pcap-ng.
`bpf-ninja convert` converts them later.

The reader is `RunRawShards` or `RunRawShardsFast`.
Both check each record with `ParseRawSample` and then pass the original bytes to the sink.
They build no batches.

The file format is V3, defined in [raw_dump.go](../../internal/output/raw_dump.go).

```
file name <base>.W<wall_offset_ns>.cpu<N>.raw

header (RawDumpHeaderSize = 32 byte)
   0  16 byte  magic "XNINJA-RAW-V3" followed by 3 zero bytes
  16  u32      RawDumpEndianMagic 0x12345678, big endian
  20  u64      wall_offset_ns, little endian
  28  u32      reserved

record   32-byte metadata and caplen bytes of packet, back to back with no padding
```

`rawRecordPayloadLen` cuts off the unused rest of the reserved space.
raw-dump has no record block, so the length of a record depends only on `caplen` in the metadata.

There are two writers, and both implement `output.Sink`.

- `RawDumpWriter` writes to the file through a 1 MiB `bufio.Writer`.
- `--in-memory-buffer` selects `InMemoryRawDumpWriter`. It allocates an anonymous mmap of the given number of MiB per shard with `MAP_POPULATE` and copies the records into it. It writes to the file only when the buffer is full and on `Close`.
- `InMemoryRawDumpWriter` counts write anomalies in `WriteAnomalies`. If there are any, `captureLoopShardedRaw` returns the error `raw output lost data`.

`convertFile` of `convert` checks the magic in the header.
Besides V3, it reads V2, whose metadata is 28 bytes, and refuses V1.
It writes the records with `FastNgWriter.WritePacket` in file order, and the link type is always Ethernet.
It does not reorder records across files.

## Collect the counters in capture status

When a capture ends, it prints one line starting with `capture status=` to stderr.
`captureReport` builds this line by reconciling the kernel counters with the user-space counters.
The table in [Capture completion and loss counters](../capture-lifecycle.md) explains what each field means to the user.
This section shows only where each count is incremented.

The kernel counters are in `ninja_stats`, a `PerCPUArray` whose keys are the constants starting with `stat` in [export_stats.go](../../internal/program/export_stats.go).
The BPF program adds 1 with `emitExportCounter` or `emitCounterInc`.
The additions are atomic, so nested runs on the same CPU do not lose counts.

| `ExportStats` field | Constant | Where it is incremented |
|---|---|---|
| `Submitted` | `statSubmitted` | `rb_submitted`, after `bpf_ringbuf_submit`. With `EmitBoth` in a gated capture, it is also counted after the entry record. |
| `ReserveFail` | `statReserveFail` | `rb_fail`, when `bpf_ringbuf_reserve` returns NULL. |
| `LookupMiss` | `statLookupMiss` | `rb_lookup_fail`, when the outer map lookup returns NULL. |
| `CopyFail` | `statCopyFail` | `rb_copy_count`, after the discard. This also counts a failed gated entry copy or, with `--stat -w PATH`, a failed identity read before reservation. |
| `HoldOverwrite`, `HoldUnpaired`, `HoldOverflow`, `HoldResync` | `statHoldOverwrite` and the others | The cases in the table of [Decide at both entry and exit](#decide-at-both-entry-and-exit). |

`Probe.ExportStats` adds up the values of all CPUs for each key.
For a gated capture, it adds the number of `residualHolds` to `HoldUnpaired` after the links are detached.

The user-space counters are in three places.

| Owner | Field | Where it is incremented |
|---|---|---|
| `capture.SessionStats` | `Consumed`, `DrainedAtStop` | Each time the reader loop reads a record. Records read after the stop signal are also counted in `DrainedAtStop`. |
| `capture.SessionStats` | `Malformed` | When `ParseRawSample` returns an error. |
| `capture.SessionStats` | `AffinityFailures` | When `pinReaderToCPU` fails. |
| `captureControl` | `written` | The number of records for which the writer call succeeded. |
| `captureControl` | `limited` | The number of records not written because of `-c`, `--max-bytes`, a tag cap or a finalized tag. |
| `captureControl` | `nullRecords` | The number of records discarded by `--null-output`. |
| `followStats` | `attached`, `held`, `gaps`, `gapMs` | The work described in [Attach observers to reloaded programs](#attach-observers-to-reloaded-programs). |

### Computing status in captureReport

`captureReport` turns these into the status line with the following formulas:

- `selected` is `Submitted + ReserveFail + LookupMiss + CopyFail`. It does not include the four hold counters.
- `exported` is `Submitted`.
- `hold_depth_overflow` is `HoldOverflow`, and `hold_depth_resync` is `HoldResync`.
- `consumed` is `Consumed`, `intentional_limit` is `limited`, and `null_discard` is `nullRecords`.
- `persistence_unconfirmed` is what remains of `consumed` after subtracting `written`, `intentional_limit`, `null_discard` and `malformed`. A negative result becomes 0.
- `filtered_or_parse_rejected` is always the string `unmeasured`. Packets dropped by the filter are not counted.

`status` is determined in this order:

1. It starts as `complete`.
2. If `limited` is 1 or more, it becomes `limited`.
3. If `nullRecords` is 1 or more, it becomes `discarded`.
4. It becomes `incomplete` if reading the counters or the capture returned an error, or if `malformed` or `persistence_unconfirmed` is 1 or more. The same applies if the total written exceeds `consumed`, any kernel failure or hold counter is 1 or more, or `Submitted` differs from `consumed`.
5. If follow `gaps` is 1 or more, it becomes `incomplete`.

For a capture whose reader never started, `captureControl.stats` is nil, and the line says `transport=unavailable`.
For a capture whose counters could not be read, every kernel field is `unknown`.

The defer in `runCaptureLoop` prints this line.
After the merge, it calls `Probe.Quiesce`, `Probe.ExportStats` and `Probe.Close` in order, and then prints.

## Keep the stop order

A capture stops in this order: the producers stop first, the readers then read what remains, and the writers close last.
If this order breaks, records left in the ring are lost or the counters do not add up.

A capture ends on a signal, on `-c` or a byte cap, on a reader failure, or on the first output failure.
`captureWait` and `captureLimits` watch for these.
When the capture ends, `pumpShards` calls the function that `captureControl.stopBeforeDrain` returned, and the stop proceeds in this order:

1. `followManager.stop` stops adding new observers.
2. `Probe.Quiesce` stops the producers.
   1. For a gated capture, it writes 1 to `ninja_hold_stop` and waits for `Barrier`.
   2. It closes the links in reverse order and sets `detached`.
   3. It waits for `Barrier`.
3. `shardSession.stop` ends the readers.
   1. It records the producer position of each shard in `final`.
   2. It closes `stopCh` and wakes all shards.
   3. It waits for each shard to advance its consumer position to `final` and finish.
4. The defer of the capture loop, such as `captureLoopSharded`, closes the writers.
5. `runCaptureLoop` merges the shard files.
6. The defer of `runCaptureLoop` calls `followManager.stop`, `Probe.Quiesce` (a no-op when step 2 already ran), `Probe.ExportStats` and `Probe.Close`, and prints the `capture status` line.

`Probe.Quiesce` stops the producers and runs only once, through `sync.Once`.
The maps stay open after the links are closed, so the readers can read what remains.

- For a gated capture, hold writes stop before the links are detached. Detaching a link rewrites the trampoline, and a call in progress may then skip its fexit. fentry sees the value of `ninja_hold_stop` and stops writing holds.
- After `detached` is set, `AttachFollower` returns `ErrProbeStopped`.

`Probe.Barrier` waits for BPF program runs that have already started to finish.
It puts the same inner map into slot 0 of the outer map again and relies on the RCU grace period that the update syscall waits for.
None of the programs a capture loads are sleepable, so when the syscall returns, every run that started before the update has finished.
A change that adds a sleepable observer must revisit this assumption.

`shardSession.stop` records the producer positions after the producers have stopped.
From that point the amount left in each ring is finite, so each shard finishes when its consumer position reaches that value.

### Close the output of a tag

`--finalize-on-del` completes the output of a tag that was removed from the set while the capture runs.
A tag barrier guarantees that no more records arrive for that tag.

#### Stop new records with the tag barrier

The tag barrier is in [tag_barrier.go](../../internal/program/tag_barrier.go).

- `initTagBarrier` creates `ninja_closed`, a `Hash` with at most 65,536 entries. `createSetGate` calls it only when the capture or a target filter uses a set.
- `emitTagBarrier` is placed after the filter and the set lookups and before the ring write. It looks up `ninja_closed` with the value of `tagSlot` and jumps to `exit` if an entry exists.
- `Probe.BlockTag` inserts the tombstone of the tag and then waits for `Probe.Barrier`. When it returns, every run that let the tag through has finished everything from reserve to submit.
- Tombstones stay until the capture ends. Even if the set gets an entry with the same tag again, no records for that tag are written.

#### Close and merge the output in tagFinalizer

The finalizer is `tagFinalizer` in [finalize.go](../../cmd/bpf-ninja/finalize.go).
`capLifecycle.tick` calls `step` about once a second.

1. When `step` finds a tag that no active entry of the set has, it calls `begin`. `begin` runs `Probe.BlockTag` and keeps the function that `shardSession.Barrier` returns.
2. `shardSession.Barrier` records the producer positions of all shards at the time of the call. The function it returns answers, without waiting, whether `acknowledged` of every shard has reached those positions.
3. When every shard has reached them, `step` sets `finalized` on the tag. From then on, `splitShards.writeRun` does not write runs of that tag.
4. `finalize` closes the writers of the tag and merges them with `MergeOneTagShards`. On success, `markMerged` records it.
5. `finalizeQuiesced` sets the state of the set entry to `setmap.StateFinalized`.

A tag whose writer fails to close goes into `failed`, and no merged file is made for it.
A failed merge is retried at the next `tick`.
The contract for the user is in [Capture completion and loss counters](../capture-lifecycle.md) and in the finalize section of the [output guide](cli/output.md#finish-the-output-of-a-tag-with-set-del---finalize-on-del).

## Attach observers to reloaded programs

A capture on a hook that `inject-run` generated also attaches observers to programs with the same hook that are loaded after it starts.
This is called follow, and the observers it attaches are called followers.
The user-facing description is in [Follow a hook across reloads](inject-hook-capture.md#follow-a-hook-across-reloads).

Follow is enabled for captures without `--no-follow` and with one `--mode`.
`observerRun.follower` creates the `followManager`.
`newFollowManager` returns nil if none of the attached targets is `Generated`.
The starting point is the program ID that `followBoundaryID` returns: the ID of the newest program at startup.

`followManager` learns about new programs in two ways:

- Notifications from `inject-run`. `follow.Client` connects to every reachable `inject-run` and receives load notifications. When a notification arrives, the loader of that program is stopped.
- Polling program IDs. Every `followPollInterval`, 20 ms, `kernelFollowSource.NextID` checks for new IDs.

Either way, `examine` examines each program only once.
`kernelFollowSource.Open` considers only programs of the same hook kind that have a function for which `attach.IsGeneratedHook` is true.

### Receive load notifications on a socket

The notification protocol is in [internal/follow](../../internal/follow/).

- The channel is a unix stream socket in the abstract namespace. Its name is `@bpf-ninja/inject-run/<slot>`, with slot 0 to 31; `follow.Slots` is 32.
- `follow.Listen` in `inject-run` binds the first free slot. `Client.Dial` in the capture tries to connect to every slot.
- Both sides call `Options.checkPeer` right after connecting. It checks the peer's uid with `SO_PEERCRED` and, by default, refuses peers that are not root.
- Each message is one JSON object per line. `type` is one of `hello`, `load`, `ack` and `resume`.
- Neither side talks to a peer whose `hello` has a `version` different from `follow.Version`.

Figure [-@fig:follow-load-sequence] shows, in numbered order, the messages that one capture and one `inject-run` exchange.

![The order in which a capture and inject-run exchange load notifications](../figures/svg/follow-load-sequence.svg){#fig:follow-load-sequence width=140mm}

| Step | Side | What happens |
|---:|---|---|
| 1 | capture | Right after connecting, sends `hello` with its `version` and the names of the hooks it follows in `hooks`. |
| 2 | `inject-run` | Answers with `hello` and its own `version`. |
| 3 | `inject-run` | Stops the loader at the load of a program that has a hook. |
| 4 | `inject-run` | Sends `load` with `seq`, `prog_id` and `hooks`. |
| 5 | capture | Attaches observers to the announced program. |
| 6 | capture | Answers with `ack` and the same `seq`. |
| 7 | `inject-run` | Sends `resume` with the same `seq`; `held` says whether the loader was stopped until the `ack`. |
| 8 | `inject-run` | Lets the loader continue after every capture has answered or the deadline has passed. |

On the `inject-run` side, `announceInjections` wraps `syscallhook.Options.OnInject` and calls `Server.Announce` for each load.

- `Announce` sends `load` only to captures that subscribe to at least one of the announced hook names.
- It waits at most `follow.HoldDeadline`, one second, per load, for all captures together.
- When an `ack` arrives, it sends that capture a `resume` with `held` set to true. It closes the connection of any capture that did not answer before the deadline.
- An `ack` means only that the capture has finished its work. The capture reports attach failures itself; they do not delay or refuse the load.

On the capture side, `Client.serve` receives `load` and calls `followManager.announced`.
`announced` attaches observers with `examine` and settles the result with `held` from the `resume` that arrives after the `ack`.
`followManager` calls `Dial` again every `followRedialInterval`, 2 seconds, so it also connects to `inject-run` processes that start later.

### Attach a follower

`followManager.observe` does the attach and calls `Probe.AttachFollower`.

- It first takes the exclusive lock on `/run/bpf-ninja/follow.lock` with `program.LockFollowers`. It tries `unix.Flock` without blocking, repeatedly, and gives up after `followerLockWait`, one second. It holds the lock until all attaches to that program are done.
- `AttachFollower` counts the tracing links that target the program with `tracingLinksOn`. If there is any link other than its own, it returns `ErrObservedByOther`. It does the same when it cannot read the list of links.
- A follower joins the site of the first target with the same function name. The maps and the site id are those of the original target, so the records go to the same ring, counters and interface.
- `--arg-filter` and the record layout are resolved again against the BTF of the new program. `record.SameComment` compares the layout with that of the joined site, and if the comment shape changes, `ErrLayoutChanged` is returned.
- A follower with a filter record takes its own snapshot key from `snapFree`. `LoadMultiPointRecordFollow` reserves `followerSnapKeys`, 1,024 keys.
- `AttachFollower` rejects calls on the probe of a gated capture. A gated capture has two `--mode` values, so `observerRun.capture` already disables follow for it before any follower can attach.

`settle` counts the results of the attaches.
Observers attached while the loader was stopped are counted in `held`.
An attach found only by polling becomes a `late` gap if no notification arrives within `followAnnounceGrace`.

A gap means that the hook ran, or may have run, without an observer.
`reportGap` increments `gaps` and `gapMs` and prints a `FOLLOW GAP` line to stderr.
There are five reasons: `late`, `attach_failed`, `filter_unresolved`, `layout_changed` and `observed_by_other`.
A gap does not stop the capture, but it makes the status `incomplete`.

An observer's link holds a reference to the target program.
A program that a capture observed therefore stays loaded until the capture ends.

## Check the tail call guard

Two guards concern tail calls, and each narrows where a capture can attach.

The first is in the rewrite of `inject-run`.
`introducesTailCallReachabilityLoss` in [tailcall_guard.go in pkg/inject](../../pkg/inject/tailcall_guard.go) decides whether adding a hook call produces a shape that loses the information showing that a tail call is reachable.
When the rewrite would create that shape and the original program did not have it, `lookupTransform.guardTailCallReachability` runs a kernel probe.
If the probe cannot confirm that it is safe, the hook sites that create the shape are skipped.

A skipped site has no generated hook function, so a capture cannot attach there.
A capture can still attach to the hooks of the remaining sites.
The implementation is in [lookup_transform.go](../../pkg/inject/lookup_transform.go), and the user-facing description is in [Functions missing from a loaded program](attach-troubleshooting.md).

The second is in [tailcall_guard.go in internal/program](../../internal/program/tailcall_guard.go), and it acts only when these two are true:

- `kernelHasTailCallAttachBug` is true. This is the case for kernels from 6.19 up to, but not including, 7.2.6, and when the release cannot be read.
- `performsTailCall` is true. This is the case when the translated instructions of the target contain a call to `bpf_tail_call`, or when the program has a `PROG_ARRAY` map. The map counts even when the instructions hold no call, because the kernel marks a program as tail-calling before the verifier removes a dead tail call.

### Load every observer before the fexit is attached

Kernels in this range have CVE-2026-92485.
A function with a fexit enters its trampoline with a `jmp`. A function with only fentry links uses a `call`.
Loading a tracing program for a function of a program that does tail calls clears the flag that tells them apart. The kernel then assumes a `call`.

With a fexit in place, the next attach or detach then fails with `EBUSY`.
When a detach fails, the kernel frees the trampoline while the function still jumps to it, and the next run of the target can panic the machine.

- The load alone does the damage, even when the program is never attached or the verifier refuses it.
- With only fentry links in place, every load, attach and detach works.
- Programs loaded before the fexit was attached can be attached and detached in any order.
- Other functions of the same program are not affected.

`attachTarget` therefore loads all observers of a target before it attaches the fexit, on every kernel.
On affected kernels it also holds the lock `/run/bpf-ninja/tailcall.lock` from the check of the links to the last attach. Two bpf-ninja processes therefore never check and load for such a function at the same time.
This order lets a gated capture and a flow-dissector `--mode exit` capture work on affected kernels too.

### Refuse a function that has a fexit

The guard applies to every target of every capture.
Before it loads anything for a target, `attachTarget` calls `checkTracedTailCallTarget`.
When the two conditions above are true and the target's function has a tracing link other than an fentry, the target is refused with the reason `tail_call_guard_refused`.
`LoadArgEcho` makes the same check before it loads the `--arg-echo` observer, and fails when the check refuses.

- The target is also refused when the lock cannot be taken within five seconds.
- A link counts when its target object is the program's ID and its target BTF ID is the function's ID in the program's BTF. Links on other functions do not count.
- A link is an fentry when its attach type is `BPF_TRACE_FENTRY`. Every other type refuses the target, and so does a link list that cannot be read.
- This capture's own links count too, so a function followed twice in exit mode is refused.
- A function replaced by a freplace program keeps the message of the extension check, `replaced by EXT program`, and the reason `observer_load_failed`.
- With one target the capture fails; with several it continues with the rest.
- For a follow target, another tool's link on the program is reported as `observed_by_other` by the earlier program-level check. The `attach_failed` gap appears only when a link appears, or the scan fails, between the two scans.

### Know what the tail call guards miss

- Another tool can still load a program for the function while this capture's fexit is in place. Detaching the fexit then fails. bpf-ninja cannot prevent that.
- The kernel does not protect a load from an attach or detach that runs at the same moment. The lock covers the attaches of bpf-ninja, but not a detach or another tool.
- A loader can remove a dead tail call and also replace the load of the unused prog array. The program then holds no `PROG_ARRAY`, and program info does not show that the kernel treats it as tail-calling, so the guards let it through.
- On these kernels, an `EBUSY` from an attach to a function of a tail-calling program gets a note in the error. The note says that something was usually loaded for that function while another program was attached at its exit. The machine can panic once the tool that holds the exit stops, so the note advises leaving it running and rebooting.

## Look up the related flags

The following table lists the flags that change the behavior of the data path and the variables they set.

| Flag | Variable or type it sets | Stage | Effect |
|---|---|:--:|---|
| `--snaplen N` | `program.SnaplenOverride` | 2 | Overrides `maxCapLen`. |
| `--tc-vlan-reinsert` | `program.TCVlanReinsert` | 1 | On tc, puts the VLAN tag back into the copy that the expression reads. |
| `--observer-prefetch` | `program.ObserverPrefetch` | 1 | Always copies 512 bytes to scratch. |
| `--emit` | `program.Emit` | 2 | Selects the records that a gated capture writes. |
| `--record`, `--record-max` | `recordbuild.Options` | 2 | Determines the layout of the record block. |
| `--rx-hwts` | `program.HWTimestampKfuncID` | 2 | Requests NIC time with `--mode xdp` and falls back to `bpf_ktime_get_ns` per packet. |
| `--ringbuf-size N` | `program.RingbufSize` | 3 | Sets the total size of the rings in MiB. |
| `--fast-reader` | Reader selection | 4 | Uses `FastShardedReader`. |
| `--no-wakeup` | `capture.NoWakeup` | 2, 4 | The producer does not wake the reader, and the reader reads every 1 ms. |
| `--busy-poll` | `capture.BusyPoll` | 4 | The reader keeps reading without waiting. |
| `--rx-cores N` | `capture.SplitCoreRX` | 4 | Puts the readers on CPUs with ID N or higher. |
| `--no-cpu-affinity` | `capture.DisableCPUAffinity` | 4 | Does not pin the readers. |
| `--legacy-timestamp` | `capture.LegacyTimestamp` | 4 | Uses `time.Now()` at read time as the timestamp. |
| `-c N` | Limit of `claimPackets` | 5 | Stops after N records are written. |
| `--max-bytes N` | `byteCaps.totalLimit` | 5 | Stops when the written pcap-ng reaches N bytes. |
| `--split-by-tag` | `splitShards` | 5 | Writes one file per tag. |
| `--finalize-on-del` | `tagFinalizer` | 5 | Completes the file of a tag removed from the set while the capture runs. |
| `--exit-when-capped` | `capLifecycle.exitWhenCapped` | 5 | Stops when every tag with a limit has reached it. |
| `--raw-dump` | `captureLoopShardedRaw` | 5 | Writes the bytes of the records unchanged. |
| `--in-memory-buffer N` | `InMemoryRawDumpWriter` | 5 | Buffers raw-dump in N MiB of memory per shard. |
| `--null-output` | `captureControl.nullRecords` | 5 | Counts without writing. |
| `--no-follow` | `followEnabled` | attach | Does not follow reloaded programs. |

## Related documents

- The [architecture overview](architecture/README.md) shows the structure of the code and which documents cover which part.
- [Compilation pipeline and code generation](dsl-internals.md) covers how the instructions of the stage 1 expression are generated.
- The [Kunai host ABI reference](host-abi-reference.md) covers the register and stack contract between the expression's instructions and the wrapper.
- The [capture guide](cli/capture.md) covers choosing the capture point and the target, [gated capture](cli/gated-capture.md) covers entry and exit pairs, and [capturing at a generated hook](inject-hook-capture.md) covers `--site`, `--record` and follow.
- The [output guide](cli/output.md) covers shards, merging, `--split-by-tag` and byte caps.
- The [set guide](cli/sets.md) covers how to build set keys and values.
- [Capture completion and loss counters](../capture-lifecycle.md) covers the stop contract and the meaning of the `capture status` fields.
- The [performance tuning guide](tuning.md) covers choosing the reader and ring settings.
- [Attach under heavy load and RCU findings](attach-under-load-rcu-finding.md) covers the measurements behind updating the outer map in parallel.
