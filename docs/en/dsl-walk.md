# 6. Walk variable-length layers

<div class="guide-body">

[Back to the compiler overview](dsl-internals.md)

This section describes how repeating layers and layers whose length depends on their contents are generated.
There are two ways to write variable-length structures.
Headers of the same shape that follow one another on the outside, such as VLAN and MPLS, are separate layers repeated with a quantifier.
Elements inside a single header, such as SRv6 segments and TCP options, are read as aux headers by the protocol's parser block.

In Figure [-@fig:kunai-walk], the parser finds the end of the MPLS stack at the third label.
For SRv6, it knows the number of segments before reading them.

![MPLS uses an end bit, while SRv6 carries the segment count in the header](../figures/svg/kunai-walk-en.svg){#fig:kunai-walk width=140mm}

## 6.1 Expand a chain of fixed-length layers statically

For `{n,m}` on a fixed-length layer with m at most `staticChainCap`, 4, `genStaticChain` in `chain.go` emits the instructions for m iterations.
`?` takes the same path, as `{0,1}`.

- If n is 1 or more, the first iteration is the same as an ordinary layer. If n is 0, `emitPeekedIterZero` peeks at the parent's dispatch and skips the whole chain if the peek fails.
- From the second iteration on, it peeks at the dispatch from the previous header to itself. A repeating protocol therefore needs a `KUNAI_<SELF>_<SELF>_*` const.
- A failure before n headers are found is a reject. A failed peek after n headers ends the chain and continues at `dsl_chain_done_<index>`.
- A protocol with `<SELF>_CHAIN_END_<FIELD>`, such as MPLS, ends the chain at the end-of-stack bit. If the chain has not ended when the limit is reached, `chainEndRequire` rejects.

## 6.2 Run a chain with bpf_loop

`genBpfLoopChain` in `bpfloop.go` generates `+`, `*`, `{n,}` and `{n,m}` with m above 4 on fixed-length layers.
The first iteration goes into the main instructions, and the remaining iterations become a bpf2bpf callback invoked with `bpf_loop`.

1. It emits the first iteration with `genStaticLayer`, or with `emitPeekedIterZero` if that iteration is optional.
2. If the first header already marks the end, it ends the chain without calling the loop. If n is 2 or more, that case is a reject.
3. It writes R4, R4, R0 and R1 to `offset`, `layerEntry`, `scratchStart` and `scratchEnd` in ctx.
4. It calls `bpf_loop(maxIter - 1, &callback, &ctx, 0)`. `maxIter` is the iteration limit `chainMaxIter` returns; for an open upper bound it uses the protocol's `MAX_DEPTH`.
5. After the call, it reloads R4, R0 and R1 from ctx and rejects if R4 exceeds `ScratchBufSize`.
6. If n is 2 or more, it checks that the number of bytes advanced, divided by the header size, is large enough.
7. If the last header does not mark the end, `chainEndRequire` rejects.

`genBpfLoopCallback` builds the callback.
On entry it reads R3, R4 and R5 from ctx, peeks at the dispatch to itself, and returns 1 to end the loop if the peek fails.
A bounds check or predicate that fails after the dispatch passes is not the end of the chain but a rejection of the packet.
To reject, the callback writes -1 to `offset` in ctx and then returns 1.
`JGT R4, ScratchBufSize` in the main instructions is an unsigned comparison, so it treats -1 as a reject.

The first instruction of the callback carries the BTF of `chainCallbackFunc` through `btf.WithFuncMetadata`.
The host places the callbacks after its own last `Return` and puts `MainFilterFuncBTF` on the first instruction of main.

A quantifier whose iteration bound exceeds `ChainCap`, 32, is rejected by the resolver before code generation.
A callback can advance only by a fixed size, so repeating a variable-length layer without a parser machine is `ErrNotImplemented`.

## 6.3 Mask the cursor that a callback writes back

When a callback writes the cursor back to ctx, it goes through `storeCallbackCursor` in `bpfloop.go`.
The function ANDs a copy of the cursor with `callbackCursorMask`, `0x3ff`, then writes the copy.
Everywhere the cursor is written back, it has already been checked to be at most `ScratchBufSize`, so the value does not change.
To the verifier, the ANDed value has no register ID, no constant difference from other registers, and no lower bound.
States that differ only in the kind of option or the number of iterations therefore merge, and the verifier's work does not grow.

The reasoning behind the decision and the measurements are in [ADR 0003](adr/0003-mask-bpf-loop-cursor.md).
On every kernel in CI, `TestVerifierStats` in `pkg/kunai/dsltest` tracks the verifier's work.

## 6.4 Lower a parser machine to instructions

Unless the parser block is a single state that extracts the primary header and accepts, the loader builds a `vocab.ParseStateMachine`.
`genParserMachine` in `parser_state.go` emits one basic block per state.

| Transition | Instructions |
|---|---|
| `accept` | `Ja` to the layer's done landing. |
| `reject` | `Ja` to `dsl_reject`. |
| Direct transition to another state | `Ja` to that state's label. |
| `transition select` | A sequence that reads the key, compares it with each case, and branches. `selectAddr` in `parser_select.go` decides how the key is read. |
| Transition back to the same state | `emitSelfLoop` turns it into a bpf_loop callback. |
| Loop back through several states | `emitMultiStateSelfLoop` turns it into a bpf_loop callback. |

The entry state emits instructions in this order:

1. The dispatch from the parent, emitted with `emitEntryDispatch`.
2. A write of R4 to the layer-entry slot.
3. A write to the write-back slot if there is `@kunai_writeback`, and to the entry slot if there is `NeedsRuntimeOffset`.
4. `emitDynamicAuxSentinelInit` sets the option position slots to -1 and the push-count and accumulator slots to 0. The same call sets the option-validity slot to 1.
5. `emitCounterSlotInit` sets the ParserCounter slots to 0.
6. The body of the state.

For an optional layer, the initialization in step 4 and the 0 written to the write-back slot are emitted before the dispatch.
As a result, instructions that read the slots see defined values even on the path where the layer is absent.

A state that transitions back to itself runs its first iteration as the state body in the main instructions.
When the transition points back to itself, control goes to the entry of the loop, and `emitSelfLoop` calls bpf_loop with the remaining iterations as a callback.
The iteration limit is the protocol's `MAX_DEPTH`; above `bpfLoopChainCap`, the result is `ErrNotImplemented`.
IPv6 extension headers and GTP extension headers follow this shape.

To repeat a layer with a parser machine, `genStaticMachineChain` lays out one machine per instance.
An open upper bound is replaced by `MAX_DEPTH` instances, and the limit is `staticMachineChainCap`, 8.

Each instance after the first checks the dispatch to itself from the start position the previous instance left in the layer-entry slot.
If the check fails, the chain ends, and the slot keeps the value of the last instance that matched.
Each instance's option walk has its own bpf_loop, so bpf_loop calls are never nested.

The machine ends with a done landing, and all paths join there.
For walks that count elements, as in SRv6, `emitAuxWalkTailReanchor` resets R4 to the position of the next header after the done landing.

## 6.5 The eight vocabulary mechanisms from the generator's side

The vocabulary provides eight mechanisms for declaring variable-length structures.
The table below gives the declaration for each mechanism and the function that generates it.
For how to write the declarations, see [vocabulary authoring guide §7](dsl-vocab-authoring.md#7-choose-a-mechanism-for-a-variable-length-structure).

| Mechanism | Declaration | Bundled example | Generator entry point |
|---|---|---|---|
| 1 | `pkt.advance(((bit<N>)(hdr.<F> - K)) << S)` in a state | nsh | `emitVariableTrail` in `parser_trail.go` |
| 2 | `<SELF>_CHAIN_END_<FIELD>` and `<SELF>_MAX_DEPTH` | mpls | `chainEndCheck` and `chainEndRequire` in `bpfloop.go` |
| 3 | A parser block whose state transitions to itself | ipv6, gtp extension headers | `emitSelfLoop` in `parser_loop.go` |
| 4 | An `out h_t[N] name` stack and a state that pushes onto it | srv6 segments | `emitStackEntryAddress` and `emitAuxWalkTailReanchor` in `codegen.go` |
| 5 | `out h_t name` gated by a select | gtp opt | `emitAuxGating` in `codegen.go` |
| 6 | `<SELF>_OPT_FLAGS_BYTE_OFFSET`, `<SELF>_OPT_TRIGGER_<NAME>`, `<SELF>_OPT_LEN_<NAME>` | gre | `emitFlagTriggers` in `codegen.go` |
| 7 | A multi-state loop that branches on the lookahead kind and comes back | tcp options | `emitMultiStateSelfLoop` in `parser_loop.go` |
| 8 | A loop that counts what remains with `ParserCounter` | ipv4 and geneve options, srv6 segments | `parser_counter.go` and `parser_loop.go` |

### Mechanism 1: a trailer after the primary header

`emitVariableTrail` in `parser_trail.go` lowers a `pkt.advance` whose length comes from a primary field.
The loader computes the field's byte position, mask, shift, scale, and subtrahend; the generator then subtracts the subtrahend from `((byte & mask) >> shift) * scale` and adds the result to R4.
If the value is below the subtrahend, it fails and compares the new R4 with both `ScratchBufSize` and the end of scratch.
`emitVariableTrailInline` emits the same computation inline, while `emitVariableTrailCallback` emits it inside a callback.
The contents of the trailer cannot be read as fields.

### Mechanism 2: the end of a chain of the same header

`<SELF>_CHAIN_END_<FIELD>` ends the chain when a field in the extracted header equals the value.
`chainEndCheck` emits the end check in both static expansion and bpf_loop callbacks, and `chainEndRequire` rejects if the chain has not ended at the quantifier's limit.
`<SELF>_MAX_DEPTH` is the iteration limit for open quantifiers.

### Mechanism 3: a state that loops back to itself

The first iteration lives in the main instructions, and `emitSelfLoop` builds the callback for the remaining iterations.
The callback emits the state's extracts and its transitions.
A transition back to itself returns 0 to continue, and accept returns 1.
Reject, a header cut by the end of the packet and a malformed length write -1 to the ctx `offset` and return 1.
After the loop, the main instructions reject the packet when the cursor is above `ScratchBufSize`, and otherwise jump to the done landing.
A self-looping state that also transitions to another state, or has counter operations or `pkt.advance`, does not compile (`ErrNotImplemented`).

### Mechanism 4: a stack of aux headers

`emitStaticStackEntryAddress` finds the position of a stack element for a static index, and `emitStackEntryAddress` does the same for a run-time index.
The code compares a run-time index with both the stack capacity and the number of elements before using it.

SRv6 segments count the elements with `pc.set((bit<8>)(hdr.last_entry + 1))`, and `consume_seg` pushes them one by one.
The loader's `countedPushWalk` recognizes a walk that pushes exactly as many elements as the counter says, so `any` and `all` use `last_entry + 1` as the number of elements.
After the walk, `emitAuxWalkTailReanchor` resets R4 to `layer_entry + 8 + (last_entry + 1) * 16`.
In an SRH with TLVs, the end of the segment list is not the start of the next header, so the layers after it cannot be reached.

### Mechanism 5: a single aux header gated by flags

The loader's `computeAuxLayouts` derives the select conditions that lead to the state extracting the aux, and records them as `AuxGating`.
`emitAuxGating` reads the primary flags and checks this condition before reading the field, and makes the atom false if the condition does not hold.
`gtp.opt.exists` checks exactly this condition.

### Mechanism 6: optional fields selected by flags

`emitFlagTriggers` reads the flags byte into R5 once, after advancing past the primary header.
For each trigger it tests the bit, and if the bit is set, checks bounds and advances R4 by the `OPT_LEN_<NAME>` bytes.
The loader's `validateLayoutExclusivity` does not allow a protocol to use both this mechanism and a non-trivial parser block.

### Mechanism 7: a walk over TLV options

The entry state branches on the lookahead kind, and each sibling state extracts an option and returns to the entry.
`vocab.IsMultiStateLoopEntry` finds this shape, and `vocab.MultiStateLoopAbsorbedStates` absorbs the siblings into the callback of the entry.
`emitMultiStateSelfLoop` calls bpf_loop, and `emitMultiStateCallback` builds the callback.

`emitKindLoad` reads exactly the bytes of the kind, up to the end of the packet. A kind that does not fit takes the branch of any other kind.
There is no inline first iteration, so the iteration limit is `MAX_DEPTH + 1`; above `parserTLVLoopCap`, 64, it is `ErrNotImplemented`.
The entry of the bundled tcp.p4 branches on the pair of `pc.is_zero()` and the lookahead, so the counter handling of Mechanism 8 applies as well.

The callback places `emitDynamicAuxSlotPrelude` before branching on the kind.
This prelude reads the kind byte and, if it matches one of the kinds of an option that is read, writes the current cursor to that option's dynamic aux slot.
The value written to a slot depends only on the kind byte, so the verifier does not track, per iteration, which case was taken and which slot was written.
For equality comparisons of two or more options, `emitAccPrelude` collects the result bits in one slot instead of the prelude.

When the callback finds an invalid length during the walk, it writes the reject value and ends.
For a walk over a region whose length the header declares, the landing `<layer>_malformed_<state>` receives the reject.
This landing resets the option slots to -1, sets the option-validity slot to 0, and puts R4 at the end of the region.
The region starts where the packet enters the loop and holds the bytes its counter then says (`emitRegionEnd`). The check that it fits in the packet stays before the walk, and a failure there is a reject.

### Mechanism 8: a region counted by ParserCounter

`ParserCounter` is a remaining count declared by the parser block.
`parser_counter.go` lowers counter operations as follows.

| Operation | Instructions |
|---|---|
| Entry of the machine | `emitCounterSlotInit` sets the counter slot to 0. |
| `pc.set(...)` | `emitCounterSetValue` computes the value from primary bytes and writes it to the slot. |
| `pc.decrement(N)` | Reads the slot, fails if it is below N, subtracts N, and writes the result back. There are also forms that subtract an aux field or a lookahead byte. |
| `select(pc.is_zero())` | Branches on whether the slot is 0. |

The entry's select key is either `pc.is_zero()` alone or `pc.is_zero()` together with the lookahead.
`emitMultiStateDispatch` routes the first to `emitMultiStateCounterDispatch` and the second to `emitMultiStateCounterKindDispatch`.

For a walk keyed on the counter, `canFallbackToBulkAdvance` is true when the expression reads none of that layer's options.
`emitCounterDrivenBulkAdvance` then advances R4 by the length computed with the same expression as `pc.set`, without calling bpf_loop. When the parser extracts, skips or decrements anything between `pc.set` and the loop, it advances by the value of the counter instead.
The replacement is not made for layers that `.options.valid` reads or for layers with regions whose failures are rejects, because both need the result of the walk.
The SRv6 walk, which counts elements, is an exception: it is replaced, and `emitAuxWalkTailReanchor` sets R4.

Of the two expressions below, the first calls no bpf_loop, and the second uses bpf_loop for the walk over the TCP options.

```
eth/ipv4/tcp[dport==443]  # compiles
eth/ipv4/tcp where tcp.options.MSS.value == 1460  # compiles
```

## 6.6 Iteration limits

The constants below set the limits on walks and expansions.

| Constant | Value | Location | Meaning |
|---|---|---|---|
| `staticChainCap` | 4 | `codegen/chain.go` | The largest m in `{n,m}` for which a fixed-length layer is expanded statically. |
| `staticMachineChainCap` | 8 | `codegen/chain.go` | The largest number of instances when a layer with a parser machine is expanded. |
| `bpfLoopChainCap` | 32 | `codegen/bpfloop.go` | The iteration limit of a bpf_loop chain, the depth of a single-state self-loop, and the capacity of `any` and `all` with bpf_loop. |
| `parserTLVLoopCap` | 64 | `codegen/parser_loop.go` | The iteration limit of a multi-state loop, compared with `MAX_DEPTH + 1`. |
| `staticAuxCap` | 2 | `codegen/where_auxloop.go` | The largest capacity for which `any` and `all` are always expanded statically. |
| `DefaultMaxDepth` | 8 | `vocab/model.go` | The iteration limit for protocols that do not declare `<SELF>_MAX_DEPTH`. |
| `maxDepthCap` | 64 | `vocab/loader.go` | The largest `<SELF>_MAX_DEPTH` the loader accepts. |

The loader accepts a `MAX_DEPTH` of up to 64, but the generator refuses values above these limits, depending on where each value is used.

</div>
