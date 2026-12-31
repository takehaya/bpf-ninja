# 4. The skeleton of code generation

<div class="guide-body">

[Back to the compiler overview](dsl-internals.md)

This section describes the order of work in `codegen.Gen`, the instructions generated for one layer, and the register and stack conventions.

## 4.1 The order of work in codegen.Gen

`Gen` proceeds in this order:

1. `checkHostLayerSupport` rejects layers that can never match under the host's `HostLayout`, reporting `ErrVlanInMetadata`. Because this is a type error, it is reported before any generation limit.
2. `checkUnsupported` rejects layers with `Unsupported` set and quantifiers that are not supported.
3. `computeCapture` computes the `CaptureInfo` and joins the `where` clause of each capture to the main where clause with `and`. [§8](dsl-limits.md#8-estimate-the-capture-length) describes this.
4. `foldBooleanConstants` folds constants in the where clause. If the result is constant false, it returns only `R2 = 0` and `Ja filter_result`.
5. `Mov R4, 0` sets the layer position to 0.
6. `collectQueriedOptions` collects the options and stack elements that the where clause, the captures, and the bracket predicates read. Inside it, `planStack` builds the stack plan. §4.4 describes this.
7. `buildAccPlan` decides whether equality comparisons of two or more options in one TLV layer can be folded into a single accumulation of bits. [Generate filters on several TCP options with a bit accumulator and forget](dsl-multi-option-accumulator.md) describes how.
8. For each layer, it calls `genLayer` and collects the instructions and callbacks.
9. If there is an accumulation plan, it emits `emitAccMaskCheck` and then the rest of the where clause with `genCondition`.
10. At the end, it places the accept path, `Mov R2, 1` followed by `Ja filter_result`, and the reject path, `Mov R2, 0` at `dsl_reject`.
11. It assembles the `Output` and uses `Instructions().SymbolOffsets()` to check that no label is placed twice.

`labeler` assigns labels of the form `dsl_<prefix>_<n>`.
The numbers are scoped to a single `Gen` call, so the same expression always produces the same instructions.

## 4.2 Build the instructions of one layer

`genLayer` calls `genLayerInner` and attaches the layer position to any error.
`genLayerInner` chooses the generating function based on the shape of the layer.

| Shape of the layer | Function |
|---|---|
| Alternation | `genAlternation` |
| No quantifier, with a parser machine | `genParserMachine` |
| No quantifier, no parser machine | `genStaticLayer` |
| `?`, with a parser machine | `genOptionalMachineLayer` |
| `?`, no parser machine | `genStaticChain`, as `{0,1}` |
| `{n,1}`, that is `{0,1}` or `{1,1}` written as a range, with a parser machine | `genParserMachine` for `{1,1}`, `genOptionalMachineLayer` for `{0,1}` |
| Repeating quantifier, with a parser machine | `genStaticMachineChain` |
| `{n,m}` with m at most `staticChainCap` | `genStaticChain` |
| Any other `{n,m}`, `+`, `*` | `genBpfLoopChain` |

`genStaticLayer` emits instructions in this order:

1. `emitBounds` emits a check that jumps to `dsl_reject` if `R0 + R4 + hs > R1`. `hs` is the size of the primary header in bytes.
2. For every layer except the first, `genParentDispatch` emits the dispatch from the parent.
3. `dispatchJoin` places the join point for the path where the preceding optional layer was absent.
4. `emitPredicates` emits the bracket predicates in order.
5. `emitStaticLayerTail` emits the save of the layer position, `Add R4, hs`, and the advance over the optional fields selected by flags.

A dispatch instruction reads a parent field after the position has already moved past the parent.
R4 points at the start of the child layer, so the parent field is read at the negative offset `fieldOff - parentHS`.
If the length of the parent is known only at run time, the start of the parent is read from the layer-entry slot that the parent saved.
A parent behind absent optional layers is read at a constant offset when only fixed-size layers precede it.
The layers in between share that slot, and the verifier cannot tell that an absent one left it alone.

An alternation places each alternative's dispatch as a guard and moves on to the next alternative if it fails.
If a layer reads the number of the matched alternative, each alternative writes its number to the matched-member slot of the stack plan.

## 4.3 Keep the register roles

The package doc of `codegen/codegen.go` describes the register conventions.
The [host ABI reference](host-abi-reference.md#6-keep-registers-intact-at-the-filter-boundary) lists the conventions as the host sees them; this section shows how the generator applies them.

| Register | Role in the main instructions |
|---|---|
| R0 | Start of scratch. Reloaded from ctx after a bpf_loop call. |
| R1 | End of scratch, the upper limit for bounds checks. Reloaded from ctx after a bpf_loop call. |
| R2 | Holds the result, 1 or 0, at the end. Along the way, it also holds predicate constants. |
| R3 | Work register. Used for field loads and comparisons. |
| R4 | `offsetBase`: the position where the current layer starts within scratch. |
| R5 | Work register. Acts as `matchedAltReg` when reading the number of an alternative in an alternation. |
| R6 to R9 | Neither read nor written. The main instructions call no bpf2bpf functions, and the only helper they call is `bpf_loop`. |
| R10 | Stack. Follows the layout in §4.4. |

A bpf_loop callback runs in its own frame, where the registers mean different things.

| Register | Role in a callback |
|---|---|
| R1 | The iteration number passed by bpf_loop. Becomes a work register after it is read. |
| R2 | Pointer to ctx, which points at `R10 - 208` in the main frame. |
| R3 | The cursor, read from `offset` in ctx. |
| R4 | The start of scratch, read from `scratchStart` in ctx. |
| R5 | The end of scratch, read from `scratchEnd` in ctx. |
| R0 | Work register; holds the callback's return value at the end. |
| R6, R7 | Sometimes used, but only inside the callback. The BPF calling convention preserves the caller's values. |

To read a slot of the main frame from a callback, `mainStackOffsetFromCb(slot)` converts it to an offset from R2.

## 4.4 Check the stack layout

kunai uses the stack from `KunaiStackTop` at -56 down to the bottom of the BPF stack at -512.
The host uses the area above that.
kunai touches the host's area only through the `ActionFetcher` instructions that the host passes and the slots that `SetSlotResolver` returns.
The offsets in the table below are relative to R10, and each slot occupies 8 bytes starting at its offset.

| offset | Constant | Content |
|---|---|---|
| -56 to -176 | `arithStackBase`, `maxArithDepth`, `arithStackSlot` | 16 slots that save the left-hand side of arithmetic. The slot for depth d is `-56 - 8*d`. |
| -208 | `bpfLoopCtxOffsetSlot`, `bpfLoopCtxBaseOffset` | `offset` of the bpf_loop ctx. R2 + 0 from a callback. |
| -200 | `bpfLoopCtxScratchStartSlot` | `scratchStart` of ctx. R2 + 8 from a callback. |
| -192 | `bpfLoopCtxScratchEndSlot` | `scratchEnd` of ctx. R2 + 16 from a callback. |
| -184 | `bpfLoopCtxLayerEntrySlot` | `layerEntry` of ctx, also called the layer-entry slot. R2 + 24 from a callback. |
| -216, -224 | `parserCounterSlotsBase`, `parserCounterMaxSlots` | Two ParserCounter slots. |
| -232 to -512 | `stackPlanTop`, `bpfStackBottom` | The stack plan, with 36 slots. |

`arithStackBase` in `codegen/where.go` describes how the arithmetic slots are used.
The 128-bit path uses the five slots 0 to 4 as `arith128ReservedSlots`, and `Bool == Bool` stores the value of its left-hand side starting at slot 15 and moving downward.
A parser machine stashes select keys in `stashKeySlots` in `parser_select.go`, at offsets -56, -64, and -72.
These offsets are also arithmetic slots 0 to 2, but the two uses do not overlap in time. The parser machines run inside the layer instructions, while arithmetic belongs to the where clause that `genCondition` emits after all layers.

The layer-entry slot holds the start of a layer whose length is known only at run time.
`emitStaticLayerTail` and a parser machine's entry code write R4, which holds the start of that layer, into the slot.
The next layer's dispatch reads the parent's start from the slot, then writes its own start.
To avoid overwriting the slot before it is read, `emitState` in `parser_state.go` writes it after the dispatch.

The stack plan packs slots downward from `stackPlanTop`; how many it packs depends on the expression.
`planStack` places six kinds of slot, in this order:

1. The entry slots of layers with `NeedsRuntimeOffset`. One per `LayerPos`; the alternatives of an alternation share that slot.
2. The dynamic aux slots of each layer. They hold the positions of options found by the walk or the number of elements pushed. The demand collected by `collectQueriedOptions` decides how many there are.
3. The matched-member slots of alternations whose matched alternative is read.
4. The option-validity slots of layers that `.options.valid` reads.
5. The write-back slots of layers of protocols that declare `@kunai_writeback`.
6. The recorded position slots of each layer: where the parser extracted the headers that the expression or the walk itself reads and no constant locates (`recordedNames`, `ParseStateMachine.PositionReads`). A header stack takes one for entry 0, or one per entry when the entries do not lie one entry size apart. `emitRecordedAuxInit` marks them absent before the walk, and `emitRecordAux` stores the cursor at each extract.

Only the slots that are needed take space, so the number of layers is not limited as such.
If the total exceeds 36 slots, `stackPlanner.take` returns `ErrNotImplemented`.

## 4.5 Write instructions that pass the verifier

The generator emits instructions in forms that let the verifier prove the ranges.
These patterns recur:

- Constants are embedded byte-reversed. LDX reads the packet's network-order bytes as little-endian, so if `byteSwap` reverses the constant's bytes beforehand, `==` and `!=` compare without a byte swap at run time. `tcp[dport==443]` becomes `JNE R3, 0xBB01`.
- Ordered comparisons first convert the value to a number with `asm.HostTo(asm.BE, ...)`, then compare.
- `foldOffsetIntoScalar` folds a negative offset into a non-negative scalar before adding it to a pointer, because the verifier refuses loads from a pointer advanced by a constant negative offset.
- `boundedScalarLoad` compares the scalar with `ScratchBufSize - size` before the pointer comparison. When scratch is a map value, the verifier does not narrow the scalar's upper bound from the pointer comparison.
- A dynamic index is compared with the stack capacity, `JGE R3, Capacity`, right after the load.
- An instruction that only carries a label is `Mov R3, R3`. For a label where paths join after a bpf_loop call, the helper clobbers R3, so the generator uses `Mov R0, R0`.
- The generator masks the cursor that a bpf_loop callback writes back to ctx. [§6.3](dsl-walk.md#63-mask-the-cursor-that-a-callback-writes-back) covers this.
- `assertCallbackComplexity` counts a callback's branches and stops compilation when they exceed `callbackBranchThreshold`.

</div>
