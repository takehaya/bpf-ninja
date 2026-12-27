package codegen

import (
	"fmt"
	"slices"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"

	"github.com/takehaya/bpf-ninja/pkg/kunai/ir"
	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab"
)

// returns 1 once the transition no longer points back at the state.
func (c *pmCtx) emitSelfLoop(state *vocab.ParseState, stateIdx int) (asm.Instructions, asm.Instructions, error) {
	maxIter := c.spec.ChainDepth()
	if maxIter > bpfLoopChainCap {
		return nil, nil, fmt.Errorf("%w: parser machine %s self-loop depth %d exceeds cap %d", ErrNotImplemented, c.spec.Name, maxIter, bpfLoopChainCap)
	}
	// The callback replays the state's extracts and transition only.
	if len(state.Counters) > 0 || len(state.Advances) > 0 {
		return nil, nil, fmt.Errorf("%w: parser-machine state %q of %s loops on itself with counter operations or pkt.advance, which the bpf_loop walk does not replay", ErrNotImplemented, state.Name, c.spec.Name)
	}
	// A lookahead past the packet takes the select's default arm (spec
	// D-033); the walk would reject the packet instead.
	if sel := state.Trans.Select; sel != nil {
		for _, k := range sel.Keys {
			if k.Kind == vocab.SelectKeyLookahead {
				return nil, nil, fmt.Errorf("%w: parser-machine state %q of %s loops on itself on a lookahead key, which the bpf_loop walk cannot read past the packet as the spec does", ErrNotImplemented, state.Name, c.spec.Name)
			}
		}
	}
	cbSym := c.selfLoopCbSym(stateIdx)
	callback, err := c.emitSelfLoopCallback(state, stateIdx, cbSym)
	if err != nil {
		return nil, nil, err
	}
	loopCall, err := emitLoopCall(int32(maxIter), cbSym, callback)
	if err != nil {
		return nil, nil, err
	}

	insns := asm.Instructions{
		asm.StoreMem(asm.R10, bpfLoopCtxOffsetSlot, offsetBase, asm.DWord),
		asm.StoreMem(asm.R10, bpfLoopCtxScratchStartSlot, asm.R0, asm.DWord),
		asm.StoreMem(asm.R10, bpfLoopCtxScratchEndSlot, asm.R1, asm.DWord),
	}
	insns = append(insns, loopCall...)
	insns = append(insns,
		asm.LoadMem(offsetBase, asm.R10, bpfLoopCtxOffsetSlot, asm.DWord),
		asm.LoadMem(asm.R0, asm.R10, bpfLoopCtxScratchStartSlot, asm.DWord),
		asm.LoadMem(asm.R1, asm.R10, bpfLoopCtxScratchEndSlot, asm.DWord),
		// Poisoned ctx.offset (-1) from rejectLabel or any overrun becomes > ScratchBufSize
		// unsigned; exhausting maxIter leaves a valid cursor <= ScratchBufSize (accept per D-026).
		asm.JGT.Imm(offsetBase, int32(ScratchBufSize), dslReject),
		asm.Ja.Label(c.doneLabel),
	)
	return insns, callback, nil
}

// canFallbackToBulkAdvance reports whether the multi-state-loop
// entry at stateIdx can be lowered as a single-shot bulk advance
// instead of a bpf_loop walk. All of these must hold:
//
//  1. The entry's select has a counter key (SelectKeyCounterIsZero),
//     alone or next to a lookahead key. Lookahead-only walks
//     (Mechanism 7, TCP options) need a kind dispatch on every
//     iteration and have no static bulk-skip equivalent.
//  2. The loop walks the declared region, counted in bytes
//     (ProtocolSpec.RegionByteCounter), or is an aux-stack walk.
//  3. Nothing depends on the outcome of the walk: the program reads no
//     `<layer>.options.valid`, no push count, and, when a fault is
//     skipped, no recorded position and no written-back byte.
//  4. If this entry is the loop whose region faults reject
//     (ProtocolSpec.FailsRegionFault), the walk is an aux-stack walk
//     (srv6 segments), whose re-anchor already rejects those faults.
//  5. No options of this layer are queried:
//     `len(c.queried.optionDemand(c.layer)) == 0` (push count slots do
//     not count: nothing records a position for them). Then no
//     per-option position is recorded, and the walk's only job is to
//     advance R4 past the trailer, which the bulk advance does without
//     a bpf_loop subprogram and its verifier exploration.
//
// This is the demand-driven path that keeps ipv4.p4 on Mechanism 8
// without exceeding the verifier's 1M-instruction limit on chains like
// `eth/ipv4/udp/gtp/...` where no ipv4 option is queried.
func (c *pmCtx) canFallbackToBulkAdvance(stateIdx int) bool {
	state := c.machine.States[stateIdx]
	sel := state.Trans.Select
	if sel == nil {
		return false
	}
	_, _, aux := c.spec.AuxWalkSegmentTail()
	if !selectsOnCounter(sel) || (!aux && !c.isByteRegion(stateIdx)) {
		return false
	}
	if _, ok := c.queried.validSlot(c.layer); ok {
		return false // `.options.valid` needs the walk's outcome
	}
	// A fault leaves the layer with no aux headers and no write-back (D-029).
	if c.skipsRegionFaultAt(stateIdx) && (len(c.queried.recorded[c.layer]) > 0 || writeBackOf(c.spec) != nil) {
		return false
	}
	// A region whose faults reject must be walked to see them, unless
	// the walk is an aux-stack walk (srv6 segments), whose re-anchor
	// already rejects the faults such a walk can have (a count over
	// capacity, a list past the packet end).
	if loop, ok := c.spec.FailsRegionFault(); ok && loop == stateIdx && !aux {
		return false
	}
	return len(c.queried.of(c.layer)) == 0 // no option, no push count
}

// selectsOnCounter reports whether one of sel's keys is `<counter>.is_zero()`.
func selectsOnCounter(sel *vocab.SelectOp) bool {
	return sel != nil && slices.ContainsFunc(sel.Keys, func(k vocab.SelectKey) bool { return k.Kind == vocab.SelectKeyCounterIsZero })
}

// isByteRegion reports whether the loop entered at stateIdx walks the
// declared region and a counter measures what is left of it in bytes: the
// region then ends that many bytes past the cursor the loop starts with,
// however the counter came to its value, and so does the layer.
func (c *pmCtx) isByteRegion(stateIdx int) bool {
	_, loop, ok := c.spec.RegionByteCounter()
	return ok && loop == stateIdx
}

// emitCounterDrivenBulkAdvance lowers a counter-driven multi-state
// loop entry as an advance over the whole region — no bpf_loop, no
// per-iter callback. R4 advances by the counter's value, the (queried-
// option-free) walk's only observable side effect. When that value is a
// plain expression over the primary header (vocab RegionLengthBytes) it is
// computed from the header's byte, else it is read from the counter's slot.
//
// Caller must have gated this through canFallbackToBulkAdvance so
// the entry is known counter-driven and the layer has no demand
// slots that would force a real walk.
func (c *pmCtx) emitCounterDrivenBulkAdvance(state *vocab.ParseState, stateIdx int) (asm.Instructions, asm.Instructions, error) {
	// Aux-stack walks (SRv6) drive R4 from the segment-count re-anchor
	// emitted after the machine, not from the (element-granular) counter
	// set. Skip the bulk advance here so R4 is not double-advanced;
	// emitAuxWalkTailReanchor at the done landing sets the final
	// next-header offset (region = (last_entry+1)*16; chaining past a
	// TLV-bearing SRH is unsupported per RFC 8754).
	c.r4IsRange = true
	if _, _, ok := c.spec.AuxWalkSegmentTail(); ok {
		return asm.Instructions{asm.Ja.Label(c.doneLabel)}, nil, nil
	}
	if skip := c.spec.RegionLengthBytes(); skip != nil {
		vt := variableTailSkipFromHeaderLength(skip)
		insns, err := emitVariableTrailInline(behindCursor(state.OffsetAtEntry), vt, dslReject)
		if err != nil {
			return nil, nil, err
		}
		return append(insns, asm.Ja.Label(c.doneLabel)), nil, nil
	}
	end, err := c.emitRegionEnd(offsetBase)
	if err != nil {
		return nil, nil, err
	}
	return append(end, asm.Ja.Label(c.doneLabel)), nil, nil
}

// emitRegionEnd leaves in dst (R3 or offsetBase) the offset at which the
// declared region ends, with the cursor at its start: the cursor plus the
// bytes its counter holds. A region that ends past the packet rejects. R5
// is clobbered.
func (c *pmCtx) emitRegionEnd(dst asm.Register) (asm.Instructions, error) {
	counter, _, _ := c.spec.RegionByteCounter()
	slot, err := c.counterSlot(counter)
	if err != nil {
		return nil, err
	}
	insns := asm.Instructions{
		asm.LoadMem(asm.R3, asm.R10, slot, asm.DWord),
		asm.JGT.Imm(asm.R3, ScratchBufSize, dslReject),
		asm.Add.Reg(asm.R3, offsetBase),
		asm.JGT.Imm(asm.R3, ScratchBufSize, dslReject),
		asm.Mov.Reg(asm.R5, asm.R0), asm.Add.Reg(asm.R5, asm.R3),
		asm.JGT.Reg(asm.R5, asm.R1, dslReject),
	}
	if dst != asm.R3 {
		insns = append(insns, asm.Mov.Reg(dst, asm.R3))
	}
	return insns, nil
}

// emitAuxWalkTailReanchor absolutely re-anchors R4 to the next-header
// position of an aux-stack walk layer (SRv6): layer_entry + primaryHS
// + region, where region = ((count_byte & LenMask) >> LenShift) * Scale
// + Base (= (last_entry+1)*16 for SRH, from the segment count). It runs
// once at the machine's done landing, after both the real walk (which
// left R4 at the end of the extracted segments) and the bulk-advance
// fallback (which left R4 at layer_entry + primaryHS). Both paths
// converge here, so a single absolute set lands R4 at the next header.
// Because the region is the segment count, R4 lands at the segment-list
// end; chaining past a TLV-bearing SRH is unsupported (TLV support is
// optional per RFC 8754).
//
// Register state at the done landing matches the inline main-stream
// ABI: R0 = scratch_start, R1 = scratch_end, R4 = offsetBase (about to
// be overwritten). R2 / R3 / R5 are free scratch.
func (c *pmCtx) emitAuxWalkTailReanchor() (asm.Instructions, error) {
	tail, primaryHS, ok := c.spec.AuxWalkSegmentTail()
	if !ok {
		return nil, nil
	}
	shift := log2PowerOfTwo(tail.Scale)
	if shift < 0 {
		return nil, fmt.Errorf("%w: aux-walk tail scale %d is not a power of two", ErrNotImplemented, tail.Scale)
	}
	// R3 = layer_entry; R5 = scalar addr of the length byte; R2 = the
	// loaded length byte → region.
	insns := asm.Instructions{
		asm.LoadMem(asm.R3, asm.R10, bpfLoopCtxLayerEntrySlot, asm.DWord),
	}
	insns = append(insns, foldOffsetIntoScalar(asm.R5, asm.R3, int32(tail.LenFieldByteOff), dslReject)...)
	insns = append(insns, boundedScalarLoad(asm.R2, asm.R0, asm.R5, asm.R1, asm.Byte, dslReject)...)
	// The count byte (SRH last_entry) is authoritative, also above the
	// stack's capacity: the stack keeps what fits and the region still
	// ends at count × element size (spec D-029, truncated stacks). It is
	// never masked, which would wrap an over-capacity value into the
	// middle of the list; the byte load bounds it to 255, and the checks
	// below keep the re-anchored offset inside the scratch window.
	if tail.LenShift > 0 {
		insns = append(insns, asm.RSh.Imm(asm.R2, int32(tail.LenShift)))
	}
	if shift > 0 {
		insns = append(insns, asm.LSh.Imm(asm.R2, int32(shift)))
	}
	if tail.Base != 0 {
		insns = append(insns, asm.Add.Imm(asm.R2, int32(tail.Base)))
	}
	// R4 = layer_entry + primaryHS + region.
	insns = append(insns,
		asm.Mov.Reg(offsetBase, asm.R3),
		asm.Add.Imm(offsetBase, int32(primaryHS)),
		asm.Add.Reg(offsetBase, asm.R2),
	)
	// Bound the re-anchored offset: pointer check against scratch_end
	// and scalar clamp against ScratchBufSize so subsequent layers'
	// loads keep a tight verifier range.
	insns = append(insns,
		asm.Mov.Reg(asm.R5, asm.R0),
		asm.Add.Reg(asm.R5, offsetBase),
		asm.JGT.Reg(asm.R5, asm.R1, dslReject),
		asm.JGT.Imm(offsetBase, int32(ScratchBufSize), dslReject),
	)
	c.r4IsRange = true
	return insns, nil
}

// Parser TLV regions include TCP's 40 single-byte options. Keep their
// iteration budget separate from encapsulation-chain depth.
const parserTLVLoopCap = 64

// emitMultiStateSelfLoop is the codegen path for indirect self-loops
// (TLV walks). The state body is a single-byte lookahead dispatch
// over sibling states; each sibling does one extract or advance,
// then transitions back to the entry. The callback inlines the
// dispatch + every sibling body, so each bpf_loop iteration is
// "read kind byte, do the matching sibling's work, return 0".
//
// MAX_DEPTH governs the bpf_loop iter cap. The state itself has no
// inline iter-0 — control enters via Ja from a parent state,
// invokes bpf_loop, then jumps to doneLabel.
func (c *pmCtx) emitMultiStateSelfLoop(state *vocab.ParseState, stateIdx int) (asm.Instructions, asm.Instructions, error) {
	// D-026: MAX_DEPTH counts back edges, so the walk dispatches
	// MAX_DEPTH + 1 times. emitSelfLoop gets the extra one from its
	// inline first iteration; this loop has none, so it runs it here.
	maxIter := c.spec.ChainDepth()
	maxIter++
	if maxIter > parserTLVLoopCap {
		return nil, nil, fmt.Errorf("%w: parser machine %s multi-state self-loop depth %d exceeds cap %d", ErrNotImplemented, c.spec.Name, maxIter, parserTLVLoopCap)
	}
	cbSym := c.selfLoopCbSym(stateIdx)
	callback, err := c.emitMultiStateCallback(state, stateIdx, cbSym)
	if err != nil {
		return nil, nil, err
	}
	loopCall, err := emitLoopCall(int32(maxIter), cbSym, callback)
	if err != nil {
		return nil, nil, err
	}

	// A walk that fails inside a declared option region (D-029) leaves
	// the layer with no options: the callback's reject lands on
	// walkFail, which resets the option slots and advances past the
	// declared region like the bulk advance does when nothing is
	// queried. Without a declared region the failure rejects.
	//
	// The region's end is known before the walk (isByteRegion). It is kept
	// in the counter's own slot when the walk needs only the end
	// (cursorCounter), else in a select-key stash slot, which the main
	// frame does not use while the loop runs.
	regionCounter := c.cursorCounter(state)
	endSlot := stashKeySlots[len(stashKeySlots)-1]
	if regionCounter != "" {
		if endSlot, err = c.counterSlot(regionCounter); err != nil {
			return nil, nil, err
		}
	}
	walkFail := dslReject
	var malformed asm.Instructions
	if c.skipsRegionFaultAt(stateIdx) {
		walkFail = fmt.Sprintf("%s_malformed_%d", c.labelNS, stateIdx)
		reset, err := c.emitDynamicAuxSentinelInit()
		if err != nil {
			return nil, nil, err
		}
		recReset, err := c.emitRecordedAuxInit()
		if err != nil {
			return nil, nil, err
		}
		var bulk asm.Instructions
		if c.spec.RegionLengthBytes() != nil && regionCounter != "" {
			if bulk, _, err = c.emitCounterDrivenBulkAdvance(state, stateIdx); err != nil {
				return nil, nil, err
			}
			// The loop left R4 at the reject marker; the bulk advance reads
			// the declared length relative to the walk's entry, so put R4
			// back there (layer entry + the bytes before the walk). R0/R1
			// were reloaded after the loop.
			malformed = asm.Instructions{
				asm.LoadMem(offsetBase, asm.R10, bpfLoopCtxLayerEntrySlot, asm.DWord).WithSymbol(walkFail),
				asm.JGT.Imm(offsetBase, ScratchBufSize, dslReject),
				asm.Add.Imm(offsetBase, int32(state.OffsetAtEntry)),
				asm.JGT.Imm(offsetBase, ScratchBufSize, dslReject),
			}
		} else {
			malformed = asm.Instructions{asm.LoadMem(offsetBase, asm.R10, endSlot, asm.DWord).WithSymbol(walkFail)}
			bulk = asm.Instructions{asm.Ja.Label(c.doneLabel)}
		}
		malformed = append(malformed, reset...)
		malformed = append(malformed, recReset...)
		malformed = append(malformed, c.emitValidFlag(0)...)
		if wb := writeBackOf(c.spec); wb != nil {
			slot, _ := c.queried.writeBackSlot(c.layer)
			malformed = append(malformed, emitFieldLoad(slotAnchor(bpfLoopCtxLayerEntrySlot), wb.ParentByteOff, asm.Byte)...)
			malformed = append(malformed, asm.StoreMem(asm.R10, slot, asm.R3, asm.DWord))
		}
		malformed = append(malformed, bulk...)
	}

	var insns asm.Instructions
	if c.isByteRegion(stateIdx) {
		end, err := c.emitRegionEnd(asm.R3)
		if err != nil {
			return nil, nil, err
		}
		insns = append(end, asm.StoreMem(asm.R10, endSlot, asm.R3, asm.DWord))
	}
	insns = append(insns,
		asm.StoreMem(asm.R10, bpfLoopCtxOffsetSlot, offsetBase, asm.DWord),
		asm.StoreMem(asm.R10, bpfLoopCtxScratchStartSlot, asm.R0, asm.DWord),
		asm.StoreMem(asm.R10, bpfLoopCtxScratchEndSlot, asm.R1, asm.DWord),
	)
	insns = append(insns, loopCall...)
	insns = append(insns,
		asm.LoadMem(offsetBase, asm.R10, bpfLoopCtxOffsetSlot, asm.DWord),
		asm.LoadMem(asm.R0, asm.R10, bpfLoopCtxScratchStartSlot, asm.DWord),
		asm.LoadMem(asm.R1, asm.R10, bpfLoopCtxScratchEndSlot, asm.DWord),
		asm.JGT.Imm(offsetBase, ScratchBufSize, walkFail),
	)
	if c.isByteRegion(stateIdx) {
		// The layer ends no earlier than its region, also when an arm or
		// MAX_DEPTH ends the walk before the counter does.
		insns = append(insns, asm.LoadMem(offsetBase, asm.R10, endSlot, asm.DWord))
	}
	insns = append(insns, asm.Ja.Label(c.doneLabel))
	insns = append(insns, malformed...)
	return insns, callback, nil
}

// emitValidFlag stores v into the layer's option-validity slot, when a
// `.options.valid` atom reads it. R3 is scratch.
func (c *pmCtx) emitValidFlag(v int32) asm.Instructions {
	slot, ok := c.queried.validSlot(c.layer)
	if !ok {
		return nil
	}
	return asm.Instructions{asm.Mov.Imm(asm.R3, v), asm.StoreMem(asm.R10, slot, asm.R3, asm.DWord)}
}

// skipsRegionFaultAt reports whether the walk entered at stateIdx is the
// protocol's declared region and a fault inside it is skipped
// (vocab.SkipsRegionFault, spec D-029) rather than rejected.
func (c *pmCtx) skipsRegionFaultAt(stateIdx int) bool {
	loop, ok := c.spec.SkipsRegionFault()
	return ok && loop == stateIdx
}

// isLengthByteOptionLoop identifies TLV walks eligible for the shared
// multi-option accumulator, with or without a region counter.
func (c *pmCtx) isLengthByteOptionLoop(stateIdx int) bool {
	sel := c.machine.States[stateIdx].Trans.Select
	if sel == nil {
		return false
	}
	return lengthByteOptionLoop(c.machine.States, sel)
}

// emitAccPrelude is the accumulator path's per-iteration callback body:
// for each atom it reloads the stashed kind byte, and when it matches the
// option's kind, reads the option field at the live cursor, compares to
// the constant, and on equality ORs the atom's bit into the single
// accumulator slot. One recorded slot (the bitmask) survives the loop, so
// the walk converges where N position slots would not. Callback ABI:
// R3=cursor, R4=scratchStart, R5=scratchEnd, R2=ctx, R0/R1 scratch.
func (c *pmCtx) emitAccPrelude(sel *vocab.SelectOp, atoms []accAtom, breakLabel string) (asm.Instructions, error) {
	slot, err := c.accPlan.accSlot(c.queried)
	if err != nil {
		return nil, err
	}
	shape, err := c.lookaheadKindShape(sel)
	if err != nil {
		return nil, err
	}
	// Load + normalise the kind byte at the cursor once per iteration and
	// stash it; reloading per atom is a branch-free LoadMem instead of a
	// fresh bounded packet read (two JGT branches each), keeping the
	// callback's branch count down. The stash slot is the select-key
	// stash, reused before the dispatch cascade starts, and
	// the prelude runs before the dispatch cascade, so it never collides.
	kindSlot := stashKeySlots[0]
	insns := boundedScalarLoad(asm.R0, asm.R4, asm.R3, asm.R5, shape.loadSize, breakLabel)
	insns = append(insns, shape.normalize(asm.R0)...)
	insns = append(insns, asm.StoreMem(asm.R10, kindSlot, asm.R0, asm.DWord))

	for _, atom := range atoms {
		size, err := asmSizeFor(atom.width)
		if err != nil {
			return nil, err
		}
		skip := fmt.Sprintf("%s_acc_skip_%d", c.labelNS, c.selectCounter())
		// Skip this atom unless the stashed kind matches its option kind.
		// A matching option clears the atom's bit before the compare: when
		// the option occurs more than once the last occurrence decides, as
		// it does for the position slot (the spec reads the latest view).
		insns = append(insns, asm.LoadMem(asm.R0, asm.R10, kindSlot, asm.DWord))
		insns = append(insns, emitKindMatch(asm.R0, atom.layout.Kinds, skip)...)
		insns = append(insns,
			asm.LoadMem(asm.R0, asm.R2, mainStackOffsetFromCb(slot), asm.DWord),
			asm.And.Imm(asm.R0, int32(^(uint32(1) << uint(atom.bit)))),
			asm.StoreMem(asm.R2, mainStackOffsetFromCb(slot), asm.R0, asm.DWord),
		)
		// Read the option field at cursor + fieldByteOff (width bytes).
		insns = append(insns, foldOffsetIntoScalar(asm.R1, asm.R3, int32(atom.fieldByteOff), breakLabel)...)
		insns = append(insns, boundedScalarLoad(asm.R0, asm.R4, asm.R1, asm.R5, size, breakLabel)...)
		// On-wire fields are big-endian; bring multi-byte values to host
		// integer order so the JNE against the natural constant matches.
		if atom.width > 1 {
			insns = append(insns, asm.HostTo(asm.BE, asm.R0, size))
		}
		// Compare against the constant. JNE.Imm sign-extends its 32-bit
		// immediate, so a 4-byte value with the high bit set goes through
		// a register (R1 is free again after the field load).
		if atom.cmpVal > 0x7FFFFFFF {
			insns = append(insns,
				asm.LoadImm(asm.R1, int64(atom.cmpVal), asm.DWord),
				asm.JNE.Reg(asm.R0, asm.R1, skip),
			)
		} else {
			insns = append(insns, asm.JNE.Imm(asm.R0, int32(atom.cmpVal), skip))
		}
		// On a value match, OR the atom's bit into the accumulator slot
		// (reached via R2 = ctx pointer + main-frame offset).
		insns = append(insns,
			asm.LoadMem(asm.R0, asm.R2, mainStackOffsetFromCb(slot), asm.DWord),
			asm.Or.Imm(asm.R0, int32(uint64(1)<<uint(atom.bit))),
			asm.StoreMem(asm.R2, mainStackOffsetFromCb(slot), asm.R0, asm.DWord),
			landingNoop(skip),
		)
	}
	// Canonicalize the accumulator once per iteration: XOR it twice with a
	// u64 scratch salt (a runtime identity, x^s^s == x) so its precise
	// bit history collapses to a conservative envelope at the loop head.
	// Together with the cursor forget this makes the combined callback
	// converge regardless of how many option bits it sets, so one bpf_loop
	// carries every queried option in a single TLV re-scan. The salt is a
	// u64 (must leave every result bit unknown) loaded from scratch[0]
	// (bounds-checked); the acc lives in the main frame, reached via R2.
	insns = append(insns,
		asm.Mov.Reg(asm.R1, asm.R4),
		asm.Add.Imm(asm.R1, 8),
		asm.JGT.Reg(asm.R1, asm.R5, breakLabel),
		asm.LoadMem(asm.R0, asm.R4, 0, asm.DWord),
		asm.LoadMem(asm.R1, asm.R2, mainStackOffsetFromCb(slot), asm.DWord),
		asm.Xor.Reg(asm.R1, asm.R0),
		asm.Xor.Reg(asm.R1, asm.R0),
		asm.StoreMem(asm.R2, mainStackOffsetFromCb(slot), asm.R1, asm.DWord),
	)
	return insns, nil
}

// emitDynamicAuxSentinelInit zero-inits each queried-option slot to
// dynamicAuxSentinel before the parser machine runs. The TLV-walk
// callback overwrites the slot only when it actually extracts the
// matching kind; where-time access compares the slot value against
// the sentinel to detect "option not present in this packet". Empty
// when no where / capture clause queries this layer's options.
func (c *pmCtx) emitDynamicAuxSentinelInit() (asm.Instructions, error) {
	// Option slots start at the absent sentinel; stack count slots at 0.
	var options, counts []int
	for i, layout := range c.queried.of(c.layer) {
		if isStackCountLayout(c.layer, layout) {
			counts = append(counts, i)
		} else {
			options = append(options, i)
		}
	}
	zero, err := emitFillStackSlots(0, len(counts), func(i int) (int16, error) {
		return c.queried.slotForLayer(c.layer, counts[i]+1)
	})
	if err != nil {
		return nil, err
	}
	if atoms := c.accPlan.atomsFor(c.layer); atoms != nil {
		// Accumulator path: a single slot holds the result bitmask, ORed
		// into over the walk, so it must start at 0 (not the option-absent
		// sentinel -1, whose bits would falsely satisfy the mask check).
		// Zero the single accumulator slot. This runs inline in the entry
		// state where R0 is the scratch-start pointer, so use R3 as the
		// scratch register (the same one emitFillStackSlots uses); a Mov
		// into R0 here would clobber scratchStart and break later loads.
		slot, err := c.accPlan.accSlot(c.queried)
		if err != nil {
			return nil, err
		}
		return append(asm.Instructions{
			asm.Mov.Imm(asm.R3, 0),
			asm.StoreMem(asm.R10, slot, asm.R3, asm.DWord),
		}, zero...), nil
	}
	insns, err := emitFillStackSlots(dynamicAuxSentinel, len(options), func(i int) (int16, error) {
		return c.queried.slotForLayer(c.layer, options[i]+1)
	})
	if err != nil {
		return nil, err
	}
	return append(insns, zero...), nil
}

// emitStackPushCount bumps the push count slot of an `extract(stack.next)`
// when a where / capture clause or a bracket predicate demanded it. `load` reads the slot into
// `reg` and `store` writes it back: the inline body addresses the slot
// from R10, the self-loop callback through the ctx pointer R2.
func (c *pmCtx) emitStackPushCount(ex vocab.ExtractOp, reg asm.Register, load func(int16) asm.Instruction, store func(int16) asm.Instruction) asm.Instructions {
	if !ex.IsStackPush {
		return nil
	}
	slot, ok := c.queried.stackCountSlot(c.layer, ex.OutParam)
	if !ok {
		return nil
	}
	return asm.Instructions{load(slot), asm.Add.Imm(reg, 1), store(slot)}
}

// emitFillStackSlots writes initImm into n stack slots resolved by
// the supplied indexer. Used by sentinel-init paths (dynamic aux
// slots, parser counter slots) where the same Mov+Store cascade
// keeps the per-machine setup tight. Returns nil instructions when
// n == 0 so callers can splat the result unconditionally.
func emitFillStackSlots(initImm int32, n int, resolve func(int) (int16, error)) (asm.Instructions, error) {
	if n == 0 {
		return nil, nil
	}
	insns := asm.Instructions{asm.Mov.Imm(asm.R3, initImm)}
	for i := range n {
		slot, err := resolve(i)
		if err != nil {
			return nil, err
		}
		insns = append(insns, asm.StoreMem(asm.R10, slot, asm.R3, asm.DWord))
	}
	return insns, nil
}

// emitDynamicAuxSlotPrelude emits the per-iter "load kind byte → for
// each queried option, JNE-skip past a single StoreMem of R3 into the
// option's main-frame slot" sequence. Lives before the dispatch
// cascade, runs once per iter, and writes only the slots the
// program's where / capture clauses actually read (see
// collectQueriedOptions). When no queried options reference this
// layer the prelude is empty.
//
// The store reaches main's stack via R2 (= ctx pointer) plus a
// constant offset — callback R10 points at a separate frame. R1 is
// the kind-byte scratch (R0 was clobbered by the bound check above).
//
// The kind byte is loaded through boundedScalarLoad rather than a
// bare `R1 = R4+R3; *(u8*)(R1)`. On PTR_TO_MAP_VALUE the preceding
// `R0 = R4+R3+1; JGT R0, R5, break` would suffice, but on
// PTR_TO_PACKET (native XDP) the verifier does not carry that bound
// across to a freshly built pointer in another register, so it
// rejects the load as out of packet range. boundedScalarLoad re-runs
// the end-pointer check on the load register itself, which both hosts
// accept; the extra check is redundant on the map-value path.
func (c *pmCtx) emitDynamicAuxSlotPrelude(sel *vocab.SelectOp, breakLabel string) (asm.Instructions, error) {
	// Accumulator path: when an accPlan targets this layer, collect a
	// result bit per option into a single slot instead of recording N
	// option positions into N slots (the shape the verifier rejects for
	// >=2 options). See acc.go and emitAccPrelude.
	if atoms := c.accPlan.atomsFor(c.layer); atoms != nil {
		return c.emitAccPrelude(sel, atoms, breakLabel)
	}
	demand := c.queried.of(c.layer)
	if len(c.queried.optionDemand(c.layer)) == 0 {
		return nil, nil
	}
	// R1 = the dispatch kind at scratchStart(R4) + cursor(R3); R3/R4/R5
	// survive. Read it exactly as the dispatch does so the per-option
	// JNE below compares against the same normalized value — a wide
	// (e.g. 24-bit Geneve class+type) key needs a multi-byte load and
	// byte-swap, not a single-byte LDX.
	shape, err := c.lookaheadKindShape(sel)
	if err != nil {
		return nil, err
	}
	insns := boundedScalarLoad(asm.R1, asm.R4, asm.R3, asm.R5, shape.loadSize, breakLabel)
	insns = append(insns, shape.normalize(asm.R1)...)
	for idx, layout := range demand {
		if isStackCountLayout(c.layer, layout) {
			continue // counted at the push, not dispatched on a kind byte
		}
		slot, err := c.queried.slotForLayer(c.layer, idx+1)
		if err != nil {
			return nil, err
		}
		skip := fmt.Sprintf("%s_pre_skip_%d", c.labelNS, c.selectCounter())
		insns = append(insns, emitKindMatch(asm.R1, layout.Kinds, skip)...)
		insns = append(insns,
			asm.StoreMem(asm.R2, mainStackOffsetFromCb(slot), asm.R3, asm.DWord),
			landingNoop(skip),
		)
	}
	return insns, nil
}

// emitKindMatch jumps to skip unless reg holds one of an option's kinds.
func emitKindMatch(reg asm.Register, kinds []uint64, skip string) asm.Instructions {
	last := len(kinds) - 1
	if last == 0 {
		return asm.Instructions{asm.JNE.Imm(reg, int32(kinds[0]), skip)}
	}
	var insns asm.Instructions
	hit := skip + "_hit"
	for _, k := range kinds[:last] {
		insns = append(insns, asm.JEq.Imm(reg, int32(k), hit))
	}
	return append(insns, asm.JNE.Imm(reg, int32(kinds[last]), skip), landingNoop(hit))
}

// emitMultiStateCallback emits the bpf_loop callback for an indirect
// self-loop. Each iteration reads the lookahead byte, then runs
// either an inlined sibling body (extract or advance + return 0) or
// breaks (accept / reject / EOL → return 1).
func (c *pmCtx) emitMultiStateCallback(entry *vocab.ParseState, entryIdx int, cbSym string) (asm.Instructions, error) {
	previousCounter := c.regionCounter
	c.regionCounter = c.cursorCounter(entry)
	defer func() { c.regionCounter = previousCounter }()

	// Labels derive from cbSym (== selfLoopCbSym(entryIdx)), matching
	// selfLoopBreak.
	breakLabel := cbSym + "_break"
	continueLabel := cbSym + "_continue"
	rejectLabel := cbSym + "_reject"

	first := asm.LoadMem(asm.R3, asm.R2, bpfLoopCbCtxOffsetField, asm.DWord).WithSymbol(cbSym)
	first = btf.WithFuncMetadata(first, chainCallbackFunc(cbSym))

	insns := asm.Instructions{
		first,
		asm.LoadMem(asm.R4, asm.R2, bpfLoopCbCtxScratchStartField, asm.DWord),
		asm.LoadMem(asm.R5, asm.R2, bpfLoopCbCtxScratchEndField, asm.DWord),
		// R3 came from a stack spill, so the verifier re-enters this
		// callback with R3 marked as an unbounded scalar. Pin its
		// upper bound against ScratchBufSize before any pkt-pointer
		// arithmetic; a cursor equal to ScratchBufSize may finish a region.
		// On the surviving path R3 ∈ [0, ScratchBufSize],
		// which lets the subsequent `pkt + R3` adds verify.
		asm.JGT.Imm(asm.R3, int32(ScratchBufSize), rejectLabel),
	}
	regionEnd, err := c.emitCallbackRegionEnd(entry, breakLabel, rejectLabel)
	if err != nil {
		return nil, err
	}
	insns = append(insns, regionEnd...)

	// Accumulator-walk convergence: the cursor is a data-dependent
	// accumulator whose tracked range's smin creeps up each iteration, so
	// bpf_loop's RANGE_WITHIN pruning never fires and the verifier
	// re-explores the callback per distinct cursor state, eventually blowing
	// the 1M budget. XOR the cursor twice with an unconstrained scratch byte
	// (a runtime identity: x^s^s == x) to wipe the verifier's range history
	// while preserving the value, so every iteration re-enters with the same
	// [0,511] tnum and the loop prunes. The salt is read from scratch[0]
	// (bounds-checked) and is never branched on. This rests on tnum xor
	// semantics (the verifier does not cancel the double xor). Paired with
	// the accumulator forget in emitAccPrelude, it lets one combined loop
	// carry every queried option. Proven immutable
	// byte-region callbacks use it as well: their cursor/end comparison
	// otherwise makes every iteration precise on Linux 6.6 and 6.15.
	// Counter-only (Geneve) callbacks do not need it.
	if c.accPlan.atomsFor(c.layer) != nil || c.regionCounter != "" {
		insns = append(insns,
			asm.Mov.Reg(asm.R0, asm.R4),
			asm.Add.Imm(asm.R0, 1),
			asm.JGT.Reg(asm.R0, asm.R5, rejectLabel),
			asm.LoadMem(asm.R0, asm.R4, 0, asm.Byte),
			asm.Xor.Reg(asm.R3, asm.R0),
			asm.Xor.Reg(asm.R3, asm.R0),
			asm.JGT.Imm(asm.R3, int32(ScratchBufSize)-1, rejectLabel),
		)
	}
	// Per-case dispatch over the lookahead<bit<N>>() key. Use the
	// existing emitSelectGeneric machinery with a callback-flavoured
	// selectAddr that materialises the bytes at R4+R3.
	addr := callbackSelectAddr("tlvcb", rejectLabel)
	// Bound-check the peek (the widest lookahead key's load) before any
	// case body runs. The per-case bounded load re-checks, but this
	// coarse guard keeps the cascade off a short tail.
	if !hasCounterAndKindKeys(entry.Trans.Select) {
		peekBytes := selectPeekBytes(entry.Trans.Select)
		insns = append(insns,
			asm.Mov.Reg(asm.R0, asm.R4),
			asm.Add.Reg(asm.R0, asm.R3),
			asm.Add.Imm(asm.R0, int32(peekBytes)),
			asm.JGT.Reg(asm.R0, asm.R5, rejectLabel),
		)
	}

	// Slot-store prelude must run BEFORE the dispatch cascade, not
	// inside the case bodies — the per-iter slot value has to be a
	// function of the kind byte alone so the verifier doesn't track
	// "which case ran × which slot was written" across iters. See
	// docs/ja/dsl-walk.md §6.5 Mechanism 7.
	prelude, err := c.emitDynamicAuxSlotPrelude(entry.Trans.Select, rejectLabel)
	if err != nil {
		return nil, err
	}
	insns = append(insns, prelude...)
	dispatch, err := c.emitMultiStateDispatch(entry, entryIdx, addr, breakLabel, continueLabel)
	if err != nil {
		return nil, err
	}
	insns = append(insns, dispatch...)

	if referencesLabel(insns, continueLabel) { // not when every arm ends the walk
		insns = append(insns, asm.Mov.Imm(asm.R0, 0).WithSymbol(continueLabel), asm.Return())
	}
	insns = append(insns,
		asm.Mov.Imm(asm.R0, -1).WithSymbol(rejectLabel),
		asm.StoreMem(asm.R2, bpfLoopCbCtxOffsetField, asm.R0, asm.DWord),
		asm.Mov.Imm(asm.R0, 1).WithSymbol(breakLabel), asm.Return(),
	)
	if hasCounterAndKindKeys(entry.Trans.Select) {
		insns = boundRegionChecksByPacketEnd(insns)
	}

	// The branch-count tripwire guards against scalar-ID inflation across
	// MAX_DEPTH iterations (see callback_lint.go). The accumulator callback
	// is exempt: its per-iteration cursor AND accumulator forgets make the
	// bpf_loop converge after ~one iteration, so the "branches × MAX_DEPTH"
	// multiplier the guard worries about does not apply. Its load is proven
	// directly on the kernel matrix (tcp_accumulator_load_test.go,
	// TestBpfTCPAccumulator{XDP,TC}).
	if c.accPlan.atomsFor(c.layer) == nil {
		if err := assertCallbackComplexity(insns, cbSym); err != nil {
			return nil, err
		}
	}
	return insns, nil
}

// emitCallbackRegionEnd narrows R5, the end of the bytes the callback may
// read, to the end of the region a counter declares: the entry's region
// counter (the region ends at an absolute cursor; a cursor already there
// breaks), or the remaining-bytes counter of a (counter, kind) select
// (the region ends that many bytes past the cursor). Zero left takes the
// terminal counter-true target of such a select, whatever its counter
// counts. It emits nothing for an entry with neither.
func (c *pmCtx) emitCallbackRegionEnd(entry *vocab.ParseState, breakLabel, rejectLabel string) (asm.Instructions, error) {
	if c.regionCounter != "" {
		slot, err := c.counterSlot(c.regionCounter)
		if err != nil {
			return nil, err
		}
		return asm.Instructions{
			asm.LoadMem(asm.R1, asm.R2, mainStackOffsetFromCb(slot), asm.DWord),
			asm.JGT.Imm(asm.R1, ScratchBufSize, rejectLabel),
			asm.JGT.Reg(asm.R3, asm.R1, rejectLabel),
			asm.JEq.Reg(asm.R3, asm.R1, breakLabel),
			asm.Add.Reg(asm.R1, asm.R4),
			asm.Mov.Reg(asm.R5, asm.R1),
		}, nil
	}
	if !hasCounterAndKindKeys(entry.Trans.Select) {
		return nil, nil
	}
	zeroLabel := breakLabel
	switch counterTrueTargetFor2Key(entry.Trans.Select) {
	case vocab.StateAccept:
	case vocab.StateReject:
		zeroLabel = rejectLabel
	default:
		return nil, fmt.Errorf("%w: counter/kind loop requires a terminal zero-counter target", ErrNotImplemented)
	}
	slot, err := c.counterSlot(entry.Trans.Select.Keys[0].Counter)
	if err != nil {
		return nil, err
	}
	insns := asm.Instructions{
		asm.LoadMem(asm.R1, asm.R2, mainStackOffsetFromCb(slot), asm.DWord),
		asm.JEq.Imm(asm.R1, 0, zeroLabel),
	}
	if !c.isByteRegion(slices.Index(c.machine.States, entry)) {
		return insns, nil
	}
	return append(insns,
		asm.JGT.Imm(asm.R1, ScratchBufSize, rejectLabel),
		asm.Add.Reg(asm.R1, asm.R3),
		asm.JGT.Imm(asm.R1, ScratchBufSize, rejectLabel),
		asm.Add.Reg(asm.R1, asm.R4),
		asm.JGT.Reg(asm.R1, asm.R5, rejectLabel),
		asm.Mov.Reg(asm.R5, asm.R1),
	), nil
}

// boundRegionChecksByPacketEnd returns the callback's instructions with
// every `JGT x, R5` region check followed by the same check against the
// packet end, kept in R6 from the load of the scratch end.
func boundRegionChecksByPacketEnd(insns asm.Instructions) asm.Instructions {
	// R5 bounds the declared region; native packet loads also require
	// a direct comparison with data_end. R6 is local to the callback:
	// the BPF call ABI preserves the caller's R6 across the invocation.
	bounded := make(asm.Instructions, 0, len(insns)*2)
	for _, ins := range insns {
		bounded = append(bounded, ins)
		if ins.OpCode == asm.LoadMemOp(asm.DWord) && ins.Dst == asm.R5 && ins.Src == asm.R2 && ins.Offset == bpfLoopCbCtxScratchEndField {
			bounded = append(bounded, asm.Mov.Reg(asm.R6, asm.R5))
		}
		if ins.OpCode == asm.JGT.Reg(asm.R0, asm.R5, "").OpCode && ins.Src == asm.R5 {
			bounded = append(bounded, asm.JGT.Reg(ins.Dst, asm.R6, ins.Reference()))
		}
	}
	return bounded
}

// emitMultiStateDispatch builds the per-case cascade for the entry's
// transition select. Each case either inlines its sibling's body
// (followed by Ja continueLabel) or jumps to breakLabel for
// accept / reject targets. Three legal entry shapes (validated by
// vocab.IsMultiStateLoopEntry): counter-only, lookahead-only, or
// the 2-key (counter, lookahead) tuple — each routes here through
// the matching helper.
func (c *pmCtx) emitMultiStateDispatch(entry *vocab.ParseState, entryIdx int, addr selectAddr, breakLabel, continueLabel string) (asm.Instructions, error) {
	sel := entry.Trans.Select
	if hasCounterAndKindKeys(sel) {
		return c.emitMultiStateCounterKindDispatch(entry, entryIdx, addr, breakLabel, continueLabel)
	}
	if sel.IsCounterIsZero() {
		return c.emitMultiStateCounterDispatch(entry, entryIdx, breakLabel, continueLabel)
	}
	// Single key, single byte (validated by vocab.IsMultiStateLoopEntry).
	shape, err := c.resolveSelectKey(sel.Keys[0], nil)
	if err != nil {
		return nil, err
	}
	defaultElidable := c.defaultIsLengthByteAdvance(sel.Default)
	var insns asm.Instructions
	for _, kase := range sel.Cases {
		mv := kase.Values[0]
		if !mv.IsWildcard && defaultElidable && c.caseRedundantWithDefault(kase.Target) {
			continue
		}
		caseSkip := fmt.Sprintf("%s_%s_%d_skip", c.labelNS, addr.labelTag, c.selectCounter())
		if !mv.IsWildcard {
			insns = append(insns, emitKeyCompare(addr, shape, 0, mv.Value, caseSkip)...)
		}
		body, err := c.emitMultiStateCaseBody(kase.Target, entryIdx, breakLabel, continueLabel)
		if err != nil {
			return nil, err
		}
		insns = append(insns, body...)
		if !mv.IsWildcard {
			insns = append(insns, landingNoop(caseSkip))
		} else {
			return insns, nil
		}
	}
	body, err := c.emitMultiStateCaseBody(sel.Default, entryIdx, breakLabel, continueLabel)
	if err != nil {
		return nil, err
	}
	insns = append(insns, body...)
	return insns, nil
}

// buildQueriedAuxNames materialises the OutParam-name set for the
// layer's queried options once per pmCtx, to avoid rebuilding it
// on every dispatch site. nil when no options are queried.
func buildQueriedAuxNames(qo queriedOptions, layer *ir.LayerInstance) map[string]bool {
	if layer == nil {
		return nil
	}
	layouts := qo.of(layer)
	if len(layouts) == 0 {
		return nil
	}
	names := make(map[string]bool, len(layouts))
	for _, l := range layouts {
		if l != nil {
			names[l.OutParam] = true
		}
	}
	return names
}

// defaultIsLengthByteAdvance reports whether the dispatch's default
// target is a parse_unknown_opt-equivalent sibling: zero extracts +
// exactly one lookahead-driven advance. When true, cases satisfying
// caseRedundantWithDefault may be elided; when false, every case
// must emit explicitly. Hoisted out of the per-case loop so the
// scan runs once per dispatch instead of once per case.
func (c *pmCtx) defaultIsLengthByteAdvance(defaultIdx int) bool {
	if defaultIdx == vocab.StateAccept || defaultIdx == vocab.StateReject {
		return false
	}
	if c.machine == nil {
		return false
	}
	def := c.machine.States[defaultIdx]
	if def == nil {
		return false
	}
	// Inline the parse_unknown_opt-equivalent shape: zero extracts,
	// exactly one lookahead-driven advance. Same predicate as
	// vocab/parser_machine.go's isAdvanceOnlySibling — duplicated
	// here so the elision contract doesn't require a cross-package
	// vocab export. Vocab-internal callers (ownerCandidate /
	// dispatchedAuxKinds) keep using the lowercase predicate.
	return len(def.Extracts) == 0 && len(def.Advances) == 1 && def.Advances[0].Kind == vocab.AdvanceOpLookahead
}

// caseRedundantWithDefault reports whether a TLV-walk dispatch case
// is structurally equivalent to falling through to the cascade's
// default target — i.e. its only effect is extracting an aux that
// no consumer reads, and the default's length-byte advance consumes
// the option equivalently. Caller must have already checked the
// default via defaultIsLengthByteAdvance.
//
// Conditions (all must hold):
//   - Target is a sibling state (not accept/reject).
//   - Target has no manual advance and at most one literal counter decrement
//     equal to its extraction size.
//   - Target has at least one ExtractOp; no extract is a stack push;
//     no extracted aux is in c.queriedAuxes, has a recorded position, or
//     has a variable tail or a write-back.
//
// Exclusions: EOL (target == StateAccept), NOP (literal advance),
// queried kinds, and parse_unknown_opt-equivalent siblings (no
// extract — would lose the dispatched-but-not-extracted shape that
// owner-bound stacks rely on; pinned by
// vocab/owner_bound_invariant_test.go) all fail at least one rule
// and stay emitted. Orthogonal to canFallbackToBulkAdvance, which
// elides the entire bpf_loop subprogram when no aux is queried.
//
// Motivation: on kernel 6.12 the full per-iteration cascade of
// tcp.p4's option dispatch pushed `eth/(ipv4|ipv6)/tcp where
// tcp.options.MSS.value == 1460` past the 1M-insn verifier limit.
func (c *pmCtx) caseRedundantWithDefault(targetIdx int) bool {
	if targetIdx == vocab.StateAccept || targetIdx == vocab.StateReject {
		return false
	}
	if c.machine == nil {
		return false
	}
	target := c.machine.States[targetIdx]
	if target == nil {
		return false
	}
	if len(target.Advances) > 0 || target.Trans.Kind != vocab.TransDirect {
		return false
	}
	if len(target.Extracts) == 0 {
		return false
	}
	if len(target.Counters) > 0 {
		if len(target.Counters) != 1 || target.Counters[0].Kind != vocab.CounterOpDecrement || target.Counters[0].LiteralBytes == 0 {
			return false
		}
		total := 0
		for _, ex := range target.Extracts {
			total += ex.HeaderSize / 8
		}
		if target.Counters[0].LiteralBytes != total {
			return false
		}
	}
	for _, ex := range target.Extracts {
		if ex.IsStackPush {
			return false
		}
		if c.queriedAuxes[ex.OutParam] || !c.onlyMovesCursor(ex) {
			return false
		}
	}
	return true
}

// onlyMovesCursor reports whether the walk needs nothing of ex but its fixed
// size: no variable tail, no write-back, no recorded position.
func (c *pmCtx) onlyMovesCursor(ex vocab.ExtractOp) bool {
	if ann := c.spec.HeaderAnnotations[ex.HeaderName]; ann != nil && (ann.VariableTail != nil || ann.WriteBack != nil) {
		return false
	}
	_, recorded := c.queried.recordedSlot(c.layer, ex.OutParam)
	return !recorded
}

// hasCounterAndKindKeys reports whether sel uses the canonical TNA
// 2-key tuple `(<counter>.is_zero(), pkt.lookahead<bit<8>>())` —
// the byte-bounded TLV walk shape (IPv4 options being the prime
// example). vocab.IsMultiStateLoopEntry has already validated that
// the keys appear in this exact order when both are present.
func hasCounterAndKindKeys(sel *vocab.SelectOp) bool {
	return sel != nil && len(sel.Keys) == 2 &&
		sel.Keys[0].Kind == vocab.SelectKeyCounterIsZero &&
		sel.Keys[1].Kind == vocab.SelectKeyLookahead
}

// emitMultiStateCounterKindDispatch lowers the 2-key (counter,
// lookahead) tuple. Probe the counter first (zero → branch to the
// `(true, _)` body); otherwise cascade over the `(false, K)` cases'
// kind-byte JNE checks, falling back to the `(false, _)` arm or
// the explicit default. The counter-true body lives at the tail
// behind a landing label so the false-arm fall-through doesn't reach
// it accidentally.
func (c *pmCtx) emitMultiStateCounterKindDispatch(entry *vocab.ParseState, entryIdx int, addr selectAddr, breakLabel, continueLabel string) (asm.Instructions, error) {
	sel := entry.Trans.Select
	const (
		counterIdx = 0
		kindIdx    = 1
	)

	counterTrueLabel := fmt.Sprintf("%s_ctr_true_%d", c.labelNS, c.selectCounter())
	probe, err := c.emitCounterIsZeroProbe(sel.Keys[counterIdx].Counter, counterTrueLabel, callbackCounterEnv())
	if err != nil {
		return nil, err
	}
	kindShape, err := c.resolveSelectKey(sel.Keys[kindIdx], nil)
	if err != nil {
		return nil, err
	}

	var insns asm.Instructions
	if c.regionCounter == "" {
		insns = append(insns, probe...)
	}
	// All arms inspect the same discriminator; read it once with bounds.
	insns = append(insns, boundedScalarLoad(asm.R0, asm.R4, asm.R3, asm.R5, kindShape.loadSize, c.selfLoopCbSym(entryIdx)+"_reject")...)
	insns = append(insns, kindShape.normalize(asm.R0)...)
	insns = append(insns, asm.StoreMem(asm.R10, stashKeySlots[kindIdx], asm.R0, asm.DWord))

	// The counter-false default (`(false, _)`) needs locating ahead
	// of the case loop so the elision check sees the right fall-
	// through target regardless of vocab declaration order.
	counterFalseDefaultTarget := counterFalseDefaultTargetFor2Key(sel)
	defaultElidable := c.defaultIsLengthByteAdvance(counterFalseDefaultTarget)
	defaultLabel := fmt.Sprintf("%s_default_%d", c.labelNS, c.selectCounter())
	arms := &counterKindArms{
		c:                 c,
		entryIdx:          entryIdx,
		addr:              addr,
		kindAddr:          selectAddr{dst: asm.R0, stashed: map[int]bool{kindIdx: true}},
		kindShape:         kindShape,
		breakLabel:        breakLabel,
		continueLabel:     continueLabel,
		defaultTarget:     counterFalseDefaultTarget,
		defaultElidable:   defaultElidable,
		defaultLabel:      defaultLabel,
		sharedLengthLabel: defaultLabel + "_length",
		shareLength:       c.regionCounter != "" && defaultElidable,
	}

	// Walk counter-false cases. Concrete kinds emit JNE; wildcard
	// kind already captured above. Counter-true cases are deferred
	// to the tail body.
	for _, kase := range sel.Cases {
		if !isCounterFalseCase(kase) || kase.Values[kindIdx].IsWildcard {
			continue
		}
		if defaultElidable && c.caseRedundantWithDefault(kase.Target) && c.machine.States[kase.Target].Trans.Kind == vocab.TransDirect {
			continue
		}
		arm, err := arms.emitKindCase(kase)
		if err != nil {
			return nil, err
		}
		insns = append(insns, arm...)
	}
	insns = append(insns, landingNoop(defaultLabel))
	defaultBody, err := arms.emitDefaultBody()
	if err != nil {
		return nil, err
	}
	insns = append(insns, defaultBody...)

	if c.regionCounter != "" {
		return insns, nil
	}
	insns = append(insns, landingNoop(counterTrueLabel))
	trueTarget := counterTrueTargetFor2Key(sel)
	trueBody, err := c.emitMultiStateCaseBody(trueTarget, entryIdx, breakLabel, continueLabel)
	if err != nil {
		return nil, err
	}
	insns = append(insns, trueBody...)
	return insns, nil
}

// isCounterFalseCase reports whether a case of the 2-key (counter,
// lookahead) select applies while the counter is not zero. Like
// counterTrueTargetFor2Key it indexes the counter slot at 0 of the tuple;
// the helpers below index the kind slot at 1.
func isCounterFalseCase(kase vocab.SelectCase) bool {
	cv := kase.Values[0]
	return cv.IsWildcard || (cv.IsBool && !cv.Bool)
}

// counterFalseDefaultTargetFor2Key picks the target of the counter-false
// arm with a wildcard kind (`(false, _)`), falling back to sel.Default.
func counterFalseDefaultTargetFor2Key(sel *vocab.SelectOp) int {
	for _, kase := range sel.Cases {
		if !isCounterFalseCase(kase) {
			continue
		}
		if kase.Values[1].IsWildcard {
			return kase.Target
		}
	}
	return sel.Default
}

// counterKindArms emits the counter-false arms of a 2-key (counter,
// lookahead) dispatch: one per concrete kind, then the default.
type counterKindArms struct {
	c        *pmCtx
	entryIdx int
	// addr is the dispatch's own selectAddr; kindAddr reads the kind the
	// dispatch stashed.
	addr      selectAddr
	kindAddr  selectAddr
	kindShape selectKeyShape

	breakLabel, continueLabel string

	// defaultTarget is the counter-false default state and defaultLabel
	// the landing in front of its body; defaultElidable is set when that
	// state is a length-byte advance.
	defaultTarget   int
	defaultElidable bool
	defaultLabel    string
	// shareLength is set when the arms that only differ in their length
	// jump into one shared advance at sharedLengthLabel.
	shareLength       bool
	sharedLengthLabel string
}

// rejectLabel is the callback's reject landing.
func (a *counterKindArms) rejectLabel() string {
	return a.c.selfLoopCbSym(a.entryIdx) + "_reject"
}

// emitKindCase emits the arm of one concrete kind: the compare that skips
// it, its body, and the skip landing.
func (a *counterKindArms) emitKindCase(kase vocab.SelectCase) (asm.Instructions, error) {
	caseSkip := fmt.Sprintf("%s_%s_%d_skip", a.c.labelNS, a.addr.labelTag, a.c.selectCounter())
	insns := emitKeyCompare(a.kindAddr, a.kindShape, 1, kase.Values[1].Value, caseSkip)
	body, err := a.kindCaseBody(kase.Target)
	if err != nil {
		return nil, err
	}
	insns = append(insns, body...)
	return append(insns, landingNoop(caseSkip)), nil
}

// kindCaseBody is what the arm targeting state `target` runs: the
// default's advance when the state is that advance with a fixed length
// (fixedOptionLengthCheck) or the same advance (sameLengthAdvance), the
// state's own body otherwise.
func (a *counterKindArms) kindCaseBody(target int) (asm.Instructions, error) {
	if a.defaultElidable && a.c.fixedOptionLengthCheck(target, a.defaultTarget) {
		return a.fixedLengthCaseBody(target)
	}
	if a.shareLength && a.c.sameLengthAdvance(target, a.defaultTarget) {
		return asm.Instructions{asm.Ja.Label(a.defaultLabel)}, nil
	}
	return a.c.emitMultiStateCaseBody(target, a.entryIdx, a.breakLabel, a.continueLabel)
}

// fixedLengthCaseBody is the body of an arm whose state is the default's
// advance with a fixed length: it hands that length to the shared
// advance, or checks the option's length byte against it and takes the
// default.
func (a *counterKindArms) fixedLengthCaseBody(target int) (asm.Instructions, error) {
	sib := a.c.machine.States[target]
	if a.shareLength {
		return asm.Instructions{asm.Mov.Imm(asm.R7, int32(sib.Extracts[0].HeaderSize/8)), asm.Ja.Label(a.sharedLengthLabel)}, nil
	}
	// The cursor is still at the start of the option.
	shape, err := a.c.resolveSelectKey(sib.Trans.Select.Keys[0], vocab.HeaderDist{sib.Extracts[0].OutParam: {}})
	if err != nil {
		return nil, err
	}
	insns := emitKeyCompare(a.addr, shape, 0, uint64(sib.Extracts[0].HeaderSize/8), a.rejectLabel())
	return append(insns, asm.Ja.Label(a.defaultLabel)), nil
}

// emitDefaultBody emits the counter-false default: the shared length
// advance when the arms share one, the default state's body otherwise.
func (a *counterKindArms) emitDefaultBody() (asm.Instructions, error) {
	if a.shareLength {
		return a.c.emitSharedLengthAdvance(a.defaultTarget, a.sharedLengthLabel, a.continueLabel, a.rejectLabel()), nil
	}
	return a.c.emitMultiStateCaseBody(a.defaultTarget, a.entryIdx, a.breakLabel, a.continueLabel)
}

// counterTrueTargetFor2Key picks the counter-true target for a 2-key
// dispatch. Looks for the first case whose counter slot is `true` or
// wildcard; falls back to sel.Default. Mirrors the 1-key
// CounterIsZeroTarget but indexes the counter slot at 0 of the
// 2-key tuple.
func counterTrueTargetFor2Key(sel *vocab.SelectOp) int {
	for _, kase := range sel.Cases {
		cv := kase.Values[0]
		if cv.IsWildcard || (cv.IsBool && cv.Bool) {
			return kase.Target
		}
	}
	return sel.Default
}

// emitMultiStateCounterDispatch emits the dispatch for a counter-
// driven multi-state loop. The entry's select has exactly two arms
// (true / false on `<counter>.is_zero()`); probe the slot once, JEq
// to a label that runs the true-arm body, then fall through into
// the false-arm body. Each arm uses emitMultiStateCaseBody for
// uniform sibling-vs-terminal handling.
func (c *pmCtx) emitMultiStateCounterDispatch(entry *vocab.ParseState, entryIdx int, breakLabel, continueLabel string) (asm.Instructions, error) {
	sel := entry.Trans.Select
	trueLandingLabel := fmt.Sprintf("%s_ctr_true_%d", c.labelNS, c.selectCounter())
	probe, err := c.emitCounterIsZeroProbe(sel.Keys[0].Counter, trueLandingLabel, callbackCounterEnv())
	if err != nil {
		return nil, err
	}
	falseBody, err := c.emitMultiStateCaseBody(sel.CounterIsZeroTarget(false), entryIdx, breakLabel, continueLabel)
	if err != nil {
		return nil, err
	}
	trueBody, err := c.emitMultiStateCaseBody(sel.CounterIsZeroTarget(true), entryIdx, breakLabel, continueLabel)
	if err != nil {
		return nil, err
	}
	insns := append(probe, falseBody...)
	insns = append(insns, landingNoop(trueLandingLabel))
	return append(insns, trueBody...), nil
}

// emitMultiStateCaseBody emits the action a single dispatch arm
// performs: break for accept / reject targets, or inline the
// sibling state's extracts and advances and Ja continueLabel.
func (c *pmCtx) emitMultiStateCaseBody(target, entryIdx int, breakLabel, continueLabel string) (asm.Instructions, error) {
	if target == vocab.StateReject {
		return asm.Instructions{asm.Ja.Label(c.selfLoopCbSym(entryIdx) + "_reject")}, nil
	}
	if target == vocab.StateAccept {
		return asm.Instructions{asm.Ja.Label(breakLabel)}, nil
	}
	sib := c.machine.States[target]
	addr := callbackSelectAddr("validate", c.selfLoopCbSym(entryIdx)+"_reject")
	addr.dist = distAtEntry(sib)
	body, err := c.emitSiblingCallbackBody(sib, &addr, c.selfLoopCbSym(entryIdx)+"_reject")
	if err != nil {
		return nil, err
	}
	if sib.Trans.Kind == vocab.TransSelect {
		trans, err := c.emitSelectGeneric(sib.Trans.Select, addr, func(target int) string {
			if target == entryIdx {
				return continueLabel
			}
			return c.selfLoopCbSym(entryIdx) + "_reject"
		})
		if err != nil {
			return nil, err
		}
		body = append(body, trans...)
	} else {
		body = append(body, asm.Ja.Label(continueLabel))
	}
	return body, nil
}

// emitCallbackExtract lowers one extract of `state` and its variable tail
// inside a bpf_loop callback (R2 = ctx, R3 = cursor, R4 = scratchStart, R5
// = scratchEnd, R0/R1 = scratch), and keeps addr, which the state's select
// will read, up to date.
func (c *pmCtx) emitCallbackExtract(state *vocab.ParseState, ex vocab.ExtractOp, addr *selectAddr, rejectLabel string) (asm.Instructions, error) {
	if ex.HeaderSize%8 != 0 {
		return nil, fmt.Errorf("%w: parser machine loop extract on %q is %d bits (not byte-aligned)", ErrNotImplemented, ex.HeaderName, ex.HeaderSize)
	}
	hs := ex.HeaderSize / 8
	insns := asm.Instructions{
		asm.Mov.Reg(asm.R0, asm.R4),
		asm.Add.Reg(asm.R0, asm.R3),
		asm.Add.Imm(asm.R0, int32(hs)),
		asm.JGT.Reg(asm.R0, asm.R5, rejectLabel),
	}
	wb, err := c.emitWriteBack(ex, callbackCounterEnv(), rejectLabel)
	if err != nil {
		return nil, err
	}
	insns = append(insns, wb...)
	insns = append(insns, c.emitRecordAux(ex, callbackCounterEnv())...)
	insns = append(insns, asm.Add.Imm(asm.R3, int32(hs)))
	insns = append(insns, storeCallbackCursor(asm.R0)...)
	c.extracted(addr, state.Trans.Select, ex)
	if vt, ok := variableTailFor(c.spec, ex.HeaderName); ok {
		if err := c.bindWriteBackSlot(&vt); err != nil {
			return nil, err
		}
		if state.Trans.Kind == vocab.TransSelect {
			// Callback ABI: R0/R1 are free here (R1 = bpf_loop idx
			// is already past use), R3 = current offset, R4/R5 =
			// scratchStart/End. Use R0 as the load destination /
			// pointer scratch and R1 as the scalar scratch.
			stashInsns, err := c.emitStashSelectKeys(state.Trans.Select, addr, stashEnv{
				addrReg:      asm.R0,
				scalarReg:    asm.R1,
				offset:       asm.R3,
				scratchStart: asm.R4,
				scratchEnd:   asm.R5,
			}, rejectLabel)
			if err != nil {
				return nil, err
			}
			insns = append(insns, stashInsns...)
		}
		tail, err := emitVariableTrailCallback(behindCursor(hs), vt, rejectLabel)
		if err != nil {
			return nil, err
		}
		insns = append(insns, tail...)
		addr.dist.Move(vocab.UnknownDist)
	}
	// Count the push once the whole entry (fixed part and tail) is in
	// bounds, so a truncated last entry is not counted as present.
	return append(insns, c.emitStackPushCount(ex, asm.R0,
		func(slot int16) asm.Instruction {
			return asm.LoadMem(asm.R0, asm.R2, mainStackOffsetFromCb(slot), asm.DWord)
		},
		func(slot int16) asm.Instruction {
			return asm.StoreMem(asm.R2, mainStackOffsetFromCb(slot), asm.R0, asm.DWord)
		})...), nil
}

// emitSiblingCallbackBody lowers a sibling state's extracts, counter ops
// and advances using the callback ABI (emitCallbackExtract). Each iteration
// of the multi-state self-loop runs exactly one sibling.
func (c *pmCtx) emitSiblingCallbackBody(sib *vocab.ParseState, addr *selectAddr, breakLabel string) (asm.Instructions, error) {
	var insns asm.Instructions
	for _, ex := range sib.Extracts {
		body, err := c.emitCallbackExtract(sib, ex, addr, breakLabel)
		if err != nil {
			return nil, err
		}
		insns = append(insns, body...)
	}
	counters, err := c.emitSiblingCounters(sib, addr, breakLabel)
	if err != nil {
		return nil, err
	}
	insns = append(insns, counters...)
	for _, adv := range sib.Advances {
		switch adv.Kind {
		case vocab.AdvanceOpField:
			// Used by IPv4 RR's `pkt.advance((rr.length - 3) << 3)` after
			// `pkt.extract(rr)` to drain the trailing addrs[] tail.
			at, err := c.headerAt(sib, adv.Target, addr.dist, callbackCounterEnv())
			if err != nil {
				return nil, err
			}
			vt := variableTailSkipFromHeaderLength(adv.Skip)
			tail, err := emitVariableTrailCallback(at, vt, breakLabel)
			if err != nil {
				return nil, err
			}
			addr.dist.Move(vocab.UnknownDist)
			insns = append(insns, tail...)
		case vocab.AdvanceOpLookahead:
			vt := variableTailSkipFromHeaderLength(adv.Skip)
			tail, err := emitVariableTrailCallback(behindCursor(0), vt, breakLabel)
			if err != nil {
				return nil, err
			}
			addr.dist.Move(vocab.UnknownDist)
			insns = append(insns, tail...)
			if !c.checksLengthAtCounter(sib, adv) {
				// It must move past the length byte (D-028); R1 still
				// holds the length.
				insns = append(insns, asm.JLE.Imm(asm.R1, int32(vt.LenFieldByteOff), breakLabel))
			}
		case vocab.AdvanceOpLiteral:
			n := int32(adv.LiteralBytes)
			insns = append(insns,
				asm.Mov.Reg(asm.R0, asm.R4),
				asm.Add.Reg(asm.R0, asm.R3),
				asm.Add.Imm(asm.R0, n),
				asm.JGT.Reg(asm.R0, asm.R5, breakLabel),
				asm.Add.Imm(asm.R3, n),
			)
			insns = append(insns, storeCallbackCursor(asm.R0)...)
			addr.dist.Move(int(n))
		default:
			return nil, fmt.Errorf("%w: multi-state callback sibling advance kind %d not yet supported", ErrNotImplemented, adv.Kind)
		}
	}

	return insns, nil
}

// checksLengthAtCounter reports whether emitSiblingCounters checks that adv,
// a lookahead advance of sib, moves past its length byte (D-028): the
// region's counter is decremented by the same byte.
func (c *pmCtx) checksLengthAtCounter(sib *vocab.ParseState, adv vocab.AdvanceOp) bool {
	return slices.ContainsFunc(sib.Counters, func(op vocab.CounterOp) bool {
		return op.Counter == c.regionCounter && op.DecrementLookaheadByteOffR && op.DecrementLookaheadByteOff == adv.Skip.LenByteOff
	})
}

// emitSiblingCounters lowers the counter ops of emitSiblingCallbackBody. A
// decrement of the region's counter moves with the cursor and needs no
// code, except for the check on the length of the advance beside it.
func (c *pmCtx) emitSiblingCounters(sib *vocab.ParseState, addr *selectAddr, breakLabel string) (asm.Instructions, error) {
	var insns asm.Instructions
	for _, op := range sib.Counters {
		if op.Counter == c.regionCounter && op.Kind == vocab.CounterOpDecrement {
			if op.DecrementLookaheadByteOffR {
				insns = append(insns, foldOffsetIntoScalar(asm.R0, asm.R3, int32(op.DecrementLookaheadByteOff), breakLabel)...)
				insns = append(insns, boundedScalarLoad(asm.R1, asm.R4, asm.R0, asm.R5, asm.Byte, breakLabel)...)
				insns = append(insns, asm.JLT.Imm(asm.R1, int32(op.DecrementLookaheadByteOff+1), breakLabel))
			}
			continue
		}
		// CounterOpSet reads a primary-header byte at fixedHs-relative
		// offset; sibling iterations run with R3 anchored at the
		// per-iter cursor, not at primary-end, so a set here would
		// silently mis-anchor the load. The MVP rejects it loudly so
		// future migrations have to put pc.set in the start (or pre-
		// loop) state where the anchor is well-defined.
		if op.Kind == vocab.CounterOpSet {
			return nil, fmt.Errorf("%w: counter set inside multi-state self-loop sibling %q is not supported (declare it in the loop's pre-entry state)", ErrNotImplemented, sib.Name)
		}
		var at headerAt
		if op.DecrementFieldName != "" {
			var err error
			if at, err = c.headerAt(sib, op.DecrementTarget, addr.dist, callbackCounterEnv()); err != nil {
				return nil, err
			}
		}
		body, err := c.emitCounterOp(op, at, callbackCounterEnv(), breakLabel)
		if err != nil {
			return nil, err
		}
		insns = append(insns, body...)
	}
	return insns, nil
}

// emitSelfLoopCallback is the bpf2bpf callback bpf_loop runs per
// iteration. R2 = &ctx (offset/scratch_start/scratch_end), R1 = idx.
// Self edges jump to continueLabel (= return 0), accept edges jump to
// breakLabel (= return 1 leaving cursor intact), and bounds/trail/reject
// paths jump to rejectLabel (= write -1 to ctx.offset and fall through to
// breakLabel so the caller rejects after bpf_loop).
func (c *pmCtx) emitSelfLoopCallback(state *vocab.ParseState, stateIdx int, cbSym string) (asm.Instructions, error) {
	breakLabel := c.selfLoopBreak(stateIdx)
	continueLabel := cbSym + "_continue"
	rejectLabel := cbSym + "_reject"

	first := asm.LoadMem(asm.R3, asm.R2, bpfLoopCbCtxOffsetField, asm.DWord).WithSymbol(cbSym)
	first = btf.WithFuncMetadata(first, chainCallbackFunc(cbSym))

	insns := asm.Instructions{
		first,
		asm.LoadMem(asm.R4, asm.R2, bpfLoopCbCtxScratchStartField, asm.DWord),
		asm.LoadMem(asm.R5, asm.R2, bpfLoopCbCtxScratchEndField, asm.DWord),
		// R3 (the running cursor) was spilled to the bpf_loop ctx, so the
		// verifier re-enters this callback with R3 an unbounded scalar.
		// Pin its upper bound against ScratchBufSize before the window +
		// R3 pointer arithmetic below; a cursor equal to ScratchBufSize
		// may finish the previous extension header, and testing against
		// ScratchBufSize-1 forces kernels 6.12 and 6.15 to explore an
		// impossible R3 == ScratchBufSize exit branch whose tnum
		// intersection poisons ctx.offset. Mirrors emitMultiStateCallback.
		asm.JGT.Imm(asm.R3, int32(ScratchBufSize), rejectLabel),
	}

	addr := callbackSelectAddr("cb_case", rejectLabel)
	addr.dist = distAtEntry(state)
	for _, ex := range state.Extracts {
		body, err := c.emitCallbackExtract(state, ex, &addr, rejectLabel)
		if err != nil {
			return nil, err
		}
		insns = append(insns, body...)
		if c.spec.HasVariableTail(ex.HeaderName) && state.Trans.Kind == vocab.TransSelect {
			addr.labelTag = "vcb_case"
		}
	}

	transInsns, err := c.emitCallbackTransition(state.Trans, stateIdx, breakLabel, continueLabel, rejectLabel, addr)
	if err != nil {
		return nil, err
	}
	insns = append(insns, transInsns...)

	if referencesLabel(insns, continueLabel) {
		insns = append(insns,
			asm.Mov.Imm(asm.R0, 0).WithSymbol(continueLabel),
			asm.Return(),
		)
	}
	insns = append(insns,
		asm.Mov.Imm(asm.R0, -1).WithSymbol(rejectLabel),
		asm.StoreMem(asm.R2, bpfLoopCbCtxOffsetField, asm.R0, asm.DWord),
		asm.Mov.Imm(asm.R0, 1).WithSymbol(breakLabel),
		asm.Return(),
	)
	if err := assertCallbackComplexity(insns, cbSym); err != nil {
		return nil, err
	}
	return insns, nil
}

// emitCallbackTransition is like emitTransition but inside the
// bpf_loop callback: self-target branches Ja continueLabel, StateAccept
// branches Ja breakLabel, StateReject branches Ja rejectLabel, and any
// transition to another state fails at compile time.
func (c *pmCtx) emitCallbackTransition(t vocab.TransitionOp, fromState int, breakLabel, continueLabel, rejectLabel string, addr selectAddr) (asm.Instructions, error) {
	switch t.Kind {
	case vocab.TransAccept:
		return asm.Instructions{asm.Ja.Label(breakLabel)}, nil
	case vocab.TransReject:
		return asm.Instructions{asm.Ja.Label(rejectLabel)}, nil
	case vocab.TransDirect:
		if t.Target == fromState {
			return asm.Instructions{asm.Ja.Label(continueLabel)}, nil
		}
		return nil, c.selfLoopTargetErr(fromState, t.Target)
	case vocab.TransSelect:
		if t.Select.IsCounterIsZero() {
			if err := c.validateSelfLoopSelectTargets(t.Select, fromState); err != nil {
				return nil, err
			}
			return c.emitCounterIsZeroSelect(t.Select, func(target int) string {
				return callbackSelectTarget(target, fromState, breakLabel, continueLabel, rejectLabel)
			}, callbackCounterEnv())
		}
		return c.emitCallbackSelect(t.Select, fromState, breakLabel, continueLabel, rejectLabel, addr)
	}
	return nil, fmt.Errorf("%w: parser-machine callback transition kind %d", ErrNotImplemented, t.Kind)
}

func (c *pmCtx) validateSelfLoopSelectTargets(sel *vocab.SelectOp, fromState int) error {
	check := func(target int) error {
		switch target {
		case vocab.StateAccept, vocab.StateReject, fromState:
			return nil
		default:
			return c.selfLoopTargetErr(fromState, target)
		}
	}
	for _, k := range sel.Cases {
		if err := check(k.Target); err != nil {
			return err
		}
	}
	return check(sel.Default)
}

// selfLoopTargetErr refuses a self-looping state that also transitions to
// another state: the bpf_loop walk can only continue, accept or reject.
func (c *pmCtx) selfLoopTargetErr(fromState, target int) error {
	name := func(i int) string {
		if c.machine != nil && i >= 0 && i < len(c.machine.States) {
			return c.machine.States[i].Name
		}
		return fmt.Sprintf("#%d", i)
	}
	return fmt.Errorf("%w: parser-machine state %q of %s loops on itself and also transitions to state %q; a self-looping state may only target itself, accept or reject", ErrNotImplemented, name(fromState), c.spec.Name, name(target))
}

func callbackSelectTarget(target, fromState int, breakLabel, continueLabel, rejectLabel string) string {
	switch target {
	case vocab.StateAccept:
		return breakLabel
	case vocab.StateReject:
		return rejectLabel
	case fromState:
		return continueLabel
	}
	return rejectLabel
}

// emitCallbackSelect lowers a select inside a bpf_loop callback.
// Self-target branches Ja continueLabel (return 0), StateAccept branches
// Ja breakLabel (return 1), and StateReject branches Ja rejectLabel.
func (c *pmCtx) emitCallbackSelect(sel *vocab.SelectOp, fromState int, breakLabel, continueLabel, rejectLabel string, addr selectAddr) (asm.Instructions, error) {
	if err := c.validateSelfLoopSelectTargets(sel, fromState); err != nil {
		return nil, err
	}
	return c.emitSelectGeneric(sel, addr, func(target int) string {
		return callbackSelectTarget(target, fromState, breakLabel, continueLabel, rejectLabel)
	})
}

// transitionRefsState reports whether the transition has any branch
// pointing at stateIdx — i.e. the state has a self-loop edge.
func transitionRefsState(t vocab.TransitionOp, stateIdx int) bool {
	switch t.Kind {
	case vocab.TransDirect:
		return t.Target == stateIdx
	case vocab.TransSelect:
		if t.Select.Default == stateIdx {
			return true
		}
		for _, k := range t.Select.Cases {
			if k.Target == stateIdx {
				return true
			}
		}
	}
	return false
}

// selectCounter feeds unique case-skip labels per (layer, state, case).
// Each emit pass starts at zero so labels stay deterministic.
func (c *pmCtx) selectCounter() int {
	c.selectCounterValue++
	return c.selectCounterValue
}

// fixedOptionLengthCheck proves that a validated fixed-size extraction and
// decrement consumes exactly the same bytes as the fallback length advance.
func (c *pmCtx) fixedOptionLengthCheck(idx, fallback int) bool {
	if idx < 0 || fallback < 0 {
		return false
	}
	st, def := c.machine.States[idx], c.machine.States[fallback]
	if len(st.Extracts) != 1 || len(st.Advances) != 0 || len(st.Counters) != 1 || len(def.Counters) != 1 || st.Trans.Kind != vocab.TransSelect {
		return false
	}
	if st.Extracts[0].IsStackPush || len(def.Advances) != 1 {
		return false
	}
	if !c.onlyMovesCursor(st.Extracts[0]) {
		return false
	}
	adv := def.Advances[0]
	if adv.Kind != vocab.AdvanceOpLookahead || adv.Skip == nil {
		return false
	}
	skip := adv.Skip
	if skip.Scale != 1 || skip.Base != 0 || skip.Addend != 0 || skip.LenShift != 0 || skip.LenMask != 0xff {
		return false
	}
	op := st.Counters[0]
	dop := def.Counters[0]
	sel := st.Trans.Select
	hs := st.Extracts[0].HeaderSize / 8
	if op.Kind != vocab.CounterOpDecrement || op.LiteralBytes != hs || op.Counter != dop.Counter || !dop.DecrementLookaheadByteOffR || skip.LenByteOff != dop.DecrementLookaheadByteOff {
		return false
	}
	if len(sel.Keys) != 1 || len(sel.Cases) != 1 || sel.Default != vocab.StateReject {
		return false
	}
	k := sel.Keys[0]
	v := sel.Cases[0].Values[0]
	return k.Kind == vocab.SelectKeyField && k.Field.BitWidth == 8 && k.Field.BitOffset%8 == 0 && k.Field.BitOffset/8 == dop.DecrementLookaheadByteOff && !v.IsWildcard && !v.IsBool && v.Value == uint64(hs)
}
