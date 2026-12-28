package codegen

import (
	"fmt"
	"maps"

	"github.com/cilium/ebpf/asm"

	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab"
)

// emitTransitionWithSelfRewrite lowers a TransitionOp at the inline
// (non-callback) site. Terminal kinds jump to the layer's done/reject
// landings; direct/select jumps go to state labels. selfLabel is the
// optional self-loop redirection target — when non-empty, any branch
// whose target equals fromState is sent to selfLabel instead so the
// caller can stitch in a "fall through to bpf_loop call" landing.
// addr selects the select-key addressing strategy (direct vs stashed
// — see selectAddr).
func (c *pmCtx) emitTransitionWithSelfRewrite(t vocab.TransitionOp, fromState int, selfLabel string, addr selectAddr) (asm.Instructions, error) {
	switch t.Kind {
	case vocab.TransAccept:
		return asm.Instructions{asm.Ja.Label(c.doneLabel)}, nil
	case vocab.TransReject:
		return asm.Instructions{asm.Ja.Label(dslReject)}, nil
	case vocab.TransDirect:
		return asm.Instructions{asm.Ja.Label(c.targetLabel(t.Target, fromState, selfLabel))}, nil
	case vocab.TransSelect:
		if t.Select.IsCounterIsZero() {
			return c.emitCounterIsZeroSelect(t.Select, func(target int) string {
				return c.targetLabel(target, fromState, selfLabel)
			}, inlineCounterEnv())
		}
		return c.emitSelectWithAddr(t.Select, fromState, selfLabel, addr)
	}
	return nil, fmt.Errorf("%w: parser-machine transition kind %d", ErrNotImplemented, t.Kind)
}

// emitCounterIsZeroSelect emits a 2-arm branch on the counter slot.
// The branch helper is the same one emitSelectGeneric uses, so call-
// site (inline / callback) decides where each target lands.
func (c *pmCtx) emitCounterIsZeroSelect(sel *vocab.SelectOp, branch func(int) string, env counterEnv) (asm.Instructions, error) {
	trueLabel, falseLabel, err := counterIsZeroLabels(sel, branch)
	if err != nil {
		return nil, err
	}
	return c.emitCounterIsZeroBranches(sel.Keys[0].Counter, trueLabel, falseLabel, env)
}

// targetLabel maps a transition target index (state idx, accept/reject
// sentinels) to the label that branch should jump to. selfLabel is
// used for self-loop redirection — empty selfLabel means "no rewrite".
func (c *pmCtx) targetLabel(target, fromState int, selfLabel string) string {
	switch target {
	case vocab.StateAccept:
		return c.doneLabel
	case vocab.StateReject:
		return dslReject
	}
	if target == fromState && selfLabel != "" {
		return selfLabel
	}
	return c.stateLabel(target)
}

// emitSelectWithAddr lowers a `transition select(...)` block at the
// inline (main-program) site, using the supplied addressing
// strategy (direct or stash).
func (c *pmCtx) emitSelectWithAddr(sel *vocab.SelectOp, fromState int, selfLabel string, addr selectAddr) (asm.Instructions, error) {
	return c.emitSelectGeneric(sel, addr, func(target int) string {
		return c.targetLabel(target, fromState, selfLabel)
	})
}

// emitSelectGeneric emits the case-body cascade shared by inline and
// callback select lowerings:
//   - each case JNE-skips on every non-wildcard key, then Ja-jumps to
//     branch(kase.Target);
//   - an all-wildcard case is unconditional and the last one the loader
//     keeps; the default behind it is dead code, so emission stops there;
//   - the trailing default fires when no case fully matched.
//
// addr supplies the addressing (which register receives the byte and
// how to materialise the just-extracted header's start) plus a
// label-tag that keeps inline and callback skip labels disjoint.
func (c *pmCtx) emitSelectGeneric(sel *vocab.SelectOp, addr selectAddr, branch func(int) string) (asm.Instructions, error) {
	if len(sel.Keys) == 0 {
		return nil, fmt.Errorf("codegen: select with no keys (parser=%s)", c.spec.Name)
	}
	keyShapes := make([]selectKeyShape, len(sel.Keys))
	for i, k := range sel.Keys {
		// A key no case compares needs no load, but its header must be there.
		pos, extracted := addr.dist[k.Field.OutParam]
		if !sel.ComparesKey(i) && (k.Kind != vocab.SelectKeyField || extracted && !pos.Missed) {
			continue
		}
		if addr.stashed[i] {
			keyShapes[i] = selectKeyShape{bits: k.Bits}
			if k.Kind == vocab.SelectKeyField {
				keyShapes[i].bits = k.Field.BitWidth
			}
			continue
		}
		shape, err := c.resolveSelectKey(k, addr.dist)
		if err != nil {
			return nil, err
		}
		keyShapes[i] = shape
	}

	var insns asm.Instructions
	for _, kase := range sel.Cases {
		hasCompare := false
		caseSkip := fmt.Sprintf("%s_%s_%d_skip", c.labelNS, addr.labelTag, c.selectCounter())
		for keyIdx, mv := range kase.Values {
			if mv.IsWildcard {
				continue
			}
			insns = append(insns, emitKeyCompare(addr, keyShapes[keyIdx], keyIdx, mv.Value, caseSkip)...)
			hasCompare = true
		}
		insns = append(insns, asm.Ja.Label(branch(kase.Target)))
		if hasCompare {
			insns = append(insns, landingNoop(caseSkip))
		} else {
			return insns, nil
		}
	}
	insns = append(insns, asm.Ja.Label(branch(sel.Default)))
	return insns, nil
}

// selectKeyShape carries the byte-level encoding for one select key.
// It is the codegen-friendly version of vocab.SelectKey: the bit
// window has been resolved against the parser-bound header (primary,
// stack element, or unconsumed lookahead) and reduced to a load width
// plus byte-swap/shift/mask, so an LDX of loadSize followed by
// normalize() yields the right-aligned key value for the compare.
type selectKeyShape struct {
	// byteOffsetFromR4 is the byte offset relative to the *current*
	// offsetBase. Negative for SelectKeyField (the field lives in a
	// header already extracted, so R4 has advanced past it);
	// non-negative for SelectKeyLookahead (peeking at unconsumed
	// bytes from the cursor forward).
	byteOffsetFromR4 int
	// loadSize is the LDX width used to read the key (Byte for fields
	// and 8-bit lookaheads; Half/Word for wider lookaheads).
	// emitLookaheadKey reads a 24-bit key in two loads instead, so that
	// it reads no byte behind the key.
	loadSize asm.Size
	// bigEndian requests a HostTo(BE) byte-swap after a multi-byte
	// load so the wire value lands right-aligned in the register.
	bigEndian bool
	// mask is applied (And) after shifting; 0 means "no mask needed"
	// (the load size + shift already yield exactly the key bits).
	mask uint64
	// shift is the right shift to align the field to the LSB.
	shift uint
	// bits is the key's bit width.
	bits int
	// slot is the main-frame stack slot that holds the key's byte, 0 for
	// a key read from the packet.
	slot int16
	// lookahead is set for a key read at the cursor.
	lookahead bool
}

// resolveSelectKey resolves a key read at a point where the extracted
// headers lie as `dist` says.
func (c *pmCtx) resolveSelectKey(sk vocab.SelectKey, dist vocab.HeaderDist) (selectKeyShape, error) {
	switch sk.Kind {
	case vocab.SelectKeyField:
		pos, extracted := dist[sk.Field.OutParam]
		if !extracted {
			return selectKeyShape{}, fmt.Errorf("%w: parser %s: select key %s at %s: no state on the way here extracts %s", ErrNotImplemented, c.spec.Name, selectKeyName(sk.Field), sk.Pos, sk.Field.OutParam)
		}
		if c.writtenBack(sk.Field, pos) {
			slot, ok := c.queried.writeBackSlot(c.layer)
			if !ok || pos.NoSlot {
				return selectKeyShape{}, fmt.Errorf("%w: parser %s: select key %s at %s: @kunai_writeback replaces this field, and codegen does not keep the new value here (some path extracts %s again); select on the field it is copied from", ErrNotImplemented, c.spec.Name, selectKeyName(sk.Field), sk.Pos, sk.Field.OutParam)
			}
			shape, err := resolveFieldSelectKey(sk.Field, 0)
			shape.slot = slot
			return shape, err
		}
		if pos.Behind == vocab.UnknownDist {
			return selectKeyShape{}, fmt.Errorf("%w: parser %s: select key %s at %s: the distance from %s to the cursor is not fixed in this state (a variable-length skip lies between them, or the paths into the state differ); move the select into the state that extracts %s", ErrNotImplemented, c.spec.Name, selectKeyName(sk.Field), sk.Pos, sk.Field.OutParam, sk.Field.OutParam)
		}
		return resolveFieldSelectKey(sk.Field, pos.Behind)
	case vocab.SelectKeyLookahead:
		// Read the next power-of-two ≥ ceil(bits/8) bytes at the
		// cursor, byte-swap to host order (multi-byte only), and
		// right-shift so the key's bits land in the LSBs. Allowed
		// widths are gated in vocab/parser_machine.go::buildSelectKey
		// (8/16/24); the value (≤ 0xFFFFFF) still fits a JNE.Imm.
		// emitLookaheadKey splits the load of a 24-bit key.
		loadBytes := loadBytesForBits(sk.Bits)
		loadSize, err := asmSizeFor(loadBytes)
		if err != nil {
			return selectKeyShape{}, fmt.Errorf("%w: lookahead select key %d bits: %v", ErrNotImplemented, sk.Bits, err)
		}
		// After load+swap+shift the value occupies exactly sk.Bits low
		// bits (the register zero-extends), so no mask is needed.
		return selectKeyShape{
			byteOffsetFromR4: 0,
			loadSize:         loadSize,
			bigEndian:        loadBytes > 1,
			mask:             0,
			shift:            uint(loadBytes*8 - sk.Bits),
			bits:             sk.Bits,
			lookahead:        true,
		}, nil
	case vocab.SelectKeyCounterIsZero:
		return selectKeyShape{}, fmt.Errorf("%w: parser %s: select key %s.is_zero() at %s: a select tests a counter alone, or together with one pkt.lookahead key where a TLV loop starts; test the counter and the other keys in separate states", ErrNotImplemented, c.spec.Name, sk.Counter, sk.Pos)
	default:
		return selectKeyShape{}, fmt.Errorf("%w: unknown SelectKey kind %d", ErrNotImplemented, sk.Kind)
	}
}

// selectKeyName is the key as the .p4 source writes it.
func selectKeyName(k vocab.FieldRef) string {
	if k.IsStackLast {
		return k.OutParam + ".last." + k.FieldName
	}
	return k.OutParam + "." + k.FieldName
}

// resolveFieldSelectKey resolves a field key whose header starts `behind`
// bytes before the cursor.
func resolveFieldSelectKey(k vocab.FieldRef, behind int) (selectKeyShape, error) {
	if k.BitOffset%8+k.BitWidth > 8 {
		return selectKeyShape{}, fmt.Errorf("%w: select key %s.%s straddles byte boundary (bit_offset=%d width=%d)", ErrNotImplemented, k.HeaderName, k.FieldName, k.BitOffset, k.BitWidth)
	}
	if k.BitWidth > 8 {
		return selectKeyShape{}, fmt.Errorf("%w: select key %s.%s is %d bits; MVP supports up to 8", ErrNotImplemented, k.HeaderName, k.FieldName, k.BitWidth)
	}
	byteInHeader := k.BitOffset / 8
	bitInByte := k.BitOffset % 8
	shift := uint(8-k.BitWidth) - uint(bitInByte)
	// A full-byte field needs no mask after the shift; a sub-byte
	// field masks down to its width.
	var mask uint64
	if k.BitWidth < 8 {
		mask = (uint64(1) << k.BitWidth) - 1
	}

	return selectKeyShape{
		byteOffsetFromR4: byteInHeader - behind,
		loadSize:         asm.Byte,
		bigEndian:        false,
		mask:             mask,
		shift:            shift,
		bits:             k.BitWidth,
	}, nil
}

// lookaheadKindShape resolves the shape of the lookahead (kind) key in
// a select tuple — the key the dispatch and the dynamic-aux slot
// prelude both read. Returns an error if the select has no lookahead
// key (a counter-only select never reaches a kind-keyed prelude).
func (c *pmCtx) lookaheadKindShape(sel *vocab.SelectOp) (selectKeyShape, error) {
	for _, k := range sel.Keys {
		if k.Kind == vocab.SelectKeyLookahead {
			return c.resolveSelectKey(k, nil)
		}
	}
	return selectKeyShape{}, fmt.Errorf("%w: dynamic-aux slot prelude with no lookahead select key", ErrNotImplemented)
}

// loadBytesForBits returns the LDX width (1/2/4 bytes) that holds a
// lookahead key of the given bit width: the next power of two ≥
// ceil(bits/8). The power-of-two policy lives in nextLDXSize; widths
// are gated to 8/16/24 upstream, so this never exceeds 4.
func loadBytesForBits(bits int) int {
	return nextLDXSize((bits + 7) / 8)
}

// writtenBack reports whether k, a field of the header at pos, is the
// byte a write-back replaced (spec evalKey reads the patched packet).
func (c *pmCtx) writtenBack(k vocab.FieldRef, pos vocab.HeaderPos) bool {
	return pos.Patched && k.BitOffset/8 == writeBackOf(c.spec).ParentByteOff
}

// distAtEntry returns a copy of the state's entry positions for the
// emitters to update; it is empty for a state no path reaches.
func distAtEntry(state *vocab.ParseState) vocab.HeaderDist {
	dist := vocab.HeaderDist{}
	maps.Copy(dist, state.HeadersAtEntry)
	return dist
}

// selectAddr captures how a transition-select key reads its byte.
// Two computed strategies plus an indirect one:
//
//  1. Inline: scratchStart=R0, scratchEnd=R1, offsetReg=R4 (offsetBase),
//     scalarReg=R5, dst=R3.
//  2. Callback: scratchStart=R4, scratchEnd=R5, offsetReg=R3,
//     scalarReg=R1, dst=R0.
//  3. Stash: read the pre-loaded key from R10[stashKeySlots[i]] (used
//     when a preceding variable-length skip already moved offsetBase
//     past the header the key references, and for the lookahead keys of a
//     loop, which are read once per iteration). Chosen per key.
//
// Computed strategies use foldOffsetIntoScalar + boundedScalarLoad
// rather than direct PTR_TO_PACKET arithmetic so the load survives
// the verifier even when offsetBase is a range (e.g. after a chain
// of pkt.advance templates earlier in the layer stack accumulated
// uncertainty into offsetBase).
//
// pktFailLabel receives the underflow / out-of-bounds jump for the
// computed strategies (typically dslReject for inline, breakLabel
// for callback). labelTag keeps per-case skip labels disjoint across
// the variants.
//
// offsetIsConst flips emitKeyCompare onto the fast path (3-insn
// direct LDX) when offsetReg carries a verifier-constant value. The
// bounded path is unconditionally correct but adds ~5 insns per key
// for the underflow/overflow gate that a constant offset doesn't
// need. Set true for inline paths reachable only through fixed-
// layout layers, and false for callback paths or any path whose
// preceding layer body added a runtime range to offsetReg.
type selectAddr struct {
	dst           asm.Register
	offsetReg     asm.Register
	scalarReg     asm.Register
	scratchStart  asm.Register
	scratchEnd    asm.Register
	pktFailLabel  string
	labelTag      string
	offsetIsConst bool
	stashed       map[int]bool                     // keys, by index, read from R10[stashKeySlots[i]] instead of computing the byte
	dist          vocab.HeaderDist                 // where the field keys that are not stashed find their header
	loadSlot      func(slot int16) asm.Instruction // loads a main-frame stack slot into dst
}

// extracted records an extract of the state whose select is sel, and
// forgets the saved keys whose value it changed: those of the header just
// extracted again, and one its write-back replaced.
func (c *pmCtx) extracted(addr *selectAddr, sel *vocab.SelectOp, ex vocab.ExtractOp) {
	c.spec.TrackExtract(addr.dist, ex)
	maps.DeleteFunc(addr.stashed, func(i int, _ bool) bool {
		k := sel.Keys[i].Field
		return k.OutParam == ex.OutParam || c.writtenBack(k, addr.dist[k.OutParam])
	})
}

var inlineSelectAddr = selectAddr{
	dst:          asm.R3,
	offsetReg:    offsetBase,
	scalarReg:    asm.R5,
	scratchStart: asm.R0,
	scratchEnd:   asm.R1,
	pktFailLabel: dslReject,
	labelTag:     "case",
	loadSlot:     func(slot int16) asm.Instruction { return asm.LoadMem(asm.R3, asm.R10, slot, asm.DWord) },
}

// callbackSelectAddr returns the addressing strategy for a transition
// select inside a bpf_loop callback. labelTag and pktFailLabel are
// caller-supplied so different subprograms keep their case-skip labels
// disjoint and route bound failures to their own break landings.
func callbackSelectAddr(labelTag, breakLabel string) selectAddr {
	return selectAddr{
		dst:          asm.R0,
		offsetReg:    asm.R3,
		scalarReg:    asm.R1,
		scratchStart: asm.R4,
		scratchEnd:   asm.R5,
		pktFailLabel: breakLabel,
		labelTag:     labelTag,
		loadSlot: func(slot int16) asm.Instruction {
			return asm.LoadMem(asm.R0, asm.R2, mainStackOffsetFromCb(slot), asm.DWord)
		},
	}
}

// stashKeySlots picks the kunai-internal stack slots used to spill
// pre-loaded select-key bytes. Reused across inline and callback
// (each frame has its own R10) so they cannot collide.
var stashKeySlots = [3]int16{-56, -64, -72}

// emitKeyCompare emits the per-case load + compare. Four shapes:
//
//   - stashed: the key was pre-loaded into a stack slot; just LDX the
//     slot and JNE caseSkip.
//   - slot: the key's byte is in the layer's write-back slot.
//   - offsetIsConst: offsetReg is a verifier-known constant scalar
//     (no preceding variable advance), so the verifier admits direct
//     PTR_TO_PACKET arithmetic — emit Mov dst,scratchStart; Add
//     dst,offsetReg; LoadMem dst,dst,byteOff,Byte (3 insns).
//   - default (range offsetReg): emit foldOffsetIntoScalar +
//     boundedScalarLoad so the verifier accepts the load even when
//     offsetReg has accumulated a range from a preceding pkt.advance.
//
// caseSkip is the per-case fall-through (next case or default).
// addr.pktFailLabel receives the bounds failures of a field key; a
// lookahead key past the packet matches no value (spec D-033), so its
// case is skipped (emitLookaheadKey).
func emitKeyCompare(addr selectAddr, shape selectKeyShape, keyIdx int, value uint64, caseSkip string) asm.Instructions {
	if value >= 1<<uint(shape.bits) {
		return asm.Instructions{asm.Ja.Label(caseSkip)}
	}
	if addr.stashed[keyIdx] {
		return asm.Instructions{
			asm.LoadMem(addr.dst, asm.R10, stashKeySlots[keyIdx], asm.DWord),
			asm.JNE.Imm(addr.dst, int32(value), caseSkip),
		}
	}
	var insns asm.Instructions
	switch {
	case shape.lookahead:
		return append(emitLookaheadKey(addr, shape, caseSkip), asm.JNE.Imm(addr.dst, int32(value), caseSkip))
	case shape.slot != 0:
		insns = append(insns, addr.loadSlot(shape.slot))
	case addr.offsetIsConst:
		insns = append(insns,
			asm.Mov.Reg(addr.dst, addr.scratchStart),
			asm.Add.Reg(addr.dst, addr.offsetReg),
			asm.LoadMem(addr.dst, addr.dst, int16(shape.byteOffsetFromR4), shape.loadSize),
		)
	default:
		insns = append(insns, foldOffsetIntoScalar(addr.scalarReg, addr.offsetReg, int32(shape.byteOffsetFromR4), addr.pktFailLabel)...)
		insns = append(insns, boundedScalarLoad(addr.dst, addr.scratchStart, addr.scalarReg, addr.scratchEnd, shape.loadSize, addr.pktFailLabel)...)
	}
	insns = append(insns, shape.normalize(addr.dst)...)
	insns = append(insns, asm.JNE.Imm(addr.dst, int32(value), caseSkip))
	return insns
}

// emitLookaheadKey leaves the value of the lookahead key at the cursor in
// addr.dst, or jumps to unreadable when the packet ends before the key
// does. It checks and reads the key's own bytes only: a 24-bit key that
// ends the frame is there, so it is read as 2 + 1 bytes, not as a word.
func emitLookaheadKey(addr selectAddr, shape selectKeyShape, unreadable string) asm.Instructions {
	n := int32(shape.bits+7) / 8
	var insns asm.Instructions
	if addr.offsetIsConst {
		insns = append(insns,
			asm.Mov.Reg(addr.dst, addr.scratchStart),
			asm.Add.Reg(addr.dst, addr.offsetReg),
			asm.Add.Imm(addr.dst, n),
			asm.JGT.Reg(addr.dst, addr.scratchEnd, unreadable),
		)
	} else {
		insns = append(insns, asm.Mov.Reg(addr.scalarReg, addr.offsetReg))
		insns = append(insns, boundedScalarEnd(addr.dst, addr.scratchStart, addr.scalarReg, addr.scratchEnd, n, unreadable)...)
	}
	if n == 3 {
		return append(insns,
			asm.LoadMem(addr.scalarReg, addr.dst, -1, asm.Byte),
			asm.LoadMem(addr.dst, addr.dst, -3, asm.Half),
			asm.HostTo(asm.BE, addr.dst, asm.Half),
			asm.LSh.Imm(addr.dst, 8),
			asm.Or.Reg(addr.dst, addr.scalarReg),
		)
	}
	insns = append(insns, asm.LoadMem(addr.dst, addr.dst, int16(-n), shape.loadSize))
	return append(insns, shape.normalize(addr.dst)...)
}

// emitStashLookaheadKeys reads the lookahead keys that sel compares once,
// at the cursor, and stashes them for its cases. A key that the packet cuts
// short is stashed as -1, which no value of a case equals (spec D-033). Keys
// without a slot are left to emitKeyCompare.
func (c *pmCtx) emitStashLookaheadKeys(sel *vocab.SelectOp, addr *selectAddr) (asm.Instructions, error) {
	if addr.stashed == nil {
		addr.stashed = map[int]bool{}
	}
	var insns asm.Instructions
	for i, k := range sel.Keys {
		if k.Kind != vocab.SelectKeyLookahead || !sel.ComparesKey(i) || i >= len(stashKeySlots) {
			continue
		}
		shape, err := c.resolveSelectKey(k, nil)
		if err != nil {
			return nil, err
		}
		unreadable := fmt.Sprintf("%s_%s_%d_no_key", c.labelNS, addr.labelTag, c.selectCounter())
		insns = append(insns,
			asm.Mov.Imm(addr.dst, -1),
			asm.StoreMem(asm.R10, stashKeySlots[i], addr.dst, asm.DWord),
		)
		insns = append(insns, emitLookaheadKey(*addr, shape, unreadable)...)
		insns = append(insns, asm.StoreMem(asm.R10, stashKeySlots[i], addr.dst, asm.DWord), landingNoop(unreadable))
		addr.stashed[i] = true
	}
	return insns, nil
}

// normalize turns a freshly-loaded key in dst into the right-aligned
// key value: byte-swap (multi-byte lookahead), right-shift to the LSB,
// and mask to the key width. Shared by emitKeyCompare and
// emitStashSelectKeys so the load → compare and load → stash paths
// agree bit-for-bit.
func (shape selectKeyShape) normalize(dst asm.Register) asm.Instructions {
	var insns asm.Instructions
	if shape.bigEndian {
		insns = append(insns, asm.HostTo(asm.BE, dst, shape.loadSize))
	}
	if shape.shift > 0 {
		insns = append(insns, asm.RSh.Imm(dst, int32(shape.shift)))
	}
	if shape.mask != 0 {
		insns = append(insns, asm.And.Imm(dst, int32(shape.mask)))
	}
	return insns
}

// stashEnv bundles the registers emitStashSelectKeys needs for
// packet-pointer-safe loads of select keys. Field naming mirrors
// trailEnv. addrReg is the load destination (also clobbered as a
// packet-pointer scratch). scalarReg is a scalar scratch — must
// differ from addrReg and from the other env registers. offset is
// the running scalar offset into the packet (= R3 in callback).
type stashEnv struct {
	addrReg      asm.Register
	scalarReg    asm.Register
	offset       asm.Register
	scratchStart asm.Register
	scratchEnd   asm.Register
}

// emitStashSelectKeys emits the pre-load that copies the byte (post-mask,
// post-shift) of each field key whose header is at a known distance
// (addr.dist) into its stash slot, before a variable-length skip moves
// the cursor, and marks the key in addr.stashed. The transition select
// runs after the skip. A lookahead key is left alone: it reads at the
// cursor the select sees. So is a field key whose header the state has
// yet to extract, that a write-back replaced (the select reads its slot),
// or that emitSelectGeneric refuses. A counter key next to a variable tail
// is refused here.
func (c *pmCtx) emitStashSelectKeys(sel *vocab.SelectOp, addr *selectAddr, env stashEnv, failLabel string) (asm.Instructions, error) {
	if len(sel.Keys) > len(stashKeySlots) {
		return nil, fmt.Errorf("%w: variable-trail select with %d keys exceeds stash slots", ErrNotImplemented, len(sel.Keys))
	}
	if addr.stashed == nil {
		addr.stashed = map[int]bool{}
	}
	var insns asm.Instructions
	for i, k := range sel.Keys {
		if k.Kind == vocab.SelectKeyLookahead {
			continue
		}
		pos, known := addr.dist[k.Field.OutParam]
		if k.Kind == vocab.SelectKeyField && (!known || pos.Behind == vocab.UnknownDist || c.writtenBack(k.Field, pos)) {
			continue
		}
		shape, err := c.resolveSelectKey(k, addr.dist)
		if err != nil {
			return nil, err
		}
		// byteOffsetFromR4 can be negative (reading back into the
		// just-passed header). Fold to a non-negative scalar, then
		// bound-load.
		byteOff := int32(shape.byteOffsetFromR4)
		insns = append(insns, foldOffsetIntoScalar(env.scalarReg, env.offset, byteOff, failLabel)...)
		insns = append(insns, boundedScalarLoad(env.addrReg, env.scratchStart, env.scalarReg, env.scratchEnd, shape.loadSize, failLabel)...)
		insns = append(insns, shape.normalize(env.addrReg)...)
		insns = append(insns, asm.StoreMem(asm.R10, stashKeySlots[i], env.addrReg, asm.DWord))
		addr.stashed[i] = true
	}
	return insns, nil
}

// emitSelfLoop emits the bpf_loop call wrapping iterations 1..N for
// a self-looping state. The callback re-runs the state body and
