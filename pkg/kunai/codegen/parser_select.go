package codegen

import (
	"fmt"
	"maps"
	"slices"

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
		if isCounterIsZeroSelect(t.Select) {
			return c.emitCounterIsZeroSelect(t.Select, func(target int) string {
				return c.targetLabel(target, fromState, selfLabel)
			}, inlineCounterEnv())
		}
		return c.emitSelectWithAddr(t.Select, fromState, selfLabel, addr)
	}
	return nil, fmt.Errorf("%w: parser-machine transition kind %d", ErrNotImplemented, t.Kind)
}

// isCounterIsZeroSelect reports whether a SelectOp's keys are a
// single `<counter>.is_zero()` peek — the shape that needs the
// counter-dispatch emit instead of the byte-keyed cascade.
func isCounterIsZeroSelect(sel *vocab.SelectOp) bool {
	if sel == nil || len(sel.Keys) != 1 {
		return false
	}
	return sel.Keys[0].Kind == vocab.SelectKeyCounterIsZero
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
//   - an all-wildcard case is unconditional: every later case and the
//     default become dead code, so emission stops there;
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
		if !comparesKey(sel, i) {
			continue
		}
		if addr.stashed[i] {
			keyShapes[i] = selectKeyShape{bits: k.Field.BitWidth}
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

// emittedCases returns the cases of sel emitSelectGeneric emits, and
// whether the default follows them.
func emittedCases(sel *vocab.SelectOp) ([]vocab.SelectCase, bool) {
	for i, kase := range sel.Cases {
		if !slices.ContainsFunc(kase.Values, func(v vocab.MatchVal) bool { return !v.IsWildcard }) {
			return sel.Cases[:i+1], false
		}
	}
	return sel.Cases, true
}

// comparesKey reports whether an emitted case compares key i of sel.
func comparesKey(sel *vocab.SelectOp, i int) bool {
	cases, _ := emittedCases(sel)
	return slices.ContainsFunc(cases, func(kase vocab.SelectCase) bool { return !kase.Values[i].IsWildcard })
}

// emittedTargets returns the targets of the branches codegen emits for t.
func emittedTargets(t vocab.TransitionOp) []int {
	if t.Kind != vocab.TransSelect {
		return []int{t.Target}
	}
	if isCounterIsZeroSelect(t.Select) {
		return []int{counterIsZeroTrueTarget(t.Select), counterIsZeroFalseTarget(t.Select)}
	}
	var targets []int
	cases, hasDefault := emittedCases(t.Select)
	for _, kase := range cases {
		targets = append(targets, kase.Target)
	}
	if hasDefault {
		targets = append(targets, t.Select.Default)
	}
	return targets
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
	// and 8-bit lookaheads; Half/Word for wider lookaheads, where the
	// load reads the next power-of-two ≥ ceil(bits/8) bytes).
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
}

// resolveSelectKey resolves a key read at a point where the extracted
// headers lie as `dist` says.
func (c *pmCtx) resolveSelectKey(sk vocab.SelectKey, dist headerDist) (selectKeyShape, error) {
	switch sk.Kind {
	case vocab.SelectKeyField:
		pos, extracted := dist[sk.Field.OutParam]
		if !extracted {
			return selectKeyShape{}, fmt.Errorf("%w: parser %s: select key %s at %s: no state on the way here extracts %s", ErrNotImplemented, c.spec.Name, selectKeyName(sk.Field), sk.Pos, sk.Field.OutParam)
		}
		if c.writtenBack(sk.Field, pos) {
			slot, ok := c.queried.writeBackSlot(c.layer)
			if !ok || pos.noSlot {
				return selectKeyShape{}, fmt.Errorf("%w: parser %s: select key %s at %s: @kunai_writeback replaces this field, and codegen does not keep the new value here (the header that replaces it has no @kunai_variable_tail or is extracted in a TLV walk, or some path extracts %s again); select on the field it is copied from", ErrNotImplemented, c.spec.Name, selectKeyName(sk.Field), sk.Pos, sk.Field.OutParam)
			}
			shape, err := resolveFieldSelectKey(sk.Field, 0)
			shape.slot = slot
			return shape, err
		}
		if pos.behind == unknownDist {
			return selectKeyShape{}, fmt.Errorf("%w: parser %s: select key %s at %s: the distance from %s to the cursor is not fixed in this state (a variable-length skip lies between them, or the paths into the state differ); move the select into the state that extracts %s", ErrNotImplemented, c.spec.Name, selectKeyName(sk.Field), sk.Pos, sk.Field.OutParam, sk.Field.OutParam)
		}
		return resolveFieldSelectKey(sk.Field, pos.behind)
	case vocab.SelectKeyLookahead:
		// Read the next power-of-two ≥ ceil(bits/8) bytes at the
		// cursor, byte-swap to host order (multi-byte only), and
		// right-shift so the key's bits land in the LSBs. Allowed
		// widths are gated in vocab/parser_machine.go::buildSelectKey
		// (8/16/24); the value (≤ 0xFFFFFF) still fits a JNE.Imm.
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
		}, nil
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

// selectPeekBytes returns how many bytes the widest lookahead key in a
// select tuple loads, so the pre-dispatch bounds check covers it.
// Non-lookahead keys read no cursor bytes, so a counter-only select
// peeks 0 and a region that ends where the counter drains still accepts.
func selectPeekBytes(sel *vocab.SelectOp) int {
	n := 0
	for _, k := range sel.Keys {
		if k.Kind == vocab.SelectKeyLookahead {
			if b := loadBytesForBits(k.Bits); b > n {
				n = b
			}
		}
	}
	return n
}

// loadBytesForBits returns the LDX width (1/2/4 bytes) that holds a
// lookahead key of the given bit width: the next power of two ≥
// ceil(bits/8). The power-of-two policy lives in nextLDXSize; widths
// are gated to 8/16/24 upstream, so this never exceeds 4.
func loadBytesForBits(bits int) int {
	return nextLDXSize((bits + 7) / 8)
}

// headerPos says where the latest header of an out parameter lies.
type headerPos struct {
	behind int // bytes from its start to the cursor, or unknownDist
	// A write-back replaces a byte of the header at the layer's start.
	// Each of these holds when it does on some path.
	first   bool // it is the header at the layer's start
	patched bool // a write-back replaced its byte
	noSlot  bool // the write-back slot does not hold that byte
}

// unknownDist is the distance of a header that lies at no compile-time
// constant: a variable-length skip moved the cursor since, or the paths
// to this point disagree.
const unknownDist = -1

// headerDist holds the position of every out parameter some path has
// extracted, and of layerStart.
type headerDist map[string]headerPos

// layerStart is the entry for a header extracted at the cursor's
// position: first only while the cursor is at the layer's start.
const layerStart = ""

// move records a cursor advance of n bytes, or of unknownDist.
func (d headerDist) move(n int) {
	for param, pos := range d {
		if n == unknownDist {
			pos.behind = unknownDist
		} else if pos.behind != unknownDist {
			pos.behind += n
		}
		d[param] = pos
	}
	d[layerStart] = headerPos{noSlot: true}
}

// merge widens d to what holds on the paths of o as well, and reports
// whether that changed it.
func (d headerDist) merge(o headerDist) bool {
	before := maps.Clone(d)
	for param := range o {
		if _, ok := d[param]; !ok {
			d[param] = headerPos{behind: unknownDist, noSlot: true}
		}
	}
	for param, pos := range d {
		other, ok := o[param]
		if !ok || pos.behind != other.behind {
			pos.behind = unknownDist
		}
		// A path that never extracts the header gives the slot no value for it.
		if !ok {
			pos.noSlot = true
		}
		pos.first = pos.first || other.first
		pos.patched = pos.patched || other.patched
		pos.noSlot = pos.noSlot || other.noSlot
		d[param] = pos
	}
	return !maps.Equal(before, d)
}

// trackExtract records an extract in d, without the variable tail of its
// header. absorbed is set for a state inlined into a loop callback.
func (c *pmCtx) trackExtract(d headerDist, ex vocab.ExtractOp, absorbed bool) {
	pos := d[layerStart]
	d.move(ex.HeaderSize / 8)
	pos.behind = ex.HeaderSize / 8
	d[ex.OutParam] = pos

	ann := c.spec.HeaderAnnotations[ex.HeaderName]
	if ann == nil || ann.WriteBack == nil {
		return
	}
	// Only the emit of a variable tail stores the byte, and an absorbed
	// state emits none.
	stored := ann.VariableTail != nil && !c.deferPrimaryTail(ex.HeaderName) && !absorbed
	for param, pos := range d {
		pos.patched = pos.patched || pos.first
		pos.noSlot = pos.noSlot || !stored
		d[param] = pos
	}
}

// writtenBack reports whether k, a field of the header at pos, is the
// byte a write-back replaced (spec evalKey reads the patched packet).
func (c *pmCtx) writtenBack(k vocab.FieldRef, pos headerPos) bool {
	return pos.patched && k.BitOffset/8 == writeBackOf(c.spec).ParentByteOff
}

// entryDists computes the header positions at the entry of every state,
// over all paths into it (a loop's back edge is one of them).
func (c *pmCtx) entryDists() []headerDist {
	states := c.machine.States
	dists := make([]headerDist, len(states))
	dists[c.machine.EntryIdx] = headerDist{layerStart: {first: true}}
	for work := []int{c.machine.EntryIdx}; len(work) > 0; work = work[1:] {
		s, out := states[work[0]], maps.Clone(dists[work[0]])
		for _, ex := range s.Extracts {
			c.trackExtract(out, ex, c.absorbed[work[0]])
			if _, ok := variableTailFor(c.spec, ex.HeaderName); ok && !c.deferPrimaryTail(ex.HeaderName) {
				out.move(unknownDist)
			}
		}
		for _, adv := range s.Advances {
			if adv.Kind == vocab.AdvanceOpLiteral {
				out.move(adv.LiteralBytes)
			} else {
				out.move(unknownDist)
			}
		}
		for _, succ := range emittedTargets(s.Trans) {
			switch {
			case succ < 0: // accept or reject
			case dists[succ] == nil:
				dists[succ] = maps.Clone(out)
				work = append(work, succ)
			case dists[succ].merge(out):
				work = append(work, succ)
			}
		}
	}
	return dists
}

// distAtEntry returns a copy of state idx's entry distances for the
// emitters to update; it is empty for a state no path reaches.
func (c *pmCtx) distAtEntry(idx int) headerDist {
	dist := headerDist{}
	maps.Copy(dist, c.headerDists[idx])
	return dist
}

// selectAddr captures how a transition-select key reads its byte.
// Two computed strategies plus an indirect one:
//
//  1. Inline: scratchStart=R0, scratchEnd=R1, offsetReg=R4 (offsetBase),
//     scalarReg=R5, dst=R3.
//  2. Callback: scratchStart=R4, scratchEnd=R5, offsetReg=R3,
//     scalarReg=R1, dst=R0.
//  3. Stash: read the pre-loaded byte from R10[stashKeySlots[i]] (used
//     when a preceding variable-length skip already moved offsetBase
//     past the header the key references). Chosen per key: a lookahead
//     key of the same select is still read at the cursor.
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
	dist          headerDist                       // where the field keys that are not stashed find their header
	loadSlot      func(slot int16) asm.Instruction // loads a main-frame stack slot into dst
}

// extracted records an extract of the state whose select is sel, and
// forgets the saved keys whose value it changed: those of the header just
// extracted again, and one its write-back replaced.
func (c *pmCtx) extracted(addr *selectAddr, sel *vocab.SelectOp, ex vocab.ExtractOp) {
	c.trackExtract(addr.dist, ex, false)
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
//   - stashed: the key byte was pre-loaded into a stack slot before
//     a preceding variable skip moved offsetReg; just LDX the slot
//     and JNE caseSkip.
//   - slot: the key's byte is in the layer's write-back slot.
//   - offsetIsConst: offsetReg is a verifier-known constant scalar
//     (no preceding variable advance), so the verifier admits direct
//     PTR_TO_PACKET arithmetic — emit Mov dst,scratchStart; Add
//     dst,offsetReg; LoadMem dst,dst,byteOff,Byte (3 insns). A
//     lookahead key first checks its bytes against scratchEnd.
//   - default (range offsetReg): emit foldOffsetIntoScalar +
//     boundedScalarLoad so the verifier accepts the load even when
//     offsetReg has accumulated a range from a preceding pkt.advance.
//
// caseSkip is the per-case fall-through (next case or default).
// addr.pktFailLabel receives bounds failures.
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
	if shape.slot != 0 {
		insns = append(insns, addr.loadSlot(shape.slot))
	} else if addr.offsetIsConst {
		insns = append(insns,
			asm.Mov.Reg(addr.dst, addr.scratchStart),
			asm.Add.Reg(addr.dst, addr.offsetReg),
		)
		if shape.byteOffsetFromR4 >= 0 {
			// A lookahead key reads bytes no extract has checked; past
			// the packet the scratch buffer holds a previous packet's.
			// Check the key's own bytes: a 24-bit key that ends the
			// frame matches, so it is read as 2 + 1 bytes, not a word.
			keyBytes := int32(shape.bits+7) / 8
			insns = append(insns,
				asm.Add.Imm(addr.dst, int32(shape.byteOffsetFromR4)+keyBytes),
				asm.JGT.Reg(addr.dst, addr.scratchEnd, addr.pktFailLabel),
			)
			if keyBytes == 3 {
				return append(insns,
					asm.LoadMem(addr.scalarReg, addr.dst, -1, asm.Byte),
					asm.LoadMem(addr.dst, addr.dst, -3, asm.Half),
					asm.HostTo(asm.BE, addr.dst, asm.Half),
					asm.LSh.Imm(addr.dst, 8),
					asm.Or.Reg(addr.dst, addr.scalarReg),
					asm.JNE.Imm(addr.dst, int32(value), caseSkip),
				)
			}
			insns = append(insns, asm.LoadMem(addr.dst, addr.dst, int16(-keyBytes), shape.loadSize))
		} else {
			insns = append(insns, asm.LoadMem(addr.dst, addr.dst, int16(shape.byteOffsetFromR4), shape.loadSize))
		}
	} else {
		insns = append(insns, foldOffsetIntoScalar(addr.scalarReg, addr.offsetReg, int32(shape.byteOffsetFromR4), addr.pktFailLabel)...)
		insns = append(insns, boundedScalarLoad(addr.dst, addr.scratchStart, addr.scalarReg, addr.scratchEnd, shape.loadSize, addr.pktFailLabel)...)
	}
	insns = append(insns, shape.normalize(addr.dst)...)
	insns = append(insns, asm.JNE.Imm(addr.dst, int32(value), caseSkip))
	return insns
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
		if k.Kind == vocab.SelectKeyField && (!known || pos.behind == unknownDist || c.writtenBack(k.Field, pos)) {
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
