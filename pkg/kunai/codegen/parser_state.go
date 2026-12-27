package codegen

import (
	"fmt"
	"maps"
	"slices"

	"github.com/cilium/ebpf/asm"

	"github.com/takehaya/bpf-ninja/pkg/kunai/ast"
	"github.com/takehaya/bpf-ninja/pkg/kunai/ir"
	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab"
)

// genParserMachine compiles a non-trivial vocab.ParseStateMachine into
// BPF instructions. The shape mirrors genStaticLayer for entry-state
// concerns (bounds, parent dispatch, predicates) and then walks the
// state graph, emitting one basic block per state.
//
// Transitions lower as follows:
//   - accept                   → Ja <doneLabel>            (fall through)
//   - reject                   → Ja dslReject
//   - direct  (target = idx)   → Ja <stateLabel(idx)>
//   - select  (cases + default)→ tuple-match cascade
//   - self-loop branch         → bpf_loop callback
//
// Self-loops are detected per state: when any branch of a state's
// transition points at the state itself, the loop body lives in a
// bpf2bpf callback that bpf_loop invokes max_iter times. The first
// iteration runs inline so dispatch and predicates remain in the main
// stream where the verifier can see them.
func genParserMachine(layer *ir.LayerInstance, layerIdx int, all []*ir.LayerInstance, qo queriedOptions, plan *accPlan, pc *predCtx) (asm.Instructions, asm.Instructions, error) {
	return genParserMachineOn(layer, layerIdx, all, qo, plan, pc, dslReject)
}

// genParserMachineOn is genParserMachine with the target of a failed
// parent dispatch made explicit: dslReject for a mandatory layer, the
// absent label for an optional one (genOptionalMachineLayer). The entry
// dispatch runs before any bounds check, slot store or advance, so the
// absent path leaves R4 and every slot as the previous layer left them.
// Failures past the dispatch (self-validation, bounds) still reject: the
// parent's constant already named this protocol (D-017).
func genParserMachineOn(layer *ir.LayerInstance, layerIdx int, all []*ir.LayerInstance, qo queriedOptions, plan *accPlan, pc *predCtx, dispatchFail string) (asm.Instructions, asm.Instructions, error) {
	return genParserMachineIter(layer, layerIdx, all, qo, plan, pc, dispatchFail, 0)
}

// genParserMachineIter is genParserMachineOn for one instance of a
// repeated parser-machine layer (`ipv4{1,2}`, genStaticMachineChain).
// Iteration 0 is the layer as usual. An iteration ≥ 1 is one more header
// of the same protocol: its labels carry the iteration number, its entry
// dispatch is the self edge against the previous iteration's header,
// whose entry the previous iteration left in the layer-entry slot, and
// its slots are written only after that dispatch succeeded, so a miss
// (the chain ends) leaves the previous instance's values in place. The
// slots are the layer's own, shared by every iteration: a where reference
// to the layer reads the last instance (spec resolveRef).
func genParserMachineIter(layer *ir.LayerInstance, layerIdx int, all []*ir.LayerInstance, qo queriedOptions, plan *accPlan, pc *predCtx, dispatchFail string, iter int) (asm.Instructions, asm.Instructions, error) {
	spec := layer.Spec
	m := spec.ParseStateMachine
	if m == nil {
		return nil, nil, fmt.Errorf("codegen: genParserMachine called with nil ParseStateMachine on %q", spec.Name)
	}

	// (name, Index) is unique across the program; layerIdx alone collides
	// when alternatives of one group share a protocol. Iterations ≥ 1 of a
	// repeated layer add their number; iteration 0 keeps the plain name.
	labelNS := fmt.Sprintf("dsl_pm_%s_%d_%d", spec.Name, layerIdx, layer.Index)
	r4IsRange := precedingLayersLeaveR4Range(all, layerIdx)
	if iter > 0 {
		labelNS = fmt.Sprintf("%s_i%d", labelNS, iter)
		// The previous iteration advanced R4 by its variable length.
		r4IsRange = true
	}
	prePreds, postPreds := splitPredicates(layer, plan)
	pmCtx := &pmCtx{
		prePreds:     prePreds,
		dispatchFail: dispatchFail,
		spec:         spec,
		machine:      m,
		layerIdx:     layerIdx,
		layer:        layer,
		all:          all,
		iter:         iter,
		labelNS:      labelNS,
		doneLabel:    labelNS + "_done",
		absorbed:     map[int]bool{},
		r4IsRange:    r4IsRange,
		queried:      qo,
		queriedAuxes: buildQueriedAuxNames(qo, layer),
		accPlan:      plan,
		pc:           pc,
	}
	// Pre-scan for multi-state self-loops. Each loop entry's siblings
	// inline into the entry's bpf_loop callback, so the per-state
	// emit loop below skips them — no standalone code, no landing
	// label.
	for i := range m.States {
		for sib := range vocab.MultiStateLoopAbsorbedStates(m.States, i) {
			pmCtx.absorbed[sib] = true
		}
	}

	var insns asm.Instructions
	var callbacks asm.Instructions

	for i := range m.States {
		if pmCtx.absorbed[i] {
			continue
		}
		body, cbs, err := pmCtx.emitState(i)
		if err != nil {
			return nil, nil, err
		}
		insns = append(insns, body...)
		callbacks = append(callbacks, cbs...)
	}

	// The done landing is reached from two source kinds: in-machine
	// Ja (R0 = scratch_start) and the bpf_loop reload path (R0 also
	// = scratch_start, just restored from ctx). R3 is killed by the
	// helper call, so a Mov R3,R3 noop here would be !read_ok —
	// pick R0 which is consistent on both paths.
	insns = append(insns, asm.Mov.Reg(asm.R0, asm.R0).WithSymbol(pmCtx.doneLabel))
	// Aux-stack walk layers (SRv6) re-anchor R4 at the next-header
	// position once every walk path has converged on the done landing.
	// No-op for every other protocol (returns nil).
	// The pre-walk predicates ride on the entry state's first extract; an
	// entry state that never reaches it would drop them silently.
	if len(prePreds) > 0 && !pmCtx.prePredsEmitted {
		return nil, nil, fmt.Errorf("%w: bracket predicates on %q: its parser entry state has no plain first extract to evaluate them after", ErrNotImplemented, spec.Name)
	}
	reanchor, err := pmCtx.emitAuxWalkTailReanchor()
	if err != nil {
		return nil, nil, err
	}
	insns = append(insns, reanchor...)
	// The folded brackets of a layer that may be absent are checked here,
	// on the present path only: every walk path, the D-029 malformed
	// landing included, converges on the done landing.
	if plan != nil && plan.inLayer && plan.layer == layer {
		check, err := emitAccMaskCheck(plan, qo, dslReject)
		if err != nil {
			return nil, nil, err
		}
		insns = append(insns, check...)
	}
	// Bracket predicates that must wait for aux-extract (splitPredicates:
	// every predicate of a write-back protocol, §13.4 / D-032, any
	// predicate indexing a push-counted stack, D-031, and any reading an
	// option the walk located) run here. The
	// emitters address fields from R4 at layer entry: park the post-walk
	// R4 in the (now free) bpf_loop offset slot, reload the entry offset
	// from the layer-entry slot, re-establish its bounds, and restore R4
	// after.
	if len(postPreds) > 0 {
		// Post-walk, the push counts are final and the option slots hold
		// where the walk found each option: let a static index into a
		// push-counted stack be guarded, and an option field be read, the
		// way a where clause does.
		entryAnchor := pmCtx.entryAnchor()
		pcPost := &predCtx{
			labels:     qo.labels,
			stackCount: func(f *ir.FieldRef) (int16, bool) { return qo.stackCountSlot(f.Layer, f.Aux.OutParam) },
			auxSlot:    qo.auxSlotFor,
			validSlot:  qo.validSlot,
			anchor:     &entryAnchor,
		}
		if pc != nil {
			pcPost.sets, pcPost.out = pc.sets, pc.out
		}
		preds, err := emitPredicates(postPreds, pcPost)
		if err != nil {
			return nil, nil, err
		}
		primaryHS, err := headerSize(spec)
		if err != nil {
			return nil, nil, err
		}
		insns = append(insns,
			asm.StoreMem(asm.R10, bpfLoopCtxOffsetSlot, offsetBase, asm.DWord),
			asm.LoadMem(offsetBase, asm.R10, bpfLoopCtxLayerEntrySlot, asm.DWord),
			asm.JGT.Imm(offsetBase, ScratchBufSize, dslReject),
		)
		insns = append(insns, emitBounds(primaryHS, dslReject)...)
		insns = append(insns, preds...)
		insns = append(insns, asm.LoadMem(offsetBase, asm.R10, bpfLoopCtxOffsetSlot, asm.DWord))
	}
	return insns, callbacks, nil
}

// pmCtx threads compile-time state (specs, layer index, label
// namespace) through the per-state emitters.
type pmCtx struct {
	// regionCounter is represented by an immutable end within a proven TLV loop.
	regionCounter string
	spec          *vocab.ProtocolSpec
	machine       *vocab.ParseStateMachine
	layerIdx      int
	layer         *ir.LayerInstance
	all           []*ir.LayerInstance
	// iter is the instance number inside a repeated layer
	// (genParserMachineIter); 0 for a layer emitted once.
	iter               int
	labelNS            string
	doneLabel          string
	selectCounterValue int
	// absorbed tracks state indices folded into a multi-state self-
	// loop callback — those states have no standalone emit because
	// their bodies live inside the loop entry's callback.
	absorbed map[int]bool
	// r4IsRange records whether R4 may carry a non-constant value at
	// the current emit point. Set when entering this layer if any
	// preceding layer's emit can leave R4 non-constant; raised mid-
	// state by emitStateBody as the per-state extracts/advances run.
	// Drives emitKeyCompare's fast-path / bounded-load choice.
	r4IsRange bool
	// queried is the demand walker's per-program option set; the
	// multi-state callback emits a flat slot-store prelude for every
	// option in this layer's slice (and only those). nil-safe.
	queried queriedOptions
	// prePreds are the bracket predicates evaluated right after the first
	// extract, before the walk (splitPredicates); the rest run after it.
	prePreds        []*ir.Predicate
	prePredsEmitted bool
	// dispatchFail is where a failed parent dispatch jumps (genParserMachineOn).
	dispatchFail string
	// queriedAuxes is the OutParam-name set for c.queried.of(c.layer)
	// — built once at pmCtx construction and consulted by the
	// TLV-walk dispatch elision predicate (caseRedundantWithDefault)
	// without rebuilding per dispatch site. nil when no options are
	// queried for this layer.
	queriedAuxes map[string]bool
	// accPlan, when non-nil and targeting this layer, switches the
	// multi-option TLV walk from the per-option position-recording path
	// (which the verifier rejects for >=2 options) to the accumulator
	// path: the per-iteration prelude collects a result bit per queried
	// option into a single slot. nil for every program that is not the
	// supported pure-AND-equality multi-option TCP shape (see acc.go).
	accPlan *accPlan
	// pc threads the host set-slot resolver + extraction accumulator so
	// bracket `field in @set` predicates on this layer can emit their
	// host-slot store. nil-safe.
	pc *predCtx
}

// precedingLayersLeaveR4Range scans the layers emitted before idx and
// reports whether any of them can advance R4 by a non-constant amount.
// Variable-layout specs (parser machine with pkt.advance / parser-
// machine sibling extracts / flag triggers), non-One quantifiers
// (`+`, `*`, `{n,m>1}`), and alt groups (per-alt size differences
// after convergence) all qualify.
func precedingLayersLeaveR4Range(all []*ir.LayerInstance, idx int) bool {
	for _, l := range all[:idx] {
		if layerLeavesR4Range(l) {
			return true
		}
	}
	return false
}

// layerEntryIsRange reports whether the entry offset layer `idx` records
// in its slots is a range scalar: something before it is variable, or
// the layer itself is a repeated variable-length layer whose last
// instance starts past the first instance's variable length
// (genStaticMachineChain). A dispatch against that layer's entry (the
// layer after `ipv4{1,2}`) then needs the bounded idiom; a constant
// entry keeps the fast path.
func layerEntryIsRange(all []*ir.LayerInstance, idx int) bool {
	if idx < 0 || idx >= len(all) {
		return false
	}
	if precedingLayersLeaveR4Range(all, idx) {
		return true
	}
	l := all[idx]
	return l != nil && l.Spec != nil && l.Spec.HasVariableLayout() && isMachineChain(l)
}

func layerLeavesR4Range(l *ir.LayerInstance) bool {
	if l.Quant != ast.QuantOne {
		return true
	}
	if l.Alternation != nil {
		// Each alt body advances R4 by its own size, so even when
		// uniformAltPrefixSize pins the dispatch anchor R4 after
		// convergence reflects whichever alt won.
		return true
	}
	if l.Spec != nil && l.Spec.HasVariableLayout() {
		return true
	}
	return false
}

func (c *pmCtx) stateLabel(idx int) string {
	return fmt.Sprintf("%s_%s", c.labelNS, c.machine.States[idx].Name)
}

func (c *pmCtx) selfLoopCbSym(idx int) string {
	return fmt.Sprintf("%s_%s_cb", c.labelNS, c.machine.States[idx].Name)
}

func (c *pmCtx) selfLoopBreak(idx int) string {
	return c.selfLoopCbSym(idx) + "_break"
}

// emitState lowers one state into a basic block. The entry state
// fronts the layer's parent dispatch and predicates; non-entry states
// receive a Ja landing so other states can reach them.
func (c *pmCtx) emitState(stateIdx int) (asm.Instructions, asm.Instructions, error) {
	state := c.machine.States[stateIdx]
	isEntry := stateIdx == c.machine.EntryIdx

	var insns asm.Instructions
	if isEntry {
		// Sentinel-init each queried option's dynamic offset slot so
		// where-time access can detect "option not extracted in this
		// packet" via JEq sentinel (the TLV-walk callback's prelude
		// overwrites the slot only when the matching kind byte runs), and
		// zero the push counts and the accumulator. An optional layer
		// initialises them before its dispatch: the absent path skips the
		// machine, and a reader of these slots (the accumulator mask
		// check) must still find them defined and empty.
		dynInit, err := c.emitDynamicAuxSentinelInit()
		if err != nil {
			return nil, nil, err
		}
		// The region counts as well formed until the walk faults.
		dynInit = append(dynInit, c.emitValidFlag(1)...)
		recInit, err := c.emitRecordedAuxInit()
		if err != nil {
			return nil, nil, err
		}
		dynInit = append(dynInit, recInit...)
		// An iteration ≥ 1 of a repeated layer must not: a miss there ends
		// the chain and the slots keep the previous instance's values.
		optional := missIsNotReject(c.dispatchFail) && c.iter == 0
		if optional {
			insns = append(insns, dynInit...)
			insns = append(insns, c.emitWriteBackSlotZero()...)
		}
		di, err := c.emitEntryDispatch()
		if err != nil {
			return nil, nil, err
		}
		insns = append(insns, di...)
		// Layer-entry slot lifecycle (fp[bpfLoopCtxLayerEntrySlot]):
		//
		//   1. Parent emitted its layer body and stored its own entry
		//      offsetBase to the slot — either here for parser-machine
		//      parents, or in genStaticLayer for OPT parents.
		//   2. emitEntryDispatch (just above) reads that slot to
		//      anchor `parent.field == const` reads on the parent's
		//      primary header, regardless of how far the parent has
		//      advanced R4.
		//   3. We now overwrite the slot with our own entry offsetBase
		//      so OUR children can do step 2 against us.
		//
		// The slot is single-purpose (reused per layer). Step 2 must
		// happen before step 3 — emitEntryDispatch above is the only
		// reader that would observe the parent value, so the order is
		// load-bearing. The slot doubles as bpf_loop ctx field 24, so
		// self-loop callbacks read it via R2+bpfLoopCbCtxLayerEntryField.
		insns = append(insns, asm.StoreMem(asm.R10, bpfLoopCtxLayerEntrySlot, offsetBase, asm.DWord))
		if wb := writeBackOf(c.spec); wb != nil {
			// Seed the write-back slot with the primary header's own byte so
			// a packet without extension headers dispatches on it; the walk
			// overwrites it per extension (emitVariableTrail). After the
			// dispatch, like the entry slots: a missed later instance of a
			// repeated layer keeps the previous instance's value, and the
			// absent path of an optional layer keeps the zero written above.
			// The bounded load rejects a header cut short: the dispatch
			// already matched, so that is a reject, not an absence (D-005).
			slot, ok := c.queried.writeBackSlot(c.layer)
			if !ok {
				return nil, nil, fmt.Errorf("codegen: %s declares a write-back but no slot was planned", c.layer.DisplayName())
			}
			insns = append(insns, emitFieldLoad(r4Anchor(), wb.ParentByteOff, asm.Byte)...)
			insns = append(insns, asm.StoreMem(asm.R10, slot, asm.R3, asm.DWord))
		}
		if c.layer.NeedsRuntimeOffset {
			// Independent of the single-shared bpfLoopCtxLayerEntrySlot
			// above (which the next layer's dispatch overwrites): store
			// R4 to this layer's per-layer entry slot so where /
			// capture / option-walk emitted later in the program can
			// recover the layer's start regardless of how far the
			// parser machine advances R4 inside its own body.
			slotEntry, err := c.queried.entrySlot(c.layer)
			if err != nil {
				return nil, nil, err
			}
			insns = append(insns, asm.StoreMem(asm.R10, slotEntry, offsetBase, asm.DWord))
		}
		if !optional {
			insns = append(insns, dynInit...)
		}
		// Zero each declared ParserCounter slot. Counters are
		// machine-local; the slot must hold a known value before any
		// is_zero() reaches it so the verifier accepts the load.
		ctrInit, err := c.emitCounterSlotInit()
		if err != nil {
			return nil, nil, err
		}
		insns = append(insns, ctrInit...)
	} else {
		insns = append(insns, landingNoop(c.stateLabel(stateIdx)))
	}

	body, cbs, err := c.emitStateBody(state, stateIdx, isEntry)
	if err != nil {
		return nil, nil, err
	}
	insns = append(insns, body...)
	return insns, cbs, nil
}

// pmHasWriteBack reports whether any aux header of the protocol writes
// back into the primary header (`@kunai_writeback`), in which case bracket
// predicates must wait for the walk to finish (D-032).
func pmHasWriteBack(spec *vocab.ProtocolSpec) bool { return writeBackOf(spec) != nil }

// writeBackOf returns the write-back an aux header of the protocol
// declares, nil when there is none. The loader admits one target field per
// protocol (resolveHeaderWritebackTargets), so the first hit is the only one.
func writeBackOf(spec *vocab.ProtocolSpec) *vocab.WriteBackSpec {
	if spec == nil {
		return nil
	}
	for _, a := range spec.HeaderAnnotations {
		if a != nil && a.WriteBack != nil {
			return a.WriteBack
		}
	}
	return nil
}

// bindWriteBackSlot points a variable tail's write-back at this layer's
// slot; a tail without a write-back is left alone.
func (c *pmCtx) bindWriteBackSlot(vt *variableTailSkip) error {
	if vt.WriteBack == nil {
		return nil
	}
	slot, ok := c.queried.writeBackSlot(c.layer)
	if !ok {
		return fmt.Errorf("codegen: %s declares a write-back but no slot was planned", c.layer.DisplayName())
	}
	vt.WriteBack.Slot = slot
	return nil
}

// entryAnchor is the R4 anchor of a predicate that runs with R4 at the
// layer's entry, carrying the write-back overlay when the layer has one
// so a read of the written-back byte comes from the slot (D-032).
func (c *pmCtx) entryAnchor() layerAnchor {
	return c.queried.withWriteBackOverlay(r4Anchor(), c.layer)
}

// emitWriteBackSlotZero defines the write-back slot of an optional layer
// before its dispatch, like the other slot families (dynamic-aux
// sentinels, valid flag): the absent path never reads it (every reader
// sits behind the absent-layer guard), but a defined slot keeps that an
// invariant rather than a per-reader obligation. Nothing when the layer
// has no write-back.
func (c *pmCtx) emitWriteBackSlotZero() asm.Instructions {
	if writeBackOf(c.spec) == nil {
		return nil
	}
	slot, ok := c.queried.writeBackSlot(c.layer)
	if !ok {
		return nil
	}
	return asm.Instructions{asm.Mov.Imm(asm.R3, 0), asm.StoreMem(asm.R10, slot, asm.R3, asm.DWord)}
}

// splitPredicates divides the layer's bracket predicates by when they can
// run: `pre` right after the first extract, `post` after the parser walk.
// A write-back protocol defers them all (they must see the written-back
// primary header, D-032); otherwise only a predicate indexing a
// push-counted stack waits, since its count is final only after the walk
// (D-031; gtp[exts[0].…]), as does one reading an option or another aux
// the walk locates (tcp[mss.value …]: the slot holds the position only
// after the walk), and the others still reject before the walk.
// Predicates are a conjunction, so the split does not change the verdict.
//
// A predicate the accumulator plan folded into the walk (acc.go) is in
// neither list: the mask check tests it, after the chain, or at this
// layer's done landing for an inLayer plan.
func splitPredicates(layer *ir.LayerInstance, plan *accPlan) (pre, post []*ir.Predicate) {
	preds := layer.Predicates
	if plan != nil && plan.layer == layer && len(plan.folded) > 0 {
		preds = slices.DeleteFunc(slices.Clone(preds), func(p *ir.Predicate) bool { return plan.folded[p] })
	}
	if pmHasWriteBack(layer.Spec) {
		return nil, preds
	}
	for _, p := range preds {
		if needsPushCount(p.Field) || p.Kind == ast.PredValid || locatedBySlot(p.Field) {
			post = append(post, p)
		} else {
			pre = append(pre, p)
		}
	}
	return pre, post
}

// emitEntryDispatch runs the parent-protocol dispatch once at machine
// entry, identical in shape to genStaticLayer's QuantOne dispatch.
func (c *pmCtx) emitEntryDispatch() (asm.Instructions, error) {
	if c.iter > 0 {
		return c.emitSelfEdgeDispatch()
	}
	if c.layerIdx == 0 || c.layer.Dispatch == nil {
		return nil, nil
	}
	if c.pc.dispatchDone(c.layer) {
		// The alternation guard ran this dispatch; only the join stays.
		return dispatchJoin(c.layerIdx, c.all)
	}
	di, err := genParentDispatch(c.layer, c.layerIdx, c.all, c.queried, c.r4IsRange, layerEntryIsRange(c.all, c.layerIdx-1), c.dispatchFail)
	if err != nil {
		return nil, err
	}
	join, err := dispatchJoin(c.layerIdx, c.all)
	if err != nil {
		return nil, err
	}
	return append(di, join...), nil
}

// emitSelfEdgeDispatch is the entry dispatch of an iteration ≥ 1 of a
// repeated parser-machine layer: the previous header of the same protocol
// names this one through the declared self edge (KUNAI_IPV4_IPV4_PROTOCOL).
// genFieldDispatch reads the field from the previous iteration's entry,
// which it left in the layer-entry slot; from iteration 2 on that entry is
// a range scalar (the first header's variable length lies in between).
// No dispatch join is emitted: the join of this layer belongs to
// iteration 0 and the absent edge of the next layer.
func (c *pmCtx) emitSelfEdgeDispatch() (asm.Instructions, error) {
	selfConst := c.spec.SelectDispatchConst(c.spec.Name)
	if selfConst == nil {
		return nil, fmt.Errorf("%w: repeated %q has no self-dispatch const (resolver bug)", ErrNotImplemented, c.spec.Name)
	}
	via := &ir.LayerInstance{Spec: c.spec, Dispatch: &ir.DispatchChoice{Type: selfConst.Type, Const: selfConst}}
	hs, err := headerSize(c.spec)
	if err != nil {
		return nil, err
	}
	parentEntryIsRange := precedingLayersLeaveR4Range(c.all, c.layerIdx) || c.iter >= 2
	return genDispatch(via, c.layer, hs, c.queried, c.r4IsRange, parentEntryIsRange, c.dispatchFail)
}

// emitStateBody emits one state's extracts + transition. When the
// state self-loops, the inline body forms the first iteration; the
// bpf_loop call follows for iterations 1..MaxDepth.
//
// A field key is read at its header's distance behind the cursor
// (vocab.HeaderDist). Once a variable-length skip moves offsetBase that
// distance is unknown, so the key's byte (post-mask, post-shift) is
// stashed into a kunai-internal stack slot BEFORE the skip runs and the
// transition select loads it from there. A lookahead key is read by the
// select itself, at the cursor the whole state body left.
func (c *pmCtx) emitStateBody(state *vocab.ParseState, stateIdx int, isEntry bool) (asm.Instructions, asm.Instructions, error) {
	selfLoop := transitionRefsState(state.Trans, stateIdx)
	// Without a sibling to come back from it is a plain select, unless its
	// counter bounds the declared region, whose end the loop lowering knows.
	if vocab.IsMultiStateLoopEntry(c.machine.States, stateIdx) &&
		(selectsOnCounter(state.Trans.Select) || len(vocab.MultiStateLoopAbsorbedStates(c.machine.States, stateIdx)) > 0) {
		return c.emitMultiStateLoopEntry(state, stateIdx)
	}

	b := inlineStateBody{c: c, state: state, addr: inlineSelectAddr, fixedHs: state.OffsetAtEntry}
	b.addr.dist = distAtEntry(state)
	for i, ex := range state.Extracts {
		if err := b.extract(ex, isEntry && i == 0); err != nil {
			return nil, nil, err
		}
	}
	if err := b.counters(); err != nil {
		return nil, nil, err
	}
	if err := b.advances(); err != nil {
		return nil, nil, err
	}
	insns, addr := b.insns, b.addr

	// Only the inline path can read R4 as a constant: callback paths run
	// under bpf_loop where R4 always reloads as a range scalar. So
	// offsetIsConst is meaningful only here.
	addr.offsetIsConst = !c.r4IsRange && state.OffsetAtEntry != vocab.UnknownDist

	if !selfLoop {
		trans, err := c.emitTransitionWithSelfRewrite(state.Trans, stateIdx, "", addr)
		if err != nil {
			return nil, nil, err
		}
		return append(insns, trans...), nil, nil
	}

	// Self-loop: the inline body just ran iteration 0. Emit the
	// transition with the self-target rewritten to "fall through into
	// the loop call"; non-self targets jump out as usual.
	loopEnter := fmt.Sprintf("%s_%s_loop", c.labelNS, state.Name)
	trans, err := c.emitTransitionWithSelfRewrite(state.Trans, stateIdx, loopEnter, addr)
	if err != nil {
		return nil, nil, err
	}
	insns = append(insns, trans...)
	insns = append(insns, landingNoop(loopEnter))

	loopCall, callback, err := c.emitSelfLoop(state, stateIdx)
	if err != nil {
		return nil, nil, err
	}
	insns = append(insns, loopCall...)
	return insns, callback, nil
}

// emitMultiStateLoopEntry lowers a state that enters a multi-state loop:
// a counter-driven bulk advance when the walk can fall back to one,
// otherwise the combined bpf_loop, after rejecting the option demand the
// verifier cannot follow.
func (c *pmCtx) emitMultiStateLoopEntry(state *vocab.ParseState, stateIdx int) (asm.Instructions, asm.Instructions, error) {
	if c.canFallbackToBulkAdvance(stateIdx) {
		return c.emitCounterDrivenBulkAdvance(state, stateIdx)
	}
	// Querying >=2 options of a length-byte TLV layer (TCP
	// options) records N option positions into N distinct stack
	// slots; the verifier then tracks the cross-product of which
	// slot holds which position across the walk and blows its 1M
	// instruction-processing budget (rejected on every kernel and
	// host).
	//
	// The accumulator lowering (acc.go) sidesteps that for the
	// supported shape — a pure conjunction of `<option.field> ==
	// <const>` over the queried options — by collecting one RESULT
	// BIT per leaf into a single slot instead of N positions into N
	// slots, so exactly one recorded slot survives and the walk
	// converges. When the plan is active for this layer take that
	// path; the per-iteration prelude reads the live option field and
	// ORs its match bit into the accumulator.
	//
	// Without an active plan, reject >=2 length-byte options at compile
	// time with a clear diagnostic rather than emit bytecode the
	// verifier will refuse. One option per filter still works on the
	// normal path.
	if options := c.queried.optionDemand(c.layer); c.isLengthByteOptionLoop(stateIdx) && len(options) >= 2 && c.accPlan.atomsFor(c.layer) == nil {
		if c.pc != nil && c.pc.accWhy != "" {
			return nil, nil, fmt.Errorf("%w: %q reads %d distinct options, and they cannot fold into one accumulator: %s", ErrNotImplemented, c.spec.Name, len(options), c.pc.accWhy)
		}
		return nil, nil, fmt.Errorf("%w: querying %d distinct options of %q in one filter is supported only when every read of them is an `<option>.<field> == <const>` equality, in the bracket or ANDed at the top level of the where clause (at most %d, where multiple fields on one option each count); rewrite the reads to that form — no `!=`, no ordering, no `in` — or query a single option", ErrNotImplemented, len(options), c.spec.Name, accMaxAtoms)
	}
	// Accumulator queries lower to one combined bpf_loop: the per-
	// iteration cursor and accumulator forgets (emitAccPrelude /
	// emitMultiStateCallback) make it converge for any option count, so
	// a single TLV re-scan carries every queried option. The callback's
	// branch-count guard is exempted for this converging shape (see
	// emitMultiStateCallback).
	return c.emitMultiStateSelfLoop(state, stateIdx)
}

// inlineStateBody accumulates the inline lowering of one state's
// extracts, counter ops and advances for emitStateBody, in that order.
type inlineStateBody struct {
	c     *pmCtx
	state *vocab.ParseState
	insns asm.Instructions
	// addr is where the state's transition select reads its keys: live
	// off R4, except for the field keys a variable-length skip forced into
	// the stash slots. Its dist follows the cursor through the state.
	addr selectAddr
	// Running byte distance from layer-entry to R4, vocab.UnknownDist
	// behind a variable-length skip. Updated as each extract emits its
	// post-bounds Add.Imm; the Counters block reads the post-extract
	// value to anchor primary-header byte loads.
	fixedHs int
}

// extract emits one extract of the state: its bounds check, the advance
// past the header, the header's variable tail and the stack push count.
// The layer's pre-walk predicates follow the bounds check of the entry
// state's first extract (firstOfEntry).
func (b *inlineStateBody) extract(ex vocab.ExtractOp, firstOfEntry bool) error {
	c := b.c
	exInsns, err := c.emitExtract(ex)
	if err != nil {
		return err
	}
	b.insns = append(b.insns, exInsns...)
	if firstOfEntry && len(c.prePreds) > 0 {
		// Predicates that neither a write-back nor a push count can
		// affect run here, before the walk (byte-identical bytecode
		// to the pre-D-032 layout, and a mismatch rejects before the
		// walk).
		preds, err := emitPredicates(c.prePreds, c.pc)
		if err != nil {
			return err
		}
		c.prePredsEmitted = true
		b.insns = append(b.insns, preds...)
	}
	hs := ex.HeaderSize / 8
	wb, err := c.emitWriteBack(ex, inlineCounterEnv(), dslReject)
	if err != nil {
		return err
	}
	b.insns = append(b.insns, wb...)
	b.insns = append(b.insns, c.emitRecordAux(ex, inlineCounterEnv())...)
	b.insns = append(b.insns, emitAdvance(hs))
	if b.fixedHs != vocab.UnknownDist {
		b.fixedHs += hs
	}
	c.extracted(&b.addr, b.state.Trans.Select, ex)
	if vt, ok := variableTailFor(c.spec, ex.HeaderName); ok {
		if err := b.variableTail(hs, vt); err != nil {
			return err
		}
		b.fixedHs = vocab.UnknownDist
	}
	// Count the push once the whole entry (fixed part and tail) is in
	// bounds — the same point the self-loop callback counts at.
	b.insns = append(b.insns, c.emitStackPushCount(ex, asm.R3,
		func(slot int16) asm.Instruction { return asm.LoadMem(asm.R3, asm.R10, slot, asm.DWord) },
		func(slot int16) asm.Instruction { return asm.StoreMem(asm.R10, slot, asm.R3, asm.DWord) })...)
	return nil
}

// variableTail skips the variable tail `vt` of the header just extracted
// (`hs` bytes), after stashing the select's field keys (stashKeys).
func (b *inlineStateBody) variableTail(hs int, vt variableTailSkip) error {
	c := b.c
	if err := c.bindWriteBackSlot(&vt); err != nil {
		return err
	}
	if b.state.Trans.Kind == vocab.TransSelect {
		if err := b.stashKeys(); err != nil {
			return err
		}
	}
	return b.variableSkip(behindCursor(hs), vt)
}

// stashKeys saves the select's field keys that can be read here, before
// a variable-length skip moves R4 (see emitStateBody).
func (b *inlineStateBody) stashKeys() error {
	// Inline ABI: R0/R1 are scratch_start/end, R4 is the
	// running offset (offsetBase). Use R3 as the load
	// destination / pointer scratch and R5 as the scalar
	// scratch.
	insns, err := b.c.emitStashSelectKeys(b.state.Trans.Select, &b.addr, stashEnv{
		addrReg:      asm.R3,
		scalarReg:    asm.R5,
		offset:       offsetBase,
		scratchStart: asm.R0,
		scratchEnd:   asm.R1,
	}, dslReject)
	if err != nil {
		return err
	}
	b.insns = append(b.insns, insns...)
	b.addr.labelTag = "vcase"
	return nil
}

// variableSkip emits the variable-length advance `vt`, whose length byte
// lies in the header at `at`. No header is at a known distance behind R4
// after it.
func (b *inlineStateBody) variableSkip(at headerAt, vt variableTailSkip) error {
	skip, err := emitVariableTrailInline(at, vt, dslReject)
	if err != nil {
		return err
	}
	b.insns = append(b.insns, skip...)
	b.c.r4IsRange = true
	b.addr.dist.Move(vocab.UnknownDist)
	return nil
}

// counters emits the state's counter ops.
//
// Counter ops precede advances, matching the supported source order. A
// set reads its length off the primary header, at the layer's start.
func (b *inlineStateBody) counters() error {
	env := inlineCounterEnv()
	for _, op := range b.state.Counters {
		at := headerAt{behind: b.fixedHs, base: env.stackBase, slotOff: env.resolveSlot(bpfLoopCtxLayerEntrySlot)}
		if op.Kind == vocab.CounterOpDecrement && op.DecrementFieldName != "" {
			var err error
			if at, err = b.c.headerAt(b.state, op.DecrementTarget, b.addr.dist, env); err != nil {
				return err
			}
		}
		body, err := b.c.emitCounterOp(op, at, env, dslReject)
		if err != nil {
			return err
		}
		b.insns = append(b.insns, body...)
	}
	return nil
}

// advances emits the state's pkt.advance ops.
//
// Per-AdvanceOp emit: pkt.advance(...) has three template
// variants the loader has already lowered. Field and Lookahead
// templates share the variableTailSkip path; they differ only in
// where the length byte lies (headerAt vs the cursor).
// Literal templates are a fixed bounds-checked Add.Imm.
func (b *inlineStateBody) advances() error {
	c := b.c
	for _, adv := range b.state.Advances {
		// An is_zero select reads its counter slot, wherever R4 is.
		if adv.Kind != vocab.AdvanceOpLiteral && b.state.Trans.Kind == vocab.TransSelect && !b.state.Trans.Select.IsCounterIsZero() {
			if err := b.stashKeys(); err != nil {
				return err
			}
		}
		switch adv.Kind {
		case vocab.AdvanceOpField:
			at, err := c.headerAt(b.state, adv.Target, b.addr.dist, inlineCounterEnv())
			if err != nil {
				return err
			}
			vt := variableTailSkipFromHeaderLength(adv.Skip)
			if err := b.variableSkip(at, vt); err != nil {
				return err
			}
		case vocab.AdvanceOpLookahead:
			vt := variableTailSkipFromHeaderLength(adv.Skip)
			if err := b.variableSkip(behindCursor(0), vt); err != nil {
				return err
			}
			// It must move past the length byte (D-028); R5 still holds
			// the length.
			b.insns = append(b.insns, asm.JLE.Imm(asm.R5, int32(vt.LenFieldByteOff), dslReject))
		case vocab.AdvanceOpLiteral:
			b.insns = append(b.insns, emitBounds(adv.LiteralBytes, dslReject)...)
			b.insns = append(b.insns, emitAdvance(adv.LiteralBytes))
			b.addr.dist.Move(adv.LiteralBytes)
		default:
			return fmt.Errorf("%w: unknown AdvanceOp kind %d", ErrNotImplemented, adv.Kind)
		}
	}
	return nil
}

// headerAt locates the latest header of param for a reader of one of its
// bytes, where the headers lie as dist says (vocab Locate): behind the
// cursor, off the layer's entry slot, or at its recorded position
// (vocab.ParseStateMachine.PositionReads).
func (c *pmCtx) headerAt(state *vocab.ParseState, param string, dist vocab.HeaderDist, env counterEnv) (headerAt, error) {
	if _, ok := dist[param]; !ok {
		return headerAt{}, fmt.Errorf("%w: parser %s: state %q reads a field of %s, which no state on the way here extracts", ErrNotImplemented, c.spec.Name, state.Name, param)
	}
	behind, off := c.machine.Locate(dist, param)
	if behind != vocab.UnknownDist {
		return behindCursor(behind), nil
	}
	at := headerAt{behind: vocab.UnknownDist, base: env.stackBase, off: off}
	slot := bpfLoopCtxLayerEntrySlot
	if off == vocab.UnknownDist {
		var ok bool
		if slot, ok = c.queried.recordedSlot(c.layer, param); !ok {
			return headerAt{}, fmt.Errorf("codegen: state %q of %s reads a field of %s, whose position has no planned slot", state.Name, c.layer.DisplayName(), param)
		}
		at.off, at.recorded = 0, true
	}
	at.slotOff = env.resolveSlot(slot)
	return at, nil
}

// emitRecordedAuxInit marks each recorded position as absent before the
// machine runs; the extracts overwrite it (emitRecordAux).
func (c *pmCtx) emitRecordedAuxInit() (asm.Instructions, error) {
	names := c.queried.recorded[c.layer]
	return emitFillStackSlots(dynamicAuxSentinel, len(names), func(i int) (int16, error) {
		slot, ok := c.queried.recordedSlot(c.layer, names[i])
		if !ok {
			return 0, fmt.Errorf("codegen: %s of %s has no planned slot", names[i], c.layer.DisplayName())
		}
		return slot, nil
	})
}

// emitRecordAux stores the cursor as the position of the header `ex`
// extracts, when something reads it there (recordedNames). It runs after
// the extract's bounds check and before the cursor moves. A later extract
// of the same parameter overwrites it: the spec reads the latest view. A
// push records entry k when the stack holds k entries; env.scratchA and
// env.scratchB are clobbered.
func (c *pmCtx) emitRecordAux(ex vocab.ExtractOp, env counterEnv) asm.Instructions {
	store := func(slot int16) asm.Instruction {
		return asm.StoreMem(env.stackBase, env.resolveSlot(slot), env.offset, asm.DWord)
	}
	var insns asm.Instructions
	if slot, ok := c.queried.recordedSlot(c.layer, ex.OutParam); ok {
		insns = append(insns, store(slot))
	}
	count, ok := c.queried.stackCountSlot(c.layer, ex.OutParam)
	if !ex.IsStackPush || !ok {
		return insns
	}
	recorded := map[int]int16{}
	for k := range c.machine.StackRefs[ex.OutParam].Capacity {
		if slot, ok := c.queried.recordedSlot(c.layer, recordedEntry(ex.OutParam, k)); ok {
			recorded[k] = slot
		}
	}
	if len(recorded) == 0 {
		return insns
	}
	loadCount := asm.LoadMem(env.scratchB, env.stackBase, env.resolveSlot(count), asm.DWord)
	skip := fmt.Sprintf("%s_entry_skip_%d", c.labelNS, c.selectCounter())
	first, all := recorded[0]
	if n := len(recorded); n > 1 && all && recorded[n-1] == first+int16(8*(n-1)) {
		// Every entry has a slot: compute its address, for a branch per
		// slot would double the walk's states at each of them. The guard
		// bounds the store to the n slots, which it names for emitLoopCall.
		entry := asm.StoreMem(env.scratchA, env.resolveSlot(first), env.offset, asm.DWord)
		entry.Metadata.Set(storedSlotsKey{}, slotRange{first, n})
		return append(insns,
			loadCount,
			asm.JGE.Imm(env.scratchB, int32(n), skip),
			asm.LSh.Imm(env.scratchB, 3),
			asm.Mov.Reg(env.scratchA, env.stackBase),
			asm.Add.Reg(env.scratchA, env.scratchB),
			entry,
			landingNoop(skip),
		)
	}
	for _, k := range slices.Sorted(maps.Keys(recorded)) {
		next := fmt.Sprintf("%s_%d", skip, k)
		insns = append(insns, loadCount, asm.JNE.Imm(env.scratchB, int32(k), next), store(recorded[k]), landingNoop(next))
	}
	return insns
}

// emitWriteBack keeps the byte that the header at the cursor writes back
// into the primary header (@kunai_writeback) in the layer's slot, for a
// header without a variable tail; with one, emitVariableTrail does.
// env.scratchA and env.scratchB are clobbered.
func (c *pmCtx) emitWriteBack(ex vocab.ExtractOp, env counterEnv, failLabel string) (asm.Instructions, error) {
	ann := c.spec.HeaderAnnotations[ex.HeaderName]
	if ann == nil || ann.WriteBack == nil || ann.VariableTail != nil {
		return nil, nil
	}
	slot, ok := c.queried.writeBackSlot(c.layer)
	if !ok {
		return nil, fmt.Errorf("codegen: %s declares a write-back but no slot was planned", c.layer.DisplayName())
	}
	insns := foldOffsetIntoScalar(env.scratchB, env.offset, int32(ann.WriteBack.SourceByteOff), failLabel)
	insns = append(insns, boundedScalarLoad(env.scratchA, env.scratchStart, env.scratchB, env.scratchEnd, asm.Byte, failLabel)...)
	return append(insns, asm.StoreMem(env.stackBase, env.resolveSlot(slot), env.scratchA, asm.DWord)), nil
}

// emitExtract emits the bounds check for one ExtractOp. The actual
// advance is emitted by the caller (so it can interleave predicates
// in between).
func (c *pmCtx) emitExtract(ex vocab.ExtractOp) (asm.Instructions, error) {
	if ex.HeaderSize%8 != 0 {
		return nil, fmt.Errorf("%w: parser machine extract on %q is %d bits (not byte-aligned)", ErrNotImplemented, ex.HeaderName, ex.HeaderSize)
	}
	hs := ex.HeaderSize / 8
	return emitBounds(hs, dslReject), nil
}
