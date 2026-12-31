// Package codegen emits BPF instructions for a resolved DSL program.
//
// The output is a target-portable filter subprogram: a contiguous
// instruction stream that reads packet bytes from a host-supplied
// scratch buffer and writes accept/reject into a host-visible
// register. The kunai library itself does not bind to XDP, tc, or
// any specific BPF attach point; that wiring is the host's
// responsibility (see pkg/kunai/host/ for canonical adapters).
//
// # ABI contract (kunai ↔ host)
//
// The host wraps codegen output with a prologue / epilogue that
// honours the following register and label conventions:
//
//   - Incoming registers (host MUST set before jumping into the
//     filter):
//
//   - R0 = first byte of the packet window (scratch buffer start)
//
//   - R1 = one past the last readable byte (scratch buffer end);
//     used for bounds checks
//
//   - R9 = packet length (= R1 - R0, or full frame length when scratch
//     clamps R1); used by capture sizing and as the default source of
//     `pkt_len()` when LangCaps.PacketLenFetcher is nil. Never written
//     by kunai.
//
//   - Outgoing contract (filter writes before reaching its end):
//
//   - R2 = 1 on accept, 0 on reject. On accept, Output.Values gives
//     the locations of any requested value results. For these requests
//     the host supplies a window of at most ScratchBufSize bytes.
//
//   - Control reaches the "filter_result" label so the host can
//     branch on R2 to its own accept / drop logic.
//
//   - Reserved (kunai-internal):
//
//   - R3, R5 are freely clobbered by codegen as scratch.
//
//   - R4 ("offsetBase") tracks the current layer's byte offset
//     into the scratch buffer; codegen adds a constant on each
//     layer advance.
//
//   - Stack offsets [-56 .. -176] (arith spill) and [-208 .. -176]
//     (bpf_loop ctx) belong to codegen. See KunaiStackTop's docblock
//     for the full layout.
//
//   - Untouched: R6-R9 are callee-saved from kunai's perspective.
//     The host uses them for attach-point values (ctx, data, data_end
//     or bpf-ninja's orig_len, the packet length). The main stream never
//     writes them and calls no BPF function; TestGolden in
//     pkg/kunai/dsltest checks this over the golden corpus. TLV
//     callbacks may use R6/R7 locally; the BPF call ABI preserves the
//     caller's values.
//
// # Action atoms (host capability)
//
// `where action == NAME` clauses depend on the host being able to
// materialise an "action" value (e.g. an XDP retval, a tc verdict)
// at filter evaluation time. The host signals this by passing a
// non-nil Capabilities.Action map and a matching ActionFetcher.
// Hosts that cannot expose an action value pass the zero
// Capabilities and the resolver rejects any action atom early.
//
// On success control falls through "filter_result" with R2 = 1; on
// any layer, dispatch, or predicate failure it jumps to dslReject,
// which sets R2 = 0 and also falls through "filter_result".
package codegen

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"

	"github.com/takehaya/bpf-ninja/pkg/kunai/ast"
	"github.com/takehaya/bpf-ninja/pkg/kunai/ir"
	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab"
)

// PositionedError prepends an ast.Position (line:col) to an existing
// error so codegen diagnostics line up with the source they came
// from. Inner errors stay reachable via Unwrap, so
// errors.Is(err, ErrNotImplemented) keeps working through the
// position prefix.
//
// Invariant: the inner-most position wins. withPos is a no-op when
// the chain already carries a PositionedError, so a per-predicate
// wrap is preserved across the genLayer / genCondition wrappers
// that would otherwise stamp the enclosing layer's position.
//
// A PositionedError with a zero Pos prints just the wrapped message
// (no "0:0:" eyesore) for the rare case a caller wraps without a
// known source location.
type PositionedError struct {
	Pos     ast.Position
	Wrapped error
}

func (e *PositionedError) Error() string {
	if e.Pos.Line == 0 {
		return e.Wrapped.Error()
	}
	return fmt.Sprintf("%s: %s", e.Pos, e.Wrapped.Error())
}

func (e *PositionedError) Unwrap() error { return e.Wrapped }

// withPos wraps err in a PositionedError. See PositionedError's doc
// for the inner-most-wins invariant.
func withPos(err error, pos ast.Position) error {
	if err == nil {
		return nil
	}
	var pe *PositionedError
	if errors.As(err, &pe) {
		return err
	}
	return &PositionedError{Pos: pos, Wrapped: err}
}

// ErrNotImplemented is returned by Gen when a resolved program is
// well-typed but the BPF emitter does not cover its shape. It is an
// implementation limit, not a property of the filter: spec vectors
// that Go refuses carry goStatus := .notImplemented in spec/lean.
// Type errors, vocabulary load errors and ErrVlanInMetadata are
// reported separately.
//
// Every return site wraps it with a reason; callers match it with
// errors.Is and show the wrapped message. The reasons are many and
// this is not an inventory of them; for example:
//
//   - language shapes without an emitter: field-list capture,
//     a bracket predicate on an option or stack entry located by the
//     parser's walk, a quantified alternation group, more than
//     altCountCap alternatives, a quantifier on a variable-length layer
//     without a parser machine, a machine-chain bound above
//     staticMachineChainCap;
//   - where a layer may sit: an optional layer whose absence cannot
//     be told (no dispatch to peek, a no-check dispatch, a
//     variable-length layer with a chain-end rule), an alternation
//     first in the chain or after optional layers that dispatch it
//     differently, an alternative without a distinguishing dispatch,
//     a layer after a variable-length one whose end cannot be found;
//   - widths and alignment: fields off byte boundaries or wider than
//     8 bytes outside the 128-bit paths, slices wider than 64 bits
//     outside the comparisons the resolver splits, a slice of an
//     option field across 9 bytes, a network literal on a field of
//     another width or on a slice off byte boundaries, `in [...]` on a
//     field above 64 bits that is not an address;
//   - resource caps: arith nesting above maxArithDepth, bpf_loop
//     iteration caps, the 512-byte stack plan, the callback
//     branch-count tripwire, option reads that do not fold into one
//     accumulator;
//   - offsets known only at runtime on a path that needs a constant;
//   - host capabilities the Capabilities do not grant (`in @set`,
//     `action ==`);
//   - vocabulary shapes the lowering does not cover: parser-machine
//     select keys and advances, missing self-dispatch constants,
//     dynamic-index sources.
//
// A few sites guard internal invariants ("resolver bug", "unknown ...
// kind") and should be unreachable. The user-facing lists are
// docs/ja/dsl-limits.md §7.1, docs/ja/dsl-resolver.md §3.7, and
// docs/ja/dsl-types.md §8.8 and §9.
var ErrNotImplemented = errors.New("dsl codegen is not yet fully implemented")

// ErrVlanInMetadata is the type error for a mandatory vlan or qinq layer
// at a host with HostLayout.VlanInMetadata: the kernel moves the outer
// tag of either kind into skb metadata, so the language requires the
// layer to be optional there. It is a property of the filter and the
// host, not a codegen gap, so it does not wrap ErrNotImplemented.
var ErrVlanInMetadata = errors.New("VLAN tag layer must be optional at this host")

// CaptureInfo summarises the compile-time capture configuration that
// the program wrapper must honour. A zero value means "no DSL capture
// clause was seen" — the caller should fall back to its existing
// default (e.g. libpcap's 1500-byte snaplen).
type CaptureInfo struct {
	// MaxCapLen is the packet prefix length the wrapper should emit to
	// the perf buffer. Zero preserves the caller default.
	MaxCapLen int
	// CaptureAll reports a `capture all` clause: the host captures the
	// whole packet, which is its default length unless MaxCapLen, from
	// the other clauses, is longer.
	CaptureAll bool
	// FilterMinPrefix is the smallest packet prefix (in bytes) the
	// compiled filter reads for its decision and any host values. The
	// tracing host (LoadEntry/LoadExit) uses this to size its
	// bpf_probe_read_kernel call into the per-CPU scratch buffer; the
	// XDP-native host (LoadXDPNative) ignores it because runFilterDirect
	// reads packet memory in place. Zero means "no scan analysable" and
	// the host falls back to ScratchBufSize.
	FilterMinPrefix int
	// NoPacketRead is true when the compiled filter never reads packet
	// bytes (e.g. a layer-less `where action == SK_DROP` or a
	// constant-false short-circuit). Tracing hosts use this to skip the
	// per-CPU scratch map lookup and bpf_probe_read_kernel packet copy
	// entirely.
	NoPacketRead bool
}

// Output bundles everything codegen produces for a DSL program. Main
// is the filter body that plugs into the wrapper's runFilter block;
// Callbacks holds any bpf2bpf subprograms (currently only bpf_loop
// chain callbacks) that must be appended *after* the wrapper's final
// Return so they live outside the main control flow. The wrapper
// must also tag its own first instruction with btf.FuncMetadata when
// Callbacks is non-empty — see mainFilterFunc for the canonical
// entry.
type Output struct {
	Main      asm.Instructions
	Callbacks asm.Instructions
	Capture   CaptureInfo
	Values    ValueSlots // stack results available when R2 is 1

	// Extractions lists the packet fields the filter body stored into
	// host stack slots for `field in @set` predicates. The host reads
	// these back to know which pinned map to look up against which slot,
	// after the filter returns. nil when the chain has no `in @set`.
	// No map/FD/BTF here — only a set-name label, the R10 slot, and the
	// stored width — so kunai stays map-agnostic.
	Extractions []ExtractSlot

	// Warnings is the list of non-fatal notices the resolver and
	// codegen accumulate during compile. Callers (bpf-ninja CLI etc.)
	// typically surface them on stderr. Until kunai 1.0 the slice is
	// considered internal — its exact wording may change between
	// patch releases (see pkg/kunai/README.md). The zero value (nil)
	// means "no warnings".
	Warnings []string

	// WireFrame reports that the filter parses the frame as it was on
	// the wire, with the outer VLAN tag in the bytes: it was compiled for
	// a host that does not declare HostLayout.VlanInMetadata. A host that
	// keeps the tag in skb metadata (tc) puts it back into the filter's
	// bytes only for such a filter; a filter from another compiler (a
	// pcap expression) reads the bytes as the kernel holds them.
	WireFrame bool
}

// ExtractSlot records one `field in @set` extraction: codegen stored the
// packet field's value (host byte order, StoreSize bytes) at R10+StackOff,
// for the pinned set named SetName's key field FieldName. The host builds
// its lookup key from these slots.
type ExtractSlot struct {
	SetName   string
	FieldName string
	StackOff  int16
	StoreSize int
}

// Instructions returns Main concatenated with Callbacks. Callers
// that load the stream directly (no wrapper) can rely on the normal
// encodeFunctionReferences pass to fix up references. The wrapper
// path (internal/program) keeps Main and Callbacks separate so
// callbacks can sit after loadPacketPointers / capture.
func (o Output) Instructions() asm.Instructions {
	if len(o.Callbacks) == 0 {
		return o.Main
	}
	out := make(asm.Instructions, 0, len(o.Main)+len(o.Callbacks))
	out = append(out, o.Main...)
	out = append(out, o.Callbacks...)
	return out
}

// Label placed at the end of a filter block. The runFilter wrapper
// attaches "filter_result" to its JEq R2,0 → exit instruction, so
// a jump to "filter_result" from inside our emitted code lands on it.
const filterResultLabel = "filter_result"

// isConstantFalseCondition reports whether c folds to a literal
// `false`. Used by Gen to short-circuit the always-reject case so
// the kernel verifier doesn't see a chain followed by an
// unreachable accept tail.
func isConstantFalseCondition(c *ir.Condition) bool {
	return c != nil && c.Kind == ast.WAtomBoolLit && !c.BoolLitValue
}

// dslReject sets R2=0 and falls through to filter_result. The constant
// is a fixed string, so two Gen outputs cannot be concatenated into a
// single assembly unit without symbol collision — callers wrap each
// Gen output as its own function (the bpf2bpf callbacks in
// Output.Callbacks already use this pattern).
const dslReject = "dsl_reject"

// KunaiStackTop is the shallowest (closest-to-zero) R10 offset that
// codegen ever writes or reads: the 8 bytes at KunaiStackTop are kunai's.
// Host wrappers may use any slot in [KunaiStackTop+8, 0) for their own
// scratch (tracing args ptr, metadata, etc.) without colliding with
// kunai. The current allocations:
//
//   - kunai: arith spill at -56 .. -176 (16 slots × 8 bytes,
//     maxArithDepth = 16). The 64-bit and 128-bit paths never
//     interleave within a single binop emit; the 128-bit path
//     reuses slots in this region for its own preserves.
//   - kunai: bpf_loop ctx at -208 .. -176 (4 slots × 8 bytes). The
//     top byte of the ctx (layerEntry's upper bound at -176) sits
//     flush against the arith stack's bottom byte at the same
//     offset — the two writes touch disjoint byte ranges so the
//     packing is verifier-safe.
//   - kunai: parser counter slots at -216 and -224 (2 slots × 8
//     bytes, parserCounterSlotsBase = -216), the last fixed region.
//   - kunai: the stack plan (stack_plan.go) from stackPlanTop = -232
//     down to the 512-byte BPF stack bottom: one runtime entry slot
//     per layer group the resolver marked NeedsRuntimeOffset (a where /
//     capture clause references it past a heterogeneous-size alt or a
//     quantified layer, or a later layer's dispatch tests whether this
//     optional matched; alternation members share their group's slot),
//     then every layer's dynamic aux slots (queried option positions,
//     push counts), packed in chain order, then one matched-member
//     slot per alternation group whose matched member is read (a where
//     / capture clause on a member, or the next layer's per-member
//     dispatch). Only the layers that need a
//     slot take one, so 36 slots are available to a filter in total;
//     planStack refuses a filter that needs more.
//   - host: any subset of [KunaiStackTop+8, 0) = [-48, 0). Across a DSL filter
//     bpf-ninja keeps -8, -12 and -48 (the saved tracing args pointer)
//     live and builds the DSL packet-set key in [-40, -24)
//     (internal/program/setslots.go); the stack table in
//     internal/program/program.go lists every host slot.
//
// The host may additionally use slots at or below this line *strictly
// before* jumping into the filter (temporal reuse): bpf-ninja's set
// filters build their map-lookup key at -57..-120, which is dead by the
// time the filter body (the owner of this region at runtime) executes.
//
// The TestZeroCapsIsHostAgnostic regression check asserts that a
// zero-Capabilities filter never touches any slot above this line.
const KunaiStackTop = int16(-56)

// ScratchBufSize is the prefix length host wrappers must materialise
// in the per-CPU scratch buffer before jumping into the kunai filter,
// and the bound every variable-length walk clamps its cursor to (at any
// host, XDP included). A packet whose walk, or a read after it, goes
// past it is rejected; on a host that copies into scratch, a static
// layer past it also fails its bounds check against R1. The spec
// has no such bound, so this is a known divergence (DECISIONS D-029
// addendum 2, vector srv6-past-scratch-window): a declared region can
// exceed it, e.g. an SRH whose segment list is longer than the stack
// holds since truncated stacks continue at the declared end.
const ScratchBufSize = 512

// Gen produces BPF instructions for the resolved program. The output
// conforms to the runFilter register protocol described in the package
// doc. caps tells codegen which host-specific atoms (currently
// `where action == NAME`) are available and how to materialise their
// values at runtime. A zero Capabilities yields a host-agnostic
// filter (action atoms cause an error). The returned CaptureInfo
// summarises the program's capture clause so the wrapper can size its
// perf-event output; a zero CaptureInfo tells the caller to keep its
// default.
func Gen(p *ir.Program, caps Capabilities) (Output, error) {
	if p == nil {
		return Output{}, errors.New("codegen: nil program")
	}
	if len(p.Values) > MaxValues {
		return Output{}, fmt.Errorf("got %d value expressions, maximum %d", len(p.Values), MaxValues)
	}
	// The host check carries a type error (ErrVlanInMetadata), which is
	// reported ahead of the not-implemented refusals.
	if err := checkHostLayerSupport(p, caps.Host); err != nil {
		return Output{}, err
	}
	if err := checkUnsupported(p); err != nil {
		return Output{}, err
	}
	capInfo, where, err := computeCapture(p, p.Where)
	if err != nil {
		return Output{}, err
	}

	insns := asm.Instructions{
		// Initialise the layer offset register to 0 (scratch start).
		// Each layer's genLayer appends its own trailing Add.Imm so
		// optional / repeating layers can advance conditionally.
		asm.Mov.Imm(offsetBase, 0),
	}
	qo, err := collectQueriedOptionsWithWhere(p, where)
	if err != nil {
		return Output{}, err
	}
	qo.labels = newLabeler()
	// Multi-option accumulator plan: when the reads of >=2 distinct
	// dynamic-eligible options of one lookahead-only TLV layer (TCP
	// options) are all `<option.field> == <const>`, in the layer's bracket
	// or at the top level of the merged where clause, the parser machine
	// collects a RESULT BIT per equality into a single accumulator slot
	// instead of recording N option positions into N distinct slots (which
	// blows the verifier's state budget). nil for every other shape; the
	// parser machine then keeps the >=2 reject, with accWhy saying what
	// kept the plan from applying. See acc.go.
	plan, accWhy := buildAccPlan(p, where, qo)
	if plan != nil && plan.rest == nil {
		// The where clause will not be emitted, so no member guard reads
		// a matched-member slot planned for it. A rest condition still goes
		// through genCondition, whose absent-member guard may read the
		// slot, so the slots stay when there is one.
		qo.dropWhereReads()
	}
	if err := validateInSetPredicates(p, caps.Lang.SetSlots); err != nil {
		return Output{}, err
	}
	var callbacks asm.Instructions
	var extractions []ExtractSlot
	pc := &predCtx{sets: caps.Lang.SetSlots, out: &extractions, labels: qo.labels, accWhy: accWhy}
	for i, layer := range p.Layers {
		layerInsns, cb, err := genLayer(layer, i, p.Layers, qo, plan, pc)
		if err != nil {
			return Output{}, err
		}
		insns = append(insns, layerInsns...)
		callbacks = append(callbacks, cb...)
	}

	slots := valueSlots(p.Values)
	if slots.words > MaxValues {
		return Output{}, fmt.Errorf("packet expressions need %d words including wide keys, maximum %d", slots.words, MaxValues)
	}
	// `where false` short-circuit: a filter whose where clause folds to
	// constant false never accepts a packet, so after layer/predicate
	// validation (sets, key widths, duplicate writes, chain limits)
	// succeeds above, emit a minimal always-reject program. Without
	// this short-circuit the kernel verifier objects to the chain's
	// bounds-check side effects becoming dead state once where false
	// jumps over the accept tail (dsl-semantics.md §15.4 known corner
	// case). Capture clauses and set extractions are dropped because
	// they fire only on the accept path that no packet will ever reach.
	if isConstantFalseCondition(where) {
		capInfo.NoPacketRead = true
		// Always-reject: a single Mov + Ja gets us into the host's
		// filter_result tail with R2=0. We deliberately do *not* emit
		// the dsl_reject symbol landing — there's no Ja into it from
		// this minimal stream, so leaving the dead-code Mov triggers
		// the kernel verifier's "unreachable insn" rule.
		return Output{
			Main: asm.Instructions{
				asm.Mov.Imm(asm.R2, 0),
				asm.Ja.Label(filterResultLabel),
			},
			Capture:   capInfo,
			Values:    slots,
			Warnings:  cloneWarnings(p.Warnings),
			WireFrame: !caps.Host.VlanInMetadata,
		}, nil
	}

	// Where clause (optional): emit after layers so the chain has
	// already materialised. Failure jumps to dslReject just like a
	// layer-level mismatch. `where` may include conditions merged in
	// from per-capture clauses (see computeCapture).
	//
	// When an accumulator plan is active the option equalities have been
	// lowered into per-iteration bit collection inside the parser machine;
	// they reduce to a single `(acc & mask) == mask` test against the one
	// accumulator slot. An absent option leaves its bit at 0, so the AND
	// fails and the packet is rejected — matching the sentinel-absent
	// semantics of the per-option path. The conjuncts the plan did not
	// fold (plan.rest) follow as an ordinary where condition, so an
	// optional or alternation-member layer keeps its absent guard. An
	// inLayer plan ran its check inside the layer.
	if plan != nil {
		if !plan.inLayer {
			maskCheck, err := emitAccMaskCheck(plan, qo, dslReject)
			if err != nil {
				return Output{}, err
			}
			insns = append(insns, maskCheck...)
		}
		where = plan.rest
	}
	if where != nil {
		whereInsns, whereCbs, err := genCondition(where, caps.Lang, p, qo, dslReject)
		if err != nil {
			return Output{}, err
		}
		insns = append(insns, whereInsns...)
		callbacks = append(callbacks, whereCbs...)
	}

	values, err := genValues(p, caps.Lang, qo, slots)
	if err != nil {
		return Output{}, err
	}
	insns = append(insns, values...)

	// Accept path: R2=1 and jump over the reject block (skipping the
	// unreachable reject block when neither layers nor where can jump to it,
	// e.g. a layer-less `where true` or `where not false`).
	if len(p.Layers) == 0 && plan == nil && (where == nil || (isBoolLiteral(where) && where.BoolLitValue)) {
		insns = append(insns,
			asm.Mov.Imm(asm.R2, 1),
			asm.Ja.Label(filterResultLabel),
		)
	} else {
		insns = append(insns,
			asm.Mov.Imm(asm.R2, 1),
			asm.Ja.Label(filterResultLabel),
			// Reject path: R2=0 and fall through to filter_result.
			asm.Mov.Imm(asm.R2, 0).WithSymbol(dslReject),
		)
	}

	capInfo.NoPacketRead = len(p.Layers) == 0
	out := Output{
		Main:        insns,
		Callbacks:   callbacks,
		Capture:     capInfo,
		Extractions: extractions,
		Values:      slots,
		Warnings:    cloneWarnings(p.Warnings),
		WireFrame:   !caps.Host.VlanInMetadata,
	}
	// The loader resolves jumps by symbol over Main and Callbacks; a label
	// placed twice or a jump displacement wider than int16 would only fail
	// at marshal/load, so refuse it here.
	if err := ValidateJumpDisplacements(out.Instructions()); err != nil {
		return Output{}, err
	}
	return out, nil
}

// validateInSetPredicates validates and allocates every `field in @set`
// predicate's key slot in chain + bracket source order before
// splitPredicates reorders option/stack predicates after parser walks.
// That keeps D-036 key-buffer alignment and budget errors deterministic
// and independent of predicate scheduling.
func validateInSetPredicates(p *ir.Program, sets SetSlotResolver) error {
	var seen []ExtractSlot
	checkPC := &predCtx{sets: sets, out: &seen}
	checkPreds := func(preds []*ir.Predicate) error {
		for _, pred := range preds {
			if pred.Kind != ast.PredInSet {
				continue
			}
			k, err := resolveInSetKey(pred, checkPC)
			if err != nil {
				return withPos(err, pred.Pos)
			}
			if err := k.sizeKey(); err != nil {
				return withPos(err, pred.Pos)
			}
			k.record(k.bytes)
		}
		return nil
	}
	for _, l := range p.Layers {
		if len(l.Alternation) > 0 {
			for _, alt := range l.Alternation {
				if err := checkPreds(alt.Predicates); err != nil {
					return err
				}
			}
			continue
		}
		if err := checkPreds(l.Predicates); err != nil {
			return err
		}
	}
	return nil
}

// ValidateJumpDisplacements checks that insns has no duplicate symbols
// and that every resolved internal BPF jump instruction's signed 16-bit
// relative offset (measured in 8-byte raw instruction words, accounting
// for 16-byte LoadImm DWord instructions) fits in [math.MinInt16,
// math.MaxInt16]. Host wrappers should call this again after assembling
// the complete BPF program.
func ValidateJumpDisplacements(insns asm.Instructions) error {
	if _, err := insns.SymbolOffsets(); err != nil {
		return fmt.Errorf("codegen: %w", err)
	}
	wordOffsets := make(map[string]int64)
	var curOff int64
	for _, ins := range insns {
		if sym := ins.Symbol(); sym != "" {
			wordOffsets[sym] = curOff
		}
		curOff += int64(ins.Size() / asm.InstructionSize)
	}
	curOff = 0
	for _, ins := range insns {
		sizeWords := int64(ins.Size() / asm.InstructionSize)
		if ref := ins.Reference(); ref != "" && ins.OpCode.Class().IsJump() {
			jop := ins.OpCode.JumpOp()
			if jop != asm.Call && jop != asm.Exit {
				if targetOff, ok := wordOffsets[ref]; ok {
					delta := targetOff - curOff - 1
					if delta < math.MinInt16 || delta > math.MaxInt16 {
						return fmt.Errorf("%w: jump to %q spans %d instructions (exceeds 16-bit BPF jump limit %d)", ErrNotImplemented, ref, delta, math.MaxInt16)
					}
				}
			}
		}
		curOff += sizeWords
	}
	return nil
}

// cloneWarnings returns a defensive copy of the resolver's warnings
// slice so callers mutating Output.Warnings cannot accidentally
// scribble back into the IR. Returns nil for nil/empty input so the
// "no warnings" case stays a comparable zero value.
func cloneWarnings(ws []string) []string {
	if len(ws) == 0 {
		return nil
	}
	out := make([]string, len(ws))
	copy(out, ws)
	return out
}

// Shared BTF primitives for func_info entries. Keeping them at
// package scope lets cilium/ebpf's deduper identify them by pointer
// equality so every bpf2bpf subprogram reuses the same type IDs.
var (
	btfLong    = &btf.Int{Name: "long", Size: 8, Encoding: btf.Signed}
	btfU32     = &btf.Int{Name: "u32", Size: 4, Encoding: btf.Unsigned}
	btfVoidPtr = &btf.Pointer{Target: &btf.Void{}}
)

// MainFilterFuncBTF is the btf.Func the outer tracing program needs
// to advertise when any bpf2bpf subprogram is present. Wrappers that
// splice callbacks after their own body tag their first instruction
// with this metadata; the signature shape is not load-bearing for
// fentry/fexit — the real context comes from AttachTarget — but BTF
// requires the entry to exist. The name is host-supplied so the
// kunai library stays target-agnostic; pass the host product name
// (e.g. "bpf_ninja_filter") so verifier logs identify the wrapper.
func MainFilterFuncBTF(name string) *btf.Func {
	return &btf.Func{
		Name:    name,
		Type:    &btf.FuncProto{Return: btfLong},
		Linkage: btf.GlobalFunc,
	}
}

// loadFunctionRef emits the BPF_PSEUDO_FUNC DWord load that pushes a
// function pointer into dst. cilium/ebpf resolves `symbol` at load
// time, either by finding a matching WithSymbol() in the same stream
// or by failing with ErrUnsatisfiedProgramReference.
func loadFunctionRef(dst asm.Register, symbol string) asm.Instruction {
	return asm.Instruction{
		OpCode:   asm.LoadImmOp(asm.DWord),
		Dst:      dst,
		Src:      asm.PseudoFunc,
		Constant: -1,
	}.WithReference(symbol)
}

// emitFieldDispatchCheck compiles a "<parent.field> == <const>"
// equality jump used by both the main program's genFieldDispatch and
// the chain callback's peek. The caller supplies the instructions
// that materialise the read base in dst (the first byte of the
// layer whose header contains the field); the helper then resolves
// the field metadata, loads it, and jumps to failLabel on mismatch.
func emitFieldDispatchCheck(
	spec *vocab.ProtocolSpec,
	c *vocab.DispatchConst,
	parentHS int,
	dst asm.Register,
	setupAddr asm.Instructions,
	failLabel string,
	labels *labeler,
) (asm.Instructions, error) {
	return emitFieldDispatchCheckWithWB(spec, c, parentHS, dst, setupAddr, -1, 0, failLabel, labels)
}

func emitFieldDispatchCheckWithWB(
	spec *vocab.ProtocolSpec,
	c *vocab.DispatchConst,
	parentHS int,
	dst asm.Register,
	setupAddr asm.Instructions,
	wbOff int,
	wbSlot int16,
	failLabel string,
	labels *labeler,
) (asm.Instructions, error) {
	if !c.IsLegacyScalar() {
		site := dispatchLoadSite{
			spec:      spec,
			dst:       dst,
			failLabel: failLabel,
			labels:    labels,
			wbOff:     wbOff,
			wbSlot:    wbSlot,
			loadBytes: func(byteOff int, size asm.Size) asm.Instructions {
				insns := append(asm.Instructions{}, setupAddr...)
				return append(insns, asm.LoadMem(dst, dst, int16(byteOff-parentHS), size))
			},
		}
		return emitDispatchClauses(site, c.EffectiveClauses())
	}
	fieldOff, fieldBytes, err := findFieldByteOffset(spec, c.FieldName)
	if err != nil {
		return nil, err
	}
	size, err := asmSizeFor(fieldBytes)
	if err != nil {
		return nil, err
	}
	match, err := emitDispatchValueMatch(dst, c, fieldBytes, failLabel, labels)
	if err != nil {
		return nil, err
	}
	insns := append(asm.Instructions{}, setupAddr...)
	insns = append(insns, asm.LoadMem(dst, dst, int16(fieldOff-parentHS), size))
	insns = append(insns, match...)
	return insns, nil
}

// emitDispatchValueMatch emits the value-comparison tail of a field
// dispatch check; dst already holds the loaded field bytes. The common
// single-value const keeps the historical one-JNE shape (existing
// vocabs stay byte-identical). A const with AltValues accepts any of
// its declared values: JEq to a shared ok-landing for all but the last
// value, then the usual JNE to failLabel for the last.
//
// Every compare is a sign-extending JEq/JNE.Imm against a zero-
// extended load, so a byte-swapped value with the top bit set (only
// reachable via a 4-byte dispatch field — no bundled vocab has one)
// could never match; such values are rejected loudly instead of
// miscompiling. The register-based compare the predicates use
// (cmpRegEqU32) is not safe here: R5 is live in the bounded and
// bpf_loop-callback dispatch contexts.
func emitDispatchValueMatch(dst asm.Register, c *vocab.DispatchConst, fieldBytes int, failLabel string, labels *labeler) (asm.Instructions, error) {
	swapped := make([]int32, 0, 1+len(c.AltValues))
	for _, v := range append([]uint64{c.Value}, c.AltValues...) {
		le := byteSwap(v, fieldBytes)
		if le > math.MaxInt32 {
			return nil, fmt.Errorf("%w: dispatch const %q value %#x byte-swaps to %#x, which does not fit the sign-extended JEq/JNE immediate", ErrNotImplemented, c.Name, v, le)
		}
		swapped = append(swapped, int32(le))
	}
	if len(swapped) == 1 {
		return asm.Instructions{asm.JNE.Imm(dst, swapped[0], failLabel)}, nil
	}
	okLabel := labels.fresh("altdisp_multiok")
	insns := make(asm.Instructions, 0, len(swapped)+1)
	for _, le := range swapped[:len(swapped)-1] {
		insns = append(insns, asm.JEq.Imm(dst, le, okLabel))
	}
	insns = append(insns,
		asm.JNE.Imm(dst, swapped[len(swapped)-1], failLabel),
		landingNoop(okLabel),
	)
	return insns, nil
}

// emitFieldDispatchCheckBounded is the PTR_TO_PACKET-safe counterpart
// of emitFieldDispatchCheck, used when R4 (the running layer offset)
// may be a range scalar — i.e. some preceding layer was variable-
// length, so the verifier cannot prove a fixed range for `R0 +
// offsetReg` and rejects the negative-immediate readback that the
// fast path emits. Mirrors emitKeyCompare's range branch: fold the
// field's byte offset into a non-negative scalar, then run the
// cbpfc-style end+JGT+LoadMem(-size) bounded load. Harmless (just
// larger) on PTR_TO_MAP_VALUE, so the same bytecode loads on every
// host; only filters whose dispatch sits behind a variable-length
// layer take this path, leaving fixed-offset chains byte-identical.
//
// offsetReg holds the scalar base offset from R0 (offsetBase for a
// fixed parent, or the parent's layer-entry slot value for a
// parser-machine parent — loaded by the caller). byteOff is the
// field's offset relative to that base and may be negative (reading
// back into the parent header).
//
// Register constraints: scalar receives the folded offset and stays
// live across the load, so it must differ from offsetReg, dst, R0 and
// R1. dst is written only by the bounded load, after the fold has
// already consumed offsetReg, so dst MAY alias offsetReg (the
// variable-parent caller does exactly this to free a register) but
// must differ from scalar, R0 and R1.
func emitFieldDispatchCheckBounded(
	spec *vocab.ProtocolSpec,
	c *vocab.DispatchConst,
	offsetReg, scalar, dst asm.Register,
	byteOff int,
	failLabel string,
	labels *labeler,
) (asm.Instructions, error) {
	if !c.IsLegacyScalar() {
		if offsetReg == dst {
			return nil, fmt.Errorf("codegen: bounded multi-load dispatch would overwrite parent offset register %v (resolver bug)", offsetReg)
		}
		site := dispatchLoadSite{
			spec:      spec,
			dst:       dst,
			failLabel: failLabel,
			labels:    labels,
			wbOff:     -1,
			loadBytes: func(fieldOff int, size asm.Size) asm.Instructions {
				insns := foldOffsetIntoScalar(scalar, offsetReg, int32(fieldOff+byteOff), failLabel)
				return append(insns, boundedScalarLoad(dst, asm.R0, scalar, asm.R1, size, failLabel)...)
			},
		}
		return emitDispatchClauses(site, c.EffectiveClauses())
	}
	fieldOff, fieldBytes, err := findFieldByteOffset(spec, c.FieldName)
	if err != nil {
		return nil, err
	}
	size, err := asmSizeFor(fieldBytes)
	if err != nil {
		return nil, err
	}
	match, err := emitDispatchValueMatch(dst, c, fieldBytes, failLabel, labels)
	if err != nil {
		return nil, err
	}
	insns := foldOffsetIntoScalar(scalar, offsetReg, int32(fieldOff+byteOff), failLabel)
	insns = append(insns, boundedScalarLoad(dst, asm.R0, scalar, asm.R1, size, failLabel)...)
	insns = append(insns, match...)
	return insns, nil
}

// emitVarParentDispatchBounded is the PTR_TO_PACKET-safe dispatch for a
// variable-layout parent whose entry offset may be a range scalar: load
// the parent's layer-entry offset from its slot into R3, then bounded-
// read the dispatch field at +fieldOff off that base. R3 doubles as
// offset source and load destination (the fold consumes it before the
// load overwrites it). Shared by genFieldDispatch and the alt-diverged
// path so the slot-load + register aliasing live in one place.
func emitVarParentDispatchBounded(spec *vocab.ProtocolSpec, c *vocab.DispatchConst, wbOff int, wbSlot int16, failLabel string, labels *labeler) (asm.Instructions, error) {
	if !c.IsLegacyScalar() {
		site := dispatchLoadSite{
			spec:      spec,
			dst:       asm.R3,
			failLabel: failLabel,
			labels:    labels,
			wbOff:     wbOff,
			wbSlot:    wbSlot,
			loadBytes: func(fieldOff int, size asm.Size) asm.Instructions {
				insns := asm.Instructions{asm.LoadMem(asm.R3, asm.R10, bpfLoopCtxLayerEntrySlot, asm.DWord)}
				insns = append(insns, foldOffsetIntoScalar(asm.R5, asm.R3, int32(fieldOff), failLabel)...)
				return append(insns, boundedScalarLoad(asm.R3, asm.R0, asm.R5, asm.R1, size, failLabel)...)
			},
		}
		return emitDispatchClauses(site, c.EffectiveClauses())
	}
	check, err := emitFieldDispatchCheckBounded(spec, c, asm.R3, asm.R5, asm.R3, 0, failLabel, labels)
	if err != nil {
		return nil, err
	}
	return append(asm.Instructions{
		asm.LoadMem(asm.R3, asm.R10, bpfLoopCtxLayerEntrySlot, asm.DWord),
	}, check...), nil
}

// writeBackDispatchSlot returns the parent's write-back slot when a
// legacy scalar dispatch const reads the very byte the parent's aux walk
// writes back (ipv6.next_header); the dispatch then reads the slot (D-032).
func writeBackDispatchSlot(parent *ir.LayerInstance, c *vocab.DispatchConst, qo queriedOptions) (int16, bool) {
	if parent == nil || c == nil || !c.IsLegacyScalar() {
		return 0, false
	}
	wb := writeBackOf(parent.Spec)
	if wb == nil {
		return 0, false
	}
	fieldOff, fieldBytes, err := findFieldByteOffset(parent.Spec, c.FieldName)
	if err != nil || fieldBytes != 1 || fieldOff != wb.ParentByteOff {
		return 0, false
	}
	return qo.writeBackSlot(parent)
}

// emitSlotDispatchCheck is emitFieldDispatchCheck for a dispatch byte held
// in a stack slot (writeBackDispatchSlot proved the field is one byte):
// load it (zero-extended) and compare like a packet byte.
func emitSlotDispatchCheck(c *vocab.DispatchConst, slot int16, failLabel string, labels *labeler) (asm.Instructions, error) {
	match, err := emitDispatchValueMatch(asm.R3, c, 1, failLabel, labels)
	if err != nil {
		return nil, err
	}
	return append(asm.Instructions{asm.LoadMem(asm.R3, asm.R10, slot, asm.DWord)}, match...), nil
}

// offsetBase is the register that holds the byte offset from R0
// (scratch buffer start) to the current layer's start. Each layer's
// load instructions first compute `R3 = R0 + offsetBase`, then LDX
// with the field's within-layer byte offset as the immediate.
const offsetBase = asm.R4

// emitBoundedLoad reads R0+offsetBase+off into dst, writing no other
// register: it is emitFieldLoadTo on the R4 anchor. Fold into a scalar
// first: pointer comparisons alone do not prove a ranged map-value
// access stays inside ScratchBufSize.
func emitBoundedLoad(dst asm.Register, off int16, size asm.Size, failLabel string) asm.Instructions {
	return emitFieldLoadTo(dst, r4Anchor(), int(off), size, failLabel)
}

// foldOffsetIntoScalar emits the scalar-arithmetic preamble that lets
// a subsequent boundedScalarLoad use only positive const offsets when
// the desired packet-relative offset is potentially negative (= reading
// back into a just-passed header). Produces dst = src + off, gating on
// failLabel when off < 0 and src < |off| would underflow.
//
// Required because the verifier conservatively rejects loads through a
// PTR_TO_PACKET that has been advanced by a const negative offset, even
// after a JGT bound check on the access end. Folding the negative byte
// offset into a non-negative scalar before the pkt-pointer arithmetic
// sidesteps the issue.
//
// dst may equal src: the helper tests src before it writes dst and
// skips the copy, so the slot anchor of emitFieldLoadTo folds in place
// (an offset of 0 then emits nothing).
func foldOffsetIntoScalar(dst, src asm.Register, off int32, failLabel string) asm.Instructions {
	var insns asm.Instructions
	if off < 0 {
		insns = append(insns, asm.JLT.Imm(src, -off, failLabel))
	}
	if dst != src {
		insns = append(insns, asm.Mov.Reg(dst, src))
	}
	switch {
	case off < 0:
		insns = append(insns, asm.Sub.Imm(dst, -off))
	case off > 0:
		insns = append(insns, asm.Add.Imm(dst, off))
	}
	return insns
}

// boundedScalarLoad emits a `size`-byte load from scratchStart +
// scalar into dst, using the cbpfc-style end-pointer + LoadMem(-size)
// pattern wrapped in a scalar pre-clamp (boundedScalarEnd). dst doubles
// as the pointer scratch and final load destination. The scalar MUST be
// non-negative — pair with foldOffsetIntoScalar when the source byte
// offset can go negative.
func boundedScalarLoad(dst, scratchStart, scalar, scratchEnd asm.Register, size asm.Size, failLabel string) asm.Instructions {
	sizeBytes := int32(size.Sizeof())
	return append(boundedScalarEnd(dst, scratchStart, scalar, scratchEnd, sizeBytes, failLabel),
		asm.LoadMem(dst, dst, int16(-sizeBytes), size))
}

// boundedScalarEnd leaves dst = scratchStart + scalar + n, the address
// one past an n-byte window, with the window proved inside the scratch
// buffer: a load of any size at dst-n .. dst-1 is then in bounds.
// boundedScalarLoad reads the whole window in one LDX; a field no single
// LDX covers reads it in two (emitScalarFieldLoad).
//
// Two register kinds reach this helper. For PTR_TO_PACKET the end-
// pointer JGT alone is sufficient (the verifier specially narrows
// pkt pointers via find_good_pkt_pointers). For PTR_TO_MAP_VALUE the
// verifier does NOT narrow the variable component through pointer
// comparison, so the access end retains the pre-comparison umax and
// the LDX falls one byte past vs. The pre-clamp `JGT scalar,
// ScratchBufSize - n, fail` pins scalar.umax tight enough
// that scratchStart + scalar + n stays within vs even when
// the pointer-side JGT propagates nothing — fixes the entry / exit
// hook path which uses a per-CPU map_value scratch.
func boundedScalarEnd(dst, scratchStart, scalar, scratchEnd asm.Register, n int32, failLabel string) asm.Instructions {
	insns := asm.Instructions{asm.JGT.Imm(scalar, int32(ScratchBufSize)-n, failLabel)}
	if dst == scalar {
		// Preserve the offset when the caller reuses its scalar as the
		// address/result register. No other scratch register is needed.
		insns = append(insns, asm.Add.Reg(dst, scratchStart))
	} else {
		insns = append(insns, asm.Mov.Reg(dst, scratchStart), asm.Add.Reg(dst, scalar))
	}
	return append(insns,
		asm.Add.Imm(dst, n),
		asm.JGT.Reg(dst, scratchEnd, failLabel),
	)
}

// landingNoop builds a self-Mov that carries `label` so a Ja into
// `label` lands on a real instruction without changing register state.
// The Mov reads R3, so R3 must be set on every path to the label. A
// helper call such as bpf_loop unsets it: behind one, land on R0, which
// is reloaded with the packet start (see chainLanding).
func landingNoop(label string) asm.Instruction {
	return asm.Mov.Reg(asm.R3, asm.R3).WithSymbol(label)
}

// emitBounds verifies that the layer's header fits in the scratch
// buffer, i.e. R0 + offsetBase + hs ≤ R1. On overrun control jumps to
// failLabel (dslReject for mandatory layers, a skip marker for `?`).
func emitBounds(hs int, failLabel string) asm.Instructions {
	return asm.Instructions{
		asm.Mov.Reg(asm.R3, asm.R0),
		asm.Add.Reg(asm.R3, offsetBase),
		asm.Add.Imm(asm.R3, int32(hs)),
		asm.JGT.Reg(asm.R3, asm.R1, failLabel),
	}
}

// emitPredicates walks a layer's predicate list and concatenates each
// one's compiled comparison. Stopping at the first ErrNotImplemented
// keeps the error message close to the offending predicate; the
// per-predicate Pos is attached so users see line:col.
func emitPredicates(preds []*ir.Predicate, pc *predCtx) (asm.Instructions, error) {
	var out asm.Instructions
	for _, pred := range preds {
		pi, err := genPredicate(pred, pc)
		if err != nil {
			return nil, withPos(err, pred.Pos)
		}
		out = append(out, pi...)
	}
	return out, nil
}

// emitAdvance advances offsetBase past the header we just emitted.
func emitAdvance(hs int) asm.Instruction {
	return asm.Add.Imm(offsetBase, int32(hs))
}

// dispatchParent returns the LayerInstance whose Spec describes the
// header layout the next layer's dispatch reads from. For an alt
// group, picking the first alt is enough because two MVP invariants
// hold by construction:
//
//   - resolve.selectAltParentDispatch enforces every alt agreeing on
//     the *child's* dispatch field (so any alt can stand in for the
//     field-offset lookup that follows).
//   - a heterogeneous-size group marks the layers after it to read
//     through their runtime entry slot, and a diverged dispatch picks
//     the matched member's own header (genFieldDispatchAltDiverged), so
//     the first member's size is only used where every member agrees.
//
// Together these mean findFieldByteOffset and genDispatch can read
// off Alternation[0].Spec without ambiguity.
func dispatchParent(parent *ir.LayerInstance) *ir.LayerInstance {
	if parent.Alternation != nil {
		return parent.Alternation[0]
	}
	return parent
}

// checkUnsupported scans the program for nodes the resolver flagged
// Unsupported and for MVP-out-of-scope features. Failing early keeps
// codegen itself simple: every node reaching genLayer is known to be
// representable. Capture and where clauses have their own validation
// downstream (computeCapture / genCondition).
func checkUnsupported(p *ir.Program) error {
	for _, l := range p.Layers {
		if l.Unsupported != "" {
			return withPos(fmt.Errorf("%w: %s", ErrNotImplemented, l.Unsupported), l.Pos)
		}
		switch l.Quant {
		case ast.QuantOne, ast.QuantOpt, ast.QuantPlus, ast.QuantStar, ast.QuantRange:
			// All handled by genLayer (static unroll / bpf_loop).
		default:
			return withPos(fmt.Errorf("%w: quantifier %s on layer %q is not yet supported", ErrNotImplemented, l.Quant, l.Spec.Name), l.Pos)
		}
		// Individual predicates are validated inside genPredicate; any
		// Unsupported marker set by the resolver is surfaced there.
		// Alternation groups have their own MVP constraints enforced
		// by genAlternation.
	}
	return nil
}

// checkHostLayerSupport rejects chains the target host cannot match by
// parsing packet bytes. It guards VLAN: when the host has
// HostLayout.VlanInMetadata set (a tc host that hands the filter the
// bytes as the kernel keeps them, after skb_vlan_untag moved the outer
// tag into skb metadata), a mandatory outer vlan or qinq layer can never
// match a single-tagged frame. With --tc-vlan-reinsert, bpf-ninja's tc
// host puts the tag back into the filter's copy and clears the flag, so
// none of this applies there.
//
// A vlan/qinq layer is still matchable when it can be ABSENT from the
// packet bytes — an optional quantifier (`?`, `*`, `{0,m}`) whose
// zero-occurrence path the byte parser can take. On the post-untag
// datapath at most one tag remains in the bytes (a single tag goes
// entirely to metadata; a stacked QinQ frame leaves its inner tag), so
// `eth/vlan?/...` and `eth/qinq?/vlan?/...` match untagged, single-tag,
// and QinQ frames without reading the tag the kernel stripped. This is
// confirmed on a live veth datapath (internal/program
// TestVlanUntagAtTCIngress) and at the packet level (dsltest
// TestVlanQuestionMarkOptional).
//
// All of this concerns the outer tag only: a tag layer right after the
// root eth, with only tags in between. A tag inside a tunnel
// (`eth/ipv4/udp/vxlan/eth/vlan`) is in the packet bytes and is matched
// like any other layer.
//
// A vlan or qinq layer that cannot be absent — no optional quantifier,
// or a member of an alternation at any depth — is a type error
// (ErrVlanInMetadata): the language requires the layer to be optional at
// such a host (spec/lean Eval/Check.lean). That is the only rule. An
// optional outer tag may carry a bracket predicate and its fields may be
// read in a where clause or a capture: the filter sees the bytes the
// kernel holds, so on a single-tagged frame the layer is absent (a
// predicate on it is not evaluated, a where reference to it is false,
// spec D-003) and on a QinQ frame the C-tag left in the bytes is the
// `vlan` the filter reads. A host that puts the tag back
// (tc.WireEntryCapabilities) is the way to match the frame as it was on
// the wire.
func checkHostLayerSupport(p *ir.Program, host HostLayout) error {
	if !host.VlanInMetadata {
		return nil
	}
	// The kernel moves only the outer tag: a tag layer right after the
	// root eth, with only tags (or alternations of tags) in between. A
	// tag further in, inside a tunnel, is in the packet bytes and needs
	// none of the rules below (spec D-008).
	c := &outerTagCheck{outer: outerTagLayers(p.Layers), altAdvice: map[*ir.LayerInstance]string{}}
	// A tag inside an alternation cannot be skipped, so the advice for it
	// rewrites the whole alternation: its tags as optional layers (qinq
	// first, the order the dispatch allows), then the other members.
	for _, l := range p.Layers {
		if l == nil || len(l.Alternation) == 0 {
			continue
		}
		c.adviseAlternation(l)
	}
	// One walk over every layer and alternation member: the first tag
	// that cannot be absent is the type error.
	for _, l := range p.Layers {
		if err := c.firstMandatoryTag(l, false); err != nil {
			return err
		}
	}
	return nil
}

// outerTagCheck is the state of checkHostLayerSupport's VLAN rule.
type outerTagCheck struct {
	// outer holds the layers and alternation members in the outer tag
	// position (outerTagLayers).
	outer map[*ir.LayerInstance]bool
	// altAdvice is the fix to suggest for an outer tag that is a member of
	// an alternation.
	altAdvice map[*ir.LayerInstance]string
}

// isTagLayer reports whether l is a vlan or qinq layer.
func isTagLayer(l *ir.LayerInstance) bool {
	return l != nil && l.Spec != nil && (l.Spec.Name == "vlan" || l.Spec.Name == "qinq")
}

// isVlan reports whether l is a tag layer in the outer position, the one
// the kernel moves into skb metadata.
func (c *outerTagCheck) isVlan(l *ir.LayerInstance) bool { return isTagLayer(l) && c.outer[l] }

// outerTagLayers marks the layers and alternation members in the outer
// tag position: the run of tags right after a root eth.
func outerTagLayers(layers []*ir.LayerInstance) map[*ir.LayerInstance]bool {
	outer := map[*ir.LayerInstance]bool{}
	if len(layers) == 0 || layers[0] == nil || layers[0].Spec == nil || layers[0].Spec.Name != "eth" {
		return outer
	}
	for _, l := range layers[1:] {
		members := l.Alternation
		if len(members) == 0 {
			members = []*ir.LayerInstance{l}
		}
		if !slices.ContainsFunc(members, isTagLayer) || slices.ContainsFunc(members, func(m *ir.LayerInstance) bool { return !isTagLayer(m) }) {
			// A non-tag ends the outer stack; a mixed alternation
			// still puts its tag members in the outer position.
			for _, m := range members {
				if isTagLayer(m) {
					outer[m] = true
				}
			}
			break
		}
		outer[l] = true
		for _, m := range l.Alternation {
			outer[m] = true
		}
	}
	return outer
}

// alternationLeaves lists the layers of the alternation group l that are
// not groups themselves, nested groups flattened in order.
func alternationLeaves(l *ir.LayerInstance) []*ir.LayerInstance {
	if len(l.Alternation) == 0 {
		return []*ir.LayerInstance{l}
	}
	var out []*ir.LayerInstance
	for _, m := range l.Alternation {
		out = append(out, alternationLeaves(m)...)
	}
	return out
}

// adviseAlternation records, for every outer tag of the alternation group
// l, the advice that rewrites the whole group.
func (c *outerTagCheck) adviseAlternation(l *ir.LayerInstance) {
	leaves := alternationLeaves(l)
	advice := fmt.Sprintf("a tag inside an alternation cannot be skipped; write %s instead, which also matches frames without the tag, or have the host put the tag back", c.alternationRewrite(leaves))
	for _, m := range leaves {
		if c.isVlan(m) {
			c.altAdvice[m] = advice
		}
	}
}

// alternationRewrite spells the chain to write instead of an alternation
// with these leaves: its outer tags as optional layers, then the other
// members (one as a layer, several as an alternation).
func (c *outerTagCheck) alternationRewrite(leaves []*ir.LayerInstance) string {
	var tags, rest []string
	for _, m := range leaves {
		if c.isVlan(m) {
			if !slices.Contains(tags, m.Spec.Name+"?") {
				tags = append(tags, m.Spec.Name+"?")
			}
		} else if m.Spec != nil {
			rest = append(rest, m.Spec.Name)
		}
	}
	slices.Sort(tags) // qinq? before vlan?
	rewrite := strings.Join(tags, "/")
	switch len(rest) {
	case 0:
	case 1:
		rewrite += "/" + rest[0]
	default:
		rewrite += "/(" + strings.Join(rest, "|") + ")"
	}
	return rewrite
}

// firstMandatoryTag walks l and its alternation members and returns the
// type error for the first outer tag that cannot be absent; inAlt is set
// for a member of an alternation.
func (c *outerTagCheck) firstMandatoryTag(l *ir.LayerInstance, inAlt bool) error {
	if l == nil {
		return nil
	}
	if c.isVlan(l) && (inAlt || !l.Absentable()) {
		fix := fmt.Sprintf("make the layer optional (%s?) or remove it, or have the host put the tag back", l.Spec.Name)
		if a, ok := c.altAdvice[l]; ok {
			fix = a
		}
		return withPos(fmt.Errorf("%w: layer %q: the kernel moves the outer VLAN tag into skb metadata before the program runs, so a tagged frame does not carry it in the packet bytes; %s", ErrVlanInMetadata, l.Spec.Name, fix), l.Pos)
	}
	for _, alt := range l.Alternation {
		if err := c.firstMandatoryTag(alt, true); err != nil {
			return err
		}
	}
	return nil
}

// genLayer dispatches on the quantifier and emits the layer's own
// R4 advancement. Gen's outer loop no longer touches R4 so optional
// and repeating layers can advance conditionally. The second return
// value holds any bpf2bpf subprogram instructions the chain codegen
// needs appended after the main stream — empty for every non-bpf_loop
// path.
func genLayer(layer *ir.LayerInstance, index int, all []*ir.LayerInstance, qo queriedOptions, plan *accPlan, pc *predCtx) (asm.Instructions, asm.Instructions, error) {
	insns, callbacks, err := genLayerInner(layer, index, all, qo, plan, pc)
	return insns, callbacks, withPos(err, layer.Pos)
}

func genLayerInner(layer *ir.LayerInstance, index int, all []*ir.LayerInstance, qo queriedOptions, plan *accPlan, pc *predCtx) (asm.Instructions, asm.Instructions, error) {
	if layer.Alternation != nil {
		return genAlternation(layer, index, all, qo, plan, pc)
	}
	switch layer.Quant {
	case ast.QuantOne:
		if layer.Spec.ParseStateMachine != nil {
			return genParserMachine(layer, index, all, qo, plan, pc)
		}
		insns, err := genStaticLayer(layer, index, all, qo, pc)
		return insns, nil, err
	case ast.QuantOpt:
		// `?` ≡ `{0,1}` (spec D-005/D-024, Laws.lean opt_eq_range): one lowering.
		if layer.Spec.ParseStateMachine != nil {
			return genOptionalMachineLayer(layer, index, all, qo, plan, pc)
		}
		opt := *layer
		opt.Quant, opt.RangeMin, opt.RangeMax = ast.QuantRange, 0, 1
		insns, err := genStaticChain(&opt, index, all, qo, pc)
		return insns, nil, err
	case ast.QuantRange:
		if layer.RangeMax == 1 && layer.Spec.ParseStateMachine != nil {
			// One header at most: the parser machine must run (the static
			// chain would advance by the primary header only). `{1,1}` is
			// the plain layer (Laws.lean one_eq_range) unless a chain-end
			// rule demands the end signal at the bound (D-024), which the
			// machine lowering does not check.
			if layer.RangeMin == 1 {
				if layer.Spec.ChainEnd != nil {
					return nil, nil, fmt.Errorf("%w: {1,1} on %q: a parser-machine layer with a chain-end rule", ErrNotImplemented, layer.Spec.Name)
				}
				return genParserMachine(layer, index, all, qo, plan, pc)
			}
			return genOptionalMachineLayer(layer, index, all, qo, plan, pc)
		}
		if isMachineChain(layer) {
			// Two or more headers of a variable-length protocol
			// (`ipv4{1,2}`, `ipv4{2,}`): one parser machine per instance.
			return genStaticMachineChain(layer, index, all, qo, plan, pc)
		}
		if staticChainFitsRange(layer.RangeMax) {
			insns, err := genStaticChain(layer, index, all, qo, pc)
			return insns, nil, err
		}
		return genBpfLoopChain(layer, index, all, qo, pc)
	case ast.QuantPlus, ast.QuantStar:
		if isMachineChain(layer) {
			// `ipv4+` / `ipv6*`: MAX_DEPTH parser machines, as the spec
			// evaluates an open bound (machineChainBounds).
			return genStaticMachineChain(layer, index, all, qo, plan, pc)
		}
		return genBpfLoopChain(layer, index, all, qo, pc)
	}
	return nil, nil, fmt.Errorf("%w: quantifier %s on layer %q", ErrNotImplemented, layer.Quant, layer.Spec.Name)
}

// genStaticLayer emits the bounds check, dispatch check, predicates,
// and R4 advancement for a layer that is always present. Failure of
// any check jumps to dslReject.
func genStaticLayer(layer *ir.LayerInstance, index int, all []*ir.LayerInstance, qo queriedOptions, pc *predCtx) (asm.Instructions, error) {
	hs, err := headerSize(layer.Spec)
	if err != nil {
		return nil, err
	}

	insns := emitBounds(hs, dslReject)

	if index > 0 && layer.Dispatch != nil && !pc.dispatchDone(layer) {
		di, err := genParentDispatch(layer, index, all, qo, precedingLayersLeaveR4Range(all, index), layerEntryIsRange(all, index-1), dslReject)
		if err != nil {
			return nil, err
		}
		insns = append(insns, di...)
	}
	join, err := dispatchJoin(index, all)
	if err != nil {
		return nil, err
	}
	insns = append(insns, join...)

	preds, err := emitPredicates(layer.Predicates, pc)
	if err != nil {
		return nil, err
	}
	insns = append(insns, preds...)
	tail, err := emitStaticLayerTail(layer, index, hs, qo)
	if err != nil {
		return nil, err
	}
	return append(insns, tail...), nil
}

// emitStaticLayerTail closes a non-machine layer's body once its bounds,
// dispatch and predicates passed: the entry stores, the advance past the
// primary header, and the flag-gated words. Shared by the mandatory
// (genStaticLayer) and the peeked (emitPeekedIterZero) lowering.
func emitStaticLayerTail(layer *ir.LayerInstance, index, hs int, qo queriedOptions) (asm.Instructions, error) {
	var insns asm.Instructions
	if layer.Spec.HasVariableLayout() {
		// Save this layer's entry offsetBase to the slot before the
		// fixed-prefix advance so children's dispatch can recover the
		// primary-header position regardless of how far the OPT-flag
		// shift moves R4 afterwards. Mirror of parser_state.go's
		// slot store — see the lifecycle docs there for the
		// read/write ordering invariant.
		insns = append(insns, asm.StoreMem(asm.R10, bpfLoopCtxLayerEntrySlot, offsetBase, asm.DWord))
	}
	entry, err := emitLayerEntryStore(layer, qo)
	if err != nil {
		return nil, err
	}
	insns = append(insns, entry...)
	insns = append(insns, emitAdvance(hs))
	if len(layer.Spec.FlagTriggers) > 0 {
		// emitFlagTriggers must follow emitAdvance(hs) directly.
		flags, err := emitFlagTriggers(fmt.Sprintf("dsl_l%d_%d", index, layer.Index), hs, layer.Spec.FlagsByteOffset, layer.Spec.FlagTriggers, dslReject)
		if err != nil {
			return nil, err
		}
		insns = append(insns, flags...)
	}
	return insns, nil
}

// emitFlagTriggers emits one "if flag bit set then advance" block
// per trigger, in declaration order. Reads the flag byte once into
// R5; per trigger isolates the bit into R3 (And.Imm), short-circuits
// past the advance when the bit is zero (JEq), then bumps R4 by the
// trigger's fixed length after a bounds check. The total advance is
// statically bounded by sum(LenBytes) so the verifier can prove the
// running offset stays within ScratchBufSize when the layer's caller
// has already reserved that much.
//
// Caller invariant: emitFlagTriggers is invoked AFTER emitAdvance(hs),
// so offsetBase already points past the fixed primary header. The
// flag byte is read back at `-fixedHs+flagsByteOff` from offsetBase
// through the bounded idiom (emitBoundedLoad): the layers that carry
// flag triggers sit behind a variable-length parent (gre behind
// ipv4's IHL), so offsetBase is a range scalar and a plain negative
// LDX through a fresh packet pointer is rejected on PTR_TO_PACKET.
// If a future caller reorders the advance / triggers sequence in
// emitStaticLayerTail, this helper must change to match (or split
// into a "read flag byte" / "emit triggers" pair).
func emitFlagTriggers(ns string, fixedHs, flagsByteOff int, triggers []vocab.FlagTrigger, failLabel string) (asm.Instructions, error) {
	// The flag byte lands in R5 and stays there across the triggers; R3
	// is each trigger's scratch.
	insns := emitBoundedLoad(asm.R5, int16(-fixedHs+flagsByteOff), asm.Byte, failLabel)
	for i, tr := range triggers {
		skipLabel := fmt.Sprintf("%s_flag_skip_%d_%s", ns, i, tr.Name)
		insns = append(insns,
			asm.Mov.Reg(asm.R3, asm.R5),
			asm.And.Imm(asm.R3, int32(tr.BitMask)),
			asm.JEq.Imm(asm.R3, 0, skipLabel),
			asm.Mov.Reg(asm.R3, asm.R0),
			asm.Add.Reg(asm.R3, offsetBase),
			asm.Add.Imm(asm.R3, int32(tr.LenBytes)),
			asm.JGT.Reg(asm.R3, asm.R1, failLabel),
			asm.Add.Imm(offsetBase, int32(tr.LenBytes)),
			landingNoop(skipLabel),
		)
	}
	return insns, nil
}

// variableTailSkipFromHeaderLength lifts a vocab.HeaderLength into the
// codegen-internal variableTailSkip representation. Primary-header
// suffixes always set MinimumTotal so an undersized length field
// (IHL < 5, data_offset < 5) jumps to dslReject before R5 can wrap.
func variableTailSkipFromHeaderLength(vs *vocab.HeaderLength) variableTailSkip {
	return variableTailSkip{
		LenFieldByteOff: vs.LenByteOff,
		LenMask:         vs.LenMask,
		LenShift:        vs.LenShift,
		Scale:           vs.Scale,
		Base:            vs.Addend,
		MinimumTotal:    vs.Base,
	}
}

// dispatchJoinLabel marks the point in layer `index` just after its own
// (static-parent) dispatch; the absent edge of an absentable predecessor
// joins here after dispatching against the grandparent instead.
func dispatchJoinLabel(index int) string { return fmt.Sprintf("dsl_disp_join_%d", index) }

// dispatchJoin follows a layer's static-parent dispatch: it emits the
// landing an absentable predecessor's absent edge joins at.
func dispatchJoin(index int, all []*ir.LayerInstance) (asm.Instructions, error) {
	if index >= 1 && ir.AbsentEdgeApplies(all, index-1) {
		return asm.Instructions{asm.Mov.Reg(asm.R0, asm.R0).WithSymbol(dispatchJoinLabel(index))}, nil
	}
	return nil, nil
}

// genParentDispatch emits the dispatch of layer `index` against whichever
// layer precedes it at run time (§13.4 parent_dispatch(p, σ, P)). With a
// plain predecessor that is the static parent. After an absentable layer
// whose absent edge carries its own dispatch (ir.AbsentEdgeApplies) the
// static dispatch is still right on the present path. Otherwise — a run
// of consecutive optionals, or a quantified layer after an optional one —
// the runtime parent is the nearest candidate that matched: when every
// candidate dispatches the layer identically (`eth/qinq?/vlan?/ipv4`,
// ethertype in the last two bytes of each) one static read serves, else
// a cascade tests the candidates' entry slots, nearest first, and
// dispatches against the first present one (D-034). Alternation members
// keep the static rule: their group's guard already chose the member
// against the static parent. `current` is the layer being emitted — an
// alternation member when `all[index]` is its group.
func genParentDispatch(current *ir.LayerInstance, index int, all []*ir.LayerInstance, qo queriedOptions, r4IsRange, parentEntryIsRange bool, failLabel string) (asm.Instructions, error) {
	if index == 0 || current.Dispatch == nil {
		return nil, nil
	}
	static := all[index-1]
	if all[index].Alternation != nil {
		return genLayerDispatch(current, static, qo, r4IsRange, parentEntryIsRange, failLabel)
	}
	needed, parents, altReached, err := ir.NeedsParentCascade(all, index)
	if err != nil {
		return nil, err
	}
	if !needed {
		return genLayerDispatch(current, static, qo, r4IsRange, parentEntryIsRange, failLabel)
	}
	if altReached {
		return nil, fmt.Errorf("%w: %q may follow the alternation %s or one of the optional layers after it, which dispatch it differently", ErrNotImplemented, current.Spec.Name, all[parents[len(parents)-1]-1].DisplayName())
	}
	join := fmt.Sprintf("dsl_parent_join_%d_%d", index, current.Index)
	var out asm.Instructions
	for k, j := range parents {
		cand := all[j]
		last := k == len(parents)-1
		next := fmt.Sprintf("dsl_parent_next_%d_%d_%d", index, current.Index, k)
		if !last {
			if !cand.NeedsRuntimeOffset {
				return nil, fmt.Errorf("codegen: optional %q has no entry slot to test for presence (resolver bug)", cand.Spec.Name)
			}
			slot, err := qo.entrySlot(cand)
			if err != nil {
				return nil, err
			}
			out = append(out,
				asm.LoadMem(asm.R3, asm.R10, slot, asm.DWord),
				asm.JEq.Imm(asm.R3, layerEntryAbsent, next),
			)
		}
		di, err := dispatchVia(current, cand, qo, r4IsRange, layerEntryIsRange(all, j), failLabel)
		if err != nil {
			return nil, err
		}
		if k > 0 && !layerEntryIsRange(all, j) {
			if err := pinConstantLayerEntry(di, all, j); err != nil {
				return nil, err
			}
		}
		out = append(out, di...)
		if !last {
			out = append(out, asm.Ja.Label(join), asm.Mov.Reg(asm.R0, asm.R0).WithSymbol(next))
		}
	}
	// R0 is the scratch window on every path (a self-validating
	// candidate emits no instructions of its own).
	return append(out, asm.Mov.Reg(asm.R0, asm.R0).WithSymbol(join)), nil
}

// pinConstantLayerEntry replaces, in the dispatch `di` against layer j,
// each load of the layer-entry slot by the constant that layer stored
// there. It is for a layer whose entry is no range (layerEntryIsRange):
// only fixed-size layers precede it, so its entry is the sum of their
// headers.
//
// A dispatch against a layer other than the direct predecessor runs when
// every layer in between was absent, and then the slot still holds that
// constant. The verifier may not know that: it also walks the path on
// which such a layer was present, stored its own start (or the cursor
// before its bpf_loop) and yet tested as absent, because the tested entry
// slot holds a value the loop hid, or a range, which Linux 6.1 does not
// compare with the absent mark. A packet read through the slot is then
// refused in XDP native mode.
func pinConstantLayerEntry(di asm.Instructions, all []*ir.LayerInstance, j int) error {
	entry := 0
	for _, l := range all[:j] {
		hs, err := headerSize(l.Spec)
		if err != nil {
			return err
		}
		entry += hs
	}
	load := asm.LoadMem(asm.R3, asm.R10, bpfLoopCtxLayerEntrySlot, asm.DWord)
	for i, ins := range di {
		if ins.OpCode == load.OpCode && ins.Src == load.Src && ins.Offset == load.Offset {
			pinned := asm.Mov.Imm(ins.Dst, int32(entry))
			pinned.Metadata = ins.Metadata
			di[i] = pinned
		}
	}
	return nil
}

// dispatchVia emits the dispatch of `current` against a specific runtime
// parent, using the same declared edge as the resolver.
func dispatchVia(current, parent *ir.LayerInstance, qo queriedOptions, r4IsRange, parentEntryIsRange bool, failLabel string) (asm.Instructions, error) {
	c := current.Spec.SelectDispatch(parent.Spec.Name)
	if c == nil {
		return nil, fmt.Errorf("codegen: no dispatch constant for %q under %q (resolver bug)", current.Spec.Name, parent.Spec.Name)
	}
	via := &ir.LayerInstance{Spec: current.Spec, Dispatch: &ir.DispatchChoice{Type: c.Type, Const: c}}
	hs, err := headerSize(parent.Spec)
	if err != nil {
		return nil, err
	}
	return genDispatch(via, parent, hs, qo, r4IsRange, parentEntryIsRange, failLabel)
}

// withAbsentEdge wraps an absentable layer's instructions when its absent
// edge applies (ir.AbsentEdgeApplies). `present` is the layer body whose peek
// jumps to `peekFail` when the layer is absent. The absent path lands on
// its own block that bounds-checks the next layer, dispatches it against
// the grandparent (the actual runtime parent, §13.4 parent_dispatch(p, σ,
// P)), and joins the next layer past its static dispatch; the present
// path skips that block. The resolver requires both edges.
func withAbsentEdge(present asm.Instructions, peekFail string, index int, all []*ir.LayerInstance, qo queriedOptions) (asm.Instructions, error) {
	if !ir.AbsentEdgeApplies(all, index) {
		return nil, fmt.Errorf("codegen: absent edge of layer %d does not apply (chain codegen bug)", index)
	}
	gp, next := all[index-1], all[index+1]
	nextHS, err := headerSize(next.Spec)
	if err != nil {
		return nil, err
	}
	after := fmt.Sprintf("dsl_after_%d", index)
	out := append(present, asm.Ja.Label(after))
	// Absent path: R4 still ends the grandparent, R0/R1 are the scratch window.
	out = append(out, asm.Mov.Reg(asm.R0, asm.R0).WithSymbol(peekFail))
	out = append(out, emitBounds(nextHS, dslReject)...)
	di, err := dispatchVia(next, gp, qo, precedingLayersLeaveR4Range(all, index+1), layerEntryIsRange(all, index-1), dslReject)
	if err != nil {
		return nil, err
	}
	out = append(out, di...)
	out = append(out, asm.Ja.Label(dispatchJoinLabel(index+1)))
	out = append(out, asm.Mov.Reg(asm.R0, asm.R0).WithSymbol(after))
	return out, nil
}

// optionalLayerGuard lists the absentable shapes codegen cannot express.
// It is shared by `?`, `{0,m}` and `*` (chain.go, bpfloop.go). A layer
// needs a parent dispatch to tell absence by; a layer that self-validates
// on a NO_CHECK edge has its required fields probed (D-070), so it
// needs a parser that constrains one. A variable-length layer may be
// optional (one header: genOptionalMachineLayer runs its parser machine,
// emitPeekedIterZero its flag triggers) but not repeated, and not with a
// chain-end rule, whose over-run check assumes a fixed header.
func optionalLayerGuard(layer *ir.LayerInstance, index int, all []*ir.LayerInstance) error {
	if index == 0 {
		return fmt.Errorf("%w: the first layer cannot be optional", ErrNotImplemented)
	}
	if layer.Dispatch == nil {
		return fmt.Errorf("%w: optional layer %q has no dispatch to peek", ErrNotImplemented, layer.Spec.Name)
	}
	if err := optionalNoCheckGuard(layer, all[index-1]); err != nil {
		return err
	}
	// One optional header of a variable-length protocol is lowered by
	// genOptionalMachineLayer (parser machine) or emitPeekedIterZero (flag
	// triggers). A parser-machine protocol repeats as one machine per
	// instance (genStaticMachineChain, the self edge read from the previous
	// instance's entry); a repeated flag-trigger layer would need the
	// previous instance's runtime length inside one bpf_loop body.
	// No `{0,0}` reaches here: the resolver drops those layers.
	atMostOne := layer.Quant == ast.QuantOpt || (layer.Quant == ast.QuantRange && layer.RangeMax == 1)
	if !atMostOne && !isMachineChain(layer) && layer.Spec.HasVariableLayout() {
		return fmt.Errorf("%w: %q has a variable-length header without a parser machine: it can be optional (`?`, `{0,1}`) but not repeated", ErrNotImplemented, layer.Spec.Name)
	}
	if layer.Spec.ChainEnd != nil && layer.Spec.HasVariableLayout() {
		return fmt.Errorf("%w: optional %q is variable-length with a chain-end rule", ErrNotImplemented, layer.Spec.Name)
	}
	return nil
}

// optionalNoCheckGuard rejects an absentable layer when its dispatch (or
// any branch of a diverged alternation dispatch) uses plain NO_CHECK
// without a chain-end self edge.
func optionalNoCheckGuard(layer, prev *ir.LayerInstance) error {
	if layer.Dispatch.IsAltDiverged {
		for i, c := range layer.Dispatch.AltConsts {
			var parent *ir.LayerInstance
			if prev != nil && i < len(prev.Alternation) {
				parent = prev.Alternation[i]
			}
			if c != nil && c.Type == vocab.DispatchNoCheck && !selfEdgeWithChainEnd(layer, parent) {
				return fmt.Errorf("%w: optional %q with no-check dispatch cannot detect absence", ErrNotImplemented, layer.Spec.Name)
			}
		}
		return nil
	}
	// A group whose members agree is represented by its first member,
	// as in genLayerDispatch.
	if layer.Dispatch.Type == vocab.DispatchNoCheck && !selfEdgeWithChainEnd(layer, dispatchParent(prev)) {
		return fmt.Errorf("%w: optional %q with no-check dispatch cannot detect absence", ErrNotImplemented, layer.Spec.Name)
	}
	return nil
}

// selfEdgeWithChainEnd reports whether `layer` continues a chain of its
// own protocol whose headers carry an end signal (`mpls/mpls?`,
// `mpls/mpls*`): a NO_CHECK self edge then still detects absence, through
// the previous header's chain-end field that genDispatch checks.
func selfEdgeWithChainEnd(layer, parent *ir.LayerInstance) bool {
	return parent != nil && parent.Alternation == nil && parent.Spec == layer.Spec && layer.Spec.ChainEnd != nil
}

// emitPeekedIterZero emits a single-layer block with a peek-style
// dispatch: the read is otherwise identical to genStaticLayer but
// dispatch mismatch jumps to peekFailLabel instead of dslReject.
// The caller is responsible for placing peekFailLabel's landing
// somewhere sensible (a no-op for `?`, a marker after the bpf_loop
// call for `*`).
//
// Order note: peek runs before this layer's bounds check (reverse of
// genStaticLayer's bounds-then-dispatch order). That is deliberate —
// the peek reads from the parent's header, which the parent's
// emitBounds has already validated, so it is safe; and skipping the
// current layer's bounds check on the absent path avoids spurious
// dslReject when an optional layer is simply not there.
func emitPeekedIterZero(layer *ir.LayerInstance, index int, all []*ir.LayerInstance, peekFailLabel string, qo queriedOptions, pc *predCtx) (asm.Instructions, error) {
	if index == 0 || layer.Dispatch == nil {
		return nil, fmt.Errorf("%w: peeked iter-0 on %q requires a parent dispatch", ErrNotImplemented, layer.Spec.Name)
	}
	hs, err := headerSize(layer.Spec)
	if err != nil {
		return nil, err
	}
	// For a self edge of a chain-end protocol the dispatch is the previous
	// header's end signal (genDispatch), so `mpls/mpls?` peeks the s bit.
	peek, err := genParentDispatch(layer, index, all, qo, precedingLayersLeaveR4Range(all, index), layerEntryIsRange(all, index-1), peekFailLabel)
	if err != nil {
		return nil, err
	}
	preds, err := emitPredicates(layer.Predicates, pc)
	if err != nil {
		return nil, err
	}
	tail, err := emitStaticLayerTail(layer, index, hs, qo)
	if err != nil {
		return nil, err
	}
	var out asm.Instructions
	out = append(out, peek...)
	out = append(out, emitBounds(hs, dslReject)...)
	out = append(out, preds...)
	return append(out, tail...), nil
}

func genDispatch(current, parent *ir.LayerInstance, parentHS int, qo queriedOptions, r4IsRange, parentEntryIsRange bool, failLabel string) (asm.Instructions, error) {
	// A self edge of a chain-end protocol misses once the previous header
	// signalled end (spec parent_dispatch: `ended ⇒ miss`, checked before
	// the edge itself): the MPLS s bit of the label ending at R4 says no
	// further label follows. Every lowering that dispatches against a
	// same-protocol parent inherits it here.
	var pre asm.Instructions
	if selfEdgeWithChainEnd(current, parent) {
		if parent.Spec.HasVariableLayout() {
			return nil, fmt.Errorf("%w: %q follows a variable-length %q; the chain-end signal of the previous header cannot be located from the cursor", ErrNotImplemented, current.Spec.Name, parent.Spec.Name)
		}
		var err error
		pre, err = chainEndCheck(current.Spec, parentHS, staticChainFrame, failLabel)
		if err != nil {
			return nil, err
		}
	}
	var edge asm.Instructions
	var err error
	switch current.Dispatch.Type {
	case vocab.DispatchField:
		edge, err = genFieldDispatch(current, parent, parentHS, qo, r4IsRange, parentEntryIsRange, failLabel)
	case vocab.DispatchNoCheck:
		edge, err = genNoCheckDispatch(current)
	case vocab.DispatchSelfValidating:
		// A mandatory layer's boundary emits nothing: the child's parser
		// machine validates the layer via its `transition select(...) {
		// ...; default: reject; }`. An optional one must tell a miss from
		// a reject before the machine runs, so it probes the fields that
		// select requires (D-070).
		if missIsNotReject(failLabel) {
			edge, err = emitSelfValidationProbe(current.Spec, failLabel, qo.labels)
		}
	default:
		return nil, fmt.Errorf("codegen: unknown dispatch type %v", current.Dispatch.Type)
	}
	if err != nil {
		return nil, err
	}
	return append(pre, edge...), nil
}

// missIsNotReject reports whether a dispatch is emitted for a layer that
// may be absent: its failure target is a skip label rather than the
// filter's reject. Only then does a self-validating layer need its probe
// (and a parser machine its slots initialised before the dispatch); for a
// mandatory layer a miss and a reject coincide. Self-validating layers
// are never chained, so a chain iteration's non-reject target does not
// reach the probe.
func missIsNotReject(failLabel string) bool { return failLabel != dslReject }

// emitSelfValidationProbe handles an optional layer on a declared
// NO_CHECK edge (spec D-070, Layer.lean `dispatch`). It reads the
// primary-header fields the parser's entry select requires
// (vocab.Requires) at R4 and jumps to missLabel when one holds a value the
// select would reject, before anything of the layer is consumed. A field
// the packet is too short to hold is not a miss: the layer is taken as
// present and its own bounds check rejects. A select key sits inside one
// byte (the parser machine refuses wider ones), so the probe is one byte
// load per field. Clobbers R3.
func emitSelfValidationProbe(spec *vocab.ProtocolSpec, missLabel string, labels *labeler) (asm.Instructions, error) {
	// A cursor at or past the scratch window can read nothing, and the
	// layer's bounds check would reject it. Testing the high bits of R4
	// itself also ends, on kernels 6.12 / 6.15, the paths the verifier
	// carries out of a bpf_loop walk with a cursor constant its range
	// tracking has lost: a range compare there falls through and the
	// load after it is refused, while a bit test is decided on the
	// constant.
	out := asm.Instructions{asm.JSet.Imm(offsetBase, int32(-ScratchBufSize), dslReject)}
	for _, req := range spec.Requires() {
		bitOff, bits, err := findFieldBitOffset(spec, req.Field)
		if err != nil {
			return nil, err
		}
		if bitOff/8 != (bitOff+bits-1)/8 {
			return nil, fmt.Errorf("%w: self-validation field %s.%s straddles a byte", ErrNotImplemented, spec.Name, req.Field)
		}
		ok := labels.fresh("probe_ok")
		out = append(out, emitBoundedLoad(asm.R3, int16(bitOff/8), asm.Byte, ok)...)
		if shift := 8 - (bitOff%8 + bits); shift > 0 {
			out = append(out, asm.RSh.Imm(asm.R3, int32(shift)))
		}
		if bits < 8 {
			out = append(out, asm.And.Imm(asm.R3, int32(1)<<bits-1))
		}
		for _, v := range req.Values {
			out = append(out, cmpR3Const(asm.JEq, v, ok)...)
		}
		// R0 is the scratch window on every path into the landing.
		out = append(out, asm.Ja.Label(missLabel), asm.Mov.Reg(asm.R0, asm.R0).WithSymbol(ok))
	}
	return out, nil
}

// genLayerDispatch is the call-site wrapper for layer-level dispatch
// emission (genStaticLayer / parser-machine entry). It looks at `prev`
// (= the unresolved parent — possibly an alt group) to decide whether
// the current layer's dispatch needs the alt-diverged path (P3-12,
// `(ipv4|ipv6)/tcp` etc., where alts disagree on dispatch field), or
// the existing single-dispatch path (uniform alts or non-alt parent).
//
// For diverged dispatch each alt branch is emitted under a JNE check
// against matchedAltReg (loaded from the group's matched-member slot,
// which genAlternation writes). For non-diverged we keep the historical
// behavior — collapse the alt group to its first member via
// dispatchParent and call genDispatch as before.
// r4IsRange reports whether R4 (the current running offset) may be a
// range scalar at this dispatch — drives the fixed-parent negative
// readback's bounded form. parentEntryIsRange reports whether the
// parent layer's entry offset may be a range scalar — drives the
// variable-parent (layer-entry slot) forward read's bounded form.
// Both default false for fully fixed-offset chains, which keeps their
// bytecode byte-identical.
func genLayerDispatch(current, prev *ir.LayerInstance, qo queriedOptions, r4IsRange, parentEntryIsRange bool, failLabel string) (asm.Instructions, error) {
	if current.Dispatch == nil {
		return nil, nil
	}
	parent := dispatchParent(prev)
	if prev.Alternation != nil && current.Spec.ChainEnd != nil {
		// The chain-end pre-check reads the previous header at R4 minus
		// the parent's size; a group mixing the child's protocol with
		// others leaves that header unknown at compile time. Check this
		// before the diverged path so mixed self-edges never bypass the
		// chain-end guard.
		for _, alt := range prev.Alternation {
			if (alt.Spec == current.Spec) != (parent.Spec == current.Spec) {
				return nil, fmt.Errorf("%w: %q after the alternation %s mixes a self edge with other parents", ErrNotImplemented, current.Spec.Name, prev.DisplayName())
			}
		}
	}
	if current.Dispatch.IsAltDiverged {
		if prev.Alternation == nil {
			return nil, fmt.Errorf("codegen: IsAltDiverged dispatch on %q but parent is not an alt group (resolver bug)", current.Spec.Name)
		}
		slot, ok := qo.matchedSlot(prev.LayerPos)
		if !ok {
			return nil, fmt.Errorf("codegen: the alternation %s has no matched-member slot for the dispatch of %q", prev.DisplayName(), current.Spec.Name)
		}
		return genFieldDispatchAltDiverged(current, prev.Alternation, slot, qo, r4IsRange, parentEntryIsRange, failLabel)
	}
	parentHS, err := headerSize(parent.Spec)
	if err != nil {
		return nil, err
	}
	return genDispatch(current, parent, parentHS, qo, r4IsRange, parentEntryIsRange, failLabel)
}

// genFieldDispatchAltDiverged emits per-alt dispatch for a layer
// whose alt parents use different fields, a child probe, or plain
// NO_CHECK — e.g. `(ipv4|ipv6)/tcp` where IPv4 reads `protocol` at byte 9
// and IPv6 reads `next_header` at byte 6, or `(vxlan|geneve)/eth` where
// VXLAN emits nothing and Geneve checks `protocol_type`. Each alt branch
// is gated on `matchedAltReg == i` (set by genAlternation as the alt block
// falls through to altEnd), so only the matched alt's check actually runs.
//
// Layout per branch:
//
//	jne R5, i, dsl_altdisp_skip_<n>          // (omitted for last alt)
//	<setup R3 for this alt's parent>          // R0+R4 or layer-entry slot
//	ldx <field>, jne <const>, failLabel      // single-alt dispatch (empty for NO_CHECK)
//	ja dsl_altdisp_done_<n>                  // (omitted for last alt)
//	dsl_altdisp_skip_<n>:
//	...
//	dsl_altdisp_done_<n>:
//
// The last alt has no skip / ja — matchedAltReg is guaranteed to be
// N-1 if we got here (genAlternation stored the index in the slot before
// the fall-through).
func genFieldDispatchAltDiverged(current *ir.LayerInstance, altParents []*ir.LayerInstance, matchedSlot int16, qo queriedOptions, r4IsRange, parentEntryIsRange bool, failLabel string) (asm.Instructions, error) {
	consts := current.Dispatch.AltConsts
	if len(altParents) != len(consts) {
		return nil, fmt.Errorf("codegen: alt parent count %d != AltConsts count %d (resolver bug)", len(altParents), len(consts))
	}

	doneLabel := qo.labels.fresh("altdisp_done")
	insns := asm.Instructions{asm.LoadMem(matchedAltReg, asm.R10, matchedSlot, asm.DWord)}
	for i, altParent := range altParents {
		var skipLabel string
		if i+1 < len(altParents) {
			skipLabel = qo.labels.fresh("altdisp_skip")
			insns = append(insns, asm.JNE.Imm(matchedAltReg, int32(i), skipLabel))
		}

		check, err := genAltMemberDispatch(current, altParent, consts[i], qo, r4IsRange, parentEntryIsRange, failLabel)
		if err != nil {
			return nil, err
		}
		insns = append(insns, check...)

		if i+1 < len(altParents) {
			insns = append(insns, asm.Ja.Label(doneLabel))
			// `Mov R0, R0` (rather than landingNoop's `Mov R3, R3`)
			// because the path entering this skip label took JNE on
			// matchedAltReg from an earlier alt — that alt's body may
			// have ended in a parser-machine bpf_loop call, which the
			// helper is allowed to clobber R3 across. R0 is restored
			// from a stack save inside emitSelfLoop, so reading it
			// here is verifier-safe; canonical landingNoop would
			// trip an `R3 !read_ok`.
			insns = append(insns, asm.Mov.Reg(asm.R0, asm.R0).WithSymbol(skipLabel))
		}
	}
	// Same R0-vs-R3 reasoning as the skip-label landing above.
	insns = append(insns, asm.Mov.Reg(asm.R0, asm.R0).WithSymbol(doneLabel))
	return insns, nil
}

func genAltMemberDispatch(current, altParent *ir.LayerInstance, c *vocab.DispatchConst, qo queriedOptions, r4IsRange, parentEntryIsRange bool, failLabel string) (asm.Instructions, error) {
	if selfEdgeWithChainEnd(current, altParent) {
		return nil, fmt.Errorf("%w: %q follows a diverged alternation member %q with a chain-end signal", ErrNotImplemented, current.Spec.Name, altParent.Spec.Name)
	}
	switch c.Type {
	case vocab.DispatchNoCheck:
		return genNoCheckDispatchConst(c)
	case vocab.DispatchSelfValidating:
		if missIsNotReject(failLabel) {
			return emitSelfValidationProbe(current.Spec, failLabel, qo.labels)
		}
		return nil, nil
	case vocab.DispatchField:
		via := &ir.LayerInstance{Spec: current.Spec, Dispatch: &ir.DispatchChoice{Type: c.Type, Const: c}}
		var altParentHS int
		if !altParent.Spec.HasVariableLayout() {
			if _, ok := writeBackDispatchSlot(altParent, c, qo); !ok {
				var err error
				altParentHS, err = headerSize(altParent.Spec)
				if err != nil {
					return nil, err
				}
			}
		}
		return genFieldDispatch(via, altParent, altParentHS, qo, r4IsRange, parentEntryIsRange, failLabel)
	default:
		return nil, fmt.Errorf("codegen: unknown dispatch type %v", c.Type)
	}
}

// genFieldDispatch emits the check that parent.<field> == value.
//
// For fixed-size parent layers the header sits at
// [offsetBase - parentHS, offsetBase), so the field address is
// R0 + offsetBase + (fieldOff - parentHS) and the LDX uses a
// negative immediate.
//
// When the parent itself ran through a parser-state-machine its
// body may have consumed more than `parentHS` bytes (e.g. IPv6 ext
// headers), so the R4 - parentHS arithmetic no longer points at
// the parent's primary header. The parser machine writes the
// parent's *layer-entry* offset to bpfLoopCtxLayerEntrySlot before
// any extracts run; this branch reads that slot to anchor the
// dispatch read at the original ipv6_h byte 6 (next_header), which
// the ext-chain write-back keeps in sync with the final inner
// protocol.
//
// The scratch buffer holds packet bytes in network order but eBPF
// LDX reads them little-endian; rather than emit a BSwap at runtime
// we byte-swap the constant at codegen time so a single JNE suffices.
func genFieldDispatch(current, parent *ir.LayerInstance, parentHS int, qo queriedOptions, r4IsRange, parentEntryIsRange bool, failLabel string) (asm.Instructions, error) {
	if slot, ok := writeBackDispatchSlot(parent, current.Dispatch.Const, qo); ok {
		// The parent's walk keeps the dispatch byte in its write-back slot
		// (ipv6.next_header after the extension chain); no packet read.
		return emitSlotDispatchCheck(current.Dispatch.Const, slot, failLabel, qo.labels)
	}
	if parent.Spec.HasVariableLayout() {
		wbOff, wbSlot := parentWriteBackInfo(parent, qo)
		// Parser-machine parent: base is the parent's layer-entry slot
		// value, dispatch field at +fieldOff (forward read from the
		// parent's primary header start). When that slot value is a
		// range scalar (the parent itself started at a non-constant
		// offset, e.g. inner IPv4 behind a GTP tunnel) the forward read
		// through `R0 + slotval` has no proven range and is rejected on
		// PTR_TO_PACKET; the bounded idiom fixes it. A constant slot
		// (parent at a fixed offset) keeps the byte-identical fast path.
		if parentEntryIsRange {
			return emitVarParentDispatchBounded(parent.Spec, current.Dispatch.Const, wbOff, wbSlot, failLabel, qo.labels)
		}
		return emitFieldDispatchCheckWithWB(
			parent.Spec,
			current.Dispatch.Const,
			0, // parentHS=0 keeps the LDX immediate at fieldOff (anchored on layer entry, not relative to offsetBase).
			asm.R3,
			asm.Instructions{
				asm.LoadMem(asm.R3, asm.R10, bpfLoopCtxLayerEntrySlot, asm.DWord),
				asm.Add.Reg(asm.R3, asm.R0),
			},
			wbOff,
			wbSlot,
			failLabel,
			qo.labels,
		)
	}
	// Fixed parent: base is offsetBase (R4), dispatch field at
	// (fieldOff - parentHS) — negative when reading back into the
	// parent header (e.g. udp.dport at gtp_start-6). When R4 is a
	// range scalar (a preceding layer was variable-length) the
	// negative readback through a freshly built packet pointer is
	// rejected on PTR_TO_PACKET; the bounded idiom fixes it.
	if r4IsRange {
		return emitFieldDispatchCheckBounded(
			parent.Spec, current.Dispatch.Const,
			offsetBase /*offsetReg=R4*/, asm.R5 /*scalar*/, asm.R3 /*dst*/, -parentHS, failLabel,
			qo.labels,
		)
	}
	return emitFieldDispatchCheck(
		parent.Spec,
		current.Dispatch.Const,
		parentHS,
		asm.R3,
		asm.Instructions{
			asm.Mov.Reg(asm.R3, asm.R0),
			asm.Add.Reg(asm.R3, offsetBase),
		},
		failLabel,
		qo.labels,
	)
}

// findFieldBitOffset returns the bit offset (from the start of the
// header) and bit width of the named field, or an error when the
// field is missing. Thin wrapper over vocab.BitOffsetIn that adds
// the protocol-qualified diagnostic. Callers that need byte
// alignment or a size cap layer those checks on top — see
// findFieldByteOffset.
func findFieldBitOffset(spec *vocab.ProtocolSpec, name string) (bitOff, bits int, err error) {
	bitOff, bits, ok := vocab.BitOffsetIn(spec.Fields, name)
	if !ok {
		return 0, 0, fmt.Errorf("codegen: field %s.%s not found", spec.Name, name)
	}
	return bitOff, bits, nil
}

// findFieldByteOffset returns the byte offset and byte width of the
// named field, rejecting non-byte-aligned or oversized fields. Used
// by predicate / dispatch / arithmetic codegen which all read whole
// bytes via LDX.
func findFieldByteOffset(spec *vocab.ProtocolSpec, name string) (int, int, error) {
	bitOff, bits, err := findFieldBitOffset(spec, name)
	if err != nil {
		return 0, 0, err
	}
	if bitOff%8 != 0 {
		return 0, 0, fmt.Errorf("%w: field %s.%s starts at bit %d (not byte-aligned)", ErrNotImplemented, spec.Name, name, bitOff)
	}
	if bits%8 != 0 {
		return 0, 0, fmt.Errorf("%w: field %s.%s is %d bits (not byte-sized)", ErrNotImplemented, spec.Name, name, bits)
	}
	if bits/8 > 8 {
		return 0, 0, fmt.Errorf("%w: field %s.%s is %d bytes (max 8)", ErrNotImplemented, spec.Name, name, bits/8)
	}
	return bitOff / 8, bits / 8, nil
}

// findFieldByteOffset128 is a width-relaxed sibling of
// findFieldByteOffset for the F4 / F3 paths that handle 128-bit
// fields (e.g. ipv6.src / ipv6.dst). The single-load 64-bit
// constraint of the original helper does not apply here because
// the caller emits two LDX-DWord loads and joins the halves into
// a register pair.
func findFieldByteOffset128(spec *vocab.ProtocolSpec, name string) (int, int, error) {
	bitOff, bits, err := findFieldBitOffset(spec, name)
	if err != nil {
		return 0, 0, err
	}
	if bitOff%8 != 0 {
		return 0, 0, fmt.Errorf("%w: field %s.%s starts at bit %d (not byte-aligned)", ErrNotImplemented, spec.Name, name, bitOff)
	}
	if bits != 128 {
		return 0, 0, fmt.Errorf("%w: bit<128> path called with %d-bit field %s.%s", ErrNotImplemented, bits, spec.Name, name)
	}
	return bitOff / 8, bits / 8, nil
}

// subByteWindow computes the byte-aligned covering load window for a
// primary or aux field whose (bitOff, width) is not byte-clean — i.e. the
// field starts off a byte boundary or its width is not a whole number
// of bytes. It returns the byte offset to load from and the LDX byte
// count (1/2/4/8) that covers the field's bits; emitFieldLoad /
// emitBoundedLoad reads that window and slicePostAdjust narrows R3 to
// the field bits with a post-load shift + mask. ok is false when the
// field is already byte-clean (caller uses the normal whole-byte path)
// or when the covering window would exceed a single 8-byte LDX, where
// the caller's original "max 8" diagnostic is the right error.
func subByteWindow(bitOff, width int) (byteOff, loadBytes int, ok bool) {
	if width <= 0 {
		return 0, 0, false
	}
	if bitOff%8 == 0 && width%8 == 0 {
		return 0, 0, false
	}
	byteOff = bitOff / 8
	cover := (bitOff%8 + width + 7) / 8
	loadBytes = nextLDXSize(cover)
	if loadBytes == 0 {
		return 0, 0, false
	}
	return byteOff, loadBytes, true
}

// fieldIntraByteBit is the bit within its first byte at which ref's
// field starts (0 for a byte-aligned field): a primary field's from the
// vocab, an aux field's from Aux.FieldBitOff.
func fieldIntraByteBit(ref *ir.FieldRef) int {
	switch {
	case ref == nil:
		return 0
	case ref.Aux != nil:
		return ref.Aux.FieldBitOff % 8
	case ref.Field == nil || ref.Layer == nil || ref.Layer.Spec == nil:
		return 0
	}
	bitOff, _, ok := vocab.BitOffsetIn(ref.Layer.Spec.Fields, ref.Field.Name)
	if !ok {
		return 0
	}
	return bitOff % 8
}

// sliceBits is ref's slice shifted by the field's intra-byte start: the
// slice's bit range counted from the field's first byte, which every
// window and shift computation below works on. A slice of
// ipv6.traffic_class (bit 4 of the header) [0:6] is bits 4..10 of the
// field's first byte onwards (spec keyBytes and loadRefOn).
func sliceBits(ref *ir.FieldRef) (lo, hi int) {
	s := fieldIntraByteBit(ref)
	return ref.Slice.Lo + s, ref.Slice.Hi + s
}

// bareSubByteField resolves the bit geometry of an unsliced field when
// that geometry is not byte-clean — the field starts off a byte boundary
// or its width is not a whole number of bytes: a primary field's from
// its header's start, an aux field's from its entry's start
// (Aux.FieldBitOff). ok is false for slice refs, an empty or unknown
// ref, and byte-clean fields, all of which take the normal whole-byte
// path. It is the single source of the "is this a sub-byte field, and
// what are its bits?" question that fieldIsSubByte and slicePostAdjust
// both ask.
func bareSubByteField(ref *ir.FieldRef) (bitOff, width int, ok bool) {
	if ref == nil || ref.Slice != nil {
		return 0, 0, false
	}
	if ref.Aux != nil {
		bitOff, width = ref.Aux.FieldBitOff, ref.Aux.FieldBitWidth
		return bitOff, width, bitOff%8 != 0 || width%8 != 0
	}
	if ref.Field == nil || ref.Layer == nil || ref.Layer.Spec == nil {
		return 0, 0, false
	}
	bitOff, width, err := findFieldBitOffset(ref.Layer.Spec, ref.Field.Name)
	if err != nil || (bitOff%8 == 0 && width%8 == 0) {
		return 0, 0, false
	}
	return bitOff, width, true
}

// splitBareField is ref read as its [0:width] slice when ref is an
// unsliced field (primary or aux) that starts off a byte boundary and
// whose bits straddle 9 bytes, like a 64-bit field at bit 1: one LDX
// covers at most 8, so it takes the split load a slice of it takes
// (sliceSplitsLoad), with the same value. Any other ref is returned
// as is. The copy is local to codegen; the resolved IR keeps no slice.
func splitBareField(ref *ir.FieldRef) *ir.FieldRef {
	bitOff, w, ok := bareSubByteField(ref)
	if !ok || w > 64 || (bitOff%8+w+7)/8 != sliceSplitWindow {
		return ref
	}
	c := *ref
	c.Slice = &ir.FieldSlice{Lo: 0, Hi: w}
	return &c
}

// fieldNeedsNarrowing reports whether a field's load window is wider than
// the field (a bit slice, or a field that does not fill its bytes), so
// emitFieldValue has to shift and mask it.
func fieldNeedsNarrowing(ref *ir.FieldRef) bool {
	ref = splitBareField(ref)
	return ref.Slice != nil || fieldIsSubByte(ref)
}

// fieldIsSubByte reports whether ref's load went through a sub-byte
// covering window in fieldRefByteOffset, so its value needs a post-load
// shift + mask before being compared. It mirrors exactly what
// fieldRefByteOffset produces: a bare non-byte-clean field whose
// covering window fits a single LDX.
func fieldIsSubByte(ref *ir.FieldRef) bool {
	bitOff, width, ok := bareSubByteField(ref)
	if !ok {
		return false
	}
	_, _, okWin := subByteWindow(bitOff, width)
	return okWin
}

// fieldRefByteOffset returns the byte offset (relative to the
// owning layer's start, anchored on offsetBase at predicate-emit
// time) and byte width for a FieldRef. Aux references add the aux
// header's OffsetInLayer to the field's bit-window byte offset
// inside that aux header; aux header stack references with a static
// index further add Static * ElemSize so a single immediate offset
// points at the addressed entry's field. Predicate codegen uses
// this in place of findFieldByteOffset whenever the field may
// belong to an aux header.
//
// Dynamic stack indices return ErrNotImplemented from this helper —
// they need a different code shape (runtime field load + multiply +
// add) emitted via emitAuxStackDynamicLoad. Callers wrap this
// helper for the static path only.
func fieldRefByteOffset(ref *ir.FieldRef) (int, int, error) {
	if ref == nil {
		return 0, 0, fmt.Errorf("codegen: nil field ref")
	}
	ref = splitBareField(ref)
	if ref.Aux == nil {
		off, size, err := findFieldByteOffset(ref.Layer.Spec, ref.Field.Name)
		if err != nil {
			// findFieldByteOffset rejects > 8-byte fields, but a
			// bit-slice may have narrowed an Int<128> down to ≤ 64
			// bits; bypass the check for that path so e.g.
			// `ipv6.src[0:32]` reaches the load.
			if ref.Slice != nil {
				bitOff, bits, ferr := findFieldBitOffset(ref.Layer.Spec, ref.Field.Name)
				if ferr != nil {
					return 0, 0, ferr
				}
				// A field starting off a byte boundary is read from its
				// byte floor; sliceBits carries the intra-byte start.
				_ = bits
				off = bitOff / 8
				size = ref.Slice.Bits() / 8
			} else {
				// No explicit slice: a non-byte-aligned or sub-byte-sized
				// primary field still loads through a byte-aligned
				// covering window; slicePostAdjust narrows R3 to the
				// field's own bits after the load. subByteWindow returns
				// ok=false for byte-clean fields (handled above) and for
				// fields whose covering window would exceed 8 bytes, where
				// the original error is the right diagnostic.
				bitOff, bits, ferr := findFieldBitOffset(ref.Layer.Spec, ref.Field.Name)
				if ferr != nil {
					return 0, 0, ferr
				}
				bOff, loadBytes, okWin := subByteWindow(bitOff, bits)
				if !okWin {
					return 0, 0, err
				}
				off, size = bOff, loadBytes
			}
		}
		return applySliceToOffset(ref, off, size)
	}
	start, size, err := auxFieldWindow(ref)
	if err != nil {
		return 0, 0, err
	}
	base, err := auxBaseOffset(ref.Aux)
	if err != nil {
		return 0, 0, err
	}
	off := base + start
	if ref.Aux.Stack != nil {
		// Entries whose offset is only known at run time (a dynamic index,
		// or a static index behind variable-length entries) have no
		// constant fold: callers must go through emitStackEntryAddress.
		if needsEntryAddress(ref) {
			return 0, 0, fmt.Errorf("%w: %s.%s entry has no constant offset (runtime index or variable-length entries); use emitStackEntryAddress", ErrNotImplemented, ref.Layer.Spec.Name, ref.Aux.OutParam)
		}
		off += int(ref.Aux.Stack.Static) * ref.Aux.HeaderSize
	}
	return off, size, nil
}

// auxBaseOffset is the constant offset of an aux header (or of a stack's
// first entry) from its layer's start. An aux the parser walk locates has
// none: its readers go through its slot (locatedBySlot), and one that got
// here anyway is a codegen bug, reported instead of read at a wrong place.
func auxBaseOffset(aux *ir.AuxRef) (int, error) {
	if aux.OffsetInLayer < 0 {
		return 0, fmt.Errorf("codegen: aux %q has no constant offset; it must be read through its slot", aux.OutParam)
	}
	return aux.OffsetInLayer, nil
}

// auxFieldWindow is the load window of an aux field inside its entry:
// (bytes from the entry start, load bytes), narrowed by a bit slice. A
// field that starts off a byte boundary or does not fill its bytes
// (geneve OVN ingress_port, bits 33..48) is read from its byte floor
// through the smallest covering window, which slicePostAdjust narrows to
// the field's bits; a slice of it counts from the same byte floor
// (sliceBits). Every window must stay inside the entry: the walk proved
// only the entry's bytes, and past them may be past the packet.
func auxFieldWindow(ref *ir.FieldRef) (int, int, error) {
	ref = splitBareField(ref)
	aux := ref.Aux
	var start, size int
	switch {
	case ref.Slice != nil:
		var err error
		start, size, err = applySliceToOffset(ref, aux.FieldBitOff/8, 0)
		if err != nil {
			return 0, 0, err
		}
	case aux.FieldBitOff%8 == 0 && aux.FieldBitWidth%8 == 0:
		// A bit-slice may narrow a 16-byte field (srv6.segments[i].addr)
		// to a loadable window; unsliced, it is over the 8-byte limit.
		if aux.FieldBitWidth/8 > 8 {
			return 0, 0, fmt.Errorf("%w: aux field %s.%s.%s is %d bytes (max 8)", ErrNotImplemented, ref.Layer.Spec.Name, aux.OutParam, ref.Field.Name, aux.FieldBitWidth/8)
		}
		return aux.FieldBitOff / 8, aux.FieldBitWidth / 8, nil
	default:
		var ok bool
		start, size, ok = subByteWindow(aux.FieldBitOff, aux.FieldBitWidth)
		if !ok {
			return 0, 0, fmt.Errorf("%w: aux field %s.%s.%s (bit-off %d, %d bits) needs a window over 8 bytes", ErrNotImplemented, ref.Layer.Spec.Name, aux.OutParam, ref.Field.Name, aux.FieldBitOff, aux.FieldBitWidth)
		}
	}
	// A guard: with slices of narrow fields read in their own bytes, no
	// window of a bundled field passes its entry.
	if end := start + size; aux.HeaderSize > 0 && end > aux.HeaderSize {
		return 0, 0, fmt.Errorf("%w: aux field %s.%s.%s is read through bytes [%d,%d), past its %d-byte entry", ErrNotImplemented, ref.Layer.Spec.Name, aux.OutParam, ref.Field.Name, start, end, aux.HeaderSize)
	}
	return start, size, nil
}

// applySliceToOffset narrows (off, size) by the field's bit-slice
// when set. The load is rounded up to the smallest power-of-2 byte
// size that covers the slice (exact for a byte-aligned slice of 1, 2,
// 4 or 8 bytes) and kept inside the field when the field can hold it
// (sliceWindowStart); the caller is responsible for emitting the
// post-load shift + mask via slicePostAdjust. A slice covering 3, 5, 6
// or 7 bytes whose field cannot hold the window is read in those bytes
// instead (below). Readers that compare whole bytes against a network literal
// use applyExactSlice instead: a rounded window would misreport a 6- or
// 16-byte slice.
func applySliceToOffset(ref *ir.FieldRef, off, size int) (int, int, error) {
	if ref.Slice == nil {
		return off, size, nil
	}
	lo, hi := sliceBits(ref)
	byteEndExclusive := (hi + 7) / 8
	cover := byteEndExclusive - lo/8
	loadBytes := nextLDXSize(cover)
	// A slice covering 3, 5, 6 or 7 bytes of a field narrower than its
	// rounded-up window (vxlan.vni[0:24], ipv6.exts[i]._opts[0:44]) is
	// read in its own bytes, as two chunks (fieldLoadChunks), like the
	// unsliced field, and emitFieldValue narrows the composed value: the
	// window would run past the field, and past a field ending its header
	// or entry may be past the packet.
	if fb := alignedFieldBytes(ref); isMultiChunkBytes(cover) && fb > 0 && fb < loadBytes {
		return off + lo/8, cover, nil
	}
	if loadBytes == 0 && cover == sliceSplitWindow && ref.Slice.Bits() <= 64 {
		loadBytes = sliceSplitWindow
	}
	if loadBytes == 0 {
		return 0, 0, fmt.Errorf("%w: bit-slice [%d:%d] needs a %d-byte window; a slice reads at most 64 bits over at most %d bytes", ErrNotImplemented, ref.Slice.Lo, ref.Slice.Hi, cover, sliceSplitWindow)
	}
	off += sliceWindowStart(ref, loadBytes)
	return off, loadBytes, nil
}

// sliceWindowStart is the byte, from the field's start, where the load
// window covering ref's slice begins: the slice's first byte, moved back
// when the rounded-up window would run past the end of the field, so the
// read stays inside the field whenever the field is at least as wide as
// the window. Past the field may be past the packet: `ipv6.dst[92:124]`
// would read 3 bytes beyond an IPv6 header that ends the frame, and the
// bounded load would reject a packet whose field is all there.
func sliceWindowStart(ref *ir.FieldRef, loadBytes int) int {
	lo, _ := sliceBits(ref)
	start := lo / 8
	if fb := alignedFieldBytes(ref); fb >= loadBytes && start+loadBytes > fb {
		start = fb - loadBytes
	}
	return start
}

// alignedFieldBytes is the byte width of the field ref slices, or 0 for
// a field that starts off a byte boundary or does not fill its bytes:
// only a byte-aligned field has a byte extent for a window to stay
// inside; an unaligned one (traffic_class) is read from its byte floor.
func alignedFieldBytes(ref *ir.FieldRef) int {
	fieldBits := 0
	switch {
	case ref.Aux != nil:
		fieldBits = ref.Aux.FieldBitWidth
	case ref.Field != nil:
		fieldBits = ref.Field.Bits
	}
	if fieldIntraByteBit(ref) != 0 || fieldBits%8 != 0 {
		return 0
	}
	return fieldBits / 8
}

// applyExactSlice narrows (off, size) to exactly the bytes of the
// field's bit-slice, for readers that compare whole bytes against a
// network literal (IPv4 = 4, MAC = 6, IPv6 = 16 bytes) and so cannot
// use applySliceToOffset's rounded-up load window. The resolver types
// the literal against the slice width, so only a slice whose ends sit
// on byte boundaries reaches a reader; any other slice is refused.
func applyExactSlice(ref *ir.FieldRef, off, size int) (int, int, error) {
	if ref.Slice == nil {
		return off, size, nil
	}
	lo, hi := sliceBits(ref)
	if lo%8 != 0 || hi%8 != 0 {
		return 0, 0, fmt.Errorf("%w: bit-slice [%d:%d] compared with a network literal must start and end on a byte boundary", ErrNotImplemented, ref.Slice.Lo, ref.Slice.Hi)
	}
	return off + lo/8, ref.Slice.Bits() / 8, nil
}

// sliceSplitWindow is the window of a slice of at most 64 bits that
// starts and ends off byte boundaries and so straddles 9 bytes, like
// `ipv6.dst[60:124]`: one LDX reads at most 8, so the scalar readers
// load the first 8 bytes and the ninth apart and compose the value
// (sliceSplitsLoad). Such a window always lies inside the field.
const sliceSplitWindow = 9

// sliceSplitsLoad reports whether ref is a slice read through a
// sliceSplitWindow window.
func sliceSplitsLoad(ref *ir.FieldRef) bool {
	ref = splitBareField(ref)
	if ref == nil || ref.Slice == nil || ref.Slice.Bits() > 64 {
		return false
	}
	lo, hi := sliceBits(ref)
	return (hi+7)/8-lo/8 == sliceSplitWindow
}

// nextLDXSize returns the smallest LDX-acceptable byte count
// (1 / 2 / 4 / 8) ≥ cover, or 0 if cover > 8. The post-load
// shift + mask narrows the loaded value back down to the slice's
// actual bits.
func nextLDXSize(cover int) int {
	switch {
	case cover <= 1:
		return 1
	case cover <= 2:
		return 2
	case cover <= 4:
		return 4
	case cover <= 8:
		return 8
	}
	return 0
}

// slicePostAdjust returns the shift and mask the caller emits to
// pull the slice's bits out of a freshly-loaded (and byte-swapped)
// register. Returns shift = 0 and mask = 0 when no adjustment is
// needed (= byte-aligned slice that exactly fills the load, or
// no slice at all). The caller emits:
//
//	if shift > 0:  asm.RSh.Imm(R3, int32(shift))
//	if mask  > 0:  asm.LoadImm(R5, int64(mask), DWord); asm.And.Reg(R3, R5)
//	             (or And.Imm if mask fits int32)
//
// Bit numbering: the slice's network bit `lo` lives at host bit
// position `loadBytes*8 - 1 - (lo - byteStart*8)` in the swapped
// register. shift = loadBytes*8 - (hi - byteStart*8) drops the bits
// below the slice; mask = (1<<width) - 1 keeps only the slice bits.
//
// The same math applies to a bare (sliceless) primary or aux field whose bit
// geometry is not byte-clean: its load went through subByteWindow, and
// here we narrow the covering window down to the field's own bits using
// the field's intra-byte start (bitOff%8) in place of a slice's Lo.
func slicePostAdjust(ref *ir.FieldRef, loadBytes int) (shift int, mask uint64) {
	ref = splitBareField(ref)
	loadBits := loadBytes * 8
	// Resolve the field/slice high bit within the loaded window and the
	// width to keep; both the slice and the bare sub-byte field reduce
	// to shift = loadBits - hiInLoad and mask = (1<<width)-1.
	var hiInLoad, width int
	switch {
	case ref.Slice != nil:
		byteStart := sliceWindowStart(ref, loadBytes)
		lo, hi := sliceBits(ref)
		hiInLoad = hi - byteStart*8
		width = ref.Slice.Bits()
		// A slice that exactly fills the load needs no narrowing.
		if hiInLoad == loadBits && lo == byteStart*8 && width == loadBits {
			return 0, 0
		}
	default:
		bitOff, w, ok := bareSubByteField(ref)
		if !ok {
			return 0, 0
		}
		// The covering window starts at the field's byte floor, so the
		// field's high bit sits at bitOff%8 + width from the window MSB.
		hiInLoad, width = bitOff%8+w, w
	}
	shift = loadBits - hiInLoad
	mask = (uint64(1) << uint(width)) - 1
	if width >= 64 {
		mask = ^uint64(0)
	}
	return shift, mask
}

// emitAuxGating emits the runtime check that the aux is present on
// this packet's path: reads one byte from primary[Gating.ByteOff],
// masks it with Gating.Mask, and jumps to failLabel when the
// comparison disagrees. The byte address is computed via base —
// predicate-time callers pass r4Anchor() (R4 still equals layer
// entry); where-clause callers pass the anchor from
// c.layerAnchorFor(layer) (slot or absolute). The byte is the packet's
// own: the walk selected on it before any header wrote back over it. nil
// gating emits no instructions.
func emitAuxGating(g *vocab.AuxGating, base layerAnchor, failLabel string) asm.Instructions {
	if g == nil {
		return nil
	}
	if g.Never {
		return constantFail(failLabel)
	}
	base.WriteBack = false
	insns := emitFieldLoad(base, g.ByteOff, asm.Byte)
	insns = append(insns, asm.And.Imm(asm.R3, int32(g.Mask)))
	switch g.Op {
	case vocab.GatingNe:
		insns = append(insns, asm.JEq.Imm(asm.R3, int32(g.Value), failLabel))
	case vocab.GatingEq:
		insns = append(insns, asm.JNE.Imm(asm.R3, int32(g.Value), failLabel))
	}
	return insns
}

// emitDynamicStackAddressCounted emits the runtime index source byte read,
// bounds check, and multiply-add address compute for a dynamic aux
// header stack index. After it runs, R5 holds the absolute scratch
// address of the addressed stack entry's start. Callers append one
// or more LDX from R5 with field-relative offsets to read individual
// fields.
//
// `base` describes how the layer's start is anchored (layerAnchor):
//   - UseR4: R0 + offsetBase = layer start. Used by predicate codegen,
//     which runs while R4 still equals layer entry.
//   - UseSlot: R0 + the layer's runtime entry slot = layer start. Used
//     by where-clause codegen for a layer behind a variable-length one
//     (every bundled srv6 filter: srv6 follows ipv6).
//   - absolute: R0 + AbsOffset = layer start. Where-clause codegen for a
//     layer at a fixed offset.
//
// failLabel is where the bounds check jumps when the runtime index
// reaches the stack's declared capacity or its count (`bound`). R3 is
// also clobbered, and R2 when `bound` names a count source (slot or
// header byte); R5 remains live until the next emitter that touches it.
//
// MVP constraints:
//   - The dynamic index source must be a byte-aligned 1-byte
//     primary-header field of the same layer.
//   - The element size must be ≤127 (single-byte multiplier).
//   - The aux's OffsetInLayer is folded into R5 too: callers'
//     trailing LDX uses field byte offset within the aux, no extra
//     base addition required.
//
// The computed element offset is checked against both ScratchBufSize and
// the materialised packet end before exposing its address to callers.
//
// bound, when it names a count source, bounds the index by the extracted
// entries as well: an index at or past them jumps to failLabel (the entry
// is absent, spec D-031) instead of reading the bytes after the stack.
// Entries with a variable tail take emitDynamicVarTailStackAddress
// instead (no constant stride).
func emitDynamicStackAddressCounted(ref *ir.FieldRef, base layerAnchor, bound indexBound, failLabel string) (asm.Instructions, error) {
	if ref == nil || ref.Aux == nil || ref.Aux.Stack == nil || ref.Aux.Stack.IsStatic {
		return nil, fmt.Errorf("codegen: emitDynamicStackAddressCounted called on non-dynamic ref")
	}
	idxByteOff, err := dynamicIndexSource(ref)
	if err != nil {
		return nil, err
	}
	if ref.Aux.HeaderSize <= 0 || ref.Aux.HeaderSize > 127 {
		return nil, fmt.Errorf("%w: dynamic stack element size %d outside 1..127", ErrNotImplemented, ref.Aux.HeaderSize)
	}
	insns := emitDynamicIndexRead(ref, base, idxByteOff, bound, failLabel)
	insns = append(insns,
		asm.Mul.Imm(asm.R3, int32(ref.Aux.HeaderSize)),
		asm.Add.Imm(asm.R3, int32(ref.Aux.OffsetInLayer)),
	)
	switch {
	case base.UseR4:
		insns = append(insns, asm.Add.Reg(asm.R3, offsetBase))
	case base.UseSlot:
		insns = append(insns, asm.Add.Reg(asm.R3, asm.R5))
	default:
		insns = append(insns, asm.Add.Imm(asm.R3, int32(base.AbsOffset)))
	}
	return append(insns, emitExposeEntry(ref, failLabel)...), nil
}

// emitRuntimeAuxElementAddr loads `size` bytes of an aux-stack element
// field at the bpf_loop runtime index, for use INSIDE an aux-walk
// callback (genAuxWalkCallback). It mirrors the element-address
// arithmetic of emitDynamicStackAddressCounted but takes the index from R1
// (the bpf_loop iteration variable) rather than a primary-header field,
// and addresses against the callback frame: R2 = &ctx, R4 = scratchStart,
// R5 = scratchEnd. The element's byte offset from scratch start is
//
//	scalar = ctx.layerEntry + OffsetInLayer + R1*ElemSize + fieldByteOff
//
// computed in R3, then boundedScalarLoad reads `size` bytes into R0. On
// return R0 holds the loaded value; R3 is clobbered; R1/R2/R4/R5 are
// preserved — note this deliberately avoids R2 (= &ctx in the callback)
// as scratch, unlike ipv6AuxHalfCheck which uses it. The defensive
// JGE R1,Capacity keeps R1.umax tight for the verifier even though
// bpf_loop already bounds the index by max_iter.
func emitRuntimeAuxElementAddr(target *ir.QuantTarget, fieldByteOff int, size asm.Size, failLabel string) asm.Instructions {
	insns := asm.Instructions{
		asm.LoadMem(asm.R0, asm.R2, bpfLoopCbCtxLayerEntryField, asm.DWord),
		asm.Add.Imm(asm.R0, int32(target.OffsetInLayer+fieldByteOff)),
		asm.Mov.Reg(asm.R3, asm.R1),
		asm.JGE.Imm(asm.R3, int32(target.Capacity), failLabel),
		asm.Mul.Imm(asm.R3, int32(target.ElemSize)),
		asm.Add.Reg(asm.R3, asm.R0),
	}
	// boundedScalarLoad writes dst=R0 and reads scalar=R3 (distinct regs).
	return append(insns, boundedScalarLoad(asm.R0, asm.R4, asm.R3, asm.R5, size, failLabel)...)
}

// emitRuntimeAuxElementAddrOwner is the owner-option counterpart of
// emitRuntimeAuxElementAddr: it addresses an aux element inside a TCP/IPv4
// option (TCP SACK, IPv4 record-route) whose base the parser stashed as a
// scalar in an ownerSlot the main program copies into the ctx layerEntry
// field before the loop. The element byte offset from scratch start is
//
//	scalar = optionBase + offsetAfterOwner + R1*ElemSize + fieldByteOff
//
// optionBase is read from the ctx layerEntry field (R2 + a positive
// offset, like the primary helper's layer anchor) — never from a negative
// ctx offset into the parent frame, which kernel 6.6 reads incorrectly
// from inside a bpf_loop callback. The absent-option sentinel is screened
// in the main program before the loop (genQuantBpfLoop skips the bpf_loop
// when the base is the sentinel), so the callback must NOT branch on the
// base register itself: a compare on the bare base before it feeds the
// element address makes kernel 6.6 mis-JIT the dependent scratch load (any
// JEq/JGT on R0-alone reproduces it; a compare on base+offset, as inside
// boundedScalarLoad, is fine). Register contract matches the primary
// helper: loads into R0; R3 scratch; R2/R4/R5 kept.
func emitRuntimeAuxElementAddrOwner(target *ir.QuantTarget, offsetAfterOwner, fieldByteOff int, size asm.Size, failLabel string) asm.Instructions {
	insns := asm.Instructions{
		asm.LoadMem(asm.R0, asm.R2, bpfLoopCbCtxLayerEntryField, asm.DWord),
		asm.Add.Imm(asm.R0, int32(offsetAfterOwner+fieldByteOff)),
		asm.Mov.Reg(asm.R3, asm.R1),
		asm.JGE.Imm(asm.R3, int32(target.Capacity), failLabel),
		asm.Mul.Imm(asm.R3, int32(target.ElemSize)),
		asm.Add.Reg(asm.R3, asm.R0),
	}
	return append(insns, boundedScalarLoad(asm.R0, asm.R4, asm.R3, asm.R5, size, failLabel)...)
}

// auxLoadAt loads `size` bytes from the addressed aux element at
// `chunkOff` bytes past FieldByteOff into R3. Returned by
// auxLoadEmitter for the caller to invoke once per word in a multi-
// byte literal compare.
type auxLoadAt func(chunkOff int, size asm.Size) asm.Instructions

// resolveAuxSlot returns the dynamic-aux offset slot for an option the
// parser walk locates (locatedBySlot: an option, a stack bound to one, or
// a recorded aux), or ok=false when the option is not in the demand set or the
// caller runs where no slot is final. Where-form callers pass
// (whereCtx).dynamicOffsetSlotFor, bracket-form ones (predCtx).auxSlotFor.
type resolveAuxSlot func(*ir.FieldRef) (int16, bool)

// auxLoadEmitter prepares a multi-byte literal load against an aux
// header field, dispatching on the aux addressing mode:
//
//   - Single aux + static stack: prelude is empty, loadAt routes
//     through emitFieldLoad with anchor + (OffsetInLayer +
//     Static*ElemSize + FieldByteOff + chunkOff).
//   - Runtime-offset stack entry: prelude is emitStackEntryAddress (R5 = element
//     start), loadAt is LoadMem(R3, R5, FieldByteOff+chunkOff, size).
//   - An option the walk located, or a static entry of a stack bound to
//     one: prelude loads the option's dynamic-aux slot, sentinel-checks
//     (absent option), sets R5 = slot + (OffsetAfterOwner +
//     Static*ElemSize for a bound stack); loadAt reads R5-relative
//     through boundedScalarLoad.
//
// resolveSlot is consulted only for options; an aux there needs no
// gating, the slot sentinel stands in for it.
func auxLoadEmitter(ref *ir.FieldRef, anchor layerAnchor, resolveSlot resolveAuxSlot, failLabel string, labels *labeler) (asm.Instructions, auxLoadAt, error) {
	if ref == nil || ref.Aux == nil {
		return nil, nil, fmt.Errorf("codegen: auxLoadEmitter on non-aux FieldRef")
	}
	aux := ref.Aux
	// Every caller compares the window with a network literal, whose
	// width the resolver matched to the slice; the chunked loads below
	// read whole bytes, so a slice must start and end on a byte boundary
	// (applyExactSlice makes the same demand of a primary field).
	if ref.Slice != nil && (ref.Slice.Lo%8 != 0 || ref.Slice.Hi%8 != 0) {
		return nil, nil, fmt.Errorf("%w: bit-slice [%d:%d] compared with a network literal must start and end on a byte boundary", ErrNotImplemented, ref.Slice.Lo, ref.Slice.Hi)
	}
	fieldByteOff, err := auxEntryFieldStart(ref)
	if err != nil {
		return nil, nil, err
	}

	if locatedBySlot(ref) {
		if aux.OwnerOption != nil && (aux.Stack == nil || !aux.Stack.IsStatic) {
			return nil, nil, fmt.Errorf("%w: owner-bound aux %q requires a static stack index", ErrNotImplemented, aux.OutParam)
		}
		if resolveSlot == nil {
			return nil, nil, fmt.Errorf("%w: option %q not addressable from this code path", ErrNotImplemented, aux.OutParam)
		}
		slot, ok := resolveSlot(ref)
		if !ok {
			return nil, nil, fmt.Errorf("codegen: aux %q not in demand set for layer %q", aux.OutParam, ref.Layer.Spec.Name)
		}
		elemOff, err := dynamicOffsetAuxEntryOff(ref)
		if err != nil {
			return nil, nil, err
		}
		// Prelude: R5 = slot + elemOff (a SCALAR, not a pointer). It
		// survives boundedScalarLoad's clobber set so per-chunk loads
		// reuse it. The pointer is rebuilt per chunk inside
		// boundedScalarLoad which also pins the scalar.umax to fit
		// inside the ScratchBufSize-relative memory range — the
		// previous "R5 = R0 + slot" pointer-add path skipped that
		// bound check and tripped the verifier on full-range slot
		// values.
		prelude := asm.Instructions{
			asm.LoadMem(asm.R3, asm.R10, slot, asm.DWord),
			asm.JEq.Imm(asm.R3, dynamicAuxSentinel, failLabel),
			asm.Mov.Reg(asm.R5, asm.R3),
		}
		if elemOff != 0 {
			prelude = append(prelude, asm.Add.Imm(asm.R5, int32(elemOff)))
		}
		if steppedOver(ref) {
			start := aux.FieldBitOff / 8
			prelude = append(emitDynamicAuxEnd(slot, start, int32(aux.FieldBitWidth/8), failLabel), prelude...)
		}
		return prelude, func(chunkOff int, size asm.Size) asm.Instructions {
			delta := int32(fieldByteOff + chunkOff)
			insns := asm.Instructions{
				asm.Mov.Reg(asm.R2, asm.R5),
			}
			if delta != 0 {
				insns = append(insns, asm.Add.Imm(asm.R2, delta))
			}
			insns = append(insns, boundedScalarLoad(asm.R3, asm.R0, asm.R2, asm.R1, size, dslReject)...)
			return insns
		}, nil
	}

	if needsEntryAddress(ref) {
		// Dynamic index, or a static index behind variable-length entries:
		// R5 = entry start, per-chunk loads are R5-relative.
		prelude, err := emitStackEntryAddress(ref, anchor, indexBound{}, failLabel, labels)
		if err != nil {
			return nil, nil, err
		}
		return prelude, func(chunkOff int, size asm.Size) asm.Instructions {
			return asm.Instructions{
				asm.LoadMem(asm.R3, asm.R5, int16(fieldByteOff+chunkOff), size),
			}
		}, nil
	}

	totalOff, err := auxBaseOffset(aux)
	if err != nil {
		return nil, nil, err
	}
	totalOff += fieldByteOff
	if aux.Stack != nil && aux.Stack.IsStatic {
		totalOff += int(aux.Stack.Static) * aux.HeaderSize
	}
	return nil, func(chunkOff int, size asm.Size) asm.Instructions {
		return emitFieldLoad(anchor, totalOff+chunkOff, size)
	}, nil
}

// layerAnchor abstracts how to express "the byte offset of the
// owning layer's start". Three modes:
//
//   - UseR4: R0 + offsetBase = layer start. Used by bracket
//     predicates which run while R4 still equals layer entry.
//   - AbsOffset: R0 + AbsOffset = layer start. Used by where /
//     capture when the layer's runtime position is statically
//     known (no heterogeneous-size alt sits earlier in the chain).
//   - SlotOff: R0 + R10[SlotOff] = layer start. Used by where /
//     capture when a heterogeneous-size alt makes the static prefix
//     unknowable; the layer's emit stores R4 into the slot at entry,
//     downstream readers reload it at use time.
type layerAnchor struct {
	UseR4     bool
	AbsOffset int
	UseSlot   bool
	SlotOff   int16
	// WriteBack marks the layer whose parser walk writes an aux byte back
	// into its primary header: the byte at WriteBackOff is read from the
	// stack slot WriteBackSlot, not from the packet (D-032 overlay).
	WriteBack     bool
	WriteBackOff  int
	WriteBackSlot int16
}

func r4Anchor() layerAnchor         { return layerAnchor{UseR4: true} }
func absAnchor(off int) layerAnchor { return layerAnchor{AbsOffset: off} }
func slotAnchor(slot int16) layerAnchor {
	return layerAnchor{UseSlot: true, SlotOff: slot}
}

// layerEntryAbsent is the value a quantified layer's entry slot holds when
// the layer matched zero headers (D-003): the layer's sentinel store
// writes it before the first peek, and every present iteration overwrites
// it with the instance start. Same value as dynamicAuxSentinel, kept apart
// because the two slot families are read by different guards.
const layerEntryAbsent = int32(-1)

// emitLayerEntryStore records R4 (= the start of the layer instance
// being emitted) in the layer's per-layer entry slot, when the resolver
// marked the layer as referenced at a runtime offset (NeedsRuntimeOffset).
// Quantified layers store on every present iteration, so the slot ends up
// holding the last instance (D-018). Empty for unmarked layers.
func emitLayerEntryStore(layer *ir.LayerInstance, qo queriedOptions) (asm.Instructions, error) {
	if !layer.NeedsRuntimeOffset {
		return nil, nil
	}
	slot, err := qo.entrySlot(layer)
	if err != nil {
		return nil, err
	}
	return asm.Instructions{asm.StoreMem(asm.R10, slot, offsetBase, asm.DWord)}, nil
}

// emitLayerEntrySentinel marks a marked absentable layer's entry slot as
// absent before its first peek; a present iteration overwrites it
// (emitLayerEntryStore). R3 is scratch here. Empty unless the layer is
// marked and can match zero headers.
func emitLayerEntrySentinel(layer *ir.LayerInstance, qo queriedOptions) (asm.Instructions, error) {
	if !layer.NeedsRuntimeOffset || !layer.Absentable() {
		return nil, nil
	}
	slot, err := qo.entrySlot(layer)
	if err != nil {
		return nil, err
	}
	return asm.Instructions{
		asm.Mov.Imm(asm.R3, layerEntryAbsent),
		asm.StoreMem(asm.R10, slot, asm.R3, asm.DWord),
	}, nil
}

// emitLayerEntryStoreFromCb is emitLayerEntryStore for the bpf_loop chain
// callback, where R2 is the ctx pointer into the main frame and R3 the
// start of the instance being consumed.
func emitLayerEntryStoreFromCb(layer *ir.LayerInstance, qo queriedOptions) (asm.Instructions, error) {
	if !layer.NeedsRuntimeOffset {
		return nil, nil
	}
	slot, err := qo.entrySlot(layer)
	if err != nil {
		return nil, err
	}
	return asm.Instructions{asm.StoreMem(asm.R2, mainStackOffsetFromCb(slot), asm.R3, asm.DWord)}, nil
}

// emitFieldLoad reads `size` bytes at `fieldOff` from the layer
// anchored by `anchor` into R3. The three anchor modes pick different
// addressing strategies; callers don't need to branch.
//
// All three branches are PTR_TO_PACKET-safe: an explicit
// `JGT (end-of-access), R1, dslReject` precedes the load so the
// verifier propagates `r ≥ size` to the LoadMem. The check is
// mandatory for PTR_TO_PACKET and harmless for PTR_TO_MAP_VALUE.
func emitFieldLoad(anchor layerAnchor, fieldOff int, size asm.Size) asm.Instructions {
	return emitFieldLoadTo(asm.R3, anchor, fieldOff, size, dslReject)
}

// emitFieldLoadTo is emitFieldLoad into a chosen register with a chosen
// fail label; dst is the only register written.
func emitFieldLoadTo(dst asm.Register, anchor layerAnchor, fieldOff int, size asm.Size, failLabel string) asm.Instructions {
	if anchor.WriteBack && fieldOff == anchor.WriteBackOff && size == asm.Byte {
		// The written-back byte lives in its slot (zero-extended, so the
		// DWord load is the byte's value, like a packet byte load). The
		// exact match suffices because the loader admits only a
		// byte-aligned 8-bit target (resolveHeaderWritebackTargets): no
		// other field shares the byte, every read of it is a Byte load,
		// and a slice of an 8-bit field stays within that byte.
		return asm.Instructions{asm.LoadMem(dst, asm.R10, anchor.WriteBackSlot, asm.DWord)}
	}
	sizeBytes := int32(size.Sizeof())
	return append(emitFieldEnd(dst, anchor, fieldOff, sizeBytes, failLabel),
		asm.LoadMem(dst, dst, int16(-sizeBytes), size))
}

// emitFieldEnd leaves dst = the address one past the n bytes at fieldOff
// from the anchor, with those bytes proved inside the scratch window, so
// a load at dst-n .. dst-1 is in bounds; dst is the only register
// written. It does not consult the write-back overlay: emitFieldLoadTo
// does for its single load, and the one other caller reads a 3-, 5-, 6-
// or 7-byte field or a slice of one, which never contains the
// written-back byte (an 8-bit field of its own).
func emitFieldEnd(dst asm.Register, anchor layerAnchor, fieldOff int, n int32, failLabel string) asm.Instructions {
	switch {
	case anchor.UseSlot:
		insns := asm.Instructions{asm.LoadMem(dst, asm.R10, anchor.SlotOff, asm.DWord)}
		insns = append(insns, foldOffsetIntoScalar(dst, dst, int32(fieldOff), failLabel)...)
		return append(insns, boundedScalarEnd(dst, asm.R0, dst, asm.R1, n, failLabel)...)
	case anchor.UseR4:
		// emitBoundedLoad's shape, folded straight into dst.
		insns := foldOffsetIntoScalar(dst, offsetBase, int32(fieldOff), failLabel)
		return append(insns, boundedScalarEnd(dst, asm.R0, dst, asm.R1, n, failLabel)...)
	default:
		return asm.Instructions{
			asm.Mov.Reg(dst, asm.R0),
			asm.Add.Imm(dst, int32(anchor.AbsOffset+fieldOff)+n), // dst = R0 + absOff + fieldOff + n
			asm.JGT.Reg(dst, asm.R1, failLabel),
		}
	}
}

// emitHeaderCount reads a stack's element count declared as a field of
// the primary header (vocab.StackCountSpec: the byte at ByteOff plus
// Addend, srv6.segments = last_entry + 1) into dst through the layer
// anchor. Every reader through a layer anchor uses it: the where guard of
// a static index (emitCountGuard), the all() truncation guard
// (truncatedStackGuard), the bracket guard (genPredicate) and the dynamic
// index bound (emitDynamicIndexRead), each with its own comparison. The
// bpf_loop callback of any()/all() (auxWalkCountGuard) has no anchor and
// spells the read out itself; change both together.
func emitHeaderCount(dst asm.Register, anchor layerAnchor, cnt *vocab.StackCountSpec, failLabel string) asm.Instructions {
	insns := emitFieldLoadTo(dst, anchor, cnt.ByteOff, asm.Byte, failLabel)
	if cnt.Addend != 0 {
		insns = append(insns, asm.Add.Imm(dst, int32(cnt.Addend)))
	}
	return insns
}

// dynamicIndexSource validates a dynamic stack index's source field (a
// 1-byte primary field of the same layer) and returns its byte offset.
func dynamicIndexSource(ref *ir.FieldRef) (int, error) {
	stack := ref.Aux.Stack
	if stack.Dynamic == nil {
		return 0, fmt.Errorf("codegen: dynamic stack index has no source field")
	}
	if stack.Dynamic.Aux != nil {
		return 0, fmt.Errorf("%w: dynamic index source must be a primary-header field", ErrNotImplemented)
	}
	if stack.Dynamic.Layer != ref.Layer {
		return 0, fmt.Errorf("%w: dynamic index source must live on the same layer as the stack", ErrNotImplemented)
	}
	idxByteOff, idxBytes, err := findFieldByteOffset(stack.Dynamic.Layer.Spec, stack.Dynamic.Field.Name)
	if err != nil {
		return 0, err
	}
	if idxBytes != 1 {
		return 0, fmt.Errorf("%w: dynamic index source %s.%s is %d bytes (only 1-byte sources supported)", ErrNotImplemented, stack.Dynamic.Layer.Spec.Name, stack.Dynamic.Field.Name, idxBytes)
	}
	return idxByteOff, nil
}

// indexBound names where the runtime count of a stack comes from, so a
// dynamic index at or past the extracted entries is absent (D-031) rather
// than a read of the bytes after the stack. Exactly one source applies:
// the push count slot of a stack the parser machine pushes onto
// (ipv6.exts, gtp.exts), or a byte of the layer's primary header for a
// stack declared with a count field (srv6.segments: last_entry + 1,
// vocab.StackCountSpec). The zero value bounds by capacity alone.
//
// entries holds the slots of a recorded stack's positions, in the order of
// recordedNames; it is set for such a stack only.
type indexBound struct {
	slot    *int16
	hdr     *vocab.StackCountSpec
	entries []int16
}

// emitDynamicIndexRead reads a dynamic stack index into R3 through the
// same scalar and packet bounds as a field, then bounds it by the stack's
// capacity and, when bound names a count source, by the extracted entries
// (an index at or past them is absent, D-031). With a slot anchor the
// layer offset stays in R5 for the caller's address arithmetic. R2 is
// scratch for the count. An index that is the layer's written-back byte
// (ipv6.next_header after the extension chain) is read from its slot like
// any other read of that byte (emitFieldLoadTo, D-032), not off the wire.
func emitDynamicIndexRead(ref *ir.FieldRef, base layerAnchor, idxByteOff int, bound indexBound, failLabel string) asm.Instructions {
	var insns asm.Instructions
	if base.UseSlot {
		// Loaded on the write-back path too: the callers add R5 to the entry
		// offset (emitDynamicStackAddressCounted, emitEntryBaseScalar).
		insns = append(insns, asm.LoadMem(asm.R5, asm.R10, base.SlotOff, asm.DWord))
	}
	if base.WriteBack && idxByteOff == base.WriteBackOff {
		insns = append(insns, asm.LoadMem(asm.R3, asm.R10, base.WriteBackSlot, asm.DWord))
	} else {
		switch {
		case base.UseSlot:
			insns = append(insns, foldOffsetIntoScalar(asm.R3, asm.R5, int32(idxByteOff), failLabel)...)
		case base.UseR4:
			insns = append(insns, foldOffsetIntoScalar(asm.R3, offsetBase, int32(idxByteOff), failLabel)...)
		default:
			insns = append(insns, asm.Mov.Imm(asm.R3, int32(base.AbsOffset+idxByteOff)))
		}
		insns = append(insns, boundedScalarLoad(asm.R3, asm.R0, asm.R3, asm.R1, asm.Byte, failLabel)...)
	}
	insns = append(insns, asm.JGE.Imm(asm.R3, int32(ref.Aux.Stack.Capacity), failLabel))
	switch {
	case bound.slot != nil:
		insns = append(insns, asm.LoadMem(asm.R2, asm.R10, *bound.slot, asm.DWord))
	case bound.hdr != nil:
		// The count through the same anchor as the index, into R2 so R3
		// (the index) and R5 (the slot value) survive.
		insns = append(insns, emitHeaderCount(asm.R2, base, bound.hdr, failLabel)...)
	default:
		return insns
	}
	return append(insns, asm.JGE.Reg(asm.R3, asm.R2, failLabel))
}

// emitEntryBaseScalar sets R3 = scalar offset of the stack's entry 0 from
// the layer anchor. For a slot anchor, `slotInR5` says the caller already
// holds the slot value in R5 (emitDynamicIndexRead leaves it there);
// otherwise the slot is loaded.
func emitEntryBaseScalar(ref *ir.FieldRef, base layerAnchor, slotInR5 bool) asm.Instructions {
	switch {
	case base.UseSlot && slotInR5:
		return asm.Instructions{asm.Mov.Reg(asm.R3, asm.R5), asm.Add.Imm(asm.R3, int32(ref.Aux.OffsetInLayer))}
	case base.UseSlot:
		return asm.Instructions{asm.LoadMem(asm.R3, asm.R10, base.SlotOff, asm.DWord), asm.Add.Imm(asm.R3, int32(ref.Aux.OffsetInLayer))}
	case base.UseR4:
		return asm.Instructions{asm.Mov.Reg(asm.R3, offsetBase), asm.Add.Imm(asm.R3, int32(ref.Aux.OffsetInLayer))}
	}
	return asm.Instructions{asm.Mov.Imm(asm.R3, int32(base.AbsOffset+ref.Aux.OffsetInLayer))}
}

// emitVarTailStep advances R3 from the start of one variable-length entry
// to the start of the next: R2 = tail(entry) from its length byte, then
// R3 += ElemSize + R2 (the parser's own arithmetic, emitTailLengthScalar).
func emitVarTailStep(ref *ir.FieldRef, vt variableTailSkip, shift int, failLabel string) asm.Instructions {
	insns := asm.Instructions{asm.Mov.Reg(asm.R2, asm.R3), asm.Add.Imm(asm.R2, int32(vt.LenFieldByteOff))}
	insns = append(insns, boundedScalarLoad(asm.R2, asm.R0, asm.R2, asm.R1, asm.Byte, failLabel)...)
	insns = append(insns, emitTailLengthScalar(vt, shift, asm.R2, failLabel)...)
	return append(insns, asm.Add.Imm(asm.R3, int32(ref.Aux.HeaderSize)), asm.Add.Reg(asm.R3, asm.R2))
}

// emitExposeEntry turns the scalar entry offset in R3 into R5 = entry
// start and R3 = R5 + HeaderSize: the scalar is bounded, the pointer
// formed, and the fixed part of the entry proved inside the window.
func emitExposeEntry(ref *ir.FieldRef, failLabel string) asm.Instructions {
	return asm.Instructions{
		asm.JGT.Imm(asm.R3, int32(ScratchBufSize-ref.Aux.HeaderSize), failLabel),
		asm.Mov.Reg(asm.R5, asm.R0),
		asm.Add.Reg(asm.R5, asm.R3),
		asm.Mov.Reg(asm.R3, asm.R5),
		asm.Add.Imm(asm.R3, int32(ref.Aux.HeaderSize)),
		asm.JGT.Reg(asm.R3, asm.R1, failLabel),
	}
}

// emitDynamicVarTailStackAddress is emitDynamicStackAddressCounted for a
// stack whose entries carry a variable tail (ipv6.exts): entry i has no
// constant stride, so the walk of emitStaticStackEntryAddress is unrolled
// up to the push bound and stops at the step the runtime index names.
// Leaves R5 = entry start and R3 = R5 + HeaderSize. R2/R3 are clobbered.
func emitDynamicVarTailStackAddress(ref *ir.FieldRef, base layerAnchor, idxBound indexBound, failLabel string, labels *labeler) (asm.Instructions, error) {
	idxByteOff, err := dynamicIndexSource(ref)
	if err != nil {
		return nil, err
	}
	vt, ok := variableTailFor(ref.Layer.Spec, ref.Aux.HeaderName)
	if !ok {
		return nil, fmt.Errorf("codegen: emitDynamicVarTailStackAddress on %s.%s without a variable tail", ref.Layer.Spec.Name, ref.Aux.OutParam)
	}
	shift := log2PowerOfTwo(vt.Scale)
	if shift < 0 {
		return nil, fmt.Errorf("%w: variable-tail scale %d is not a power of two", ErrNotImplemented, vt.Scale)
	}
	// R3 = index (R5 = slot value for a slot anchor); park the index in R2,
	// build the entry-0 base in R3, then keep the index in R5.
	insns := emitDynamicIndexRead(ref, base, idxByteOff, idxBound, failLabel)
	insns = append(insns, asm.Mov.Reg(asm.R2, asm.R3))
	insns = append(insns, emitEntryBaseScalar(ref, base, true)...)
	insns = append(insns, asm.Mov.Reg(asm.R5, asm.R2))
	// Walk entry by entry until the step the index names; a stack can hold
	// at most pushBound entries, so an index past that is absent. The last
	// possible index needs no further step.
	bound := min(ref.Aux.Stack.Capacity, pushBound(ref.Layer.Spec, ref.Aux.OutParam))
	found := labels.fresh("varwalk")
	for k := 0; k < bound-1; k++ {
		insns = append(insns, asm.JEq.Imm(asm.R5, int32(k), found))
		insns = append(insns, emitVarTailStep(ref, vt, shift, failLabel)...)
	}
	insns = append(insns, asm.JNE.Imm(asm.R5, int32(bound-1), failLabel), landingNoop(found))
	return append(insns, emitExposeEntry(ref, failLabel)...), nil
}

// emitRecordedStackAddress is emitDynamicStackAddressCounted for a stack
// whose positions the parser recorded: the entry lies the index times the
// entry size behind entry 0, or where its own slot says (entrySlots). The
// count bound makes every slot it reads one the parser wrote; base only
// locates the index and the count.
func emitRecordedStackAddress(ref *ir.FieldRef, base layerAnchor, bound indexBound, failLabel string) (asm.Instructions, error) {
	if len(bound.entries) == 0 {
		return nil, fmt.Errorf("codegen: positions of stack %s.%s not in the demand set", ref.Layer.Spec.Name, ref.Aux.OutParam)
	}
	idxByteOff, err := dynamicIndexSource(ref)
	if err != nil {
		return nil, err
	}
	insns := emitDynamicIndexRead(ref, base, idxByteOff, bound, failLabel)
	if !entrySlots(ref.Layer.Spec, ref.Aux.OutParam) {
		insns = append(insns,
			asm.Mul.Imm(asm.R3, int32(ref.Aux.HeaderSize)),
			asm.LoadMem(asm.R5, asm.R10, bound.entries[0], asm.DWord),
			asm.Add.Reg(asm.R3, asm.R5),
		)
		return append(insns, emitExposeEntry(ref, failLabel)...), nil
	}
	// The slots lie next to each other, entry 0 lowest (recordedEntry). There
	// is one for each entry the walk can push, maybe fewer than the capacity.
	insns = append(insns,
		asm.JGE.Imm(asm.R3, int32(len(bound.entries)), failLabel),
		asm.LSh.Imm(asm.R3, 3),
		asm.Mov.Reg(asm.R5, asm.R10),
		asm.Add.Reg(asm.R5, asm.R3),
		asm.LoadMem(asm.R3, asm.R5, bound.entries[0], asm.DWord),
	)
	return append(insns, emitExposeEntry(ref, failLabel)...), nil
}

// emitStackEntryAddress leaves R5 = the start of the stack entry `ref`
// names and R3 = R5 + HeaderSize (proved inside the window), for entries
// whose offset is not a compile-time constant (needsEntryAddress):
//
//   - a static index walked through variable-length entries
//     (emitStaticStackEntryAddress; the caller guarded it against the
//     push count),
//   - a dynamic index into fixed-size entries (emitDynamicStackAddressCounted),
//   - a dynamic index into variable-length entries, unrolled up to the
//     push bound (emitDynamicVarTailStackAddress),
//   - a dynamic index into a stack whose positions the parser recorded
//     (emitRecordedStackAddress).
//
// A dynamic index into a push-counted stack needs `bound.slot`: without
// the pushed count the walk would read entries the parser never pushed
// (D-031), so that call is refused rather than left to convention. A
// stack with a declared count field gets `bound.hdr` from the where side
// (whereCtx.stackEntryAddress); the predicate side never sees a dynamic
// index (the resolver refuses it in brackets) and passes the zero bound.
// R2/R3 are clobbered.
func emitStackEntryAddress(ref *ir.FieldRef, base layerAnchor, bound indexBound, failLabel string, labels *labeler) (asm.Instructions, error) {
	if ref.Aux.Stack.IsStatic {
		return emitStaticStackEntryAddress(ref, base, failLabel)
	}
	if bound.slot == nil && needsPushCount(ref) {
		return nil, fmt.Errorf("codegen: dynamic index into the push-counted stack %s.%s without its count slot (D-031)", ref.Layer.Spec.Name, ref.Aux.OutParam)
	}
	if isRecordedStack(ref) {
		return emitRecordedStackAddress(ref, base, bound, failLabel)
	}
	if isVarTailStack(ref) {
		return emitDynamicVarTailStackAddress(ref, base, bound, failLabel, labels)
	}
	return emitDynamicStackAddressCounted(ref, base, bound, failLabel)
}

// needsEntryAddress reports whether a stack reference's entry offset is
// only known at run time: a dynamic index, or a static index into
// variable-length entries (isVarTailStack).
func needsEntryAddress(ref *ir.FieldRef) bool {
	if ref == nil || ref.Aux == nil || ref.Aux.Stack == nil {
		return false
	}
	if isRecorded(ref) {
		return false // read off its recorded position (locatedBySlot)
	}
	// Entry 0 of a variable-length stack still starts at the stack base.
	return !ref.Aux.Stack.IsStatic || (ref.Aux.Stack.Static > 0 && isVarTailStack(ref))
}

// isVarTailStack reports whether the stack `ref` indexes holds entries
// with a @kunai_variable_tail (ipv6.exts: 8 + 8·hdr_ext_len bytes), so
// entry i does not sit at base + i·ElemSize.
func isVarTailStack(ref *ir.FieldRef) bool {
	if ref == nil || ref.Aux == nil || ref.Aux.Stack == nil || ref.Aux.OwnerOption != nil || ref.Layer == nil {
		return false
	}
	_, ok := variableTailFor(ref.Layer.Spec, ref.Aux.HeaderName)
	return ok
}

// auxEntryFieldStart is the byte at which `ref`'s field (or the first
// byte its bit-slice touches) starts inside its aux entry, for emitters
// that pick their own load sizes (auxLoadEmitter's multi-word literal
// readers): the window size, and with it the 8-byte limit of a single
// LDX, does not apply to them.
func auxEntryFieldStart(ref *ir.FieldRef) (int, error) {
	if ref.Aux.FieldBitOff%8 != 0 || ref.Aux.FieldBitWidth%8 != 0 {
		return 0, fmt.Errorf("%w: aux field %s.%s.%s not byte-aligned", ErrNotImplemented, ref.Layer.Spec.Name, ref.Aux.OutParam, ref.Field.Name)
	}
	off := ref.Aux.FieldBitOff / 8
	if ref.Slice != nil {
		off += ref.Slice.Lo / 8
	}
	return off, nil
}

// emitStaticStackEntryAddress leaves R5 = the start of entry `Static`
// (and R3 = R5 + HeaderSize, proved inside the window). Fixed-size
// entries sit at base + Static·ElemSize; entries with a variable tail
// are walked: entry₀ starts at the stack base, entry_{k+1} at entry_k +
// ElemSize + tail(entry_k), measured with the parser's own arithmetic
// (emitTailLengthScalar). The caller has already guarded the index
// against the push count, so every entry walked is present; the loads
// are still bounded for the verifier. R2/R3 are clobbered.
func emitStaticStackEntryAddress(ref *ir.FieldRef, base layerAnchor, failLabel string) (asm.Instructions, error) {
	insns := emitEntryBaseScalar(ref, base, false)
	vt, varTail := variableTailFor(ref.Layer.Spec, ref.Aux.HeaderName)
	switch {
	case !varTail:
		if ref.Aux.Stack.Static > 0 {
			insns = append(insns, asm.Add.Imm(asm.R3, int32(ref.Aux.Stack.Static)*int32(ref.Aux.HeaderSize)))
		}
	default:
		shift := log2PowerOfTwo(vt.Scale)
		if shift < 0 {
			return nil, fmt.Errorf("%w: variable-tail scale %d is not a power of two", ErrNotImplemented, vt.Scale)
		}
		for k := uint64(0); k < ref.Aux.Stack.Static; k++ {
			insns = append(insns, emitVarTailStep(ref, vt, shift, failLabel)...)
		}
	}
	return append(insns, emitExposeEntry(ref, failLabel)...), nil
}

// fieldLoadSite is where a scalar field read sits: the anchor the layer
// is reached through (an aux's gating and a stack entry's walk start
// there), the anchor the field itself is read through (they differ for a
// predicate behind a write-back overlay), how a runtime-offset stack
// entry is located from the gate anchor, the slot holding where the
// walk found an option (nil where none is known), and the label an
// absent field jumps to.
type fieldLoadSite struct {
	gate, load layerAnchor
	entryAddr  func(ref *ir.FieldRef, base layerAnchor, failLabel string) (asm.Instructions, error)
	auxSlot    func(*ir.FieldRef) (int16, bool)
	fail       string
}

// slotOf is the slot of an aux the walk located (locatedBySlot).
func (site fieldLoadSite) slotOf(ref *ir.FieldRef) (int16, error) {
	if site.auxSlot != nil {
		if slot, ok := site.auxSlot(ref); ok {
			return slot, nil
		}
	}
	return 0, fmt.Errorf("codegen: aux %s.%s not in the demand set", ref.Layer.Spec.Name, ref.Aux.OutParam)
}

// predicateLoadSite is the site of a bracket predicate: gating off R4 at
// layer entry, primary fields through pc's anchor, entries walked with no
// count bound beyond the static guard, options through pc's slots.
func predicateLoadSite(pc *predCtx) fieldLoadSite {
	return fieldLoadSite{
		gate: r4Anchor(),
		load: pc.fieldAnchor(),
		entryAddr: func(ref *ir.FieldRef, base layerAnchor, failLabel string) (asm.Instructions, error) {
			return emitStackEntryAddress(ref, base, indexBound{}, failLabel, pc.labelsOrNil())
		},
		auxSlot: pc.auxSlotFor,
		fail:    dslReject,
	}
}

// scalarFieldWindow is the byte offset and width of the window a scalar
// read of ref covers: from the recorded position for an option or aux
// the walk locates (locatedBySlot), from the entry start for a
// runtime-offset stack entry, from the layer otherwise. A slice narrows
// the window in every case.
func scalarFieldWindow(ref *ir.FieldRef) (off, bytes int, err error) {
	switch {
	case locatedBySlot(ref):
		base, err := dynamicOffsetAuxEntryOff(ref)
		if err != nil {
			return 0, 0, err
		}
		start, size, err := auxFieldWindow(ref)
		return base + start, size, err
	case needsEntryAddress(ref):
		return auxFieldWindow(ref)
	}
	return fieldRefByteOffset(ref)
}

// emitScalarFieldLoad reads the window covering a field of at most 8
// bytes, or a slice straddling 9 (below), into R3, little-endian and
// unnormalised, and returns its width and the size of the load into R3.
// An option or aux the walk located is read off its recorded position
// (emitDynamicAuxEnd: the sentinel means absent). A field at a
// runtime offset (a dynamic index, or an entry past variable-length
// ones) goes through site.entryAddr, which leaves R5 at the entry start
// and needs no gating (the walk extracted the entry). Any other field
// gates an aux on presence and loads off site.load. R2 and R5 may be
// clobbered. The read touches R10 only through a slot (an option's, a
// where clause's layer slot, a write-back overlay), so an R4-anchored
// site reading no option, the one bpf_loop callbacks replay bracket
// predicates with, keeps it off the stack.
//
// Two shapes leave a second register for emitFieldValue to fold in, so
// the caller appends emitFieldValue before anything else touches R2. A
// slice straddling 9 bytes (sliceSplitsLoad) reads its first 8 into R3
// as a DWord and the ninth into R2. A byte-aligned 3-, 5-, 6- or 7-byte
// field (isMultiChunkBytes), or a slice covering that many bytes of a
// field too narrow for the rounded-up window (applySliceToOffset), has no LDX of its own size
// and a wider one would read past it, which for a field ending its
// header or entry may be past the packet: its bytes are proved in bounds
// once and read as two chunks (fieldLoadChunks), the trailing one into
// R2 and the leading one into R3.
func emitScalarFieldLoad(ref *ir.FieldRef, site fieldLoadSite) (asm.Instructions, int, asm.Size, error) {
	ref = splitBareField(ref)
	off, bytes, err := scalarFieldWindow(ref)
	if err != nil {
		return nil, 0, 0, err
	}
	if bytes == sliceSplitWindow {
		return emitSplitSliceLoad(ref, site, off)
	}
	lead, tail, err := fieldLoadChunks(bytes)
	if err != nil {
		return nil, 0, 0, err
	}
	// The field's first byte sits at base+baseOff: below the end pointer
	// the bounds proof leaves in R3, or inside the entry R5 points at.
	var insns asm.Instructions
	base, baseOff := asm.R3, -bytes
	switch {
	case locatedBySlot(ref):
		slot, err := site.slotOf(ref)
		if err != nil {
			return nil, 0, 0, err
		}
		n := provedBytes(ref, off, bytes)
		insns, baseOff = emitDynamicAuxEnd(slot, off, int32(n), site.fail), -n
	case needsEntryAddress(ref):
		insns, err = site.entryAddr(ref, site.gate, site.fail)
		if err != nil {
			return nil, 0, 0, err
		}
		base, baseOff = asm.R5, off
	default:
		if ref.Aux != nil {
			insns = emitAuxGating(ref.Aux.Gating, site.gate, site.fail)
		}
		if tail == asm.InvalidSize {
			return append(insns, emitFieldLoad(site.load, off, lead)...), bytes, lead, nil
		}
		insns = append(insns, emitFieldEnd(asm.R3, site.load, off, int32(bytes), dslReject)...)
	}
	if tail != asm.InvalidSize {
		insns = append(insns, asm.LoadMem(asm.R2, base, int16(baseOff+bytes-tail.Sizeof()), tail))
	}
	return append(insns, asm.LoadMem(asm.R3, base, int16(baseOff), lead)), bytes, lead, nil
}

// steppedOver reports whether the walk passes ref's option by its length
// without extracting it. The packet may then end inside the option's
// header, so a read of a part of a field proves the whole field (D-006).
func steppedOver(ref *ir.FieldRef) bool {
	l := ref.Layer.Spec.ParseStateMachine.AuxLayouts[ref.Aux.OutParam]
	return l != nil && l.IsOption() && !l.Extracted
}

// provedBytes is how many bytes from off a read of the `bytes` there proves
// to lie in the packet.
func provedBytes(ref *ir.FieldRef, off, bytes int) int {
	if !steppedOver(ref) {
		return bytes
	}
	return max(bytes, (ref.Aux.FieldBitOff+ref.Aux.FieldBitWidth+7)/8-off)
}

// isMultiChunkBytes reports whether a byte-aligned field of this many
// bytes has no LDX of its own size and is read as two chunks
// (fieldLoadChunks).
func isMultiChunkBytes(bytes int) bool {
	return bytes == 3 || bytes == 5 || bytes == 6 || bytes == 7
}

// fieldLoadChunks is how emitScalarFieldLoad reads a window of `bytes`
// bytes: `lead` is the size of the load at the window's first byte, and
// `tail` that of a second load ending on its last byte, asm.InvalidSize
// for a window one LDX covers. A 3-, 5- or 6-byte field splits into 2+1,
// 4+1 or 4+2. A 7-byte field reads two Words that share its fourth byte:
// both loads stay inside the field, and emitFieldValue ORs the shared
// byte onto itself.
func fieldLoadChunks(bytes int) (lead, tail asm.Size, err error) {
	switch bytes {
	case 3:
		return asm.Half, asm.Byte, nil
	case 5:
		return asm.Word, asm.Byte, nil
	case 6:
		return asm.Word, asm.Half, nil
	case 7:
		return asm.Word, asm.Word, nil
	}
	lead, err = asmSizeFor(bytes)
	return lead, asm.InvalidSize, err
}

// emitSplitSliceLoad is emitScalarFieldLoad for a slice whose window,
// at off, straddles 9 bytes: the ninth byte into R2, then the first 8
// into R3. The window lies inside the field, so an entry the walk
// proved whole covers it.
func emitSplitSliceLoad(ref *ir.FieldRef, site fieldLoadSite, off int) (asm.Instructions, int, asm.Size, error) {
	switch {
	case locatedBySlot(ref):
		slot, err := site.slotOf(ref)
		if err != nil {
			return nil, 0, 0, err
		}
		n := provedBytes(ref, off, sliceSplitWindow)
		return append(emitDynamicAuxEnd(slot, off, int32(n), site.fail),
			asm.LoadMem(asm.R2, asm.R3, int16(8-n), asm.Byte),
			asm.LoadMem(asm.R3, asm.R3, int16(-n), asm.DWord),
		), 8, asm.DWord, nil
	case needsEntryAddress(ref):
		addr, err := site.entryAddr(ref, site.gate, site.fail)
		if err != nil {
			return nil, 0, 0, err
		}
		return append(addr,
			asm.LoadMem(asm.R2, asm.R5, int16(off+8), asm.Byte),
			asm.LoadMem(asm.R3, asm.R5, int16(off), asm.DWord),
		), 8, asm.DWord, nil
	}
	var insns asm.Instructions
	if ref.Aux != nil {
		insns = append(insns, emitAuxGating(ref.Aux.Gating, site.gate, site.fail)...)
	}
	insns = append(insns, emitFieldLoadTo(asm.R2, site.load, off+8, asm.Byte, dslReject)...)
	return append(insns, emitFieldLoad(site.load, off, asm.DWord)...), 8, asm.DWord, nil
}

// emitFieldValue turns the window emitScalarFieldLoad left in R3 into
// the field's numeric value: host byte order, then a slice or a sub-byte
// field shifted and masked down to its bits. A slice straddling 9 bytes
// shifts the bits before it out of the first 8, takes the rest from the
// ninth byte in R2, and drops the bits after it. A 3-, 5-, 6- or 7-byte
// field is its leading chunk in R3 shifted above the bytes that follow
// it, ORed with its trailing chunk in R2 (fieldLoadChunks).
func emitFieldValue(ref *ir.FieldRef, bytes int, size asm.Size) asm.Instructions {
	ref = splitBareField(ref)
	if sliceSplitsLoad(ref) {
		lo, _ := sliceBits(ref)
		s := int32(lo % 8)
		insns := asm.Instructions{
			asm.HostTo(asm.BE, asm.R3, asm.DWord),
			asm.LSh.Imm(asm.R3, s),
			asm.RSh.Imm(asm.R2, 8-s),
			asm.Or.Reg(asm.R3, asm.R2),
		}
		if w := ref.Slice.Bits(); w < 64 {
			insns = append(insns, asm.RSh.Imm(asm.R3, int32(64-w)))
		}
		return insns
	}
	if _, tail, _ := fieldLoadChunks(bytes); tail != asm.InvalidSize {
		insns := asm.Instructions{
			asm.HostTo(asm.BE, asm.R3, size),
			asm.LSh.Imm(asm.R3, int32(8*(bytes-size.Sizeof()))),
		}
		if tail != asm.Byte {
			insns = append(insns, asm.HostTo(asm.BE, asm.R2, tail))
		}
		insns = append(insns, asm.Or.Reg(asm.R3, asm.R2))
		return append(insns, emitSliceShiftMask(ref, bytes)...)
	}
	var insns asm.Instructions
	if bytes > 1 {
		insns = append(insns, asm.HostTo(asm.BE, asm.R3, size))
	}
	return append(insns, emitSliceShiftMask(ref, bytes)...)
}

// headerSize sums the protocol's header field bits, rejecting
// non-byte-aligned totals.
func headerSize(spec *vocab.ProtocolSpec) (int, error) {
	bits := vocab.SumBits(spec.Fields)
	if bits%8 != 0 {
		return 0, fmt.Errorf("%w: protocol %s has %d-bit header (not byte-aligned)", ErrNotImplemented, spec.Name, bits)
	}
	return bits / 8, nil
}

func asmSizeFor(bytes int) (asm.Size, error) {
	switch bytes {
	case 1:
		return asm.Byte, nil
	case 2:
		return asm.Half, nil
	case 4:
		return asm.Word, nil
	case 8:
		return asm.DWord, nil
	}
	return 0, fmt.Errorf("%w: field size %d bytes not supported", ErrNotImplemented, bytes)
}

// byteSwap reverses the bottom `bytes` bytes of v. eBPF LDX reads
// packet bytes little-endian, so comparing a network-order field to a
// byte-swapped constant yields the same result as comparing the
// host-order value to the natural constant — one instruction shorter
// than an explicit BSwap.
func byteSwap(v uint64, bytes int) uint64 {
	var out uint64
	for range bytes {
		out = (out << 8) | (v & 0xFF)
		v >>= 8
	}
	return out
}
