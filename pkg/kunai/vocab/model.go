// Package vocab loads protocol vocabulary from .p4 sources and classifies
// their dispatch constants for downstream one-liner resolution and
// codegen.
package vocab

import (
	"fmt"
	"slices"

	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab/p4lite"
)

// ProtocolSpec is the in-memory representation of one .p4 protocol file
// (e.g. ipv4.p4). The fields below are everything downstream passes
// (resolver / codegen) need; the full p4lite AST is kept on File for
// future use without changing this struct.
type ProtocolSpec struct {
	Name       string          // lowercase, derived from filename (eth, ipv4, ...)
	HeaderName string          // e.g. "ipv4_h"
	Fields     []Field         // header field layout, in declaration order
	Consts     []DispatchConst // classified dispatch constants
	// MaxDepth overrides codegen's default bpf_loop iteration cap for
	// this protocol when it appears as a chained (`+/*/{n,m>4}`)
	// layer. Zero means "use the codegen default". Declared in the
	// .p4 file as `const bit<N> <SELF>_MAX_DEPTH = <n>;`.
	MaxDepth int
	// ChainEnd declares a per-iteration termination condition for
	// chain codegen: when the named field of the just-consumed
	// header equals Value, the bpf_loop callback returns 1 so the
	// chain stops without consuming further bytes. Nil when the
	// vocab declared no <SELF>_CHAIN_END_<FIELD> const.
	ChainEnd *ChainEndConst
	// FlagTriggers is an ordered set of "if a flag bit is set,
	// advance R4 by N bytes" rules used by protocols whose header
	// suffix is not a single declared length but a chain of
	// independent optional 4-byte fields. GRE is the canonical case
	// (Checksum / Key / Sequence each gated by a separate flag bit).
	// When non-empty, FlagsByteOffset names the byte that carries
	// the flag bits within the primary header.
	FlagTriggers    []FlagTrigger
	FlagsByteOffset int
	// ParseStateMachine is a normalised view of the protocol's
	// `parser` block, populated when the block describes more than
	// the trivial "extract primary header; transition accept;"
	// shape. Codegen interprets it to handle protocols with optional
	// blocks (GTP), self-loop chains driven by in-protocol fields
	// (GTP extension headers), or variable-length sub-headers (IPv6
	// extension headers, SRv6 segment list).
	//
	// nil for protocols whose parser block is the trivial single-
	// state extract+accept shape; codegen routes those through the
	// existing fixed-size path with no behaviour change.
	ParseStateMachine *ParseStateMachine
	// HeaderAnnotations records per-header @kunai_* decorators read
	// from the .p4 source. Nil-or-missing entries mean "no kunai
	// annotations on that header"; the primary header may also appear
	// here when it carries cross-cutting kunai metadata that the
	// dispatch-const / parser-block channels can't express.
	HeaderAnnotations map[string]*HeaderAnnotations
	// StackLayouts captures the @kunai_layout annotation on each
	// declare-only `out X[N] stack` parser parameter. The resolver
	// uses these to compute aux-stack base offsets when the parser
	// block doesn't push entries explicitly — without an explicit
	// layout declaration, multiple declare-only stacks would alias
	// onto the same byte offset. Keyed by stack (parameter) name.
	// Empty when every aux stack in the protocol is pushed by some
	// parser-block state (= the standard P4 idiom).
	StackLayouts map[string]*StackLayoutSpec
	// StackCounts captures the @kunai_stack_count annotation on a
	// declare-only aux stack parameter, naming a primary-header byte
	// whose value (plus an optional offset) gives the stack's runtime
	// element count for `any/all` quantifiers. Empty when no parameter
	// carries the annotation; the codegen then falls back to the
	// static Capacity bound.
	StackCounts map[string]*StackCountSpec
	// OptionSegment names the reserved second path segment for 4-/5-part
	// field references like `<proto>.<seg>.<NAME>.<field>` that route to
	// the protocol's parser-declared option walk. Defaults to "options"
	// when no @kunai_option_segment[name=...] decorates the parser
	// block. The non-default value lets a protocol expose its
	// option-walk under a domain-appropriate name (e.g. "tlvs") without
	// a resolver-side code change.
	OptionSegment string
	// OptionRegionFault is what a fault inside the parser's
	// header-declared region means (spec D-029), from
	// @kunai_option_region[on_fault=...]: OnFaultSkip leaves the layer with
	// no aux headers from that walk and goes on past the region;
	// OnFaultFail rejects the packet. Empty when the parser carries no
	// annotation, which means skip.
	OptionRegionFault string
	// requires and regionLength cache Requires() and RegionLengthBytes(),
	// computed once at vocab load. Compiles share the spec, so nothing
	// writes to it after that.
	requires     []Requirement
	regionLength *HeaderLength
	File         *p4lite.File // full AST (for resolver/codegen later)
	Source       string       // original file path, for diagnostics
}

// StackLayoutSpec captures the @kunai_layout[after=...] decorator on
// a parser parameter declaring an aux stack that the parser block
// does not extract into. The byte offset is computed by resolving the
// chain: `after=primary` anchors at the primary header end;
// `after=<other_stack>` walks back to a previously-resolved layout
// (cycle-free by construction since the loader processes parameters
// in declaration order and rejects forward references). The resolved
// BaseByteOff is what the field-path resolver consumes.
type StackLayoutSpec struct {
	After       string // "primary" or another stack's parameter name
	BaseByteOff int    // resolved at load-time
}

// StackCountSpec is the .p4-declared form the codegen's quantifier
// count source consumes for top-level declare-only aux stacks. The
// loader resolves the @kunai_stack_count[field=NAME, offset=N]
// annotation against the primary header's bit layout into the byte
// offset of the named field; the codegen emits a single-byte LDX
// from `layer_entry + CountByteOff`, adds Offset, and uses the
// result as the iteration cap. The field must be byte-aligned and
// exactly 8 bits wide so the LDX hits the whole value in one load.
type StackCountSpec struct {
	ByteOff int // primary-header byte where the raw count value lives
	Addend  int // integer added to the loaded byte to yield the final count (= SRv6 `last_entry + 1` would be Addend=1); intentionally NOT named "Offset" to avoid confusion with the sibling ByteOff
}

// HeaderAnnotations bundles kunai-specific decorators carried on a
// non-primary header within a protocol's vocab. Today these describe
// extension-header chain elements (ipv6_ext_h) whose variable-trailer
// and parent-field write-back behaviour has no native P4 expression.
// Keyed by header name in ProtocolSpec.HeaderAnnotations.
type HeaderAnnotations struct {
	// VariableTail mirrors codegen/parser_trail.go::variableTailSkip
	// for the in-protocol header; nil when the header declares no
	// @kunai_variable_tail.
	VariableTail *VariableTailSpec
	// WriteBack captures the @kunai_writeback decorator: after the
	// extension header is consumed inside a self-loop, copy one byte
	// of its primary back into the parent protocol's named field so
	// the next dispatch sees the inner protocol identifier.
	WriteBack *WriteBackSpec
}

// VariableTailSpec is the .p4-declared form of the same five-tuple
// codegen/parser_trail.go::variableTailSkip carries: a runtime length
// computed as `((<byte at LenFieldByteOff> & LenMask) >> LenShift) *
// Scale + Base`. The kunai-specific @kunai_variable_tail annotation
// names the field; the loader resolves it against the header's bit
// layout the same way pkt.advance's lowerCastShiftSkip does.
type VariableTailSpec struct {
	LenFieldByteOff int
	LenMask         int
	LenShift        int
	Scale           int
	// Base is added to the scaled length.
	Base int
	// MinTotal is subtracted from the scaled length, which must reach it
	// (else the header is malformed and the layer rejects): for a length
	// field that counts the whole header including its fixed part
	// (gtp_ext_h: ext_length × 4 bytes, 4 of them fixed).
	MinTotal int
}

// WriteBackSpec captures the cross-protocol byte copy a chained
// extension header's parser-loop emits per iteration. Source names
// a field on the chained header (resolved against the header's
// declared layout). Parent identifies the destination via a
// proto.field path the loader resolves to a concrete byte offset
// (ParentByteOff) once every spec is loaded — the resolved offset
// matches the layout codegen already uses, so the write-back stays
// verifier-safe against PTR_TO_MAP_VALUE.
type WriteBackSpec struct {
	SourceField   string
	ParentProto   string
	ParentField   string
	SourceByteOff int // resolved during loadFile against the chained header
	ParentByteOff int // resolved during Load's pass 2 against the parent spec
	// Resolved distinguishes a real ParentByteOff=0 (= writeback target is the
	// first byte of the parent's primary header) from "pass-2 hasn't run yet".
	// Set to true by resolveHeaderWritebackTargets; consumers in codegen panic
	// loudly when WriteBack is non-nil but Resolved is false, surfacing
	// loader-bypassing callers immediately rather than silently writing into
	// byte 0 of a parent that may not be the intended target.
	Resolved bool
}

// HeaderLength is the lowered shape of a primary-header variable
// trailer — the parser-block `pkt.advance(((bit<N>)(hdr.<F> - K)) << S)`
// template the loader resolves into a five-tuple codegen consumes.
// The trailer length in bytes is computed as
//
//	((<byte at LenByteOff> & LenMask) >> LenShift) * Scale - Base
//
// applied past the fixed advance of the primary header. Examples:
//
//   - IPv4 (IHL is the lower 4 bits of byte 0; total length = IHL*4):
//     LenByteOff=0, LenMask=0x0F, LenShift=0, Scale=4, Base=20
//   - TCP (data_offset is the upper 4 bits of byte 12; total = doff*4):
//     LenByteOff=12, LenMask=0xF0, LenShift=4, Scale=4, Base=20
//
// Codegen caps the runtime advance via verifier-friendly scalar
// narrowing so the suffix cannot grow past ScratchBufSize. Carried
// on each AdvanceOp.Skip; see (*ProtocolSpec).PrimaryAdvanceSkip
// for the by-protocol accessor.
type HeaderLength struct {
	LenByteOff int
	LenMask    int
	LenShift   int
	Scale      int
	Base       int // bytes to subtract (i.e. minimum header size in bytes)
	// Addend is added to the scaled value (after Base subtraction). Used
	// by the bare-cast counter.set add form `(bit<N>)(hdr.<F> + K)`
	// where the counter holds an element count (SRH segments =
	// last_entry + 1). Zero for the pkt.advance / shifted counter forms.
	// Base (subtract) and Addend (add) are mutually exclusive in
	// practice, but the codegen applies whichever is non-zero.
	Addend int
}

// FlagTrigger names one optional fixed-length field gated by a flag
// bit in the primary header. Codegen emits roughly
//
//	if (header[FlagsByteOffset] & BitMask) != 0 { R4 += LenBytes; }
//
// per trigger, in declaration order so the offsets line up with
// protocols where field order matters (GRE: Checksum, Key, Sequence).
type FlagTrigger struct {
	Name     string // upper-case suffix from <SELF>_OPT_TRIGGER_<NAME>
	BitMask  int    // applied to the flag byte
	LenBytes int    // bytes to advance when the flag is set
}

// ChainEndConst describes a vocab-declared chain-termination
// signal: "stop iterating when this field of the current header
// equals Value". MPLS uses it for the s-bit; SRv6 / IPv6
// extension headers can declare similar signals later.
type ChainEndConst struct {
	Name      string // original full constant name, for diagnostics
	FieldName string // lowercase field name in this protocol's header
	Value     uint64
	Bits      int // const bit width (matches the field width)
}

// Field describes one header field layout entry.
type Field struct {
	Name string
	Bits int
	// Enum is the field's `enum bit<N>` type: the named constants a
	// filter may write for this field in place of an integer. nil for a
	// plain bit<N> field.
	Enum *EnumSpec
}

// EnumSpec is a serializable P4 `enum bit<N>`: named values of a field.
type EnumSpec struct {
	Name   string
	Consts []NamedConst
}

// NamedConst is one `NAME = value` member of an EnumSpec.
type NamedConst struct {
	Name  string
	Value uint64
}

// FieldFromP4 converts a parsed header field. Every Field of a primary,
// auxiliary, stack or option header goes through it, so the enum
// constants follow the field wherever a filter can name it.
func FieldFromP4(pf p4lite.Field) Field {
	f := Field{Name: pf.Name, Bits: pf.Bits}
	if pf.Enum != nil {
		f.Enum = &EnumSpec{Name: pf.Enum.Name, Consts: make([]NamedConst, len(pf.Enum.Members))}
		for i, m := range pf.Enum.Members {
			f.Enum.Consts[i] = NamedConst{Name: m.Name, Value: m.Value}
		}
	}
	return f
}

// Consts returns the field's named constants, nil when its type is not
// an enum.
func (f *Field) Consts() []NamedConst {
	if f == nil || f.Enum == nil {
		return nil
	}
	return f.Enum.Consts
}

// FindConst looks a named constant of the field's enum up by its exact
// (case-sensitive) name.
func (f *Field) FindConst(name string) (uint64, bool) {
	for _, c := range f.Consts() {
		if c.Name == name {
			return c.Value, true
		}
	}
	return 0, false
}

// HasVariableLayout reports whether this protocol's layer body can
// extend past its primary header — via parser-machine aux extracts
// (GTP opt, IPv6 ext, SRv6 segments), a parser-block pkt.advance
// trailer (IPv4 IHL, TCP data_offset), or flag-gated optional
// fields (GRE C/K/S). Codegen consumes this to decide whether
// children must anchor field reads on the layer-entry slot rather
// than on R4. The pkt.advance trailer lives inside the parser
// machine, so the first branch already covers it.
func (p *ProtocolSpec) HasVariableLayout() bool {
	return p.ParseStateMachine != nil || len(p.FlagTriggers) > 0
}

// PrimaryAdvanceSkip returns the protocol's primary-header
// variable-trailer descriptor — the lowered shape of the parser
// block's pkt.advance template — or nil when no state declares
// one. By convention each protocol declares at most one such
// trailer; subsequent advances are reserved for option-walk style
// uses and skipped here. An advance by a field of an aux header is no
// trailer of the primary.
func (p *ProtocolSpec) PrimaryAdvanceSkip() *HeaderLength {
	if p.ParseStateMachine == nil {
		return nil
	}
	for _, st := range p.ParseStateMachine.States {
		if len(st.Advances) == 0 {
			continue
		}
		if adv := st.Advances[0]; p.ParseStateMachine.AuxLayouts[adv.Target] == nil {
			return adv.Skip
		}
		return nil
	}
	return nil
}

// pushedAuxStackName returns the out-param name of the first aux stack
// the parser machine push-extracts (extract(stack.next)), or ("", false)
// when the machine pushes none. This is the discriminator that separates
// SRv6's segment walk (which pushes srv6_seg_h onto the segments stack)
// from the geneve / ipv4 counter walks (which record single option
// positions but push no stack). SRv6 pushes `segments`.
func (p *ProtocolSpec) pushedAuxStackName() (string, bool) {
	if p.ParseStateMachine == nil {
		return "", false
	}
	for _, st := range p.ParseStateMachine.States {
		for _, ex := range st.Extracts {
			if ex.IsStackPush {
				return ex.StackName, true
			}
		}
	}
	return "", false
}

// AuxWalkSegmentTail synthesises the next-header re-anchor descriptor for
// a counter-driven aux-stack walk from the segment COUNT alone, plus the
// primary header size in bytes. The next header of such a layer sits at
// layer_entry + primaryHS + count*ElemSize, where count is the derived
// stack count (SRv6: last_entry + 1). Per RFC 8754 the SRH variable
// region equals (Last Entry+1)*16 exactly when no TLVs follow the segment
// list, so the count yields the next-header offset for every TLV-free
// SRH. Chaining past a TLV-bearing SRH is unsupported: TLV support is
// optional per RFC 8754 Section 2, and the element walk leaves R4 at the
// segment-list end, short of any trailing TLVs.
//
// The region reuses the five-tuple emitAuxWalkTailReanchor consumes:
// region = count*ElemSize + Addend*ElemSize. The count byte is read whole
// (LenShift 0, no shift); LenMask carries the maximum valid index
// Capacity-1, the largest index the stack keeps. The re-anchor does not
// cap the count with it: an SRH with more segments than the stack holds is
// valid, the stack keeps what fits (spec D-029, truncated stacks), and the
// region still ends at count × ElemSize, bounded by the scratch window.
//
// Returns (nil, 0, false) for any protocol without a pushed aux stack or
// without a derived stack count: ipv6 / gtp ext stacks self-terminate on
// next_header and carry no count, so they keep their own tail handling.
// So does a counted stack that does not start right behind the primary
// header; the parser walks that one like any other region.
func (p *ProtocolSpec) AuxWalkSegmentTail() (*VariableTailSpec, int, bool) {
	stack, ok := p.pushedAuxStackName()
	if !ok {
		return nil, 0, false
	}
	cnt := p.StackCounts[stack]
	if cnt == nil || p.ParseStateMachine == nil {
		return nil, 0, false
	}
	st := p.ParseStateMachine.StackRefs[stack]
	if st == nil || st.ElemSize <= 0 || st.Capacity <= 0 {
		return nil, 0, false
	}
	bits := SumBits(p.Fields)
	if bits%8 != 0 || st.Offset != bits/8 {
		return nil, 0, false
	}
	// LenMask records the largest index the stack keeps (Capacity-1).
	// The re-anchor reads the count byte whole and never masks it, which
	// would wrap an over-capacity count into the middle of the list.
	return &VariableTailSpec{
		LenFieldByteOff: cnt.ByteOff,
		LenMask:         st.Capacity - 1,
		LenShift:        0,
		Scale:           st.ElemSize,
		Base:            cnt.Addend * st.ElemSize,
	}, bits / 8, true
}

// OnFaultSkip and OnFaultFail are the @kunai_option_region on_fault
// values.
const (
	OnFaultSkip = "skip"
	OnFaultFail = "fail"
)

// RegionLoopState is the parser state that walks the protocol's
// header-declared region: a loop entry selecting on `counter.is_zero()`
// (ipv4 options, tcp options, geneve options, srv6 segments). ok is false
// when the parser has no such region; its walks (ipv6 / gtp extension
// chains) end on their own and have no declared end.
func (p *ProtocolSpec) RegionLoopState() (int, bool) {
	if p == nil || p.ParseStateMachine == nil {
		return 0, false
	}
	states := p.ParseStateMachine.States
	for i, st := range states {
		if !IsMultiStateLoopEntry(states, i) || st.Trans.Select == nil {
			continue
		}
		for _, k := range st.Trans.Select.Keys {
			if k.Kind == SelectKeyCounterIsZero {
				return i, true
			}
		}
	}
	return 0, false
}

// regionCounter is the counter the region loop at loopIdx ends on.
func (p *ProtocolSpec) regionCounter(loopIdx int) string {
	for _, k := range p.ParseStateMachine.States[loopIdx].Trans.Select.Keys {
		if k.Kind == SelectKeyCounterIsZero {
			return k.Counter
		}
	}
	return ""
}

// RegionByteCounter is the counter that measures, in bytes, what is left of
// the declared region while the walk is in its loop state loop
// (RegionCounterTracksBytes). The region then ends that many bytes past the
// cursor the walk first enters the loop with, and the layer ends no earlier
// (spec D-029, vocab2lean regionCounter). ok is false without a region and
// for one that counts elements (srv6 segments).
func (p *ProtocolSpec) RegionByteCounter() (counter string, loop int, ok bool) {
	loop, ok = p.RegionLoopState()
	if !ok || !p.RegionCounterTracksBytes(loop) {
		return "", 0, false
	}
	return p.regionCounter(loop), loop, true
}

// RegionLengthBytes is the region's length as an expression over the primary
// header, when that is all there is to RegionByteCounter: the entry state
// sets the counter (`pc.set(((bit<8>)(hdr.data_offset - 5)) << 5)`), nothing
// else changes it before the loop, and the loop starts at a constant offset.
// nil otherwise.
func (p *ProtocolSpec) RegionLengthBytes() *HeaderLength { return p.regionLength }

func computeRegionLength(p *ProtocolSpec) *HeaderLength {
	name, loop, ok := p.RegionByteCounter()
	m := p.ParseStateMachine
	if !ok || m.States[loop].OffsetAtEntry == UnknownDist {
		return nil
	}
	var set *HeaderLength
	siblings := MultiStateLoopAbsorbedStates(m.States, loop)
	for i, s := range m.States {
		for _, c := range s.Counters {
			switch {
			case c.Counter != name || siblings[i]:
			case i != m.EntryIdx || c.Kind != CounterOpSet || set != nil || !p.runState(s)[c.Target].First:
				return nil
			default:
				set = c.Skip
			}
		}
	}
	return set
}

// SkipsRegionFault reports whether a fault inside the protocol's declared
// region leaves the layer with no aux headers (on_fault=skip, spec
// D-029), and the loop state from which a fault counts as inside it. This
// is the one place the rule is decided: the resolver (`.options.valid`),
// codegen (the malformed landing) and the spec's vocabulary generator all
// ask here.
func (p *ProtocolSpec) SkipsRegionFault() (int, bool) {
	loop, ok := p.RegionLoopState()
	if !ok || p.OptionRegionFault == OnFaultFail {
		return 0, false
	}
	return loop, true
}

// FailsRegionFault reports whether the protocol has a declared region
// whose faults reject (on_fault=fail), and its loop state. The walk must
// then run even when nothing reads the region, or a fault would go
// unseen.
func (p *ProtocolSpec) FailsRegionFault() (int, bool) {
	loop, ok := p.RegionLoopState()
	if !ok || p.OptionRegionFault != OnFaultFail {
		return 0, false
	}
	return loop, true
}

// RegionCounterTracksBytes reports whether every way out of the region
// loop at loopIdx either ends the walk or decrements the loop's counter
// by exactly the bytes it consumes: a constant for fixed extracts and
// literal advances, or the length byte that a lookahead advance, or the
// variable part of an extracted header, brings the whole arm to. The
// counter then measures the bytes left in the region, so the region's end
// is known before the walk and a fault inside it can be stepped over. An
// srv6 segment, 16 bytes for a count of one, is not such an arm.
func (p *ProtocolSpec) RegionCounterTracksBytes(loopIdx int) bool {
	if p == nil || p.ParseStateMachine == nil || loopIdx < 0 || loopIdx >= len(p.ParseStateMachine.States) {
		return false
	}
	states := p.ParseStateMachine.States
	sel := states[loopIdx].Trans.Select
	if sel == nil {
		return false
	}
	name := ""
	for _, k := range sel.Keys {
		if k.Kind == SelectKeyCounterIsZero {
			name = k.Counter
		}
	}
	if name == "" {
		return false
	}
	check := func(idx int) bool {
		if idx == StateAccept || idx == StateReject {
			return true
		}
		if idx < 0 || idx >= len(states) {
			return false
		}
		st := states[idx]
		if len(st.Counters) != 1 {
			return false
		}
		op := st.Counters[0]
		if op.Kind != CounterOpDecrement || op.Counter != name {
			return false
		}
		if op.DecrementLookaheadByteOffR {
			if len(st.Extracts) != 0 || len(st.Advances) != 1 {
				return false
			}
			adv := st.Advances[0]
			v := adv.Skip
			return adv.Kind == AdvanceOpLookahead && v != nil && v.LenByteOff == op.DecrementLookaheadByteOff && v.LenMask == 0xff && v.LenShift == 0 && v.Scale == 1 && v.Base == 0 && v.Addend == 0
		}
		// size is the constant part of what the arm consumes; lengths
		// counts the parts read off a length byte, and exact those that
		// add the decremented byte itself.
		size, lengths, exact := 0, 0, 0
		length := func(target string, byteOff, mask, shift, scale int) {
			lengths++
			if target == op.DecrementTarget && byteOff == op.DecrementByteOff && mask == 0xff && shift == 0 && scale == 1 {
				exact++
			}
		}
		for _, ex := range st.Extracts {
			size += ex.HeaderSize / 8
			if ann := p.HeaderAnnotations[ex.HeaderName]; ann != nil && ann.VariableTail != nil {
				t := ann.VariableTail
				length(ex.OutParam, t.LenFieldByteOff, t.LenMask, t.LenShift, t.Scale)
				size += t.Base - t.MinTotal
			}
		}
		for _, adv := range st.Advances {
			switch v := adv.Skip; adv.Kind {
			case AdvanceOpLiteral:
				size += adv.LiteralBytes
			case AdvanceOpField:
				length(adv.Target, v.LenByteOff, v.LenMask, v.LenShift, v.Scale)
				size += v.Addend - v.Base
			default:
				return false
			}
		}
		if op.DecrementFieldName != "" {
			return lengths == 1 && exact == 1 && size == 0
		}
		return lengths == 0 && op.LiteralBytes > 0 && size == op.LiteralBytes
	}
	if !check(sel.Default) {
		return false
	}
	for _, cs := range sel.Cases {
		if !check(cs.Target) {
			return false
		}
	}
	return true
}

// TransitionTargets lists the state indices a transition can reach
// (accept / reject are negative sentinels and listed as-is).
func TransitionTargets(t TransitionOp) []int {
	switch t.Kind {
	case TransDirect:
		return []int{t.Target}
	case TransSelect:
		if t.Select == nil {
			return nil
		}
		out := []int{t.Select.Default}
		for _, cs := range t.Select.Cases {
			out = append(out, cs.Target)
		}
		return out
	}
	return nil
}

// DefaultMaxDepth is the iteration bound of a protocol with no
// <SELF>_MAX_DEPTH (codegen's bpf_loop fallback, the spec's maxDepth
// default).
const DefaultMaxDepth = 8

// ChainDepth is the protocol's MAX_DEPTH, or DefaultMaxDepth when the
// .p4 declares none: the iteration bound of its parser loops and, for a
// repeated layer, the number of instances an open quantifier (`+`, `*`,
// `{n,}`) stands for (spec evalProtoLayer: fuel := m.getD maxDepth).
func (p *ProtocolSpec) ChainDepth() int {
	if p.MaxDepth == 0 {
		return DefaultMaxDepth
	}
	return p.MaxDepth
}

// StackPushBound is the most entries the parser machine can push onto
// `stack`: one per state that pushes onto it, plus MAX_DEPTH more for each
// such state when the machine loops (a direct self-edge, or an indirect
// loop through a sibling: every lowering caps its iterations at
// MAX_DEPTH). A machine without a backward transition pushes each site
// once.
func (p *ProtocolSpec) StackPushBound(stack string) int {
	depth := p.ChainDepth()
	m := p.ParseStateMachine
	if m == nil {
		return 0
	}
	loops := hasLoop(m.States)
	n := 0
	for _, st := range m.States {
		for _, ex := range st.Extracts {
			if ex.IsStackPush && ex.OutParam == stack {
				n++
				if loops {
					n += depth
				}
			}
		}
	}
	return n
}

// hasLoop reports whether a state goes back to itself or to an earlier one.
func hasLoop(states []*ParseState) bool {
	for i, st := range states {
		if slices.ContainsFunc(TransitionTargets(st.Trans), func(t int) bool { return t >= 0 && t <= i }) {
			return true
		}
	}
	return false
}

// truncatesInsideRegion reports whether `stack` is pushed by a state the
// declared region's loop dispatches to and counted from a header field
// (srv6 segments: AuxWalkSegmentTail), where a full stack is truncated
// rather than rejected (spec D-029). Codegen can only tell a truncated
// stack by comparing that count with the capacity, so a stack counted any
// other way inside a region must still hold every push.
func (p *ProtocolSpec) truncatesInsideRegion(stack string) bool {
	if name, ok := p.pushedAuxStackName(); !ok || name != stack {
		return false
	}
	if _, _, ok := p.AuxWalkSegmentTail(); !ok {
		return false
	}
	loop, ok := p.RegionLoopState()
	if !ok {
		return false
	}
	states := p.ParseStateMachine.States
	for _, t := range TransitionTargets(states[loop].Trans) {
		if t < 0 || t >= len(states) {
			continue
		}
		for _, ex := range states[t].Extracts {
			if ex.IsStackPush && ex.OutParam == stack {
				return true
			}
		}
	}
	return false
}

// validateStackCapacity: outside a declared region a push onto a full
// stack rejects the packet (P-Extract-Stack-Full), which the generated
// code only enforces by never reaching it. So a stack pushed outside a
// region must hold every entry the walk can push (StackPushBound).
func validateStackCapacity(p *ProtocolSpec) error {
	if p.ParseStateMachine == nil {
		return nil
	}
	for name, ref := range p.ParseStateMachine.StackRefs {
		if ref == nil || p.truncatesInsideRegion(name) {
			continue
		}
		if bound := p.StackPushBound(name); bound > ref.Capacity {
			return fmt.Errorf("%s: the parser can push %d entries onto %s but it holds %d; declare it with at least %d entries or lower <SELF>_MAX_DEPTH", p.Source, bound, name, ref.Capacity, bound)
		}
	}
	return nil
}

// validateExits checks how the walk can end without a reject: at an accept,
// at an edge back once MAX_DEPTH is used up (spec D-026), or in a region
// whose faults are skipped (D-029), no earlier than where the walk enters it.
// There must be such an end, and each must lie behind the bytes of the
// primary header: the spec takes them as the least a layer holds.
func validateExits(p *ProtocolSpec) error {
	m := p.ParseStateMachine
	if m == nil {
		return nil
	}
	// least is the fewest bytes consumed on a way into each state, -1 for none.
	least := slices.Repeat([]int{-1}, len(m.States))
	least[m.EntryIdx] = 0
	for changed := true; changed; {
		changed = false
		for i, s := range m.States {
			for _, t := range TransitionTargets(s.Trans) {
				if n := least[i] + leastConsumed(s); least[i] >= 0 && t >= 0 && (least[t] < 0 || n < least[t]) {
					least[t], changed = n, true
				}
			}
		}
	}

	parser, header := p.File.Parsers[0], SumBits(p.Fields)/8
	ends := false
	check := func(s *ParseState, n int) error {
		ends = true
		if n < header {
			return fmt.Errorf("%s:%s: parser %q can end in state %q after %d bytes, but %s has %d; extract it on every path to accept", p.Source, s.Pos, parser.Name, s.Name, n, p.HeaderName, header)
		}
		return nil
	}
	if loop, ok := p.SkipsRegionFault(); ok {
		if err := check(m.States[loop], least[loop]); err != nil {
			return err
		}
	}
	for i, s := range m.States {
		if least[i] < 0 { // no path reaches it
			continue
		}
		ending := func(t int) bool { return t == StateAccept || t >= 0 && t <= i }
		if s.Trans.IsAccept() || slices.ContainsFunc(TransitionTargets(s.Trans), ending) {
			if err := check(s, least[i]+leastConsumed(s)); err != nil {
				return err
			}
		}
	}
	if !ends {
		return fmt.Errorf("%s:%s: no packet leads parser %q to accept", p.Source, parser.Pos, parser.Name)
	}
	return nil
}

// leastConsumed is the fewest bytes the body of s consumes.
func leastConsumed(s *ParseState) int {
	n := 0
	for _, ex := range s.Extracts {
		n += ex.HeaderSize / 8
	}
	for _, adv := range s.Advances {
		switch adv.Kind {
		case AdvanceOpLiteral:
			n += adv.LiteralBytes
		case AdvanceOpLookahead: // must move past its length byte (spec D-028)
			n += adv.Skip.LenByteOff + 1
		}
	}
	return n
}

// validateOptionRegion checks that a region whose faults are skipped is
// measured in bytes, so "go on past the region" is defined. That is a
// limit of the current implementation; an element-counted region (srv6)
// must say @kunai_option_region[on_fault=fail].
func validateOptionRegion(p *ProtocolSpec) error {
	loop, ok := p.RegionLoopState()
	if !ok {
		if p.OptionRegionFault != "" && (p.ParseStateMachine == nil || !p.ParseStateMachine.Pruned) {
			return fmt.Errorf("%s: @kunai_option_region on a parser with no header-bounded region (a loop state whose select ends on counter.is_zero(), every other arm returning to it)", p.Source)
		}
		return nil
	}
	if _, skip := p.SkipsRegionFault(); !skip {
		return nil
	}
	if !p.RegionCounterTracksBytes(loop) {
		return fmt.Errorf("%s: the region walked by state %q is not counted in bytes (an arm does not decrement %q by the bytes it consumes), so a fault inside it cannot be skipped yet; add @kunai_option_region[on_fault=fail] to the parser", p.Source, p.ParseStateMachine.States[loop].Name, p.regionCounter(loop))
	}
	return nil
}

// IsSelfValidating reports whether the parser block proves the
// protocol's identity itself, i.e. whether it requires a value of at least
// one primary-header field (Requires). When true, a parent that lacks a Field
// dispatch can still chain to this protocol because the parser
// machine's transition select rejects packets that don't match the
// expected shape (e.g. ipv4's `transition select(hdr.version) { 4:
// accept; default: reject; }`).
//
// Resolver uses this to decide whether to allow `mpls/ipv4`-shaped
// chains without an explicit dispatch const: if the child is
// self-validating, no boundary emit is needed (the parser machine
// validates internally).
func (p *ProtocolSpec) IsSelfValidating() bool {
	return len(p.requires) > 0
}

// Requirement is one primary-header field the parser entry state's select
// constrains: the header self-validates only when the field holds one of
// Values.
type Requirement struct {
	Field  string
	Values []uint64
}

// Requires derives the self-validation constraint of a self-validating
// protocol: when the entry state's select rejects by default, each field
// key for which every accepting case names a concrete value must take one
// of those values (ipv4: version ∈ {4}). A tuple select is projected per
// key, and only keys on the primary header count (a key on an auxiliary
// header is not a field of the header being dispatched, nor is a byte that
// a write-back replaced). Nil for a protocol that does not self-validate.
// Codegen probes these fields to tell an absent optional layer from a
// present one, and the Lean vocabulary (spec/lean/gen/vocab2lean) carries
// the same list. Cached by the loader.
func (p *ProtocolSpec) Requires() []Requirement { return p.requires }

func computeRequires(p *ProtocolSpec) []Requirement {
	if p.ParseStateMachine == nil {
		return nil
	}
	st := p.ParseStateMachine.States[p.ParseStateMachine.EntryIdx]
	sel := st.Trans.Select
	if sel == nil || sel.Default != StateReject {
		return nil
	}
	pos := p.runState(st)
	var reqs []Requirement
	for i, k := range sel.Keys {
		// The header at the start of the layer is the first one the state
		// extracts, unless it extracts another into the same parameter
		// behind it.
		if at := pos[k.Field.OutParam]; k.Kind != SelectKeyField || k.Field.HeaderName != p.HeaderName || !at.First || p.WrittenBack(k.Field, at) {
			continue
		}
		// A key constrains the header only if every accepting case names a value for it.
		seen := map[uint64]bool{}
		var vals []uint64
		concrete := true
		for _, c := range sel.Cases {
			if c.Target == StateReject {
				continue
			}
			if len(c.Values) <= i || c.Values[i].IsWildcard {
				concrete = false
				break
			}
			if v := c.Values[i].Value; !seen[v] {
				seen[v] = true
				vals = append(vals, v)
			}
		}
		if concrete && len(vals) > 0 {
			reqs = append(reqs, Requirement{Field: k.Field.FieldName, Values: vals})
		}
	}
	return reqs
}

// FindField returns the named header field and true when present.
// The returned pointer aliases into ProtocolSpec.Fields.
func (p *ProtocolSpec) FindField(name string) (*Field, bool) {
	for i := range p.Fields {
		if p.Fields[i].Name == name {
			return &p.Fields[i], true
		}
	}
	return nil, false
}

// BitOffsetIn walks fields in declaration order, returning the bit
// offset and bit width of the named field. Both codegen (against
// ProtocolSpec.Fields) and the parse-state-machine builder (against
// auxiliary headers converted to []Field) rely on this single
// implementation; if the answer is wrong here the rest of the
// pipeline reads the wrong bytes.
func BitOffsetIn(fields []Field, name string) (bitOff, bits int, ok bool) {
	for _, f := range fields {
		if f.Name == name {
			return bitOff, f.Bits, true
		}
		bitOff += f.Bits
	}
	return 0, 0, false
}

// SumBits returns the total bit width of the named fields. Used by
// codegen for fixed-size header advance and by the parse machine
// for byte-aligned size validation.
func SumBits(fields []Field) int {
	total := 0
	for _, f := range fields {
		total += f.Bits
	}
	return total
}

// DispatchType is how a protocol is selected from its parent.
type DispatchType int

const (
	// DispatchField: parent has an identifying field (e.g. ipv4.protocol),
	// named as KUNAI_<SELF>_<PARENT>_<FIELD> = value. The KUNAI_ marker is
	// mandatory and <PARENT> must be a real protocol: a value-only
	// select-match const (phantom parent) is written *without* KUNAI_ and
	// folds into the select arm instead of becoming a dispatch edge.
	DispatchField DispatchType = iota
	// DispatchNoCheck: blind cast, user-declared trust (e.g. Ethernet
	// payload of MPLS in EoMPLS), named as
	// KUNAI_<SELF>_<PARENT>_NO_CHECK = true.
	DispatchNoCheck
	// DispatchSelfValidating: parent has no Field/NoCheck, but the child's
	// parser block validates itself via `transition select(...) { ...;
	// default: reject; }` (see ProtocolSpec.IsSelfValidating). No const
	// declaration is required and no boundary instructions are emitted —
	// the parser machine's transition select rejects mismatched packets.
	DispatchSelfValidating
)

func (d DispatchType) String() string {
	switch d {
	case DispatchField:
		return "field"
	case DispatchNoCheck:
		return "no-check"
	case DispatchSelfValidating:
		return "self-validating"
	}
	return fmt.Sprintf("DispatchType(%d)", int(d))
}

// DispatchPredOp classifies one atomic predicate on a parent primary
// header field inside a DispatchClause.
type DispatchPredOp int

const (
	// DispatchPredRange matches Lo <= field <= Hi (Lo == Hi for equality).
	DispatchPredRange DispatchPredOp = iota
	// DispatchPredMaskEq matches (field & Mask) == Lo.
	DispatchPredMaskEq
	// DispatchPredMaskNe matches (field & Mask) != Lo.
	DispatchPredMaskNe
)

// DispatchFieldPred is one atomic predicate on a single field of the
// parent protocol's primary header.
type DispatchFieldPred struct {
	FieldName string
	Op        DispatchPredOp
	Lo        uint64
	Hi        uint64
	Mask      uint64
}

// DispatchClause is a conjunction (AND) of field predicates on the parent
// protocol. An edge matches when any clause in its DNF list matches.
type DispatchClause struct {
	Preds []DispatchFieldPred
}

// DispatchConst is one classified KUNAI_<SELF>_<PARENT>_... constant.
type DispatchConst struct {
	Type      DispatchType
	Name      string // original full constant name, for diagnostics
	Parent    string // lowercase parent protocol name (e.g. "ipv4")
	FieldName string // lowercase field name of the parent; legacy scalar Field only
	Bits      int    // width of the constant; legacy scalar Field only
	Value     uint64 // integer value; legacy scalar Field only
	Bool      bool   // truth value; NoCheck only (must be true to be valid)
	// AltValues holds additional accepted values for the same dispatch
	// edge, folded in from `KUNAI_<SELF>_<PARENT>_<FIELD>_ALT[n]`
	// consts (e.g. VXLAN's IANA 4789 plus the Linux legacy 8472). The
	// dispatch check passes when the field equals Value or any entry
	// here. Legacy scalar Field only; empty for the common single-value edge.
	AltValues []uint64
	// Clauses holds the canonical DNF clauses lowered from a boolean
	// dispatch expression (`const bool KUNAI_<SELF>_<PARENT> = <expr>;`).
	// Empty for legacy scalar Field consts (which synthesize clauses via
	// EffectiveClauses) and for NoCheck consts.
	Clauses []DispatchClause
	// rawExpr carries the unresolved AST from loadFile Pass 1 until
	// resolveDispatchExprs lowers it in Load Pass 2.
	rawExpr *p4lite.ConstExpr
}

// IsLegacyScalar reports whether c is a single-field scalar dispatch
// const (`const bit<N> KUNAI_<SELF>_<PARENT>_<FIELD> = v`, plus optional
// `_ALT_` values) rather than a lowered boolean expression. Codegen keeps
// its byte-identical single-load byte-swapped fast path for legacy scalars.
func (c *DispatchConst) IsLegacyScalar() bool {
	return c != nil && c.Type == DispatchField && len(c.Clauses) == 0 && c.rawExpr == nil
}

// EffectiveClauses returns the DNF clauses for a DispatchField const,
// synthesizing single-value range clauses for legacy scalar consts.
func (c *DispatchConst) EffectiveClauses() []DispatchClause {
	if c == nil || c.Type != DispatchField {
		return nil
	}
	if len(c.Clauses) > 0 {
		return c.Clauses
	}
	clauses := make([]DispatchClause, 0, 1+len(c.AltValues))
	clauses = append(clauses, DispatchClause{
		Preds: []DispatchFieldPred{{
			FieldName: c.FieldName,
			Op:        DispatchPredRange,
			Lo:        c.Value,
			Hi:        c.Value,
		}},
	})
	for _, v := range c.AltValues {
		clauses = append(clauses, DispatchClause{
			Preds: []DispatchFieldPred{{
				FieldName: c.FieldName,
				Op:        DispatchPredRange,
				Lo:        v,
				Hi:        v,
			}},
		})
	}
	return clauses
}

// ReferencedFields returns the unique parent field names constrained by c
// in deterministic order (empty for NoCheck).
func (c *DispatchConst) ReferencedFields() []string {
	if c == nil || c.Type != DispatchField {
		return nil
	}
	if len(c.Clauses) == 0 {
		if c.FieldName == "" {
			return nil
		}
		return []string{c.FieldName}
	}
	seen := map[string]bool{}
	var out []string
	for _, cl := range c.Clauses {
		for _, p := range cl.Preds {
			if !seen[p.FieldName] {
				seen[p.FieldName] = true
				out = append(out, p.FieldName)
			}
		}
	}
	return out
}

// ReferencesField reports whether any predicate in c constrains fieldName.
func (c *DispatchConst) ReferencesField(fieldName string) bool {
	return slices.Contains(c.ReferencedFields(), fieldName)
}

// EqualClauses reports whether c and other have identical DNF clauses.
func (c *DispatchConst) EqualClauses(other *DispatchConst) bool {
	if c == nil || other == nil {
		return c == other
	}
	ca, cb := c.EffectiveClauses(), other.EffectiveClauses()
	if len(ca) != len(cb) {
		return false
	}
	for i := range ca {
		if !slices.Equal(ca[i].Preds, cb[i].Preds) {
			return false
		}
	}
	return true
}

// --- Parse state machine (within-protocol structure) ---
//
// The types below represent a P4-16 `parser` block in a form the
// codegen can consume directly: every state is a basic block, every
// transition is a labelled jump, and `extract`s carry the byte size
// they advance the offset register by. Set on ProtocolSpec only when
// the block needs more than the trivial single-extract shape (see
// ProtocolSpec.ParseStateMachine for the detection rule).

// State indices used for accept / reject sentinels in transition
// targets; real states are 0 or positive.
const (
	StateAccept = -1
	StateReject = -2
)

// ParseStateMachine is the codegen-ready normalisation of one
// protocol's parser block. EntryIdx is the index of the "start"
// state in States (P4-16 mandates the name "start"); accept /
// reject are not in the slice and transitions point at them via the
// sentinels above.
type ParseStateMachine struct {
	States     []*ParseState
	Pruned     bool           // the source has states that no packet reaches, which are not in States
	StateIdx   map[string]int // state name → index in States
	EntryIdx   int            // index of the "start" state
	HeaderRefs map[string]*p4lite.Header
	StackRefs  map[string]*HeaderStack // out-stack param name → resolved stack
	// Counters lists the `ParserCounter() <name>;` instances declared
	// at the parser block scope, in source order. Codegen allocates
	// one stack slot per counter; loader scope-checks every counter
	// op against this list so typos surface as a load error.
	Counters []CounterInst
	// AuxLayouts maps each non-stack `out` parameter name to its byte
	// position within the layer plus the (optional) gating predicate
	// that decides whether the aux is extracted on a given packet's
	// path. Predicate codegen consumes this to read aux header fields
	// at static offsets and, when Gating != nil, gate the read on the
	// gating condition. nil entries are absent — a missing key means
	// the corresponding out parameter is a stack (StackRefs).
	AuxLayouts map[string]*AuxLayout
	// PositionReads names the out parameters whose latest header the walk
	// reads (a field advance, a counter decrement) where it lies at no
	// constant distance from the cursor or the layer's start; codegen
	// records their positions whatever the program reads.
	PositionReads []string
}

// CounterInst is the in-machine handle for one ParserCounter
// instance. The slot allocator (codegen) maps Name → stack offset;
// the loader only records the declaration order.
type CounterInst struct {
	Name string
	Pos  p4lite.Position
}

// AuxLayout is the per-aux summary needed by predicate codegen.
type AuxLayout struct {
	OutParam      string         // parser out parameter name (e.g. "opt")
	HeaderName    string         // referenced header type name (e.g. "gtp_opt_h")
	HeaderRef     *p4lite.Header // pointer into File.Headers (do not mutate)
	OffsetInLayer int            // bytes from layer-entry slot to aux start; UnknownDist when Recorded
	HeaderSize    int            // bytes; byte-aligned (mirrors ExtractOp.HeaderSize/8)
	// Gating describes the runtime condition that decides whether the
	// aux is present on this packet. nil means "extracted
	// unconditionally on every accepted path" (unless Recorded). It only
	// models what one compare on one byte of the primary header decides
	// at the entry state's select — that covers GTP's E/S/PN tuple.
	Gating *AuxGating
	// Recorded is true when only the parser walk knows where the aux
	// lies or whether it was extracted: it is behind a variable-length
	// skip, on several paths, or gated by more than Gating models. Codegen
	// records the position in a per-LayerInstance stack slot at the
	// extract (allocated only when the program reads the aux); a slot
	// still at its initial value means the aux is absent. OffsetInLayer
	// and Gating are not set.
	Recorded bool
	// IsDynamicEligible is true for auxes extracted by a TLV-walk
	// sibling state (parse_mss / parse_ws / ... in tcp.p4): the
	// option's start position varies per packet, so the static
	// OffsetInLayer / Gating fields above don't apply. Codegen
	// records the position in a per-LayerInstance stack slot
	// (allocated only when a where / capture clause queries this
	// aux — see the demand walker in pkg/kunai/codegen) and where-
	// time access reads the slot back.
	IsDynamicEligible bool
	// Kinds are the kind values with which the multi-state loop entry's
	// transition select dispatches to this aux's sibling states.
	// Recovered from the parser block at vocab load time (= the
	// `2: parse_mss` case label pins MSS_KIND = 2). A Recorded aux of a
	// TLV walk has them too. Empty for every other aux.
	Kinds []uint64
	// State is the state those kinds lead to when IsDynamicEligible is set.
	// Only the loop it belongs to finds the option.
	State int
	// Extracted is true iff the parser state machine contains an
	// explicit `extract(<outParam>)` op for this aux header. False for
	// advance-only TLV options (e.g. RR, SACK) and for declared-but-
	// never-extracted non-dispatched `out` parameters.
	Extracted bool
}

// IsOption reports whether the aux is an option of a TLV walk, which
// `<proto>.options.<NAME>` names.
func (a *AuxLayout) IsOption() bool { return len(a.Kinds) > 0 }

// AuxGating expresses "the aux is extracted iff (primary[ByteOff] &
// Mask) <Op> Value", or (when Never is true) that the aux is declared
// as an `out` parameter but never extracted on any path. The byte
// offset is within the primary header (= layer-entry slot + ByteOff).
// MVP: every gating in the bundled vocab fits this shape.
type AuxGating struct {
	ByteOff int      // within primary header
	Mask    uint64   // bits looked at; Mask <= 0xFF for the MVP byte read
	Op      GatingOp // Eq | Ne
	Value   uint64
	Never   bool // true when the aux is declared but never extracted
}

// GatingOp is the comparison used in AuxGating.
type GatingOp int

const (
	// GatingEq fires the aux when (primary[ByteOff] & Mask) == Value.
	GatingEq GatingOp = iota
	// GatingNe fires the aux when (primary[ByteOff] & Mask) != Value.
	GatingNe
)

// IsAccept reports whether t terminates the machine in the "accept"
// final state (StateAccept sentinel). Direct/select transitions can
// still target StateAccept; this helper is for the bare TransAccept
// kind only.
func (t TransitionOp) IsAccept() bool { return t.Kind == TransAccept }

// IsReject reports whether t terminates the machine in the "reject"
// final state. Same caveat as IsAccept w.r.t. direct/select target
// sentinels.
func (t TransitionOp) IsReject() bool { return t.Kind == TransReject }

// IsTerminal reports whether t is a bare accept/reject (no successor
// state). Codegen uses it to decide whether to emit a fall-through
// branch or end the basic block.
func (t TransitionOp) IsTerminal() bool { return t.Kind == TransAccept || t.Kind == TransReject }

// HeaderStack is the resolved view of an `out <type>[N] <var>`
// parser parameter — i.e. a fixed-capacity array of header
// instances pushed in turn via `obj.extract(<var>.next)`.
type HeaderStack struct {
	HeaderName string
	HeaderRef  *p4lite.Header
	Capacity   int
	ElemSize   int // bytes; matches the referenced header's byte-aligned size
	// Pushed is true when a state of the source pushes onto the stack. When
	// no packet reaches such a state, the stack is always empty.
	Pushed bool
	// Offset is the byte distance from the layer's start to entry 0 of a
	// stack the parser pushes onto, or UnknownDist when only the walk knows
	// it: behind a variable-length skip, on paths of different length, or
	// with Gaps. Codegen then records the position at the push.
	Offset int
	// Gaps is true when other bytes may lie between two entries, so entry
	// N is not to be found from entry 0.
	Gaps bool
	// OwnerOption names the AuxLayout this stack rides past — set
	// when the stack is declared but never extracted, and a sibling
	// state has the option-with-trailing-array shape (`extract(aux);
	// advance(aux.<len-field>...)`). The stack base on a given packet
	// is the owner aux's per-packet offset slot value plus
	// OffsetAfterOwner. Empty for top-level stacks (srv6.segments,
	// ipv6.exts) which anchor to the layer entry directly.
	OwnerOption string
	// OffsetAfterOwner caches the byte distance from the owner aux's
	// per-packet base to the first stack element. Derivable from
	// AuxLayouts[OwnerOption].HeaderSize but inlined here so codegen
	// avoids a second map lookup per access. Zero when OwnerOption
	// is empty.
	OffsetAfterOwner int
	// OwnerLenByteOff is where the owner's `length` field lies in its
	// header: the bytes of the option, its header included, which say how
	// many elements follow.
	OwnerLenByteOff int
}

// ParseState is a single state in the machine. Extracts run in
// declaration order, then Trans decides where control goes next.
//
// OffsetAtEntry is the byte distance from the layer's primary header
// start (= layer-entry slot) to where R4 points when control arrives
// at this state, or UnknownDist when it is no compile-time constant: a
// variable-length skip lies in between, or the paths into the state
// differ. Inside a loop it is the distance of the first iteration.
//
// HeadersAtEntry holds where the headers extracted on the way here lie
// behind R4, over every iteration of a loop; nil for a state no path
// reaches. Both are computed by resolveHeaderPositions.
type ParseState struct {
	Name           string
	Extracts       []ExtractOp
	Advances       []AdvanceOp
	Counters       []CounterOp
	Trans          TransitionOp
	OffsetAtEntry  int
	HeadersAtEntry HeaderDist
	Pos            p4lite.Position
}

// ExtractOp is one `obj.extract(<var>)` or `obj.extract(<stack>.next)`
// statement in a state. The codegen emits a bounds check + advance
// of `HeaderSize/8` bytes for each.
type ExtractOp struct {
	HeaderName  string         // resolved header name being consumed
	HeaderRef   *p4lite.Header // pointer into File.Headers (do not mutate)
	HeaderSize  int            // bits, byte-aligned
	IsStackPush bool           // true when target is `<stack>.next`
	OutParam    string         // parser out-param name (== StackName when IsStackPush)
	StackName   string         // when IsStackPush, the stack parameter name
	Offset      int            // bytes from the layer's start, UnknownDist when no constant (see ParseState.OffsetAtEntry)
	Pos         p4lite.Position
}

// AdvanceOpKind tags AdvanceOp with which p4lite template the loader
// lowered. The active fields differ per kind; the others are
// zero-valued.
type AdvanceOpKind int

const (
	// AdvanceOpField is the layer-entry-relative trailer — lowered
	// from `pkt.advance(((bit<N>)(hdr.<F> - K)) << S)`. Codegen
	// reads the length field from the layer-entry slot via
	// emitVariableTrailInline. Active fields: Target, FieldName, Skip.
	AdvanceOpField AdvanceOpKind = iota
	// AdvanceOpLookahead is the R4-relative trailer — lowered from
	// `pkt.advance(((bit<N>)pkt.lookahead<bit<M>>()[hi:lo]) << S)`.
	// Codegen reads the length byte from R0+R4+Skip.LenByteOff
	// (forward peek, no advance until the value is computed).
	// Active field: Skip.
	AdvanceOpLookahead
	// AdvanceOpLiteral is the fixed advance — lowered from
	// `pkt.advance(<INT>)`. Codegen emits a bounds check followed by
	// `Add.Imm R4, LiteralBytes`. Active field: LiteralBytes.
	AdvanceOpLiteral
)

// AdvanceOp is one of the three pkt.advance variants the loader
// recognises in a parser-state body. For Field and Lookahead kinds
// the Skip carries the resolved (LenByteOff / LenMask / LenShift /
// Scale / Base) tuple codegen consumes; the Kind discriminator
// tells codegen whether Skip.LenByteOff is layer-entry-relative
// (Field) or R4-relative (Lookahead).
type AdvanceOp struct {
	Kind         AdvanceOpKind
	Target       string // AdvanceOpField only — out parameter the field came from
	FieldName    string // AdvanceOpField only — field whose value drives the advance
	Skip         *HeaderLength
	LiteralBytes int // AdvanceOpLiteral only — fixed advance in bytes
	Pos          p4lite.Position
}

// CounterOpKind tags CounterOp with which ParserCounter method the
// loader lowered. See p4lite.CounterCallKind for the source-form
// description; CounterOpSet's Skip mirrors AdvanceOpField's so
// codegen reuses the same byte-expression load path.
type CounterOpKind int

const (
	CounterOpSet CounterOpKind = iota
	CounterOpDecrement
)

// CounterOp is one ParserCounter method call inside a parser-state
// body. Counter must match one of ParseStateMachine.Counters; the
// loader scope-checks so unknown names fail at build time.
type CounterOp struct {
	Kind         CounterOpKind
	Counter      string
	Target       string        // CounterOpSet only — the out parameter FieldName is read from
	FieldName    string        // CounterOpSet only
	Skip         *HeaderLength // CounterOpSet only
	LiteralBytes int           // CounterOpDecrement only — literal form
	// DecrementTarget / DecrementFieldName / DecrementByteOff are set
	// for the field-expr decrement form (`pc.decrement(<aux>.<field>)`)
	// and are mutually exclusive with LiteralBytes. Codegen emits a
	// single-byte LDX from R3 + (DecrementByteOff - aux_size) and
	// subtracts the loaded value from the counter slot via Sub.Reg.
	DecrementTarget    string
	DecrementFieldName string
	DecrementByteOff   int
	// DecrementLookaheadByteOffR is true for the lookahead-form
	// decrement (`pc.decrement(((bit<N>)pkt.lookahead<bit<M>>()[hi:lo]))`):
	// the byte sits at R3 + DecrementLookaheadByteOff (no extract has
	// preceded). Mutually exclusive with the field-expr / literal
	// branches. Used by IPv4 RR's dispatched-but-not-extracted shape
	// to avoid the JLT+Sub combo a field-driven trailing advance
	// would emit.
	DecrementLookaheadByteOff  int
	DecrementLookaheadByteOffR bool
	Pos                        p4lite.Position
}

// TransKind enumerates the four shapes of a parser-state
// transition. Mirrors p4lite.TransKind so consumers don't need to
// import p4lite.
type TransKind int

const (
	TransAccept TransKind = iota
	TransReject
	TransDirect
	TransSelect
)

// TransitionOp is the resolved tail of one parser state. Direct
// transitions point at a state index in the parent machine's
// States slice; accept / reject use the StateAccept / StateReject
// sentinels.
type TransitionOp struct {
	Kind   TransKind
	Target int       // valid when Kind == TransDirect
	Select *SelectOp // valid when Kind == TransSelect
}

// SelectOp is a tuple match. Each Case's Values length equals
// len(Keys); on the first case where every key matches (with `_`
// counting as match), control moves to that case's Target.
// Default fires when no case matches; when the cases match everything it is
// the target of the last one.
type SelectOp struct {
	Keys    []SelectKey
	Cases   []SelectCase
	Default int // state index | StateAccept | StateReject
	Pos     p4lite.Position
}

// SelectKeyKind tags one slot of a tuple-select key.
type SelectKeyKind int

const (
	// SelectKeyField reads from an already-extracted header field.
	// The byte offset is negative w.r.t. the current R4 (the load
	// reaches back into the just-extracted bytes).
	SelectKeyField SelectKeyKind = iota
	// SelectKeyLookahead peeks at bytes the parser has not yet
	// consumed. The byte offset is non-negative w.r.t. the current
	// R4 and R4 is unchanged. Codegen supports byte-multiple widths
	// up to 24 bits (e.g. a Geneve option class+type discriminator);
	// the value is loaded as the next power-of-two LDX, byte-swapped,
	// and shifted/masked to the key width.
	SelectKeyLookahead
	// SelectKeyCounterIsZero reads a ParserCounter slot and dispatches
	// on whether it has reached zero. The matching MatchVal slots are
	// IsBool-tagged with Bool == true / false. Codegen folds this into
	// a JEQ on the counter slot.
	SelectKeyCounterIsZero
)

// SelectKey is one slot of a SelectOp's key tuple. The Kind
// discriminator decides which sub-shape is active; the unused
// fields are zero-valued.
type SelectKey struct {
	Kind SelectKeyKind
	// SelectKeyField only.
	Field FieldRef
	// SelectKeyLookahead only.
	Bits int // peek width; byte-multiple, 8/16/24
	// SelectKeyCounterIsZero only — counter instance name.
	Counter string
	Pos     p4lite.Position
}

// SelectCase is one `(v1, v2, ...): target;` line of a `transition
// select(...)`. Values is parallel with the parent SelectOp.Keys.
type SelectCase struct {
	Values []MatchVal // wildcard | concrete
	Target int        // state index | StateAccept | StateReject
	Pos    p4lite.Position
}

// MatchVal is one slot of a SelectCase keyset. IsBool/Bool carry the
// boolean literal cases needed by SelectKeyCounterIsZero; integer
// keysets leave them zero-valued.
type MatchVal struct {
	IsWildcard bool
	IsBool     bool
	Bool       bool
	Value      uint64
}

// FieldRef points at a specific bit-window of an extracted header.
// Used as a select key and (later) as the source of variable-length
// arithmetic in codegen.
type FieldRef struct {
	HeaderName  string         // resolved primary or auxiliary header name
	HeaderRef   *p4lite.Header // pointer into File.Headers
	IsStackLast bool           // true when accessed as `<stack>.last.<field>`
	StackName   string         // when IsStackLast, the stack parameter name
	OutParam    string         // parser out-param name (== StackName when IsStackLast)
	FieldName   string         // lowercase
	BitOffset   int            // within the referenced header
	BitWidth    int
}

// SelectDispatchConst returns the strongest dispatch const whose
// Parent matches parentName. Preference: Field > NoCheck.
//
// Returns nil when no const matches; the resolver then checks
// IsSelfValidating to decide whether to synthesize a
// DispatchSelfValidating choice or surface a "no dispatch" error.
func (s *ProtocolSpec) SelectDispatchConst(parentName string) *DispatchConst {
	var field, nocheck *DispatchConst
	for i := range s.Consts {
		c := &s.Consts[i]
		if c.Parent != parentName {
			continue
		}
		switch c.Type {
		case DispatchField:
			if field == nil {
				field = c
			}
		case DispatchNoCheck:
			if nocheck == nil {
				nocheck = c
			}
		}
	}
	switch {
	case field != nil:
		return field
	case nocheck != nil:
		return nocheck
	}
	return nil
}

// DispatchEquivalentFor reports whether `child` dispatches the same way
// under this (fixed-layout) parent and under `other`: both
// self-validating, both no-check, or the same field constant read at the
// same offset from the parent's end — the bytes a static-parent dispatch
// reads once the cursor sits after whichever parent matched. A self edge
// of a chain-end protocol also reads the previous header's end signal,
// which another parent does not have.
func (s *ProtocolSpec) DispatchEquivalentFor(child, other *ProtocolSpec) (bool, error) {
	if child.ChainEnd != nil && (s == child) != (other == child) {
		return false, nil
	}
	ca, cb := child.SelectDispatchConst(s.Name), child.SelectDispatchConst(other.Name)
	if ca == nil || cb == nil {
		return ca == nil && cb == nil, nil
	}
	if ca.Type != cb.Type {
		return false, nil
	}
	if ca.Type != DispatchField {
		return true, nil
	}
	if s.HasVariableLayout() || other.HasVariableLayout() {
		return false, nil
	}
	if ca.IsLegacyScalar() && cb.IsLegacyScalar() && ca.Bits != cb.Bits {
		return false, nil
	}
	return dispatchClausesEquivalent(s, other, ca, cb)
}

func dispatchClausesEquivalent(s, other *ProtocolSpec, ca, cb *DispatchConst) (bool, error) {
	clausesA, clausesB := ca.EffectiveClauses(), cb.EffectiveClauses()
	if len(clausesA) != len(clausesB) {
		return false, nil
	}
	for i := range clausesA {
		pa, pb := clausesA[i].Preds, clausesB[i].Preds
		if len(pa) != len(pb) {
			return false, nil
		}
		for j := range pa {
			eq, err := dispatchPredEquivalent(s, other, pa[j], pb[j], ca.IsLegacyScalar(), cb.IsLegacyScalar())
			if err != nil || !eq {
				return eq, err
			}
		}
	}
	return true, nil
}

func dispatchPredEquivalent(s, other *ProtocolSpec, pa, pb DispatchFieldPred, legacyA, legacyB bool) (bool, error) {
	if pa.Op != pb.Op || pa.Lo != pb.Lo || pa.Hi != pb.Hi || pa.Mask != pb.Mask {
		return false, nil
	}
	ta, wa, err := dispatchFieldTailBits(s, pa.FieldName, legacyA)
	if err != nil {
		return false, err
	}
	tb, wb, err := dispatchFieldTailBits(other, pb.FieldName, legacyB)
	if err != nil {
		return false, err
	}
	return ta == tb && wa == wb, nil
}

func dispatchFieldTailBits(p *ProtocolSpec, fieldName string, requireByteAligned bool) (int, int, error) {
	bitOff, bits, ok := BitOffsetIn(p.Fields, fieldName)
	if !ok {
		return 0, 0, fmt.Errorf("vocab: dispatch field %s.%s not found", p.Name, fieldName)
	}
	if requireByteAligned && (bitOff%8 != 0 || bits%8 != 0) {
		return 0, 0, fmt.Errorf("vocab: dispatch field %s.%s is not byte-aligned", p.Name, fieldName)
	}
	return bitOff - SumBits(p.Fields), bits, nil
}
