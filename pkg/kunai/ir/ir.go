// Package ir is the resolved intermediate representation produced by
// the DSL resolver. It mirrors the shape of the AST but with symbolic
// references (protocol names, field names) bound to concrete
// vocabulary objects (*vocab.ProtocolSpec, *vocab.Field) so codegen
// does not need to consult the vocabulary again.
//
// Atoms that the MVP cannot implement (e.g. flow state, field-list
// capture) carry a non-empty Unsupported
// message that a later PR will surface to the user.
package ir

import (
	"fmt"
	"strings"

	"github.com/takehaya/bpf-ninja/pkg/kunai/ast"
	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab"
)

// Program is the top-level resolved filter.
type Program struct {
	Layers   []*LayerInstance
	Where    *Condition       // nil when no top-level where
	Captures []*CaptureClause // 0 or more
	Values   []*ArithExpr     // host results in request order, nil entry for an always-absent value

	// LabelTable maps label text to layer. It includes both
	// user-provided "@label" names and auto-generated names of the
	// form "<proto>#<index>" for each layer.
	LabelTable map[string]*LayerInstance

	// Warnings is the resolver's non-fatal notice channel. codegen.Gen
	// forwards these onto codegen.Output.Warnings so the host can
	// surface them on stderr without inspecting the IR. The zero value
	// (nil) means "no warnings".
	Warnings []string

	Pos ast.Position
}

// LayerInstance is one resolved protocol layer.
type LayerInstance struct {
	Spec  *vocab.ProtocolSpec
	Label string // "outer", "inner", "" when unlabeled
	// Index is the zero-based occurrence order among layers with the
	// same protocol name. For the first ipv4 it is 0, the second 1,
	// and so on — regardless of whether the user labelled them.
	Index int

	// LayerPos is this layer's position within Program.Layers (0-based).
	// Distinct from Index, which counts per-protocol occurrences. Used
	// by codegen to key per-layer entry-offset stack slots (the stack
	// plan, codegen/stack_plan.go) when NeedsRuntimeOffset is set. Alt
	// members carry the alt group's LayerPos rather than their own
	// position so all alts share the same slot — see resolver mark
	// pass for the allocation invariant.
	LayerPos int

	Predicates []*Predicate

	// Quantifier; QuantOne when none was specified.
	Quant    ast.QuantKind
	RangeMin int
	RangeMax int // -1 means open upper bound

	// Dispatch is how this layer is identified from its parent. It is
	// nil for the first layer (which needs no dispatch) and non-nil
	// for every subsequent layer.
	Dispatch *DispatchChoice

	// Alternation is populated when the source layer was a
	// LayerAltGroup (a|b|c). Each alternative is itself resolved and
	// its Dispatch is determined independently. When Alternation is
	// non-empty, ProtoName on this instance is unused and the
	// Alternatives are the ones to evaluate.
	Alternation []*LayerInstance

	// Unsupported, when non-empty, indicates the layer has a shape
	// the MVP codegen cannot emit (e.g. alternation combined with
	// a quantifier). Resolution still succeeds so that other errors
	// are surfaced alongside.
	Unsupported string

	// NeedsRuntimeOffset tells codegen that this layer's entry offset (and,
	// for an absentable layer, its presence) is read back at run time: a
	// where / capture clause references its fields while a
	// heterogeneous-size alternation or a quantified layer sits before it
	// or it is quantified itself, or a later layer picks its dispatch by
	// testing which optional matched (NeedsParentCascade). When set, the
	// layer's emit MUST store
	// offsetBase (R4) into its planned entry slot at each instance's entry
	// (a quantified layer stores every instance, so the slot holds the
	// last one, and marks the slot absent before its first peek), and
	// field loads in where / capture / option-walk MUST address through
	// that slot rather than R0+static_prefix. Resolver decides; codegen
	// executes.
	NeedsRuntimeOffset bool

	Pos ast.Position
}

// DisplayName is the layer as a diagnostic names it: the protocol (with
// its @label when present), or `(a|b)` for an alternation group.
func (l *LayerInstance) DisplayName() string {
	if l == nil {
		return "?"
	}
	if l.Alternation != nil {
		names := make([]string, 0, len(l.Alternation))
		for _, a := range l.Alternation {
			names = append(names, a.DisplayName())
		}
		return "(" + strings.Join(names, "|") + ")"
	}
	if l.Spec == nil {
		return "?"
	}
	if l.Label != "" {
		return l.Spec.Name + "@" + l.Label
	}
	return l.Spec.Name
}

// LayersAt names layers with their source positions: "a at 1:6",
// "a at 1:6 and b at 1:13", "a at 1:6, b at 1:13 and c at 1:20".
func LayersAt(ms []*LayerInstance) string {
	names := make([]string, len(ms))
	for i, m := range ms {
		names[i] = m.DisplayName() + " at " + m.Pos.String()
	}
	if len(names) == 1 {
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// AlternationShadowText explains why the later of ms, two or more
// members of one alternation with the same protocol, never match. The
// resolver's warning and the accumulator's refusal both start with it
// and add their own fix; it carries no final period.
func AlternationShadowText(ms []*LayerInstance) string {
	verb := "never matches"
	if len(ms) > 2 {
		verb = "never match"
	}
	return fmt.Sprintf("%s are members of one alternation with the same protocol; an alternation commits to the first member whose dispatch matches and never tries the rest, so %s %s",
		LayersAt(ms), LayersAt(ms[1:]), verb)
}

// Absentable reports whether the layer may match zero headers (`?`, `*`,
// `{0,m}`), so the layer after it can meet an earlier layer as its parent.
func (l *LayerInstance) Absentable() bool {
	switch l.Quant {
	case ast.QuantOpt, ast.QuantStar:
		return true
	case ast.QuantRange:
		return l.RangeMin == 0
	}
	return false
}

// Bounds is the layer's quantifier as a (min, max) instance count: one
// is (1, 1), `?` (0, 1), `+` (1, -1), `*` (0, -1) and `{n,m}` (n, m). A
// negative max is an open bound, which the protocol's MAX_DEPTH caps.
func (l *LayerInstance) Bounds() (min, max int) {
	switch l.Quant {
	case ast.QuantOne:
		return 1, 1
	case ast.QuantOpt:
		return 0, 1
	case ast.QuantPlus:
		return 1, -1
	case ast.QuantStar:
		return 0, -1
	}
	return l.RangeMin, l.RangeMax
}

// CanRepeat reports whether the quantifier lets a second header of the
// layer be matched: `+`, `*`, `{n,}` and `{n,m}` with m > 1.
func (l *LayerInstance) CanRepeat() bool {
	_, max := l.Bounds()
	return max < 0 || max > 1
}

// QuantText prints the quantifier as the DSL spells it, empty for a
// plain layer.
func (l *LayerInstance) QuantText() string {
	switch l.Quant {
	case ast.QuantOne:
		return ""
	case ast.QuantOpt:
		return "?"
	case ast.QuantPlus:
		return "+"
	case ast.QuantStar:
		return "*"
	}
	if l.RangeMax < 0 {
		return fmt.Sprintf("{%d,}", l.RangeMin)
	}
	return fmt.Sprintf("{%d,%d}", l.RangeMin, l.RangeMax)
}

// DispatchChoice records how this layer is selected from its parent.
//
// AltConsts / IsAltDiverged are populated when the parent is an
// alternation group. Codegen consumes them to route the dispatch
// check through a matched-alt-index check (set by the alt block,
// read here) so that `(ipv4|ipv6)/tcp` and friends — where the alts
// disagree on which field carries the next protocol — can compile.
// When the alts agree, IsAltDiverged stays false and Const carries
// the single representative dispatch (existing fast path).
type DispatchChoice struct {
	Type          vocab.DispatchType
	Const         *vocab.DispatchConst
	AltConsts     []*vocab.DispatchConst
	IsAltDiverged bool
}

// Predicate is a resolved [field op value] entry.
type Predicate struct {
	Kind    ast.PredKind
	Field   *FieldRef
	Op      ast.CmpOp    // PredCmp
	Value   *ast.Value   // PredCmp
	List    []*ast.Value // PredIn
	SetName string       // PredInSet ("@name" reference)

	Unsupported string

	Pos ast.Position
}

// FieldRef is a resolved pointer into a layer's protocol header.
//
// When Aux is nil (the common case), Field references one entry of
// the layer's primary header — codegen reads the bytes anchored on
// R4 (the running offset register) at the field's bit window.
//
// When Aux is non-nil, Field references one entry of an auxiliary
// header (e.g. gtp_opt_h.next_ext). Codegen must:
//  1. Optionally evaluate Aux.Gating to decide whether the aux is
//     present on this packet's path. A failed gate means the field
//     does not exist for this packet — predicate codegen treats
//     that as "match fails", consistent with `proto.aux.exists`
//     being false.
//  2. Read the field at offset (Aux.OffsetInLayer + Field's bit
//     window) anchored on the layer-entry slot, not R4 (which has
//     advanced past the layer by the time predicates run).
type FieldRef struct {
	Layer *LayerInstance
	Field *vocab.Field
	Aux   *AuxRef // nil when Field is in the primary header

	// Slice is non-nil for `field[lo:hi]` bit-slice references. When
	// set, downstream codegen narrows the field load to the slice's
	// byte range and the effective width becomes Hi - Lo bits.
	Slice *FieldSlice
}

// FieldSlice represents a half-open bit range [Lo, Hi) on the
// referenced field. Bit 0 is the network-order MSB so users reading
// e.g. `ipv6.src[0:32]` as "the first 32 bits" get the natural IETF
// convention. Endpoints may sit on any bit; the resolver
// (attachSlice) requires byte-aligned endpoints only for slices wider
// than 64 bits.
type FieldSlice struct {
	Lo int // bit position, inclusive
	Hi int // bit position, exclusive
}

// Bits returns the slice's effective width.
func (s *FieldSlice) Bits() int {
	if s == nil {
		return 0
	}
	return s.Hi - s.Lo
}

// EffectiveBits returns the number of bits a field reference yields
// after applying any bit-slice. Used by the typing pass and codegen
// instead of reading FieldRef.Field.Bits directly so slice-narrowed
// references behave consistently.
func (r *FieldRef) EffectiveBits() int {
	if r == nil {
		return 0
	}
	if r.Slice != nil {
		return r.Slice.Bits()
	}
	if r.Aux != nil {
		return r.Aux.FieldBitWidth
	}
	if r.Field != nil {
		return r.Field.Bits
	}
	return 0
}

// AuxRef captures the metadata predicate codegen needs to read an
// aux header field: where the aux sits within the layer, the field's
// bit window inside the aux header, and either an optional gating
// predicate (single aux) or a stack-index descriptor (aux header
// stack).
//
// Single auxes (Stack == nil) read at offset OffsetInLayer with an
// optional gate; stack auxes (Stack != nil) read at offset
// OffsetInLayer + index*ElemSize where index comes from
// Stack.Static or Stack.Dynamic depending on Stack.IsStatic.
type AuxRef struct {
	OutParam      string // parser out parameter name (e.g. "opt", "segments")
	HeaderName    string // aux header type name (e.g. "gtp_opt_h", "srv6_seg_h")
	OffsetInLayer int    // bytes from layer-entry slot to aux start (for stacks: base of stack)
	HeaderSize    int    // bytes; element size when Stack != nil
	Gating        *vocab.AuxGating
	// FieldBitOff / FieldBitWidth give the field's window inside the
	// aux header (or per-entry stack header), in bits (matches
	// vocab.findFieldBitWindow output).
	FieldBitOff   int
	FieldBitWidth int
	// Stack is non-nil when this AuxRef indexes into an aux header
	// stack (`out <type>[N] segments`) instead of a single aux.
	Stack *StackIndex
	// OwnerOption is non-nil when the stack lives past an option
	// aux's per-packet base rather than the layer's variable trail.
	// Address compute becomes
	// slot[OwnerOption] + OffsetAfterOwner + index*HeaderSize +
	// FieldBitOff/8, routed through the dynamic-aux slot allocator
	// instead of the layer-entry anchor.
	OwnerOption      *vocab.AuxLayout
	OffsetAfterOwner int
}

// StackIndex describes which element of an aux header stack a
// FieldRef addresses. Static indices (`segments[0]`) inline as a
// constant byte offset; dynamic indices (`segments[srv6.last_entry]`)
// load the parent field at runtime, multiply by ElemSize, and add to
// the stack base. IsIterator marks the field as the iteration
// variable of an enclosing any/all quantifier — codegen substitutes
// the loop iteration index for the offset compute.
type StackIndex struct {
	Capacity   int // declared array size from `out <type>[N]` (= verifier-safe upper bound)
	IsStatic   bool
	Static     uint64    // when IsStatic
	Dynamic    *FieldRef // when !IsStatic && !IsIterator; primary-header field of the same layer
	IsIterator bool      // when this StackIndex is the any/all iteration variable
	// Guarded marks a static index the any/all unroll produced by
	// rebinding its iterator: the unroll's per-iteration count guard
	// already covers it, so the atom emits no guard of its own.
	Guarded bool
}

// IsExistsCheck reports whether this FieldRef represents an
// `<proto>.<aux>.exists` access — i.e. an aux reference whose Field
// is the synthetic "exists" sentinel (FieldBitWidth == 0). Codegen
// short-circuits to "evaluate gating only" for these.
func (r *FieldRef) IsExistsCheck() bool {
	return r != nil && r.Aux != nil && r.Field == nil
}

// QuantTarget identifies the aux header stack a `any(...)` / `all(...)`
// expression iterates over. Codegen wraps the inner condition in a
// bpf_loop callback whose per-iter state addresses
// `OffsetInLayer + iter*ElemSize` within the owning layer.
type QuantTarget struct {
	// Layer is the owning layer instance. Stack identity is (Layer,
	// OutParam): distinct layers can expose a stack under the same
	// out-param name (ipv6 and gtp both declare `exts`), so OutParam
	// alone is not a unique key. codegen's rebindFieldRef compares
	// against Layer to keep iterator refs bound to the right stack.
	Layer         *LayerInstance
	OutParam      string // parser out parameter name (e.g. "segments")
	HeaderName    string // aux header type name (e.g. "srv6_seg_h")
	OffsetInLayer int    // bytes from layer-entry slot to stack start
	ElemSize      int    // bytes per stack entry
	Capacity      int    // declared array size = verifier loop cap
	// IterRef retains a representative iterator FieldRef from the
	// resolved body so demand planning, runtime-offset marking, and
	// stackCountSource keep working even if resolver folding (e.g.
	// dropped zero-count layers) simplifies the inner expression to a
	// boolean constant.
	IterRef *FieldRef
}

// Condition mirrors ast.WhereExpr but with any field references
// resolved to FieldRef. Binary operators are 2-ary.
type Condition struct {
	Kind ast.WhereKind

	Left  *Condition
	Right *Condition
	Inner *Condition // WNot / WAny / WAll inner expression

	// QuantTarget is populated for WAny / WAll: it identifies the
	// aux header stack the inner expression iterates over.
	QuantTarget *QuantTarget

	// WAtomArith
	ArithL *ArithExpr
	ArithR *ArithExpr
	Op     ast.CmpOp

	// WAtomLiteralCmp (field op IPv4/IPv6/MAC/CIDR literal)
	LiteralField *FieldRef
	LiteralValue *ast.Value
	LiteralOp    ast.CmpOp

	// WAtomAction
	ActionValue string

	// WAtomBoolLit (bare `true` / `false`).
	BoolLitValue bool

	// WAtomBoolExists (bare `<aux>.exists` in where atom position).
	// BoolField is a FieldRef whose Aux is set; Field == nil (i.e.
	// IsExistsCheck() returns true).
	BoolField *FieldRef

	// WAtomBoolEq operands (Bool == Bool / Bool != Bool).
	BoolL    *Condition
	BoolR    *Condition
	BoolEqOp ast.CmpOp

	Unsupported string

	Pos ast.Position
}

// ArithExpr is a resolved arithmetic expression (used inside where).
type ArithExpr struct {
	Kind     ast.ArithKind
	Const    uint64    // ArithConst: the low 64 bits
	ConstHi  uint64    // ArithConst: the high 64 bits (only an `int<128>(n)` literal sets it)
	Negative bool      // explicitly signed literal; never inferred from the high bit
	Wide     bool      // ArithConst written `int<128>(n)`: typed Int<128>
	Field    *FieldRef // ArithField

	Op    ast.ArithOp
	Left  *ArithExpr
	Right *ArithExpr

	Pos ast.Position
}

// IsHeterogeneousAlt reports whether l is an alternation group whose
// members differ in fixed primary-header byte size. Co-resolver and
// codegen both consult this — the resolver to decide whether layers
// past l need NeedsRuntimeOffset, codegen to handle the per-alt
// inline advance / matched-flag plumbing. Returns false for non-alt
// layers, single-alt groups, or alt groups whose members all agree
// on header size (the latter still ride the static prefix path).
//
// Members with non-byte-aligned headers are treated as agreeing
// (returns false) — the actual size mismatch will surface as a
// distinct error from headerSize when codegen tries to advance R4.
func IsHeterogeneousAlt(l *LayerInstance) bool {
	if l == nil || len(l.Alternation) == 0 {
		return false
	}
	var hs int
	first := true
	for _, alt := range l.Alternation {
		if alt == nil || alt.Spec == nil {
			return false
		}
		bits := vocab.SumBits(alt.Spec.Fields)
		if bits%8 != 0 {
			return false
		}
		ahs := bits / 8
		if first {
			hs = ahs
			first = false
			continue
		}
		if ahs != hs {
			return true
		}
	}
	return false
}

// CaptureClause is a resolved "capture ..." directive.
type CaptureClause struct {
	Kind   ast.CaptureKind
	Extra  int         // CapHeadersPlus / CapToLayer / CapAbsolute
	Fields []*FieldRef // CapFields
	// TargetLayer is the resolved layer for CapToLayer. The chain
	// prefix (eth..TargetLayer inclusive) determines the static
	// capture length.
	TargetLayer *LayerInstance
	Where       *Condition // per-capture condition; nil when absent

	Unsupported string

	Pos ast.Position
}
