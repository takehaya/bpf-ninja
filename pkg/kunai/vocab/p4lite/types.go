// Package p4lite is a minimal Go-native subset parser for P4-16 used
// internally by bpf-ninja's DSL vocabulary loader.
//
// Only the MVP subset is accepted: `header`, `const`, serializable
// `enum bit<N>`, `parser` with
// `state` / `transition` / `transition select` (supports tuple match and
// self-referencing states for chains). Constructs outside that subset
// (`action`, `table`, `control`, `apply`, `extern`) are rejected with a
// clear error so unsupported vocabulary authoring fails fast.
//
// Entry point: Parse.
//
// Spec: P4-16 Language Specification v1.2.5
//
//	https://p4.org/wp-content/uploads/sites/53/2024/10/P4-16-spec-v1.2.5.html
//
// Section references for the individual constructs implemented here
// live at the head of lexer.go (tokens, numeric literals) and
// parser.go (declarations, parser blocks). conformance_test.go
// pins the constructs p4lite deliberately rejects from full P4-16.
package p4lite

import "fmt"

type Position struct {
	Line int
	Col  int
}

func (p Position) String() string {
	return fmt.Sprintf("%d:%d", p.Line, p.Col)
}

type SyntaxError struct {
	File    string
	Pos     Position
	Message string
}

func (e *SyntaxError) Error() string {
	if e.File != "" {
		return fmt.Sprintf("%s:%s: %s", e.File, e.Pos, e.Message)
	}
	return fmt.Sprintf("%s: %s", e.Pos, e.Message)
}

// AST nodes below are tagged with the BNF production they correspond
// to in the P4-16 grammar. Production names match the YACC source at
//
//	https://github.com/p4lang/p4c/blob/main/frontends/parsers/p4/p4parser.ypp
//
// (which is the implementation form of the spec's Appendix G). The
// section number cited next to each rule is the prose chapter that
// describes the construct's semantics.

// File is the top-level AST node representing a parsed .p4 source file.
//
// BNF: input (start rule, Appendix G)
type File struct {
	Headers []*Header
	Enums   []*Enum
	Consts  []*Const
	Externs []*Extern
	Parsers []*Parser
}

// AnnotationValueKind tags the syntactic shape of one annotation
// argument. P4-16 §7.4 allows expression-form values; p4lite accepts
// the three shapes kunai-specific annotations need today.
type AnnotationValueKind int

const (
	// AnnotationInt is a plain integer literal (decimal or 0x hex).
	AnnotationInt AnnotationValueKind = iota
	// AnnotationIdent is a bare identifier — used for field names
	// (`source=next_header`) and other symbolic values.
	AnnotationIdent
	// AnnotationFieldRef is a dotted `proto.field` reference — used
	// for cross-protocol references (`parent=ipv6.next_header`). The
	// loader resolves Proto against the loaded ProtocolSpec set.
	AnnotationFieldRef
)

// AnnotationValue is one argument to a structured P4 annotation. Each
// kind activates a distinct subset of fields; unused fields are zero-
// valued. P4-16 §7.4 also allows string literals; p4lite defers that
// until a use case arises.
type AnnotationValue struct {
	Kind  AnnotationValueKind
	Int   uint64 // valid when Kind == AnnotationInt
	Ident string // valid when Kind == AnnotationIdent
	Proto string // the LHS of "proto.field" when Kind == AnnotationFieldRef
	Field string // the RHS of "proto.field" when Kind == AnnotationFieldRef
	Pos   Position
}

// Annotation is one structured `@name[k=v, k=v, ...]` decorator on a
// header / const / parser declaration. p4lite accepts only the
// key-value (structured) form; the positional form `@name(arg, arg)`
// is rejected at parse time because heterogeneous parameter sets
// (e.g. variable-trail's mask + scale + shift + base) are
// silent-break vectors when reordered.
//
// BNF: structuredAnnotation (P4-16 §7.4, 1.2.0+)
type Annotation struct {
	Name string
	KVs  map[string]AnnotationValue
	Pos  Position
}

// Extern is an architectural extern declaration — kept as an opaque
// token so vocab files can declare types the host architecture
// supplies (currently only `extern ParserCounter`). p4lite only
// records the name; the body is skipped through balanced braces so
// the loader doesn't have to model method signatures.
//
// BNF: externDeclaration (P4-16 Section 7.2.10 "Externs")
type Extern struct {
	Name string
	Pos  Position
}

// Header is a `header H { bit<N> f; ... }` declaration.
//
// BNF: headerTypeDeclaration (P4-16 Section 7.2.2 "Header types")
type Header struct {
	Name        string
	Fields      []Field
	Annotations []Annotation
	Pos         Position
}

// Field is a single member of a Header: `bit<N> name;`, or
// `<enum> name;` for a previously declared `enum bit<N>`, in which case
// Bits is the enum's width and Enum points at its declaration.
//
// BNF: structField (P4-16 Section 7.2.5 "Struct types")
type Field struct {
	Name string
	Bits int
	Enum *Enum // nil for a plain bit<N> field
	Pos  Position
}

// Enum is a serializable `enum bit<N> E { A = 1, B = 2 }` declaration:
// a set of named bit<N> values. The plain form `enum E { A, B }` has no
// wire representation and is rejected.
//
// BNF: enumDeclaration, the typeRef alternative (P4-16 Section 7.2.1
// "Enumeration types")
type Enum struct {
	Name    string
	Bits    int
	Members []EnumMember
	Pos     Position
}

// EnumMember is one `NAME = <INT>` entry of an Enum.
//
// BNF: specifiedIdentifier (P4-16 Section 7.2.1)
type EnumMember struct {
	Name  string
	Value uint64
	Pos   Position
}

// Member returns the value of the member called name.
func (e *Enum) Member(name string) (uint64, bool) {
	for _, m := range e.Members {
		if m.Name == name {
			return m.Value, true
		}
	}
	return 0, false
}

// TupleElem is one typed slot of a `const tuple<T1, ..., Tk> X = { v1, ..., vk };`
// declaration (P4-16 Section 7.2.6 "Tuple types", Section 11.1 "Constants").
// Each element has one of three scalar types: `bool`, `bit<N>` (Enum == nil),
// or a previously declared serializable `enum bit<N>` (Enum != nil, Bits == Enum.Bits).
type TupleElem struct {
	IsBool     bool
	Bits       int    // valid when !IsBool (1..64)
	Enum       *Enum  // non-nil when element type is a declared enum bit<N>
	Bool       bool   // valid when IsBool
	Int        uint64 // valid when !IsBool
	EnumMember string // non-empty when value was written as <Enum>.<MEMBER>
	Pos        Position
}

// ConstExprKind tags a node of a `const bool X = <expr>;` expression AST.
type ConstExprKind int

const (
	ConstExprBoolLit ConstExprKind = iota
	ConstExprIntLit
	ConstExprIdent      // bare identifier (same-file const or parent field enum member)
	ConstExprDotted     // <LeftIdent>.<RightIdent> (proto.field or Enum.MEMBER)
	ConstExprNot        // !Unary
	ConstExprBitAnd     // Left & Right
	ConstExprCmp        // Left <CmpOp> Right
	ConstExprLogicalAnd // Left && Right
	ConstExprLogicalOr  // Left || Right
)

// ConstCmpOp tags a ConstExprCmp node's relational/equality operator.
type ConstCmpOp int

const (
	ConstCmpEq ConstCmpOp = iota
	ConstCmpNe
	ConstCmpLt
	ConstCmpLe
	ConstCmpGt
	ConstCmpGe
)

// ConstExpr is one node in the expression tree on the right-hand side of
// a `const bool X = <expr>;` declaration.
type ConstExpr struct {
	Kind       ConstExprKind
	Bool       bool
	Int        uint64
	Ident      string
	LeftIdent  string
	RightIdent string
	CmpOp      ConstCmpOp
	Unary      *ConstExpr
	Left       *ConstExpr
	Right      *ConstExpr
	Pos        Position
}

// Const is a `const bit<N> X = ...;`, `const bool X = ...;`, or
// `const tuple<...> X = { ... };` declaration.
//
// BNF: constantDeclaration (P4-16 Section 11.1 "Constants")
type Const struct {
	Name        string
	IsBool      bool
	IsTuple     bool
	Bits        int         // zero when IsBool or IsTuple
	Bool        bool        // valid when IsBool && Expr == nil
	Int         uint64      // valid when !IsBool && !IsTuple
	Tuple       []TupleElem // non-empty when IsTuple
	Expr        *ConstExpr  // non-nil when IsBool && RHS is a non-literal boolean expression
	Annotations []Annotation
	Pos         Position
}

// Parser is `parser P(packet_in pkt, out H hdr) { state ... }`.
//
// BNF: parserDeclaration (P4-16 Section 13.2 "Parser declarations")
type Parser struct {
	Name        string
	Params      []Param
	Counters    []CounterInst
	States      []*State
	Annotations []Annotation
	Pos         Position
}

// CounterInst is a `ParserCounter() <name>;` instance declaration
// inside a parser block — the in-parser handle to a ParserCounter
// extern. p4lite enforces the type to be ParserCounter; other extern
// instantiations are out of subset scope.
//
// BNF: instantiation (P4-16 Section 11.4 "Instantiations")
type CounterInst struct {
	Name string
	Pos  Position
}

// Param is one entry in a parser's parameter list, e.g. `packet_in
// pkt`, `out H hdr`, or `out H[8] stack`. Annotations decorate the
// parameter itself; today the only consumer is the @kunai_layout
// loader pass on declare-only aux stacks.
//
// BNF: parameter (P4-16 Section 6.8 "Calling convention: call by copy in/out")
type Param struct {
	IsPacketIn  bool
	IsOut       bool
	TypeName    string
	IsArray     bool
	ArraySize   int
	VarName     string
	Annotations []Annotation
	Pos         Position
}

// State is one `state name { stmts; transition ...; }` block.
//
// BNF: parserState (P4-16 Section 13.4 "Parser states")
type State struct {
	Name       string
	Stmts      []Stmt
	Transition *Transition
	Pos        Position
}

// Stmt is the sum type for parser-state body statements. The MVP
// only emits ExtractStmt; assignments / verify() are deferred.
//
// BNF: parserStatement (P4-16 Section 13.5 "Parser statements")
type Stmt interface {
	stmtNode()
}

// ExtractStmt represents `obj.extract(target)` or `obj.extract(target.next)`.
//
// BNF: parserStatement (the methodCall variant of expressionStatement,
// P4-16 Section 13.5)
type ExtractStmt struct {
	Object string
	Target string
	IsNext bool
	Pos    Position
}

func (*ExtractStmt) stmtNode() {}

// AdvanceKind tags AdvanceStmt with the template shape the parser
// recognised. Each variant gates a distinct subset of fields; the
// other groups are zero-valued.
type AdvanceKind int

const (
	// AdvanceField is the
	// `pkt.advance(((bit<N>)(hdr.<F> - K)) << S)` (subtract form) or
	// `pkt.advance(((bit<N>)(hdr.<F> & MASK)) << S)` (mask form)
	// template — primary-header variable trailer (IPv4 IHL, TCP
	// data_offset) and extension-header variable trailer (IPv6
	// hdr_ext_len, SRH hdr_ext_len). Active fields: BitWidth, Target,
	// FieldName, ScaleLog2, plus exactly one of BaseWords / Mask
	// (parser sets BaseWords for `-`, Mask for `&`).
	AdvanceField AdvanceKind = iota
	// AdvanceLookahead is the
	// `pkt.advance(((bit<N>)pkt.lookahead<bit<M>>()[lo:hi]) << S)`
	// template — a peek-and-skip whose advance length is a slice of
	// the next M bits the parser hasn't consumed. Active fields:
	// BitWidth, LookaheadBits, SliceLo, SliceHi, ScaleLog2.
	AdvanceLookahead
	// AdvanceLiteral is `pkt.advance(<INT>)` — a fixed bit advance.
	// Active field: LiteralBits.
	AdvanceLiteral
)

// AdvanceStmt represents one of three variable-trailer skip templates
// p4lite recognises inside parser-state bodies. Each template's arg,
// in P4-16 standard form, evaluates to a bit count fed to
// `packet_in.advance(in bit<32> sizeInBits)` (P4-16 Section 13.5).
type AdvanceStmt struct {
	Object string // method receiver, e.g. "pkt"
	Kind   AdvanceKind
	Pos    Position

	// Common to AdvanceField and AdvanceLookahead.
	BitWidth  int // the N in `(bit<N>) ...`
	ScaleLog2 int // the S in `<< S` (unit: bits)

	// AdvanceField only.
	Target    string // the `hdr` in `hdr.<F>` — the parser's `out` parameter holding the field
	FieldName string // the `<F>` in `hdr.<F>`
	BaseWords int    // the K subtracted from the field value (subtract form: (hdr.F - K))
	Mask      int    // the MASK bitwise-AND'd with the field value (mask form: (hdr.F & MASK)). Zero = "no mask, subtract form active". Mask and BaseWords are mutually exclusive: parseAdvanceFieldOperand branches on `-` vs `&` and only sets one.

	// AdvanceLookahead only.
	LookaheadBits int // the M in `pkt.lookahead<bit<M>>()`
	SliceLo       int // the lo in `[lo:hi]` (LSB-numbered)
	SliceHi       int // the hi in `[lo:hi]` (LSB-numbered, inclusive)

	// AdvanceLiteral only.
	LiteralBits int // raw integer bit count
}

func (*AdvanceStmt) stmtNode() {}

// CounterCallKind tags CounterCallStmt with which method on the
// ParserCounter handle was invoked. p4lite recognises the two ops the
// codegen needs: a `set` that loads a byte count, and a `decrement`
// that subtracts a literal byte count per iteration.
type CounterCallKind int

const (
	// CounterSet is `<counter>.set(((bit<N>)(hdr.<F> - K)) << S)` /
	// `<counter>.set(((bit<N>)(hdr.<F> & MASK)) << S)` — load a
	// header-derived byte count into the counter slot. The shifted forms
	// share the AdvanceField cast-and-shift template so the resulting
	// byte expression is the same one Stage 2 already lowers for trailer
	// skips. A third bare-cast add form, `<counter>.set((bit<N>)(hdr.<F>
	// + K))`, sets a scale=1 element count (Addend carries +K) — used by
	// element-driven aux-stack walks where the counter trips once per
	// pushed entry rather than per byte.
	CounterSet CounterCallKind = iota
	// CounterDecrement is `<counter>.decrement(<INT>)` — subtract a
	// literal byte count from the counter (the value is fixed per
	// state because each parse_options iteration consumes a
	// known-size option block).
	CounterDecrement
)

// CounterCallStmt represents `<counter>.<method>(<arg>);` inside a
// parser-state body — the only call shapes p4lite emits against a
// ParserCounter handle. The Counter field names the in-parser instance
// (matching one of Parser.Counters) so resolution can find it without
// an extra lookup table.
//
// BNF: parserStatement (the methodCall variant, P4-16 Section 13.5)
type CounterCallStmt struct {
	Counter string
	Op      CounterCallKind
	Pos     Position

	// CounterSet only: shares AdvanceField's cast-and-shift template.
	// BaseWords (subtract form `- K`) and Mask (mask form `& MASK`) are
	// mutually exclusive, mirroring AdvanceStmt — the parser sets at
	// most one. The mask form caps the loaded count so the verifier
	// sees a static upper bound, matching pkt.advance's masked trailer.
	BitWidth  int    // the N in `(bit<N>) ...`
	Target    string // the `hdr` in `hdr.<F>` (parser's `out` parameter)
	FieldName string // the `<F>` in `hdr.<F>`
	BaseWords int    // the K subtracted from the field value (subtract form)
	Mask      int    // the MASK bitwise-AND'd with the field value (mask form). Zero means no mask — the subtract form (BaseWords) or the bare-cast add form (Addend) is in use instead; it does not by itself select the subtract form.
	ScaleLog2 int    // the S in `<< S` (unit: bits, like AdvanceField)
	// Addend is the K added to the field value in the bare-cast add form
	// `(bit<N>)(hdr.<F> + K)` — a scale=1, shift-free counter seed used
	// by element-driven aux-stack walks (SRH segment count =
	// last_entry + 1). Mutually exclusive with the subtract/mask shift
	// form: the bare-cast form sets ScaleLog2=0 and no Mask/BaseWords.
	Addend int

	// CounterDecrement only. Exactly one of three forms is set:
	//   - LiteralBytes (literal: pc.decrement(<INT>))
	//   - DecrementTarget + DecrementFieldName (field-expr:
	//     pc.decrement(<aux>.<field>))
	//   - DecrementBitWidth + DecrementLookaheadBits + DecrementSliceLo
	//     + DecrementSliceHi (lookahead: pc.decrement(((bit<N>)
	//     pkt.lookahead<bit<M>>()[hi:lo])))
	LiteralBytes           int
	DecrementTarget        string
	DecrementFieldName     string
	DecrementBitWidth      int
	DecrementLookaheadBits int
	DecrementSliceLo       int
	DecrementSliceHi       int
}

func (*CounterCallStmt) stmtNode() {}

// TransKind tags Transition with which transition shape was parsed.
type TransKind int

const (
	TransAccept TransKind = iota
	TransReject
	TransDirect
	TransSelect
)

// Transition is the tail of a parser state — `transition <target>;`
// or `transition select(...) { ... }`.
//
// BNF: transitionStatement (P4-16 Section 13.6 "Select expressions")
type Transition struct {
	Kind   TransKind
	Target string  // valid when Kind == TransDirect
	Select *Select // valid when Kind == TransSelect
	Pos    Position
}

// SelectKeyKind tags SelectKey with the syntactic form of one
// select-tuple slot.
type SelectKeyKind int

const (
	// SelectKeyField is a dotted field path, e.g. `gtp.e` or
	// `exts.last.next_ext`. The Path field carries the source
	// text; Bits is unused.
	SelectKeyField SelectKeyKind = iota
	// SelectKeyLookahead is `pkt.lookahead<bit<N>>()` — peek N
	// bits ahead without advancing R4. Bits = N; Path is unused.
	SelectKeyLookahead
	// SelectKeyCounterIsZero is `<counter>.is_zero()` — peek the
	// remaining-bytes counter without mutating it. Counter names the
	// instance; Path / Bits unused.
	SelectKeyCounterIsZero
)

// SelectKey is one slot of a `transition select(...)` tuple —
// either a dotted field path on an extracted header (the legacy
// shape) or a `pkt.lookahead<bit<N>>()` peek of the next N
// unconsumed bits.
type SelectKey struct {
	Kind    SelectKeyKind
	Path    string // valid when Kind == SelectKeyField
	Bits    int    // valid when Kind == SelectKeyLookahead
	Counter string // valid when Kind == SelectKeyCounterIsZero
	Pos     Position
}

// Select is the `select(key1, key2) { case...; default: ...; }`
// payload of a transition.
//
// BNF: selectExpression (P4-16 Section 13.6)
type Select struct {
	Keys  []SelectKey
	Cases []Case
	Pos   Position
}

// Case is one line of a select body: `(v1, v2): targetState;` or
// `default: targetState;`.
//
// BNF: selectCase (P4-16 Section 13.6)
type Case struct {
	IsDefault bool
	Values    []Match // tuple-matched; len must equal len(Select.Keys)
	Target    string  // state name or "accept" / "reject"
	Pos       Position
}

// Match is one slot of a select case keyset — a literal integer, a
// named integer const, an `<Enum>.<MEMBER>` value (folded into Value
// while parsing, since an enum is declared before its use; Enum and
// EnumMember keep the declaration so the arm can be checked against
// the key's type), a `_` wildcard, or a boolean literal (the latter
// only meaningful for `<counter>.is_zero()` keys).
//
// A named const arm (`SRV6_ROUTING_TYPE: ...`) parses with ConstName
// set; a post-parse resolution pass (resolveConstMatches) looks the
// name up in File.Consts and folds the const's integer value into
// Value, leaving ConstName only as a diagnostic breadcrumb. Value is
// the single source of truth for every downstream consumer — they
// never read ConstName — so a named arm is byte-for-byte equivalent
// to the integer literal it stands for.
//
// BNF: keysetExpression (P4-16 Section 13.6, simpleKeysetExpression
// alternatives: number, name, '_', default)
type Match struct {
	IsWildcard bool   // true for "_"
	IsBool     bool   // true when Bool/case is `true` or `false`
	Bool       bool   // valid when IsBool
	Value      uint64 // valid otherwise; folded from the named const after resolution
	ConstName  string // non-empty before resolution when the arm names a const; kept for diagnostics
	Enum       *Enum  // non-nil when the arm is `<Enum>.<MEMBER>`
	EnumMember string // the member's name, valid when Enum != nil
	Pos        Position
}
