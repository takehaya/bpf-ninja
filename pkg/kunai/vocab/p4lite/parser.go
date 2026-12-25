// p4lite/parser.go — recursive-descent parser for the strict subset
// of P4-16 the bpf-ninja vocab loader consumes.
//
// Spec reference: P4-16 Language Specification v1.2.5
//
//	https://p4.org/wp-content/uploads/sites/53/2024/10/P4-16-spec-v1.2.5.html
//
// Sections this implementation aligns with (verified against the v1.2.5 ToC):
//   - Appendix G "Appendix: P4 grammar" — formal lexer / parser BNF.
//   - Section 7.2.1 "Enumeration types" — the serializable form
//     `enum bit<N> E { A = 1 }`.
//   - Section 7.2.2 "Header types" — header type declarations
//     (`header H { bit<N> f; ... }`).
//   - Section 11.1  "Constants" — `const bit<N> X = ...;` declarations.
//   - Section 13.2  "Parser declarations" — parser blocks
//     (`parser P(packet_in pkt, out H hdr) { ... }`).
//   - Section 13.4  "Parser states" — state body shape and `extract` calls.
//   - Section 13.6  "Select expressions" — `transition select(...) { ... }`
//     tuple matches.
package p4lite

import (
	"fmt"
	"sort"
	"strings"
)

// Parse reads a P4 source file and returns its AST. Only the p4lite subset
// is accepted (see the package doc).
func Parse(src []byte, file string) (*File, error) {
	p := &parser{
		lex:    NewLexer(src, file),
		file:   file,
		enums:  map[string]*Enum{},
		consts: map[string]*Const{},
		decls:  map[string]string{},
	}
	if err := p.advance(); err != nil {
		return nil, err
	}
	return p.parseFile()
}

type parser struct {
	lex  *Lexer
	cur  Token
	file string
	// enums holds the enums declared so far, by name: a header field,
	// tuple const element, or select match can only name an enum
	// declared above it.
	enums map[string]*Enum
	// consts holds scalar consts declared so far, by name, so a tuple
	// const initializer can reference an earlier scalar const.
	consts map[string]*Const
	// decls maps every top-level name declared so far to its kind
	// ("header", "enum", "const", "extern", "parser").
	decls map[string]string
	// constTerms counts the terms of the const expression being parsed
	// (maxConstExprTerms).
	constTerms int
}

// declare records a top-level declaration. P4-16 has one namespace for
// headers, enums, consts, externs and parsers, so a name declared twice
// is an error whatever the two kinds are.
func (p *parser) declare(kind, name string, pos Position) error {
	prev, ok := p.decls[name]
	switch {
	case !ok:
		p.decls[name] = kind
		return nil
	case prev == kind:
		return p.errorf(pos, "duplicate %s %q", kind, name)
	}
	article := "a"
	if prev[0] == 'e' {
		article = "an"
	}
	return p.errorf(pos, "%s %q has the name of %s %s declared above", kind, name, article, prev)
}

func (p *parser) advance() error {
	var err error
	p.cur, err = p.lex.Next()
	return err
}

func (p *parser) errorf(pos Position, format string, args ...any) error {
	return &SyntaxError{File: p.file, Pos: pos, Message: fmt.Sprintf(format, args...)}
}

func (p *parser) expect(k TokenKind) (Token, error) {
	if p.cur.Kind != k {
		return Token{}, p.errorf(p.cur.Pos, "expected %s, got %s (%q)", k, p.cur.Kind, p.cur.Value)
	}
	t := p.cur
	if err := p.advance(); err != nil {
		return Token{}, err
	}
	return t, nil
}

func (p *parser) accept(k TokenKind) (Token, bool, error) {
	if p.cur.Kind != k {
		return Token{}, false, nil
	}
	t := p.cur
	if err := p.advance(); err != nil {
		return Token{}, false, err
	}
	return t, true, nil
}

func (p *parser) parseFile() (*File, error) {
	f := &File{}
	// pending accumulates @-prefixed annotations encountered before the
	// next declaration so a dangling @anno (EOF or before an extern
	// p4lite can't decorate) errors instead of silently dropping.
	var pending []Annotation
	for p.cur.Kind != TokEOF {
		switch p.cur.Kind {
		case TokAt:
			ann, err := p.parseAnnotation()
			if err != nil {
				return nil, err
			}
			pending = append(pending, *ann)
		case TokHeader:
			h, err := p.parseHeader()
			if err != nil {
				return nil, err
			}
			h.Annotations = pending
			pending = nil
			f.Headers = append(f.Headers, h)
		case TokEnum:
			e, err := p.parseEnum(pending)
			if err != nil {
				return nil, err
			}
			f.Enums = append(f.Enums, e)
		case TokConst:
			c, err := p.parseConst()
			if err != nil {
				return nil, err
			}
			c.Annotations = pending
			pending = nil
			f.Consts = append(f.Consts, c)
		case TokExtern:
			if len(pending) > 0 {
				return nil, p.errorf(pending[0].Pos, "annotations are not supported on extern declarations (p4lite treats extern bodies as opaque)")
			}
			ex, err := p.parseExtern()
			if err != nil {
				return nil, err
			}
			f.Externs = append(f.Externs, ex)
		case TokParser:
			par, err := p.parseParser()
			if err != nil {
				return nil, err
			}
			par.Annotations = pending
			pending = nil
			f.Parsers = append(f.Parsers, par)
		default:
			return nil, p.errorf(p.cur.Pos, "expected 'header', 'enum', 'const', 'extern', 'parser', or '@annotation' at top level, got %s (%q)", p.cur.Kind, p.cur.Value)
		}
	}
	if len(pending) > 0 {
		return nil, p.errorf(pending[0].Pos, "annotation @%s has no following declaration to attach to", pending[0].Name)
	}
	if err := p.resolveConstMatches(f); err != nil {
		return nil, err
	}
	return f, nil
}

// resolveConstMatches folds named-const select-match arms into their
// integer value once the whole file is parsed. A select arm written
// as `SRV6_ROUTING_TYPE: state;` parses to a Match with ConstName set
// but Value unknown (the const decl may appear after the parser
// block). This pass, run from parseFile after all declarations are
// in hand, looks each name up in File.Consts and stamps the const's
// Int into Match.Value — making the named arm byte-for-byte identical
// to the literal it stands for. ConstName is left in place purely for
// diagnostics; no downstream consumer reads it.
//
// Errors, all positioned at the offending arm:
//   - unknown const name;
//   - a bool const used in an integer match slot;
//   - a bool const used in a bool slot (a `<counter>.is_zero()` key):
//     named bool consts are not supported there, use the literals
//     true/false;
//   - an int const or an `<Enum>.<MEMBER>` used in a bool slot (a
//     `<counter>.is_zero()` key, whose arms must be the literals
//     true/false).
//
// The bool-slot direction needs the key alignment, so the walk
// pairs each Case value with its Select key by index.
func (p *parser) resolveConstMatches(f *File) error {
	byName := make(map[string]*Const, len(f.Consts))
	for _, c := range f.Consts {
		byName[c.Name] = c
	}
	for _, par := range f.Parsers {
		for _, st := range par.States {
			tr := st.Transition
			if tr == nil || tr.Kind != TransSelect || tr.Select == nil {
				continue
			}
			sel := tr.Select
			for ci := range sel.Cases {
				c := &sel.Cases[ci]
				if err := p.resolveCaseMatches(c, sel, byName); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// resolveOneMatch handles a single Match slot. Literals, wildcards and
// bool literals pass through untouched; only a ConstName arm is
// resolved. An enum arm already has its value and only the bool-slot
// check applies (its width is checked against the key by the vocab
// loader, which knows the key's width). boolSlot is true when the
// aligned select key is a `<counter>.is_zero()` peek, whose arms must
// be boolean.
func (p *parser) resolveOneMatch(m *Match, boolSlot bool, byName map[string]*Const) error {
	if m.Enum != nil {
		if boolSlot {
			return p.errorf(m.Pos, "select match references enum member %s.%s for a `<counter>.is_zero()` key, which only matches the literals true/false", m.Enum.Name, m.EnumMember)
		}
		return nil
	}
	if m.ConstName == "" {
		// A bool literal landing in an integer slot, or an integer
		// literal in a bool slot, is checked by the vocab loader
		// (checkMatchFits); this pass only owns const folding.
		return nil
	}
	c, ok := byName[m.ConstName]
	if !ok {
		return p.errorf(m.Pos, "select match references unknown const %q (no such const declared in this file)", m.ConstName)
	}
	if c.IsTuple {
		return p.errorf(m.Pos, "select match slot references tuple const %q where a scalar value is required", m.ConstName)
	}
	if c.IsBool {
		if c.Expr != nil {
			return p.errorf(m.Pos, "select match references boolean expression const %q where an integer match value is required", m.ConstName)
		}
		if boolSlot {
			return p.errorf(m.Pos, "select match references bool const %q for a `<counter>.is_zero()` key; named bool consts are not supported here, use the literals true/false", m.ConstName)
		}
		return p.errorf(m.Pos, "select match references bool const %q where an integer match value is required (use a bit<N> const)", m.ConstName)
	}
	if boolSlot {
		return p.errorf(m.Pos, "select match references integer const %q for a `<counter>.is_zero()` key, which only matches the literals true/false", m.ConstName)
	}
	m.Value = c.Int
	return nil
}

// parseAnnotation parses one structured `@name[k=v, ...]` decorator.
// Cursor sits on the `@` token on entry. Only the structured form is
// accepted; positional `@name(...)` is rejected so heterogeneous
// parameter sets can't be silently reordered. Empty `@name[]` is
// accepted (lets callers omit args while still declaring the
// annotation name for future extension).
func (p *parser) parseAnnotation() (*Annotation, error) {
	startPos := p.cur.Pos
	if _, err := p.expect(TokAt); err != nil {
		return nil, err
	}
	nameTok, err := p.expect(TokIdent)
	if err != nil {
		return nil, err
	}
	switch p.cur.Kind {
	case TokLBracket:
		// structured form, fall through
	case TokLParen:
		return nil, p.errorf(p.cur.Pos, "positional annotation form @%s(...) is not supported in p4lite; use the structured form @%s[k=v, ...]", nameTok.Value, nameTok.Value)
	default:
		return nil, p.errorf(p.cur.Pos, "expected '[' to start structured annotation arg list for @%s, got %s", nameTok.Value, p.cur.Kind)
	}
	if _, err := p.expect(TokLBracket); err != nil {
		return nil, err
	}
	kvs, err := p.parseAnnotationKVs(nameTok.Value)
	if err != nil {
		return nil, err
	}
	if _, err := p.expect(TokRBracket); err != nil {
		return nil, err
	}
	return &Annotation{Name: nameTok.Value, KVs: kvs, Pos: startPos}, nil
}

// parseAnnotationKVs consumes zero or more comma-separated `k=v` pairs inside
// a structured annotation's `[...]` without permitting a trailing comma.
func (p *parser) parseAnnotationKVs(name string) (map[string]AnnotationValue, error) {
	if p.cur.Kind == TokRBracket {
		return nil, nil
	}
	kvs := make(map[string]AnnotationValue)
	for {
		keyTok, err := p.expect(TokIdent)
		if err != nil {
			return nil, err
		}
		if _, err := p.expect(TokEquals); err != nil {
			return nil, err
		}
		val, err := p.parseAnnotationValue()
		if err != nil {
			return nil, err
		}
		if _, exists := kvs[keyTok.Value]; exists {
			return nil, p.errorf(keyTok.Pos, "duplicate annotation key %q in @%s", keyTok.Value, name)
		}
		kvs[keyTok.Value] = val
		if _, ok, err := p.accept(TokComma); err != nil {
			return nil, err
		} else if !ok {
			return kvs, nil
		}
	}
}

// parseAnnotationValue parses one RHS of a `k=v` pair: an integer
// literal, a bare identifier, or a dotted `proto.field` reference.
// P4-16 §7.4 also permits string literals and expression forms;
// p4lite defers those until a kunai annotation needs them.
func (p *parser) parseAnnotationValue() (AnnotationValue, error) {
	pos := p.cur.Pos
	switch p.cur.Kind {
	case TokInt:
		tok := p.cur
		if err := p.advance(); err != nil {
			return AnnotationValue{}, err
		}
		return AnnotationValue{Kind: AnnotationInt, Int: tok.Int, Pos: pos}, nil
	case TokIdent:
		name := p.cur.Value
		if err := p.advance(); err != nil {
			return AnnotationValue{}, err
		}
		if p.cur.Kind == TokDot {
			if err := p.advance(); err != nil {
				return AnnotationValue{}, err
			}
			fldTok, err := p.expect(TokIdent)
			if err != nil {
				return AnnotationValue{}, err
			}
			return AnnotationValue{Kind: AnnotationFieldRef, Proto: name, Field: fldTok.Value, Pos: pos}, nil
		}
		return AnnotationValue{Kind: AnnotationIdent, Ident: name, Pos: pos}, nil
	default:
		return AnnotationValue{}, p.errorf(pos, "expected int literal, identifier, or 'proto.field' as annotation value, got %s", p.cur.Kind)
	}
}

// parseExtern records `extern <Name> { ... }` and skips the body
// through balanced braces. The body is opaque to p4lite — vocab files
// declare it so p4c-check can resolve names like `ParserCounter`, but
// the loader only consumes the type name.
func (p *parser) parseExtern() (*Extern, error) {
	startPos := p.cur.Pos
	if _, err := p.expect(TokExtern); err != nil {
		return nil, err
	}
	// Accept either an ident or the reserved ParserCounter keyword.
	var name string
	switch p.cur.Kind {
	case TokIdent, TokParserCounter:
		name = p.cur.Value
		if err := p.advance(); err != nil {
			return nil, err
		}
	default:
		return nil, p.errorf(p.cur.Pos, "expected extern type name, got %s", p.cur.Kind)
	}
	if err := p.declare("extern", name, startPos); err != nil {
		return nil, err
	}
	if _, err := p.expect(TokLBrace); err != nil {
		return nil, err
	}
	depth := 1
	for depth > 0 {
		switch p.cur.Kind {
		case TokEOF:
			return nil, p.errorf(startPos, "unterminated extern body")
		case TokLBrace:
			depth++
		case TokRBrace:
			depth--
		}
		if err := p.advance(); err != nil {
			return nil, err
		}
	}
	return &Extern{Name: name, Pos: startPos}, nil
}

func (p *parser) parseHeader() (*Header, error) {
	startPos := p.cur.Pos
	if _, err := p.expect(TokHeader); err != nil {
		return nil, err
	}
	name, err := p.expect(TokIdent)
	if err != nil {
		return nil, err
	}
	if err := p.declare("header", name.Value, startPos); err != nil {
		return nil, err
	}
	if _, err := p.expect(TokLBrace); err != nil {
		return nil, err
	}
	h := &Header{Name: name.Value, Pos: startPos}
	for p.cur.Kind != TokRBrace && p.cur.Kind != TokEOF {
		f, err := p.parseField()
		if err != nil {
			return nil, err
		}
		h.Fields = append(h.Fields, f)
	}
	if _, err := p.expect(TokRBrace); err != nil {
		return nil, err
	}
	return h, nil
}

// parseEnum parses `enum bit<N> <Name> { <IDENT> = <INT>, ... }` (a
// trailing comma is allowed) and registers it for the fields and select
// matches below it. pending holds the annotations written above the
// declaration; an enum takes none.
func (p *parser) parseEnum(pending []Annotation) (*Enum, error) {
	if len(pending) > 0 {
		return nil, p.errorf(pending[0].Pos, "annotations are not supported on enum declarations")
	}
	startPos := p.cur.Pos
	if _, err := p.expect(TokEnum); err != nil {
		return nil, err
	}
	if p.cur.Kind != TokBit {
		return nil, p.errorf(p.cur.Pos, "only a serializable `enum bit<N> <Name> { A = 1, ... }` is supported: bit<N> is the only underlying type p4lite accepts (not int<N>), and an enum without an underlying type has no wire value; got %s (%q)", p.cur.Kind, p.cur.Value)
	}
	if err := p.advance(); err != nil {
		return nil, err
	}
	if _, err := p.expect(TokLAngle); err != nil {
		return nil, err
	}
	width, err := p.expect(TokInt)
	if err != nil {
		return nil, err
	}
	// Members carry a uint64 value, so the width cap is 64, as for consts.
	if width.Int < 1 || width.Int > 64 {
		return nil, p.errorf(width.Pos, "enum bit width %d out of range [1,64]", width.Int)
	}
	if _, err := p.expect(TokRAngle); err != nil {
		return nil, err
	}
	name, err := p.expect(TokIdent)
	if err != nil {
		return nil, err
	}
	if err := p.declare("enum", name.Value, name.Pos); err != nil {
		return nil, err
	}
	if _, err := p.expect(TokLBrace); err != nil {
		return nil, err
	}
	e := &Enum{Name: name.Value, Bits: int(width.Int), Pos: startPos}
	for p.cur.Kind != TokRBrace {
		m, err := p.parseEnumMember(e)
		if err != nil {
			return nil, err
		}
		e.Members = append(e.Members, m)
		if _, ok, err := p.accept(TokComma); err != nil {
			return nil, err
		} else if !ok {
			break
		}
	}
	if _, err := p.expect(TokRBrace); err != nil {
		return nil, err
	}
	if len(e.Members) == 0 {
		return nil, p.errorf(startPos, "enum %q has no members", e.Name)
	}
	p.enums[e.Name] = e
	return e, nil
}

// p4ReservedWords lists `_` and the P4-16 keywords that p4lite's lexer
// reads as plain identifiers (its own keywords are in `keywords`). p4c
// refuses them as an enum member name, except `list` and `type`, which
// its grammar admits as names; p4lite refuses those two as well.
var p4ReservedWords = map[string]bool{
	"_": true, "abstract": true, "break": true, "continue": true,
	"else": true, "error": true, "exit": true, "for": true,
	"header_union": true, "if": true, "in": true, "inout": true,
	"int": true, "list": true, "match_kind": true, "package": true,
	"return": true, "string": true, "struct": true, "switch": true,
	"this": true, "type": true, "typedef": true,
	"value_set": true, "varbit": true, "verify": true, "void": true,
}

// parseEnumMember parses one `<IDENT> = <INT>` entry of e, whose value
// must fit the enum's width and whose name must be new in e and neither
// a P4-16 keyword nor a keyword of p4lite.
func (p *parser) parseEnumMember(e *Enum) (EnumMember, error) {
	if _, kw := keywords[p.cur.Value]; kw || p4ReservedWords[p.cur.Value] {
		return EnumMember{}, p.errorf(p.cur.Pos, "%q cannot be an enum member name: it is a P4-16 keyword or a word p4lite reserves", p.cur.Value)
	}
	name, err := p.expect(TokIdent)
	if err != nil {
		return EnumMember{}, err
	}
	if _, dup := e.Member(name.Value); dup {
		return EnumMember{}, p.errorf(name.Pos, "enum %q declares member %q twice", e.Name, name.Value)
	}
	if _, err := p.expect(TokEquals); err != nil {
		return EnumMember{}, err
	}
	vt, err := p.expect(TokInt)
	if err != nil {
		return EnumMember{}, err
	}
	if e.Bits < 64 && vt.Int >= uint64(1)<<e.Bits {
		return EnumMember{}, p.errorf(vt.Pos, "value %d of %s.%s does not fit in bit<%d>", vt.Int, e.Name, name.Value, e.Bits)
	}
	return EnumMember{Name: name.Value, Value: vt.Int, Pos: name.Pos}, nil
}

func (p *parser) parseField() (Field, error) {
	startPos := p.cur.Pos
	if p.cur.Kind == TokIdent {
		// `<enum> <name>;`: the field takes the enum's width.
		e := p.enums[p.cur.Value]
		if e == nil {
			return Field{}, p.errorf(p.cur.Pos, "unknown field type %q (expected bit<N> or an enum bit<N> declared above)", p.cur.Value)
		}
		if err := p.advance(); err != nil {
			return Field{}, err
		}
		name, err := p.expect(TokIdent)
		if err != nil {
			return Field{}, err
		}
		if _, err := p.expect(TokSemi); err != nil {
			return Field{}, err
		}
		return Field{Name: name.Value, Bits: e.Bits, Enum: e, Pos: startPos}, nil
	}
	if _, err := p.expect(TokBit); err != nil {
		return Field{}, err
	}
	if _, err := p.expect(TokLAngle); err != nil {
		return Field{}, err
	}
	width, err := p.expect(TokInt)
	if err != nil {
		return Field{}, err
	}
	// Header fields may legitimately exceed 64 bits (IPv6 addresses are
	// 128, SRv6 segment entries 128, etc). Cap at a generous 2048 so
	// typos still fail fast.
	if width.Int < 1 || width.Int > 2048 {
		return Field{}, p.errorf(width.Pos, "bit width %d out of range [1,2048]", width.Int)
	}
	if _, err := p.expect(TokRAngle); err != nil {
		return Field{}, err
	}
	name, err := p.expect(TokIdent)
	if err != nil {
		return Field{}, err
	}
	if _, err := p.expect(TokSemi); err != nil {
		return Field{}, err
	}
	return Field{Name: name.Value, Bits: int(width.Int), Pos: startPos}, nil
}

func (p *parser) parseConst() (*Const, error) {
	startPos := p.cur.Pos
	if _, err := p.expect(TokConst); err != nil {
		return nil, err
	}
	c := &Const{Pos: startPos}
	if err := p.parseConstType(c); err != nil {
		return nil, err
	}
	name, err := p.expect(TokIdent)
	if err != nil {
		return nil, err
	}
	c.Name = name.Value
	if err := p.declare("const", c.Name, startPos); err != nil {
		return nil, err
	}
	if _, err := p.expect(TokEquals); err != nil {
		return nil, err
	}
	if err := p.parseConstValue(c); err != nil {
		return nil, err
	}
	if _, err := p.expect(TokSemi); err != nil {
		return nil, err
	}
	p.consts[c.Name] = c
	return c, nil
}

// parseConstType consumes the `bool`, `bit<N>`, or `tuple<...>` type of a
// const declaration and records it in c.
func (p *parser) parseConstType(c *Const) error {
	switch p.cur.Kind {
	case TokBool:
		c.IsBool = true
		return p.advance()
	case TokBit:
		bits, err := p.parseConstBitWidth()
		if err != nil {
			return err
		}
		c.Bits = bits
		return nil
	case TokTuple:
		return p.parseConstTupleType(c)
	default:
		return p.errorf(p.cur.Pos, "expected 'bool', 'bit<N>', or 'tuple<...>' in const, got %s", p.cur.Kind)
	}
}

func (p *parser) parseConstBitWidth() (int, error) {
	if err := p.advance(); err != nil {
		return 0, err
	}
	if _, err := p.expect(TokLAngle); err != nil {
		return 0, err
	}
	width, err := p.expect(TokInt)
	if err != nil {
		return 0, err
	}
	// Consts carry a uint64 value, so the width cap here is 64.
	if width.Int < 1 || width.Int > 64 {
		return 0, p.errorf(width.Pos, "const bit width %d out of range [1,64]", width.Int)
	}
	if _, err := p.expect(TokRAngle); err != nil {
		return 0, err
	}
	return int(width.Int), nil
}

// parseConstValue consumes the value of a const declaration according to
// the type already recorded in c.
func (p *parser) parseConstValue(c *Const) error {
	if c.IsTuple {
		return p.parseConstTupleValue(c)
	}
	if c.IsBool {
		return p.parseConstBoolValue(c)
	}
	vt, err := p.expect(TokInt)
	if err != nil {
		return err
	}
	if c.Bits < 64 {
		max := uint64(1) << c.Bits
		if vt.Int >= max {
			return p.errorf(vt.Pos, "value %d does not fit in bit<%d>", vt.Int, c.Bits)
		}
	}
	c.Int = vt.Int
	return nil
}

func (p *parser) parseParser() (*Parser, error) {
	startPos := p.cur.Pos
	if _, err := p.expect(TokParser); err != nil {
		return nil, err
	}
	name, err := p.expect(TokIdent)
	if err != nil {
		return nil, err
	}
	if _, err := p.expect(TokLParen); err != nil {
		return nil, err
	}
	if err := p.declare("parser", name.Value, startPos); err != nil {
		return nil, err
	}
	par := &Parser{Name: name.Value, Pos: startPos}
	if err := p.parseParserParams(par); err != nil {
		return nil, err
	}
	if _, err := p.expect(TokRParen); err != nil {
		return nil, err
	}
	if _, err := p.expect(TokLBrace); err != nil {
		return nil, err
	}
	for p.cur.Kind != TokRBrace && p.cur.Kind != TokEOF {
		if err := p.parseParserMember(par); err != nil {
			return nil, err
		}
	}
	if _, err := p.expect(TokRBrace); err != nil {
		return nil, err
	}
	return par, nil
}

// parseParserParams consumes the comma-separated parameter list of a
// parser block into par.Params and stops before the closing `)`.
func (p *parser) parseParserParams(par *Parser) error {
	if p.cur.Kind == TokRParen || p.cur.Kind == TokEOF {
		return nil
	}
	for {
		param, err := p.parseAnnotatedParam()
		if err != nil {
			return err
		}
		par.Params = append(par.Params, param)
		if _, ok, err := p.accept(TokComma); err != nil {
			return err
		} else if !ok {
			return nil
		}
	}
}

// parseAnnotatedParam consumes one parser parameter together with the
// annotations written in front of it.
func (p *parser) parseAnnotatedParam() (Param, error) {
	var paramAnnotations []Annotation
	for p.cur.Kind == TokAt {
		ann, err := p.parseAnnotation()
		if err != nil {
			return Param{}, err
		}
		paramAnnotations = append(paramAnnotations, *ann)
	}
	param, err := p.parseParam()
	if err != nil {
		return Param{}, err
	}
	param.Annotations = paramAnnotations
	return param, nil
}

// parseParserMember consumes one declaration of a parser body, a state
// or a ParserCounter instance, into par.
func (p *parser) parseParserMember(par *Parser) error {
	switch p.cur.Kind {
	case TokState:
		st, err := p.parseState()
		if err != nil {
			return err
		}
		par.States = append(par.States, st)
		return nil
	case TokParserCounter:
		ci, err := p.parseCounterInst()
		if err != nil {
			return err
		}
		for _, prev := range par.Counters {
			if prev.Name == ci.Name {
				return p.errorf(ci.Pos, "ParserCounter %q already declared at %s", ci.Name, prev.Pos)
			}
		}
		par.Counters = append(par.Counters, ci)
		return nil
	default:
		return p.errorf(p.cur.Pos, "expected 'state' or 'ParserCounter' in parser body, got %s (%q)", p.cur.Kind, p.cur.Value)
	}
}

// parseCounterInst handles `ParserCounter() <name>;` — a no-arg
// constructor call followed by the in-parser handle name. p4lite
// admits exactly the no-arg shape Tofino's TNA documents; richer
// constructors (used by the threshold-counter mode) are out of subset.
func (p *parser) parseCounterInst() (CounterInst, error) {
	startPos := p.cur.Pos
	if _, err := p.expect(TokParserCounter); err != nil {
		return CounterInst{}, err
	}
	if _, err := p.expect(TokLParen); err != nil {
		return CounterInst{}, err
	}
	if _, err := p.expect(TokRParen); err != nil {
		return CounterInst{}, err
	}
	name, err := p.expect(TokIdent)
	if err != nil {
		return CounterInst{}, err
	}
	if _, err := p.expect(TokSemi); err != nil {
		return CounterInst{}, err
	}
	return CounterInst{Name: name.Value, Pos: startPos}, nil
}

func (p *parser) parseParam() (Param, error) {
	startPos := p.cur.Pos
	switch p.cur.Kind {
	case TokPacketIn:
		if err := p.advance(); err != nil {
			return Param{}, err
		}
		name, err := p.expect(TokIdent)
		if err != nil {
			return Param{}, err
		}
		return Param{IsPacketIn: true, TypeName: "packet_in", VarName: name.Value, Pos: startPos}, nil
	case TokOut:
		if err := p.advance(); err != nil {
			return Param{}, err
		}
		typeTok, err := p.expect(TokIdent)
		if err != nil {
			return Param{}, err
		}
		param := Param{IsOut: true, TypeName: typeTok.Value, Pos: startPos}
		if _, ok, err := p.accept(TokLBracket); err != nil {
			return Param{}, err
		} else if ok {
			size, err := p.expect(TokInt)
			if err != nil {
				return Param{}, err
			}
			// Larger sizes wrap the 32-bit immediates codegen emits.
			if size.Int < 1 || size.Int > 65535 {
				return Param{}, p.errorf(size.Pos, "array size %d must be between 1 and 65535", size.Int)
			}
			param.IsArray = true
			param.ArraySize = int(size.Int)
			if _, err := p.expect(TokRBracket); err != nil {
				return Param{}, err
			}
		}
		name, err := p.expect(TokIdent)
		if err != nil {
			return Param{}, err
		}
		param.VarName = name.Value
		return param, nil
	default:
		return Param{}, p.errorf(p.cur.Pos, "expected 'packet_in' or 'out' in parser parameter, got %s", p.cur.Kind)
	}
}

func (p *parser) parseState() (*State, error) {
	startPos := p.cur.Pos
	if _, err := p.expect(TokState); err != nil {
		return nil, err
	}
	name, err := p.expect(TokIdent)
	if err != nil {
		return nil, err
	}
	if _, err := p.expect(TokLBrace); err != nil {
		return nil, err
	}
	st := &State{Name: name.Value, Pos: startPos}
	for p.cur.Kind != TokRBrace && p.cur.Kind != TokTransition && p.cur.Kind != TokEOF {
		stmt, err := p.parseStmt()
		if err != nil {
			return nil, err
		}
		st.Stmts = append(st.Stmts, stmt)
	}
	if p.cur.Kind != TokTransition {
		return nil, p.errorf(p.cur.Pos, "state %q missing 'transition'", name.Value)
	}
	tr, err := p.parseTransition()
	if err != nil {
		return nil, err
	}
	st.Transition = tr
	if _, err := p.expect(TokRBrace); err != nil {
		return nil, err
	}
	return st, nil
}

// supportedMethods maps the method-keyword token to the per-method
// parser. Adding a new method means adding one entry here; the
// dispatch error in parseStmt picks up the new name automatically.
var supportedMethods = map[TokenKind]func(p *parser, obj string, startPos Position) (Stmt, error){
	TokExtract: (*parser).parseExtractCall,
	TokAdvance: (*parser).parseAdvanceCall,
}

// counterMethods maps a ParserCounter method's source name (TNA
// nomenclature: `set`, `decrement`) to its statement parser. These
// names are plain identifiers in P4-16 (the TNA spec doesn't reserve
// them), so dispatch happens after the keyword-based table misses.
var counterMethods = map[string]func(p *parser, counter string, startPos Position) (Stmt, error){
	"set":       (*parser).parseCounterSetCall,
	"decrement": (*parser).parseCounterDecrementCall,
}

// parseStmt dispatches on the method name in `obj.method(...)` to
// the per-method parser via supportedMethods.
func (p *parser) parseStmt() (Stmt, error) {
	startPos := p.cur.Pos
	obj, err := p.expect(TokIdent)
	if err != nil {
		return nil, err
	}
	if _, err := p.expect(TokDot); err != nil {
		return nil, err
	}
	if handler, ok := supportedMethods[p.cur.Kind]; ok {
		if err := p.advance(); err != nil {
			return nil, err
		}
		return handler(p, obj.Value, startPos)
	}
	if p.cur.Kind == TokIdent {
		if handler, ok := counterMethods[p.cur.Value]; ok {
			if err := p.advance(); err != nil {
				return nil, err
			}
			return handler(p, obj.Value, startPos)
		}
	}
	names := make([]string, 0, len(supportedMethods)+len(counterMethods))
	for k := range supportedMethods {
		names = append(names, k.String())
	}
	for n := range counterMethods {
		names = append(names, "'"+n+"'")
	}
	sort.Strings(names)
	return nil, p.errorf(p.cur.Pos, "unsupported method %s (%q) on %q (recognised: %s)", p.cur.Kind, p.cur.Value, obj.Value, strings.Join(names, ", "))
}

// parseExtractCall handles `obj.extract(target)` or
// `obj.extract(target.next)`. Cursor sits past the `extract` token.
func (p *parser) parseExtractCall(obj string, startPos Position) (Stmt, error) {
	if _, err := p.expect(TokLParen); err != nil {
		return nil, err
	}
	targ, err := p.expect(TokIdent)
	if err != nil {
		return nil, err
	}
	es := &ExtractStmt{Object: obj, Target: targ.Value, Pos: startPos}
	if _, ok, err := p.accept(TokDot); err != nil {
		return nil, err
	} else if ok {
		nt, err := p.expect(TokIdent)
		if err != nil {
			return nil, err
		}
		if nt.Value != "next" {
			return nil, p.errorf(nt.Pos, "only '.next' accessor supported, got %q", nt.Value)
		}
		es.IsNext = true
	}
	if _, err := p.expect(TokRParen); err != nil {
		return nil, err
	}
	if _, err := p.expect(TokSemi); err != nil {
		return nil, err
	}
	return es, nil
}

// parseCounterSetCall handles `<counter>.set(((bit<N>)(hdr.<F> - K)) << S);`
// (subtract form) or `<counter>.set(((bit<N>)(hdr.<F> & MASK)) << S);`
// (mask form). Cursor sits past the `set` token. The arg shares
// AdvanceField's cast-and-shift template so the byte expression flowing
// into the counter slot is the same one trailer-skip already lowers.
// The mask form lets the counter carry a statically-bounded byte count
// (e.g. SRH's `(hdr_ext_len & 0x0F) * 8`) so the bulk-advance fallback
// the counter-driven walk degrades to stays verifier-bounded. The
// shared core consumes both the closing `)` and the trailing `;`.
func (p *parser) parseCounterSetCall(counter string, startPos Position) (Stmt, error) {
	if _, err := p.expect(TokLParen); err != nil {
		return nil, err
	}
	// Two structurally distinct arg shapes share the `set(` opener:
	//   shifted form: `((bit<N>) ...) << S)`  — second token after the
	//                 leading `(` is another `(`.
	//   bare-cast   : `(bit<N>)(hdr.<F> + K))` — second token is `bit`.
	// The shifted form wraps the cast in an extra paren so the `<< S`
	// scopes the whole expression; the bare-cast add form drops both the
	// outer paren and the shift (scale=1). Consume the first `(` and
	// dispatch on what follows (single-token lookahead only).
	if _, err := p.expect(TokLParen); err != nil {
		return nil, err
	}
	if p.cur.Kind == TokBit {
		return p.parseCounterSetBareCast(counter, startPos)
	}
	adv, err := p.parseAdvanceCastedShiftInner(counter, counter+".set", startPos)
	if err != nil {
		return nil, err
	}
	if adv.Kind != AdvanceField {
		return nil, p.errorf(startPos, "%s.set requires the `((bit<N>)(hdr.<F> - K)) << S` or `((bit<N>)(hdr.<F> & MASK)) << S` template (lookahead form not supported here)", counter)
	}
	return &CounterCallStmt{
		Counter:   counter,
		Op:        CounterSet,
		BitWidth:  adv.BitWidth,
		Target:    adv.Target,
		FieldName: adv.FieldName,
		BaseWords: adv.BaseWords,
		Mask:      adv.Mask,
		ScaleLog2: adv.ScaleLog2,
		Pos:       startPos,
	}, nil
}

// parseCounterSetBareCast parses the bare-cast add form
// `bit<N>)(hdr.<F> + K))` (the two leading `(` and the `bit` token's
// position were already established by parseCounterSetCall, with the
// cursor sitting on `bit`). This is the scale=1, shift-free counter
// seed used by element-driven aux-stack walks: the count trips once
// per pushed entry, so the seed is a small element count
// (`last_entry + 1`) rather than a byte length. The `+ K` addend is
// optional; `(bit<N>)(hdr.<F>)` parses with Addend=0.
//
// Grammar after the consumed `((`:
//
//	bit < N > ) ( hdr . F [ + K ] ) )
//
// The trailing two `)` close the cast group and the `set(` opener.
func (p *parser) parseCounterSetBareCast(counter string, startPos Position) (Stmt, error) {
	expectShape := func(k TokenKind) (Token, error) {
		if p.cur.Kind != k {
			return Token{}, p.errorf(p.cur.Pos, "%s.set bare-cast form must be `(bit<N>)(hdr.<F> + K)` (got %s)", counter, p.cur.Kind)
		}
		t := p.cur
		if err := p.advance(); err != nil {
			return Token{}, err
		}
		return t, nil
	}
	// `bit<N>)` — the cast prefix (outer `(` already consumed).
	if _, err := expectShape(TokBit); err != nil {
		return nil, err
	}
	if _, err := expectShape(TokLAngle); err != nil {
		return nil, err
	}
	nTok, err := expectShape(TokInt)
	if err != nil {
		return nil, err
	}
	for _, k := range []TokenKind{TokRAngle, TokRParen} {
		if _, err := expectShape(k); err != nil {
			return nil, err
		}
	}
	// `(hdr.<F>` — the field operand group opener.
	if _, err := expectShape(TokLParen); err != nil {
		return nil, err
	}
	hdrTok, err := expectShape(TokIdent)
	if err != nil {
		return nil, err
	}
	if _, err := expectShape(TokDot); err != nil {
		return nil, err
	}
	fldTok, err := expectShape(TokIdent)
	if err != nil {
		return nil, err
	}
	// Optional `+ K`.
	addend := 0
	if p.cur.Kind == TokPlus {
		if _, err := expectShape(TokPlus); err != nil {
			return nil, err
		}
		kTok, err := expectShape(TokInt)
		if err != nil {
			return nil, err
		}
		if kTok.Int > uint64(maxInt32) {
			return nil, p.errorf(kTok.Pos, "%s.set addend K=%d exceeds the int32 range", counter, kTok.Int)
		}
		addend = int(kTok.Int)
	}
	// Closing `)` of the operand group, then `)` of `set(`.
	for _, k := range []TokenKind{TokRParen, TokRParen} {
		if _, err := expectShape(k); err != nil {
			return nil, err
		}
	}
	if _, err := p.expect(TokSemi); err != nil {
		return nil, err
	}
	return &CounterCallStmt{
		Counter:   counter,
		Op:        CounterSet,
		BitWidth:  int(nTok.Int),
		Target:    hdrTok.Value,
		FieldName: fldTok.Value,
		ScaleLog2: 0, // scale=1: element count, no byte shift
		Addend:    addend,
		Pos:       startPos,
	}, nil
}

// parseCounterDecrementCall handles three pc.decrement templates:
//   - literal: pc.decrement(<INT>)
//   - field-expr: pc.decrement(<aux>.<field>)
//   - lookahead: pc.decrement(((bit<N>)pkt.lookahead<bit<M>>()[lo:hi]))
//
// The lookahead form is the dispatched-but-not-extracted shape used
// by variable-size IPv4 options whose length byte sits in the
// pre-dispatch lookahead window — RR's
// pc.decrement(((bit<8>)pkt.lookahead<bit<16>>()[7:0])) drains the
// counter by the option's total size while pkt.advance with the same
// lookahead operand consumes the bytes. Cursor sits past the
// `decrement` token.
func (p *parser) parseCounterDecrementCall(counter string, startPos Position) (Stmt, error) {
	if _, err := p.expect(TokLParen); err != nil {
		return nil, err
	}
	switch p.cur.Kind {
	case TokLParen:
		return p.parseCounterDecrementLookahead(counter, startPos)
	case TokInt:
		iTok, err := p.expect(TokInt)
		if err != nil {
			return nil, err
		}
		if _, err := p.expect(TokRParen); err != nil {
			return nil, err
		}
		if _, err := p.expect(TokSemi); err != nil {
			return nil, err
		}
		if iTok.Int == 0 {
			return nil, p.errorf(iTok.Pos, "%s.decrement(0) is a no-op (use a positive byte count)", counter)
		}
		if iTok.Int > uint64(maxInt32) {
			return nil, p.errorf(iTok.Pos, "%s.decrement(%d) exceeds the int32 range", counter, iTok.Int)
		}
		return &CounterCallStmt{
			Counter:      counter,
			Op:           CounterDecrement,
			LiteralBytes: int(iTok.Int),
			Pos:          startPos,
		}, nil
	case TokIdent:
		targetTok, err := p.expect(TokIdent)
		if err != nil {
			return nil, err
		}
		if _, err := p.expect(TokDot); err != nil {
			return nil, err
		}
		fieldTok, err := p.expect(TokIdent)
		if err != nil {
			return nil, err
		}
		if _, err := p.expect(TokRParen); err != nil {
			return nil, err
		}
		if _, err := p.expect(TokSemi); err != nil {
			return nil, err
		}
		return &CounterCallStmt{
			Counter:            counter,
			Op:                 CounterDecrement,
			DecrementTarget:    targetTok.Value,
			DecrementFieldName: fieldTok.Value,
			Pos:                startPos,
		}, nil
	}
	return nil, p.errorf(p.cur.Pos, "%s.decrement(...) expects an integer literal, `<aux>.<field>`, or `((bit<N>)pkt.lookahead<bit<M>>()[hi:lo])`", counter)
}

// parseCounterDecrementLookahead parses
// `((bit<N>)pkt.lookahead<bit<M>>()[hi:lo]));` after the opening `(`
// of `<counter>.decrement(`. Cursor sits on the inner opening `(`
// (the cast prefix). Mirrors parseAdvanceLookaheadOperand but does
// not require a trailing `<< S` shift — counter values are bytes,
// not bit counts. The slice [hi:lo] selects exactly one byte inside
// the lookahead window.
func (p *parser) parseCounterDecrementLookahead(counter string, startPos Position) (Stmt, error) {
	mismatch := func(pos Position) error {
		return p.errorf(pos, "%s.decrement(((bit<N>)pkt.lookahead<bit<M>>()[hi:lo])) is the only nested form supported; got an unexpected token", counter)
	}
	expectShape := func(k TokenKind) (Token, error) {
		if p.cur.Kind != k {
			return Token{}, mismatch(p.cur.Pos)
		}
		t := p.cur
		if err := p.advance(); err != nil {
			return Token{}, err
		}
		return t, nil
	}
	// Cast prefix `((bit<N>)`. The outer `(` of `decrement((bit<N>)...)`
	// was consumed by the caller; we open the second `(` here.
	for _, k := range []TokenKind{TokLParen, TokBit, TokLAngle} {
		if _, err := expectShape(k); err != nil {
			return nil, err
		}
	}
	nTok, err := expectShape(TokInt)
	if err != nil {
		return nil, err
	}
	for _, k := range []TokenKind{TokRAngle, TokRParen} {
		if _, err := expectShape(k); err != nil {
			return nil, err
		}
	}
	pktTok, err := expectShape(TokIdent)
	if err != nil {
		return nil, err
	}
	if pktTok.Value != "pkt" {
		return nil, p.errorf(pktTok.Pos, "expected `pkt.lookahead<...>()` inside the cast, got `%s.<...>`", pktTok.Value)
	}
	if _, err := expectShape(TokDot); err != nil {
		return nil, err
	}
	if _, err := expectShape(TokLookahead); err != nil {
		return nil, err
	}
	mBits, err := p.parseLookaheadType()
	if err != nil {
		return nil, err
	}
	if _, err := expectShape(TokLBracket); err != nil {
		return nil, err
	}
	hiTok, err := expectShape(TokInt)
	if err != nil {
		return nil, err
	}
	if _, err := expectShape(TokColon); err != nil {
		return nil, err
	}
	loTok, err := expectShape(TokInt)
	if err != nil {
		return nil, err
	}
	if _, err := expectShape(TokRBracket); err != nil {
		return nil, err
	}
	// Closing `)` of `decrement(...)`.
	if _, err := p.expect(TokRParen); err != nil {
		return nil, err
	}
	if _, err := p.expect(TokSemi); err != nil {
		return nil, err
	}
	if loTok.Int > hiTok.Int {
		return nil, p.errorf(loTok.Pos, "slice lo=%d must be ≤ hi=%d (use [hi:lo] convention)", loTok.Int, hiTok.Int)
	}
	if hiTok.Int >= uint64(mBits) {
		return nil, p.errorf(hiTok.Pos, "slice hi=%d must be smaller than the lookahead width M=%d", hiTok.Int, mBits)
	}
	return &CounterCallStmt{
		Counter:                counter,
		Op:                     CounterDecrement,
		Pos:                    startPos,
		DecrementBitWidth:      int(nTok.Int),
		DecrementLookaheadBits: mBits,
		DecrementSliceLo:       int(loTok.Int),
		DecrementSliceHi:       int(hiTok.Int),
	}, nil
}

// parseAdvanceCall handles all three pkt.advance templates:
//   - field shift:  pkt.advance(((bit<N>)(hdr.<F> - K)) << S)
//   - lookahead:    pkt.advance(((bit<N>)pkt.lookahead<bit<M>>()[lo:hi]) << S)
//   - literal:      pkt.advance(<INT>)
//
// Cursor sits past the `advance` token. Anything that doesn't match
// one of these shapes gets a loud, source-located error pointing at
// the supported forms.
func (p *parser) parseAdvanceCall(obj string, startPos Position) (Stmt, error) {
	if _, err := p.expect(TokLParen); err != nil {
		return nil, err
	}
	// Template C dispatch: literal advance is the only form whose
	// arg starts with an integer rather than a paren.
	if p.cur.Kind == TokInt {
		return p.parseAdvanceLiteral(obj, startPos)
	}
	return p.parseAdvanceCastedShift(obj, startPos)
}

// parseAdvanceLiteral parses `<INT>);` — the tail of `pkt.advance(<INT>)`.
// Cursor sits at the int token.
func (p *parser) parseAdvanceLiteral(obj string, startPos Position) (Stmt, error) {
	iTok := p.cur
	if err := p.advance(); err != nil {
		return nil, err
	}
	if _, err := p.expect(TokRParen); err != nil {
		return nil, err
	}
	if _, err := p.expect(TokSemi); err != nil {
		return nil, err
	}
	if iTok.Int > uint64(maxInt32) {
		return nil, p.errorf(iTok.Pos, "literal advance %d exceeds the int32 range", iTok.Int)
	}
	return &AdvanceStmt{
		Object:      obj,
		Kind:        AdvanceLiteral,
		LiteralBits: int(iTok.Int),
		Pos:         startPos,
	}, nil
}

// parseAdvanceCastedShift parses the templates that share the
// `((bit<N>) ...) << S` shape — AdvanceField and AdvanceLookahead.
// Cursor sits one token past the `pkt.advance(` opener (so on the
// first inner `(`). It eats the first `(` and delegates to the
// inner parser, which is shared with `<counter>.set`'s shifted form
// (whose caller has already consumed that first `(`).
func (p *parser) parseAdvanceCastedShift(obj string, startPos Position) (*AdvanceStmt, error) {
	if _, err := p.expect(TokLParen); err != nil {
		return nil, err
	}
	return p.parseAdvanceCastedShiftInner(obj, "pkt.advance", startPos)
}

// parseAdvanceCastedShiftInner parses `(bit<N>) ...) << S` — the
// shifted cast template with the leading `(` already consumed by the
// caller (parseAdvanceCastedShift for pkt.advance, parseCounterSetCall
// for the counter.set shifted form). construct names the surface form
// for diagnostics ("pkt.advance" or "<counter>.set") so a malformed arg
// is reported against the construct the author actually wrote.
func (p *parser) parseAdvanceCastedShiftInner(obj, construct string, startPos Position) (*AdvanceStmt, error) {
	mismatch := func(pos Position) error {
		if construct == "pkt.advance" {
			return p.errorf(pos, "pkt.advance must use one of `pkt.advance(((bit<N>)(hdr.<F> - K)) << S)` / `pkt.advance(((bit<N>)pkt.lookahead<bit<M>>()[lo:hi]) << S)` / `pkt.advance(<INT>)`")
		}
		return p.errorf(pos, "%s must use the casted-shift form `%s(((bit<N>)(hdr.<F> - K)) << S)` or `%s(((bit<N>)(hdr.<F> & MASK)) << S)`", construct, construct, construct)
	}
	expectShape := func(k TokenKind) (Token, error) {
		if p.cur.Kind != k {
			return Token{}, mismatch(p.cur.Pos)
		}
		t := p.cur
		if err := p.advance(); err != nil {
			return Token{}, err
		}
		return t, nil
	}
	// Remaining prefix `(bit<N>)` (the outer `(` is already consumed).
	for _, k := range []TokenKind{TokLParen, TokBit, TokLAngle} {
		if _, err := expectShape(k); err != nil {
			return nil, err
		}
	}
	nTok, err := expectShape(TokInt)
	if err != nil {
		return nil, err
	}
	for _, k := range []TokenKind{TokRAngle, TokRParen} {
		if _, err := expectShape(k); err != nil {
			return nil, err
		}
	}
	// Branch on the cast operand: `(` opens an arith group (template A);
	// `pkt` starts a lookahead expression (template B).
	var adv *AdvanceStmt
	switch {
	case p.cur.Kind == TokLParen:
		adv, err = p.parseAdvanceFieldOperand(obj, startPos, nTok, expectShape)
	case p.cur.Kind == TokIdent && p.cur.Value == "pkt":
		adv, err = p.parseAdvanceLookaheadOperand(obj, startPos, nTok, expectShape)
	default:
		return nil, mismatch(p.cur.Pos)
	}
	if err != nil {
		return nil, err
	}
	// Common tail: `) << S );`.
	for _, k := range []TokenKind{TokRParen, TokLShift} {
		if _, err := expectShape(k); err != nil {
			return nil, err
		}
	}
	sTok, err := expectShape(TokInt)
	if err != nil {
		return nil, err
	}
	if _, err := expectShape(TokRParen); err != nil {
		return nil, err
	}
	if _, err := p.expect(TokSemi); err != nil {
		return nil, err
	}
	// ScaleLog2 ≥ N would shift past the cast width (P4-16 §8.7 makes
	// this implementation-defined).
	if sTok.Int >= uint64(nTok.Int) {
		return nil, p.errorf(sTok.Pos, "shift S=%d must be smaller than the cast width N=%d", sTok.Int, nTok.Int)
	}
	// A step over 512 bytes (S=12) leaves the window a filter reads, and
	// a larger S overflows the 32-bit immediates codegen emits.
	if sTok.Int > 12 {
		return nil, p.errorf(sTok.Pos, "shift S=%d is larger than 12 (a step of 512 bytes)", sTok.Int)
	}
	adv.ScaleLog2 = int(sTok.Int)
	return adv, nil
}

// parseAdvanceFieldOperand parses `(hdr.<F> - K)` (subtract form) or
// `(hdr.<F> & MASK)` (mask form) after the `((bit<N>)` prefix. Cursor
// sits on the opening `(`. Subtract form is used by primary-header
// variable trailers (IPv4 IHL, TCP data_offset); mask form is used by
// extension-header variable trailers (IPv6 hdr_ext_len, SRH hdr_ext_len).
func (p *parser) parseAdvanceFieldOperand(obj string, startPos Position, nTok Token, expectShape func(TokenKind) (Token, error)) (*AdvanceStmt, error) {
	if _, err := expectShape(TokLParen); err != nil {
		return nil, err
	}
	hdrTok, err := expectShape(TokIdent)
	if err != nil {
		return nil, err
	}
	if _, err := expectShape(TokDot); err != nil {
		return nil, err
	}
	fldTok, err := expectShape(TokIdent)
	if err != nil {
		return nil, err
	}
	// Branch on `-` (subtract form) vs `&` (mask form). Any other
	// token here is a parse error pointing at this position so the
	// diagnostic names exactly which operator was expected.
	opTok := p.cur
	var baseWords, mask int
	switch opTok.Kind {
	case TokMinus:
		if _, err := expectShape(TokMinus); err != nil {
			return nil, err
		}
		kTok, err := expectShape(TokInt)
		if err != nil {
			return nil, err
		}
		if kTok.Int > uint64(maxInt32) {
			return nil, p.errorf(kTok.Pos, "K=%d exceeds the int32 range", kTok.Int)
		}
		baseWords = int(kTok.Int)
	case TokAmp:
		if _, err := expectShape(TokAmp); err != nil {
			return nil, err
		}
		mTok, err := expectShape(TokInt)
		if err != nil {
			return nil, err
		}
		if mTok.Int == 0 {
			return nil, p.errorf(mTok.Pos, "mask MASK=0 makes the advance always zero — unintended")
		}
		if mTok.Int > uint64(maxInt32) {
			return nil, p.errorf(mTok.Pos, "MASK=0x%x exceeds the int32 range", mTok.Int)
		}
		mask = int(mTok.Int)
	default:
		return nil, p.errorf(opTok.Pos, "expected `-` (subtract form) or `&` (mask form) after `hdr.<field>` inside pkt.advance, got %s", opTok.Kind)
	}
	if _, err := expectShape(TokRParen); err != nil {
		return nil, err
	}
	return &AdvanceStmt{
		Object:    obj,
		Kind:      AdvanceField,
		BitWidth:  int(nTok.Int),
		Target:    hdrTok.Value,
		FieldName: fldTok.Value,
		BaseWords: baseWords,
		Mask:      mask,
		Pos:       startPos,
	}, nil
}

// parseAdvanceLookaheadOperand parses `pkt.lookahead<bit<M>>()[lo:hi]`
// after the `((bit<N>)` prefix. Cursor sits on the `pkt` ident.
func (p *parser) parseAdvanceLookaheadOperand(obj string, startPos Position, nTok Token, expectShape func(TokenKind) (Token, error)) (*AdvanceStmt, error) {
	pktTok, err := expectShape(TokIdent)
	if err != nil {
		return nil, err
	}
	if pktTok.Value != "pkt" {
		return nil, p.errorf(pktTok.Pos, "expected `pkt.lookahead<...>()` inside the cast, got `%s.<...>`", pktTok.Value)
	}
	if _, err := expectShape(TokDot); err != nil {
		return nil, err
	}
	if _, err := expectShape(TokLookahead); err != nil {
		return nil, err
	}
	mBits, err := p.parseLookaheadType()
	if err != nil {
		return nil, err
	}
	// `[lo:hi]` slice.
	if _, err := expectShape(TokLBracket); err != nil {
		return nil, err
	}
	hiTok, err := expectShape(TokInt)
	if err != nil {
		return nil, err
	}
	if _, err := expectShape(TokColon); err != nil {
		return nil, err
	}
	loTok, err := expectShape(TokInt)
	if err != nil {
		return nil, err
	}
	if _, err := expectShape(TokRBracket); err != nil {
		return nil, err
	}
	// Slice operands: P4-16 spec writes [hi:lo] (MSB:LSB, inclusive,
	// LSB-numbered). hi >= lo required; both must fit inside the
	// lookahead width.
	if loTok.Int > hiTok.Int {
		return nil, p.errorf(loTok.Pos, "slice lo=%d must be ≤ hi=%d (use [hi:lo] convention)", loTok.Int, hiTok.Int)
	}
	if hiTok.Int >= uint64(mBits) {
		return nil, p.errorf(hiTok.Pos, "slice hi=%d must be smaller than the lookahead width M=%d", hiTok.Int, mBits)
	}
	return &AdvanceStmt{
		Object:        obj,
		Kind:          AdvanceLookahead,
		BitWidth:      int(nTok.Int),
		LookaheadBits: mBits,
		SliceLo:       int(loTok.Int),
		SliceHi:       int(hiTok.Int),
		Pos:           startPos,
	}, nil
}

const maxInt32 = 1<<31 - 1

func (p *parser) parseTransition() (*Transition, error) {
	startPos := p.cur.Pos
	if _, err := p.expect(TokTransition); err != nil {
		return nil, err
	}
	t := &Transition{Pos: startPos}
	switch p.cur.Kind {
	case TokAccept:
		t.Kind = TransAccept
		if err := p.advance(); err != nil {
			return nil, err
		}
		if _, err := p.expect(TokSemi); err != nil {
			return nil, err
		}
	case TokReject:
		t.Kind = TransReject
		if err := p.advance(); err != nil {
			return nil, err
		}
		if _, err := p.expect(TokSemi); err != nil {
			return nil, err
		}
	case TokIdent:
		t.Kind = TransDirect
		t.Target = p.cur.Value
		if err := p.advance(); err != nil {
			return nil, err
		}
		if _, err := p.expect(TokSemi); err != nil {
			return nil, err
		}
	case TokSelect:
		sel, err := p.parseSelect()
		if err != nil {
			return nil, err
		}
		t.Kind = TransSelect
		t.Select = sel
	default:
		return nil, p.errorf(p.cur.Pos, "expected 'accept', 'reject', state name, or 'select' after 'transition', got %s", p.cur.Kind)
	}
	return t, nil
}

func (p *parser) parseSelect() (*Select, error) {
	startPos := p.cur.Pos
	if _, err := p.expect(TokSelect); err != nil {
		return nil, err
	}
	if _, err := p.expect(TokLParen); err != nil {
		return nil, err
	}
	keys, err := p.parseSelectKeys()
	if err != nil {
		return nil, err
	}
	sel := &Select{Pos: startPos, Keys: keys}
	if _, err := p.expect(TokRParen); err != nil {
		return nil, err
	}
	if _, err := p.expect(TokLBrace); err != nil {
		return nil, err
	}
	for p.cur.Kind != TokRBrace && p.cur.Kind != TokEOF {
		c, err := p.parseCase(len(sel.Keys))
		if err != nil {
			return nil, err
		}
		sel.Cases = append(sel.Cases, c)
	}
	if _, err := p.expect(TokRBrace); err != nil {
		return nil, err
	}
	return sel, nil
}

// parseSelectKeys consumes zero or more comma-separated select key expressions
// inside `select(...)` without permitting a trailing comma.
func (p *parser) parseSelectKeys() ([]SelectKey, error) {
	if p.cur.Kind == TokRParen || p.cur.Kind == TokEOF {
		return nil, nil
	}
	var keys []SelectKey
	for {
		key, err := p.parseSelectKey()
		if err != nil {
			return nil, err
		}
		keys = append(keys, key)
		if _, ok, err := p.accept(TokComma); err != nil {
			return nil, err
		} else if !ok {
			return keys, nil
		}
	}
}

// parseSelectKey accepts a dotted field path, a
// `pkt.lookahead<bit<N>>()` peek, or a `<counter>.is_zero()` test.
// The two method forms share an `<ident>.<method>` shape that
// collides with the dotted-path syntax until we see what's after
// the `.`, so each speculatively descends through tryDottedMethod
// and rewinds on miss.
func (p *parser) parseSelectKey() (SelectKey, error) {
	startPos := p.cur.Pos
	if p.cur.Kind == TokIdent && p.cur.Value == "pkt" {
		if _, ok, err := p.tryDottedMethod(TokLookahead, ""); err != nil {
			return SelectKey{}, err
		} else if ok {
			bits, err := p.parseLookaheadType()
			if err != nil {
				return SelectKey{}, err
			}
			return SelectKey{Kind: SelectKeyLookahead, Bits: bits, Pos: startPos}, nil
		}
	}
	if obj, ok, err := p.tryDottedMethod(TokIdent, "is_zero"); err != nil {
		return SelectKey{}, err
	} else if ok {
		if _, err := p.expect(TokLParen); err != nil {
			return SelectKey{}, err
		}
		if _, err := p.expect(TokRParen); err != nil {
			return SelectKey{}, err
		}
		return SelectKey{Kind: SelectKeyCounterIsZero, Counter: obj, Pos: startPos}, nil
	}
	path, err := p.parseDottedPath()
	if err != nil {
		return SelectKey{}, err
	}
	return SelectKey{Kind: SelectKeyField, Path: path, Pos: startPos}, nil
}

// tryDottedMethod speculatively consumes `<obj>.<method>` from the
// current cursor and reports whether it matched. methodKind picks
// the method's token kind; methodValue (when non-empty) additionally
// requires the method ident's text to match — used to disambiguate
// plain idents like "is_zero" without lexer-level reservation. On
// match the cursor sits past the method token and obj returns the
// receiver name. On miss the lexer rewinds so the cursor is exactly
// where it started, and the caller can try the next form.
func (p *parser) tryDottedMethod(methodKind TokenKind, methodValue string) (obj string, matched bool, err error) {
	if p.cur.Kind != TokIdent {
		return "", false, nil
	}
	snap := p.lex.Save()
	objTok := p.cur
	if err := p.advance(); err != nil {
		return "", false, err
	}
	if p.cur.Kind != TokDot {
		p.lex.Restore(snap)
		p.cur = objTok
		return "", false, nil
	}
	if err := p.advance(); err != nil {
		return "", false, err
	}
	methodMatches := p.cur.Kind == methodKind &&
		(methodValue == "" || p.cur.Value == methodValue)
	if !methodMatches {
		p.lex.Restore(snap)
		p.cur = objTok
		return "", false, nil
	}
	if err := p.advance(); err != nil {
		return "", false, err
	}
	return objTok.Value, true, nil
}

// parseLookaheadType consumes the `<bit<N>>()` tail of a
// `pkt.lookahead` expression and returns the N. Cursor sits past
// the `lookahead` keyword on entry.
func (p *parser) parseLookaheadType() (int, error) {
	if _, err := p.expect(TokLAngle); err != nil {
		return 0, err
	}
	if _, err := p.expect(TokBit); err != nil {
		return 0, err
	}
	if _, err := p.expect(TokLAngle); err != nil {
		return 0, err
	}
	nTok, err := p.expect(TokInt)
	if err != nil {
		return 0, err
	}
	if _, err := p.expect(TokRAngle); err != nil {
		return 0, err
	}
	if _, err := p.expect(TokRAngle); err != nil {
		return 0, err
	}
	if _, err := p.expect(TokLParen); err != nil {
		return 0, err
	}
	if _, err := p.expect(TokRParen); err != nil {
		return 0, err
	}
	// No lookahead reaches past the 512-byte window a filter reads, and
	// int() of a huge width wraps.
	if nTok.Int > maxLookaheadBits {
		return 0, p.errorf(nTok.Pos, "pkt.lookahead<bit<%d>>() is wider than %d bits", nTok.Int, maxLookaheadBits)
	}
	return int(nTok.Int), nil
}

// maxLookaheadBits is the 512-byte window a filter reads, in bits.
const maxLookaheadBits = 4096

func (p *parser) parseDottedPath() (string, error) {
	first, err := p.expect(TokIdent)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString(first.Value)
	for p.cur.Kind == TokDot {
		if err := p.advance(); err != nil {
			return "", err
		}
		seg, err := p.expect(TokIdent)
		if err != nil {
			return "", err
		}
		b.WriteByte('.')
		b.WriteString(seg.Value)
	}
	return b.String(), nil
}

func (p *parser) parseCase(keyCount int) (Case, error) {
	startPos := p.cur.Pos
	c := Case{Pos: startPos}
	switch p.cur.Kind {
	case TokDefault:
		c.IsDefault = true
		if err := p.advance(); err != nil {
			return Case{}, err
		}
	case TokLParen:
		values, err := p.parseCaseTuple()
		if err != nil {
			return Case{}, err
		}
		c.Values = values
		if len(c.Values) != keyCount {
			return Case{}, p.errorf(startPos, "select case has %d values, expected %d", len(c.Values), keyCount)
		}
	case TokInt, TokIdent, TokTrue, TokFalse:
		m, err := p.parseMatch()
		if err != nil {
			return Case{}, err
		}
		c.Values = []Match{m}
		// A bare identifier may name a tuple const whose arity matches
		// keyCount; defer its arity check to resolveConstMatches.
		if keyCount != 1 && m.ConstName == "" {
			return Case{}, p.errorf(startPos, "select case has 1 value, expected %d", keyCount)
		}
	default:
		return Case{}, p.errorf(p.cur.Pos, "expected 'default', value (int or true/false), or '(' for select case, got %s", p.cur.Kind)
	}
	if _, err := p.expect(TokColon); err != nil {
		return Case{}, err
	}
	target, err := p.parseTransitionTarget()
	if err != nil {
		return Case{}, err
	}
	c.Target = target
	if _, err := p.expect(TokSemi); err != nil {
		return Case{}, err
	}
	return c, nil
}

// parseCaseTuple consumes the parenthesised value tuple of a select
// case, `(` through `)`.
func (p *parser) parseCaseTuple() ([]Match, error) {
	if err := p.advance(); err != nil {
		return nil, err
	}
	var values []Match
	if p.cur.Kind != TokRParen && p.cur.Kind != TokEOF {
		for {
			m, err := p.parseMatch()
			if err != nil {
				return nil, err
			}
			values = append(values, m)
			if _, ok, err := p.accept(TokComma); err != nil {
				return nil, err
			} else if !ok {
				break
			}
		}
	}
	if _, err := p.expect(TokRParen); err != nil {
		return nil, err
	}
	return values, nil
}

func (p *parser) parseTransitionTarget() (string, error) {
	switch p.cur.Kind {
	case TokAccept:
		if err := p.advance(); err != nil {
			return "", err
		}
		return "accept", nil
	case TokReject:
		if err := p.advance(); err != nil {
			return "", err
		}
		return "reject", nil
	case TokIdent:
		v := p.cur.Value
		if err := p.advance(); err != nil {
			return "", err
		}
		return v, nil
	default:
		return "", p.errorf(p.cur.Pos, "expected state name or 'accept'/'reject', got %s", p.cur.Kind)
	}
}

func (p *parser) parseMatch() (Match, error) {
	startPos := p.cur.Pos
	switch p.cur.Kind {
	case TokInt:
		m := Match{Value: p.cur.Int, Pos: startPos}
		if err := p.advance(); err != nil {
			return Match{}, err
		}
		return m, nil
	case TokTrue:
		if err := p.advance(); err != nil {
			return Match{}, err
		}
		return Match{IsBool: true, Bool: true, Pos: startPos}, nil
	case TokFalse:
		if err := p.advance(); err != nil {
			return Match{}, err
		}
		return Match{IsBool: true, Bool: false, Pos: startPos}, nil
	case TokIdent:
		if p.cur.Value == "_" {
			m := Match{IsWildcard: true, Pos: startPos}
			if err := p.advance(); err != nil {
				return Match{}, err
			}
			return m, nil
		}
		// A bare identifier names an integer const declared elsewhere
		// in the file. The value isn't known until every const is
		// parsed, so record the name and defer the lookup to
		// resolveConstMatches (run from parseFile once the whole file
		// is in hand). Value stays the single source of truth: the
		// resolution pass folds the const's integer into Value.
		m := Match{ConstName: p.cur.Value, Pos: startPos}
		if err := p.advance(); err != nil {
			return Match{}, err
		}
		if p.cur.Kind == TokDot {
			return p.parseEnumMatch(m.ConstName, startPos)
		}
		return m, nil
	default:
		return Match{}, p.errorf(p.cur.Pos, "expected integer, named const, <Enum>.<MEMBER>, '_' or true/false in select match, got %s", p.cur.Kind)
	}
}

// parseEnumMatch parses the `.<MEMBER>` tail of an `<Enum>.<MEMBER>`
// select match and folds the member's value into the Match. Value is
// then the integer the member stands for; Enum and EnumMember keep
// where it came from, for the type checks against the select key.
func (p *parser) parseEnumMatch(enumName string, startPos Position) (Match, error) {
	if _, err := p.expect(TokDot); err != nil {
		return Match{}, err
	}
	member, err := p.expect(TokIdent)
	if err != nil {
		return Match{}, err
	}
	e := p.enums[enumName]
	if e == nil {
		return Match{}, p.errorf(startPos, "select match references unknown enum %q (no such enum declared above)", enumName)
	}
	v, ok := e.Member(member.Value)
	if !ok {
		return Match{}, p.errorf(member.Pos, "enum %q has no member %q", enumName, member.Value)
	}
	return Match{Value: v, Enum: e, EnumMember: member.Value, Pos: startPos}, nil
}
