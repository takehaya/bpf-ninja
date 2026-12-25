package p4lite

// parseConstTupleType parses `tuple<T1, ..., Tk>` (k >= 1) and populates
// c.IsTuple and c.Tuple's type metadata. Each slot type is `bool`,
// `bit<N>` (1..64), or a previously declared `enum bit<N>`.
func (p *parser) parseConstTupleType(c *Const) error {
	if err := p.advance(); err != nil {
		return err
	}
	if _, err := p.expect(TokLAngle); err != nil {
		return err
	}
	var elems []TupleElem
	for {
		elem, err := p.parseTupleElemType()
		if err != nil {
			return err
		}
		elems = append(elems, elem)
		if _, ok, err := p.accept(TokComma); err != nil {
			return err
		} else if !ok {
			break
		}
	}
	if _, err := p.expect(TokRAngle); err != nil {
		return err
	}
	c.IsTuple = true
	c.Tuple = elems
	return nil
}

func (p *parser) parseTupleElemType() (TupleElem, error) {
	pos := p.cur.Pos
	switch p.cur.Kind {
	case TokBool:
		if err := p.advance(); err != nil {
			return TupleElem{}, err
		}
		return TupleElem{IsBool: true, Pos: pos}, nil
	case TokBit:
		bits, err := p.parseConstBitWidth()
		if err != nil {
			return TupleElem{}, err
		}
		return TupleElem{Bits: bits, Pos: pos}, nil
	case TokIdent:
		e := p.enums[p.cur.Value]
		if e == nil {
			return TupleElem{}, p.errorf(pos, "unknown tuple element type %q (expected 'bool', 'bit<N>', or an enum bit<N> declared above)", p.cur.Value)
		}
		if err := p.advance(); err != nil {
			return TupleElem{}, err
		}
		return TupleElem{Bits: e.Bits, Enum: e, Pos: pos}, nil
	default:
		return TupleElem{}, p.errorf(pos, "expected 'bool', 'bit<N>', or enum name in tuple type, got %s", p.cur.Kind)
	}
}

// parseConstTupleValue parses `{ v1, ..., vk }` and validates each element
// against the types already recorded in c.Tuple.
func (p *parser) parseConstTupleValue(c *Const) error {
	startPos := p.cur.Pos
	if _, err := p.expect(TokLBrace); err != nil {
		return err
	}
	if p.cur.Kind == TokRBrace {
		return p.errorf(startPos, "tuple const %q has 0 values, expected %d", c.Name, len(c.Tuple))
	}
	for i := 0; ; i++ {
		if i >= len(c.Tuple) {
			return p.errorf(p.cur.Pos, "tuple const %q has too many values (expected %d)", c.Name, len(c.Tuple))
		}
		if err := p.parseTupleElemValue(&c.Tuple[i], c.Name); err != nil {
			return err
		}
		if _, ok, err := p.accept(TokComma); err != nil {
			return err
		} else if !ok {
			if i+1 != len(c.Tuple) {
				return p.errorf(p.cur.Pos, "tuple const %q has %d values, expected %d", c.Name, i+1, len(c.Tuple))
			}
			break
		}
	}
	_, err := p.expect(TokRBrace)
	return err
}

func (p *parser) parseTupleElemValue(elem *TupleElem, constName string) error {
	pos := p.cur.Pos
	elem.Pos = pos
	if elem.IsBool {
		return p.parseTupleBoolElem(elem, constName)
	}
	if elem.Enum != nil {
		return p.parseTupleEnumElem(elem)
	}
	return p.parseTupleIntElem(elem)
}

func (p *parser) parseTupleBoolElem(elem *TupleElem, constName string) error {
	switch p.cur.Kind {
	case TokTrue:
		elem.Bool = true
		return p.advance()
	case TokFalse:
		elem.Bool = false
		return p.advance()
	case TokIdent:
		ref := p.consts[p.cur.Value]
		if ref == nil || !ref.IsBool || ref.Expr != nil {
			return p.errorf(p.cur.Pos, "tuple const %q bool slot expected 'true', 'false', or literal bool const, got %q", constName, p.cur.Value)
		}
		elem.Bool = ref.Bool
		return p.advance()
	default:
		return p.errorf(p.cur.Pos, "expected 'true' or 'false' for tuple bool element, got %s", p.cur.Kind)
	}
}

func (p *parser) parseTupleEnumElem(elem *TupleElem) error {
	startPos := p.cur.Pos
	enumTok, err := p.expect(TokIdent)
	if err != nil {
		return err
	}
	if _, err := p.expect(TokDot); err != nil {
		return err
	}
	memTok, err := p.expect(TokIdent)
	if err != nil {
		return err
	}
	if enumTok.Value != elem.Enum.Name {
		return p.errorf(startPos, "tuple element expects enum %s, got %s.%s", elem.Enum.Name, enumTok.Value, memTok.Value)
	}
	v, ok := elem.Enum.Member(memTok.Value)
	if !ok {
		return p.errorf(memTok.Pos, "enum %q has no member %q", elem.Enum.Name, memTok.Value)
	}
	elem.Int = v
	elem.EnumMember = memTok.Value
	return nil
}

func (p *parser) parseTupleIntElem(elem *TupleElem) error {
	if p.cur.Kind == TokIdent {
		pos := p.cur.Pos
		name := p.cur.Value
		ref := p.consts[name]
		if ref == nil || ref.IsBool || ref.IsTuple {
			return p.errorf(pos, "tuple bit<%d> element references unknown or non-integer const %q", elem.Bits, name)
		}
		if ref.Bits != elem.Bits {
			return p.errorf(pos, "tuple bit<%d> element cannot take bit<%d> const %q", elem.Bits, ref.Bits, name)
		}
		elem.Int = ref.Int
		return p.advance()
	}
	vt, err := p.expect(TokInt)
	if err != nil {
		return err
	}
	if elem.Bits < 64 && vt.Int >= uint64(1)<<elem.Bits {
		return p.errorf(vt.Pos, "value %d does not fit in bit<%d>", vt.Int, elem.Bits)
	}
	elem.Int = vt.Int
	return nil
}

// resolveCaseMatches resolves a single select Case, expanding a top-level
// tuple const arm into per-key Match entries before running scalar const
// resolution.
func (p *parser) resolveCaseMatches(c *Case, sel *Select, byName map[string]*Const) error {
	if c.IsDefault {
		return nil
	}
	if len(c.Values) == 1 && c.Values[0].ConstName != "" && c.Values[0].Enum == nil {
		m := c.Values[0]
		ref, ok := byName[m.ConstName]
		if !ok {
			return p.errorf(m.Pos, "select match references unknown const %q (no such const declared in this file)", m.ConstName)
		}
		if ref.IsTuple {
			return p.expandTupleCase(c, m, ref, sel)
		}
		if len(sel.Keys) != 1 {
			return p.errorf(c.Pos, "select case has 1 value, expected %d", len(sel.Keys))
		}
	}
	for vi := range c.Values {
		m := &c.Values[vi]
		boolSlot := vi < len(sel.Keys) && sel.Keys[vi].Kind == SelectKeyCounterIsZero
		if err := p.resolveOneMatch(m, boolSlot, byName); err != nil {
			return err
		}
	}
	return nil
}

func (p *parser) expandTupleCase(c *Case, m Match, ref *Const, sel *Select) error {
	if len(ref.Tuple) != len(sel.Keys) {
		return p.errorf(c.Pos, "select case tuple const %q has %d values, expected %d", m.ConstName, len(ref.Tuple), len(sel.Keys))
	}
	expanded := make([]Match, len(ref.Tuple))
	for i, elem := range ref.Tuple {
		boolSlot := sel.Keys[i].Kind == SelectKeyCounterIsZero
		if elem.IsBool && !boolSlot {
			return p.errorf(m.Pos, "select case tuple const %q element %d is bool where an integer match value is required", m.ConstName, i)
		}
		if !elem.IsBool && boolSlot {
			return p.errorf(m.Pos, "select case tuple const %q element %d is integer for a `<counter>.is_zero()` key, which only matches bool", m.ConstName, i)
		}
		if elem.IsBool {
			expanded[i] = Match{IsBool: true, Bool: elem.Bool, ConstName: m.ConstName, Pos: m.Pos}
		} else {
			expanded[i] = Match{Value: elem.Int, ConstName: m.ConstName, Enum: elem.Enum, EnumMember: elem.EnumMember, Pos: m.Pos}
		}
	}
	c.Values = expanded
	return nil
}

// parseConstBoolValue parses the RHS of `const bool X = <expr>;`. A bare
// `true` or `false` keeps `c.Expr == nil` so existing literal bool consts
// (NO_CHECK, etc.) retain their exact AST shape.
func (p *parser) parseConstBoolValue(c *Const) error {
	p.constTerms = 0
	expr, err := p.parseConstOrExpr()
	if err != nil {
		return err
	}
	if err := p.validateBoolConstExpr(expr); err != nil {
		return err
	}
	if expr.Kind == ConstExprBoolLit {
		c.Bool = expr.Bool
		return nil
	}
	c.Expr = expr
	return nil
}

// P4-16 expression precedence (lowest to highest):
//   || -> && -> ==, != -> <, <=, >, >= -> & -> ! -> primary
func (p *parser) parseConstOrExpr() (*ConstExpr, error) {
	left, err := p.parseConstAndExpr()
	if err != nil {
		return nil, err
	}
	for p.cur.Kind == TokPipePipe {
		pos := p.cur.Pos
		if err := p.advance(); err != nil {
			return nil, err
		}
		right, err := p.parseConstAndExpr()
		if err != nil {
			return nil, err
		}
		left = &ConstExpr{Kind: ConstExprLogicalOr, Left: left, Right: right, Pos: pos}
	}
	return left, nil
}

func (p *parser) parseConstAndExpr() (*ConstExpr, error) {
	left, err := p.parseConstEqExpr()
	if err != nil {
		return nil, err
	}
	for p.cur.Kind == TokAmpAmp {
		pos := p.cur.Pos
		if err := p.advance(); err != nil {
			return nil, err
		}
		right, err := p.parseConstEqExpr()
		if err != nil {
			return nil, err
		}
		left = &ConstExpr{Kind: ConstExprLogicalAnd, Left: left, Right: right, Pos: pos}
	}
	return left, nil
}

func (p *parser) parseConstEqExpr() (*ConstExpr, error) {
	left, err := p.parseConstRelExpr()
	if err != nil {
		return nil, err
	}
	for p.cur.Kind == TokEqEq || p.cur.Kind == TokBangEq {
		op := ConstCmpEq
		if p.cur.Kind == TokBangEq {
			op = ConstCmpNe
		}
		pos := p.cur.Pos
		if err := p.advance(); err != nil {
			return nil, err
		}
		right, err := p.parseConstRelExpr()
		if err != nil {
			return nil, err
		}
		left = &ConstExpr{Kind: ConstExprCmp, CmpOp: op, Left: left, Right: right, Pos: pos}
	}
	return left, nil
}

func (p *parser) parseConstRelExpr() (*ConstExpr, error) {
	left, err := p.parseConstBitAndExpr()
	if err != nil {
		return nil, err
	}
	for {
		op, ok := tokenToRelOp(p.cur.Kind)
		if !ok {
			return left, nil
		}
		pos := p.cur.Pos
		if err := p.advance(); err != nil {
			return nil, err
		}
		right, err := p.parseConstBitAndExpr()
		if err != nil {
			return nil, err
		}
		left = &ConstExpr{Kind: ConstExprCmp, CmpOp: op, Left: left, Right: right, Pos: pos}
	}
}

func tokenToRelOp(k TokenKind) (ConstCmpOp, bool) {
	switch k {
	case TokLAngle:
		return ConstCmpLt, true
	case TokLE:
		return ConstCmpLe, true
	case TokRAngle:
		return ConstCmpGt, true
	case TokGE:
		return ConstCmpGe, true
	default:
		return 0, false
	}
}

func (p *parser) parseConstBitAndExpr() (*ConstExpr, error) {
	left, err := p.parseConstUnaryExpr()
	if err != nil {
		return nil, err
	}
	for p.cur.Kind == TokAmp {
		pos := p.cur.Pos
		if err := p.advance(); err != nil {
			return nil, err
		}
		right, err := p.parseConstUnaryExpr()
		if err != nil {
			return nil, err
		}
		left = &ConstExpr{Kind: ConstExprBitAnd, Left: left, Right: right, Pos: pos}
	}
	return left, nil
}

// maxConstExprTerms bounds the operands, `!` and parenthesised groups of
// one const expression. That bounds its tree, and so how far parsing and
// validating it recurse: a crafted .p4 cannot exhaust the stack.
const maxConstExprTerms = 1024

func (p *parser) parseConstUnaryExpr() (*ConstExpr, error) {
	p.constTerms++
	if p.constTerms > maxConstExprTerms {
		return nil, p.errorf(p.cur.Pos, "const expression has more than %d terms (operands, `!` and parentheses)", maxConstExprTerms)
	}
	if p.cur.Kind == TokBang {
		pos := p.cur.Pos
		if err := p.advance(); err != nil {
			return nil, err
		}
		u, err := p.parseConstUnaryExpr()
		if err != nil {
			return nil, err
		}
		return &ConstExpr{Kind: ConstExprNot, Unary: u, Pos: pos}, nil
	}
	return p.parseConstPrimaryExpr()
}

func (p *parser) parseConstPrimaryExpr() (*ConstExpr, error) {
	pos := p.cur.Pos
	switch p.cur.Kind {
	case TokTrue:
		if err := p.advance(); err != nil {
			return nil, err
		}
		return &ConstExpr{Kind: ConstExprBoolLit, Bool: true, Pos: pos}, nil
	case TokFalse:
		if err := p.advance(); err != nil {
			return nil, err
		}
		return &ConstExpr{Kind: ConstExprBoolLit, Bool: false, Pos: pos}, nil
	case TokInt:
		v := p.cur.Int
		if err := p.advance(); err != nil {
			return nil, err
		}
		return &ConstExpr{Kind: ConstExprIntLit, Int: v, Pos: pos}, nil
	case TokIdent:
		first := p.cur.Value
		if err := p.advance(); err != nil {
			return nil, err
		}
		if p.cur.Kind == TokDot {
			if err := p.advance(); err != nil {
				return nil, err
			}
			sec, err := p.expect(TokIdent)
			if err != nil {
				return nil, err
			}
			return &ConstExpr{Kind: ConstExprDotted, LeftIdent: first, RightIdent: sec.Value, Pos: pos}, nil
		}
		return &ConstExpr{Kind: ConstExprIdent, Ident: first, Pos: pos}, nil
	case TokLParen:
		if err := p.advance(); err != nil {
			return nil, err
		}
		inner, err := p.parseConstOrExpr()
		if err != nil {
			return nil, err
		}
		if _, err := p.expect(TokRParen); err != nil {
			return nil, err
		}
		return inner, nil
	default:
		return nil, p.errorf(pos, "expected boolean expression, got %s", p.cur.Kind)
	}
}

func (p *parser) validateBoolConstExpr(e *ConstExpr) error {
	switch e.Kind {
	case ConstExprBoolLit:
		return nil
	case ConstExprNot:
		return p.validateBoolConstExpr(e.Unary)
	case ConstExprLogicalAnd, ConstExprLogicalOr:
		if err := p.validateBoolConstExpr(e.Left); err != nil {
			return err
		}
		return p.validateBoolConstExpr(e.Right)
	case ConstExprCmp:
		if err := p.validateValueConstExpr(e.Left); err != nil {
			return err
		}
		return p.validateValueConstExpr(e.Right)
	default:
		return p.errorf(e.Pos, "expected boolean expression in const bool, got %s", constExprKindName(e.Kind))
	}
}

func (p *parser) validateValueConstExpr(e *ConstExpr) error {
	switch e.Kind {
	case ConstExprIntLit, ConstExprIdent, ConstExprDotted:
		return nil
	case ConstExprBitAnd:
		if err := p.validateValueConstExpr(e.Left); err != nil {
			return err
		}
		return p.validateValueConstExpr(e.Right)
	default:
		return p.errorf(e.Pos, "expected value expression (field, integer, or '&'), got %s", constExprKindName(e.Kind))
	}
}

func constExprKindName(k ConstExprKind) string {
	switch k {
	case ConstExprBoolLit:
		return "boolean literal"
	case ConstExprIntLit:
		return "integer literal"
	case ConstExprIdent:
		return "identifier"
	case ConstExprDotted:
		return "field reference"
	case ConstExprNot:
		return "'!' expression"
	case ConstExprBitAnd:
		return "'&' expression"
	case ConstExprCmp:
		return "comparison"
	case ConstExprLogicalAnd:
		return "'&&' expression"
	case ConstExprLogicalOr:
		return "'||' expression"
	default:
		return "expression"
	}
}
