package vocab

import (
	"fmt"
	"sort"
	"strings"

	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab/p4lite"
)

const maxDispatchDNFClauses = 64

// resolveDispatchExprs lowers every boolean dispatch expression
// (`const bool KUNAI_<SELF>_<PARENT> = <expr>;`) in specs into canonical
// DNF clauses validated against the parent protocol's primary header.
func resolveDispatchExprs(specs map[string]*ProtocolSpec) error {
	names := make([]string, 0, len(specs))
	for name := range specs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		spec := specs[name]
		for i := range spec.Consts {
			c := &spec.Consts[i]
			if c.rawExpr == nil {
				continue
			}
			parent := specs[c.Parent]
			clauses, err := lowerDispatchExpr(spec, parent, c)
			if err != nil {
				return err
			}
			c.Clauses = clauses
			c.rawExpr = nil
		}
	}
	return nil
}

type dispatchExprCtx struct {
	spec       *ProtocolSpec
	parent     *ProtocolSpec
	constName  string
	fileConsts map[string]*p4lite.Const
	fileEnums  map[string]*p4lite.Enum
	fieldOrder map[string]int
}

func lowerDispatchExpr(spec, parent *ProtocolSpec, c *DispatchConst) ([]DispatchClause, error) {
	ctx := &dispatchExprCtx{
		spec:       spec,
		parent:     parent,
		constName:  c.Name,
		fileConsts: make(map[string]*p4lite.Const),
		fileEnums:  make(map[string]*p4lite.Enum),
		fieldOrder: make(map[string]int, len(parent.Fields)),
	}
	if spec.File != nil {
		for _, fc := range spec.File.Consts {
			ctx.fileConsts[fc.Name] = fc
		}
		for _, fe := range spec.File.Enums {
			ctx.fileEnums[fe.Name] = fe
		}
	}
	for idx, f := range parent.Fields {
		ctx.fieldOrder[f.Name] = idx
	}
	raw, err := ctx.evalDNF(c.rawExpr, false)
	if err != nil {
		return nil, err
	}
	return ctx.simplifyDNF(raw, c.rawExpr.Pos)
}

// evalDNF converts a boolean ConstExpr (under polarity negated) into a DNF
// list of clauses. An empty slice represents logical false; a slice
// containing an empty clause represents logical true.
func (ctx *dispatchExprCtx) evalDNF(e *p4lite.ConstExpr, negated bool) ([]DispatchClause, error) {
	switch e.Kind {
	case p4lite.ConstExprBoolLit:
		v := e.Bool
		if negated {
			v = !v
		}
		if v {
			return []DispatchClause{{}}, nil
		}
		return nil, nil
	case p4lite.ConstExprNot:
		return ctx.evalDNF(e.Unary, !negated)
	case p4lite.ConstExprLogicalOr:
		if negated {
			return ctx.evalAnd(e.Left, e.Right, true, e.Pos)
		}
		return ctx.evalOr(e.Left, e.Right, false, e.Pos)
	case p4lite.ConstExprLogicalAnd:
		if negated {
			return ctx.evalOr(e.Left, e.Right, true, e.Pos)
		}
		return ctx.evalAnd(e.Left, e.Right, false, e.Pos)
	case p4lite.ConstExprCmp:
		return ctx.evalCmp(e, negated)
	default:
		return nil, fmt.Errorf("%s:%s: dispatch expression %q has unsupported expression node", ctx.spec.Source, e.Pos, ctx.constName)
	}
}

func (ctx *dispatchExprCtx) evalOr(left, right *p4lite.ConstExpr, negated bool, pos p4lite.Position) ([]DispatchClause, error) {
	l, err := ctx.evalDNF(left, negated)
	if err != nil {
		return nil, err
	}
	r, err := ctx.evalDNF(right, negated)
	if err != nil {
		return nil, err
	}
	out := append(l, r...)
	if len(out) > maxDispatchDNFClauses {
		return nil, fmt.Errorf("%s:%s: dispatch expression %q expands to %d DNF clauses (max %d)", ctx.spec.Source, pos, ctx.constName, len(out), maxDispatchDNFClauses)
	}
	return out, nil
}

func (ctx *dispatchExprCtx) evalAnd(left, right *p4lite.ConstExpr, negated bool, pos p4lite.Position) ([]DispatchClause, error) {
	l, err := ctx.evalDNF(left, negated)
	if err != nil {
		return nil, err
	}
	r, err := ctx.evalDNF(right, negated)
	if err != nil {
		return nil, err
	}
	if len(l) == 0 || len(r) == 0 {
		return nil, nil
	}
	out := make([]DispatchClause, 0, len(l)*len(r))
	for _, cl := range l {
		for _, cr := range r {
			if len(out) >= maxDispatchDNFClauses {
				return nil, fmt.Errorf("%s:%s: dispatch expression %q expands beyond %d DNF clauses", ctx.spec.Source, pos, ctx.constName, maxDispatchDNFClauses)
			}
			preds := make([]DispatchFieldPred, 0, len(cl.Preds)+len(cr.Preds))
			preds = append(preds, cl.Preds...)
			preds = append(preds, cr.Preds...)
			out = append(out, DispatchClause{Preds: preds})
		}
	}
	return out, nil
}

func (ctx *dispatchExprCtx) evalCmp(e *p4lite.ConstExpr, negated bool) ([]DispatchClause, error) {
	op := e.CmpOp
	if negated {
		op = negateCmpOp(op)
	}
	leftHasField := ctx.exprReferencesParentField(e.Left)
	rightHasField := ctx.exprReferencesParentField(e.Right)
	if leftHasField && rightHasField {
		return nil, fmt.Errorf("%s:%s: dispatch expression %q cannot compare two parent fields; compare one parent field against a constant", ctx.spec.Source, e.Pos, ctx.constName)
	}
	if !leftHasField && !rightHasField {
		return nil, fmt.Errorf("%s:%s: dispatch expression %q comparison must reference a field of %q", ctx.spec.Source, e.Pos, ctx.constName, ctx.parent.Name)
	}
	fieldExpr, constExpr := e.Left, e.Right
	if rightHasField {
		fieldExpr, constExpr = e.Right, e.Left
		op = flipCmpOp(op)
	}
	if fieldExpr.Kind == p4lite.ConstExprBitAnd {
		return ctx.evalMaskedCmp(fieldExpr, constExpr, op, e.Pos)
	}
	return ctx.evalPlainCmp(fieldExpr, constExpr, op, negated, e.Pos)
}

func (ctx *dispatchExprCtx) exprReferencesParentField(e *p4lite.ConstExpr) bool {
	switch e.Kind {
	case p4lite.ConstExprDotted:
		// If LeftIdent names a local enum or the parent field's enum it's
		// an enum member, not a parent field reference.
		if ctx.fileEnums[e.LeftIdent] != nil {
			return false
		}
		if ctx.isParentEnum(e.LeftIdent) {
			return false
		}
		return true
	case p4lite.ConstExprBitAnd:
		return ctx.exprReferencesParentField(e.Left) || ctx.exprReferencesParentField(e.Right)
	default:
		return false
	}
}

func (ctx *dispatchExprCtx) isParentEnum(name string) bool {
	for i := range ctx.parent.Fields {
		if ctx.parent.Fields[i].Enum != nil && ctx.parent.Fields[i].Enum.Name == name {
			return true
		}
	}
	return false
}

func (ctx *dispatchExprCtx) resolveParentField(e *p4lite.ConstExpr) (*Field, int, error) {
	if e.Kind != p4lite.ConstExprDotted {
		return nil, 0, fmt.Errorf("%s:%s: dispatch expression %q expected %s.<field>", ctx.spec.Source, e.Pos, ctx.constName, ctx.parent.Name)
	}
	proto := strings.ToLower(e.LeftIdent)
	fieldName := strings.ToLower(e.RightIdent)
	if proto != ctx.parent.Name {
		return nil, 0, fmt.Errorf("%s:%s: dispatch expression %q references %q, but dispatches from parent %q", ctx.spec.Source, e.Pos, ctx.constName, e.LeftIdent+"."+e.RightIdent, ctx.parent.Name)
	}
	bitOff, bits, ok := BitOffsetIn(ctx.parent.Fields, fieldName)
	if !ok {
		return nil, 0, fmt.Errorf("%s:%s: dispatch expression %q references unknown field %s.%s", ctx.spec.Source, e.Pos, ctx.constName, ctx.parent.Name, fieldName)
	}
	if err := validateDispatchFieldGeometry(ctx.spec.Source, e.Pos, ctx.constName, ctx.parent.Name, fieldName, bitOff, bits, SumBits(ctx.parent.Fields)/8); err != nil {
		return nil, 0, err
	}
	f, _ := ctx.parent.FindField(fieldName)
	return f, bits, nil
}

// validateDispatchFieldGeometry verifies that codegen can load the parent
// field into a 32-bit register without reading past parentHeaderBytes:
// width <= 32 bits, and either byte-aligned (8/16/24/32 bits) or covered
// by a <= 4-byte aligned window that fits within the parent header.
func validateDispatchFieldGeometry(source string, pos p4lite.Position, constName, parentName, fieldName string, bitOff, bits, parentHeaderBytes int) error {
	if bits < 1 || bits > 32 {
		return fmt.Errorf("%s:%s: dispatch expression %q field %s.%s is %d bits (max 32)", source, pos, constName, parentName, fieldName, bits)
	}
	if bitOff%8 == 0 && (bits == 8 || bits == 16 || bits == 24 || bits == 32) {
		return nil
	}
	winOff := bitOff / 8
	cover := (bitOff%8 + bits + 7) / 8
	loadBytes := 1
	for loadBytes < cover {
		loadBytes *= 2
	}
	if loadBytes > 4 {
		return fmt.Errorf("%s:%s: dispatch expression %q sub-byte field %s.%s at bit %d with width %d spans %d bytes (max 4)", source, pos, constName, parentName, fieldName, bitOff, bits, cover)
	}
	if parentHeaderBytes > 0 && winOff+loadBytes > parentHeaderBytes {
		return fmt.Errorf("%s:%s: dispatch expression %q sub-byte field %s.%s needs a %d-byte window at byte %d past %s's %d-byte header", source, pos, constName, parentName, fieldName, loadBytes, winOff, parentName, parentHeaderBytes)
	}
	return nil
}

func (ctx *dispatchExprCtx) resolveConstValue(e *p4lite.ConstExpr, field *Field) (uint64, error) {
	switch e.Kind {
	case p4lite.ConstExprIntLit:
		return ctx.checkFitsField(e.Int, e.Pos, field)
	case p4lite.ConstExprIdent:
		if fc, ok := ctx.fileConsts[e.Ident]; ok {
			if fc.IsBool || fc.IsTuple {
				return 0, fmt.Errorf("%s:%s: dispatch expression %q references non-integer const %q", ctx.spec.Source, e.Pos, ctx.constName, e.Ident)
			}
			return ctx.checkFitsField(fc.Int, e.Pos, field)
		}
		if field.Enum != nil {
			if v, ok := field.FindConst(e.Ident); ok {
				return v, nil
			}
		}
		return 0, fmt.Errorf("%s:%s: dispatch expression %q references unknown constant %q", ctx.spec.Source, e.Pos, ctx.constName, e.Ident)
	case p4lite.ConstExprDotted:
		return ctx.resolveEnumConst(e, field)
	default:
		return 0, fmt.Errorf("%s:%s: dispatch expression %q expects a constant value", ctx.spec.Source, e.Pos, ctx.constName)
	}
}

func (ctx *dispatchExprCtx) resolveEnumConst(e *p4lite.ConstExpr, field *Field) (uint64, error) {
	if field.Enum != nil && e.LeftIdent == field.Enum.Name {
		v, ok := field.FindConst(e.RightIdent)
		if !ok {
			return 0, fmt.Errorf("%s:%s: enum %q has no member %q", ctx.spec.Source, e.Pos, field.Enum.Name, e.RightIdent)
		}
		return v, nil
	}
	if fe := ctx.fileEnums[e.LeftIdent]; fe != nil {
		if field.Enum != nil && field.Enum.Name != fe.Name {
			return 0, fmt.Errorf("%s:%s: enum %s.%s does not match field %s.%s of enum %s", ctx.spec.Source, e.Pos, fe.Name, e.RightIdent, ctx.parent.Name, field.Name, field.Enum.Name)
		}
		v, ok := fe.Member(e.RightIdent)
		if !ok {
			return 0, fmt.Errorf("%s:%s: enum %q has no member %q", ctx.spec.Source, e.Pos, fe.Name, e.RightIdent)
		}
		return ctx.checkFitsField(v, e.Pos, field)
	}
	return 0, fmt.Errorf("%s:%s: dispatch expression %q references unknown enum %q", ctx.spec.Source, e.Pos, ctx.constName, e.LeftIdent)
}

func (ctx *dispatchExprCtx) checkFitsField(v uint64, pos p4lite.Position, field *Field) (uint64, error) {
	if field.Bits < 64 && v >= uint64(1)<<field.Bits {
		return 0, fmt.Errorf("%s:%s: dispatch expression %q value %#x does not fit %s.%s bit<%d>", ctx.spec.Source, pos, ctx.constName, v, ctx.parent.Name, field.Name, field.Bits)
	}
	return v, nil
}

func (ctx *dispatchExprCtx) evalPlainCmp(fieldExpr, constExpr *p4lite.ConstExpr, op p4lite.ConstCmpOp, negated bool, pos p4lite.Position) ([]DispatchClause, error) {
	field, bits, err := ctx.resolveParentField(fieldExpr)
	if err != nil {
		return nil, err
	}
	val, err := ctx.resolveConstValue(constExpr, field)
	if err != nil {
		return nil, err
	}
	maxVal := maxUintForBits(bits)
	switch op {
	case p4lite.ConstCmpEq:
		return []DispatchClause{{Preds: []DispatchFieldPred{{FieldName: field.Name, Op: DispatchPredRange, Lo: val, Hi: val}}}}, nil
	case p4lite.ConstCmpNe:
		var out []DispatchClause
		if val > 0 {
			out = append(out, DispatchClause{Preds: []DispatchFieldPred{{FieldName: field.Name, Op: DispatchPredRange, Lo: 0, Hi: val - 1}}})
		}
		if val < maxVal {
			out = append(out, DispatchClause{Preds: []DispatchFieldPred{{FieldName: field.Name, Op: DispatchPredRange, Lo: val + 1, Hi: maxVal}}})
		}
		return out, nil
	case p4lite.ConstCmpLe:
		return []DispatchClause{{Preds: []DispatchFieldPred{{FieldName: field.Name, Op: DispatchPredRange, Lo: 0, Hi: val}}}}, nil
	case p4lite.ConstCmpLt:
		if val == 0 {
			if negated {
				return nil, nil
			}
			return nil, fmt.Errorf("%s:%s: dispatch expression %q compares unsigned %s.%s < 0 (always false)", ctx.spec.Source, pos, ctx.constName, ctx.parent.Name, field.Name)
		}
		return []DispatchClause{{Preds: []DispatchFieldPred{{FieldName: field.Name, Op: DispatchPredRange, Lo: 0, Hi: val - 1}}}}, nil
	case p4lite.ConstCmpGe:
		return []DispatchClause{{Preds: []DispatchFieldPred{{FieldName: field.Name, Op: DispatchPredRange, Lo: val, Hi: maxVal}}}}, nil
	case p4lite.ConstCmpGt:
		if val == maxVal {
			if negated {
				return nil, nil
			}
			return nil, fmt.Errorf("%s:%s: dispatch expression %q compares %s.%s > %#x (always false for bit<%d>)", ctx.spec.Source, pos, ctx.constName, ctx.parent.Name, field.Name, maxVal, bits)
		}
		return []DispatchClause{{Preds: []DispatchFieldPred{{FieldName: field.Name, Op: DispatchPredRange, Lo: val + 1, Hi: maxVal}}}}, nil
	default:
		return nil, fmt.Errorf("%s:%s: unsupported comparison operator in %q", ctx.spec.Source, pos, ctx.constName)
	}
}

func (ctx *dispatchExprCtx) evalMaskedCmp(andExpr, constExpr *p4lite.ConstExpr, op p4lite.ConstCmpOp, pos p4lite.Position) ([]DispatchClause, error) {
	if op != p4lite.ConstCmpEq && op != p4lite.ConstCmpNe {
		return nil, fmt.Errorf("%s:%s: dispatch expression %q supports only '==' and '!=' on masked fields", ctx.spec.Source, pos, ctx.constName)
	}
	lField := ctx.exprReferencesParentField(andExpr.Left)
	rField := ctx.exprReferencesParentField(andExpr.Right)
	if lField == rField {
		return nil, fmt.Errorf("%s:%s: dispatch expression %q mask expression must combine one parent field with a constant mask", ctx.spec.Source, andExpr.Pos, ctx.constName)
	}
	fExpr, mExpr := andExpr.Left, andExpr.Right
	if rField {
		fExpr, mExpr = andExpr.Right, andExpr.Left
	}
	field, _, err := ctx.resolveParentField(fExpr)
	if err != nil {
		return nil, err
	}
	mask, err := ctx.resolveConstValue(mExpr, field)
	if err != nil {
		return nil, err
	}
	if mask == 0 {
		return nil, fmt.Errorf("%s:%s: dispatch expression %q mask on %s.%s must be non-zero", ctx.spec.Source, mExpr.Pos, ctx.constName, ctx.parent.Name, field.Name)
	}
	val, err := ctx.resolveConstValue(constExpr, field)
	if err != nil {
		return nil, err
	}
	if val&^mask != 0 {
		return nil, fmt.Errorf("%s:%s: dispatch expression %q compares (%s.%s & %#x) against %#x, which sets bits outside the mask", ctx.spec.Source, pos, ctx.constName, ctx.parent.Name, field.Name, mask, val)
	}
	predOp := DispatchPredMaskEq
	if op == p4lite.ConstCmpNe {
		predOp = DispatchPredMaskNe
	}
	return []DispatchClause{{Preds: []DispatchFieldPred{{FieldName: field.Name, Op: predOp, Lo: val, Mask: mask}}}}, nil
}

func (ctx *dispatchExprCtx) simplifyDNF(clauses []DispatchClause, pos p4lite.Position) ([]DispatchClause, error) {
	var out []DispatchClause
	for _, cl := range clauses {
		if len(cl.Preds) == 0 {
			return nil, fmt.Errorf("%s:%s: dispatch expression %q matches unconditionally; use KUNAI_%s_%s_NO_CHECK = true if no check is intended",
				ctx.spec.Source, pos, ctx.constName, strings.ToUpper(ctx.spec.Name), strings.ToUpper(ctx.parent.Name))
		}
		simplified, ok := ctx.simplifyClause(cl)
		if !ok {
			continue
		}
		if len(simplified.Preds) == 0 {
			return nil, fmt.Errorf("%s:%s: dispatch expression %q matches unconditionally; use KUNAI_%s_%s_NO_CHECK = true if no check is intended",
				ctx.spec.Source, pos, ctx.constName, strings.ToUpper(ctx.spec.Name), strings.ToUpper(ctx.parent.Name))
		}
		out = append(out, simplified)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s:%s: dispatch expression %q is unsatisfiable (matches no packets)", ctx.spec.Source, pos, ctx.constName)
	}
	return out, nil
}

func (ctx *dispatchExprCtx) simplifyClause(cl DispatchClause) (DispatchClause, bool) {
	byField := map[string][]DispatchFieldPred{}
	for _, p := range cl.Preds {
		byField[p.FieldName] = append(byField[p.FieldName], p)
	}
	fields := make([]string, 0, len(byField))
	for f := range byField {
		fields = append(fields, f)
	}
	sort.Slice(fields, func(i, j int) bool {
		return ctx.fieldOrder[fields[i]] < ctx.fieldOrder[fields[j]]
	})
	var merged []DispatchFieldPred
	for _, fname := range fields {
		f, _ := ctx.parent.FindField(fname)
		preds := byField[fname]
		if _, ok := solveFieldPreds(f.Bits, preds); !ok {
			return DispatchClause{}, false
		}
		merged = append(merged, compactFieldPreds(f.Bits, preds)...)
	}
	return DispatchClause{Preds: merged}, true
}

// compactFieldPreds intersects all Range predicates on one field into a
// single Range (omitting it if it covers the entire [0, maxVal] domain)
// and appends any MaskEq/MaskNe predicates.
func compactFieldPreds(bits int, preds []DispatchFieldPred) []DispatchFieldPred {
	maxVal := maxUintForBits(bits)
	lo, hi := uint64(0), maxVal
	hasRange := false
	var masks []DispatchFieldPred
	for _, p := range preds {
		if p.Op == DispatchPredRange {
			hasRange = true
			if p.Lo > lo {
				lo = p.Lo
			}
			if p.Hi < hi {
				hi = p.Hi
			}
			continue
		}
		masks = append(masks, p)
	}
	var out []DispatchFieldPred
	if hasRange && (lo > 0 || hi < maxVal) {
		out = append(out, DispatchFieldPred{FieldName: preds[0].FieldName, Op: DispatchPredRange, Lo: lo, Hi: hi})
	}
	out = append(out, masks...)
	return out
}

func negateCmpOp(op p4lite.ConstCmpOp) p4lite.ConstCmpOp {
	switch op {
	case p4lite.ConstCmpEq:
		return p4lite.ConstCmpNe
	case p4lite.ConstCmpNe:
		return p4lite.ConstCmpEq
	case p4lite.ConstCmpLt:
		return p4lite.ConstCmpGe
	case p4lite.ConstCmpLe:
		return p4lite.ConstCmpGt
	case p4lite.ConstCmpGt:
		return p4lite.ConstCmpLe
	case p4lite.ConstCmpGe:
		return p4lite.ConstCmpLt
	default:
		return op
	}
}

func flipCmpOp(op p4lite.ConstCmpOp) p4lite.ConstCmpOp {
	switch op {
	case p4lite.ConstCmpLt:
		return p4lite.ConstCmpGt
	case p4lite.ConstCmpLe:
		return p4lite.ConstCmpGe
	case p4lite.ConstCmpGt:
		return p4lite.ConstCmpLt
	case p4lite.ConstCmpGe:
		return p4lite.ConstCmpLe
	default:
		return op
	}
}

func maxUintForBits(bits int) uint64 {
	if bits >= 64 {
		return ^uint64(0)
	}
	return (uint64(1) << bits) - 1
}

// solveFieldPreds decides whether there exists a value in [0, 2^bits - 1]
// satisfying every predicate in preds simultaneously, returning the
// smallest witness when one exists.
func solveFieldPreds(bits int, preds []DispatchFieldPred) (uint64, bool) {
	maxVal := maxUintForBits(bits)
	lo, hi := uint64(0), maxVal
	var reqMask, reqVal uint64
	var nePreds []DispatchFieldPred
	for _, p := range preds {
		switch p.Op {
		case DispatchPredRange:
			if p.Lo > lo {
				lo = p.Lo
			}
			if p.Hi < hi {
				hi = p.Hi
			}
		case DispatchPredMaskEq:
			if (reqMask&p.Mask)&(reqVal^p.Lo) != 0 {
				return 0, false
			}
			reqMask |= p.Mask
			reqVal |= p.Lo
		case DispatchPredMaskNe:
			nePreds = append(nePreds, p)
		}
	}
	if lo > hi {
		return 0, false
	}
	if reqMask == 0 && len(nePreds) == 0 {
		return lo, true
	}
	return searchFieldWitness(bits, lo, hi, reqMask, reqVal, nePreds)
}

type witnessState struct {
	bit      int
	tightLo  bool
	tightHi  bool
	neActive uint64
}

func searchFieldWitness(bits int, lo, hi, reqMask, reqVal uint64, nePreds []DispatchFieldPred) (uint64, bool) {
	if len(nePreds) > 64 {
		// Unreachable in practice; treat conservatively as satisfiable with lo.
		return lo, true
	}
	dead := map[witnessState]bool{}
	var dfs func(bit int, tightLo, tightHi bool, neActive uint64) (uint64, bool)
	dfs = func(bit int, tightLo, tightHi bool, neActive uint64) (uint64, bool) {
		if bit < 0 {
			return 0, neActive == 0
		}
		st := witnessState{bit, tightLo, tightHi, neActive}
		if dead[st] {
			return 0, false
		}
		bitMask := uint64(1) << bit
		loBit := uint64(0)
		if tightLo && (lo&bitMask) != 0 {
			loBit = 1
		}
		hiBit := uint64(1)
		if tightHi && (hi&bitMask) == 0 {
			hiBit = 0
		}
		for b := loBit; b <= hiBit; b++ {
			if (reqMask&bitMask) != 0 && ((reqVal>>bit)&1) != b {
				continue
			}
			nextNe := neActive
			for j, np := range nePreds {
				if (nextNe&(uint64(1)<<j)) != 0 && (np.Mask&bitMask) != 0 && ((np.Lo>>bit)&1) != b {
					nextNe &^= uint64(1) << j
				}
			}
			nTightLo := tightLo && b == ((lo>>bit)&1)
			nTightHi := tightHi && b == ((hi>>bit)&1)
			if tail, ok := dfs(bit-1, nTightLo, nTightHi, nextNe); ok {
				return (b << bit) | tail, true
			}
		}
		dead[st] = true
		return 0, false
	}
	initNe := uint64(0)
	if len(nePreds) == 64 {
		initNe = ^uint64(0)
	} else if len(nePreds) > 0 {
		initNe = (uint64(1) << len(nePreds)) - 1
	}
	return dfs(bits-1, true, true, initNe)
}

// checkDispatchCollisions rejects two children under the same parent
// whose Field dispatch clauses share at least one constrained parent field
// and can match the same packet simultaneously. Children are visited in
// sorted name order so the diagnostic is deterministic.
func checkDispatchCollisions(specs map[string]*ProtocolSpec) error {
	type edgeEntry struct {
		spec *ProtocolSpec
		dc   *DispatchConst
	}
	names := make([]string, 0, len(specs))
	for name := range specs {
		names = append(names, name)
	}
	sort.Strings(names)
	byParent := map[string][]edgeEntry{}
	for _, name := range names {
		spec := specs[name]
		for i := range spec.Consts {
			c := &spec.Consts[i]
			if c.Type != DispatchField {
				continue
			}
			parent := specs[c.Parent]
			for _, prev := range byParent[c.Parent] {
				if err := checkEdgePairCollision(parent, prev.spec, prev.dc, spec, c); err != nil {
					return err
				}
			}
			byParent[c.Parent] = append(byParent[c.Parent], edgeEntry{spec: spec, dc: c})
		}
	}
	return nil
}

func checkEdgePairCollision(parent, prevSpec *ProtocolSpec, prevDC *DispatchConst, spec *ProtocolSpec, dc *DispatchConst) error {
	prevClauses := prevDC.EffectiveClauses()
	curClauses := dc.EffectiveClauses()
	for ci, cl := range curClauses {
		for pi, pcl := range prevClauses {
			field, witness, ok := clausesCollide(parent, pcl, cl)
			if !ok {
				continue
			}
			curName := formatDispatchConstName(dc, ci)
			prevName := formatDispatchConstName(prevDC, pi)
			return fmt.Errorf("%s: dispatch const %s claims %s.%s == %d, which %s in %s already claims; a packet with that value would match both, so an alternation or an optional layer naming them takes the first and never the other; give one of them a different value, or fold them into one protocol told apart by a predicate",
				spec.Source, curName, dc.Parent, field, witness, prevName, prevSpec.Source)
		}
	}
	return nil
}

func formatDispatchConstName(dc *DispatchConst, clauseIdx int) string {
	name := fmt.Sprintf("%q", dc.Name)
	if dc.IsLegacyScalar() && clauseIdx > 0 {
		name += " (through an _ALT_ value)"
	}
	return name
}

func clausesCollide(parent *ProtocolSpec, a, b DispatchClause) (string, uint64, bool) {
	aByField := groupPredsByField(a.Preds)
	bByField := groupPredsByField(b.Preds)
	var shared []string
	for f := range aByField {
		if _, ok := bByField[f]; ok {
			shared = append(shared, f)
		}
	}
	if len(shared) == 0 {
		return "", 0, false
	}
	sort.Strings(shared)
	var firstField string
	var firstWitness uint64
	for idx, fname := range shared {
		bits := 64
		if parent != nil {
			if pf, ok := parent.FindField(fname); ok {
				bits = pf.Bits
			}
		}
		combined := make([]DispatchFieldPred, 0, len(aByField[fname])+len(bByField[fname]))
		combined = append(combined, aByField[fname]...)
		combined = append(combined, bByField[fname]...)
		w, ok := solveFieldPreds(bits, combined)
		if !ok {
			return "", 0, false
		}
		if idx == 0 {
			firstField = fname
			firstWitness = w
		}
	}
	return firstField, firstWitness, true
}

func groupPredsByField(preds []DispatchFieldPred) map[string][]DispatchFieldPred {
	out := make(map[string][]DispatchFieldPred, len(preds))
	for _, p := range preds {
		out[p.FieldName] = append(out[p.FieldName], p)
	}
	return out
}
