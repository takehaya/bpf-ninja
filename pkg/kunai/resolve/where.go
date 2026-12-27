package resolve

import (
	"slices"
	"strings"

	"github.com/takehaya/bpf-ninja/pkg/kunai/ast"
	"github.com/takehaya/bpf-ninja/pkg/kunai/ir"
	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab"
	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab/p4lite"
)

// resolveWhere converts an ast.WhereExpr tree to ir.Condition, binding
// field references inside arithmetic atoms to layers via FieldRef and
// validating that every index-less stack iterator is bound by an
// enclosing any/all quantifier.
func (r *resolver) resolveWhere(w *ast.WhereExpr) (*ir.Condition, error) {
	c, err := r.resolveWhereNode(w)
	if err != nil {
		return nil, err
	}
	if err := r.bindQuantifiers(c, nil); err != nil {
		return nil, err
	}
	return c, nil
}

// resolveWhereNode recursively translates an ast.WhereExpr subtree into
// ir.Condition; quantifier binding and unbound-iterator checking run
// top-down in bindQuantifiers once the tree is built.
func (r *resolver) resolveWhereNode(w *ast.WhereExpr) (*ir.Condition, error) {
	if w == nil {
		return nil, nil
	}
	c := &ir.Condition{Kind: w.Kind, Pos: w.Pos}
	var err error
	switch w.Kind {
	case ast.WOr, ast.WAnd:
		c.Left, c.Right, err = r.resolveWherePair(w.Left, w.Right)
	case ast.WNot:
		c.Inner, err = r.resolveWhereNode(w.Inner)
	case ast.WAtomArith:
		return r.resolveWhereArith(w, c)
	case ast.WAtomLiteralCmp:
		if w.LiteralValue != nil && w.LiteralValue.Kind == ast.ValIdent {
			return r.resolveWhereNamedConstCmp(w, c)
		}
		err = r.resolveWhereLiteralCmp(w, c)
	case ast.WAtomAction:
		err = r.resolveWhereAction(w, c)
	case ast.WAny, ast.WAll:
		c.Inner, err = r.resolveWhereNode(w.Inner)
	case ast.WAtomBoolLit:
		c.BoolLitValue = w.BoolLitValue
	case ast.WAtomBoolExists:
		c.BoolField, err = r.resolveWhereBoolExists(w)
	case ast.WAtomBoolValid:
		c.BoolField, err = r.resolveWhereBoolValid(w)
	case ast.WAtomBoolEq:
		err = r.resolveWhereBoolEq(w, c)
	default:
		return nil, errorf(w.Pos, "internal: unknown where kind %v", w.Kind)
	}
	if err != nil {
		return nil, err
	}
	return c, nil
}

// resolveWherePair resolves the two operands of a binary where node,
// left first; the right operand is not resolved when the left fails.
func (r *resolver) resolveWherePair(left, right *ast.WhereExpr) (*ir.Condition, *ir.Condition, error) {
	l, err := r.resolveWhereNode(left)
	if err != nil {
		return nil, nil, err
	}
	rt, err := r.resolveWhereNode(right)
	if err != nil {
		return nil, nil, err
	}
	return l, rt, nil
}

// resolveValue binds the same fields and named constants as one arithmetic
// atom. There is no comparison operand to set the width of a bare literal.
func (r *resolver) resolveValue(a *ast.ArithExpr) (*ir.ArithExpr, error) {
	var sc constScope
	e, err := r.resolveArith(a, &sc)
	if err != nil {
		return nil, err
	}
	if err := r.bindNamedConsts(&sc); err != nil {
		return nil, err
	}
	if bits := exprMaxFieldBits(e); bits > 64 && (!r.opts.WideValues || e.Kind != ast.ArithField || bits > 128) {
		return nil, errorf(e.Pos, "value uses a %d-bit operand, maximum 64 bits (slice a wider field with field[lo:hi])", bits)
	}
	if err := checkArithExpr(e, 64); err != nil {
		return nil, err
	}
	if r.opts.StrictArithLint {
		if err := lintArithExpr(e); err != nil {
			return nil, err
		}
	}
	if err := r.bindQuantifiers(&ir.Condition{Kind: ast.WAtomArith, ArithL: e, Pos: e.Pos}, nil); err != nil {
		return nil, err
	}
	return e, nil
}

// resolveWhereArith resolves an arithmetic comparison atom into c and
// type-checks it. It returns c, or the desugared condition that replaces
// it when the comparison is a mid-width slice cmp.
func (r *resolver) resolveWhereArith(w *ast.WhereExpr, c *ir.Condition) (*ir.Condition, error) {
	var sc constScope
	al, err := r.resolveArith(w.ArithL, &sc)
	if err != nil {
		return nil, err
	}
	ar, err := r.resolveArith(w.ArithR, &sc)
	if err != nil {
		return nil, err
	}
	if err := r.bindNamedConsts(&sc); err != nil {
		return nil, err
	}
	// Mid-width slice cmp (F12): when both sides are sliced
	// fields with matching widths > 64 bits, desugar into an
	// AND (for ==) / OR (for !=) of LDX-aligned sub-cmps. The
	// sub-cmps each ride the existing single-LDX path, so no
	// new emit is needed.
	if rewritten := tryDesugarMultiLDXSliceCmp(al, ar, w.Op, w.Pos); rewritten != nil {
		return rewritten, nil
	}
	c.ArithL, c.ArithR = al, ar
	c.Op = w.Op
	// Type checks: literal fit-check across the full arith tree
	// and static divide/modulo-by-zero detection. See
	// docs/ja/dsl-types.md §6.1, §7.
	if err := checkArithCondition(c); err != nil {
		return nil, err
	}
	// Optional F1 strict-arith pass: caller opt-in via
	// resolve.Options.StrictArithLint promotes obvious overflow
	// shapes (field + field, field - field with RHS ≥ LHS,
	// field * field) from silent-wrap into a resolver error.
	if r.opts.StrictArithLint {
		if err := lintArithCondition(c); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// constScope is the scope of named constants in one comparison atom
// (`tcp.flags & (SYN | ACK) == SYN`): the qualified fields on both
// sides, and the bare identifiers that name constants of their enum.
type constScope struct {
	refs []*ir.FieldRef
	bare []bareConst
}

// bareConst is one bare identifier of a comparison atom and the node
// that becomes its constant once the scope is bound. Until then the
// node is a field node without a field, which checkArithExpr rejects:
// a name that was never bound cannot pass as a number.
type bareConst struct {
	path *ast.FieldPath
	out  *ir.ArithExpr
}

// isBareConstPath reports a one-segment path with no index: in a where
// arithmetic expression that is not a field (fields are qualified) but
// the name of a constant.
func isBareConstPath(fp *ast.FieldPath) bool {
	return fp != nil && len(fp.Parts) == 1 && !hasIndexAt(fp, 0)
}

// bindNamedConsts gives the bare identifiers of one comparison atom
// their values. The rule is the spec's substArithConsts: the atom's
// qualified fields are whole (no bit-slice) and share one non-empty
// table of named constants, in which every identifier is looked up. An
// atom without bare identifiers is left as it is.
func (r *resolver) bindNamedConsts(sc *constScope) error {
	if len(sc.bare) == 0 {
		return nil
	}
	first := sc.bare[0].path
	if len(sc.refs) == 0 {
		// No field to take a constant from: the identifier is the
		// unqualified field path it always was.
		return errUnqualifiedFieldPath(first.Pos, first.String())
	}
	for _, ref := range sc.refs {
		if ref.Slice != nil {
			return errNamedConstOnSlice(first.Pos, first.Parts[0], ref)
		}
	}
	owner := sc.refs[0]
	for _, ref := range sc.refs[1:] {
		if !slices.Equal(ref.Field.Consts(), owner.Field.Consts()) {
			return errAmbiguousNamedConst(first.Pos, first.Parts[0], owner, ref)
		}
	}
	for _, b := range sc.bare {
		n, err := lookupWhereNamedConst(owner, b.path.Parts[0], b.path.Pos)
		if err != nil {
			return err
		}
		b.out.Kind, b.out.Const = ast.ArithConst, n
	}
	return nil
}

// lookupWhereNamedConst is lookupNamedConst with the where clause's
// wording for a field that has no named constants.
func lookupWhereNamedConst(ref *ir.FieldRef, name string, pos ast.Position) (uint64, error) {
	if ref.Slice == nil && len(ref.Field.Consts()) == 0 {
		return 0, errWhereNoNamedConsts(pos, name, ref)
	}
	return lookupNamedConst(ref, name, pos)
}

// resolveWhereNamedConstCmp resolves a literal comparison whose value is
// a named constant (`<field> <op> NAME`) as the integer comparison it
// stands for. The parser writes this shape as an arithmetic atom; a
// hand-built AST may use the literal form (spec `Where.litCmp`).
func (r *resolver) resolveWhereNamedConstCmp(w *ast.WhereExpr, c *ir.Condition) (*ir.Condition, error) {
	ref, err := r.resolveQualifiedField(w.LiteralField)
	if err != nil {
		return nil, err
	}
	n, err := lookupWhereNamedConst(ref, w.LiteralValue.Ident, w.LiteralValue.Pos)
	if err != nil {
		return nil, err
	}
	c.Kind = ast.WAtomArith
	c.ArithL = &ir.ArithExpr{Kind: ast.ArithField, Field: ref, Pos: w.LiteralField.Pos}
	c.ArithR = &ir.ArithExpr{Kind: ast.ArithConst, Const: n, Pos: w.LiteralValue.Pos}
	c.Op = w.LiteralOp
	if err := checkArithCondition(c); err != nil {
		return nil, err
	}
	return c, nil
}

// resolveWhereLiteralCmp resolves a `<field> <op> <network literal>`
// atom into c, checking the literal's shape against the field and the
// operator against the literal's kind.
func (r *resolver) resolveWhereLiteralCmp(w *ast.WhereExpr, c *ir.Condition) error {
	if w.LiteralValue == nil {
		return errorf(w.Pos, "internal: nil literal value")
	}
	ref, err := r.resolveQualifiedField(w.LiteralField)
	if err != nil {
		return err
	}
	if err := checkLiteralWidthShape(ref, w.LiteralValue, w.Pos); err != nil {
		return err
	}
	// Ordered cmp on network literals is forbidden by §6.2.
	// Parser already gates this on the LHS-literal path, but the
	// RHS-literal path admits the operator from parseArithExpr
	// without a kind-aware check; reject here so both paths see
	// the same diagnostic.
	if w.LiteralOp != ast.CmpEq && w.LiteralOp != ast.CmpNeq {
		kind := "CIDR"
		switch w.LiteralValue.Kind {
		case ast.ValIPv4, ast.ValIPv6, ast.ValMAC:
			kind = "address"
		}
		return errOrderedNotAllowed(w.Pos, w.LiteralOp, kind)
	}
	c.LiteralField = ref
	c.LiteralValue = w.LiteralValue
	c.LiteralOp = w.LiteralOp
	return nil
}

// resolveWhereAction resolves an `action == <name>` atom into c; the
// name must be one of the action atoms the host declared.
func (r *resolver) resolveWhereAction(w *ast.WhereExpr, c *ir.Condition) error {
	if r.allowedActions == nil {
		return errorf(w.Pos, "`action == %s` is not available on this host (no action atoms declared in caps)", w.ActionValue)
	}
	if _, ok := r.allowedActions[w.ActionValue]; !ok {
		return errUnknownActionLiteral(w.Pos, w.ActionValue, len(r.allowedActions))
	}
	c.ActionValue = w.ActionValue
	return nil
}

type quantStackKey struct {
	layer    *ir.LayerInstance
	outParam string
}

// bindQuantifiers walks a resolved condition top-down, binding each
// any/all quantifier to the single unbound aux header stack referenced
// inside it and rejecting any index-less stack iterator that appears
// outside a quantifier that binds its stack (spec Eval/Check.lean
// checkRef / checkWhere). Running this pass in the resolver ensures
// boolean constant folding in codegen cannot hide an unbound iterator.
func (r *resolver) bindQuantifiers(c *ir.Condition, bound []quantStackKey) error {
	if c == nil {
		return nil
	}
	switch c.Kind {
	case ast.WOr, ast.WAnd:
		if err := r.bindQuantifiers(c.Left, bound); err != nil {
			return err
		}
		return r.bindQuantifiers(c.Right, bound)
	case ast.WNot:
		return r.bindQuantifiers(c.Inner, bound)
	case ast.WAtomBoolEq:
		if err := r.bindQuantifiers(c.BoolL, bound); err != nil {
			return err
		}
		return r.bindQuantifiers(c.BoolR, bound)
	case ast.WAny, ast.WAll:
		target, key, err := r.findQuantTarget(c.Inner, bound, c.Pos)
		if err != nil {
			return err
		}
		c.QuantTarget = target
		nextBound := append(bound[:len(bound):len(bound)], key)
		return r.bindQuantifiers(c.Inner, nextBound)
	}
	var unbound *ir.FieldRef
	ir.WalkConditionFieldRefs(c, func(ref *ir.FieldRef) {
		if unbound != nil || ref == nil || ref.Aux == nil || ref.Aux.Stack == nil || !ref.Aux.Stack.IsIterator {
			return
		}
		if !slices.Contains(bound, quantStackKey{layer: ref.Layer, outParam: ref.Aux.OutParam}) {
			unbound = ref
		}
	})
	if unbound != nil {
		return errorf(c.Pos, "index-less stack reference %s outside any/all (use `[N]` or wrap in `any(...)` / `all(...)`)", fieldRefPath(unbound))
	}
	return nil
}

// findQuantTarget locates the single unbound aux header stack the inner
// expression iterates over: a FieldRef whose Aux.Stack is set with
// IsIterator true (no explicit index = the quantifier's iteration
// variable) and whose (layer, outParam) is not already bound by an
// enclosing quantifier. The same stack may be referenced more than once
// — every such ref reads the current element per iteration (e.g.
// `addr == X or addr == Y`). Indexed refs and primary fields stay
// constant within the iteration. Zero unbound iterator refs, or refs to
// two distinct unbound stacks (which would demand two iteration
// dimensions), are rejected here so the error carries position info.
//
// Stack identity is (owning layer, out param), not the out param
// alone: distinct protocols can expose a stack under the same name
// (ipv6 and gtp both declare `out ... exts`), so `any(ipv6.exts... or
// gtp.exts...)` is two iteration dimensions despite sharing the
// "exts" out param. The owning layer must therefore be part of the
// comparison.
func (r *resolver) findQuantTarget(c *ir.Condition, bound []quantStackKey, pos ast.Position) (*ir.QuantTarget, quantStackKey, error) {
	var found *ir.FieldRef
	var foundKey quantStackKey
	multiple := false
	ir.WalkConditionFieldRefs(c, func(ref *ir.FieldRef) {
		if ref == nil || ref.Aux == nil || ref.Aux.Stack == nil {
			return
		}
		// Iterator refs (no [index] inside any/all) are the
		// quantifier's iteration variable. Static / dynamic
		// indexed refs already pin a specific element and are
		// not iteration targets.
		if !ref.Aux.Stack.IsIterator {
			return
		}
		key := quantStackKey{layer: ref.Layer, outParam: ref.Aux.OutParam}
		if slices.Contains(bound, key) {
			return
		}
		if found == nil {
			found = ref
			foundKey = key
		} else if key != foundKey {
			multiple = true
		}
	})
	if found == nil {
		return nil, quantStackKey{}, errorf(pos, "any/all requires exactly one unbound index-less aux header stack reference inside (e.g. `any(srv6.segments.addr == X)`)")
	}
	if multiple {
		return nil, quantStackKey{}, errorf(pos, "any/all iterates a single aux header stack, but the inner expression references more than one (the same stack may be referenced multiple times, but not two different stacks)")
	}
	a := found.Aux
	return &ir.QuantTarget{
		Layer:         found.Layer,
		OutParam:      a.OutParam,
		HeaderName:    a.HeaderName,
		OffsetInLayer: a.OffsetInLayer,
		ElemSize:      a.HeaderSize,
		Capacity:      a.Stack.Capacity,
		IterRef:       found,
	}, foundKey, nil
}

// resolveWhereBoolExists resolves a `<aux>.exists` Bool atom to the
// exists-check reference codegen reads.
func (r *resolver) resolveWhereBoolExists(w *ast.WhereExpr) (*ir.FieldRef, error) {
	if w.BoolField == nil || len(w.BoolField.Parts) == 0 {
		return nil, errorf(w.Pos, "internal: empty bool-exists field path")
	}
	// Re-attach the trailing `.exists` segment so resolveQualifiedFieldImpl
	// dispatches to the existing aux-exists path.
	fpWithExists := &ast.FieldPath{
		Parts: append(append([]string(nil), w.BoolField.Parts...), "exists"),
		Pos:   w.BoolField.Pos,
	}
	if len(w.BoolField.Indices) > 0 {
		fpWithExists.Indices = append([]*ast.IndexExpr(nil), w.BoolField.Indices...)
	}
	ref, err := r.resolveQualifiedFieldImpl(fpWithExists, true)
	if err != nil {
		return nil, err
	}
	if !ref.IsExistsCheck() {
		if ref.Aux == nil {
			return nil, errorf(w.Pos, "%s does not name an aux header (`.exists` requires an aux reference)", w.BoolField.String())
		}
		// Resolver returned a field; collapse to the synthetic
		// exists sentinel (Field == nil) for codegen.
		ref.Field = nil
	}
	return ref, nil
}

// resolveWhereBoolValid resolves a `.valid` Bool atom to a reference
// naming the layer whose option region it tests.
func (r *resolver) resolveWhereBoolValid(w *ast.WhereExpr) (*ir.FieldRef, error) {
	// `<layer>.<option segment>.valid`: the layer's declared option
	// region parsed without fault (spec D-029).
	if w.BoolField == nil || len(w.BoolField.Parts) != 2 {
		return nil, errorf(w.Pos, "internal: options.valid requires <layer>.<option_segment>")
	}
	for _, i := range []int{0, 1} {
		if hasIndexAt(w.BoolField, i) {
			return nil, errorf(w.Pos, "%q in %s.valid does not take an index", w.BoolField.Parts[i], w.BoolField.String())
		}
	}
	parts := w.BoolField.Parts
	layer, err := r.lookupByQualifier(parts[0], w.Pos)
	if err != nil {
		return nil, err
	}
	if err := checkOptionsValid(layer, parts[1], w.BoolField.String(), w.Pos); err != nil {
		return nil, err
	}
	// A reference with neither field nor aux: the absent-layer guard
	// and the runtime-offset marking see the layer through it.
	return &ir.FieldRef{Layer: layer}, nil
}

// resolveWhereBoolEq resolves a `<bool> ==/!= <bool>` atom into c.
func (r *resolver) resolveWhereBoolEq(w *ast.WhereExpr, c *ir.Condition) error {
	// Defense in depth: parser already blocks ordered cmp on Bool
	// in maybeBoolEqTail, but a future parser refactor could let
	// it slip past — reject here too so §12 T-Where-BoolEq's
	// op_eq ∈ {==, !=} side condition is enforced at the IR
	// boundary.
	if w.BoolEqOp != ast.CmpEq && w.BoolEqOp != ast.CmpNeq {
		return errOrderedNotAllowed(w.Pos, w.BoolEqOp, "Bool")
	}
	left, right, err := r.resolveWherePair(w.BoolL, w.BoolR)
	if err != nil {
		return err
	}
	c.BoolL = left
	c.BoolR = right
	c.BoolEqOp = w.BoolEqOp
	return nil
}

// resolveArith converts an ast.ArithExpr to ir.ArithExpr, binding every
// field reference to its owning layer. The fields and the bare
// identifiers (named constants, left as field nodes without a field
// until bindNamedConsts turns them into constants) are recorded in sc.
func (r *resolver) resolveArith(a *ast.ArithExpr, sc *constScope) (*ir.ArithExpr, error) {
	if a == nil {
		return nil, errorf(ast.Position{}, "internal: nil arithmetic expression")
	}
	out := &ir.ArithExpr{Kind: a.Kind, Pos: a.Pos}
	switch a.Kind {
	case ast.ArithConst:
		out.Const = a.Const
		out.ConstHi = a.ConstHi
		out.Negative = a.Negative
		out.Wide = a.Wide
	case ast.ArithField:
		if isBareConstPath(a.Field) {
			sc.bare = append(sc.bare, bareConst{path: a.Field, out: out})
			break
		}
		ref, err := r.resolveQualifiedField(a.Field)
		if err != nil {
			return nil, err
		}
		out.Field = ref
		sc.refs = append(sc.refs, ref)
	case ast.ArithPktLen:
		// Zero-argument builtin reading the packet length: no field reference
		// and does not participate in enum constant scoping.
	case ast.ArithBinOp:
		l, err := r.resolveArith(a.Left, sc)
		if err != nil {
			return nil, err
		}
		rt, err := r.resolveArith(a.Right, sc)
		if err != nil {
			return nil, err
		}
		out.Left, out.Right = l, rt
		out.Op = a.Op
	default:
		return nil, errorf(a.Pos, "internal: unknown arith kind %v", a.Kind)
	}
	return out, nil
}

// resolveQualifiedField looks up a `<qualifier>.<field>` (primary
// header), `<qualifier>.<aux>.<field>` (single auxiliary header), or
// `<qualifier>.<aux>[N].<field>` (auxiliary header stack) path for a
// value-bearing reference (rejecting `.exists`, which is valid only
// through WAtomBoolExists). The qualifier is either a user-assigned
// "@label" or a bare protocol name (the latter only when the filter
// has exactly one instance of that protocol).
func (r *resolver) resolveQualifiedField(fp *ast.FieldPath) (*ir.FieldRef, error) {
	return r.resolveQualifiedFieldImpl(fp, false)
}

func (r *resolver) resolveQualifiedFieldImpl(fp *ast.FieldPath, allowExists bool) (*ir.FieldRef, error) {
	if fp == nil || len(fp.Parts) == 0 {
		return nil, errorf(ast.Position{}, "internal: empty field path")
	}
	// Detach a trailing bit-slice if present so the existing
	// dispatch logic doesn't see it as an unsupported trailing
	// index. The slice is re-attached to the resolved FieldRef
	// before returning. dsl-types.md §3.x bit-slice rules.
	fp, slice, err := detachTrailingSlice(fp)
	if err != nil {
		return nil, err
	}
	if len(fp.Parts) < 2 {
		return nil, errUnqualifiedFieldPath(fp.Pos, fp.String())
	}
	if len(fp.Parts) > 5 {
		return nil, errorf(fp.Pos, "nested field access %q is not supported (max 5 segments)", fp.String())
	}
	ref, err := r.resolveQualifiedFieldNoSlice(fp)
	if err != nil {
		return nil, err
	}
	if ref.IsExistsCheck() {
		if !allowExists {
			return nil, errorf(fp.Pos, "%s is a Bool atom of a where clause, not a field to compare", fp.String())
		}
		if slice != nil {
			return nil, errorf(slice.Pos, "%s is a Bool atom and does not accept a bit-slice", fp.String())
		}
	}
	if slice != nil {
		if err := attachSlice(ref, slice); err != nil {
			return nil, err
		}
	}
	return ref, nil
}

// resolveQualifiedFieldNoSlice is the original dispatch body — kept
// behind a helper so resolveQualifiedFieldImpl can wrap it with slice
// detach/attach handling.
func (r *resolver) resolveQualifiedFieldNoSlice(fp *ast.FieldPath) (*ir.FieldRef, error) {
	qualifier := fp.Parts[0]
	layer, err := r.lookupByQualifier(qualifier, fp.Pos)
	if err != nil {
		return nil, err
	}
	// Indices on the qualifier itself or the trailing field are not
	// meaningful: only the aux segment may carry an index for stack
	// access. Reject other shapes early so the diagnostic is clear.
	if hasIndexAt(fp, 0) {
		return nil, errorf(fp.Pos, "index on protocol qualifier %q is not supported", qualifier)
	}
	if len(fp.Parts) >= 3 && hasIndexAt(fp, len(fp.Parts)-1) {
		return nil, errorf(fp.Pos, "index on trailing field %q is not supported", fp.Parts[len(fp.Parts)-1])
	}
	if len(fp.Parts) == 4 || len(fp.Parts) == 5 {
		if err := checkOptionPathSegmentIndices(fp); err != nil {
			return nil, err
		}
	}
	// 5-part: `<qualifier>.options.<NAME>.<stack>[N].<field>` routes
	// to an option-internal array (B-4 SACK blocks). Index at part 3
	// (= the stack name) is required when the path appears outside
	// any/all; iterator form (no index) is permitted only inside a
	// quantifier.
	if len(fp.Parts) == 5 {
		if fp.Parts[1] != layer.Spec.OptionSegment {
			return nil, errorf(fp.Pos, "5-part field path requires the second segment to be %q (got %q)", layer.Spec.OptionSegment, fp.Parts[1])
		}
		return r.resolveOptionStackField(layer, fp.Parts[2], fp.Parts[3], indexAt(fp, 3), fp.Parts[4], fp)
	}
	// 4-part: `<qualifier>.<option_segment>.<NAME>.<field|exists>` routes to
	// the protocol's declared OptionWalk. `<option_segment>` defaults
	// to `options` but can be overridden per-protocol via
	// @kunai_option_segment on the parser block.
	if len(fp.Parts) == 4 {
		if fp.Parts[1] != layer.Spec.OptionSegment {
			return nil, errorf(fp.Pos, "4-part field path requires the second segment to be %q (got %q)", layer.Spec.OptionSegment, fp.Parts[1])
		}
		return resolveOptionField(layer, fp.Parts[2], fp.Parts[3], fp)
	}
	if len(fp.Parts) == 2 {
		if hasIndexAt(fp, 1) {
			return nil, errorf(fp.Pos, "primary-header field %q does not accept an index", fp.Parts[1])
		}
		return resolvePrimaryField(layer, fp.Parts[1], fp)
	}
	if hasIndexAt(fp, 1) {
		return r.resolveAuxStackField(layer, fp.Parts[1], indexAt(fp, 1), fp.Parts[2], fp)
	}
	return resolveAuxField(layer, fp.Parts[1], fp.Parts[2], fp)
}

// checkOptionPathSegmentIndices rejects indices on the `<option_segment>`
// (part 1) and `<NAME>` (part 2) segments of a 4- or 5-part qualified
// option path, matching resolveOptionPath for bracket predicates and
// Lean resolveRest / resolveExists.
func checkOptionPathSegmentIndices(fp *ast.FieldPath) error {
	for _, i := range []int{1, 2} {
		if hasIndexAt(fp, i) {
			return errorf(fp.Pos, "%q in %s does not take an index", fp.Parts[i], fp.String())
		}
	}
	return nil
}

// resolveOptionField handles `<qualifier>.options.<NAME>.<field>` and
// `<qualifier>.options.<NAME>.exists`. NAME maps to a parser-block
// out parameter via lower-casing (`MSS` → `mss`); the corresponding
// AuxLayout must be IsDynamicEligible (i.e. extracted by a TLV-walk
// sibling) so the parser machine records the option's per-packet
// offset for where-time access.
func resolveOptionField(layer *ir.LayerInstance, optName, tail string, fp *ast.FieldPath) (*ir.FieldRef, error) {
	machine := layer.Spec.ParseStateMachine
	if machine == nil || len(machine.AuxLayouts) == 0 {
		return nil, errorf(fp.Pos, "protocol %q declares no parser-block options; %q is not addressable via .options.<NAME>", layer.Spec.Name, layer.Spec.Name)
	}
	outName := strings.ToLower(optName)
	layout, ok := machine.AuxLayouts[outName]
	if !ok || !layout.IsDynamicEligible {
		names := make([]string, 0, len(machine.AuxLayouts))
		for _, l := range machine.AuxLayouts {
			if !l.IsDynamicEligible {
				continue
			}
			names = append(names, strings.ToUpper(l.OutParam))
		}
		slices.Sort(names)
		return nil, errorf(fp.Pos, "protocol %q has no option named %q (declared options: %v)", layer.Spec.Name, optName, names)
	}
	if tail == "exists" {
		// Bool atom: true iff the option walk saw this option (codegen reads
		// its offset slot). No field, no gating.
		return &ir.FieldRef{
			Layer: layer,
			Aux: &ir.AuxRef{
				OutParam:   layout.OutParam,
				HeaderName: layout.HeaderName,
				HeaderSize: layout.HeaderSize,
			},
		}, nil
	}
	field, bitOff, ok := headerField(layout.HeaderRef, tail)
	if !ok {
		return nil, errorf(fp.Pos, "option %q has no field %q (header %q)", optName, tail, layout.HeaderName)
	}
	return &ir.FieldRef{
		Layer: layer,
		Field: field,
		Aux: &ir.AuxRef{
			OutParam:      layout.OutParam,
			HeaderName:    layout.HeaderName,
			HeaderSize:    layout.HeaderSize,
			FieldBitOff:   bitOff,
			FieldBitWidth: field.Bits,
		},
	}, nil
}

// resolveOptionStackField handles `<qualifier>.options.<NAME>.<stack>[idx].<field>`
// and the iterator form `<qualifier>.options.<NAME>.<stack>.<field>`. NAME
// must resolve to a dynamic-eligible AuxLayout; stack must be one of the
// protocol's HeaderStacks bound to NAME via OwnerOption. Static indices
// are bounds-checked against Capacity at resolve time; dynamic indices
// resolve to a primary-header byte field; the iterator form returns a
// FieldRef with Stack.IsIterator = true (bindQuantifiers rejects an
// iterator ref outside an enclosing any/all).
func (r *resolver) resolveOptionStackField(layer *ir.LayerInstance, optName, stackName string, idx *ast.IndexExpr, fieldName string, fp *ast.FieldPath) (*ir.FieldRef, error) {
	machine := layer.Spec.ParseStateMachine
	if machine == nil || len(machine.AuxLayouts) == 0 {
		return nil, errorf(fp.Pos, "protocol %q declares no parser-block options; %q is not addressable via .options.<NAME>", layer.Spec.Name, layer.Spec.Name)
	}
	owner := strings.ToLower(optName)
	layout, ok := machine.AuxLayouts[owner]
	if !ok || !layout.IsDynamicEligible {
		return nil, errorf(fp.Pos, "protocol %q has no option named %q (or it is not queryable via the option-walk slot)", layer.Spec.Name, optName)
	}
	stack, ok := machine.StackRefs[stackName]
	if !ok {
		return nil, errorf(fp.Pos, "protocol %q has no auxiliary header stack %q under option %q", layer.Spec.Name, stackName, optName)
	}
	if stack.OwnerOption != owner {
		return nil, errorf(fp.Pos, "stack %q is not owned by option %q (owner = %q)", stackName, optName, stack.OwnerOption)
	}
	field, bitOff, ok := headerField(stack.HeaderRef, fieldName)
	if !ok {
		return nil, errorf(fp.Pos, "stack element header %q has no field %q", stack.HeaderName, fieldName)
	}
	var stackIdx *ir.StackIndex
	if idx == nil {
		// Iterator form — only valid inside any/all. The quantifier
		// resolver runs after this and surfaces a clear error if the
		// iterator escapes.
		stackIdx = &ir.StackIndex{Capacity: stack.Capacity, IsIterator: true}
	} else {
		var err error
		stackIdx, err = r.resolveStackIndex(layer, stackName, idx, stack.Capacity, fp)
		if err != nil {
			return nil, err
		}
	}
	return &ir.FieldRef{
		Layer: layer,
		Field: field,
		Aux: &ir.AuxRef{
			OutParam:         stackName,
			HeaderName:       stack.HeaderName,
			HeaderSize:       stack.ElemSize,
			FieldBitOff:      bitOff,
			FieldBitWidth:    field.Bits,
			Stack:            stackIdx,
			OwnerOption:      layout,
			OffsetAfterOwner: stack.OffsetAfterOwner,
		},
	}, nil
}

// headerField returns the named field of an auxiliary, stack or option
// header as a vocab.Field (its enum constants included) and its bit
// offset within the header.
func headerField(h *p4lite.Header, name string) (*vocab.Field, int, bool) {
	if h == nil {
		return nil, 0, false
	}
	bitOff := 0
	for _, pf := range h.Fields {
		if pf.Name == name {
			f := vocab.FieldFromP4(pf)
			return &f, bitOff, true
		}
		bitOff += pf.Bits
	}
	return nil, 0, false
}

func hasIndexAt(fp *ast.FieldPath, i int) bool {
	if fp == nil || i < 0 || i >= len(fp.Indices) {
		return false
	}
	return fp.Indices[i] != nil
}

func indexAt(fp *ast.FieldPath, i int) *ast.IndexExpr {
	if !hasIndexAt(fp, i) {
		return nil
	}
	return fp.Indices[i]
}

// resolveAuxStackIterField handles `<qualifier>.<stackName>.<field>`
// without an index — this is the iteration form, valid only inside
// an enclosing any/all quantifier. The returned FieldRef carries
// StackIndex.IsIterator = true; bindQuantifiers rejects an iterator
// ref outside an enclosing any/all.
func resolveAuxStackIterField(layer *ir.LayerInstance, stack *vocab.HeaderStack, stackName, fieldName string, fp *ast.FieldPath) (*ir.FieldRef, error) {
	field, bitOff, ok := headerField(stack.HeaderRef, fieldName)
	if !ok {
		return nil, errorf(fp.Pos, "auxiliary header %q has no field %q", stack.HeaderName, fieldName)
	}
	stackOffset, err := stackBaseOffsetInLayer(layer.Spec, stackName, fp)
	if err != nil {
		return nil, err
	}
	return &ir.FieldRef{
		Layer: layer,
		Field: field,
		Aux: &ir.AuxRef{
			OutParam:      stackName,
			HeaderName:    stack.HeaderName,
			OffsetInLayer: stackOffset,
			HeaderSize:    stack.ElemSize,
			FieldBitOff:   bitOff,
			FieldBitWidth: field.Bits,
			Stack: &ir.StackIndex{
				Capacity:   stack.Capacity,
				IsIterator: true,
			},
		},
	}, nil
}

// resolveAuxStackField handles `<qualifier>.<stackName>[index].<field>`.
// The index is either an integer literal (static) or a field path
// resolving to a primary-header byte field (dynamic). Static indices
// must lie within the stack's declared capacity; that's checked here
// so codegen can rely on a verifier-safe constant.
func (r *resolver) resolveAuxStackField(layer *ir.LayerInstance, stackName string, idx *ast.IndexExpr, fieldName string, fp *ast.FieldPath) (*ir.FieldRef, error) {
	psm := layer.Spec.ParseStateMachine
	if psm == nil {
		return nil, errorf(fp.Pos, "protocol %q has no parser state machine that could declare an aux header stack", layer.Spec.Name)
	}
	stack, ok := psm.StackRefs[stackName]
	if !ok {
		// If the name belongs to a single aux, route to the simpler error.
		if _, isSingle := psm.AuxLayouts[stackName]; isSingle {
			return nil, errorf(fp.Pos, "auxiliary header %q is not a stack; drop the [%s] index", stackName, idx.String())
		}
		return nil, errorf(fp.Pos, "protocol %q has no auxiliary header stack %q", layer.Spec.Name, stackName)
	}
	if err := checkStackNotInOption(layer, stackName, stack, fp); err != nil {
		return nil, err
	}
	field, bitOff, ok := headerField(stack.HeaderRef, fieldName)
	if !ok {
		return nil, errorf(fp.Pos, "auxiliary header %q has no field %q", stack.HeaderName, fieldName)
	}
	stackOffset, err := stackBaseOffsetInLayer(layer.Spec, stackName, fp)
	if err != nil {
		return nil, err
	}
	stackIdx, err := r.resolveStackIndex(layer, stackName, idx, stack.Capacity, fp)
	if err != nil {
		return nil, err
	}
	return &ir.FieldRef{
		Layer: layer,
		Field: field,
		Aux: &ir.AuxRef{
			OutParam:      stackName,
			HeaderName:    stack.HeaderName,
			OffsetInLayer: stackOffset,
			HeaderSize:    stack.ElemSize,
			FieldBitOff:   bitOff,
			FieldBitWidth: field.Bits,
			Stack:         stackIdx,
		},
	}, nil
}

// stackBaseOffsetInLayer locates the byte offset (relative to the
// layer-entry slot) at which the aux header stack starts. Two
// shapes are recognised:
//
//   - The stack is pushed inside a single parser-machine state. We
//     use the push's Offset — already populated by the vocab pass —
//     as the stack's base position. Used by gtp.exts and ipv6.exts
//     whose parser blocks describe the per-iteration extract. A push
//     behind a variable-length skip, or one that leaves other bytes
//     between two entries, has no base the readers can index from.
//   - The stack is declared but never pushed by the parser block;
//     codegen handles the post-primary advance via a variable-trail
//     skip (= knownVariableTails entry) and the stack starts
//     immediately after the primary header. Used by srv6.segments
//     where the SRH wrapper carries a length field that drives the
//     opaque skip.
//
// Multiple stack pushes of the same stack across distinct states
// aren't expected in the bundled vocab and are surfaced as build
// errors so silent miscomputes can't slip in.
func stackBaseOffsetInLayer(spec *vocab.ProtocolSpec, stackName string, fp *ast.FieldPath) (int, error) {
	psm := spec.ParseStateMachine
	if psm == nil {
		return 0, errorf(fp.Pos, "protocol %q has no parser machine to locate stack %q", spec.Name, stackName)
	}
	offset := -1
	for i, st := range psm.States {
		for _, ex := range st.Extracts {
			if ex.IsStackPush && ex.StackName == stackName {
				if ex.Offset == vocab.UnknownDist {
					return 0, errorf(fp.Pos, "stack %q of protocol %q starts at no fixed offset (state %q pushes it behind a variable-length skip, or on paths of different length); reading its entries is not supported", stackName, spec.Name, st.Name)
				}
				if psm.PushesWithGaps(i) {
					return 0, errorf(fp.Pos, "the entries of stack %q of protocol %q do not follow each other (the loop of state %q consumes other bytes between them); reading its entries is not supported", stackName, spec.Name, st.Name)
				}
				if offset >= 0 && offset != ex.Offset {
					return 0, errorf(fp.Pos, "stack %q is pushed by states at distinct byte offsets (%d vs %d); ambiguous base", stackName, offset, ex.Offset)
				}
				offset = ex.Offset
			}
		}
	}
	if offset >= 0 {
		return offset, nil
	}
	// No state pushes the stack: the spec must carry a @kunai_layout
	// annotation that anchored the base at load-time. Otherwise the
	// vocab loader's validateDeclareOnlyStacks would have rejected
	// the spec — reaching here without an entry would be a loader
	// bug, so error loudly rather than fall back to a possibly-
	// aliased "after primary" guess.
	if layout, ok := spec.StackLayouts[stackName]; ok {
		return layout.BaseByteOff, nil
	}
	return 0, errorf(fp.Pos, "stack %q in protocol %q has no @kunai_layout annotation; declare-only aux stacks queried via the 3-part top-level path need an explicit base anchor", stackName, spec.Name)
}

// resolveStackIndex turns an ast.IndexExpr into ir.StackIndex,
// validating that static indices fall within the stack capacity.
// Dynamic indices point at a primary-header field of the same protocol
// (spec checkDynamicIndex); implementation-specific width/alignment
// limits (1-byte sources) and the runtime capacity check are enforced
// by codegen on surviving references.
func (r *resolver) resolveStackIndex(layer *ir.LayerInstance, stackName string, idx *ast.IndexExpr, capacity int, fp *ast.FieldPath) (*ir.StackIndex, error) {
	if idx.IsInt {
		if idx.Int >= uint64(capacity) {
			return nil, errorf(fp.Pos, "static index %d exceeds stack capacity %d", idx.Int, capacity)
		}
		return &ir.StackIndex{Capacity: capacity, IsStatic: true, Static: idx.Int}, nil
	}
	if idx.IsSlice {
		return nil, errorf(fp.Pos, "stack %q does not take a bit-slice", stackName)
	}
	if idx.Field == nil {
		return nil, errorf(fp.Pos, "internal: empty index expression")
	}
	dyn, err := r.resolveQualifiedField(idx.Field)
	if err != nil {
		return nil, err
	}
	if dyn.Aux != nil {
		return nil, errorf(fp.Pos, "dynamic index %q must reference a primary-header field", idx.Field.String())
	}
	if dyn.Slice != nil {
		return nil, errorf(fp.Pos, "dynamic index %q does not take a bit-slice", idx.Field.String())
	}
	if dyn.Layer == nil || dyn.Layer.Spec != layer.Spec {
		return nil, errorf(fp.Pos, "dynamic index %q must reference a primary-header field of %s", idx.Field.String(), layer.Spec.Name)
	}
	if dyn.Field == nil {
		return nil, errorf(fp.Pos, "dynamic index %q resolves to an unsupported field shape", idx.Field.String())
	}
	return &ir.StackIndex{Capacity: capacity, IsStatic: false, Dynamic: dyn}, nil
}

// resolvePrimaryField handles the 2-part case (`<qualifier>.<field>`).
func resolvePrimaryField(layer *ir.LayerInstance, fieldName string, fp *ast.FieldPath) (*ir.FieldRef, error) {
	f, ok := layer.Spec.FindField(fieldName)
	if !ok {
		return nil, errorf(fp.Pos, "protocol %q has no field %q", layer.Spec.Name, fieldName)
	}
	return &ir.FieldRef{Layer: layer, Field: f}, nil
}

// resolveAuxField handles the 3-part case (`<qualifier>.<aux>.<field>`
// or `<qualifier>.<aux>.exists`). The aux name must match a parser
// out parameter declared in the protocol's parser block; the
// trailing field must either be a field of that aux header or the
// special "exists" sentinel that becomes a gating-only check.
//
// When the aux name is a stack rather than a single aux, the field
// is treated as an iteration variable: the returned FieldRef carries
// StackIndex.IsIterator = true, which is only valid inside an
// enclosing `any(...)` / `all(...)` quantifier. bindQuantifiers rejects
// any iterator ref outside an enclosing quantifier. Bracket-form
// predicates do not allow iterator refs (the bracket itself does not
// iterate); resolveBracketPredicate detects iterator refs and returns
// a clear error.
// checkStackNotInOption refuses a stack inside an option named without
// it: it sits behind the option the walk locates and is reached through
// `<option_segment>.<NAME>` (spec resolveRest), indexed or not.
func checkStackNotInOption(layer *ir.LayerInstance, stackName string, stack *vocab.HeaderStack, fp *ast.FieldPath) error {
	if stack.OwnerOption == "" {
		return nil
	}
	return errorf(fp.Pos, "%s.%s is reached through %s.%s.%s", layer.Spec.Name, stackName, layer.Spec.Name, layer.Spec.OptionSegment, strings.ToUpper(stack.OwnerOption))
}

func resolveAuxField(layer *ir.LayerInstance, auxName, tail string, fp *ast.FieldPath) (*ir.FieldRef, error) {
	psm := layer.Spec.ParseStateMachine
	if psm == nil {
		return nil, errorf(fp.Pos, "protocol %q has no auxiliary headers (no parser state machine declares an `out` aux parameter)", layer.Spec.Name)
	}
	if stack, isStack := psm.StackRefs[auxName]; isStack {
		if err := checkStackNotInOption(layer, auxName, stack, fp); err != nil {
			return nil, err
		}
		return resolveAuxStackIterField(layer, stack, auxName, tail, fp)
	}
	auxLayout, ok := psm.AuxLayouts[auxName]
	if !ok {
		return nil, errorf(fp.Pos, "protocol %q has no auxiliary header %q (declare `out <type> %s` in the parser block)", layer.Spec.Name, auxName, auxName)
	}
	if tail == "exists" {
		return &ir.FieldRef{
			Layer: layer,
			Field: nil,
			Aux: &ir.AuxRef{
				OutParam:      auxLayout.OutParam,
				HeaderName:    auxLayout.HeaderName,
				OffsetInLayer: auxLayout.OffsetInLayer,
				HeaderSize:    auxLayout.HeaderSize,
				Gating:        auxLayout.Gating,
			},
		}, nil
	}
	// A vocab.Field for downstream codegen that treats FieldRef.Field as
	// the unit-of-bit-window; it carries Bits so width-aware diagnostics
	// (value-doesn't-fit checks in resolveBracketPredicate) keep working.
	field, bitOff, found := headerField(auxLayout.HeaderRef, tail)
	if !found {
		return nil, errorf(fp.Pos, "auxiliary header %q has no field %q", auxLayout.HeaderName, tail)
	}
	return &ir.FieldRef{
		Layer: layer,
		Field: field,
		Aux: &ir.AuxRef{
			OutParam:      auxLayout.OutParam,
			HeaderName:    auxLayout.HeaderName,
			OffsetInLayer: auxLayout.OffsetInLayer,
			HeaderSize:    auxLayout.HeaderSize,
			Gating:        auxLayout.Gating,
			FieldBitOff:   bitOff,
			FieldBitWidth: field.Bits,
		},
	}, nil
}

// lookupByQualifier resolves a name to a layer. User labels and
// auto-indexed keys live in r.labels; a bare protocol name resolves
// only when the chain can hold exactly one instance of that protocol.
// A layer whose quantifier allows more than one header (`{n,m>1}`, `+`,
// `*`) counts as several instances (T-FieldPrim side condition, D-013):
// the reference must go through an @label, which binds the last matched
// instance (D-018).
func (r *resolver) lookupByQualifier(name string, pos ast.Position) (*ir.LayerInstance, error) {
	if li, ok := r.labels[name]; ok {
		return li, nil
	}
	var found *ir.LayerInstance
	count := 0
	for _, li := range r.flatLayers {
		if li.Spec != nil && li.Spec.Name == name {
			found = li
			count++
		}
	}
	switch {
	case count == 0:
		return nil, errorf(pos, "unknown label or protocol %q", name)
	case count == 1 && matchesNone(found):
		return nil, errorf(pos, "protocol %q is quantified %s and matches no header", name, found.QuantText())
	case count == 1 && !found.CanRepeat():
		return found, nil
	case count == 1:
		return nil, errorf(pos, "protocol %q is ambiguous (quantifier %s may match several headers); qualify with an @label, which names the last one", name, found.QuantText())
	}
	return nil, errorf(pos, "protocol %q is ambiguous (%d instances); qualify with an @label", name, count)
}

// matchesNone reports a `{0,0}` layer, which no bare name can read.
func matchesNone(l *ir.LayerInstance) bool {
	_, max := l.Bounds()
	return max == 0
}
