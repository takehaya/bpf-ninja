package resolve

import (
	"slices"

	"github.com/takehaya/bpf-ninja/pkg/kunai/ast"
	"github.com/takehaya/bpf-ninja/pkg/kunai/ir"
)

// resolveBracketPredicate handles a predicate inside a layer's `[...]`
// list. The field is unqualified (single-name) for primary fields,
// two-part `<aux>.<field>` / `<stack>[N].<field>` for auxiliary access,
// or three-/four-part `<option_segment>.<NAME>.<field>` /
// `<option_segment>.<NAME>.<stack>[N].<field>` for option access,
// always scoped to the owning layer.
func (r *resolver) resolveBracketPredicate(ap *ast.Predicate, layer *ir.LayerInstance) (*ir.Predicate, error) {
	if ap == nil {
		return nil, errorf(ast.Position{}, "internal: nil predicate")
	}
	if ap.Kind == ast.PredValid {
		return resolveBracketValid(ap, layer)
	}
	field, err := r.resolveUnqualifiedField(ap.Field, layer)
	if err != nil {
		return nil, err
	}
	if err := checkBracketStackIndex(ap, field); err != nil {
		return nil, err
	}
	// A named constant of the field's enum becomes the integer it
	// stands for in the IR; the AST keeps the name as written.
	value, list := ap.Value, ap.List
	switch ap.Kind {
	case ast.PredInSet:
		err = checkBracketInSet(ap, field, layer)
	case ast.PredCmp:
		if ap.Value == nil {
			return nil, errorf(ap.Pos, "internal: nil predicate value")
		}
		if value, err = namedConstValue(field, ap.Value); err == nil {
			err = checkBracketCmp(ap, value, field, layer)
		}
	case ast.PredIn:
		list, err = resolveBracketIn(ap, field, layer)
	}
	if err != nil {
		return nil, err
	}
	rp := &ir.Predicate{
		Kind:    ap.Kind,
		Field:   field,
		Op:      ap.Op,
		Value:   value,
		List:    list,
		SetName: ap.SetName,
		Pos:     ap.Pos,
	}
	// PredInSet is wired in codegen (emitInSetPredicate); it needs the
	// host's SetSlotResolver, which the resolver does not carry, so its
	// set-existence / field checks happen there, not here.
	return rp, nil
}

// resolveBracketValid resolves the standalone `[<option segment>.valid]`
// predicate, which names the layer rather than a field.
func resolveBracketValid(ap *ast.Predicate, layer *ir.LayerInstance) (*ir.Predicate, error) {
	// `[options.valid]`: the same rule as `where <layer>.options.valid`.
	if ap.Field == nil || len(ap.Field.Parts) == 0 {
		return nil, errorf(ap.Pos, "internal: empty options.valid field path")
	}
	if hasIndexAt(ap.Field, 0) {
		return nil, errorf(ap.Pos, "%q in %s.valid does not take an index", ap.Field.Parts[0], ap.Field.String())
	}
	seg := ""
	if len(ap.Field.Parts) == 1 {
		seg = ap.Field.Parts[0]
	}
	if err := checkOptionsValid(layer, seg, ap.Field.String(), ap.Pos); err != nil {
		return nil, err
	}
	return &ir.Predicate{Kind: ast.PredValid, Field: &ir.FieldRef{Layer: layer}, Pos: ap.Pos}, nil
}

// checkBracketStackIndex requires a static `[N]` index on a bracket
// predicate's field when it is an element of an aux header stack.
func checkBracketStackIndex(ap *ast.Predicate, field *ir.FieldRef) error {
	// A bracket predicate reads a single field at a compile-time-constant
	// offset, so a stack access must carry a static `[N]` index. The
	// index-less iterator form (`any()/all()`) and a dynamic index
	// (`segments[srv6.last_entry]`, a runtime offset only `where` emits) are
	// both non-static; branch only for the more specific diagnostic.
	if stk := field.Aux; stk != nil && stk.Stack != nil && !stk.Stack.IsStatic {
		if stk.Stack.IsIterator {
			return errorf(ap.Pos, "auxiliary header stack %q needs an index inside a bracket predicate (use `[N]` or wrap in `any(...)` / `all(...)`)", stk.OutParam)
		}
		return errorf(ap.Pos, "auxiliary header stack %q requires a constant index inside a bracket predicate (a dynamic index needs a `where` clause)", stk.OutParam)
	}
	return nil
}

// checkBracketInSet checks an `in @set` predicate: the owning layer is
// mandatory and the field has a set-key width.
func checkBracketInSet(ap *ast.Predicate, field *ir.FieldRef, layer *ir.LayerInstance) error {
	// `in @set` extracts the field into a host key buffer that the host
	// looks up unconditionally after the filter. That is only correct if
	// the predicate is always evaluated on the accept path, so the owning
	// layer must be mandatory: a `?` / `*` / `+` / `{n,m}` layer that is
	// absent would leave the buffer unwritten and the lookup would match
	// the wrong (zeroed) key. (Alternation members are rejected in
	// resolveAlternation.)
	if layer.Quant != ast.QuantOne {
		return errorf(ap.Pos, "`in @%s` is only supported on a mandatory layer; %q here is optional/repeated (quantifier %s)", ap.SetName, layer.Spec.Name, layer.QuantText())
	}
	// A set key is a declared width: at most 64 bits, or the whole 128-bit
	// field ([0:128] included). A slice between them has no key type; the
	// spec types it as an error in checkPred, and so does the resolver.
	if field.Slice != nil {
		if bits := field.Slice.Hi - field.Slice.Lo; bits > 64 && bits < 128 {
			return errorf(ap.Pos, "`in @%s`: %s.%s[%d:%d] is a %d-bit slice; a set key is at most 64 bits unless it is the whole 128-bit field", ap.SetName, layer.Spec.Name, field.Field.Name, field.Slice.Lo, field.Slice.Hi, bits)
		}
	}
	return nil
}

// checkBracketCmp types the literal v of a comparison predicate (a named
// constant already replaced by its integer) against its field.
func checkBracketCmp(ap *ast.Predicate, v *ast.Value, field *ir.FieldRef, layer *ir.LayerInstance) error {
	// Bracket-predicate fit check: an integer literal must fit the
	// field's effective bit width (dsl-types.md §7.2) and a network
	// literal must match it exactly (§7.5), as in a where clause.
	// Delegated to the typing helpers so each rule lives in one place.
	if v != nil && v.Kind == ast.ValRange {
		return errorf(ap.Pos, "range literal %s is only valid in `in [...]` (%s.%s)", v.Raw, layer.Spec.Name, field.Field.Name)
	}
	// A CIDR is a set of addresses and has no order (spec checkValue:
	// "ordered comparison on a cidr literal"); the hosts and MACs
	// order as the number of their wire bytes and pass.
	if v != nil && v.Kind == ast.ValCIDR && ap.Op != ast.CmpEq && ap.Op != ast.CmpNeq {
		return errOrderedNotAllowed(ap.Pos, ap.Op, "CIDR")
	}
	return checkBracketLiteral(field, v, layer.Spec.Name, ap.Pos)
}

// resolveBracketIn types every alternative of an `in [...]` predicate
// against its field, one alternative after the other in source order: a
// named constant is replaced by its integer, then the literal narrows
// against the field. The first alternative that fails is the one
// reported, as in the spec (`[256, NOPE]` reports 256). The result is a
// new slice when any alternative was a named constant.
func resolveBracketIn(ap *ast.Predicate, field *ir.FieldRef, layer *ir.LayerInstance) ([]*ast.Value, error) {
	if len(ap.List) == 0 {
		return nil, errorf(ap.Pos, "'in' predicate needs at least one alternative")
	}
	out := ap.List
	for i, v := range ap.List {
		if v == nil {
			return nil, errorf(ap.Pos, "internal: nil alternative in 'in' predicate")
		}
		nv, err := namedConstValue(field, v)
		if err != nil {
			return nil, err
		}
		if err := checkBracketLiteral(field, nv, layer.Spec.Name, ap.Pos); err != nil {
			return nil, err
		}
		if nv != v {
			if &out[0] == &ap.List[0] {
				out = slices.Clone(ap.List)
			}
			out[i] = nv
		}
	}
	return out, nil
}

// checkBracketLiteral types one literal of a bracket predicate against
// its field: the fit check for integers and ranges, the width-shape
// check for addresses and CIDRs (Lean `checkPred` uses the same
// sliced width for both).
func checkBracketLiteral(field *ir.FieldRef, v *ast.Value, layerName string, pos ast.Position) error {
	if isNetworkLiteral(v) {
		return checkLiteralWidthShape(field, v, pos)
	}
	return checkBracketIntFit(field, v, layerName, pos)
}

// checkOptionsValid is the typing rule of `.valid` in a where clause and
// in a bracket alike (spec D-029): the layer has a declared option region
// whose faults are skipped, and `seg` is its option segment. `path` is the
// written path before `.valid`, for the message.
func checkOptionsValid(layer *ir.LayerInstance, seg, path string, pos ast.Position) error {
	if _, ok := layer.Spec.SkipsRegionFault(); !ok {
		return errorf(pos, "%s has no option region whose faults are skipped; %s.valid needs one (@kunai_option_region[on_fault=skip])", layer.Spec.Name, path)
	}
	if seg != layer.Spec.OptionSegment {
		return errorf(pos, "%s.valid: the option segment of %s is %q", path, layer.Spec.Name, layer.Spec.OptionSegment)
	}
	return nil
}

// namedConstValue returns v unless it is a bare identifier, which must
// name a constant of the field's `enum bit<N>` (`tcp[flags == SYN]`):
// then it returns the integer literal the name stands for. The literal
// is a new Value, so the AST keeps the identifier as written. Any other
// identifier (`tcp[dport == true]`, `tcp[dport == SYN]`) is a typing
// error with the value's position.
func namedConstValue(field *ir.FieldRef, v *ast.Value) (*ast.Value, error) {
	if v == nil || v.Kind != ast.ValIdent {
		return v, nil
	}
	n, err := lookupNamedConst(field, v.Ident, v.Pos)
	if err != nil {
		return nil, err
	}
	return &ast.Value{Kind: ast.ValInt, Int: n, Raw: v.Raw, Pos: v.Pos}, nil
}

// lookupNamedConst is the one rule for a named constant against a
// single field: the field is whole (not bit-sliced), its type is an
// enum, and the enum declares the name (exact, case-sensitive).
func lookupNamedConst(ref *ir.FieldRef, name string, pos ast.Position) (uint64, error) {
	if ref.Slice != nil {
		return 0, errNamedConstOnSlice(pos, name, ref)
	}
	if len(ref.Field.Consts()) == 0 {
		return 0, errNoNamedConsts(pos, name, ref)
	}
	n, ok := ref.Field.FindConst(name)
	if !ok {
		return 0, errUnknownNamedConst(pos, name, ref)
	}
	return n, nil
}

// resolveUnqualifiedField looks up a field path scoped to one
// layer's headers. Single-segment paths bind to the primary header
// (the existing `tcp[dport == 443]` shape). Two-segment paths
// `<aux>.<field>` bind to one of the layer's auxiliary headers (e.g.
// `gtp[opt.next_ext == 0]`), and `<stack>[N].<field>` (e.g.
// `srv6[segments[0].addr in @sids]`) binds to a fixed element of an
// aux header stack. Three- and four-segment paths starting with the
// layer's option segment (`options.<NAME>.<field>` and
// `options.<NAME>.<stack>[N].<field>`) bind to walked options and
// option-internal stacks, mirroring `where` clauses. Deeper paths are
// rejected.
func (r *resolver) resolveUnqualifiedField(fp *ast.FieldPath, layer *ir.LayerInstance) (*ir.FieldRef, error) {
	if fp == nil || len(fp.Parts) == 0 {
		return nil, errorf(ast.Position{}, "empty field path")
	}
	// Detach a trailing bit-slice so the existing dispatch can run on
	// the un-sliced path; reattach to the resolved FieldRef before
	// returning.
	fp, slice, err := detachTrailingSlice(fp)
	if err != nil {
		return nil, err
	}
	var ref *ir.FieldRef
	switch len(fp.Parts) {
	case 1:
		if hasIndexAt(fp, 0) {
			return nil, errorf(fp.Pos, "primary-header field %q does not accept an index", fp.Parts[0])
		}
		name := fp.Parts[0]
		f, ok := layer.Spec.FindField(name)
		if !ok {
			return nil, errorf(fp.Pos, "protocol %q has no field %q", layer.Spec.Name, name)
		}
		ref = &ir.FieldRef{Layer: layer, Field: f}
	case 2:
		if hasIndexAt(fp, 1) {
			return nil, errorf(fp.Pos, "index on trailing field %q is not supported", fp.Parts[1])
		}
		// `<stack>[N].<field>` binds a fixed stack element; the bare
		// `<aux>.<field>` (no index) routes to the single-aux / iterator
		// resolver as before.
		if hasIndexAt(fp, 0) {
			ref, err = r.resolveAuxStackField(layer, fp.Parts[0], indexAt(fp, 0), fp.Parts[1], fp)
		} else {
			ref, err = resolveAuxField(layer, fp.Parts[0], fp.Parts[1], fp)
		}
		if err != nil {
			return nil, err
		}
		if ref.IsExistsCheck() {
			return nil, errorf(fp.Pos, "%s.%s.exists is a Bool atom of a where clause, not a field to compare", layer.Spec.Name, fp.Parts[0])
		}
	case 3, 4:
		ref, err = r.resolveOptionPath(layer, fp)
		if err != nil {
			return nil, err
		}
	default:
		return nil, errorf(fp.Pos, "nested field access %q is not supported inside a predicate", fp.String())
	}
	if slice != nil {
		if err := attachSlice(ref, slice); err != nil {
			return nil, err
		}
	}
	return ref, nil
}

// resolveOptionPath resolves a three- or four-segment bracket path that
// names an option of the layer through its option segment.
func (r *resolver) resolveOptionPath(layer *ir.LayerInstance, fp *ast.FieldPath) (*ir.FieldRef, error) {
	// `<option_segment>.<NAME>.<field>` and
	// `<option_segment>.<NAME>.<stack>[N].<field>` name an option the
	// walk locates, as a where clause does after its protocol head
	// (spec resolveRest); the bare `<aux>.<field>` above is the short
	// form of the first.
	if fp.Parts[0] != layer.Spec.OptionSegment {
		return nil, errorf(fp.Pos, "nested field access %q is not supported inside a predicate", fp.String())
	}
	for _, i := range []int{0, 1, len(fp.Parts) - 1} {
		if hasIndexAt(fp, i) {
			return nil, errorf(fp.Pos, "%q in %s does not take an index", fp.Parts[i], fp.String())
		}
	}
	if len(fp.Parts) == 3 {
		if fp.Parts[2] == "exists" {
			return nil, errorf(fp.Pos, "%s.%s.%s.exists is a Bool atom of a where clause, not a field to compare", layer.Spec.Name, fp.Parts[0], fp.Parts[1])
		}
		return resolveOptionField(layer, fp.Parts[1], fp.Parts[2], fp)
	}
	return r.resolveOptionStackField(layer, fp.Parts[1], fp.Parts[2], indexAt(fp, 2), fp.Parts[3], fp)
}
