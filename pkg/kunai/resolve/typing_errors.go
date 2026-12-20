package resolve

import (
	"fmt"
	"strings"

	"github.com/takehaya/bpf-ninja/pkg/kunai/ast"
	"github.com/takehaya/bpf-ninja/pkg/kunai/ir"
)

// typing_errors.go centralises the diagnostic messages produced by the
// type-system checks (docs/ja/dsl-types.md §8). Keeping the format in
// one place makes it cheap to keep error wording consistent and makes
// substring-based test fixtures less brittle than scattered fmt
// calls.

// errFitInField is the bracket-predicate / where-literal-cmp variant:
// the field name is known, so we surface "<field>" in the message to
// help the user spot which side of the comparison overflows.
func errFitInField(pos ast.Position, value uint64, bits int, protoName, fieldName string) error {
	return errorf(pos, "value %d does not fit in %d-bit field %s.%s", value, bits, protoName, fieldName)
}

// errFitInArith is the where-clause arithmetic variant: target width
// is derived from the surrounding arith expression rather than a
// specific field, so we identify the arithmetic context instead.
func errFitInArith(pos ast.Position, value uint64, bits int) error {
	return errorf(pos, "value %d does not fit in bit<%d> (in arithmetic context)", value, bits)
}

// errStaticDivZero reports a literal `0` divisor on `/` or `%`.
func errStaticDivZero(pos ast.Position, op ast.ArithOp) error {
	name := "division"
	if op == ast.ArithMod {
		name = "modulo"
	}
	return errorf(pos, "%s by zero", name)
}

// errLiteralFieldShape covers `<network-literal> ⨀ <field>` where the
// field's effective width does not match the literal's natural shape
// (IPv4=32, IPv6=128, MAC=48, CIDR4=32, CIDR6=128). The field
// reference carries the layer + field metadata that frame the
// diagnostic; a sliced field is printed with its slice
// (`ipv6.dst[64:128] is bit<64>`).
func errLiteralFieldShape(pos ast.Position, kindLabel string, want int, ref *ir.FieldRef) error {
	return errorf(pos, "%s literal needs a bit<%d> field; %s is bit<%d>", kindLabel, want, fieldRefPath(ref), ref.EffectiveBits())
}

// fieldRefPath renders a field reference the way a where clause names
// it: `<layer>.<field>`, `<layer>.<aux>.<field>` for an aux field, with
// a trailing `[lo:hi]` when sliced. A stack element carries its index,
// `[N]` or `[<layer>.<field>]` (an any/all iterator has none), and a
// stack inside an option is reached through `<option_segment>.<NAME>`.
// A labelled layer is named by its label, which is the only qualifier
// that is unambiguous for it.
func fieldRefPath(ref *ir.FieldRef) string {
	path := ref.Layer.Spec.Name
	if ref.Layer.Label != "" {
		path = ref.Layer.Label
	}
	if aux := ref.Aux; aux != nil {
		if aux.OwnerOption != nil {
			path += "." + ref.Layer.Spec.OptionSegment + "." + strings.ToUpper(aux.OwnerOption.OutParam)
		}
		path += "." + aux.OutParam
		switch s := aux.Stack; {
		case s == nil:
		case s.IsStatic:
			path += fmt.Sprintf("[%d]", s.Static)
		case s.Dynamic != nil:
			path += "[" + fieldRefPath(s.Dynamic) + "]"
		}
	}
	if ref.Field != nil {
		path += "." + ref.Field.Name
	}
	if ref.Slice != nil {
		path += fmt.Sprintf("[%d:%d]", ref.Slice.Lo, ref.Slice.Hi)
	}
	return path
}

// errUnknownActionLiteral fires when a where clause names an XDP_*
// symbol that is not in caps.Action. The host-supplied keyset is
// stable per Compile, so we only emit the count rather than echoing
// every entry.
func errUnknownActionLiteral(pos ast.Position, name string, accepted int) error {
	return errorf(pos, "unknown action %q (host accepts %d symbols)", name, accepted)
}

// errOrderedNotAllowed reports an ordered comparison (<, ≤, >, ≥) on
// a kind that lacks a natural total order — Bool, CIDR, Action.
// dsl-types.md §6.2 forbids these. Used by the resolver to mirror
// the parser-side reject for defence in depth.
func errOrderedNotAllowed(pos ast.Position, op ast.CmpOp, kind string) error {
	return errorf(pos, "ordered comparison %s not allowed for %s (%s supports only == and !=)", op, kind, kind)
}

// errArithOverflowSuspect reports an F1 strict-arith violation:
// two-field `+` / `*` whose result almost certainly wraps at the
// field's natural width. Only fires under
// resolve.Options.StrictArithLint.
func errArithOverflowSuspect(pos ast.Position, op ast.ArithOp) error {
	return errorf(pos, "arith %s on two field operands likely overflows the result width (StrictArithLint); cast or rewrite to make the wrap intent explicit", op)
}

// errArithUnderflowSuspect reports an F1 strict-arith violation
// for `field - field` where the RHS is at least as wide as the LHS,
// so the result can underflow into the high bits.
func errArithUnderflowSuspect(pos ast.Position, lhsBits, rhsBits int) error {
	return errorf(pos, "arith - on two field operands (LHS bit<%d>, RHS bit<%d>) likely underflows: RHS is at least as wide as LHS (StrictArithLint)", lhsBits, rhsBits)
}

// errNoNamedConsts rejects a bare identifier used as a bracket value of
// a field whose type is not an enum (`tcp[dport == true]`,
// `tcp[dport == SYN]`).
func errNoNamedConsts(pos ast.Position, name string, ref *ir.FieldRef) error {
	return errorf(pos, "%s has no named constants, so %q is not a predicate value for it. predicate values are integer/IPv4/IPv6/MAC/CIDR/range literals, or a constant of the field's enum. for boolean coercion of an integer field, use 'where <proto>.<field> != 0'", fieldRefPath(ref), name)
}

// errWhereNoNamedConsts is errNoNamedConsts for a where comparison
// (`where tcp.sport == dport`, `where tcp.dport == XDP_DROP`). There a
// bare name is most often a field whose qualifier was forgotten, so the
// message says both: it is not a field reference, and the field next to
// it has no named constants it could stand for.
func errWhereNoNamedConsts(pos ast.Position, name string, ref *ir.FieldRef) error {
	return errorf(pos, "%q is not a field reference (a field in a where clause is qualified: '<proto>.<field>' or '<label>.<field>'), and %s has no named constants it could stand for", name, fieldRefPath(ref))
}

// errUnqualifiedFieldPath rejects a one-segment path where a where
// clause needs a qualified field.
func errUnqualifiedFieldPath(pos ast.Position, path string) error {
	return errorf(pos, "field path %q must be qualified (e.g. 'ipv4.src' or '<label>.<field>')", path)
}

// errUnknownNamedConst rejects an identifier the field's enum does not
// declare, listing the names it does.
func errUnknownNamedConst(pos ast.Position, name string, ref *ir.FieldRef) error {
	names := make([]string, len(ref.Field.Enum.Consts))
	for i, c := range ref.Field.Enum.Consts {
		names[i] = c.Name
	}
	return errorf(pos, "%s has no named constant %q (enum %s declares: %s)", fieldRefPath(ref), name, ref.Field.Enum.Name, strings.Join(names, ", "))
}

// errNamedConstOnSlice rejects a named constant next to a bit-sliced
// field: the constant is a value of the whole field, not of a part.
func errNamedConstOnSlice(pos ast.Position, name string, ref *ir.FieldRef) error {
	return errorf(pos, "named constant %q cannot be used with the bit-slice %s: a named constant is a value of the whole field. write the integer instead", name, fieldRefPath(ref))
}

// errAmbiguousNamedConst rejects a named constant in a where comparison
// whose fields do not share one enum, so the name has no single meaning.
func errAmbiguousNamedConst(pos ast.Position, name string, a, b *ir.FieldRef) error {
	return errorf(pos, "named constant %q is ambiguous: %s and %s in this comparison do not have the same named constants. compare each field in its own comparison, or write the integer", name, fieldRefPath(a), fieldRefPath(b))
}
