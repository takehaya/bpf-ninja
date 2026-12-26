// Set filters: `--arg-filter "@NAME"` references a named pinned-map set
// (see internal/setmap) and passes when the composite key built from the
// target function's arguments exists in the map. Resolution is per attach
// target because the same param name can sit at a different arg index in
// different functions — the same reason plain arg-filters resolve per
// target.
package filter

import (
	"fmt"
	"strings"

	"github.com/cilium/ebpf"

	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/setmap"
)

// SetKeyField binds one key-struct member to a fentry arg of one target
// function.
type SetKeyField struct {
	FieldName   string // BTF member name in the key struct
	FieldOff    uint32 // byte offset within the key
	FieldSize   uint32 // 1/2/4/8
	ParamName   string
	ParamIdx    int // per-target arg index
	ParamSize   uint32
	ParamSigned bool   // sign-extend a narrow signed arg into the key field
	Deref       bool   // Read a pointer member or scalar pointee
	Offset      uint32 // Byte offset in the pointee; within the argument, without Deref, for status.flags
	// ThroughOpaque marks a member path through a bpf_* struct, which a
	// recording capture does not record.
	ThroughOpaque bool
}

// SetFilter is one "@NAME" reference resolved against one target's
// params. Map is borrowed from the setmap.Set (the CLI owns its
// lifetime); it must stay open until the tracing program is loaded.
type SetFilter struct {
	SetName  string
	Map      *ebpf.Map
	KeySize  uint32
	Fields   []SetKeyField
	TagWidth uint32 // value tag field width (1/2/4/8)
	StateOff int    // value state field offset, -1 = layout has none
}

// StatArg is a sum's operand resolved against one target's BTF.
type StatArg struct {
	Param     attach.FuncParamInfo
	BigEndian bool
}

// TargetFilters binds the argument conditions and sums to one target.
// StatArgs is indexed by sum column. Other columns use lengths or Kunai results.
type TargetFilters struct {
	Args     []ArgFilter
	Sets     []SetFilter
	StatArgs map[int]StatArg
}

// Empty reports whether the target has no filters at all.
func (tf TargetFilters) Empty() bool {
	return len(tf.Args) == 0 && len(tf.Sets) == 0
}

// SplitFilterExprs partitions --arg-filter values into set references
// ("@name") and plain filter expressions.
func SplitFilterExprs(exprs []string) (refs, plain []string) {
	for _, e := range exprs {
		if name, ok := strings.CutPrefix(e, "@"); ok {
			refs = append(refs, name)
		} else {
			plain = append(plain, e)
		}
	}
	return refs, plain
}

// ResolveSetFilters binds each referenced set's key fields to the
// target's function params. Every key field must resolve (full-key rule):
// through the set's explicit key(...) mapping when given, else implicitly
// by field name.
func ResolveSetFilters(sets []*setmap.Set, refs []string, params []attach.FuncParamInfo) ([]SetFilter, error) {
	byName := map[string]*setmap.Set{}
	for _, s := range sets {
		byName[s.Name] = s
	}

	var out []SetFilter
	for _, ref := range refs {
		s, ok := byName[ref]
		if !ok {
			if strings.ContainsAny(ref, ">.[") {
				return nil, fmt.Errorf("@%s: member syntax is not supported in set references", ref)
			}
			return nil, fmt.Errorf("@%s: no such set (define it with --set %q)", ref, ref+"=/sys/fs/bpf/...")
		}
		sf, err := resolveSetFilter(s, ref, params)
		if err != nil {
			return nil, err
		}
		out = append(out, sf)
	}
	return out, nil
}

// resolveSetFilter binds every key field of the set referenced as ref to
// the target's params.
func resolveSetFilter(s *setmap.Set, ref string, params []attach.FuncParamInfo) (SetFilter, error) {
	// source per key field: explicit mapping wins, else field name.
	// (OpenSet has already reconciled a scalar key's synthetic name
	// with the mapping's field name, so field lookups are uniform.)
	srcFor := map[string]string{}
	for _, m := range s.Mapping {
		if _, ok := s.Def.Field(m.Field); !ok {
			return SetFilter{}, fmt.Errorf("@%s: key(...) names field %q but the map key has: %s", ref, m.Field, keyFieldList(s.Def))
		}
		srcFor[m.Field] = m.Source
	}

	sf := SetFilter{
		SetName: s.Name, Map: s.Def.Map, KeySize: s.Def.KeySize,
		TagWidth: s.Def.TagWidth(), StateOff: s.Def.StateOff(),
	}
	for _, f := range s.Def.Fields {
		src, mapped := srcFor[f.Name]
		field, err := resolveSetKeyField(ref, f, src, mapped, params)
		if err != nil {
			return SetFilter{}, err
		}
		sf.Fields = append(sf.Fields, field)
	}
	return sf, nil
}

// resolveSetKeyField binds key field f of the set referenced as ref to an
// arg: to src when the set's key(...) mapping names one (mapped), else to
// the param or the unique pointer member named like the field.
func resolveSetKeyField(ref string, f setmap.KeyField, src string, mapped bool, params []attach.FuncParamInfo) (SetKeyField, error) {
	if f.IsBytes || f.Size > 8 {
		return SetKeyField{}, fmt.Errorf("@%s: key field %s is an ipv6 / %d-byte byte string — scalar --arg-filter supports integer fields (1/2/4/8 bytes); match %s in the packet DSL with `in @%s`", ref, f.Name, f.Size, f.Name, ref)
	}
	if !mapped {
		src = "arg:" + f.Name // implicit match by name
	}
	paramName := strings.TrimPrefix(src, "arg:")
	p, err := attach.ResolveArg(paramName, params)
	if !mapped && err != nil {
		// Without an explicit mapping, a unique same-name member is
		// useful for typed key/value hooks. Never guess on ambiguity.
		matches := sameNameMembers(f.Name, params)
		if len(matches) > 1 {
			return SetKeyField{}, fmt.Errorf("@%s: key field %s matches multiple pointer members; use key(%s=arg:<expression>)", ref, f.Name, f.Name)
		}
		if len(matches) == 1 {
			p, err = matches[0], nil
			paramName = p.Name
		}
	}
	if err != nil {
		return SetKeyField{}, fmt.Errorf("@%s: key field %s needs arg %q (see --list-params); map it with key(%s=arg:<expression>): %w", ref, f.Name, paramName, f.Name, err)
	}
	if p.Size > f.Size {
		return SetKeyField{}, fmt.Errorf("@%s: arg %s (u%d) is wider than key field %s (u%d) — truncation is not supported", ref, paramName, p.Size*8, f.Name, f.Size*8)
	}
	return SetKeyField{
		FieldName: f.Name, FieldOff: f.Off, FieldSize: f.Size,
		ParamName: paramName, ParamIdx: p.Index, ParamSize: p.Size, ParamSigned: p.Signed,
		Deref: p.Deref, Offset: p.Offset, ThroughOpaque: p.ThroughOpaque,
	}, nil
}

// sameNameMembers lists what a key field named name could read through the
// pointer params: the member of that name in each pointee, and the pointee
// of a scalar pointer param of that name.
func sameNameMembers(name string, params []attach.FuncParamInfo) []attach.FuncParamInfo {
	var matches []attach.FuncParamInfo
	for _, ptr := range params {
		if ptr.Kind == "" {
			continue
		}
		if member, e := attach.ResolveArg(ptr.Name+"->"+name, params); e == nil {
			matches = append(matches, member)
		}
		if ptr.Name == name {
			if scalar, e := attach.ResolveArg(ptr.Name+"[0]", params); e == nil {
				matches = append(matches, scalar)
			}
		}
	}
	return matches
}

func keyFieldList(d *setmap.Definition) string {
	names := make([]string, len(d.Fields))
	for i, f := range d.Fields {
		names[i] = f.Name
	}
	return strings.Join(names, ", ")
}
