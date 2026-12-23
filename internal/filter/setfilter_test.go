package filter

import (
	"strings"
	"testing"

	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/setmap"
)

func flowSet(mapping []setmap.MapEntry) *setmap.Set {
	return &setmap.Set{
		SpecRef: setmap.SpecRef{Name: "flows", Mapping: mapping},
		Def: &setmap.Definition{
			KeySize: 16,
			Fields: []setmap.KeyField{
				{Name: "imsi", Off: 0, Size: 8},
				{Name: "teid", Off: 8, Size: 4},
			},
			ValFields: []setmap.KeyField{{Name: setmap.ValFieldTag, Off: 0, Size: 4}},
		},
	}
}

var ulParams = []attach.FuncParamInfo{
	{Name: "imsi", Index: 1, Size: 8},
	{Name: "teid", Index: 2, Size: 4},
}

func TestSplitFilterExprs(t *testing.T) {
	refs, plain := SplitFilterExprs([]string{"imsi=5", "@subs", "teid>=7", "@cells"})
	if len(refs) != 2 || refs[0] != "subs" || refs[1] != "cells" {
		t.Errorf("refs = %v", refs)
	}
	if len(plain) != 2 || plain[0] != "imsi=5" {
		t.Errorf("plain = %v", plain)
	}
}

func TestResolveSetFiltersImplicit(t *testing.T) {
	sf, err := ResolveSetFilters([]*setmap.Set{flowSet(nil)}, []string{"flows"}, ulParams)
	if err != nil {
		t.Fatalf("ResolveSetFilters: %v", err)
	}
	if len(sf) != 1 || len(sf[0].Fields) != 2 {
		t.Fatalf("resolved = %+v", sf)
	}
	f := sf[0].Fields[0]
	if f.FieldName != "imsi" || f.ParamIdx != 1 || f.FieldOff != 0 || f.FieldSize != 8 {
		t.Errorf("imsi field = %+v", f)
	}
	f = sf[0].Fields[1]
	if f.FieldName != "teid" || f.ParamIdx != 2 || f.FieldOff != 8 || f.FieldSize != 4 {
		t.Errorf("teid field = %+v", f)
	}
}

func TestResolveSetFiltersDottedName(t *testing.T) {
	ref, err := setmap.ParseSetSpec("flows.prod=/sys/fs/bpf/flows")
	if err != nil {
		t.Fatal(err)
	}
	set := flowSet(nil)
	set.SpecRef = ref
	filters, err := ResolveSetFilters([]*setmap.Set{set}, []string{"flows.prod"}, ulParams)
	if err != nil {
		t.Fatalf("existing dotted set name rejected: %v", err)
	}
	if len(filters) != 1 || filters[0].SetName != "flows.prod" || len(filters[0].Fields) != 2 {
		t.Fatalf("resolved = %+v", filters)
	}
}

func TestResolveSetFiltersExplicitMapping(t *testing.T) {
	// key field imsi sourced from a differently-named arg.
	set := flowSet([]setmap.MapEntry{{Field: "imsi", Source: "arg:subscriber"}})
	params := []attach.FuncParamInfo{
		{Name: "subscriber", Index: 1, Size: 8},
		{Name: "teid", Index: 2, Size: 4},
	}
	sf, err := ResolveSetFilters([]*setmap.Set{set}, []string{"flows"}, params)
	if err != nil {
		t.Fatalf("ResolveSetFilters: %v", err)
	}
	if sf[0].Fields[0].ParamName != "subscriber" || sf[0].Fields[0].ParamIdx != 1 {
		t.Errorf("explicit mapping field = %+v", sf[0].Fields[0])
	}
}

func TestResolveSetFiltersErrors(t *testing.T) {
	// unknown set name
	if _, err := ResolveSetFilters(nil, []string{"nope"}, ulParams); err == nil || !strings.Contains(err.Error(), "no such set") {
		t.Errorf("unknown set err = %v", err)
	}
	// missing param → mentions the field and the fix
	params := []attach.FuncParamInfo{{Name: "imsi", Index: 1, Size: 8}} // no teid
	if _, err := ResolveSetFilters([]*setmap.Set{flowSet(nil)}, []string{"flows"}, params); err == nil || !strings.Contains(err.Error(), "teid") {
		t.Errorf("missing param err = %v", err)
	}
	// arg wider than field → truncation rejected
	wide := []attach.FuncParamInfo{
		{Name: "imsi", Index: 1, Size: 8},
		{Name: "teid", Index: 2, Size: 8}, // u64 arg into u32 field
	}
	if _, err := ResolveSetFilters([]*setmap.Set{flowSet(nil)}, []string{"flows"}, wide); err == nil || !strings.Contains(err.Error(), "truncation") {
		t.Errorf("truncation err = %v", err)
	}
	// mapping names a field the key doesn't have
	bad := flowSet([]setmap.MapEntry{{Field: "bogus", Source: "arg:imsi"}})
	if _, err := ResolveSetFilters([]*setmap.Set{bad}, []string{"flows"}, ulParams); err == nil || !strings.Contains(err.Error(), "bogus") {
		t.Errorf("bad mapping err = %v", err)
	}
}

func TestResolveSetFiltersScalarPositional(t *testing.T) {
	// scalar key with a non-matching BTF name binds positionally via a
	// single-entry mapping. OpenSet reconciles a scalar key's synthetic
	// name with the mapping's field name; represent that post-open state.
	set := &setmap.Set{
		SpecRef: setmap.SpecRef{Name: "subs", Mapping: []setmap.MapEntry{{Field: "imsi", Source: "arg:imsi"}}},
		Def: &setmap.Definition{
			KeySize:   8,
			Fields:    []setmap.KeyField{{Name: "imsi", Off: 0, Size: 8}},
			IsScalar:  true,
			ValFields: []setmap.KeyField{{Name: setmap.ValFieldTag, Off: 0, Size: 4}},
		},
	}
	sf, err := ResolveSetFilters([]*setmap.Set{set}, []string{"subs"}, ulParams)
	if err != nil {
		t.Fatalf("ResolveSetFilters scalar: %v", err)
	}
	if sf[0].Fields[0].ParamName != "imsi" {
		t.Errorf("scalar positional field = %+v", sf[0].Fields[0])
	}
}

func TestResolveSetFiltersRejectsIPv6Key(t *testing.T) {
	params := []attach.FuncParamInfo{{Name: "sid", Index: 1, Size: 8}}
	for _, tc := range []struct {
		name string
		set  *setmap.Set
	}{
		{
			name: "scalar ipv6",
			set: &setmap.Set{
				SpecRef: setmap.SpecRef{Name: "sids"},
				Def: &setmap.Definition{
					KeySize:   16,
					Fields:    []setmap.KeyField{{Name: "sid", Off: 0, Size: 16, IsBytes: true}},
					IsScalar:  true,
					ValFields: []setmap.KeyField{{Name: setmap.ValFieldTag, Off: 0, Size: 4}},
				},
			},
		},
		{
			name: "composite with ipv6",
			set: &setmap.Set{
				SpecRef: setmap.SpecRef{Name: "sids"},
				Def: &setmap.Definition{
					KeySize: 24,
					Fields: []setmap.KeyField{
						{Name: "sid", Off: 0, Size: 16, IsBytes: true},
						{Name: "teid", Off: 16, Size: 4},
					},
					ValFields: []setmap.KeyField{{Name: setmap.ValFieldTag, Off: 0, Size: 4}},
				},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := append(append([]attach.FuncParamInfo{}, params...), attach.FuncParamInfo{Name: "teid", Index: 2, Size: 4})
			_, err := ResolveSetFilters([]*setmap.Set{tc.set}, []string{"sids"}, p)
			if err == nil || !strings.Contains(err.Error(), "ipv6") || !strings.Contains(err.Error(), "byte string") {
				t.Fatalf("expected byte-string rejection error, got %v", err)
			}
		})
	}
	t.Run("ipv6 field rejected before missing param lookup", func(t *testing.T) {
		ipv6Set := &setmap.Set{
			SpecRef: setmap.SpecRef{Name: "sids"},
			Def: &setmap.Definition{
				KeySize:   16,
				Fields:    []setmap.KeyField{{Name: "sid", Off: 0, Size: 16, IsBytes: true}},
				IsScalar:  true,
				ValFields: []setmap.KeyField{{Name: setmap.ValFieldTag, Off: 0, Size: 4}},
			},
		}
		_, err := ResolveSetFilters([]*setmap.Set{ipv6Set}, []string{"sids"}, []attach.FuncParamInfo{{Name: "other", Index: 1, Size: 4}})
		if err == nil || !strings.Contains(err.Error(), "byte string") || strings.Contains(err.Error(), "map it with key(") {
			t.Fatalf("expected immediate byte-string error instead of missing-param hint, got %v", err)
		}
	})
}
