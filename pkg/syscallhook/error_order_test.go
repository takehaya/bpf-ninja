package syscallhook

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/cilium/ebpf/btf"
	"github.com/takehaya/bpf-ninja/pkg/inject"
)

// Validate reports the first failed check of the first failing rule, in a
// fixed order: each case here fails the check it names and, where a rule
// can, the checks after it. wrapped says whether the error wraps the error
// of a helper (parseOps, the map_btf and sites checks, inject.ValidateRaw).
func TestValidateErrorOrder(t *testing.T) {
	longHook := strings.Repeat("h", 200)
	limit := inject.ValidateRaw(Rule{Program: "p", Hook: longHook, Entry: true}.request())
	if limit == nil {
		t.Fatal("inject.ValidateRaw accepted a 200-byte hook name")
	}
	valid := Rule{Program: "p", Hook: "h", Auto: true}
	for _, tc := range []struct {
		name    string
		rules   []Rule
		want    string
		wrapped bool
	}{
		{"no-rules", nil, "at least one injection rule is required", false},
		{"hook-differs before program",
			[]Rule{{Hook: "a", HookPrefix: "b", Auto: true, Func: "f"}},
			`rule 0: hook and hook_prefix are both given and differ ("a" and "b"); keep hook_prefix`, false},
		{"hook-missing before program",
			[]Rule{{Auto: true, Func: "f"}},
			"rule 0: hook_prefix is required", false},
		{"program before filters",
			[]Rule{{Hook: "h", Auto: true, Func: "f", Maps: []string{"m"}}},
			"rule 0: program and one of map, auto, entry, tail_calls or calls are required", false},
		{"kind before filters",
			[]Rule{{Program: "p", Hook: "h", Func: "f", Maps: []string{"m"}}},
			"rule 0: program and one of map, auto, entry, tail_calls or calls are required", false},
		{"filters before maps",
			[]Rule{{Program: "p", Hook: "h", Entry: true, Line: 3, Maps: []string{"m"}, Ops: []string{"bogus"}}},
			"rule 0: func, line, all_matches and site_pcs filter map and cannot be used with auto or without map", false},
		{"filters with auto before ops",
			[]Rule{{Program: "p", Hook: "h", Auto: true, Map: "m", SitePCs: []uint32{1}, Ops: []string{"bogus"}}},
			"rule 0: func, line, all_matches and site_pcs filter map and cannot be used with auto or without map", false},
		{"maps before ops",
			[]Rule{{Program: "p", Hook: "h", Map: "m", Maps: []string{"m"}, Ops: []string{"bogus"}, MapBTF: &MapBTF{}}},
			"rule 0: maps filters auto and needs it", false},
		{"ops parse before ops kind",
			[]Rule{{Program: "p", Hook: "h", Entry: true, Ops: []string{"bogus"}, MapBTF: &MapBTF{}}},
			`rule 0: unknown op "bogus"`, true},
		{"ops kind before map_btf",
			[]Rule{{Program: "p", Hook: "h", Entry: true, Ops: []string{"lookup"}, MapBTF: &MapBTF{}, Sites: &Sites{}}},
			"rule 0: ops applies to the hooks of map or auto", false},
		{"map_btf before auto with map",
			[]Rule{{Program: "p", Hook: "h", Auto: true, Map: "m", MapBTF: &MapBTF{}, Sites: &Sites{}}},
			"rule 0: map_btf.elf is required when map_btf is present", true},
		{"auto with map before sites",
			[]Rule{{Program: "p", Hook: "h", Auto: true, Map: "m", Sites: &Sites{}, StackLowestOffset: json.RawMessage("1")}},
			"rule 0: auto selects every supported lookup; map must be empty", false},
		{"sites before differing rules",
			[]Rule{valid, {Program: "p", Hook: "h", Auto: true, Sites: &Sites{}}},
			"rule 1: sites needs a rule written with hook_prefix; a rule written with hook selects sites with map, func, line, all_matches or site_pcs", true},
		{"differing rules before all_matches",
			[]Rule{valid, valid, {Program: "p", Hook: "h", Map: "m", AllMatches: true, SitePCs: []uint32{1}, StackLowestOffset: json.RawMessage("1")}},
			`rule 2: rules 0 and 2 are for program "p" and differ; only one rule per program is supported`, false},
		{"all_matches before stack_lowest_offset",
			[]Rule{valid, {Program: "q", Hook: "h", Map: "m", AllMatches: true, SitePCs: []uint32{1}, StackLowestOffset: json.RawMessage("1"), LegacyFrameRounding: json.RawMessage("1")}},
			"rule 1: all_matches and site_pcs are mutually exclusive", false},
		{"stack_lowest_offset before frame_rounding",
			[]Rule{{Program: "p", Hook: longHook, Entry: true, StackLowestOffset: json.RawMessage("1"), LegacyFrameRounding: json.RawMessage("1")}},
			"rule 0: stack_lowest_offset is no longer accepted; inject-run takes the stack floor from the verifier; remove the field", false},
		{"frame_rounding before the transform limits",
			[]Rule{{Program: "p", Hook: longHook, Entry: true, LegacyFrameRounding: json.RawMessage("1")}},
			"rule 0: frame_rounding is no longer accepted; inject-run detects the running kernel's frame rounding; remove the field", false},
		{"transform limits",
			[]Rule{valid, {Program: "q", Hook: longHook, Entry: true}},
			fmt.Sprintf("rule 1: %v", limit), true},
		// A repeat of an earlier rule is not checked again, and the first
		// failing rule is the one reported.
		{"first failing rule",
			[]Rule{valid, valid, {Program: "q"}, {Hook: "h"}},
			"rule 2: hook_prefix is required", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := Validate(tc.rules)
			if err == nil || err.Error() != tc.want {
				t.Fatalf("got  %v\nwant %s", err, tc.want)
			}
			if got := errors.Unwrap(err) != nil; got != tc.wrapped {
				t.Fatalf("wraps a helper's error: %t, want %t (%v)", got, tc.wrapped, err)
			}
		})
	}
	if err := Validate([]Rule{valid, {Program: "q", HookPrefix: "h", Hook: "h", Map: "m", Line: 3}, valid}); err != nil {
		t.Fatalf("valid rules: %v", err)
	}
}

// checkHookPrefixKeys reports a hook_prefix key that is empty, null or
// repeated with the index of its rule, and a JSON error wherever the scan
// meets it; ParseConfig decodes the array first, so only a direct call
// reaches the JSON errors.
func TestCheckHookPrefixKeysErrors(t *testing.T) {
	for _, tc := range []struct {
		data, want string
	}{
		{`[]`, ""},
		{`[null,{"hook_prefix":"h","program":"p"}]`, ""},
		{`[{"hook":"h"},{"Hook_Prefix":"a","hook_prefix":"b"}]`, "rule 1: hook_prefix is given more than once (keys match in any case)"},
		// The repeat is reported before the empty value of the second key.
		{`[{"hook_prefix":"a","HOOK_PREFIX":""}]`, "rule 0: hook_prefix is given more than once (keys match in any case)"},
		{`[null,null,{"program":"p","hook_prefix":""}]`, "rule 2: hook_prefix is empty; give the prefix or remove the key"},
		{`[{"hook_prefix":null}]`, "rule 0: hook_prefix is empty; give the prefix or remove the key"},
		// The first rule with a bad key is reported.
		{`[{"hook_prefix":""},{"hook_prefix":"a","hook_prefix":"b"}]`, "rule 0: hook_prefix is empty; give the prefix or remove the key"},
	} {
		err := checkHookPrefixKeys([]byte(tc.data))
		if tc.want == "" {
			if err != nil {
				t.Errorf("%s: %v", tc.data, err)
			}
			continue
		}
		if err == nil || err.Error() != tc.want {
			t.Errorf("%s:\n got  %v\nwant %s", tc.data, err, tc.want)
		}
	}
	// The text after the prefix is encoding/json's. Use malformed elements
	// rather than an unclosed outer array: under Go 1.25 json.Decoder.More is
	// false at EOF, and checkHookPrefixKeys runs after ParseConfig has decoded
	// the array.
	for _, data := range []string{``, `[tru`, `[{`, `[{"a"`, `[{"a":`, `[{"a":1`, `[{"a":1,]`, `[{"a":tru}]`, `[{"hook_prefix":"a","hook_prefix":}]`, `[{"hook_prefix":""`, `[null,{"a":1},tru`} {
		err := checkHookPrefixKeys([]byte(data))
		if data == `[{"hook_prefix":""` {
			// The empty key is reported before the end of its rule is read.
			if err == nil || err.Error() != "rule 0: hook_prefix is empty; give the prefix or remove the key" {
				t.Errorf("%s: %v", data, err)
			}
			continue
		}
		if err == nil || !strings.HasPrefix(err.Error(), "injection config: ") || errors.Unwrap(err) == nil {
			t.Errorf("%s: %v, want a wrapped JSON error", data, err)
		}
	}
}

// parseProgAttr reports the first failed check of an attr, in the order of
// the fields it reads.
func TestProgAttrErrorOrder(t *testing.T) {
	set := func(b []byte, fields ...[2]uint32) []byte {
		for _, f := range fields {
			put32(b, int(f[0]), f[1])
		}
		return b
	}
	// sized is validAttr cut or zero-extended to n bytes.
	sized := func(n int) []byte {
		b := validAttr()
		if n <= len(b) {
			return b[:n]
		}
		return append(b, make([]byte, n-len(b))...)
	}
	for _, tc := range []struct {
		name string
		attr []byte
		want string
	}{
		{"short", set(validAttr(), [2]uint32{4, 0})[:107], "BPF_PROG_LOAD attr is 107 bytes; need at least 108 for BTF metadata"},
		{"no instructions before BTF", set(validAttr(), [2]uint32{4, 0}, [2]uint32{72, 0}), "invalid or oversized instruction count"},
		{"too many instructions", set(validAttr(), [2]uint32{4, maxBuffer/8 + 1}), "invalid or oversized instruction count"},
		{"no BTF before record size", set(validAttr(), [2]uint32{72, 0}, [2]uint32{76, 12}), "program BTF and func_info are required"},
		{"no func_info", set(validAttr(), [2]uint32{88, 0}, [2]uint32{92, 20}), "program BTF and func_info are required"},
		{"func_info record size before line_info", set(validAttr(), [2]uint32{76, 12}, [2]uint32{92, 20}), "unsupported metadata record size 12 (need 8)"},
		{"func_info count before line_info", set(validAttr(), [2]uint32{88, maxBuffer/8 + 1}, [2]uint32{92, 20}), "metadata exceeds 16777216 bytes"},
		{"line_info record size before count", set(validAttr(), [2]uint32{92, 20}, [2]uint32{104, maxBuffer/16 + 1}), "unsupported metadata record size 20 (need 16)"},
		{"line_info count before extensions", set(sized(120), [2]uint32{104, maxBuffer/16 + 1}, [2]uint32{116, 1}), "metadata exceeds 16777216 bytes"},
		{"first extension", set(sized(172), [2]uint32{116, 1}, [2]uint32{128, 1}, [2]uint32{168, 1}), "unsupported PROG_LOAD extension at offset 116"},
		{"extension cut by the attr size", append(sized(128), 0, 0, 1), "unsupported PROG_LOAD extension at offset 128"},
		{"last extension before the tail", set(sized(172), [2]uint32{164, 1 << 24}, [2]uint32{168, 1}), "unsupported PROG_LOAD extension at offset 164"},
		{"tail", set(sized(180), [2]uint32{176, 1 << 24}), "unknown nonzero PROG_LOAD extension"},
	} {
		if err := parseProgAttr(tc.attr); err == nil || err.Error() != tc.want {
			t.Errorf("%s:\n got  %v\nwant %s", tc.name, err, tc.want)
		}
	}
	// Zero bytes after the known fields, and the fields parseProgAttr does not
	// read (log_true_size, fd_array, fd_array_cnt), are accepted at any size.
	for _, n := range []int{108, 117, 131, 152, 168, 169, 200} {
		if err := parseProgAttr(sized(n)); err != nil {
			t.Errorf("%d bytes: %v", n, err)
		}
	}
	if err := parseProgAttr(set(sized(200), [2]uint32{120, 9}, [2]uint32{124, 9}, [2]uint32{140, 9}, [2]uint32{148, 9})); err != nil {
		t.Errorf("fields that pass through: %v", err)
	}
}

// mapType reports, in order: a name without BTF, a name with no sized exact
// match, an ambiguous name, a name that would replace the declared type, a
// missing type, and a size that is unknown, not positive or not the map's.
func TestMapTypeErrorOrder(t *testing.T) {
	u32 := &btf.Int{Name: "u32", Size: 4}
	wide := &btf.Int{Name: "u32", Size: 8}
	record := &btf.Struct{Name: "record", Size: 8}
	b, err := btf.NewBuilder([]btf.Type{u32, wide, record, &btf.Fwd{Name: "opaque"}, &btf.Typedef{Name: "alias", Type: record}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := b.Marshal(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	types, err := btf.LoadSpecFromReader(strings.NewReader(string(blob)))
	if err != nil {
		t.Fatal(err)
	}
	// The declared types of a map are types of the same ELF.
	var loaded *btf.Struct
	if err := types.TypeByName("record", &loaded); err != nil {
		t.Fatal(err)
	}
	record = loaded
	opaque := &btf.Fwd{Name: "opaque"}
	_, unsized := btf.Sizeof(opaque)
	if unsized == nil {
		t.Fatal("btf.Sizeof accepted a forward declaration")
	}
	for _, tc := range []struct {
		name     string
		types    *btf.Spec
		typeName string
		fallback btf.Type
		size     uint32
		side     string
		want     string
	}{
		{"no BTF before the fallback", nil, "record", record, 8, "key", `map types ELF: no BTF for map_btf.key_type "record"`},
		{"unsized name", types, "opaque", record, 8, "value", `map types ELF: map_btf.value_type "opaque" missing or has no sized layout`},
		{"missing name before the size", types, "none", nil, 0, "key", `map types ELF: map_btf.key_type "none" missing or has no sized layout`},
		{"ambiguous before the declared type", types, "u32", record, 8, "key", `map types ELF: ambiguous map_btf.key_type "u32" (2 distinct layouts)`},
		{"declared type before the size", types, "record", u32, 8, "value", `map types ELF: map_btf.value_type "record" would replace the ELF map's declared type "u32"`},
		{"no type", types, "", nil, 8, "value", "map types ELF: map lacks value BTF; select an existing type with map_btf.value_type"},
		{"unsized fallback", nil, "", opaque, 8, "key", fmt.Sprintf("map types ELF: key BTF type has no size: %v", unsized)},
		{"void fallback", nil, "", (*btf.Void)(nil), 0, "key", "map types ELF: key BTF type has no positive size"},
		{"size", types, "alias", nil, 4, "value", "map types ELF: value BTF size mismatch: want 4, got 8"},
		{"declared size", types, "record", record, 4, "value", "map types ELF: value BTF size mismatch: want 4, got 8"},
	} {
		typ, err := mapType(tc.types, tc.typeName, tc.fallback, tc.size, tc.side)
		if typ != nil || err == nil || err.Error() != tc.want {
			t.Errorf("%s: %v,\n got  %v\nwant %s", tc.name, typ, err, tc.want)
		}
	}
	// A name equal to the declared type keeps the declared type itself; an
	// undeclared side gets the named type of the ELF.
	if typ, err := mapType(types, "alias", record, 8, "value"); err != nil || typ != btf.Type(record) {
		t.Errorf("declared type: %v, %v", typ, err)
	}
	if typ, err := mapType(types, "record", nil, 8, "value"); err != nil || typ != btf.Type(record) {
		t.Errorf("named type: %v, %v", typ, err)
	}
	if typ, err := mapType(nil, "", u32, 4, "key"); err != nil || typ != btf.Type(u32) {
		t.Errorf("fallback alone: %v, %v", typ, err)
	}
}
