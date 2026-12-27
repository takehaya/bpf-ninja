package attach

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/takehaya/bpf-ninja/internal/hookabi"
)

// hookFuncInfo is a program whose BTF has a generated hook, a plain function
// and two functions sharing the name "dup"; its func_info is unreadable.
func hookFuncInfo(t *testing.T) *ProgInfo {
	t.Helper()
	u32 := &btf.Int{Name: "u32", Size: 4}
	proto := &btf.FuncProto{Return: u32, Params: []btf.FuncParam{
		{Name: "ctx", Type: &btf.Pointer{Target: &btf.Struct{Name: "xdp_md", Size: 4}}},
		{Name: "id", Type: u32},
		{Name: "value", Type: &btf.Pointer{Target: &btf.Void{}}},
	}}
	spec := specFrom(t,
		&btf.Func{Name: "hook", Type: proto, Linkage: btf.StaticFunc, Tags: []string{hookabi.HookTag, hookabi.SizeTag("value", 16)}},
		&btf.Func{Name: "plain", Type: proto, Linkage: btf.GlobalFunc},
		&btf.Func{Name: "dup", Type: proto, Linkage: btf.StaticFunc},
		&btf.Func{Name: "dup", Type: proto, Linkage: btf.StaticFunc, Tags: []string{hookabi.HookTag}},
	)
	return &ProgInfo{ProgID: 47, FuncName: "plain", Type: ebpf.XDP, Spec: spec, loadedFuncs: &loadedFuncInfo{err: errors.New("no func_info")}}
}

// TestResolveTargetsFields pins what a resolved target carries: parameters and
// the generated-hook mark are read when names are given or the program is an
// extension, and the hook type falls back to the program type.
func TestResolveTargetsFields(t *testing.T) {
	info := hookFuncInfo(t)
	targets, ds, err := ResolveTargets([]*ProgInfo{info}, []string{"plain", "hook"}, true)
	if err != nil || len(targets) != 2 || len(ds) != 2 {
		t.Fatalf("targets=%+v diagnostics=%+v err=%v", targets, ds, err)
	}
	for i, name := range []string{"plain", "hook"} {
		got := targets[i]
		if got.FuncName != name || got.ProgID != 47 || got.Type != ebpf.XDP || got.HookType != ebpf.XDP || !got.AllowDispatcherSlot ||
			got.Availability.Reason != FuncUnknown || got.Generated != (name == "hook") {
			t.Errorf("target %d = %+v", i, got)
		}
		if len(got.Params) != 2 || got.Params[0].Name != "id" || got.Params[1].Name != "value" || got.Params[1].VoidSize != map[string]uint32{"hook": 16}[name] {
			t.Errorf("target %d params = %+v", i, got.Params)
		}
		want := TargetDiagnostic{ProgID: 47, FuncName: name, Availability: got.Availability}
		if !reflect.DeepEqual(ds[i], want) {
			t.Errorf("diagnostic %d = %+v, want %+v", i, ds[i], want)
		}
	}

	// Without names the entry function is the target and its BTF is not read.
	targets, _, err = ResolveTargets([]*ProgInfo{info}, nil, false)
	if err != nil || len(targets) != 1 || targets[0].FuncName != "plain" || targets[0].Params != nil || targets[0].AllowDispatcherSlot {
		t.Fatalf("entry target = %+v, %v", targets, err)
	}
	// An extension's entry does get its parameters, and keeps its hook type.
	ext := hookFuncInfo(t)
	ext.Type, ext.HookType, ext.FuncName = ebpf.Extension, ebpf.SchedCLS, "hook"
	targets, _, err = ResolveTargets([]*ProgInfo{ext}, nil, false)
	if err != nil || len(targets) != 1 || len(targets[0].Params) != 2 || !targets[0].Generated || targets[0].HookType != ebpf.SchedCLS {
		t.Fatalf("extension target = %+v, %v", targets, err)
	}
}

// TestResolveTargetsOrder pins the order of targets and diagnostics: programs
// first, then names as first given, each (program, function) pair once.
func TestResolveTargetsOrder(t *testing.T) {
	a, b := fakeFuncInfo(t), fakeFuncInfo(t)
	b.ProgID = 43
	b.loadedFuncs = &loadedFuncInfo{ids: map[btf.TypeID]bool{}}
	c := fakeFuncInfo(t)
	c.ProgID = 44
	c.loadedFuncs.err = errors.New("restricted func_info")

	targets, ds, err := ResolveTargets([]*ProgInfo{a, b, a, c}, []string{"live", "dead", "live", "entry", "missing_here"}, false)
	if err == nil || !strings.HasPrefix(err.Error(), FuncMissing+`: function "missing_here" not found in any target program's BTF; available functions: [entry live dead other flavored___local external]`) || targets != nil {
		t.Fatalf("targets=%+v err=%v", targets, err)
	}
	if len(ds) != 7 {
		t.Fatalf("a failed resolution keeps the diagnostics so far: %+v", ds)
	}

	targets, ds, err = ResolveTargets([]*ProgInfo{a, b, a, c}, []string{"live", "dead", "live", "entry"}, false)
	if err != nil {
		t.Fatal(err)
	}
	type pair struct {
		id   uint32
		name string
	}
	var got []pair
	for _, target := range targets {
		got = append(got, pair{target.ProgID, target.FuncName})
	}
	if want := []pair{{42, "live"}, {42, "entry"}, {44, "live"}, {44, "dead"}, {44, "entry"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("targets = %v, want %v", got, want)
	}
	type diag struct {
		id      uint32
		name    string
		skipped bool
	}
	var gotDs []diag
	for _, d := range ds {
		gotDs = append(gotDs, diag{d.ProgID, d.FuncName, d.Skipped})
	}
	wantDs := []diag{{42, "dead", true}, {43, "live", true}, {43, "dead", true}, {43, "entry", true}, {44, "live", false}, {44, "dead", false}, {44, "entry", false}}
	if !reflect.DeepEqual(gotDs, wantDs) {
		t.Errorf("diagnostics = %v, want %v", gotDs, wantDs)
	}
}

// TestResolveTargetsErrors pins the errors of a single selection and of a
// function whose parameters cannot be read.
func TestResolveTargetsErrors(t *testing.T) {
	const available = "[entry live dead other flavored___local external]"
	for _, c := range []struct {
		name  string
		infos func() []*ProgInfo
		funcs []string
		want  string
	}{
		{"single missing", func() []*ProgInfo { return []*ProgInfo{fakeFuncInfo(t)} }, []string{"missing"},
			`program (id=42) function "missing": ` + (FuncAvailability{Reason: FuncMissing}).Explain() + `; available functions: ` + available},
		{"single absent", func() []*ProgInfo { return []*ProgInfo{fakeFuncInfo(t)} }, []string{"dead"},
			`program (id=42) function "dead": ` + (FuncAvailability{Reason: FuncAbsent}).Explain()},
		{"missing in every program", func() []*ProgInfo { return []*ProgInfo{fakeFuncInfo(t), fakeFuncInfo(t)} }, []string{"missing"},
			FuncMissing + `: function "missing" not found in any target program's BTF; available functions: ` + available},
		{"missing entry without names", func() []*ProgInfo {
			info := fakeFuncInfo(t)
			info.FuncName = "gone"
			return []*ProgInfo{info}
		}, nil, `program (id=42) function "gone": ` + (FuncAvailability{Reason: FuncMissing}).Explain() + `; available functions: ` + available},
		{"nothing attachable", func() []*ProgInfo { return []*ProgInfo{fakeFuncInfo(t)} }, []string{"dead", "other"},
			"no attachable (program, function) pairs resolved; see https://github.com/takehaya/bpf-ninja/blob/main/docs/en/attach-troubleshooting.md"},
		{"no programs", func() []*ProgInfo { return nil }, nil,
			"no attachable (program, function) pairs resolved; see https://github.com/takehaya/bpf-ninja/blob/main/docs/en/attach-troubleshooting.md"},
	} {
		t.Run(c.name, func(t *testing.T) {
			targets, _, err := ResolveTargets(c.infos(), c.funcs, false)
			if err == nil || err.Error() != c.want || targets != nil {
				t.Errorf("targets=%+v err=%v\nwant %s", targets, err, c.want)
			}
		})
	}

	// An ambiguous name is not known to be absent, so it gets as far as its
	// parameters; that error keeps the diagnostic and wraps the BTF error.
	info := hookFuncInfo(t)
	targets, ds, err := ResolveTargets([]*ProgInfo{info}, []string{"plain", "dup"}, false)
	if err == nil || targets != nil || !strings.HasPrefix(err.Error(), `program (id=47) func dup: function "dup" not found in BTF: `) {
		t.Fatalf("targets=%+v err=%v", targets, err)
	}
	var fn *btf.Func
	if lookupErr := info.Spec.TypeByName("dup", &fn); lookupErr == nil || !strings.HasSuffix(err.Error(), lookupErr.Error()) || errors.Unwrap(errors.Unwrap(err)) == nil {
		t.Errorf("err = %v, want it to wrap %v", err, lookupErr)
	}
	if len(ds) != 2 || ds[1].FuncName != "dup" || ds[1].Skipped || ds[1].Availability.Reason != FuncUnknown {
		t.Errorf("diagnostics = %+v", ds)
	}
}

// TestGetFuncParamsFromSpecSkips pins which parameters are left out: the
// first, unnamed ones and those that are neither an integer nor a pointer.
// Index stays the BTF position.
func TestGetFuncParamsFromSpecSkips(t *testing.T) {
	u32 := &btf.Int{Name: "u32", Size: 4}
	s16 := &btf.Int{Name: "short", Size: 2, Encoding: btf.Signed}
	rec := &btf.Struct{Name: "rec", Size: 4, Members: []btf.Member{{Name: "a", Type: u32}}}
	un := &btf.Union{Name: "un", Size: 4, Members: []btf.Member{{Name: "a", Type: u32}}}
	proto := &btf.FuncProto{Return: u32, Params: []btf.FuncParam{
		{Name: "first", Type: u32},
		{Name: "", Type: u32},
		{Name: "", Type: &btf.Pointer{Target: rec}},
		{Name: "byvalue", Type: rec},
		{Name: "kind", Type: &btf.Enum{Name: "kind", Size: 4, Values: []btf.EnumValue{{Name: "K0"}}}},
		{Name: "n", Type: &btf.Typedef{Name: "s16", Type: &btf.Const{Type: s16}}},
		{Name: "r", Type: &btf.Pointer{Target: &btf.Const{Type: rec}}},
		{Name: "u", Type: &btf.Typedef{Name: "un_p", Type: &btf.Pointer{Target: un}}},
		{Name: "p", Type: &btf.Pointer{Target: u32}},
		{Name: "value", Type: &btf.Pointer{Target: &btf.Void{}}},
		{Name: "status", Type: &btf.Int{Name: "u64", Size: 8}},
	}}
	spec := specFrom(t, &btf.Func{Name: "f", Type: proto, Linkage: btf.GlobalFunc, Tags: []string{hookabi.SizeTag("value", 16)}})
	params, err := GetFuncParamsFromSpec(spec, "f")
	if err != nil {
		t.Fatal(err)
	}
	type row struct {
		name           string
		index          int
		size           uint32
		signed         bool
		kind, typeName string
	}
	var got []row
	for _, p := range params {
		got = append(got, row{p.Name, p.Index, p.Size, p.Signed, p.Kind, p.TypeName})
		if (p.Kind != "") != (p.Type != nil) || p.VoidSize != 0 || p.StatusWord || p.RetSize != 0 {
			t.Errorf("%s: %+v", p.Name, p)
		}
	}
	want := []row{
		{"n", 5, 2, true, "", ""},
		{"r", 6, 8, false, "ptr-struct", "rec"},
		{"u", 7, 8, false, "ptr-union", "un"},
		{"p", 8, 8, false, "ptr", ArgTypeName(u32)},
		{"value", 9, 8, false, "ptr", ArgTypeName(&btf.Void{})},
		{"status", 10, 8, false, "", ""},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("params =\n %+v\nwant\n %+v", got, want)
	}

	_, err = GetFuncParamsFromSpec(spec, "absent")
	if err == nil || !strings.HasPrefix(err.Error(), `function "absent" not found in BTF: `) || !errors.Is(err, btf.ErrNotFound) {
		t.Errorf("absent function: %v", err)
	}
}

func TestStatEnumParam(t *testing.T) {
	info := hookFuncInfo(t)
	info.Spec = specFrom(t, &btf.Func{Name: "classify", Linkage: btf.GlobalFunc, Type: &btf.FuncProto{
		Return: &btf.Int{Size: 4}, Params: []btf.FuncParam{
			{Name: "ctx", Type: &btf.Pointer{Target: &btf.Void{}}},
			{Name: "code", Type: &btf.Enum{Name: "result", Size: 4, Signed: true, Values: []btf.EnumValue{{Name: "bad", Value: ^uint64(0)}}}},
		},
	}})
	ts, _, err := ResolveTargets([]*ProgInfo{info}, []string{"classify"}, false)
	if err != nil {
		t.Fatal(err)
	}
	p, err := ts[0].ResolveStatArg("code")
	if err != nil || p.Index != 1 || !p.Signed || p.Size != 4 || !ts[0].HasStatParams() || len(ts[0].Params) != 0 {
		t.Fatalf("enum %+v, filter parameters %v, err %v", p, ts[0].Params, err)
	}
}
