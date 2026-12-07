//go:build linux && amd64

package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/pkg/inject"
	"github.com/takehaya/bpf-ninja/pkg/syscallhook"
)

func TestDeadSitesRequireEveryHookToBeAbsent(t *testing.T) {
	site := func(pc uint32) hookSiteJSON { return hookSiteJSON{Kind: string(inject.HookLookup), PC: pc, Map: "m"} }
	out := injectedProgJSON{Hooks: []hookJSON{
		{Name: "hit_dead", Sites: []hookSiteJSON{site(12)}},
		{Name: "miss_dead", Sites: []hookSiteJSON{site(12)}},
		{Name: "hit_live", Sites: []hookSiteJSON{site(18)}},
		{Name: "miss_only_dead", Sites: []hookSiteJSON{site(18)}},
		{Name: "unknown", Sites: []hookSiteJSON{site(24)}},
	}}
	availability := map[string]attach.FuncAvailability{
		"hit_dead":       {Reason: attach.FuncAbsent},
		"miss_dead":      {Reason: attach.FuncAbsent},
		"hit_live":       {Reason: attach.FuncPresent},
		"miss_only_dead": {Reason: attach.FuncAbsent},
		"unknown":        {Reason: attach.FuncUnknown},
	}
	notices := markDeadHooks(&out, availability)
	if len(notices) != 1 || notices[0].PC != 12 {
		t.Fatalf("notices = %+v", notices)
	}
	for i := range out.Hooks {
		wantHookDead := i < 2 || i == 3
		if out.Hooks[i].DeadInThisLoad != wantHookDead {
			t.Errorf("hook %s dead=%v", out.Hooks[i].Name, out.Hooks[i].DeadInThisLoad)
		}
		wantSiteDead := i < 2
		if out.Hooks[i].Sites[0].DeadInThisLoad != wantSiteDead {
			t.Errorf("hook %s site dead=%v", out.Hooks[i].Name, out.Hooks[i].Sites[0].DeadInThisLoad)
		}
	}
}

func TestDeadCheckErrorPreservesIndependentKnownResults(t *testing.T) {
	out := injectedProgJSON{Hooks: []hookJSON{
		{Name: "known_dead", Sites: []hookSiteJSON{{Kind: string(inject.HookLookup), PC: 12}}},
		{Name: "unknown", Sites: []hookSiteJSON{{Kind: string(inject.HookLookup), PC: 18}}},
	}}
	notices := applyDeadHookAvailability(&out, map[string]attach.FuncAvailability{
		"known_dead": {Reason: attach.FuncAbsent},
		"unknown":    {Reason: attach.FuncUnknown},
	}, errors.New("hook unknown: func_info unavailable"))
	if out.DeadCheckError == "" || !out.Hooks[0].DeadInThisLoad || out.Hooks[1].DeadInThisLoad || len(notices) != 1 || notices[0].PC != 12 {
		t.Fatalf("out=%+v notices=%+v", out, notices)
	}
}

func TestInjectionJSON(t *testing.T) {
	site := func(pc uint32, m string) inject.LookupSite {
		return inject.LookupSite{SitePC: pc, MapName: m, FuncName: "xdp_ingress", File: "x.c", Line: pc, CtxSource: "entry"}
	}
	for _, tc := range []struct {
		name string
		inj  syscallhook.Injection
		want string
	}{
		{"auto", syscallhook.Injection{HookForm: syscallhook.HookForm{Form: "global", Reason: "probe_arg_untrusted_supported"}, Program: "xdp_ingress", Func: "xdp_ingress", Type: ebpf.XDP, ProgID: 42, Hooks: []inject.LookupHook{
			{Name: "obs_sessions", Kind: inject.HookLookup, When: string(inject.LookupHit), MapName: "sessions", Sites: []inject.LookupSite{site(12, "sessions")}},
			{Name: "obs_sessions_miss", Kind: inject.HookLookup, When: string(inject.LookupMiss), MapName: "sessions", Sites: []inject.LookupSite{site(12, "sessions")}},
			{Name: "obs_flows", Kind: inject.HookLookup, MapName: "flows", ReadOnly: true, Copied: true, Sites: []inject.LookupSite{site(18, "flows")}},
			// A typed push, pop, peek, update or delete hook takes the site
			// whatever SiteArg says: lookup.go sets it only on lookup hooks.
			{Name: "obs_q_push", Kind: inject.HookPush, When: string(inject.CallAny), MapName: "q", Sites: []inject.LookupSite{{SitePC: 25, MapName: "q", Op: inject.HookPush}}},
			{Name: "obs_any", Kind: inject.HookLookup, Generic: true, Untrusted: true, Sites: []inject.LookupSite{{SitePC: 51}}},
			{Name: "obs_entry", Kind: inject.HookEntry},
			{Name: "obs_tail_call", Kind: inject.HookTailCall, Sites: []inject.LookupSite{{SitePC: 60, FuncName: "sub"}}},
		}, Skipped: []inject.LookupSite{{SitePC: 7, MapName: "socks", Reason: "sockhash has no typed hook"}}},
			`{"program":"xdp_ingress","func":"xdp_ingress","type":"XDP","prog_id":42,"ctx_type":"xdp_md","hook_form":{"form":"global","reason":"probe_arg_untrusted_supported"},"hooks":[` +
				`{"name":"obs_sessions","kind":"typed","when":"hit","map":"sessions","sites":[{"kind":"lookup","pc":12,"map":"sessions","func":"xdp_ingress","file":"x.c","line":12,"ctx_source":"entry"}],"untrusted":false,"copied":false,"static":false,"read_only":false},` +
				`{"name":"obs_sessions_miss","kind":"typed","when":"miss","map":"sessions","sites":[{"kind":"lookup","pc":12,"map":"sessions","func":"xdp_ingress","file":"x.c","line":12,"ctx_source":"entry"}],"untrusted":false,"copied":false,"static":false,"read_only":false},` +
				`{"name":"obs_flows","kind":"typed","map":"flows","sites":[{"kind":"lookup","pc":18,"map":"flows","func":"xdp_ingress","file":"x.c","line":18,"ctx_source":"entry"}],"untrusted":false,"copied":true,"static":false,"read_only":true},` +
				`{"name":"obs_q_push","kind":"typed","when":"any","map":"q","sites":[{"kind":"push","pc":25,"map":"q"}],"untrusted":false,"copied":false,"static":false,"read_only":false,"site_param":true},` +
				`{"name":"obs_any","kind":"generic","sites":[{"kind":"lookup","pc":51}],"untrusted":true,"copied":false,"static":false,"read_only":false},` +
				`{"name":"obs_entry","kind":"entry","sites":[{"kind":"entry","pc":4294967295}],"untrusted":false,"copied":false,"static":false,"read_only":false},` +
				`{"name":"obs_tail_call","kind":"tail_call","sites":[{"kind":"tail_call","pc":60,"func":"sub"}],"untrusted":false,"copied":false,"static":false,"read_only":false,"site_param":true}],` +
				`"skipped":[{"kind":"lookup","pc":7,"map":"socks","reason":"sockhash has no typed hook"}]}`},
		// Dispatch hooks share one name: one function, every site, the entry
		// as DispatchEntrySite first and then by PC across maps and kinds.
		{"dispatch", syscallhook.Injection{HookForm: syscallhook.HookForm{Form: "static", Reason: "config_static_untrusted_true"}, Program: "tc_main", Type: ebpf.SchedCLS, Hooks: []inject.LookupHook{
			{Name: "d", Kind: inject.HookLookup, When: string(inject.LookupAny), MapName: "a", Static: true, Dispatch: true, Sites: []inject.LookupSite{{SitePC: 13, MapName: "a"}}},
			{Name: "d", Kind: inject.HookLookup, When: string(inject.LookupAny), MapName: "b", Static: true, Dispatch: true, Sites: []inject.LookupSite{{SitePC: 30, MapName: "b"}}},
			{Name: "d", Kind: inject.HookEntry, Static: true, Dispatch: true},
			{Name: "d", Kind: inject.HookTailCall, Static: true, Dispatch: true, Sites: []inject.LookupSite{{SitePC: 20}}},
		}},
			`{"program":"tc_main","func":"","type":"SchedCLS","prog_id":0,"ctx_type":"__sk_buff","hook_form":{"form":"static","reason":"config_static_untrusted_true"},"hooks":[` +
				`{"name":"d","kind":"dispatch","when":"any","sites":[{"kind":"entry","pc":4294967295},{"kind":"lookup","pc":13,"map":"a"},{"kind":"tail_call","pc":20},{"kind":"lookup","pc":30,"map":"b"}],"untrusted":false,"copied":false,"static":true,"read_only":false}],` +
				`"skipped":[]}`},
		// A call hook carries its callee and arg, or why it has none, and the type of a pointer result; a skipped call site is listed by its callee.
		{"calls", syscallhook.Injection{HookForm: syscallhook.HookForm{Form: "global", Reason: "probe_arg_untrusted_supported"}, Program: "upf", Func: "upf_ip_entrypoint_func", Type: ebpf.XDP, Hooks: []inject.LookupHook{
			{Name: "obs_bpf_fib_lookup", Kind: inject.HookCall, When: "any", SiteArg: true, Call: "bpf_fib_lookup", ArgReg: 2, ArgType: "bpf_fib_lookup", ArgSize: 64,
				Sites: []inject.LookupSite{{SitePC: 560, Op: inject.HookCall, Call: "bpf_fib_lookup", FuncName: "upf_ip_entrypoint_func", CtxSource: "entry"}}},
			{Name: "obs_bpf_xdp_ct_lookup", Kind: inject.HookCall, When: "any", SiteArg: true, Call: "bpf_xdp_ct_lookup", ArgReg: 4, ArgType: "bpf_ct_opts___local", ArgSize: 16, RetPtr: true, RetType: "nf_conn", Static: true,
				Sites: []inject.LookupSite{{SitePC: 309, Op: inject.HookCall, Call: "bpf_xdp_ct_lookup", FuncName: "upf_ip_entrypoint_func", CtxSource: "entry"}}},
			{Name: "obs_bpf_ktime_get_ns", Kind: inject.HookCall, When: "any", SiteArg: true, Call: "bpf_ktime_get_ns", Sites: []inject.LookupSite{{SitePC: 40, Op: inject.HookCall, Call: "bpf_ktime_get_ns"}}},
			{Name: "obs_bpf_dynptr_from_xdp", Kind: inject.HookCall, When: "any", SiteArg: true, Call: "bpf_dynptr_from_xdp", RetSize: 4, RetSigned: true, Sites: []inject.LookupSite{{SitePC: 50, Op: inject.HookCall, Call: "bpf_dynptr_from_xdp"}}},
			{Name: "obs_bpf_xdp_load_bytes", Kind: inject.HookCall, When: "any", SiteArg: true, Call: "bpf_xdp_load_bytes", ArgReason: "bpf_xdp_load_bytes is called with more than one argument size in this program (14 and 20)",
				Sites: []inject.LookupSite{{SitePC: 70, Op: inject.HookCall, Call: "bpf_xdp_load_bytes"}, {SitePC: 90, Op: inject.HookCall, Call: "bpf_xdp_load_bytes"}}},
		}, Skipped: []inject.LookupSite{{SitePC: 33, Op: inject.HookCall, Call: "bpf_ktime_get_ns", FuncName: "upf_ip_entrypoint_func", Reason: "call: the instruction before or after the call is a call"}}},
			`{"program":"upf","func":"upf_ip_entrypoint_func","type":"XDP","prog_id":0,"ctx_type":"xdp_md","hook_form":{"form":"global","reason":"probe_arg_untrusted_supported"},"hooks":[` +
				`{"name":"obs_bpf_fib_lookup","kind":"call","when":"any","call":"bpf_fib_lookup","arg_reg":2,"arg_type":"bpf_fib_lookup","arg_size":64,"ret":"scalar","sites":[{"kind":"call","pc":560,"call":"bpf_fib_lookup","func":"upf_ip_entrypoint_func","ctx_source":"entry"}],"untrusted":false,"copied":false,"static":false,"read_only":false,"site_param":true},` +
				`{"name":"obs_bpf_xdp_ct_lookup","kind":"call","when":"any","call":"bpf_xdp_ct_lookup","arg_reg":4,"arg_type":"bpf_ct_opts___local","arg_size":16,"ret":"pointer","ret_type":"nf_conn","sites":[{"kind":"call","pc":309,"call":"bpf_xdp_ct_lookup","func":"upf_ip_entrypoint_func","ctx_source":"entry"}],"untrusted":false,"copied":false,"static":true,"read_only":false,"site_param":true},` +
				`{"name":"obs_bpf_ktime_get_ns","kind":"call","when":"any","call":"bpf_ktime_get_ns","ret":"scalar","sites":[{"kind":"call","pc":40,"call":"bpf_ktime_get_ns"}],"untrusted":false,"copied":false,"static":false,"read_only":false,"site_param":true},` +
				`{"name":"obs_bpf_dynptr_from_xdp","kind":"call","when":"any","call":"bpf_dynptr_from_xdp","ret":"scalar","ret_size":4,"ret_signed":true,"sites":[{"kind":"call","pc":50,"call":"bpf_dynptr_from_xdp"}],"untrusted":false,"copied":false,"static":false,"read_only":false,"site_param":true},` +
				`{"name":"obs_bpf_xdp_load_bytes","kind":"call","when":"any","call":"bpf_xdp_load_bytes","ret":"scalar","arg_reason":"bpf_xdp_load_bytes is called with more than one argument size in this program (14 and 20)","sites":[{"kind":"call","pc":70,"call":"bpf_xdp_load_bytes"},{"kind":"call","pc":90,"call":"bpf_xdp_load_bytes"}],"untrusted":false,"copied":false,"static":false,"read_only":false,"site_param":true}],` +
				`"skipped":[{"kind":"call","pc":33,"call":"bpf_ktime_get_ns","func":"upf_ip_entrypoint_func","reason":"call: the instruction before or after the call is a call"}]}`},
	} {
		got, err := json.Marshal(injectionJSON(tc.inj))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != tc.want {
			t.Fatalf("%s:\n got %s\nwant %s", tc.name, got, tc.want)
		}
	}
}

func TestInjectionJSONReportsZeroFloor(t *testing.T) {
	in := syscallhook.Injection{Program: "p", Func: "entry", Type: ebpf.XDP,
		Stack: inject.StackReport{Source: "verifier", Functions: []inject.FrameFloor{{Name: "entry", Floor: 0}}},
		Hooks: []inject.LookupHook{{Name: "h", Kind: inject.HookEntry}}}
	b, err := json.Marshal(injectionJSON(in))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"stack":{"source":"verifier"`, `"frame":"entry","floor":0`} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("%s does not contain %s", b, want)
		}
	}
}

func TestHooksWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hooks.json")
	read := func() hooksFileJSON {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var f hooksFileJSON
		if err := json.Unmarshal(data, &f); err != nil {
			t.Fatal(err)
		}
		return f
	}
	w, err := newHooksWriter(path)
	if err != nil {
		t.Fatal(err)
	}
	if f := read(); f.Version != hooksJSONVersion || f.Programs == nil || len(f.Programs) != 0 {
		t.Fatalf("initial file: %+v", f)
	}
	for _, name := range []string{"a", "b"} {
		if err := w.add(syscallhook.Injection{Program: name, Type: ebpf.XDP, Hooks: []inject.LookupHook{{Name: name + "_entry", Kind: inject.HookEntry}}}); err != nil {
			t.Fatal(err)
		}
	}
	f := read()
	if len(f.Programs) != 2 || f.Programs[1].Program != "b" || f.Programs[1].Hooks[0].Name != "b_entry" {
		t.Fatalf("after two loads: %+v", f)
	}
	for _, prog := range f.Programs {
		if prog.DeadCheckError == "" || prog.Hooks[0].DeadInThisLoad {
			t.Fatalf("unchecked program guessed dead: %+v", prog)
		}
	}
	if len(w.lastDead) != 0 {
		t.Fatalf("unchecked dead notices: %+v", w.lastDead)
	}
	if strings.Contains(mustRead(t, path), `"refused"`) {
		t.Fatal("refused written without a refusal")
	}
	if err := w.refuse(syscallhook.Refusal{Program: "c", Func: "c_main", Reason: "rule sites: pc 3 names no site of this program", Cause: "sites", Outcome: "original_loaded"}); err != nil {
		t.Fatal(err)
	}
	if f := read(); len(f.Programs) != 2 || len(f.Refused) != 1 ||
		f.Refused[0] != (refusedJSON{Program: "c", Func: "c_main", Reason: "rule sites: pc 3 names no site of this program", Cause: "sites", Outcome: "original_loaded"}) ||
		!strings.Contains(mustRead(t, path), `"cause": "sites"`) || !strings.Contains(mustRead(t, path), `"outcome": "original_loaded"`) {
		t.Fatalf("after a refusal: %+v", f)
	}
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
		t.Fatalf("temporary files left: %v", entries)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("mode: %v %v", info, err)
	}
}

func TestInjectionJSONHookForm(t *testing.T) {
	for _, form := range []syscallhook.HookForm{{Form: "static", Reason: "probe_arg_untrusted_unsupported"}, {Form: "global", Reason: "probe_inconclusive"}} {
		data, err := json.Marshal(injectionJSON(syscallhook.Injection{HookForm: form}))
		if err != nil {
			t.Fatal(err)
		}
		var got struct {
			HookForm syscallhook.HookForm `json:"hook_form"`
		}
		if err := json.Unmarshal(data, &got); err != nil || got.HookForm != form {
			t.Fatalf("hook_form: %s, %v", data, err)
		}
	}
}

// A load whose original program calls a denied callee is marked once on its
// program entry; any other load has no such field.
func TestInjectionJSONOutsidePremise(t *testing.T) {
	marked, err := json.Marshal(injectionJSON(syscallhook.Injection{Program: "p", Type: ebpf.XDP, OutsidePremise: []string{"bpf_spin_lock", "bpf_loop"}}))
	if err != nil || !strings.Contains(string(marked), `"outside_premise":"calls bpf_spin_lock, bpf_loop"`) {
		t.Errorf("marked: %s %v", marked, err)
	}
	if plain, _ := json.Marshal(injectionJSON(syscallhook.Injection{Program: "p", Type: ebpf.XDP})); strings.Contains(string(plain), "outside_premise") {
		t.Errorf("unmarked: %s", plain)
	}
}

// not_reviewed names the kernel functions without a review record, next to
// outside_premise, and is absent for a load without them.
func TestInjectionJSONNotReviewed(t *testing.T) {
	marked, err := json.Marshal(injectionJSON(syscallhook.Injection{Program: "p", Type: ebpf.XDP, NotReviewed: []string{"bpf_xdp_metadata_rx_hash", inject.UnnamedKfunc}}))
	if err != nil || !strings.Contains(string(marked), `"not_reviewed":"calls bpf_xdp_metadata_rx_hash, a kernel function that could not be named"`) {
		t.Fatalf("hooks file entry %s (%v)", marked, err)
	}
	if plain, _ := json.Marshal(injectionJSON(syscallhook.Injection{Program: "p", Type: ebpf.XDP})); strings.Contains(string(plain), "not_reviewed") {
		t.Fatalf("hooks file entry without kernel functions: %s", plain)
	}
}

// A maps name that matches no site has no pc: it is listed in skipped_maps,
// not as a site at instruction 0.
func TestInjectionJSONSkippedMaps(t *testing.T) {
	out, err := json.Marshal(injectionJSON(syscallhook.Injection{Program: "p", Type: ebpf.XDP,
		Skipped: []inject.LookupSite{{MapName: "b", Reason: "no lookup"}}}))
	if err != nil || !strings.Contains(string(out), `"skipped":[],"skipped_maps":[{"map":"b","reason":"no lookup"}]`) {
		t.Errorf("%s %v", out, err)
	}
}

// A calls name that is neither a helper nor a kernel function of the load
// has no pc either: it is listed in skipped_calls.
func TestInjectionJSONSkippedCalls(t *testing.T) {
	out, err := json.Marshal(injectionJSON(syscallhook.Injection{Program: "p", Type: ebpf.XDP,
		Skipped: []inject.LookupSite{{Call: "bpf_jifies64", Reason: "no such name"}}}))
	if err != nil || !strings.Contains(string(out), `"skipped":[],"skipped_calls":[{"name":"bpf_jifies64","reason":"no such name"}]`) {
		t.Errorf("%s %v", out, err)
	}
}

// A calls name the kernel may also call from instructions it adds at load
// is listed in kernel_added_calls, apart from the names it does not know.
func TestInjectionJSONKernelAddedCalls(t *testing.T) {
	out, err := json.Marshal(injectionJSON(syscallhook.Injection{Program: "p", Type: ebpf.SchedCLS,
		Skipped: []inject.LookupSite{{Call: "bpf_skb_pull_data", Reason: "not hookable", KernelAdded: true}}}))
	if err != nil || !strings.Contains(string(out), `"skipped":[],"kernel_added_calls":[{"name":"bpf_skb_pull_data","reason":"not hookable"}]`) {
		t.Errorf("%s %v", out, err)
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// Every hooked and skipped site carries its label, and the program its
// listing fingerprint.
func TestInjectionJSONLabels(t *testing.T) {
	out := injectionJSON(syscallhook.Injection{Program: "p", Type: ebpf.XDP, Build: "sha256:ab",
		Labels: map[uint32]string{3: "bpf_ktime_get_ns@p:9#1", 5: "bpf_ktime_get_ns@p:9#2"},
		Hooks: []inject.LookupHook{{Name: "h_bpf_ktime_get_ns", Kind: inject.HookCall, Call: "bpf_ktime_get_ns",
			Sites: []inject.LookupSite{{Op: inject.HookCall, Call: "bpf_ktime_get_ns", SitePC: 3}}}},
		Skipped: []inject.LookupSite{{Op: inject.HookCall, Call: "bpf_ktime_get_ns", SitePC: 5, Reason: "not selected by the rule's sites"}}})
	if out.Build != "sha256:ab" || out.Hooks[0].Sites[0].Label != "bpf_ktime_get_ns@p:9#1" || out.Skipped[0].Label != "bpf_ktime_get_ns@p:9#2" {
		t.Errorf("%+v", out)
	}
}

// A site carries a frame and floor only when the stack report has a source
// and lists the site's function; the entry call takes the entry function's.
func TestInjectionJSONFrames(t *testing.T) {
	inj := syscallhook.Injection{Program: "p", Func: "entry", Type: ebpf.XDP,
		Labels: map[uint32]string{inject.DispatchEntrySite: "not a site", 3: "a@p+3"},
		Stack:  inject.StackReport{Source: "verifier", Functions: []inject.FrameFloor{{Name: "entry", Floor: -16}, {Name: "sub", Floor: -8}, {Name: "", Floor: -24}}},
		Hooks: []inject.LookupHook{
			{Name: "h_entry", Kind: inject.HookEntry},
			{Name: "h_a", Kind: inject.HookLookup, MapName: "a", Sites: []inject.LookupSite{
				{SitePC: 3, MapName: "a", FuncName: "sub"}, {SitePC: 4, MapName: "a", FuncName: "unlisted"}, {SitePC: 5, MapName: "a"}}},
		},
		Skipped: []inject.LookupSite{{SitePC: 6, MapName: "b", FuncName: "entry", Reason: "r"}, {SitePC: 7, Op: inject.HookUpdate, MapName: "b", FuncName: "unlisted", Reason: "r"}}}
	got, err := json.Marshal(injectionJSON(inj))
	if err != nil {
		t.Fatal(err)
	}
	const head = `{"program":"p","func":"entry","type":"XDP","prog_id":0,"ctx_type":"xdp_md","hook_form":{"form":"","reason":""},"hooks":[`
	want := head +
		`{"name":"h_entry","kind":"entry","sites":[{"kind":"entry","pc":4294967295,"frame":"entry","floor":-16}],"untrusted":false,"copied":false,"static":false,"read_only":false},` +
		`{"name":"h_a","kind":"typed","map":"a","sites":[{"kind":"lookup","pc":3,"map":"a","func":"sub","label":"a@p+3","frame":"sub","floor":-8},{"kind":"lookup","pc":4,"map":"a","func":"unlisted"},{"kind":"lookup","pc":5,"map":"a"}],"untrusted":false,"copied":false,"static":false,"read_only":false}],` +
		`"skipped":[{"kind":"lookup","pc":6,"map":"b","func":"entry","frame":"entry","floor":-16,"reason":"r"},{"kind":"update","pc":7,"map":"b","func":"unlisted","reason":"r"}],` +
		`"stack":{"source":"verifier","functions":[{"name":"entry","verified_depth":0,"text_depth":0,"text_exact":false,"floor":-16,"source":""},{"name":"sub","verified_depth":0,"text_depth":0,"text_exact":false,"floor":-8,"source":""},{"name":"","verified_depth":0,"text_depth":0,"text_exact":false,"floor":-24,"source":""}]}}`
	if string(got) != want {
		t.Errorf("with a stack report:\n got %s\nwant %s", got, want)
	}
	// Without a source the report is left out, and every frame with it.
	inj.Stack.Source = ""
	got, err = json.Marshal(injectionJSON(inj))
	if err != nil {
		t.Fatal(err)
	}
	want = head +
		`{"name":"h_entry","kind":"entry","sites":[{"kind":"entry","pc":4294967295}],"untrusted":false,"copied":false,"static":false,"read_only":false},` +
		`{"name":"h_a","kind":"typed","map":"a","sites":[{"kind":"lookup","pc":3,"map":"a","func":"sub","label":"a@p+3"},{"kind":"lookup","pc":4,"map":"a","func":"unlisted"},{"kind":"lookup","pc":5,"map":"a"}],"untrusted":false,"copied":false,"static":false,"read_only":false}],` +
		`"skipped":[{"kind":"lookup","pc":6,"map":"b","func":"entry","reason":"r"},{"kind":"update","pc":7,"map":"b","func":"unlisted","reason":"r"}]}`
	if string(got) != want {
		t.Errorf("without a source:\n got %s\nwant %s", got, want)
	}
}

// The merged dispatch hook takes its when from its lookups, the last that
// has one; a site of another map call carries its own. A hook that is not a
// dispatch hook stays apart, and one without sites writes an empty list.
func TestInjectionJSONDispatchWhen(t *testing.T) {
	inj := syscallhook.Injection{Program: "p", Type: ebpf.SchedCLS, Hooks: []inject.LookupHook{
		{Name: "d", Kind: inject.HookUpdate, When: "error", MapName: "a", Dispatch: true, Sites: []inject.LookupSite{{SitePC: 40, MapName: "a", Op: inject.HookUpdate}}},
		{Name: "h_tail", Kind: inject.HookTailCall, When: "any"},
		{Name: "d", Kind: inject.HookLookup, When: "miss", MapName: "a", Dispatch: true, Copied: true, Sites: []inject.LookupSite{{SitePC: 30, MapName: "a"}}},
		{Name: "d", Kind: inject.HookLookup, MapName: "b", Dispatch: true, Sites: []inject.LookupSite{{SitePC: 10, MapName: "b"}}},
		{Name: "d", Kind: inject.HookDelete, When: "any", MapName: "b", Dispatch: true, Sites: []inject.LookupSite{{SitePC: 20, MapName: "b", Op: inject.HookDelete}}},
		{Name: "d", Kind: inject.HookTailCall, When: "any", Dispatch: true, Sites: []inject.LookupSite{{SitePC: 20}}},
	}}
	got, err := json.Marshal(injectionJSON(inj))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"program":"p","func":"","type":"SchedCLS","prog_id":0,"ctx_type":"__sk_buff","hook_form":{"form":"","reason":""},"hooks":[` +
		`{"name":"d","kind":"dispatch","when":"miss","sites":[{"kind":"lookup","pc":10,"map":"b"},{"kind":"delete","pc":20,"map":"b","when":"any"},{"kind":"tail_call","pc":20},{"kind":"lookup","pc":30,"map":"a"},{"kind":"update","pc":40,"map":"a","when":"error"}],"untrusted":false,"copied":false,"static":false,"read_only":false},` +
		`{"name":"h_tail","kind":"tail_call","when":"any","sites":[],"untrusted":false,"copied":false,"static":false,"read_only":false,"site_param":true}],` +
		`"skipped":[]}`
	if string(got) != want {
		t.Errorf("\n got %s\nwant %s", got, want)
	}
}
