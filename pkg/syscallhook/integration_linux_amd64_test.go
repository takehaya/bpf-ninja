//go:build linux && amd64 && integration

package syscallhook

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/takehaya/bpf-ninja/internal/testutil"
	"github.com/takehaya/bpf-ninja/pkg/inject"
	"golang.org/x/sys/unix"
)

// The child is an ordinary cilium/ebpf loader. It has no injector calls and
// reports kernel program metadata; merely producing transformed bytes cannot
// satisfy this test. No interface attachment, pin, or global setting is used.
func TestIntegrationLoader(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root and BPF privileges")
	}
	if expected := os.Getenv("SYSCALLHOOK_INTEGRATION_CHILD"); expected != "" {
		loadIntegrationProgram(t, expected)
		return
	}
	// Prove the same loader succeeds without the supervisor and has no hook.
	t.Setenv("SYSCALLHOOK_INTEGRATION_CHILD", "plain")
	child := []string{os.Args[0], "-test.run=^TestIntegrationLoader$"}
	if out, err := exec.Command(child[0], child[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("baseline loader: %v\n%s", err, out)
	}
	kernel := runningKernelInfo()
	inexactExpected := "hook-inexact"
	if kernel.Major < 6 || kernel.Major == 6 && kernel.Minor < 8 {
		inexactExpected = "plain-inexact"
	}
	forced := fmt.Errorf("%w: forced trial-load failure", errAuditUnavailable)
	// The stack analysis refuses a program it cannot take (deadRegisterStackErr).
	unanalysable := fmt.Errorf("matching stack depths to functions: %w", inject.ErrRefused)
	for _, tc := range []struct {
		name, expected string
		closed         bool
		preloadError   error
		change         func(*Rule)
	}{
		{"kernel-name", "hook", false, nil, func(r *Rule) {}},
		{"func-info-name", "hook", false, nil, func(r *Rule) { r.Program = "entry_with_long_name" }},
		{"fail-open", "plain", false, nil, func(r *Rule) { r.Map = "missing" }},
		{"fail-closed", "refused", true, nil, func(r *Rule) { r.Map = "missing" }},
		{"unmatched", "plain", true, nil, func(r *Rule) { r.Program = "unmatched" }},
		{"auto", "hook", true, nil, func(r *Rule) { r.Auto, r.Map = true, "" }},
		{"entry-only", "hook", true, nil, func(r *Rule) { r.Entry, r.Map = true, "" }},
		{"pre68-inexact", inexactExpected, false, nil, func(r *Rule) {}},
		{"preload-auto", "plain", false, forced, func(r *Rule) { r.Auto, r.Map = true, "" }},
		{"preload-explicit", "refused", false, forced, func(r *Rule) {}},
		// A rule without auto that names no site with map loads the original.
		{"preload-entry", "plain", false, forced, func(r *Rule) { r.Entry, r.Map = true, "" }},
		{"preload-closed", "refused", true, forced, func(r *Rule) { r.Auto, r.Map = true, "" }},
		// A program the analysis cannot take loads as the original also under a map rule.
		{"preload-analysis", "plain", false, unanalysable, func(r *Rule) {}},
		{"preload-analysis-closed", "refused", true, unanalysable, func(r *Rule) {}},
		// The verifier refuses the trial load of the original: it loads unchanged under every rule.
		{"preload-verifier", "plain", false, fmt.Errorf("%w: forced", errTrialVerifier), func(r *Rule) {}},
		// A library caller's identical rules are one rule.
		{"duplicate", "hook", true, nil, func(r *Rule) {}},
		// A second rule selects the same load by its BTF entry name.
		{"ambiguous", "plain", false, nil, func(r *Rule) {}},
		{"ambiguous-closed", "refused", true, nil, func(r *Rule) {}},
		// The loader's map is BPF_F_RDONLY_PROG, whose hook becomes static.
		{"static-untrusted", "hook-rdonly", true, nil, func(r *Rule) { r.Auto, r.Map, r.StaticUntrusted = true, "", true }},
		// Static, so the dispatch hook loads on kernels without arg:untrusted
		// too; TestBpfDispatch covers the untrusted form across the matrix.
		{"dispatch", "hook", true, nil, func(r *Rule) { r.Auto, r.Map, r.Entry, r.Dispatch, r.StaticUntrusted = true, "", true, true, true }},
		{"maps", "hook", true, nil, func(r *Rule) { r.Auto, r.Map, r.Maps = true, "", []string{"sessions"} }},
		{"maps-missing", "refused", true, nil, func(r *Rule) { r.Auto, r.Map, r.Maps = true, "", []string{"missing"} }},
		// The loader first inserts the present key with BPF_NOEXIST, which
		// fails; ops instruments only that update.
		{"ops-update", "hook-update", true, nil, func(r *Rule) { r.Auto, r.Map, r.Ops = true, "", []string{"update"} }},
		// The discover cases also set OnDiscover; discover-only has no rule.
		{"discover-auto", "hook", true, nil, func(r *Rule) { r.Auto, r.Map = true, "" }},
		{"discover-only", "plain", true, nil, func(r *Rule) {}},
		// The region validator validates the rewrite; one that does not ends
		// the load as a checker rejection does.
		{"region-validated", "hook", true, nil, func(r *Rule) {}},
		{"region-rejected", "plain", false, nil, func(r *Rule) {}},
		{"region-rejected-closed", "refused", true, nil, func(r *Rule) {}},
		// The instructions read again after the validator ran are compared
		// with the ones validated: changed or unreadable, the rewrite is not
		// loaded.
		{"region-reread-same", "hook", true, nil, func(r *Rule) {}},
		{"region-reread-changed", "plain", false, nil, func(r *Rule) {}},
		{"region-reread-failed", "refused", true, nil, func(r *Rule) {}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SYSCALLHOOK_INTEGRATION_CHILD", tc.expected)
			out, err := os.Create(filepath.Join(t.TempDir(), "loader.out"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = out.Close() }()
			rule := testRule()
			tc.change(&rule)
			var logs bytes.Buffer
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			var injected []Injection
			var discovered []Discovery
			var refusals []Refusal
			rules := []Rule{rule}
			if tc.name == "duplicate" {
				rules = append(rules, rule)
			}
			if strings.HasPrefix(tc.name, "ambiguous") {
				other := rule
				other.Program = "entry_with_long_name"
				rules = append(rules, other)
			}
			opts := Options{Rules: rules, FailClosed: tc.closed, Stdout: out, Stderr: out, Log: &logs,
				OnInject: func(inj Injection) { injected = append(injected, inj) },
				OnRefuse: func(r Refusal) { refusals = append(refusals, r) }}
			opts.preloadError = tc.preloadError
			discover := strings.HasPrefix(tc.name, "discover")
			if discover {
				opts.OnDiscover = func(d Discovery) { discovered = append(discovered, d) }
			}
			if tc.name == "discover-only" {
				opts.Rules = nil
			}
			if tc.name == "region-validated" || strings.HasPrefix(tc.name, "region-reread") {
				opts.RegionValidator = []string{regionvalBinary(t)}
			} else if strings.HasPrefix(tc.name, "region-rejected") {
				opts.RegionValidator = []string{fakeValidator(t, `echo '{"validated":false,"structure":{"failed_stage":"kappa","reason":"forced"}}'`)}
			}
			rereads := 0
			opts.rereadFault = map[string]func([]byte, error) ([]byte, error){
				"region-reread-same": func(again []byte, err error) ([]byte, error) { rereads++; return again, err },
				"region-reread-changed": func(again []byte, err error) ([]byte, error) {
					rereads++
					return append(bytes.Clone(again[:len(again)-1]), again[len(again)-1]^1), err
				},
				"region-reread-failed": func([]byte, error) ([]byte, error) { rereads++; return nil, errors.New("forced read error") },
			}[tc.name]
			code, err := Run(ctx, child, opts)
			data, _ := os.ReadFile(out.Name())
			t.Logf("supervisor:\n%sloader:\n%s", &logs, data)
			if err != nil || code != 0 {
				t.Fatalf("code=%d err=%v", code, err)
			}
			if strings.HasPrefix(tc.expected, "hook") && !strings.Contains(logs.String(), "injected hook") {
				t.Fatal("no successful injection reported")
			}
			// OnInject reports exactly the successful injections, with the
			// program ID the loader sees.
			if hooked := strings.HasPrefix(tc.expected, "hook"); hooked != (len(injected) == 1) || len(injected) > 1 {
				t.Fatalf("OnInject calls: %+v", injected)
			} else if hooked {
				inj := injected[0]
				if inj.Program != "p" || inj.Func != "entry_with_long_name" || inj.Type != ebpf.XDP || len(inj.Hooks) == 0 ||
					!strings.Contains(string(data), fmt.Sprintf("prog_id=%d\n", inj.ProgID)) || inj.ProgID == 0 {
					t.Fatalf("injection %+v does not match the loader", inj)
				}
				if inj.Stack.Source != "verifier" || len(inj.Stack.Functions) != 1 || inj.Stack.Functions[0].VerifiedDepth == 0 ||
					inj.Stack.Functions[0].Name != "entry_with_long_name" || inj.Stack.Functions[0].Slots == nil {
					t.Fatalf("injection has no verifier stack accounting: %+v", inj.Stack)
				}
			}
			// OnDiscover sees the original program once, with its one lookup.
			if discover != (len(discovered) == 1) || len(discovered) > 1 {
				t.Fatalf("OnDiscover calls: %+v", discovered)
			} else if discover {
				d := discovered[0]
				if d.Program != "p" || d.Func != "entry_with_long_name" || d.Type != ebpf.XDP || len(d.Lookups) != 1 ||
					d.Lookups[0].MapName != "sessions" || d.Lookups[0].Reason != "" || d.Maps["sessions"] != ebpf.Hash ||
					len(d.Calls) != 1 || d.Calls[0] != d.Lookups[0] {
					t.Fatalf("discovery %+v does not match the loader", d)
				}
				if d.Stack.Source != "verifier" || len(d.Stack.Functions) != 1 || d.Stack.Functions[0].VerifiedDepth == 0 {
					t.Fatalf("discovery has no verifier stack accounting: %+v", d.Stack)
				}
			}
			// A matched load that ends without hooks is reported, with how it
			// ended, once per BPF_PROG_LOAD: the loader repeats a refused load.
			matched := tc.name != "unmatched" && tc.name != "discover-only"
			want := map[bool]string{true: "load_refused", false: "original_loaded"}[tc.expected == "refused"]
			if hooked := strings.HasPrefix(tc.expected, "hook"); hooked || !matched {
				if len(refusals) != 0 {
					t.Fatalf("refusals %+v", refusals)
				}
			} else if len(refusals) == 0 || tc.expected != "refused" && len(refusals) != 1 || slices.ContainsFunc(refusals, func(r Refusal) bool {
				return r.Outcome != want || r.Program != "p" || r.Reason == "" || r.Cause != integrationCause(tc.name)
			}) {
				t.Fatalf("refusals %+v, want them with outcome %s", refusals, want)
			}
			if tc.name == "pre68-inexact" && strings.HasPrefix(tc.expected, "plain") &&
				!strings.Contains(logs.String(), "kernel before 6.8 does not count variable-offset stack accesses") {
				t.Fatal("old-kernel inexact function was not reported")
			}
			if tc.name == "maps-missing" && !strings.Contains(logs.String(), `Maps name "missing" matches no lookup`) {
				t.Fatal("no refusal of the unknown map name reported")
			}
			if tc.expected == "hook-rdonly" && !strings.Contains(logs.String(), ", static") {
				t.Fatal("no static hook reported")
			}
			if tc.name == "ops-update" && (len(injected) != 1 || len(injected[0].Hooks) != 1 ||
				injected[0].Hooks[0].Name != "lookup_hook_sessions_update" || injected[0].Hooks[0].Kind != inject.HookUpdate) {
				t.Fatalf("update hook not injected: %+v", injected)
			}
			if tc.name == "dispatch" && !strings.Contains(logs.String(), ", static, dispatch") {
				t.Fatal("no dispatch hook reported")
			}
			if tc.name == "region-validated" && !strings.Contains(logs.String(), `program "p": region validator validated windows=`) {
				t.Fatal("no region validation reported")
			}
			if strings.HasPrefix(tc.name, "region-rejected") && !strings.Contains(logs.String(),
				"injection skipped: region validator rejected the transform: not validated: stage kappa: forced; probe was not installed") {
				t.Fatal("no region validator rejection reported")
			}
			if reason := map[string]string{"region-reread-changed": "the instructions in the tracee changed while they were validated",
				"region-reread-failed": "forced read error"}[tc.name]; reason != "" && !strings.Contains(logs.String(),
				"injection skipped: region validator rejected the transform: "+reason+"; probe was not installed") {
				t.Fatal("no rejection of the instructions read again reported")
			}
			if strings.HasPrefix(tc.name, "region-reread") && rereads == 0 {
				t.Fatal("the instructions were not read again")
			}
		})
	}
}

func loadIntegrationProgram(t *testing.T, expected string) {
	t.Helper()
	// A "-alias" variant stores the key through a stack alias, so a bound of 0
	// passes the transform but the ctx spill is overwritten. The "-inexact"
	// variant also uses a verifier-bounded variable stack offset, which kernels
	// before 6.8 don't include in their reported stack depth.
	alias := strings.HasSuffix(expected, "-alias")
	expected = strings.TrimSuffix(expected, "-alias")
	inexact := strings.HasSuffix(expected, "-inexact")
	expected = strings.TrimSuffix(expected, "-inexact")
	// Without CAP_SYS_ADMIN the loader cannot open the program BTF by ID, so a
	// "-nocap" loader leaves the func_info check to its caller.
	nocap := strings.HasSuffix(expected, "-nocap")
	expected = strings.TrimSuffix(expected, "-nocap")
	u32 := &btf.Int{Name: "u32", Size: 4}
	spec := &ebpf.MapSpec{Name: "sessions", Type: ebpf.Hash, KeySize: 4, ValueSize: 4, MaxEntries: 1, Key: u32, Value: u32}
	mapTypes := strings.Contains(expected, "map-types")
	if mapTypes {
		spec.ValueSize = 8
		spec.Key, spec.Value = nil, nil
		if expected == "refused-map-types" {
			spec.Key = u32
			spec.Value = &btf.Struct{Name: "record", Size: 8, Members: []btf.Member{{Name: "identity", Type: u32}, {Name: "action", Type: u32, Offset: 32}}}
		}
	}
	if expected == "hook-rdonly" {
		spec.Flags = unix.BPF_F_RDONLY_PROG
	}
	m, err := ebpf.NewMap(spec)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	var value any = uint32(2)
	if mapTypes {
		value = struct{ Identity, Action uint32 }{7, 2}
	}
	if err := m.Put(uint32(0), value); err != nil {
		t.Fatal(err)
	}
	fn := &btf.Func{Name: "entry_with_long_name", Linkage: btf.GlobalFunc, Type: &btf.FuncProto{
		Return: &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed},
		Params: []btf.FuncParam{{Name: "ctx", Type: &btf.Pointer{Target: &btf.Struct{Name: "xdp_md", Size: 24}}}},
	}}
	store := asm.StoreImm(asm.RFP, -4, 0, asm.Word)
	if alias {
		store = asm.StoreImm(asm.R2, 0, 0, asm.Word)
	}
	insns := asm.Instructions{asm.Mov.Reg(asm.R6, asm.R1)}
	if inexact {
		insns = append(insns,
			asm.LoadMem(asm.R3, asm.R1, 16, asm.Word), asm.And.Imm(asm.R3, 3),
			asm.Mov.Reg(asm.R2, asm.RFP), asm.Add.Imm(asm.R2, -8), asm.Add.Reg(asm.R2, asm.R3),
			asm.StoreImm(asm.R2, 0, 0, asm.Byte),
		)
	}
	if expected == "hook-update" {
		insns = append(insns,
			asm.StoreImm(asm.RFP, -4, 0, asm.Word), asm.StoreImm(asm.RFP, -8, 2, asm.Word),
			asm.Mov.Reg(asm.R2, asm.RFP), asm.Add.Imm(asm.R2, -4),
			asm.Mov.Reg(asm.R3, asm.RFP), asm.Add.Imm(asm.R3, -8),
			asm.Mov.Imm(asm.R4, unix.BPF_NOEXIST),
			asm.LoadMapPtr(asm.R1, m.FD()), asm.FnMapUpdateElem.Call())
	}
	valueOffset := int16(0)
	if mapTypes {
		valueOffset = 4
	}
	insns = append(insns,
		asm.Mov.Reg(asm.R2, asm.RFP), asm.Add.Imm(asm.R2, -4),
		store,
		asm.LoadMapPtr(asm.R1, m.FD()), asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "done"),
		asm.LoadMem(asm.R0, asm.R0, valueOffset, asm.Word), asm.Return(),
		asm.Mov.Imm(asm.R0, 2).WithSymbol("done"), asm.Return(),
	)
	insns[0] = btf.WithFuncMetadata(insns[0].WithSymbol(fn.Name).WithSource(asm.Comment("loader lookup")), fn)
	p, err := ebpf.NewProgram(&ebpf.ProgramSpec{Name: "p", Type: ebpf.XDP, License: "GPL", Instructions: insns})
	if expected == "refused" || expected == "refused-map-types" {
		if err == nil {
			_ = p.Close()
			t.Fatal("fail-closed load unexpectedly succeeded")
		}
		fmt.Println("matched load refused")
		return
	}
	if err != nil {
		t.Fatalf("program load: %+v", err)
	}
	defer func() { _ = p.Close() }()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	programFDs := 0
	for _, entry := range entries {
		target, err := os.Readlink(filepath.Join("/proc/self/fd", entry.Name()))
		if err == nil && strings.Contains(target, "bpf-prog") {
			programFDs++
		}
	}
	if programFDs != 1 {
		t.Fatalf("open BPF program fds = %d, trial load fd leaked", programFDs)
	}
	info, err := p.Info()
	if err != nil {
		t.Fatal(err)
	}
	var funcs btf.FuncOffsets
	if !nocap {
		if funcs, err = info.FuncInfos(); err != nil {
			t.Fatal(err)
		}
	}
	found := false
	for _, f := range funcs {
		// Auto and entry rules name the hook lookup_hook_sessions or lookup_hook_entry.
		if strings.HasPrefix(f.Func.Name, "lookup_hook") {
			found = true
			if expected == "hook-map-types" {
				proto := f.Func.Type.(*btf.FuncProto)
				if len(proto.Params) != 3 {
					t.Fatalf("hook params: %+v", proto.Params)
				}
				ptr, ok := proto.Params[2].Type.(*btf.Pointer)
				if !ok {
					t.Fatalf("value is not a pointer: %v", proto.Params[2].Type)
				}
				v, ok := btf.UnderlyingType(ptr.Target).(*btf.Struct)
				if !ok || v.Name != "record" || len(v.Members) != 2 || v.Members[0].Name != "identity" || v.Members[1].Name != "action" {
					t.Fatalf("supplied record not present in kernel hook BTF: %v", ptr.Target)
				}
			}
		}
	}
	if !nocap && found != strings.HasPrefix(expected, "hook") {
		t.Fatalf("kernel func_info hook=%v, expected %s; funcs=%+v", found, expected, funcs)
	}
	action, _, err := p.Test(make([]byte, 64))
	if err != nil || action != 2 {
		t.Fatalf("BPF_PROG_TEST_RUN: action=%d err=%v", action, err)
	}
	id, _ := info.ID()
	fmt.Printf("kernel hook=%v, action=%d, functions=%d, prog_id=%d\n", found, action, len(funcs), id)
}

func TestIntegrationMapTypes(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root and BPF privileges")
	}
	if expected := os.Getenv("SYSCALLHOOK_MAP_TYPES_CHILD"); expected != "" {
		loadIntegrationProgram(t, expected)
		return
	}
	t.Run("extract-btf-id", integrationExtractMapBTF)
	// VMs can receive a precompiled fixture; local runs compile it with the
	// usual clang availability policy.
	elf := os.Getenv("SYSCALLHOOK_MAP_TYPES_ELF")
	if elf == "" {
		src, err := os.ReadFile("testdata/maptypes/program.c")
		if err != nil {
			t.Fatal(err)
		}
		elf = testutil.CompileBPFSource(t, string(src))
	}
	elf, err := filepath.Abs(elf)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(elf)
	if err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	for _, expected := range []string{"hook-map-types", "refused-map-types"} {
		t.Run(expected, func(t *testing.T) {
			t.Setenv("SYSCALLHOOK_MAP_TYPES_CHILD", expected)
			rule := testRule()
			rule.MapBTF = &MapBTF{ELF: elf, SHA256: digest}
			var logs bytes.Buffer
			var injected []Injection
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			out, err := os.Create(filepath.Join(t.TempDir(), "loader.out"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = out.Close() }()
			code, err := Run(ctx, []string{os.Args[0], "-test.run=^TestIntegrationMapTypes$", "-test.v"}, Options{
				Rules: []Rule{rule}, FailClosed: true, Log: &logs, Stdout: out, Stderr: out,
				OnInject: func(inj Injection) { injected = append(injected, inj) },
			})
			childOut, _ := os.ReadFile(out.Name())
			t.Logf("supervisor:\n%sloader:\n%s", &logs, childOut)
			if err != nil || code != 0 {
				t.Fatalf("code=%d err=%v", code, err)
			}
			if expected == "hook-map-types" {
				if len(injected) != 1 || !strings.Contains(logs.String(), "types from ELF sha256 "+digest[:12]+": key \"u32\", value \"record\"") {
					t.Fatalf("supplementation not reported: %+v", injected)
				}
			} else if len(injected) != 0 || !strings.Contains(logs.String(), "already has BTF") {
				t.Fatalf("existing-BTF refusal missing: %+v", injected)
			}
		})
	}
}

// Observe extractRaw against a real stopped loader's map info independently of
// the nonnil Key/Value refusal, so removing BTFID extraction is detectable.
func integrationExtractMapBTF(t *testing.T) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	t.Setenv("SYSCALLHOOK_MAP_TYPES_CHILD", "plain")
	cmd := exec.Command(os.Args[0], "-test.run=^TestIntegrationMapTypes$")
	cmd.SysProcAttr = &syscall.SysProcAttr{Ptrace: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	timer := time.AfterFunc(20*time.Second, func() { _ = cmd.Process.Kill() })
	defer timer.Stop()
	defer func() {
		_ = cmd.Process.Kill()
		for {
			var status unix.WaitStatus
			tid, err := unix.Wait4(-1, &status, unix.WALL|unix.WNOTHREAD, nil)
			if err == unix.EINTR {
				continue
			}
			if err != nil {
				break
			}
			if status.Stopped() {
				_ = unix.PtraceCont(tid, int(unix.SIGKILL))
			}
		}
		_ = cmd.Process.Release()
	}()
	pid := cmd.Process.Pid
	status, err := waitThread(pid)
	if err != nil || !status.Stopped() {
		t.Fatalf("initial stop: %v, %v", status, err)
	}
	if err := unix.PtraceSetOptions(pid, unix.PTRACE_O_TRACESYSGOOD|unix.PTRACE_O_TRACECLONE|unix.PTRACE_O_EXITKILL); err != nil {
		t.Fatal(err)
	}
	if err := unix.PtraceSyscall(pid, 0); err != nil {
		t.Fatal(err)
	}
	for {
		var status unix.WaitStatus
		tid, err := unix.Wait4(-1, &status, unix.WALL|unix.WNOTHREAD, nil)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if status.Exited() || status.Signaled() {
			if tid == pid {
				t.Fatal("loader exited before program load")
			}
			continue
		}
		if !status.Stopped() {
			continue
		}
		if status.StopSignal() != unix.SIGTRAP|0x80 {
			if err := unix.PtraceSyscall(tid, 0); err != nil && err != unix.ESRCH {
				t.Fatal(err)
			}
			continue
		}
		op, _, err := syscallStop(tid)
		if err != nil {
			t.Fatal(err)
		}
		var regs unix.PtraceRegs
		if err := unix.PtraceGetRegs(tid, &regs); err != nil {
			t.Fatal(err)
		}
		if op != 1 || regs.Orig_rax != unix.SYS_BPF || regs.Rdi != unix.BPF_PROG_LOAD {
			if err := unix.PtraceSyscall(tid, 0); err != nil && err != unix.ESRCH {
				t.Fatal(err)
			}
			continue
		}
		attr, err := readMemory(tid, regs.Rsi, regs.Rdx)
		if err != nil {
			t.Fatal(err)
		}
		if len(attr) < 64 || cstring(attr[48:64]) != "p" {
			if err := unix.PtraceSyscall(tid, 0); err != nil && err != unix.ESRCH {
				t.Fatal(err)
			}
			continue
		}
		if err := parseProgAttr(attr); err != nil {
			t.Fatalf("program attr: %v", err)
		}
		r, err := beginRemote(tid, regs, true)
		if err != nil {
			t.Fatalf("begin remote: %v", err)
		}
		raw, err := extractRaw(r, attr, nil)
		if err != nil {
			t.Fatalf("extractRaw: %v", err)
		}
		if len(raw.Maps) != 1 {
			t.Fatalf("maps: %+v", raw.Maps)
		}
		for _, m := range raw.Maps {
			if m.Name != "sessions" || m.BTFID == 0 || m.Key == nil || m.Value == nil {
				t.Fatalf("lost live map BTF: %+v", m)
			}
			t.Logf("extractRaw: map %s BTFID=%d, key=%s, value=%s", m.Name, m.BTFID, m.Key.TypeName(), m.Value.TypeName())
		}
		return
	}
}

// An ordinary loader's instruction array is usable for one successful load, so
// the supervisor must leave it to the original program. Both outcomes are checked
// through the program's behavior: the sled counts how far from its end the jump landed.
func TestIntegrationIndirectJump(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root and BPF privileges")
	}
	if expected := os.Getenv("SYSCALLHOOK_GOTOX_CHILD"); expected != "" {
		loadIndirectJump(t, expected)
		return
	}
	insnArray, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.MapType(34), KeySize: 4, ValueSize: 16, MaxEntries: 1})
	if errors.Is(err, unix.EINVAL) {
		t.Skipf("kernel lacks BPF_MAP_TYPE_INSN_ARRAY: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	_ = insnArray.Close()
	for _, tc := range []struct {
		name, expected string
		closed         bool
		change         func(*Options)
	}{
		{"fail-open", "plain", false, func(*Options) {}},
		{"fail-closed", "refused", true, func(*Options) {}},
		{"auto", "plain", false, func(o *Options) { o.Rules[0].Auto, o.Rules[0].Map = true, "" }},
		{"discover-only", "plain", false, func(o *Options) {
			o.Rules, o.OnDiscover = nil, func(Discovery) { t.Error("discovery of a program it cannot follow") }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SYSCALLHOOK_GOTOX_CHILD", tc.expected)
			out, err := os.Create(filepath.Join(t.TempDir(), "loader.out"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = out.Close() }()
			var logs bytes.Buffer
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			opts := Options{Rules: []Rule{testRule()}, FailClosed: tc.closed, Stdout: out, Stderr: out, Log: &logs,
				OnInject: func(inj Injection) { t.Errorf("injected: %+v", inj) }}
			tc.change(&opts)
			code, err := Run(ctx, []string{os.Args[0], "-test.run=^TestIntegrationIndirectJump$"}, opts)
			data, _ := os.ReadFile(out.Name())
			t.Logf("supervisor:\n%sloader:\n%s", &logs, data)
			if err != nil || code != 0 {
				t.Fatalf("code=%d err=%v", code, err)
			}
			if !strings.Contains(logs.String(), "indirect jump at") {
				t.Fatal("no refusal reported")
			}
		})
	}
}

func loadIndirectJump(t *testing.T, expected string) {
	t.Helper()
	u32 := &btf.Int{Name: "u32", Size: 4}
	sessions, err := ebpf.NewMap(&ebpf.MapSpec{Name: "sessions", Type: ebpf.Hash, KeySize: 4, ValueSize: 4, MaxEntries: 1, Key: u32, Value: u32})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sessions.Close() }()
	table, err := ebpf.NewMap(&ebpf.MapSpec{Name: "jt", Type: ebpf.MapType(34), KeySize: 4, ValueSize: 16, MaxEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = table.Close() }()
	fn := &btf.Func{Name: "entry", Linkage: btf.GlobalFunc, Type: &btf.FuncProto{
		Return: &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed},
		Params: []btf.FuncParam{{Name: "ctx", Type: &btf.Pointer{Target: &btf.Struct{Name: "xdp_md", Size: 24}}}},
	}}
	enter := asm.JEq.Imm(asm.R7, 0x7fffffff, "")
	enter.Offset = 4 // reaches the sled's head, which the table skips
	insns := asm.Instructions{
		asm.StoreImm(asm.RFP, -4, 0, asm.Word),
		asm.LoadMem(asm.R7, asm.R1, 12, asm.Word),
		asm.Mov.Reg(asm.R2, asm.RFP), asm.Add.Imm(asm.R2, -4),
		asm.LoadMapPtr(asm.R1, sessions.FD()), asm.FnMapLookupElem.Call(),
		asm.Mov.Imm(asm.R0, 0),
		enter,
		asm.LoadMapValue(asm.R3, table.FD(), 0),
		asm.LoadMem(asm.R3, asm.R3, 0, asm.DWord),
		{OpCode: asm.Ja.Op(asm.RegSource), Dst: asm.R3},
	}
	var head uint32
	for _, ins := range insns {
		head += uint32(ins.Size() / asm.InstructionSize)
	}
	for range 100 {
		insns = append(insns, asm.Add.Imm(asm.R0, 1))
	}
	insns = append(insns, asm.Return())
	insns[0] = btf.WithFuncMetadata(insns[0].WithSymbol(fn.Name).WithSource(asm.Comment("gotox loader")), fn)
	value := make([]byte, 16)
	binary.LittleEndian.PutUint32(value, head+60) // 40 increments remain
	if err := table.Put(uint32(0), value); err != nil {
		t.Fatal(err)
	}
	if err := table.Freeze(); err != nil {
		t.Fatal(err)
	}
	p, err := ebpf.NewProgram(&ebpf.ProgramSpec{Name: "p", Type: ebpf.XDP, License: "GPL", Instructions: insns})
	if expected == "refused" {
		if !errors.Is(err, unix.EPERM) {
			t.Fatalf("fail-closed load: %v", err)
		}
		return
	}
	if err != nil {
		t.Fatalf("program load: %+v", err)
	}
	defer func() { _ = p.Close() }()
	if action, _, err := p.Test(make([]byte, 64)); err != nil || action != 40 {
		t.Fatalf("BPF_PROG_TEST_RUN: action=%d err=%v", action, err)
	}
}

// The verifier allows 8192 pending jumps. The chain fixture uses all of them,
// so one more pending state refuses the load. A rewrite with the default
// branches keeps one more past a lookup whose program continues on a hit, and
// the miss-first branches one more past a lookup that continues on a miss.
func TestIntegrationJumpLimit(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root and BPF privileges")
	}
	if expected := os.Getenv("SYSCALLHOOK_JUMP_CHILD"); expected != "" {
		loadJumpChain(t, expected)
		return
	}
	for _, tc := range []struct {
		name, shape, expected string
		closed                bool
		ops                   []string
		logged                []string
		absent                []string
	}{
		{"retry-hit", "continue-on-hit", "hook", true, nil,
			[]string{"verifier jump sequence limit", "retrying with lookup misses first", "lookup branches miss-first"}, nil},
		{"retry-any", "continue-on-hit", "hook", true, []string{"lookup:any"},
			[]string{"retrying with lookup misses first", "lookup branches miss-first"}, nil},
		{"default-kept", "continue-on-miss", "hook", true, nil, []string{"injected"}, []string{"retrying", "lookup branches"}},
		// Neither layout fits both sites; the retry, whose base without sites
		// stands for the original, keeps one, also with --fail-closed.
		{"both-fail-open", "both", "hook", false, nil, []string{"retrying with lookup misses first", "retrying with fewer sites",
			"2 sites requested, 1 kept after 1 trial loads", "lookup branches miss-first"}, []string{"injection skipped"}},
		{"both-fail-closed", "both", "hook", true, nil, []string{"retrying with lookup misses first", "retrying with fewer sites",
			"2 sites requested, 1 kept after 1 trial loads", "lookup branches miss-first"}, []string{"injection skipped"}},
		// The region validator validates each rewrite that is sent: both
		// layouts and the one the retry keeps, not the retry's trials.
		{"both-validated", "both", "hook", true, nil, []string{"retrying with lookup misses first", "retrying with fewer sites",
			"2 sites requested, 1 kept after 1 trial loads", "lookup branches miss-first"}, []string{"injection skipped"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SYSCALLHOOK_JUMP_CHILD", tc.shape+":"+tc.expected)
			out, err := os.Create(filepath.Join(t.TempDir(), "loader.out"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = out.Close() }()
			rule := testRule()
			rule.Auto, rule.Map, rule.Ops = true, "", tc.ops
			var logs bytes.Buffer
			var injected []Injection
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			opts := Options{Rules: []Rule{rule}, FailClosed: tc.closed,
				Stdout: out, Stderr: out, Log: &logs, OnInject: func(inj Injection) { injected = append(injected, inj) }}
			if tc.name == "both-validated" {
				opts.RegionValidator = []string{regionvalBinary(t)}
			}
			code, err := Run(ctx, []string{os.Args[0], "-test.run=^TestIntegrationJumpLimit$"}, opts)
			data, _ := os.ReadFile(out.Name())
			t.Logf("supervisor:\n%sloader:\n%s", &logs, data)
			if err != nil || code != 0 {
				t.Fatalf("code=%d err=%v", code, err)
			}
			if want := map[bool]int{true: 2}[tc.expected == "hook"]; len(injected) != want {
				t.Fatalf("OnInject calls: %+v", injected)
			}
			for _, text := range tc.logged {
				if !strings.Contains(logs.String(), text) {
					t.Errorf("log lacks %q", text)
				}
			}
			for _, text := range tc.absent {
				if strings.Contains(logs.String(), text) {
					t.Errorf("log has %q", text)
				}
			}
			// Three sent rewrites per load; the kept one loads inside the
			// retry, before its summary.
			const validated = `program "p": region validator validated windows=`
			text := logs.String()
			last := strings.LastIndex(text, validated)
			if tc.name == "both-validated" && (strings.Count(text, validated) != 3*len(injected) ||
				last < strings.LastIndex(text, "retrying with fewer sites") || last > strings.LastIndex(text, "1 kept after")) {
				t.Error("not each sent rewrite, the kept one last, was validated")
			}
		})
	}
}

// loadJumpChain loads a program of 8192 unknown branches around its lookups and
// runs it on a hit and a miss, as a loader that knows nothing of the supervisor.
func loadJumpChain(t *testing.T, expected string) {
	t.Helper()
	shape, want, _ := strings.Cut(expected, ":")
	u32 := &btf.Int{Name: "u32", Size: 4}
	m, err := ebpf.NewMap(&ebpf.MapSpec{Name: "sessions", Type: ebpf.Hash, KeySize: 4, ValueSize: 4, MaxEntries: 1, Key: u32, Value: u32})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	fn := &btf.Func{Name: "entry", Linkage: btf.GlobalFunc, Type: &btf.FuncProto{
		Return: &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed},
		Params: []btf.FuncParam{{Name: "ctx", Type: &btf.Pointer{Target: &btf.Struct{Name: "xdp_md", Size: 24}}}},
	}}
	insns := asm.Instructions{asm.StoreImm(asm.RFP, -4, 0, asm.Word), asm.LoadMem(asm.R7, asm.R1, 16, asm.Word)}
	next := int32(100)
	chain := func(n int) {
		for i := range n {
			branch := asm.JEq.Imm(asm.R7, next, "")
			branch.Offset = int16(n - i - 1)
			insns = append(insns, branch)
			next++
		}
	}
	lookup := func(guard asm.Instruction) {
		guard.Offset = 2
		insns = append(insns, asm.Mov.Reg(asm.R2, asm.RFP), asm.Add.Imm(asm.R2, -4), asm.LoadMapPtr(asm.R1, m.FD()), asm.FnMapLookupElem.Call(),
			guard, asm.Mov.Imm(asm.R0, 1), asm.Return())
	}
	chain(100)
	if shape != "continue-on-miss" {
		lookup(asm.JNE.Imm(asm.R0, 0, ""))
	}
	chain(100)
	if shape != "continue-on-hit" {
		lookup(asm.JEq.Imm(asm.R0, 0, ""))
	}
	chain(7992)
	insns = append(insns, asm.Mov.Imm(asm.R0, 2), asm.Return())
	insns[0] = btf.WithFuncMetadata(insns[0].WithSymbol(fn.Name).WithSource(asm.Comment("jump chain")), fn)
	spec := &ebpf.ProgramSpec{Name: "p", Type: ebpf.XDP, License: "GPL", Instructions: insns}
	p, err := ebpf.NewProgram(spec)
	if want == "refused" {
		if !errors.Is(err, unix.EPERM) {
			t.Fatalf("fail-closed load: %v", err)
		}
		return
	}
	if err != nil {
		t.Fatalf("program load: %+v", err)
	}
	defer func() { _ = p.Close() }()
	// The first load also opens what cilium/ebpf caches; a second load of the
	// same program, retried the same way, adds only the program and the BTF
	// that cilium/ebpf keeps for it, as the unhooked load in both-fail-open
	// does. A BTF the supervisor loaded for an attempt would be one more.
	before := openFiles(t)
	again, err := ebpf.NewProgram(spec)
	if err != nil {
		t.Fatalf("second load: %+v", err)
	}
	defer func() { _ = again.Close() }()
	var added []string
	for fd, target := range openFiles(t) {
		if before[fd] != target {
			added = append(added, target)
		}
	}
	slices.Sort(added)
	if !slices.Equal(added, []string{"anon_inode:bpf-prog", "anon_inode:btf"}) {
		t.Fatalf("the second load left %v, want one program and its BTF", added)
	}
	for _, tc := range []struct {
		hit  bool
		want map[string]uint32
	}{{false, map[string]uint32{"continue-on-hit": 1, "continue-on-miss": 2, "both": 1}}, {true, map[string]uint32{"continue-on-hit": 2, "continue-on-miss": 1, "both": 1}}} {
		if tc.hit {
			if err := m.Put(uint32(0), uint32(9)); err != nil {
				t.Fatal(err)
			}
		}
		if action, _, err := p.Test(make([]byte, 64)); err != nil || action != tc.want[shape] {
			t.Fatalf("hit=%v: action=%d err=%v, want %d", tc.hit, action, err, tc.want[shape])
		}
	}
}

// openFiles maps each open descriptor to what it refers to.
func openFiles(t *testing.T) map[string]string {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, e := range entries {
		if target, err := os.Readlink("/proc/self/fd/" + e.Name()); err == nil {
			files[e.Name()] = target
		}
	}
	return files
}

// integrationCause is the Refusal.Cause of a TestIntegrationLoader case that
// ends without hooks.
func integrationCause(name string) string {
	switch {
	case strings.HasPrefix(name, "preload-analysis"):
		return "analysis"
	case name == "preload-verifier":
		return "verifier"
	case strings.HasPrefix(name, "ambiguous"):
		return "selector"
	case strings.HasPrefix(name, "preload"):
		return "stack"
	case strings.HasPrefix(name, "region-rejected"), strings.HasPrefix(name, "region-reread"):
		return "checker"
	}
	return "transform"
}
