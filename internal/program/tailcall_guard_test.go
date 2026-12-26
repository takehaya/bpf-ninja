package program

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/testutil"
)

// TestBpfGatedRefusesTailCallTarget pins the guard that keeps a gated
// capture away from the Linux 7.0 second-attach failure: a target that
// holds a PROG_ARRAY is refused up front, a plain one is not. On
// kernels below 7.0 both are allowed, so the refusal is only asserted
// where the kernel actually rejects the second attach.
func TestBpfGatedRefusesTailCallTarget(t *testing.T) {
	plain := loadDummyXDP(t)
	tailer, _ := loadTailCallXDP(t)
	stages := []Stage{{Expr: ""}, {IsFexit: true, Expr: ""}}

	probe, err := LoadMultiPoint([]attach.Target{{Program: plain, FuncName: xdpFuncName, Type: ebpf.XDP}},
		stages, nil, true, nil, EmitBoth)
	if err != nil {
		t.Fatalf("gated capture on a plain target: %v", err)
	}
	_ = probe.Close()

	guarded, err := LoadMultiPoint([]attach.Target{{Program: tailer, FuncName: tailCallFuncName, Type: ebpf.XDP}},
		stages, nil, true, nil, EmitBoth)
	if guarded != nil {
		t.Cleanup(func() { _ = guarded.Close() })
	}
	switch {
	case kernelHasTailCallAttachBug():
		if err == nil || !strings.Contains(err.Error(), "tail call") {
			t.Fatalf("gated capture on a tail-calling target: err = %v, want the tail-call refusal", err)
		}
	case err != nil:
		t.Fatalf("a kernel outside the CVE-2026-92485 window should still allow it: %v", err)
	}
}

// TestKernelVersion checks the release parses at all; the value is
// whatever this machine runs.
func TestKernelVersion(t *testing.T) {
	major, minor, _, ok := kernelVersion()
	if !ok || major < 4 {
		t.Fatalf("kernelVersion() = %d.%d, ok=%v; want a parsed Linux release", major, minor, ok)
	}
}

// TestLeadingInt pins the release-component parsing the guard relies
// on: a suffix straight after the number must still compare, since a
// release like 7.2-rc2 would otherwise disable the guard on an
// affected kernel.
func TestLeadingInt(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want int
		ok   bool
	}{
		{"7", 7, true},
		{"2-rc2", 2, true},
		{"0-btf-fixed+", 0, true},
		{"18", 18, true},
		{"rc2", 0, false},
		{"", 0, false},
	} {
		got, ok := leadingInt(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("leadingInt(%q) = %d, %v; want %d, %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

// TestTailCallAttachBugWindow pins the CVE-2026-92485 range the guard
// refuses in: 7.0 up to the 7.2.6 / 7.3-rc1 fix, with anything it
// cannot parse counted as affected.
func TestTailCallAttachBugWindow(t *testing.T) {
	for _, tc := range []struct {
		major, minor, patch int
		ok                  bool
		want                bool
	}{
		{6, 18, 0, true, false},
		{6, 6, 2, true, false},
		{7, 0, 0, true, true},
		{7, 1, 9, true, true},
		{7, 2, 0, true, true}, // 7.2.0-rc2, the host that panicked
		{7, 2, 5, true, true},
		{7, 2, 6, true, false},
		{7, 3, 0, true, false},
		{8, 0, 0, true, false},
		{0, 0, 0, false, true}, // unparsable reads as affected
	} {
		if got := tailCallAttachBugIn(tc.major, tc.minor, tc.patch, tc.ok); got != tc.want {
			t.Errorf("tailCallAttachBugIn(%d, %d, %d, %v) = %v, want %v",
				tc.major, tc.minor, tc.patch, tc.ok, got, tc.want)
		}
	}
}

// TestTracedTailCallDecision pins when a target whose function may already
// be traced is refused: only on an affected kernel and for a program that
// performs tail calls, and then for any link on the function or for a link
// list that cannot be read. The tail-call test and the link scan run only
// when they matter.
func TestTracedTailCallDecision(t *testing.T) {
	unused := func(what string) func() (int, error) {
		return func() (int, error) { t.Errorf("%s: links scanned", what); return 0, nil }
	}
	if err := tracedTailCallDecision("fn", false, func() bool { t.Error("out of window: tail calls read"); return true }, unused("out of window")); err != nil {
		t.Errorf("out of window: %v", err)
	}
	if err := tracedTailCallDecision("fn", true, func() bool { return false }, unused("no tail call")); err != nil {
		t.Errorf("no tail call: %v", err)
	}
	tailCalls := func() bool { return true }
	if err := tracedTailCallDecision("fn", true, tailCalls, func() (int, error) { return 0, nil }); err != nil {
		t.Errorf("zero links: %v", err)
	}
	err := tracedTailCallDecision("fn", true, tailCalls, func() (int, error) { return 2, nil })
	for _, want := range []string{"fn", "tail calls", "already attached", "trampoline", "CVE-2026-92485", "7.2.6", "7.3-rc1",
		"Detach the other tracer", "kernel that carries the fix"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("links present: err = %v, want it to mention %q", err, want)
		}
	}
	err = tracedTailCallDecision("fn", true, tailCalls, func() (int, error) { return 0, unix.EAGAIN })
	if err == nil || !errors.Is(err, unix.EAGAIN) || !strings.Contains(err.Error(), "CVE-2026-92485") ||
		!strings.Contains(err.Error(), "Run the command again, or use a kernel that carries the fix") {
		t.Errorf("scan error: err = %v, want a refusal that wraps EAGAIN and offers a retry", err)
	}
}

// TestTailCallBusyHint pins when an attach error gets the broken-trampoline
// hint: only for EBUSY, on an affected kernel, for a program that performs
// tail calls. The tail-call test runs only when the other two hold.
func TestTailCallBusyHint(t *testing.T) {
	busy := fmt.Errorf("create tracing link: %w", unix.EBUSY)
	unused := func(what string) func() bool {
		return func() bool { t.Errorf("%s: tail calls read", what); return true }
	}
	for _, tc := range []struct {
		name      string
		err       error
		affected  bool
		tailCalls func() bool
	}{
		{"another errno", fmt.Errorf("create tracing link: %w", unix.EINVAL), true, unused("another errno")},
		{"out of window", busy, false, unused("out of window")},
		{"no tail call", busy, true, func() bool { return false }},
	} {
		if got := tailCallBusyHint(tc.err, tc.affected, tc.tailCalls); got != tc.err {
			t.Errorf("%s: err = %v, want it unchanged", tc.name, got)
		}
	}
	got := tailCallBusyHint(busy, true, func() bool { return true })
	if !errors.Is(got, unix.EBUSY) {
		t.Errorf("hint dropped the errno: %v", got)
	}
	for _, want := range []string{"device or resource busy", "earlier attach to this function failed", "trampoline broken",
		"CVE-2026-92485", "crash the machine", "a reboot clears it"} {
		if !strings.Contains(got.Error(), want) {
			t.Errorf("hint %q does not mention %q", got, want)
		}
	}
}

// tailCallGuardRuns is how many times the privileged guard tests run a
// target after attaching to it.
const tailCallGuardRuns = 1000

// tailCallHookTarget is a program whose entry function calls two empty
// global functions, hookA and hookB, and then tail calls into a filled
// prog array. It is built from instructions with BTF so that no compiler
// pass can drop the calls. want is the leaf's verdict, so a run that
// returns it made the tail call.
type tailCallHookTarget struct {
	prog         *ebpf.Program
	typ          ebpf.ProgramType
	hookA, hookB string
	want         uint32
}

func loadTailCallHookTarget(t *testing.T, typ ebpf.ProgramType) tailCallHookTarget {
	t.Helper()
	testutil.SkipIfNotRoot(t)
	ctxName, ctxSize, prefix := "xdp_md", uint32(24), "tcg_xdp"
	fallThrough, leafRet := int32(2), int32(3) // XDP_PASS, XDP_TX
	if typ == ebpf.FlowDissector {
		ctxName, ctxSize, prefix = "__sk_buff", 192, "tcg_fd"
		fallThrough, leafRet = 0, 2 // BPF_OK, BPF_DROP
	}
	jmp, err := ebpf.NewMap(&ebpf.MapSpec{Name: prefix + "_jmp", Type: ebpf.ProgramArray, KeySize: 4, ValueSize: 4, MaxEntries: 1})
	if err != nil {
		t.Fatalf("prog array: %v", err)
	}
	t.Cleanup(func() { _ = jmp.Close() })
	leaf, err := ebpf.NewProgram(&ebpf.ProgramSpec{Name: prefix + "_leaf", Type: typ, License: "GPL",
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, leafRet), asm.Return()}})
	if err != nil {
		t.Fatalf("leaf: %v", err)
	}
	t.Cleanup(func() { _ = leaf.Close() })

	integer := &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}
	ctx := &btf.Pointer{Target: &btf.Struct{Name: ctxName, Size: ctxSize}}
	fn := func(name string) *btf.Func {
		return &btf.Func{Name: name, Linkage: btf.GlobalFunc,
			Type: &btf.FuncProto{Return: integer, Params: []btf.FuncParam{{Name: "ctx", Type: ctx}}}}
	}
	entry, hookA, hookB := prefix+"_main", prefix+"_hook_a", prefix+"_hook_b"
	insns := asm.Instructions{
		btf.WithFuncMetadata(asm.Mov.Reg(asm.R6, asm.R1).WithSymbol(entry), fn(entry)),
		asm.Call.Label(hookA),
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.Call.Label(hookB),
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.LoadMapPtr(asm.R2, jmp.FD()),
		asm.Mov.Imm(asm.R3, 0),
		asm.FnTailCall.Call(),
		asm.Mov.Imm(asm.R0, fallThrough),
		asm.Return(),
	}
	for _, h := range []string{hookA, hookB} {
		insns = append(insns, btf.WithFuncMetadata(asm.Mov.Imm(asm.R0, 0).WithSymbol(h), fn(h)), asm.Return())
	}
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{Name: entry, Type: typ, License: "GPL", Instructions: insns})
	if err != nil {
		t.Fatalf("target: %+v", err)
	}
	t.Cleanup(func() { _ = prog.Close() })
	if err := jmp.Put(uint32(0), uint32(leaf.FD())); err != nil {
		t.Fatalf("prog array put: %v", err)
	}
	if !performsTailCall(prog) {
		t.Fatal("the target does not read as performing tail calls")
	}
	return tailCallHookTarget{prog: prog, typ: typ, hookA: hookA, hookB: hookB, want: uint32(leafRet)}
}

// target is the attach target of one hook function of tg.
func (tg tailCallHookTarget) target(funcName string) attach.Target {
	return attach.Target{Program: tg.prog, FuncName: funcName, Type: tg.typ}
}

// links counts the tracing links on funcName, as the guard does.
func (tg tailCallHookTarget) links(t *testing.T, funcName string) int {
	t.Helper()
	guard, err := attach.NewExtensionGuard()
	if err != nil {
		t.Fatal(err)
	}
	n, err := (&Probe{extensionGuard: guard}).funcTracingLinks(tg.target(funcName))
	if err != nil {
		t.Fatalf("counting the tracing links on %s: %v", funcName, err)
	}
	return n
}

// run runs the target tailCallGuardRuns times and fails on another verdict.
func (tg tailCallHookTarget) run(t *testing.T) {
	t.Helper()
	for i := 0; i < tailCallGuardRuns; i++ {
		ret, err := tg.prog.Run(&ebpf.RunOptions{Data: untaggedIPv4TCP(), Repeat: 1})
		if err != nil || ret != tg.want {
			t.Fatalf("run %d: verdict %d, err %v; want %d", i, ret, err, tg.want)
		}
	}
}

// attachObserver attaches a tracing program that does nothing to funcName,
// standing for another tool's observer.
func (tg tailCallHookTarget) attachObserver(t *testing.T, funcName string, exit bool) {
	t.Helper()
	attachType := ebpf.AttachTraceFEntry
	if exit {
		attachType = ebpf.AttachTraceFExit
	}
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{Name: "tcg_other", Type: ebpf.Tracing, AttachType: attachType,
		AttachTo: funcName, AttachTarget: tg.prog, License: "GPL",
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}})
	if err != nil {
		t.Fatalf("loading the other observer: %v", err)
	}
	l, err := link.AttachTracing(link.TracingOptions{Program: prog, AttachType: attachType})
	if err != nil {
		_ = prog.Close()
		t.Fatalf("attaching the other observer: %v", err)
	}
	t.Cleanup(func() { _ = l.Close(); _ = prog.Close() })
}

// guardProbe is a probe with nothing attached, for calling the guard
// directly.
func guardProbe(t *testing.T) *Probe {
	t.Helper()
	guard, err := attach.NewExtensionGuard()
	if err != nil {
		t.Fatal(err)
	}
	return &Probe{extensionGuard: guard}
}

// requireGuardRefuses stops the test, before any capture attaches, when
// the guard would let a capture attach to funcName.
func (tg tailCallHookTarget) requireGuardRefuses(t *testing.T, funcName string) {
	t.Helper()
	if _, err := guardProbe(t).checkTracedTailCallTarget(tg.target(funcName)); err == nil {
		t.Fatalf("the guard lets a capture attach to %s, a traced function of a tail-calling program; stopping before that attach", funcName)
	}
}

// otherObserverExit is the kind of the other tool's observer that the
// capture tests attach before they capture on the same function. In the
// CVE-2026-92485 window it is an fentry, so a capture that the guard should
// refuse, and that still attaches because the guard call or the companion
// order regressed, makes only attaches after an fentry.
func otherObserverExit() bool { return !kernelHasTailCallAttachBug() }

// loadCapture, loadStatCalls and loadStatBytes attach the observers of a
// capture and of the two kinds of --stat run.
func loadCapture(targets []attach.Target, stage Stage) (*Probe, error) {
	return LoadMultiPoint(targets, []Stage{stage}, nil, true, nil, EmitBoth)
}

func loadStatCalls(targets []attach.Target, stage Stage) (*Probe, error) {
	stage.Stats = []StatSpec{{}}
	return LoadStat(targets, stage, nil, true, nil, false)
}

func loadStatBytes(targets []attach.Target, stage Stage) (*Probe, error) {
	stage.Stats = []StatSpec{{Columns: []string{"bytes"}}}
	return LoadStat(targets, stage, nil, true, nil, false)
}

func observerKind(exit bool) string {
	if exit {
		return "fexit"
	}
	return "fentry"
}

// observerNames lists the names of probe's observers in attach order.
func observerNames(t *testing.T, probe *Probe) []string {
	t.Helper()
	var names []string
	for _, pr := range probe.progs {
		info, err := pr.Info()
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, info.Name)
	}
	return names
}

// requireCompanionFirst stops the test unless a flow-dissector --mode exit
// capture attaches its companion fentry before its fexit. It checks on a
// program without a tail call, where either order attaches safely, before
// the test captures on a tail-calling one.
func requireCompanionFirst(t *testing.T) {
	t.Helper()
	plain := loadDummyFlowDissector(t, "tcg_fd_plain", 0)
	probe, err := LoadMultiPoint([]attach.Target{{Program: plain, FuncName: "tcg_fd_plain", Type: ebpf.FlowDissector}},
		[]Stage{{IsFexit: true}}, nil, true, nil, EmitBoth)
	if err != nil {
		t.Fatalf("flow-dissector exit capture on a program without a tail call: %v", err)
	}
	defer func() { _ = probe.Close() }()
	if names := observerNames(t, probe); !slices.Equal(names, []string{"bpf_ninja_nhoff", "bpf_ninja_exit"}) {
		t.Fatalf("observers in attach order = %v, want the companion fentry first; stopping before a tail-calling target", names)
	}
}

// loadDeadTailCallXDP loads an XDP program whose only tail call sits behind
// a switch that is off in a frozen read-only map, which is what a
// `const volatile` switch in .rodata compiles to. The verifier removes the
// call as dead code.
func loadDeadTailCallXDP(t *testing.T) *ebpf.Program {
	t.Helper()
	testutil.SkipIfNotRoot(t)
	jmp, err := ebpf.NewMap(&ebpf.MapSpec{Name: "tcg_dead_jmp", Type: ebpf.ProgramArray, KeySize: 4, ValueSize: 4, MaxEntries: 1})
	if err != nil {
		t.Fatalf("prog array: %v", err)
	}
	t.Cleanup(func() { _ = jmp.Close() })
	ro, err := ebpf.NewMap(&ebpf.MapSpec{Name: "tcg_dead_ro", Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1, Flags: unix.BPF_F_RDONLY_PROG})
	if err != nil {
		t.Fatalf("switch map: %v", err)
	}
	t.Cleanup(func() { _ = ro.Close() })
	if err := ro.Put(uint32(0), uint32(0)); err != nil {
		t.Fatal(err)
	}
	if err := ro.Freeze(); err != nil {
		t.Fatal(err)
	}
	fn := &btf.Func{Name: "tcg_dead_main", Linkage: btf.GlobalFunc, Type: &btf.FuncProto{
		Return: &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed},
		Params: []btf.FuncParam{{Name: "ctx", Type: &btf.Pointer{Target: &btf.Struct{Name: "xdp_md", Size: 24}}}},
	}}
	insns := asm.Instructions{
		btf.WithFuncMetadata(asm.Mov.Reg(asm.R6, asm.R1).WithSymbol(fn.Name), fn),
		asm.LoadMapValue(asm.R1, ro.FD(), 0),
		asm.LoadMem(asm.R1, asm.R1, 0, asm.Word),
		asm.JEq.Imm(asm.R1, 0, "off"),
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.LoadMapPtr(asm.R2, jmp.FD()),
		asm.Mov.Imm(asm.R3, 0),
		asm.FnTailCall.Call(),
		asm.Mov.Imm(asm.R0, 2).WithSymbol("off"),
		asm.Return(),
	}
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{Name: fn.Name, Type: ebpf.XDP, License: "GPL", Instructions: insns})
	if err != nil {
		t.Fatalf("target: %+v", err)
	}
	t.Cleanup(func() { _ = prog.Close() })
	return prog
}

// TestBpfPerformsTailCallDeadCall pins performsTailCall on a program whose
// only tail call the verifier removed as dead code. The kernel marks the
// program as tail-calling before it removes the call, so the guards must
// count it: no bpf_tail_call is left in its translated instructions, and
// performsTailCall still reports it from its prog array. Nothing attaches.
func TestBpfPerformsTailCallDeadCall(t *testing.T) {
	prog := loadDeadTailCallXDP(t)
	info, err := prog.Info()
	if err != nil {
		t.Fatal(err)
	}
	insns, err := info.Instructions()
	if err != nil {
		t.Fatalf("reading the translated instructions: %v", err)
	}
	for i := range insns {
		if insns[i].IsBuiltinCall() && asm.BuiltinFunc(insns[i].Constant) == asm.FnTailCall {
			t.Fatalf("the verifier kept the tail call at %d, so the fixture does not test a removed call", i)
		}
	}
	if !performsTailCall(prog) {
		t.Fatal("performsTailCall misses a program whose tail call the verifier removed as dead code")
	}
}

// TestBpfFlowDissectorExitTailCall pins the order of a flow-dissector
// --mode exit capture: its companion fentry goes in before the fexit, the
// order every kernel accepts on a function of a tail-calling program. It
// attaches, the target keeps its verdict and every run is captured, and
// after the capture closes a fresh one attaches to the same function. The
// order is checked first on a program without a tail call, and a failed
// first capture stops the test before it attaches again.
func TestBpfFlowDissectorExitTailCall(t *testing.T) {
	requireCompanionFirst(t)
	tg := loadTailCallHookTarget(t, ebpf.FlowDissector)
	for round := 1; round <= 2; round++ {
		ok := t.Run(fmt.Sprintf("capture-%d", round), func(t *testing.T) {
			probe, err := LoadMultiPoint([]attach.Target{tg.target(tg.hookA)}, []Stage{{IsFexit: true}}, nil, true, nil, EmitBoth)
			if err != nil {
				t.Fatalf("flow-dissector exit capture: %v", err)
			}
			defer func() { _ = probe.Close() }()
			if names := observerNames(t, probe); !slices.Equal(names, []string{"bpf_ninja_nhoff", "bpf_ninja_exit"}) {
				t.Fatalf("observers in attach order = %v, want the companion fentry first", names)
			}
			if n := tg.links(t, tg.hookA); n != 2 {
				t.Fatalf("tracing links on %s = %d, want 2", tg.hookA, n)
			}
			tg.run(t)
			if err := probe.Quiesce(); err != nil {
				t.Fatal(err)
			}
			if got := readCapture(t, probe); len(got[0]) != 0 || len(got[1]) != tailCallGuardRuns {
				t.Fatalf("entry/exit records = %d/%d, want 0/%d", len(got[0]), len(got[1]), tailCallGuardRuns)
			}
			if err := probe.Close(); err != nil {
				t.Fatal(err)
			}
			if n := tg.links(t, tg.hookA); n != 0 {
				t.Fatalf("tracing links on %s after close = %d, want 0", tg.hookA, n)
			}
			tg.run(t)
		})
		if !ok {
			break // the failed capture may have left the function's trampoline broken
		}
	}
}

// TestBpfTailCallTracedFunctionRefused pins the guard on a function of a
// tail-calling program that another tracer already observes. On a kernel
// with CVE-2026-92485 the capture refuses that function with
// attach.TargetTailCallGuardRefused and still attaches to the program's
// other hook; elsewhere it attaches to both.
//
// What keeps an affected kernel safe even if the code regresses: the other
// observer is an fentry there, so a capture that should be refused makes
// only attaches after an fentry (measured to work for one more fentry or
// fexit; the flow-dissector row would add fentry and fexit, safe by
// inference). The guard is checked directly before each capture, the
// companion order on a program without a tail call, and both stop the test
// before it attaches. The guard against a fexit, the shape that fails, is
// called directly and attaches nothing.
func TestBpfTailCallTracedFunctionRefused(t *testing.T) {
	major, minor, patch, _ := kernelVersion()
	affected := kernelHasTailCallAttachBug()
	t.Logf("kernel %d.%d.%d, in the CVE-2026-92485 window: %v", major, minor, patch, affected)
	otherExit := otherObserverExit()
	for _, tc := range []struct {
		capture   string
		typ       ebpf.ProgramType
		stage     Stage // the capture's one stage
		perTarget int   // tracing links the capture puts on each function
		load      func(targets []attach.Target, stage Stage) (*Probe, error)
	}{
		{"xdp-exit", ebpf.XDP, Stage{IsFexit: true}, 1, loadCapture},
		{"flow-dissector-exit", ebpf.FlowDissector, Stage{IsFexit: true}, 2, loadCapture},
		{"xdp-entry", ebpf.XDP, Stage{}, 1, loadCapture},
		{"stat-xdp-exit", ebpf.XDP, Stage{IsFexit: true}, 1, loadStatCalls},
		{"stat-flow-dissector-exit-calls", ebpf.FlowDissector, Stage{IsFexit: true}, 1, loadStatCalls},
		{"stat-flow-dissector-exit-bytes", ebpf.FlowDissector, Stage{IsFexit: true}, 2, loadStatBytes},
		{"stat-xdp-entry", ebpf.XDP, Stage{}, 1, loadStatCalls},
	} {
		t.Run(tc.capture+"-after-"+observerKind(otherExit), func(t *testing.T) {
			if tc.typ == ebpf.FlowDissector {
				requireCompanionFirst(t)
			}
			tg := loadTailCallHookTarget(t, tc.typ)
			tg.attachObserver(t, tg.hookA, otherExit)
			if affected {
				tg.requireGuardRefuses(t, tg.hookA)
			}
			targets := []attach.Target{tg.target(tg.hookA), tg.target(tg.hookB)}
			probe, err := tc.load(targets, tc.stage)
			if err != nil {
				t.Fatalf("capture on %s and %s: %v", tg.hookA, tg.hookB, err)
			}
			defer func() { _ = probe.Close() }()
			wantAttached, wantLinksA := []int{0, 1}, 1+tc.perTarget
			if affected {
				wantAttached, wantLinksA = []int{1}, 1
				ds := probe.TargetDiagnostics
				if len(ds) != 1 || ds[0].FuncName != tg.hookA || ds[0].Reason != attach.TargetTailCallGuardRefused || !ds[0].Skipped ||
					!strings.Contains(ds[0].Detail, "already attached") {
					t.Fatalf("diagnostics = %+v, want %s refused with %s", ds, tg.hookA, attach.TargetTailCallGuardRefused)
				}
			}
			if !slices.Equal(probe.AttachedTargetIndices, wantAttached) {
				t.Fatalf("attached targets = %v, want %v", probe.AttachedTargetIndices, wantAttached)
			}
			if a, b := tg.links(t, tg.hookA), tg.links(t, tg.hookB); a != wantLinksA || b != tc.perTarget {
				t.Fatalf("tracing links on %s and %s = %d and %d, want %d and %d", tg.hookA, tg.hookB, a, b, wantLinksA, tc.perTarget)
			}
			tg.run(t)
			if !affected {
				return
			}
			// With the function as the only target, the refusal is the
			// capture's error.
			single, err := tc.load(targets[:1], tc.stage)
			if single != nil {
				_ = single.Close()
			}
			if err == nil || !strings.Contains(err.Error(), tg.hookA) || !strings.Contains(err.Error(), "already attached") ||
				!strings.Contains(err.Error(), "CVE-2026-92485") {
				t.Fatalf("single-target capture: err = %v, want the tail call guard's refusal", err)
			}
		})
	}
	t.Run("guard-after-fexit", func(t *testing.T) {
		tg := loadTailCallHookTarget(t, ebpf.XDP)
		tg.attachObserver(t, tg.hookA, true)
		reason, err := guardProbe(t).checkTracedTailCallTarget(tg.target(tg.hookA))
		switch {
		case affected && (reason != attach.TargetTailCallGuardRefused || err == nil || !strings.Contains(err.Error(), "already attached")):
			t.Fatalf("guard on %s after a fexit: reason %q, err %v; want the refusal", tg.hookA, reason, err)
		case !affected && (reason != "" || err != nil):
			t.Fatalf("guard on %s after a fexit outside the window: reason %q, err %v; want no refusal", tg.hookA, reason, err)
		}
	})
}

// TestBpfArgEchoTailCallTracedFunctionRefused pins the same guard on
// --arg-echo, which attaches outside the capture path: on a kernel with
// CVE-2026-92485 it refuses a function of a tail-calling program that
// another tracer already observes, and elsewhere it attaches. As in
// TestBpfTailCallTracedFunctionRefused, the other observer is an fentry in
// the window, and the guard is checked directly first.
func TestBpfArgEchoTailCallTracedFunctionRefused(t *testing.T) {
	tg := loadTailCallHookTarget(t, ebpf.XDP)
	tg.attachObserver(t, tg.hookA, otherObserverExit())
	affected := kernelHasTailCallAttachBug()
	if affected {
		tg.requireGuardRefuses(t, tg.hookA)
	}
	params := []attach.FuncParamInfo{{Name: "ctx", Index: 0, Size: 8}}
	probe, err := LoadArgEcho(tg.prog, tg.hookA, nil, params, false, false, attach.FuncAvailability{})
	if probe != nil {
		defer func() { _ = probe.Close() }()
	}
	if !affected {
		if err != nil {
			t.Fatalf("--arg-echo on %s: %v", tg.hookA, err)
		}
		return
	}
	if err == nil || !strings.Contains(err.Error(), "already attached") || !strings.Contains(err.Error(), "CVE-2026-92485") {
		t.Fatalf("--arg-echo on %s: err = %v, want the tail call guard's refusal", tg.hookA, err)
	}
	if n := tg.links(t, tg.hookA); n != 1 {
		t.Fatalf("tracing links on %s = %d, want only the other observer's", tg.hookA, n)
	}
}

// TestBpfTailCallReplacedFunction pins the message for a function of a
// tail-calling program that a freplace program replaced: on every kernel
// the capture refuses it with the extension check's "replaced by EXT
// program" and attach.TargetObserverLoadFailed, not with the tail call
// guard's advice to detach the extension. The freplace link is the
// function's only link, and the capture attaches nothing to it.
func TestBpfTailCallReplacedFunction(t *testing.T) {
	tg := loadTailCallHookTarget(t, ebpf.XDP)
	fn := &btf.Func{Name: "tcg_ext", Linkage: btf.GlobalFunc, Type: &btf.FuncProto{
		Return: &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed},
		Params: []btf.FuncParam{{Name: "ctx", Type: &btf.Pointer{Target: &btf.Struct{Name: "xdp_md", Size: 24}}}},
	}}
	ext, err := ebpf.NewProgram(&ebpf.ProgramSpec{Name: fn.Name, Type: ebpf.Extension, AttachTo: tg.hookA, AttachTarget: tg.prog, License: "GPL",
		Instructions: asm.Instructions{btf.WithFuncMetadata(asm.Mov.Imm(asm.R0, 0).WithSymbol(fn.Name), fn), asm.Return()}})
	if err != nil {
		t.Fatalf("loading the extension: %+v", err)
	}
	t.Cleanup(func() { _ = ext.Close() })
	l, err := link.AttachFreplace(nil, "", ext)
	if err != nil {
		t.Fatalf("replacing %s: %v", tg.hookA, err)
	}
	t.Cleanup(func() { _ = l.Close() })

	// The other global function of an extended program reads as a
	// possible freplace slot; this capture may attach there.
	other := tg.target(tg.hookB)
	other.AllowDispatcherSlot = true
	probe, err := LoadMultiPoint([]attach.Target{tg.target(tg.hookA), other}, []Stage{{}}, nil, true, nil, EmitBoth)
	if err != nil {
		t.Fatalf("capture on %s and %s: %v", tg.hookA, tg.hookB, err)
	}
	defer func() { _ = probe.Close() }()
	ds := probe.TargetDiagnostics
	if len(ds) != 1 || ds[0].FuncName != tg.hookA || ds[0].Reason != attach.TargetObserverLoadFailed ||
		!strings.Contains(ds[0].Detail, "replaced by EXT program") {
		t.Fatalf("diagnostics = %+v, want %s refused by the extension check", ds, tg.hookA)
	}
	if !slices.Equal(probe.AttachedTargetIndices, []int{1}) {
		t.Fatalf("attached targets = %v, want [1]", probe.AttachedTargetIndices)
	}
	if n := tg.links(t, tg.hookA); n != 1 {
		t.Fatalf("tracing links on %s = %d, want only the freplace link", tg.hookA, n)
	}
}

// TestBpfFollowerTailCallOwnLink attaches a follower twice to one function
// of a tail-calling program. The second attach passes the program-level
// check, since every link on the program is this capture's own; on a kernel
// with CVE-2026-92485 the tail call guard then refuses it, because it counts
// the capture's own link too. Elsewhere it attaches again. The capture is
// in entry mode, so even a regressed guard makes only an fentry after an
// fentry.
func TestBpfFollowerTailCallOwnLink(t *testing.T) {
	initial := loadTailCallHookTarget(t, ebpf.XDP)
	probe, err := LoadMultiPoint([]attach.Target{initial.target(initial.hookA)}, []Stage{{}}, nil, true, nil, EmitBoth)
	if err != nil {
		t.Fatalf("entry capture: %v", err)
	}
	defer func() { _ = probe.Close() }()
	later := loadTailCallHookTarget(t, ebpf.XDP)
	id := progID(t, later.prog)
	follower := followerTarget(t, id, later.hookA)
	if _, err := probe.AttachFollower(0, follower, filter.TargetFilters{}, nil); err != nil {
		t.Fatalf("first follow of %s: %v", later.hookA, err)
	}
	_, err = probe.AttachFollower(0, follower, filter.TargetFilters{}, nil)
	wantLinks := 2
	if kernelHasTailCallAttachBug() {
		wantLinks = 1
		if err == nil || errors.Is(err, ErrObservedByOther) || !strings.Contains(err.Error(), attach.TargetTailCallGuardRefused) {
			t.Fatalf("second follow of %s: err = %v, want the tail call guard's refusal", later.hookA, err)
		}
	} else if err != nil {
		t.Fatalf("second follow of %s outside the window: %v", later.hookA, err)
	}
	if got := probe.ObserverLinks(id); got != wantLinks {
		t.Fatalf("observer links on the followed program = %d, want %d", got, wantLinks)
	}
}
