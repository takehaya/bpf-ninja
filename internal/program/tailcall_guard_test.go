package program

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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

// TestBpfGatedTailCallTarget pins a gated (entry + exit) capture on a
// function of a tail-calling program on every kernel, also with another
// tool's fentry on the function. In the CVE-2026-92485 window it attaches
// only because both observers are loaded before the fexit is attached. Each
// round captures twice what it runs: tailCallGuardRuns runs give that many
// pairs, and with the target running on another thread from before the
// attach until after the detach every record has its pair and no hold is
// lost. A close that failed in the kernel would make the next round's attach
// fail.
func TestBpfGatedTailCallTarget(t *testing.T) {
	for _, typ := range []ebpf.ProgramType{ebpf.XDP, ebpf.FlowDissector} {
		for _, foreign := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s-foreign-fentry-%v", typ, foreign), func(t *testing.T) {
				tg := loadTailCallHookTarget(t, typ)
				if foreign {
					tg.attachObserver(t, tg.hookA, ebpf.AttachTraceFEntry)
				}
				for round, busy := range []bool{false, true, false} {
					stop := func() {}
					if busy {
						stop = tg.runInBackground(t)
					}
					probe, err := LoadMultiPoint([]attach.Target{tg.target(tg.hookA)}, []Stage{{}, {IsFexit: true}}, nil, true, nil, EmitBoth)
					if err != nil {
						stop()
						t.Fatalf("round %d: gated capture on a tail-calling target: %v", round, err)
					}
					tg.run(t)
					err = probe.Quiesce()
					stop()
					if err != nil {
						t.Fatalf("round %d: %v", round, err)
					}
					requirePairs(t, probe, busy)
					if err := probe.Close(); err != nil {
						t.Fatalf("round %d: %v", round, err)
					}
				}
				tg.run(t)
			})
		}
	}
}

// requirePairs checks the records of a quiesced gated capture of tg.run:
// tailCallGuardRuns pairs, or more when the target also ran elsewhere, and
// no hold lost.
func requirePairs(t *testing.T, probe *Probe, more bool) {
	t.Helper()
	got := readCapture(t, probe)
	exits := map[uint64]bool{}
	for _, pkt := range got[1] {
		exits[pkt.PacketID] = true
	}
	for _, pkt := range got[0] {
		if !exits[pkt.PacketID] {
			t.Fatalf("entry record %#x has no exit record", pkt.PacketID)
		}
	}
	entries := len(got[0])
	if entries != len(got[1]) || entries < tailCallGuardRuns || (!more && entries != tailCallGuardRuns) {
		t.Fatalf("entry/exit records = %d/%d for %d runs", entries, len(got[1]), tailCallGuardRuns)
	}
	st, err := probe.ExportStats()
	if err != nil {
		t.Fatal(err)
	}
	if st.Submitted != uint64(2*entries) || st != (ExportStats{Submitted: st.Submitted}) {
		t.Fatalf("counters = %+v, want %d submitted and nothing lost", st, 2*entries)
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
// refuses in: 6.19 up to the 7.2.6 / 7.3-rc1 fix, with anything it
// cannot parse counted as affected.
func TestTailCallAttachBugWindow(t *testing.T) {
	for _, tc := range []struct {
		major, minor, patch int
		ok                  bool
		want                bool
	}{
		{6, 18, 0, true, false},
		{6, 18, 53, true, false},
		{6, 19, 0, true, true},
		{6, 19, 14, true, true},
		{5, 19, 0, true, false},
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
// performs tail calls, and then for any link that is not an fentry, one of
// an unknown kind included, or for a link list that cannot be read. The
// tail-call test and the link scan run only when they matter.
func TestTracedTailCallDecision(t *testing.T) {
	unused := func(what string) func() ([]ebpf.AttachType, error) {
		return func() ([]ebpf.AttachType, error) { t.Errorf("%s: links scanned", what); return nil, nil }
	}
	held := 0
	lock := func() (func(), error) { held++; return func() { held-- }, nil }
	noLock := func() (func(), error) { t.Error("locked for nothing"); return func() {}, nil }
	if _, err := tracedTailCallDecision("fn", false, func() bool { t.Error("out of window: tail calls read"); return true }, noLock, unused("out of window")); err != nil {
		t.Errorf("out of window: %v", err)
	}
	if _, err := tracedTailCallDecision("fn", true, func() bool { return false }, noLock, unused("no tail call")); err != nil {
		t.Errorf("no tail call: %v", err)
	}
	tailCalls := func() bool { return true }
	const fentry = ebpf.AttachTraceFEntry
	for _, tc := range []struct {
		kinds  []ebpf.AttachType
		refuse bool
	}{
		{nil, false},
		{[]ebpf.AttachType{fentry}, false},
		{[]ebpf.AttachType{fentry, fentry, fentry}, false},
		{[]ebpf.AttachType{ebpf.AttachTraceFExit}, true},
		{[]ebpf.AttachType{fentry, ebpf.AttachTraceFExit}, true},
		{[]ebpf.AttachType{ebpf.AttachModifyReturn}, true},
		{[]ebpf.AttachType{58}, true},        // BPF_TRACE_FSESSION, an fentry and a fexit in one link
		{[]ebpf.AttachType{0, fentry}, true}, // a freplace link, or a kind that was not read
	} {
		unlock, err := tracedTailCallDecision("fn", true, tailCalls, lock, func() ([]ebpf.AttachType, error) {
			if held != 1 {
				t.Errorf("links %v: scanned without the lock", tc.kinds)
			}
			return tc.kinds, nil
		})
		if (held == 0) != tc.refuse {
			t.Errorf("links %v: lock held = %d after the check, want it held unless refused", tc.kinds, held)
		}
		if unlock(); held != 0 {
			t.Errorf("links %v: lock not released", tc.kinds)
		}
		if (err != nil) != tc.refuse {
			t.Errorf("links %v: err = %v, want a refusal: %v", tc.kinds, err, tc.refuse)
			continue
		}
		for _, want := range []string{"fn", "tail calls", "already attached", "not an fentry", "trampoline", "CVE-2026-92485", "7.2.6", "7.3-rc1",
			"Detach that program", "kernel that carries the fix"} {
			if tc.refuse && !strings.Contains(err.Error(), want) {
				t.Errorf("links %v: err = %v, want it to mention %q", tc.kinds, err, want)
			}
		}
	}
	_, err := tracedTailCallDecision("fn", true, tailCalls, lock, func() ([]ebpf.AttachType, error) { return nil, unix.EAGAIN })
	if err == nil || !errors.Is(err, unix.EAGAIN) || !strings.Contains(err.Error(), "CVE-2026-92485") ||
		!strings.Contains(err.Error(), "Run the command again, or use a kernel that carries the fix") {
		t.Errorf("scan error: err = %v, want a refusal that wraps EAGAIN and offers a retry", err)
	}
	if held != 0 {
		t.Error("scan error: lock not released")
	}
	_, err = tracedTailCallDecision("fn", true, tailCalls, func() (func(), error) { return nil, ErrFollowerLockTimeout }, unused("lock error"))
	if !errors.Is(err, ErrFollowerLockTimeout) || !strings.Contains(err.Error(), "Run the command again") {
		t.Errorf("lock error: err = %v, want a refusal that wraps the timeout and offers a retry", err)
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
	for _, want := range []string{"device or resource busy", "loaded for this function while another one was attached at its exit",
		"CVE-2026-92485", "machine can panic", "leave that tool running and reboot"} {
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
	kinds, err := (&Probe{extensionGuard: guard}).funcTracingLinks(tg.target(funcName))
	if err != nil {
		t.Fatalf("counting the tracing links on %s: %v", funcName, err)
	}
	return len(kinds)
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

// runInBackground runs the target on another thread until the returned
// function is called; that function fails the test on another verdict.
func (tg tailCallHookTarget) runInBackground(t *testing.T) func() {
	t.Helper()
	var stopped atomic.Bool
	done := make(chan error)
	started := make(chan struct{})
	go func() {
		var err error
		for i := 0; !stopped.Load(); i++ {
			ret, runErr := tg.prog.Run(&ebpf.RunOptions{Data: untaggedIPv4TCP(), Repeat: 1})
			if err == nil && (runErr != nil || ret != tg.want) {
				err = fmt.Errorf("background run %d: verdict %d, err %v; want %d", i, ret, runErr, tg.want)
			}
			if i == 0 {
				close(started)
			}
		}
		done <- err
	}()
	<-started
	return func() {
		stopped.Store(true)
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
}

// attachObserver attaches a tracing program that does nothing to funcName,
// standing for another tool's observer, and returns the function that
// closes it.
func (tg tailCallHookTarget) attachObserver(t *testing.T, funcName string, attachType ebpf.AttachType) func() {
	t.Helper()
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
	closeBoth := sync.OnceFunc(func() { _ = l.Close(); _ = prog.Close() })
	t.Cleanup(closeBoth)
	return closeBoth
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
	unlock, _, err := guardProbe(t).checkTracedTailCallTarget(tg.target(funcName))
	if unlock(); err == nil {
		t.Fatalf("the guard lets a capture attach to %s, a traced function of a tail-calling program; stopping before that attach", funcName)
	}
}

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

// TestBpfTailCallTracedFunction pins the guard on a function of a
// tail-calling program that another tracer already observes. A capture
// beside fentry links attaches on every kernel, and stays intact when one of
// them closes while it runs. Beside a fexit it attaches outside the
// CVE-2026-92485 window; in it the capture refuses that function with
// attach.TargetTailCallGuardRefused, before it loads anything for it, and
// still attaches to the program's other hook. The guard is checked directly
// before such a capture and stops the test when it lets the capture through.
func TestBpfTailCallTracedFunction(t *testing.T) {
	major, minor, patch, _ := kernelVersion()
	affected := kernelHasTailCallAttachBug()
	t.Logf("kernel %d.%d.%d, in the CVE-2026-92485 window: %v", major, minor, patch, affected)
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
		t.Run(tc.capture+"-beside-fentry", func(t *testing.T) {
			tg := loadTailCallHookTarget(t, tc.typ)
			closeFirst := tg.attachObserver(t, tg.hookA, ebpf.AttachTraceFEntry)
			tg.attachObserver(t, tg.hookA, ebpf.AttachTraceFEntry)
			for round := range 2 {
				probe, err := tc.load([]attach.Target{tg.target(tg.hookA)}, tc.stage)
				if err != nil {
					t.Fatalf("round %d: capture beside fentry links: %v", round, err)
				}
				defer func() { _ = probe.Close() }()
				tg.run(t)
				closeFirst()
				tg.run(t)
				if err := probe.Quiesce(); err != nil {
					t.Fatal(err)
				}
				var n int
				if probe.plan.stat != nil {
					n = int(sumCPUs(readStatOrFail(t, probe, 0).Calls))
				} else {
					got := readCapture(t, probe)
					n = len(got[0]) + len(got[1])
				}
				if n != 2*tailCallGuardRuns {
					t.Fatalf("round %d: %d records, want %d", round, n, 2*tailCallGuardRuns)
				}
				if n := tg.links(t, tg.hookA); n != 1 {
					t.Fatalf("round %d: tracing links on %s after the capture = %d, want the other fentry's", round, tg.hookA, n)
				}
			}
			tg.run(t)
		})
		t.Run(tc.capture+"-beside-fexit", func(t *testing.T) {
			tg := loadTailCallHookTarget(t, tc.typ)
			tg.attachObserver(t, tg.hookA, ebpf.AttachTraceFExit)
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
			// capture's error, for a gated capture too.
			gated := func(targets []attach.Target, _ Stage) (*Probe, error) {
				return LoadMultiPoint(targets, []Stage{{}, {IsFexit: true}}, nil, true, nil, EmitBoth)
			}
			for i, load := range []func([]attach.Target, Stage) (*Probe, error){tc.load, gated} {
				single, err := load(targets[:1], tc.stage)
				if single != nil {
					_ = single.Close()
				}
				if err == nil || !strings.Contains(err.Error(), tg.hookA) || !strings.Contains(err.Error(), "already attached") ||
					!strings.Contains(err.Error(), "CVE-2026-92485") {
					t.Fatalf("single-target capture %d: err = %v, want the tail call guard's refusal", i, err)
				}
			}
		})
	}
}

// TestBpfArgEchoTailCallTracedFunction pins the same guard on --arg-echo,
// which attaches outside the capture path: beside another tool's fentry it
// attaches at entry and at exit, and beside a fexit it is refused on a
// kernel with CVE-2026-92485, where the guard is checked directly first.
func TestBpfArgEchoTailCallTracedFunction(t *testing.T) {
	affected := kernelHasTailCallAttachBug()
	params := []attach.FuncParamInfo{{Name: "ctx", Index: 0, Size: 8}}
	for _, other := range []ebpf.AttachType{ebpf.AttachTraceFEntry, ebpf.AttachTraceFExit} {
		for _, exit := range []bool{false, true} {
			t.Run(fmt.Sprintf("exit-%v-beside-%s", exit, other), func(t *testing.T) {
				tg := loadTailCallHookTarget(t, ebpf.XDP)
				tg.attachObserver(t, tg.hookA, other)
				refused := affected && other != ebpf.AttachTraceFEntry
				if refused {
					tg.requireGuardRefuses(t, tg.hookA)
				}
				probe, err := LoadArgEcho(tg.prog, tg.hookA, nil, params, exit, false, attach.FuncAvailability{})
				if probe != nil {
					defer func() { _ = probe.Close() }()
				}
				if refused != (err != nil) {
					t.Fatalf("--arg-echo on %s: err = %v, want a refusal: %v", tg.hookA, err, refused)
				}
				if refused && (!strings.Contains(err.Error(), "already attached") || !strings.Contains(err.Error(), "CVE-2026-92485")) {
					t.Fatalf("--arg-echo on %s: err = %v, want the tail call guard's refusal", tg.hookA, err)
				}
				want := 2
				if refused {
					want = 1
				}
				if n := tg.links(t, tg.hookA); n != want {
					t.Fatalf("tracing links on %s = %d, want %d", tg.hookA, n, want)
				}
				tg.run(t)
			})
		}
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
// check, since every link on the program is this capture's own. In exit mode
// the tail call guard then refuses it on a kernel with CVE-2026-92485,
// because the capture's own fexit counts too; in entry mode, and elsewhere,
// it attaches again.
func TestBpfFollowerTailCallOwnLink(t *testing.T) {
	for _, exit := range []bool{false, true} {
		t.Run(fmt.Sprintf("exit-%v", exit), func(t *testing.T) {
			initial := loadTailCallHookTarget(t, ebpf.XDP)
			probe, err := LoadMultiPoint([]attach.Target{initial.target(initial.hookA)}, []Stage{{IsFexit: exit}}, nil, true, nil, EmitBoth)
			if err != nil {
				t.Fatalf("capture: %v", err)
			}
			defer func() { _ = probe.Close() }()
			later := loadTailCallHookTarget(t, ebpf.XDP)
			id := progID(t, later.prog)
			follower := followerTarget(t, id, later.hookA)
			if _, err := probe.AttachFollower(0, follower, filter.TargetFilters{}, nil); err != nil {
				t.Fatalf("first follow of %s: %v", later.hookA, err)
			}
			refused := exit && kernelHasTailCallAttachBug()
			if refused {
				later.requireGuardRefuses(t, later.hookA)
			}
			_, err = probe.AttachFollower(0, follower, filter.TargetFilters{}, nil)
			wantLinks := 2
			if refused {
				wantLinks = 1
				if err == nil || errors.Is(err, ErrObservedByOther) || !strings.Contains(err.Error(), attach.TargetTailCallGuardRefused) {
					t.Fatalf("second follow of %s: err = %v, want the tail call guard's refusal", later.hookA, err)
				}
			} else if err != nil {
				t.Fatalf("second follow of %s: %v", later.hookA, err)
			}
			if got := probe.ObserverLinks(id); got != wantLinks {
				t.Fatalf("observer links on the followed program = %d, want %d", got, wantLinks)
			}
			later.run(t)
		})
	}
}
