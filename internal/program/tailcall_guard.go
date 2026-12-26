package program

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"

	"github.com/takehaya/bpf-ninja/internal/attach"
)

// On an affected kernel, an fentry/fexit attach to a function of a program
// that performs a tail call fails with EBUSY once that function holds a
// fexit, and releasing the first link then fails its trampoline unlink
// (WARN_ON_ONCE in bpf_tracing_link_release), after which the next
// execution of the target can fault in __bpf_prog_enter_recur. A second
// attach to a function that holds only fentry links works, and different
// functions of the program do not affect each other. Kernels outside the
// window attach every combination fine.
//
// Upstream is CVE-2026-92485: the verifier assigned
// tr->flags = BPF_TRAMP_F_TAIL_CALL_CTX without preserving
// BPF_TRAMP_F_CALL_ORIG, so the trampoline poked the target's nop with
// a jmp instead of a call and could not restore it. Fixed in 7.2.6 and
// 7.3-rc1 (48a0209d8da0, 61aaa8782bec).
//
// So on an affected kernel bpf-ninja refuses, up front rather than walking
// into the failure, a gated capture (it always attaches fentry and fexit to
// one function; checkGatedTailCallTarget) and any target whose function
// already has a tracing link (checkTracedTailCallTarget). A standalone
// flow-dissector fexit attaches its companion fentry first (attachTarget).

// leadingInt reads the digits at the start of s ("2" from "2-rc2",
// "0" from "0-btf-fixed+"). ok is false when there are none.
func leadingInt(s string) (int, bool) {
	end := 0
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	if end == 0 {
		return 0, false
	}
	n, err := strconv.Atoi(s[:end])
	return n, err == nil
}

// kernelVersion returns the running kernel's major, minor and patch.
// The release comes from uname(2), so a restricted /proc cannot hide
// it, and each component is read as its leading digits so a suffix
// like "7.2-rc2" or "7.2.0-rc2-btf-fixed+" still parses. ok is false
// when the release cannot be read or parsed.
func kernelVersion() (major, minor, patch int, ok bool) {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return 0, 0, 0, false
	}
	parts := strings.SplitN(unix.ByteSliceToString(u.Release[:]), ".", 3)
	if len(parts) < 2 {
		return 0, 0, 0, false
	}
	major, ok1 := leadingInt(parts[0])
	minor, ok2 := leadingInt(parts[1])
	if !ok1 || !ok2 {
		return 0, 0, 0, false
	}
	if len(parts) > 2 {
		patch, _ = leadingInt(parts[2]) // absent or odd reads as 0
	}
	return major, minor, patch, true
}

// kernelHasTailCallAttachBug reports whether the running kernel carries
// CVE-2026-92485. The window is 7.0 up to the 7.2.6 / 7.3-rc1 fix:
// below 7.0 both attaches were measured to work, and a release that
// cannot be parsed counts as affected, since the failure mode here is a
// kernel panic.
func kernelHasTailCallAttachBug() bool {
	return tailCallAttachBugIn(kernelVersion())
}

// tailCallAttachBugIn is the version test, split out so it can be
// checked without the kernel it runs on.
func tailCallAttachBugIn(major, minor, patch int, ok bool) bool {
	switch {
	case !ok:
		return true
	case major < 7:
		return false
	case major > 7, minor > 2:
		return false // 7.3-rc1 and later carry the fix
	case minor == 2 && patch >= 6:
		return false // 7.2.6 and later carry the fix
	default:
		return true // 7.0, 7.1, 7.2.0 .. 7.2.5
	}
}

// performsTailCall reports whether the kernel treats prog as a program that
// tail-calls. It looks for a bpf_tail_call in the translated instructions
// (subprograms included) and, when it finds none or the kernel hides the
// instructions (kptr_restrict and friends), for a PROG_ARRAY, the map a
// tail call needs. The map counts after a clean scan too: the verifier
// marks a program as tail-calling before it removes dead code, so a tail
// call behind a switch that is off is gone from the instructions while
// the program is still treated as tail-calling. A program that holds a
// prog array without calling into it is therefore counted as well.
//
// It misses a program whose loader also replaced the load of the unused
// prog array: that program holds no PROG_ARRAY, and program info does not
// expose the kernel's flag.
//
// Errors read as "no": the guard must not turn a permission problem into
// a refused capture.
func performsTailCall(prog *ebpf.Program) bool {
	info, err := prog.Info()
	if err != nil {
		return false
	}
	if insns, err := info.Instructions(); err == nil {
		for i := range insns {
			if insns[i].IsBuiltinCall() && asm.BuiltinFunc(insns[i].Constant) == asm.FnTailCall {
				return true
			}
		}
	}
	ids, ok := info.MapIDs()
	if !ok {
		return false
	}
	for _, id := range ids {
		m, err := ebpf.NewMapFromID(id)
		if err != nil {
			continue
		}
		mi, err := m.Info()
		_ = m.Close()
		if err == nil && mi.Type == ebpf.ProgramArray {
			return true
		}
	}
	return false
}

// checkGatedTailCallTarget refuses a gated capture whose target can
// tail-call on a kernel where the second attach is rejected.
func checkGatedTailCallTarget(prog *ebpf.Program, funcName string) error {
	if !kernelHasTailCallAttachBug() || !performsTailCall(prog) {
		return nil
	}
	return fmt.Errorf("%s performs tail calls, and this kernel rejects the second fentry/fexit attach such a program needs for a gated (entry + exit) capture (CVE-2026-92485, fixed in 7.2.6 and 7.3-rc1); "+
		"the failure can leave the trampoline inconsistent and panic the machine, so bpf-ninja stops here. "+
		"Capture one point at a time (a single --mode), or use a kernel that carries the fix", funcName)
}

// checkTracedTailCallTarget refuses t on a kernel with CVE-2026-92485 when
// t's program performs tail calls and t's function already has a tracing
// link. An attach to such a function fails once it holds a fexit; the rule
// is coarser and refuses any link, whatever its kind. Every link on the
// function counts, this capture's own included (a follower attached twice
// to one function); links on other functions of the program do not.
// attachTarget calls it once per target, before the target's first
// observer, so the target's own observers never count. It returns the
// reason for attachTarget with the error.
//
// A freplace link is a tracing link too. When the extension check refuses
// the function, its error ("replaced by EXT program ...") is returned with
// the reason that check has on other kernels, so the advice stays to
// target the extension rather than to detach it.
//
// The check cannot stop another tool, or a second bpf-ninja capture
// started at the same time, from attaching to the function after it, or
// after this capture's fexit is in place; that attach then fails as
// described above, and bpf-ninja cannot prevent it.
func (p *Probe) checkTracedTailCallTarget(t attach.Target) (string, error) {
	err := tracedTailCallDecision(t.FuncName, kernelHasTailCallAttachBug(),
		func() bool { return performsTailCall(t.Program) },
		func() (int, error) { return p.funcTracingLinks(t) })
	if err == nil {
		return "", nil
	}
	if extErr := p.extensionGuard.Check(t.Program, t.FuncName, t.AllowDispatcherSlot); extErr != nil {
		return attach.TargetObserverLoadFailed, extErr
	}
	return attach.TargetTailCallGuardRefused, err
}

// tracedTailCallDecision is checkTracedTailCallTarget's decision, split out
// so it can be checked without the kernel. tailCalls and links run only
// when they matter, and a links error refuses too.
func tracedTailCallDecision(funcName string, affected bool, tailCalls func() bool, links func() (int, error)) error {
	if !affected || !tailCalls() {
		return nil
	}
	const risk = "on this kernel a second fentry/fexit attach to such a function can break the kernel's trampoline and panic the machine (CVE-2026-92485, fixed in 7.2.6 and 7.3-rc1), so bpf-ninja does not attach to it"
	n, err := links()
	switch {
	case err != nil:
		return fmt.Errorf("%s is in a program that performs tail calls, and the tracing links on it cannot be read (%w); %s. "+
			"Run the command again, or use a kernel that carries the fix", funcName, err, risk)
	case n > 0:
		return fmt.Errorf("%s is in a program that performs tail calls, and another tracing program is already attached to it (%d tracing link(s)); %s. "+
			"Detach the other tracer, or use a kernel that carries the fix", funcName, n, risk)
	}
	return nil
}

// funcTracingLinks counts the tracing links on t's function: those whose
// target is t's program and whose target BTF ID is the function's ID in
// that program's BTF, the ID an fentry or fexit on it attaches through.
func (p *Probe) funcTracingLinks(t attach.Target) (int, error) {
	return p.funcTracingLinksExcept(t, 0)
}

func (p *Probe) funcTracingLinksExcept(t attach.Target, exclude uint32) (int, error) {
	info, err := t.Program.Info()
	if err != nil {
		return 0, err
	}
	id, _ := info.ID()
	spec, err := p.extensionGuard.Spec(t.Program)
	if err != nil {
		return 0, err
	}
	var fn *btf.Func
	if err := spec.TypeByName(t.FuncName, &fn); err != nil {
		return 0, err
	}
	btfID, err := spec.TypeID(fn)
	if err != nil {
		return 0, err
	}
	if exclude == 0 {
		return tracingLinksOn(uint32(id), btfID)
	}
	return tracingLinksOnWith(func() (int, error) {
		var ids []uint32
		n, err := scanTracingLinksOn(uint32(id), btfID, &ids)
		if slices.Contains(ids, exclude) {
			n--
		}
		return n, err
	})
}

// tailCallBusyHint adds to an fentry/fexit attach error what EBUSY usually
// means on a kernel with CVE-2026-92485 for a program that performs tail
// calls: the function's trampoline was left broken by an earlier failed
// attach. Split out so it can be checked without the kernel; tailCalls runs
// only for an EBUSY on an affected kernel.
func tailCallBusyHint(err error, affected bool, tailCalls func() bool) error {
	if !errors.Is(err, unix.EBUSY) || !affected || !tailCalls() {
		return err
	}
	return fmt.Errorf("%w (on this kernel this usually means an earlier attach to this function failed and left its trampoline broken, CVE-2026-92485; "+
		"running the target can then crash the machine, and a reboot clears it)", err)
}
