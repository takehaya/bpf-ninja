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

// On an affected kernel, loading a tracing or freplace program for a function
// of a program that performs tail calls makes the kernel forget how that
// function enters its trampoline: by a jmp once the function has a fexit, by
// a call while it has only fentry links. It then assumes a call. With only
// fentry links that is right, and every later attach and close works. With a
// fexit it is wrong: the next attach fails with EBUSY, and so does the next
// close, which frees the trampoline while the function still jumps to it
// (WARN_ON_ONCE in bpf_tracing_link_release), so the next run can crash the
// machine. The load alone does it, even one the verifier refuses. Attaching
// and closing programs that were loaded before the fexit was attached is
// safe in any order. Other functions of the program are not affected.
//
// Upstream is CVE-2026-92485: check_attach_btf_id assigned
// tr->flags = BPF_TRAMP_F_TAIL_CALL_CTX without preserving
// BPF_TRAMP_F_CALL_ORIG, from which bpf_trampoline_use_jmp derives the
// instruction. Fixed in 7.2.6 and 7.3-rc1 (48a0209d8da0, 61aaa8782bec).
//
// So on an affected kernel bpf-ninja loads nothing for a function that holds
// a link other than an fentry (checkTracedTailCallTarget), and holds a lock
// from that check to the last attach, so that two bpf-ninja processes cannot
// load for the function between each other's check and attach. On every
// kernel attachTarget loads all observers of a target before it attaches
// the fexit.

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
// CVE-2026-92485. The window is 6.19, where functions began to enter their
// trampoline by a jmp, up to the 7.2.6 / 7.3-rc1 fix. A release that cannot
// be parsed counts as affected, since the failure mode here is a kernel
// panic.
func kernelHasTailCallAttachBug() bool {
	return tailCallAttachBugIn(kernelVersion())
}

// tailCallAttachBugIn is the version test, split out so it can be
// checked without the kernel it runs on.
func tailCallAttachBugIn(major, minor, patch int, ok bool) bool {
	switch {
	case !ok:
		return true
	case major < 6, major == 6 && minor < 19:
		return false // no jmp into a trampoline yet
	case major > 7, major == 7 && minor > 2:
		return false // 7.3-rc1 and later carry the fix
	case major == 7 && minor == 2 && patch >= 6:
		return false // 7.2.6 and later carry the fix
	default:
		return true // 6.19, 7.0, 7.1, 7.2.0 .. 7.2.5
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

// checkTracedTailCallTarget refuses t on a kernel with CVE-2026-92485 when
// t's program performs tail calls and t's function holds a tracing link
// other than an fentry. Every link on the function counts, this capture's
// own included (a function given twice in exit mode); links on other
// functions of the program do not. attachTarget calls it once per target,
// before it loads anything for the function. It returns the reason for
// attachTarget with the error.
//
// unlock is never nil. The caller calls it after the target's last attach,
// or after closing what it attached when that failed.
//
// A freplace link is a tracing link too. When the extension check refuses
// the function, its error ("replaced by EXT program ...") is returned with
// the reason that check has on other kernels, so the advice stays to
// target the extension rather than to detach it.
//
// The check cannot stop another tool from loading a program for the function
// while this capture's fexit is attached; closing that fexit then fails as
// described above, and bpf-ninja cannot prevent it.
func (p *Probe) checkTracedTailCallTarget(t attach.Target) (unlock func(), reason string, err error) {
	unlock, err = tracedTailCallDecision(t.FuncName, kernelHasTailCallAttachBug(),
		func() bool { return performsTailCall(t.Program) }, lockTailCallTarget,
		func() ([]ebpf.AttachType, error) { return p.funcTracingLinks(t) })
	if err == nil {
		return unlock, "", nil
	}
	if extErr := p.extensionGuard.Check(t.Program, t.FuncName, t.AllowDispatcherSlot); extErr != nil {
		return unlock, attach.TargetObserverLoadFailed, extErr
	}
	return unlock, attach.TargetTailCallGuardRefused, err
}

// tracedTailCallDecision is checkTracedTailCallTarget's decision, split out
// so it can be checked without the kernel. tailCalls, lock and links run
// only when they matter, in this order; links returns the attach type of
// each link. An error of lock or links refuses too, and a refusal releases
// the lock.
func tracedTailCallDecision(funcName string, affected bool, tailCalls func() bool, lock func() (func(), error), links func() ([]ebpf.AttachType, error)) (unlock func(), err error) {
	unlock = func() {}
	if !affected || !tailCalls() {
		return unlock, nil
	}
	const risk = "on this kernel another observer on such a function can break the kernel's trampoline and panic the machine (CVE-2026-92485, fixed in 7.2.6 and 7.3-rc1), so bpf-ninja does not attach to it"
	release, err := lock()
	if err != nil {
		return unlock, fmt.Errorf("%s is in a program that performs tail calls, and bpf-ninja cannot make sure that no other bpf-ninja attaches to it at the same time (%w); %s. "+
			"Run the command again, or use a kernel that carries the fix", funcName, err, risk)
	}
	kinds, err := links()
	if err != nil {
		release()
		return unlock, fmt.Errorf("%s is in a program that performs tail calls, and the tracing links on it cannot be read (%w); %s. "+
			"Run the command again, or use a kernel that carries the fix", funcName, err, risk)
	}
	if slices.ContainsFunc(kinds, func(k ebpf.AttachType) bool { return k != ebpf.AttachTraceFEntry }) {
		release()
		return unlock, fmt.Errorf("%s is in a program that performs tail calls, and a fexit or another tracing program that is not an fentry is already attached to it; %s. "+
			"Detach that program, or use a kernel that carries the fix. A function named twice in this command counts too", funcName, risk)
	}
	return release, nil
}

// funcTracingLinks returns the attach types of the tracing links on t's
// function: those whose target is t's program and whose target BTF ID is the
// function's ID in that program's BTF, the ID an fentry or fexit on it
// attaches through.
func (p *Probe) funcTracingLinks(t attach.Target) ([]ebpf.AttachType, error) {
	info, err := t.Program.Info()
	if err != nil {
		return nil, err
	}
	id, _ := info.ID()
	spec, err := p.extensionGuard.Spec(t.Program)
	if err != nil {
		return nil, err
	}
	var fn *btf.Func
	if err := spec.TypeByName(t.FuncName, &fn); err != nil {
		return nil, err
	}
	btfID, err := spec.TypeID(fn)
	if err != nil {
		return nil, err
	}
	return tracingLinksOn(uint32(id), btfID)
}

// tailCallBusyHint adds to an fentry/fexit attach error what EBUSY usually
// means on a kernel with CVE-2026-92485 for a program that performs tail
// calls: something was loaded for the function while a fexit was attached,
// so the program that holds the fexit cannot detach it cleanly. Split out so it can be checked without the kernel; tailCalls runs
// only for an EBUSY on an affected kernel.
func tailCallBusyHint(err error, affected bool, tailCalls func() bool) error {
	if !errors.Is(err, unix.EBUSY) || !affected || !tailCalls() {
		return err
	}
	return fmt.Errorf("%w (on this kernel this usually means that a tracing program was loaded for this function while another one was attached at its exit, CVE-2026-92485; "+
		"the machine can panic once the tool that holds the exit stops, so leave that tool running and reboot)", err)
}
