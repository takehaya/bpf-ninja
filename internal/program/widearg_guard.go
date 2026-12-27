package program

import (
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"

	"github.com/takehaya/bpf-ninja/internal/attach"
)

// An integer parameter of 9 to 16 bytes (__int128) takes two registers. Kernels
// without 814cba835ef6 ("bpf, x86: Fix trampoline stack size for 128-bit
// arguments") count one in the x86 trampoline of an fentry or fexit.
//
// From 6.6 on (473e3150e30a) they still save both, and the last one overwrites
// the caller's frame pointer: the machine panics when the traced function
// returns. RHEL 9 has that code under version 5.14. Upstream 6.1 does not save
// the last register, and the function goes on with what the observer left there.

// wideArgBugIn reports whether an observer at such a function can do damage on
// the given kernel. The fix is in 7.3-rc1 and in the stable releases below. A
// release that cannot be parsed counts as affected.
func wideArgBugIn(major, minor, patch int, ok bool) bool {
	fixed, backported := map[[2]int]int{
		{6, 1}: 191, {6, 6}: 160, {6, 12}: 110, {6, 18}: 52, {7, 2}: 6,
	}[[2]int{major, minor}]
	switch {
	case !ok:
		return true
	case backported:
		return patch < fixed
	default:
		return major < 7 || major == 7 && minor < 3
	}
}

// checkWideArgTarget refuses an observer at funcName when it would do damage
// on the running kernel.
func checkWideArgTarget(guard *attach.ExtensionGuard, prog *ebpf.Program, funcName string) error {
	if hostArch != "amd64" {
		return nil
	}
	spec, err := guard.Spec(prog)
	if err != nil {
		return err
	}
	var fn *btf.Func
	if err := spec.TypeByName(funcName, &fn); err != nil {
		return err
	}
	major, minor, patch, ok := kernelVersion()
	if !wideArgBugIn(major, minor, patch, ok) {
		return nil
	}
	return checkWideParams(fn)
}

// checkWideParams refuses fn when a parameter is an integer of more than 8
// bytes. A struct is safe: only a static function can take one by value, and the
// kernel then ignores the prototype and saves all five argument registers.
func checkWideParams(fn *btf.Func) error {
	proto, ok := fn.Type.(*btf.FuncProto)
	if !ok {
		return nil
	}
	for _, p := range proto.Params {
		if i, ok := btf.UnderlyingType(p.Type).(*btf.Int); ok && i.Size > 8 {
			return fmt.Errorf("function %q: parameter %q is a %d-byte integer; on this kernel an fentry or fexit on such a function can corrupt the running program or panic the machine "+
				"(fixed in 6.1.191, 6.6.160, 6.12.110, 6.18.52, 7.2.6 and 7.3-rc1), so bpf-ninja does not attach to it. "+
				"Pass that parameter by pointer, capture at the caller, or use a kernel with the fix", fn.Name, p.Name, i.Size)
		}
	}
	return nil
}
