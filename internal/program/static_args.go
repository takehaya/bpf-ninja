package program

import (
	"fmt"
	"strings"
	"sync"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/ctxflow"
	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/record"
)

// Filter records snapshot the filter reads. Entry records can read additional
// arguments, except for key/value slots whose byte limit is zero. Default
// recording applies only to generated hooks, which have a fixed ABI. A counter
// can also read arguments as columns and as its key.
func argumentReads(tf filter.TargetFilters, rec *record.Layout, stat *statRun, echo []attach.FuncParamInfo) []string {
	var names []string
	for _, a := range tf.Args {
		names = append(names, a.ParamName)
	}
	for _, s := range tf.Sets {
		for _, k := range s.Fields {
			names = append(names, k.ParamName)
		}
	}
	for _, a := range tf.StatArgs {
		names = append(names, a.Param.Name)
	}
	names = append(names, stat.argKeys()...)
	for _, p := range echo {
		names = append(names, p.Name)
	}
	if rec != nil && rec.Mode == record.ModeEntry {
		for _, s := range []record.Scalar{rec.Site, rec.Status} {
			if s.Present() {
				names = append(names, s.Name)
			}
		}
		for _, b := range []record.Bytes{rec.Key, rec.Value} {
			if b.Present() && b.Len != 0 {
				names = append(names, b.Name)
			}
		}
	}
	return names
}

// kernelSymbols names the helpers translated calls reach. They are part of the
// kernel image, so one slow read of /proc/kallsyms serves every target.
var kernelSymbols = sync.OnceValue(func() *attach.KernelSymbols {
	syms, _ := attach.LoadKernelSymbols() // without it no helper is known
	return syms
})

// checkArgumentPositions refuses to read arguments of t when a register may
// not hold the parameter its BTF prototype puts there. It checks the whole
// prototype once, even if only one argument is requested. Echo and callers
// that build their own targets may not have set Generated.
func checkArgumentPositions(guard *attach.ExtensionGuard, t attach.Target, tf filter.TargetFilters, rec *record.Layout, stat *statRun, echo []attach.FuncParamInfo) error {
	names := argumentReads(tf, rec, stat, echo)
	if len(names) == 0 || t.Generated {
		return nil
	}
	remedy := "Make the function global"
	spec, err := guard.Spec(t.Program)
	if err == nil {
		var fn *btf.Func
		err = spec.TypeByName(t.FuncName, &fn)
		if err == nil && !attach.IsGeneratedHook(spec, t.FuncName) {
			if err = checkOneRegisterParams(fn); err != nil {
				remedy = "Pass that parameter by pointer"
			} else if fn.Linkage == btf.StaticFunc {
				err = checkStaticArgs(t)
			}
		}
	}
	if err == nil {
		return nil
	}
	if echo == nil {
		remedy += " or filter on the packet"
	}
	return fmt.Errorf("function %q: cannot verify argument position for %q: %w. %s", t.FuncName, strings.Join(names, ", "), err, remedy)
}

// checkOneRegisterParams refuses a prototype whose parameters are not in
// consecutive registers. A struct or an integer of 9 to 16 bytes takes two and
// an empty struct none. The verifier accepts such an integer even in a global
// function, where the kernel's own argument slots are unreliable as well. BTF
// describes a vector as an array, and each element takes a register; an array
// parameter in C is a pointer.
func checkOneRegisterParams(fn *btf.Func) error {
	proto, ok := fn.Type.(*btf.FuncProto)
	if !ok {
		return fmt.Errorf("no BTF prototype")
	}
	for _, p := range proto.Params {
		if _, ok := btf.UnderlyingType(p.Type).(*btf.Array); ok {
			return fmt.Errorf("parameter %q is a vector, which takes a register for each element", p.Name)
		}
		if size, err := btf.Sizeof(p.Type); err != nil || size < 1 || size > 8 {
			return fmt.Errorf("parameter %q takes %d bytes, not one argument register", p.Name, size)
		}
	}
	return nil
}

func checkStaticArgs(t attach.Target) error {
	info, err := t.Program.Info()
	if err != nil {
		return fmt.Errorf("reading program info: %w", err)
	}
	insns, err := info.Instructions()
	if err != nil {
		return fmt.Errorf("reading translated instructions: %w", err)
	}
	for i := range insns {
		if insns[i].IsBuiltinCall() {
			insns[i].Constant = int64(kernelSymbols().HelperID(insns[i].Constant))
		}
	}
	return checkLastArg(insns, t.FuncName)
}

// checkLastArg requires evidence that the function's callers pass its last
// declared parameter in that parameter's register. Clang can drop an unused
// parameter of a static function, the first one included, and shift the
// following ones down a register without changing BTF. Nothing is passed in
// the last register then.
func checkLastArg(insns asm.Instructions, name string) error {
	start, n := -1, 0
	for i := range insns {
		if fn := btf.FuncMetadata(&insns[i]); fn != nil && fn.Name == name {
			if proto, ok := fn.Type.(*btf.FuncProto); ok {
				start, n = i, len(proto.Params)
			}
		}
	}
	if start < 0 || n < 2 || n > 5 {
		return fmt.Errorf("expected a static function with 2 to 5 register arguments")
	}
	reads, err := ctxflow.CertainArgReads(insns, start)
	if err != nil {
		return err
	}
	if reads&(1<<n) == 0 {
		return fmt.Errorf("no certain read of incoming R%d before an overwrite. The compiler may have dropped an unused parameter", n)
	}
	return nil
}
