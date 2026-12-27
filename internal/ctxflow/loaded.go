package ctxflow

import (
	"slices"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// ResolveCalls returns a copy of a loaded program's instructions with every
// BPF-to-BPF call as it was before loading, the distance to its callee in
// Constant, and whether every callee is known. A call to an unknown one becomes
// a call to no known helper (asm.FnUnspec).
//
// The kernel dumps the distance in Offset, which has 16 bits. Up to Linux 7.0
// the higher bits are lost, so any function at that distance modulo 2^16 can be
// the callee. Later kernels dump 0 when the distance does not fit, and Constant
// is the callee's number unless the reader may not see it.
func ResolveCalls(insns asm.Instructions) (asm.Instructions, bool) {
	insns = slices.Clone(insns)
	var starts []int
	for it := insns.Iterate(); it.Next(); {
		if btf.FuncMetadata(it.Ins) != nil {
			starts = append(starts, int(it.Offset))
		}
	}
	// A short program cannot contain a far call. Only then can a zero
	// Offset with a nonzero Constant be read as an ELF relative call.
	short := insns.Size() <= (1<<15)*asm.InstructionSize
	known := true
	for it := insns.Iterate(); it.Next(); {
		ins := it.Ins
		if !ins.IsFunctionCall() || ins.Reference() != "" {
			continue
		}
		var callees []int
		for n, start := range starts {
			rel := start - int(it.Offset) - 1
			far := rel != int(int16(rel))
			switch {
			case ins.Offset != 0 && ins.Offset == int16(rel),
				ins.Offset == 0 && far && n > 0 && ins.Constant == int64(n),
				ins.Offset == 0 && short && rel != 0 && ins.Constant == int64(rel):
				callees = append(callees, rel)
			}
		}
		if ins.Offset = 0; len(callees) == 1 {
			ins.Constant = int64(callees[0])
		} else {
			ins.Src, ins.Constant, known = 0, int64(asm.FnUnspec), false
		}
	}
	return insns, known
}
