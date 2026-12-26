package program

import (
	"fmt"

	"github.com/cilium/ebpf/asm"
	"golang.org/x/sys/unix"
)

// This guards our tracing-program generators; it does not prove map or memory ownership.
func checkObserverHelpers(insns asm.Instructions, run *statRun) error {
	iter := insns.Iterate()
	for iter.Next() {
		i, ins := iter.Index, *iter.Ins
		if !ins.OpCode.Class().IsJump() || ins.OpCode.JumpOp() != asm.Call {
			continue
		}
		if ins.IsFunctionCall() {
			continue // generated callback bodies are part of this same scan
		}
		if ins.IsBuiltinCall() {
			switch asm.BuiltinFunc(ins.Constant) {
			case asm.FnMapUpdateElem:
				if run.permitsInsert(insns, i, int64(iter.Offset)) {
					continue
				}
			case asm.FnMapLookupElem, asm.FnProbeReadKernel,
				asm.FnKtimeGetNs, asm.FnGetSmpProcessorId, asm.FnJiffies64,
				asm.FnGetFuncArg, asm.FnGetFuncRet, asm.FnLoop,
				asm.FnRingbufReserve, asm.FnRingbufQuery, asm.FnRingbufSubmit, asm.FnRingbufDiscard:
				continue
			}
		}
		return fmt.Errorf("observer call at instruction %d is not allowed: %s", i, ins)
	}
	return nil
}

// Require the exact NOEXIST and R1 map load emitted by insertRuntimeKey.
// Neither a symbol nor a raw branch may enter in the middle of this sequence.
// Reject associated maps too: marshaling could substitute a different FD.
func (run *statRun) permitsInsert(ins asm.Instructions, i int, pc int64) bool {
	if run == nil || i < 2 || ins[i].Symbol() != "" || ins[i-1].Symbol() != "" ||
		ins[i-2] != asm.Mov.Imm(asm.R4, unix.BPF_NOEXIST) {
		return false
	}
	for _, st := range run.tables {
		if st.dynamic() && ins[i-1] == asm.LoadMapPtr(asm.R1, st.tableFD) {
			return !branchesIntoInsert(ins, pc)
		}
	}
	return false
}

func branchesIntoInsert(ins asm.Instructions, pc int64) bool {
	it := ins.Iterate()
	for it.Next() {
		op := it.Ins
		var distance int64
		switch {
		case op.IsFunctionReference(), op.OpCode.Class() == asm.Jump32Class && op.OpCode.JumpOp() == asm.Ja:
			distance = op.Constant
		case op.OpCode.Class().IsJump() && op.OpCode.JumpOp() != asm.Call && op.OpCode.JumpOp() != asm.Exit:
			distance = int64(op.Offset)
		default:
			continue
		}
		// Label-based jumps resolve only to symbols, checked above.
		if distance == -1 && op.Reference() != "" {
			continue
		}
		if dest := int64(it.Offset) + 1 + distance; dest >= pc-2 && dest <= pc {
			return true
		}
	}
	return false
}
