package program

import (
	"fmt"

	"github.com/cilium/ebpf/asm"

	"github.com/takehaya/bpf-ninja/internal/capture"
	"github.com/takehaya/bpf-ninja/internal/hook"
)

// RecordIdent makes every capture program built afterwards write the kernel
// addresses that identify the packet's buffer into its records, so that the
// reader of the file can match them with the records of another tool. They
// are raw kernel addresses, so it is off unless --record-ident asks for it.
// Set once by the CLI before a probe is loaded, like SnaplenOverride.
var RecordIdent bool

// identSlots holds the two words of the ident block from emitIdentStash to
// the write into the reservation. The filter's own stack (kunai, set keys)
// is dead by then, and nothing between the two uses this range.
const identSlots = -96

// identSize is the size of the ident block in a ring record, 0 without one.
func identSize() int32 {
	if !RecordIdent {
		return 0
	}
	return capture.IdentSize
}

// identMode adds the flag of the ident block to a metadata mode byte.
func identMode(mode int64) int64 {
	if !RecordIdent {
		return mode
	}
	return mode | capture.ModeIdentFlag
}

// checkIdentHook refuses --record-ident at a hook whose packet has no
// buffer address to record.
func checkIdentHook(h *hook.Hook) error {
	if !RecordIdent || h.IdentNames() != nil {
		return nil
	}
	return fmt.Errorf("--record-ident does not support the %s hook: its context has no packet buffer to identify", h.Kind)
}

// emitIdentStash reads the ident of the packet whose ctx is in R6 into
// identSlots: the hook's identity, then for an sk_buff the address in
// skb->head, or 0. It runs after the filter and before the reserve.
// Preserves R6-R9 and clobbers R0-R5. A context read that faults jumps to
// "exit"; an skb->head that cannot be read is 0.
func emitIdentStash(h *hook.Hook) (asm.Instructions, error) {
	if !RecordIdent {
		return nil, nil
	}
	identity, err := h.Identity(asm.R1)
	if err != nil {
		return nil, err
	}
	// A static hook's identity spills R0 and R2, which the filter may have
	// left uninitialized (probeReadIdentity).
	insns := asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Mov.Imm(asm.R2, 0)}
	insns = append(insns, identity...)
	insns = append(insns, asm.StoreMem(asm.R10, identSlots, asm.R1, asm.DWord))
	if len(h.IdentNames()) < 2 { // no sk_buff, so no head
		return append(insns, asm.Mov.Imm(asm.R1, 0), asm.StoreMem(asm.R10, identSlots+8, asm.R1, asm.DWord)), nil
	}
	head, _, err := hook.SkBuffL3Offsets()
	if err != nil {
		return nil, fmt.Errorf("resolving struct sk_buff offsets via BTF: %w", err)
	}
	return append(insns,
		// bpf_probe_read_kernel(slot, 8, &skb->head), which zeroes the slot on a fault
		asm.Mov.Reg(asm.R3, asm.R1), asm.Add.Imm(asm.R3, int32(head)),
		asm.Mov.Reg(asm.R1, asm.R10), asm.Add.Imm(asm.R1, identSlots+8),
		asm.Mov.Imm(asm.R2, 8),
		asm.FnProbeReadKernel.Call(),
	), nil
}

// emitIdentCopy copies the two words at src+srcOff to dst+dstOff through R1.
func emitIdentCopy(dst asm.Register, dstOff int16, src asm.Register, srcOff int16) asm.Instructions {
	if !RecordIdent {
		return nil
	}
	return asm.Instructions{
		asm.LoadMem(asm.R1, src, srcOff, asm.DWord),
		asm.StoreMem(dst, dstOff, asm.R1, asm.DWord),
		asm.LoadMem(asm.R1, src, srcOff+8, asm.DWord),
		asm.StoreMem(dst, dstOff+8, asm.R1, asm.DWord),
	}
}
