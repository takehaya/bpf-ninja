package codegen

import (
	"testing"

	"github.com/cilium/ebpf/asm"
)

// TestCascadeReadsConstantEntry pins how the last candidate of a parent
// cascade is read when it is a variable-length layer at a constant offset:
// through that constant, not through the shared layer-entry slot, which on
// the verifier's path may hold what a layer in between stored
// (pinConstantLayerEntry). TestBpfXDPNativeLoad loads the same shapes.
func TestCascadeReadsConstantEntry(t *testing.T) {
	slotLoad := asm.LoadMem(asm.R3, asm.R10, bpfLoopCtxLayerEntrySlot, asm.DWord)
	add := asm.Add.Reg(asm.R3, asm.R0)
	for _, tc := range []struct {
		expr      string
		entry     int64
		fieldOff  int16
		size      asm.Size
		pinned    int // reads through the constant
		slotReads int // unbounded reads left on the slot (direct predecessors)
	}{
		// The first layer behind the parent reads the entry its direct
		// predecessor has just stored; each later one reads the constant.
		{"eth/ipv4/mpls*/ipv4?/ipv6", 14, 9, asm.Byte, 2, 1},
		{"eth/ipv4/mpls*/ipv6?", 14, 9, asm.Byte, 1, 1},
		{"eth/vlan/ipv4/mpls{0,6}/ipv4?/ipv6", 18, 9, asm.Byte, 2, 1},
		{"eth/ipv4?/mpls*/ipv4?/ipv6", 14, 9, asm.Byte, 2, 1},
		{"eth/ipv4/ipv4?/gre?", 14, 9, asm.Byte, 1, 1},
		{"gre/mpls*/ipv4?/ipv6", 0, 2, asm.Half, 2, 1},
		// The members of a group share its entry.
		{"eth/(ipv4|mpls)/mpls*/ipv4", 14, 9, asm.Byte, 1, 1},
		{"eth/vlan/(mpls|ipv4)/mpls{0,6}/ipv6", 18, 9, asm.Byte, 1, 1},
		{"eth/ipv4/tcp", 14, 9, asm.Byte, 0, 1},
		// The absent edge of mpls* leaves before the loop: it may read the slot.
		{"eth/ipv4/mpls*/ipv6", 14, 9, asm.Byte, 0, 2},
	} {
		t.Run(tc.expr, func(t *testing.T) {
			main := compileBundled(t, tc.expr).Main
			read := asm.LoadMem(asm.R3, asm.R3, tc.fieldOff, tc.size)
			pinned, slotReads := 0, 0
			for i := 2; i < len(main); i++ {
				if main[i].OpCode != read.OpCode || main[i].Dst != read.Dst || main[i].Src != read.Src || main[i].Offset != read.Offset ||
					main[i-1].OpCode != add.OpCode || main[i-1].Dst != add.Dst || main[i-1].Src != add.Src {
					continue
				}
				switch base := main[i-2]; {
				case base.OpCode == asm.Mov.Imm(asm.R3, 0).OpCode && base.Dst == asm.R3 && base.Constant == tc.entry:
					pinned++
				case base.OpCode == slotLoad.OpCode && base.Src == slotLoad.Src && base.Offset == slotLoad.Offset:
					slotReads++
				}
			}
			if pinned != tc.pinned || slotReads != tc.slotReads {
				t.Errorf("%d reads through the constant entry %d and %d through the layer-entry slot, want %d and %d", pinned, tc.entry, slotReads, tc.pinned, tc.slotReads)
			}
		})
	}
}
