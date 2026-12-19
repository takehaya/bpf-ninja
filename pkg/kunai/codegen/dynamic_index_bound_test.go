package codegen

import (
	"testing"

	"github.com/cilium/ebpf/asm"

	"github.com/takehaya/bpf-ninja/pkg/kunai/ir"
	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab"
)

// TestEmitDynamicIndexReadHeaderCountAnchors pins the shape of the
// header-count bound (D-031) under every anchor emitDynamicIndexRead
// accepts. Only the slot anchor is reachable with the bundled vocabulary
// (srv6 follows the variable-length ipv6, so the where clause reads it
// through its runtime entry slot); the R4 and absolute arms are pinned
// here so a future header-counted stack at a fixed offset inherits a
// tested sequence. In every arm the count travels in R2, the index stays
// in R3, the slot value stays in R5, and the compare is `JGE R3, R2`.
func TestEmitDynamicIndexReadHeaderCountAnchors(t *testing.T) {
	ref := &ir.FieldRef{Aux: &ir.AuxRef{Stack: &ir.StackIndex{Capacity: 8}}}
	// Addend 2, not 1: a Byte load's own `Add dst, 1` must not pass for it.
	bound := indexBound{hdr: &vocab.StackCountSpec{ByteOff: 4, Addend: 2}}
	anchors := map[string]layerAnchor{
		"slot": slotAnchor(-240),
		"r4":   r4Anchor(),
		"abs":  absAnchor(54),
	}
	for name, anchor := range anchors {
		t.Run(name, func(t *testing.T) {
			insns := emitDynamicIndexRead(ref, anchor, 3, bound, "fail")
			// The index is read first; the count read starts right after
			// the capacity check and writes only R2 until the compare.
			capIdx := -1
			for i, ins := range insns {
				if ins.OpCode == asm.JGE.Op(asm.ImmSource) && ins.Dst == asm.R3 && ins.Constant == 8 {
					capIdx = i
				}
			}
			if capIdx < 0 {
				t.Fatalf("no capacity check:\n%v", insns)
			}
			tail := insns[capIdx+1:]
			last := tail[len(tail)-1]
			if last.OpCode != asm.JGE.Op(asm.RegSource) || last.Dst != asm.R3 || last.Src != asm.R2 || last.Reference() != "fail" {
				t.Fatalf("count compare is %v; want JGE R3, R2 -> fail", last)
			}
			var loads int
			for _, ins := range tail[:len(tail)-1] {
				if ins.OpCode.Class().IsALU() || ins.OpCode.Class() == asm.LdXClass {
					if ins.Dst != asm.R2 {
						t.Errorf("count read writes %v: %v", ins.Dst, ins)
					}
				}
				if ins.OpCode.Class() == asm.LdXClass && ins.Src != asm.R10 {
					loads++
					if ins.OpCode != asm.LoadMemOp(asm.Byte) || ins.Src != asm.R2 || ins.Offset != -1 {
						t.Errorf("count load %v is not the bounded byte load", ins)
					}
				}
			}
			// The addend follows the load and precedes the compare.
			add := tail[len(tail)-2]
			if loads != 1 || add.OpCode != asm.Add.Op(asm.ImmSource) || add.Dst != asm.R2 || add.Constant != 2 {
				t.Fatalf("count read: %d packet loads, instruction before the compare is %v (want Add R2, 2):\n%v", loads, add, tail)
			}
			// The index arrives through the anchor the caller named.
			switch {
			case anchor.UseSlot:
				if insns[0].OpCode != asm.LoadMemOp(asm.DWord) || insns[0].Dst != asm.R5 || insns[0].Offset != -240 {
					t.Errorf("slot anchor: first insn %v should load R5 from the slot", insns[0])
				}
			case anchor.UseR4:
				if insns[0].Dst != asm.R3 || insns[0].Src != offsetBase {
					t.Errorf("r4 anchor: first insn %v should derive R3 from R4", insns[0])
				}
			default:
				if insns[0].OpCode != asm.Mov.Op(asm.ImmSource) || insns[0].Constant != 54+3 {
					t.Errorf("abs anchor: first insn %v should set R3 = 57", insns[0])
				}
			}
		})
	}
}

// TestEmitDynamicIndexReadWriteBack pins the index read of a layer whose
// parser walk writes the index byte back (ipv6.next_header, D-032): the
// index comes from the write-back slot, never off the wire, under every
// anchor, and a slot anchor still leaves the layer offset in R5 for the
// callers' address arithmetic. Another byte of the same layer is read off
// the wire as before.
func TestEmitDynamicIndexReadWriteBack(t *testing.T) {
	ref := &ir.FieldRef{Aux: &ir.AuxRef{Stack: &ir.StackIndex{Capacity: 8}}}
	for name, anchor := range map[string]layerAnchor{
		"slot": slotAnchor(-240),
		"r4":   r4Anchor(),
		"abs":  absAnchor(54),
	} {
		t.Run(name, func(t *testing.T) {
			anchor.WriteBack, anchor.WriteBackOff, anchor.WriteBackSlot = true, 6, -248
			want := asm.Instructions{
				asm.LoadMem(asm.R3, asm.R10, -248, asm.DWord),
				asm.JGE.Imm(asm.R3, 8, "fail"),
			}
			if anchor.UseSlot {
				want = append(asm.Instructions{asm.LoadMem(asm.R5, asm.R10, -240, asm.DWord)}, want...)
			}
			got := emitDynamicIndexRead(ref, anchor, 6, indexBound{}, "fail")
			if len(got) != len(want) {
				t.Fatalf("written-back index:\n%v\nwant:\n%v", got, want)
			}
			for i := range want {
				if got[i].OpCode != want[i].OpCode || got[i].Dst != want[i].Dst || got[i].Src != want[i].Src ||
					got[i].Offset != want[i].Offset || got[i].Constant != want[i].Constant || got[i].Reference() != want[i].Reference() {
					t.Errorf("insn %d: %v, want %v", i, got[i], want[i])
				}
			}
			// hop_limit (byte 7) is not written back: a packet byte load.
			wire := 0
			for _, ins := range emitDynamicIndexRead(ref, anchor, 7, indexBound{}, "fail") {
				if ins.OpCode.Class() == asm.LdXClass && ins.Src == asm.R10 && ins.Offset == -248 {
					t.Errorf("index byte 7 reads the write-back slot: %v", ins)
				}
				if ins.OpCode == asm.LoadMemOp(asm.Byte) && ins.Src != asm.R10 {
					wire++
				}
			}
			if wire != 1 {
				t.Errorf("index byte 7: %d packet byte loads, want 1", wire)
			}
		})
	}
}
