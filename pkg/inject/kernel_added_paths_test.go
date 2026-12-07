package inject

import (
	"errors"
	"strings"
	"testing"

	"github.com/cilium/ebpf/asm"
)

// A 32-bit operation leaves a scalar: the register no longer holds the packet
// pointer, where the same 64-bit addition keeps it.
func TestWritesPacketALU32(t *testing.T) {
	for _, tc := range []struct {
		name string
		add  asm.Instruction
		want bool
	}{
		{"alu32", asm.Add.Imm32(asm.R2, 0), false},
		{"alu64", asm.Add.Imm(asm.R2, 0), true},
	} {
		insns := asm.Instructions{asm.LoadMem(asm.R2, asm.R1, 76, asm.Word), tc.add,
			asm.StoreImm(asm.R2, 0, 1, asm.Byte), asm.Mov.Imm(asm.R0, 0), asm.Return()}
		if got, err := writesPacket(insns, nil, nil); got != tc.want || err != nil {
			t.Errorf("%s: %v %v, want %v", tc.name, got, err, tc.want)
		}
	}
}

// A branch or a function-pointer load that relocTarget refuses ends the
// analysis with that refusal.
func TestWritesPacketRefusals(t *testing.T) {
	branch := asm.JEq.Imm(asm.R1, 0, "")
	branch.Offset = 100
	for _, tc := range []struct {
		name  string
		insns asm.Instructions
		want  string
	}{
		{"branch", asm.Instructions{asm.Mov.Imm(asm.R0, 0), branch, asm.Return()},
			"branch at 1 targets 102, not an instruction boundary"},
		{"function pointer", asm.Instructions{
			{OpCode: asm.LoadImmOp(asm.DWord), Dst: asm.R2, Src: asm.PseudoFunc, Constant: 5},
			asm.Mov.Imm(asm.R0, 0), asm.Return()},
			"function-pointer load at 0 targets 6, not an instruction boundary"},
	} {
		got, err := writesPacket(tc.insns, nil, nil)
		if got || !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v %v, want refusal %q", tc.name, got, err, tc.want)
		}
	}
}
