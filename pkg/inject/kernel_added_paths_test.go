package inject

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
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

// packetSubprog starts a subprogram at ins: writesPacket takes an instruction
// with function metadata as a function start.
func packetSubprog(name string, ins asm.Instruction) asm.Instruction {
	return btf.WithFuncMetadata(ins.WithSymbol(name), &btf.Func{Name: name, Type: &btf.FuncProto{}})
}

// packetCallbackPair is a program whose last subprogram, at pc 10, runs source
// and then calls a helper. writesPacket passes what source leaves in R1-R5 on
// to both address-taken functions, cbA at pc 6 and cbB at pc 8.
func packetCallbackPair(cbA, cbB asm.Instruction, source ...asm.Instruction) asm.Instructions {
	insns := asm.Instructions{
		callbackLoad(asm.R2, -1, "cbA"), // pc 0
		callbackLoad(asm.R2, -1, "cbB"), // pc 2
		asm.Mov.Imm(asm.R0, 0),          // pc 4
		asm.Return(),
		packetSubprog("cbA", cbA), // pc 6
		asm.Return(),
		packetSubprog("cbB", cbB), // pc 8
		asm.Return(),
		packetSubprog("last", source[0]), // pc 10
	}
	insns = append(insns, source[1:]...)
	return append(insns, asm.FnLoop.Call(), asm.Mov.Imm(asm.R0, 0), asm.Return())
}

// With several refusable instructions, or a refusable one and a direct write,
// writesPacket gives the same answer on every run: the function-pointer loads
// resolve in program order, and a helper call passes its arguments on to the
// callbacks so that the one at the lowest pc runs first.
func TestWritesPacketDeterministic(t *testing.T) {
	badBranch := asm.JEq.Imm(asm.R1, 0, "")
	badBranch.Offset = 100
	badLoad := asm.Instruction{OpCode: asm.LoadImmOp(asm.DWord), Dst: asm.R2, Src: asm.PseudoFunc, Constant: 50}
	write := asm.StoreImm(asm.R1, 0, 1, asm.Byte)
	stack := asm.Mov.Reg(asm.R1, asm.RFP)
	// The result of a function that is not in the program may hold a packet
	// pointer, which reaches the callbacks in R1.
	packet := []asm.Instruction{asm.Call.Label("ext"), asm.Mov.Reg(asm.R1, asm.R0)}
	const refusal = "inject: refused: "
	for _, tc := range []struct {
		name  string
		insns asm.Instructions
		want  string
	}{
		{"function pointers", asm.Instructions{badLoad, badLoad, asm.Mov.Imm(asm.R0, 0), asm.Return()},
			"false " + refusal + "function-pointer load at 0 targets 51, not an instruction boundary"},
		{"callbacks", packetCallbackPair(badBranch, badBranch, stack),
			"false " + refusal + "branch at 6 targets 107, not an instruction boundary"},
		{"refusal before write", packetCallbackPair(badBranch, write, packet...),
			"false " + refusal + "branch at 6 targets 107, not an instruction boundary"},
		{"write before refusal", packetCallbackPair(write, badBranch, packet...), "true <nil>"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seen := map[string]int{}
			for range 200 {
				got, err := writesPacket(tc.insns, nil, nil)
				seen[fmt.Sprint(got, " ", err)]++
			}
			if len(seen) != 1 || seen[tc.want] == 0 {
				t.Errorf("got %v, want only %q", seen, tc.want)
			}
		})
	}
}
