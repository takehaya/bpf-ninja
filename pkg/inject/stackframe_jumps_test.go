package inject

import (
	"testing"

	"github.com/cilium/ebpf/asm"
)

// A long jump (gotol) takes its target from the constant, not the offset: one
// into an alias sequence restores the caller-certified bound, one that lands
// before the alias is formed keeps the frame exact.
func TestStackFrameLongJumpTarget(t *testing.T) {
	gotol := asm.Instruction{OpCode: asm.OpCode(asm.Jump32Class).SetJumpOp(asm.Ja)}
	for _, tc := range []struct {
		constant  int64
		wantDepth int
		wantExact bool
	}{
		{3, 240, false}, // the Add, with R2 a live alias
		{0, 8, true},    // the LDIMM64, before the alias
	} {
		gotol.Constant = tc.constant
		code := asm.Instructions{gotol, asm.LoadImm(asm.R3, 1, asm.DWord),
			asm.Mov.Reg(asm.R2, asm.RFP), asm.Add.Imm(asm.R2, -8), asm.FnMapLookupElem.Call()}
		if depth, exact := stackFrameDepthExact(code, -240); depth != tc.wantDepth || exact != tc.wantExact {
			t.Errorf("constant %d: depth %d exact %t, want %d %t", tc.constant, depth, exact, tc.wantDepth, tc.wantExact)
		}
	}
}

// A jump to a symbol the frame does not define gives up before the alias pass:
// the bound is the deeper of the direct R10 accesses and the caller's bound.
func TestStackFrameUnresolvedJump(t *testing.T) {
	for _, tc := range []struct {
		direct int16
		want   int
	}{{-32, 240}, {-256, 256}} {
		code := asm.Instructions{asm.StoreImm(asm.RFP, tc.direct, 0, asm.Word), asm.Ja.Label("elsewhere"),
			asm.Mov.Reg(asm.R2, asm.RFP), asm.Add.Imm(asm.R2, -400)}
		if depth, exact := stackFrameDepthExact(code, -240); depth != tc.want || exact {
			t.Errorf("direct %d: depth %d exact %t, want %d false", tc.direct, depth, exact, tc.want)
		}
	}
}
