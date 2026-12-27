package program

import (
	"testing"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

func TestOneRegisterParams(t *testing.T) {
	word := &btf.Int{Name: "int", Size: 4}
	for _, tc := range []struct {
		name string
		typ  btf.Type
		ok   bool
	}{
		{"integer", word, true},
		{"struct of 8 bytes", &btf.Struct{Size: 8}, true},
		{"struct of 9 bytes", &btf.Struct{Size: 9}, false},
		{"empty struct", &btf.Struct{}, false},
		{"128-bit integer", &btf.Int{Size: 16}, false},
		{"pointer to an array", &btf.Pointer{Target: &btf.Array{Type: word, Nelems: 2}}, true},
		{"vector of 8 bytes", &btf.Typedef{Name: "v2si", Type: &btf.Array{Type: word, Nelems: 2}}, false},
	} {
		fn := &btf.Func{Type: &btf.FuncProto{Params: []btf.FuncParam{{Name: "p", Type: tc.typ}}}}
		if err := checkOneRegisterParams(fn); (err == nil) != tc.ok {
			t.Errorf("%s: accepted=%v, want %v, err=%v", tc.name, err == nil, tc.ok, err)
		}
	}
}

func TestStaticLastArg(t *testing.T) {
	read := asm.Mov.Reg(asm.R0, asm.R3)
	write := asm.Mov.Imm(asm.R3, 7)
	for _, tc := range []struct {
		name string
		body asm.Instructions
		ok   bool
	}{
		{"live", asm.Instructions{read}, true},
		{"shifted", asm.Instructions{asm.Mov.Reg(asm.R0, asm.R2)}, false},
		{"overwritten", asm.Instructions{write, read}, false},
		{"implicit helper arguments", asm.Instructions{asm.FnTracePrintk.Call(), read}, false},
		{"legacy load", asm.Instructions{asm.LoadAbs(0, asm.Byte), read}, false},
		{"sign-extending move over the register", asm.Instructions{asm.MovSX32.Reg(asm.R3, asm.R2), read}, false},
		{"load-acquire over the register", asm.Instructions{asm.LoadAcquire(asm.R3, asm.R2, asm.DWord, 0), read}, false},
		{"one path reads", asm.Instructions{asm.JEq.Imm(asm.R2, 0, "end"), read, asm.Mov.Imm(asm.R0, 0).WithSymbol("end")}, true},
		{"one path writes first", asm.Instructions{asm.JEq.Imm(asm.R2, 0, "use"), write, read.WithSymbol("use")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fn := &btf.Func{Name: "classify", Linkage: btf.StaticFunc, Type: &btf.FuncProto{Params: make([]btf.FuncParam, 3)}}
			tc.body[0] = btf.WithFuncMetadata(tc.body[0], fn)
			err := checkLastArg(append(tc.body, asm.Return()), fn.Name)
			if (err == nil) != tc.ok {
				t.Fatalf("accepted=%v, want %v, err=%v", err == nil, tc.ok, err)
			}
		})
	}
}
