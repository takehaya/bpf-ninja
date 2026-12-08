package ctxflow

import (
	"fmt"
	"testing"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// roundsProgram concatenates functions that take the context as their first
// parameter. Each body gets its function's BTF metadata and symbol on its
// first instruction; the first function is global, the rest are static.
func roundsProgram(ctx btf.Type, names []string, bodies map[string]asm.Instructions) asm.Instructions {
	i32 := &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}
	var insns asm.Instructions
	for i, name := range names {
		linkage := btf.StaticFunc
		if i == 0 {
			linkage = btf.GlobalFunc
		}
		body := append(asm.Instructions(nil), bodies[name]...)
		body[0] = btf.WithFuncMetadata(body[0].WithSymbol(name), &btf.Func{Name: name, Linkage: linkage,
			Type: &btf.FuncProto{Return: i32, Params: []btf.FuncParam{{Name: "ctx", Type: &btf.Pointer{Target: ctx}}}}})
		insns = append(insns, body...)
	}
	return insns
}

// callPC returns the instruction offset of the call to callee inside caller.
func callPC(t *testing.T, insns asm.Instructions, caller, callee string) int {
	t.Helper()
	inside := ""
	for it := insns.Iterate(); it.Next(); {
		if f := btf.FuncMetadata(it.Ins); f != nil {
			inside = f.Name
		}
		if inside == caller && it.Ins.IsFunctionCall() && it.Ins.Reference() == callee {
			return int(it.Offset)
		}
	}
	t.Fatalf("no call to %s in %s", callee, caller)
	return -1
}

// TestProveRounds pins how Prove settles static functions from their callers:
// in whatever order the functions appear, and with the reason it reports when
// a caller is refused, missing, or never settles.
func TestProveRounds(t *testing.T) {
	ctx := &btf.Struct{Name: "xdp_md", Size: 24}
	ret := asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}
	calls := func(callee string) asm.Instructions {
		return append(asm.Instructions{asm.Call.Label(callee)}, ret...)
	}
	const noCaller = "function has no direct caller"
	notPassed := func(t *testing.T, insns asm.Instructions, caller, callee string) string {
		return fmt.Sprintf("a caller does not pass the context (%s@%d)", caller, callPC(t, insns, caller, callee))
	}

	for _, c := range []struct {
		name   string
		order  []string
		bodies map[string]asm.Instructions
		// want maps a function to its refusal, "" for a proved function.
		want func(t *testing.T, insns asm.Instructions) map[string]string
	}{
		{
			name:   "static function without a caller",
			order:  []string{"entry", "orphan"},
			bodies: map[string]asm.Instructions{"entry": ret, "orphan": ret},
			want: func(*testing.T, asm.Instructions) map[string]string {
				return map[string]string{"entry": "", "orphan": noCaller}
			},
		},
		{
			name:   "callee listed before its caller",
			order:  []string{"entry", "leaf", "mid"},
			bodies: map[string]asm.Instructions{"entry": calls("mid"), "mid": calls("leaf"), "leaf": ret},
			want: func(*testing.T, asm.Instructions) map[string]string {
				return map[string]string{"entry": "", "mid": "", "leaf": ""}
			},
		},
		{
			name:   "chain listed deepest first",
			order:  []string{"entry", "c", "b", "a"},
			bodies: map[string]asm.Instructions{"entry": calls("a"), "a": calls("b"), "b": calls("c"), "c": ret},
			want: func(*testing.T, asm.Instructions) map[string]string {
				return map[string]string{"entry": "", "a": "", "b": "", "c": ""}
			},
		},
		{
			name:   "callee of a function without a caller",
			order:  []string{"entry", "orphan", "leaf"},
			bodies: map[string]asm.Instructions{"entry": ret, "orphan": calls("leaf"), "leaf": ret},
			want: func(t *testing.T, insns asm.Instructions) map[string]string {
				return map[string]string{"entry": "", "orphan": noCaller, "leaf": notPassed(t, insns, "orphan", "leaf")}
			},
		},
		{
			name:   "callee listed before a function without a caller",
			order:  []string{"entry", "leaf", "orphan"},
			bodies: map[string]asm.Instructions{"entry": ret, "orphan": calls("leaf"), "leaf": ret},
			want: func(t *testing.T, insns asm.Instructions) map[string]string {
				return map[string]string{"entry": "", "orphan": noCaller, "leaf": notPassed(t, insns, "orphan", "leaf")}
			},
		},
		{
			name:   "second caller refused",
			order:  []string{"entry", "leaf", "orphan"},
			bodies: map[string]asm.Instructions{"entry": calls("leaf"), "orphan": calls("leaf"), "leaf": ret},
			want: func(t *testing.T, insns asm.Instructions) map[string]string {
				return map[string]string{"entry": "", "orphan": noCaller, "leaf": notPassed(t, insns, "orphan", "leaf")}
			},
		},
		{
			name:   "call cycle",
			order:  []string{"entry", "a", "b"},
			bodies: map[string]asm.Instructions{"entry": ret, "a": calls("b"), "b": calls("a")},
			want: func(t *testing.T, insns asm.Instructions) map[string]string {
				return map[string]string{"entry": "", "a": notPassed(t, insns, "b", "a"), "b": notPassed(t, insns, "a", "b")}
			},
		},
		{
			name:   "call cycle entered from the entry",
			order:  []string{"entry", "a", "b"},
			bodies: map[string]asm.Instructions{"entry": calls("a"), "a": calls("b"), "b": calls("a")},
			want: func(t *testing.T, insns asm.Instructions) map[string]string {
				// a's first caller is the entry, which does pass the context.
				return map[string]string{"entry": "", "a": notPassed(t, insns, "entry", "a"), "b": notPassed(t, insns, "a", "b")}
			},
		},
		{
			name:   "self call",
			order:  []string{"entry", "self"},
			bodies: map[string]asm.Instructions{"entry": ret, "self": calls("self")},
			want: func(t *testing.T, insns asm.Instructions) map[string]string {
				return map[string]string{"entry": "", "self": notPassed(t, insns, "self", "self")}
			},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			insns := roundsProgram(ctx, c.order, c.bodies)
			proofs := Prove(insns, ctx)
			want := c.want(t, insns)
			funcs := functions(insns, ctx)
			if len(proofs) != len(funcs) || len(funcs) != len(want) {
				t.Fatalf("%d proofs for %d functions, want %d", len(proofs), len(funcs), len(want))
			}
			for _, fn := range funcs {
				proof, reason := proofs[fn.Start], want[fn.Name]
				if proof.Reason != reason || proof.Proven != (reason == "") {
					t.Errorf("%s: Proven=%v Reason=%q, want %q", fn.Name, proof.Proven, proof.Reason, reason)
				}
				// A proved function carries the state before each of its
				// instructions; a refused one only its empty initial map.
				if _, analyzed := proof.States[fn.Start]; analyzed != (reason == "") {
					t.Errorf("%s: States has the first instruction = %v", fn.Name, analyzed)
				}
			}
		})
	}

	t.Run("no function at instruction zero", func(t *testing.T) {
		if proofs := Prove(nil, ctx); proofs == nil || len(proofs) != 0 {
			t.Errorf("empty program: %v", proofs)
		}
		insns := append(asm.Instructions{asm.Mov.Imm(asm.R0, 0)}, roundsProgram(ctx, []string{"entry"}, map[string]asm.Instructions{"entry": ret})...)
		if proofs := Prove(insns, ctx); proofs == nil || len(proofs) != 0 {
			t.Errorf("function after a stray instruction: %v", proofs)
		}
	})
}

// TestAnalyzeRefusals pins the reasons analyze gives for control flow it does
// not follow, which the entry function's proof reports.
func TestAnalyzeRefusals(t *testing.T) {
	ctx := &btf.Struct{Name: "xdp_md", Size: 24}
	ret := asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}
	const leaves = "control leaves the function or lands inside an instruction"
	numericCall := asm.Call.Label("x").WithReference("")
	numericCall.Constant = 1 // the exit below, which starts no function

	for _, c := range []struct {
		name  string
		entry asm.Instructions
		want  string
	}{
		{"jump into another function", append(asm.Instructions{asm.Ja.Label("other")}, ret...), leaves},
		{"conditional jump into another function", append(asm.Instructions{asm.JEq.Imm(asm.R1, 0, "other")}, ret...), leaves},
		{"falls off the end", asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Mov.Imm(asm.R0, 1)}, leaves},
		{"lands inside an instruction", append(asm.Instructions{
			asm.Instruction{OpCode: asm.Ja.Label("x").OpCode, Offset: 1},
			asm.LoadImm(asm.R1, 0, asm.DWord),
		}, ret...), leaves},
		{"call misses a function start", append(asm.Instructions{numericCall}, ret...), "the call at instruction 0 does not reach a function start"},
		{"call after a jump misses a function start", append(asm.Instructions{asm.Mov.Imm(asm.R0, 0), numericCall}, ret...), "the call at instruction 1 does not reach a function start"},
		{"jump without a target", append(asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Ja.Label("nowhere")}, ret...), "the jump at instruction 1 has no target"},
		{"indirect jump", append(asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Mov.Imm(asm.R0, 0),
			asm.Instruction{OpCode: asm.OpCode(asm.JumpClass).SetJumpOp(asm.Ja).SetSource(asm.RegSource), Dst: asm.R2}}, ret...),
			"the indirect jump at instruction 2 is not followed"},
		{"stack argument", append(asm.Instructions{asm.StoreMem(regParams, -8, asm.R1, asm.DWord)}, ret...), "function passes a stack argument through r11"},
	} {
		t.Run(c.name, func(t *testing.T) {
			insns := roundsProgram(ctx, []string{"entry", "other"}, map[string]asm.Instructions{"entry": c.entry, "other": ret})
			proof := Prove(insns, ctx)[0]
			if proof.Proven || proof.Reason != c.want {
				t.Errorf("Proven=%v Reason=%q, want %q", proof.Proven, proof.Reason, c.want)
			}
			if proof.States != nil {
				t.Errorf("a refused analysis keeps %d states", len(proof.States))
			}
		})
	}
}

// TestAnalyzeStates pins the states analyze reaches through jumps and across
// calls, by what it records before each instruction.
func TestAnalyzeStates(t *testing.T) {
	ctx := &btf.Struct{Name: "xdp_md", Size: 24}
	ret := asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}
	prove := func(t *testing.T, entry asm.Instructions) map[int]State {
		t.Helper()
		proof := Prove(roundsProgram(ctx, []string{"entry"}, map[string]asm.Instructions{"entry": entry}), ctx)[0]
		if !proof.Proven {
			t.Fatalf("entry refused: %s", proof.Reason)
		}
		return proof.States
	}
	kind := func(t *testing.T, states map[int]State, pc int, reg asm.Register) ctxKind {
		t.Helper()
		state, ok := states[pc]
		if !ok {
			t.Fatalf("no state before instruction %d", pc)
		}
		return state.state.regs[reg]
	}

	t.Run("gotol takes its 32-bit offset", func(t *testing.T) {
		// 0: gotol +1   1: r1 = 0 (skipped)   2: r0 = 0   3: exit
		states := prove(t, append(asm.Instructions{
			asm.Instruction{OpCode: asm.OpCode(asm.Jump32Class).SetJumpOp(asm.Ja), Constant: 1},
			asm.Mov.Imm(asm.R1, 0),
		}, ret...))
		if _, visited := states[1]; visited || len(states) != 3 {
			t.Errorf("states = %d, skipped instruction visited = %v", len(states), visited)
		}
		if got := kind(t, states, 2, asm.R1); got.t != ctxValue {
			t.Errorf("R1 after gotol = %+v, want the context", got)
		}
	})

	t.Run("jump takes its 16-bit offset", func(t *testing.T) {
		// 0: goto +1   1: r1 = 0 (skipped)   2: r0 = 0   3: exit
		states := prove(t, append(asm.Instructions{
			asm.Instruction{OpCode: asm.Ja.Label("x").OpCode, Offset: 1, Constant: 7},
			asm.Mov.Imm(asm.R1, 0),
		}, ret...))
		if _, visited := states[1]; visited || len(states) != 3 {
			t.Errorf("states = %d, skipped instruction visited = %v", len(states), visited)
		}
	})

	t.Run("branch joins both successors", func(t *testing.T) {
		// 0: if r2 == 0 goto keep   1: r1 = 0   2(keep): r0 = 0   3: exit
		states := prove(t, asm.Instructions{
			asm.JEq.Imm(asm.R2, 0, "keep"),
			asm.Mov.Imm(asm.R1, 0),
			asm.Mov.Imm(asm.R0, 0).WithSymbol("keep"),
			asm.Return(),
		})
		if got := kind(t, states, 1, asm.R1); got.t != ctxValue {
			t.Errorf("R1 on the fallthrough = %+v, want the context", got)
		}
		if got := kind(t, states, 2, asm.R1); got != (ctxKind{}) {
			t.Errorf("R1 after the join = %+v, want no context", got)
		}
		if len(states) != 4 {
			t.Errorf("states = %d, want 4", len(states))
		}
	})

	t.Run("loop reaches a fixed point", func(t *testing.T) {
		// 0: r6 = r1   1(top): r6 = 0   2: if r2 != 0 goto top   3: r0 = 0   4: exit
		states := prove(t, asm.Instructions{
			asm.Mov.Reg(asm.R6, asm.R1),
			asm.Mov.Imm(asm.R6, 0).WithSymbol("top"),
			asm.JNE.Imm(asm.R2, 0, "top"),
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		})
		if got := kind(t, states, 1, asm.R6); got != (ctxKind{}) {
			t.Errorf("R6 at the loop head = %+v, want the join of the context and none", got)
		}
		if got := kind(t, states, 1, asm.R1); got.t != ctxValue {
			t.Errorf("R1 at the loop head = %+v, want the context", got)
		}
	})

	for _, c := range []struct {
		helper asm.BuiltinFunc
		// The frame pointer in R2 and the context in R1 across the call.
		wantR1, wantR2 ctxKind
	}{
		{asm.FnGetSmpProcessorId, ctxKind{}, ctxKind{t: ctxAny}},
		{asm.FnKtimeGetNs, ctxKind{}, ctxKind{}},
	} {
		t.Run(fmt.Sprintf("argument registers across helper %d", c.helper), func(t *testing.T) {
			// 0: r2 = r10   1: r2 += -8   2: call   3: r0 = 0   4: exit
			states := prove(t, append(asm.Instructions{
				asm.Mov.Reg(asm.R2, asm.RFP), asm.Add.Imm(asm.R2, -8), c.helper.Call(),
			}, ret...))
			if got := kind(t, states, 2, asm.R2); got != (ctxKind{t: ctxFrame, off: -8}) {
				t.Fatalf("R2 before the call = %+v, want fp-8", got)
			}
			if got := kind(t, states, 3, asm.R1); got != c.wantR1 {
				t.Errorf("R1 after the call = %+v, want %+v", got, c.wantR1)
			}
			if got := kind(t, states, 3, asm.R2); got != c.wantR2 {
				t.Errorf("R2 after the call = %+v, want %+v", got, c.wantR2)
			}
			if got := kind(t, states, 3, asm.R0); got != (ctxKind{}) {
				t.Errorf("R0 after the call = %+v, want no context", got)
			}
		})
	}
}
