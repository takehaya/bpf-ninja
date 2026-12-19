package inject

import (
	"errors"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

func tailGuardFunc(name string, linkage btf.FuncLinkage) *btf.Func {
	return &btf.Func{Name: name, Linkage: linkage, Type: &btf.FuncProto{Return: &btf.Int{Name: "int", Size: 4}}}
}

func tailGuardFixture(entry, sub, leaf asm.Instructions, linkage btf.FuncLinkage) asm.Instructions {
	entry[0] = btf.WithFuncMetadata(entry[0].WithSymbol("entry"), tailGuardFunc("entry", btf.GlobalFunc))
	sub[0] = btf.WithFuncMetadata(sub[0].WithSymbol("sub"), tailGuardFunc("sub", linkage))
	leaf[0] = btf.WithFuncMetadata(leaf[0].WithSymbol("leaf"), tailGuardFunc("leaf", btf.StaticFunc))
	return append(append(entry, sub...), leaf...)
}

func TestTailCallReachabilityLossPositions(t *testing.T) {
	tail := asm.Instructions{asm.FnTailCall.Call(), asm.Mov.Imm(asm.R0, 2), asm.Return()}
	leaf := asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}
	cases := []struct {
		name    string
		entry   asm.Instructions
		sub     asm.Instructions
		linkage btf.FuncLinkage
		lost    bool
	}{
		{"before tail in static", asm.Instructions{asm.Call.Label("sub"), asm.Return()}, append(asm.Instructions{asm.Call.Label("leaf")}, tail...), btf.StaticFunc, true},
		{"after tail in static", asm.Instructions{asm.Call.Label("sub"), asm.Return()}, append(append(asm.Instructions{}, tail[:1]...), asm.Call.Label("leaf"), asm.Mov.Imm(asm.R0, 2), asm.Return()), btf.StaticFunc, true},
		{"caller before sub", asm.Instructions{asm.Call.Label("leaf"), asm.Call.Label("sub"), asm.Return()}, tail, btf.StaticFunc, false},
		{"caller after sub", asm.Instructions{asm.Call.Label("sub"), asm.Call.Label("leaf"), asm.Return()}, tail, btf.StaticFunc, false},
		{"nested callee", asm.Instructions{asm.Call.Label("sub"), asm.Return()}, append(append(asm.Instructions{}, tail[:1]...), asm.Call.Label("middle"), asm.Mov.Imm(asm.R0, 2), asm.Return(),
			btf.WithFuncMetadata(asm.Call.Label("leaf").WithSymbol("middle"), tailGuardFunc("middle", btf.StaticFunc)), asm.Return()), btf.StaticFunc, true},
		{"global subprogram", asm.Instructions{asm.Call.Label("sub"), asm.Return()}, append(append(asm.Instructions{}, tail[:1]...), asm.Call.Label("leaf"), asm.Mov.Imm(asm.R0, 2), asm.Return()), btf.GlobalFunc, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := losesTailCallReachability(tailGuardFixture(tc.entry, tc.sub, leaf, tc.linkage))
			if err != nil || got != tc.lost {
				t.Fatalf("lost=%v err=%v, want %v", got, err, tc.lost)
			}
		})
	}

	entryTail := tailGuardFixture(append(asm.Instructions{asm.Call.Label("leaf")}, tail...), asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}, leaf, btf.StaticFunc)
	if lost, err := losesTailCallReachability(entryTail); err != nil || lost {
		t.Fatalf("entry tail call lost=%v err=%v", lost, err)
	}
}

func TestTailCallReachabilityLossMustBeIntroduced(t *testing.T) {
	broken := tailGuardFixture(asm.Instructions{asm.Call.Label("sub"), asm.Return()},
		asm.Instructions{asm.FnTailCall.Call(), asm.Call.Label("leaf"), asm.Mov.Imm(asm.R0, 2), asm.Return()},
		asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}, btf.StaticFunc)
	introduced, err := introducesTailCallReachabilityLoss(broken, broken)
	if err != nil || introduced {
		t.Fatalf("native shape introduced=%v err=%v", introduced, err)
	}
}

func TestTailCallReachabilityGuard(t *testing.T) {
	probeErr := errors.New("native test_run fell through")
	t.Run("refuses subprogram lookup hook", func(t *testing.T) {
		work := subprogramTailLookupFixture()
		req := autoReq()
		req.Stack.LowestOffset = -16
		calls := 0
		plan, err := transformLookupGuarded(work, req, func() error { calls++; return probeErr })
		if calls != 1 || !errors.Is(err, ErrRefused) || len(plan.skipped) != 1 ||
			!strings.Contains(plan.skipped[0].Reason, probeErr.Error()) {
			t.Fatalf("calls=%d plan=%+v err=%v", calls, plan, err)
		}
	})

	t.Run("keeps entry and skips unsafe tail hook", func(t *testing.T) {
		work := subTailCallerFixture()
		calls := 0
		plan, err := transformLookupGuarded(work, LookupRequest{ProgramName: "caller", Entry: true, TailCalls: true,
			HookName: "obs", Stack: StackAudit{LowestOffset: 0}}, func() error { calls++; return probeErr })
		if err != nil || calls != 1 || len(plan.hooks) != 1 || plan.hooks[0].Kind != HookEntry || len(plan.skipped) != 1 ||
			plan.skipped[0].Op != HookTailCall || !strings.Contains(plan.skipped[0].Reason, probeErr.Error()) {
			t.Fatalf("calls=%d plan=%+v err=%v", calls, plan, err)
		}
	})

	t.Run("refuses when no site remains", func(t *testing.T) {
		work := subTailCallerFixture()
		_, err := transformLookupGuarded(work, LookupRequest{ProgramName: "caller", TailCalls: true,
			HookName: "obs", Stack: StackAudit{LowestOffset: 0}}, func() error { return probeErr })
		if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "no hook site is safe") || !strings.Contains(err.Error(), probeErr.Error()) {
			t.Fatalf("refusal: %v", err)
		}
	})

	t.Run("does not probe unaffected rewrite", func(t *testing.T) {
		work := tailCallerFixture()
		calls := 0
		if _, err := transformLookupGuarded(work, LookupRequest{ProgramName: "caller", TailCalls: true,
			HookName: "obs", Stack: StackAudit{LowestOffset: 0}}, func() error { calls++; return probeErr }); err != nil || calls != 0 {
			t.Fatalf("calls=%d err=%v", calls, err)
		}
	})

	t.Run("does not probe native broken shape", func(t *testing.T) {
		work := subTailCallerWithFallthroughCallFixture()
		calls := 0
		if _, err := transformLookupGuarded(work, LookupRequest{ProgramName: "caller", TailCalls: true,
			HookName: "obs", Stack: StackAudit{LowestOffset: 0}}, func() error { calls++; return probeErr }); err != nil || calls != 0 {
			t.Fatalf("calls=%d err=%v", calls, err)
		}
	})

	t.Run("raw load path reports the skipped site", func(t *testing.T) {
		raw, _ := rawLookupFixtureBTF(t, subTailCallerFixture(), "caller", true)
		result, err := TransformLookupRawGuarded(raw, LookupRequestRaw{Entry: true, TailCalls: true,
			HookName: "obs", Stack: StackAudit{LowestOffset: 0}}, func() error { return probeErr })
		if err != nil || len(result.Hooks) != 1 || result.Hooks[0].Kind != HookEntry || len(result.Skipped) != 1 ||
			!strings.Contains(result.Skipped[0].Reason, probeErr.Error()) {
			t.Fatalf("result=%+v err=%v", result, err)
		}
	})
}

// staleTailFixture is subTailCallerFixture whose entry first looks up a hash
// map, then calls the tail-calling subprogram.
func staleTailFixture() *ebpf.CollectionSpec {
	spec := subTailCallerFixture()
	entry := asm.Instructions{
		asm.Mov.Reg(asm.R6, asm.R1),
		asm.StoreImm(asm.RFP, -4, 0, asm.Word),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -4),
		asm.LoadMapPtr(asm.R1, 0).WithReference("m"),
		asm.FnMapLookupElem.Call(),
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.Call.Label("sub"),
		asm.Return(),
	}
	entry[0] = btf.WithFuncMetadata(entry[0].WithSymbol("caller").WithSource(asm.Comment("entry")), xdpFunc("caller"))
	spec.Programs["caller"].Instructions = append(entry, spec.Programs["caller"].Instructions[2:]...)
	spec.Maps["m"] = &ebpf.MapSpec{Name: "m", Type: ebpf.Hash, KeySize: 4, ValueSize: 8, MaxEntries: 1}
	return spec
}

// A failed probe that costs the tail hook, followed by a stack limit that
// costs the lookup, leaves nothing to hook: the transform refuses, on both
// paths, instead of returning a program without hooks.
func TestTailCallGuardThenStackLimit(t *testing.T) {
	probeErr := errors.New("native test_run fell through")
	probe := func() error { return probeErr }
	req := LookupRequest{ProgramName: "caller", Auto: true, TailCalls: true, HookName: "obs", Stack: StackAudit{LowestOffset: -208}}
	plan, err := transformLookupGuarded(staleTailFixture(), req, probe)
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "no lookup site fits the audited stack (2 skipped)") || len(plan.hooks) != 0 {
		t.Fatalf("err %v hooks %+v skipped %+v", err, plan.hooks, plan.skipped)
	}
	raw, _ := rawLookupFixtureBTF(t, staleTailFixture(), "caller", true)
	if _, err := TransformLookupRawGuarded(raw, LookupRequestRaw{Auto: true, TailCalls: true, HookName: "obs", Stack: req.Stack}, probe); !errors.Is(err, ErrRefused) {
		t.Fatalf("raw: %v", err)
	}
	// With room for the lookup it keeps its hook.
	req.Stack.LowestOffset = -200
	if plan, err := transformLookupGuarded(staleTailFixture(), req, probe); err != nil || len(plan.hooks) != 1 || plan.hooks[0].Kind != HookLookup {
		t.Fatalf("err %v hooks %+v", err, plan.hooks)
	}
}

func makeSubprog(name, sym string, linkage btf.FuncLinkage, body asm.Instructions) asm.Instructions {
	out := append(asm.Instructions(nil), body...)
	out[0] = btf.WithFuncMetadata(out[0].WithSymbol(sym), tailGuardFunc(name, linkage))
	return out
}

func TestTailCallReachabilityLossIntermediateSubprogs(t *testing.T) {
	tail := asm.Instructions{asm.FnTailCall.Call(), asm.Mov.Imm(asm.R0, 2), asm.Return()}
	tailHooked := asm.Instructions{asm.FnTailCall.Call(), asm.Call.Label("hook"), asm.Mov.Imm(asm.R0, 2), asm.Return()}
	tailNoop := asm.Instructions{asm.FnTailCall.Call(), asm.Call.Label("noop"), asm.Mov.Imm(asm.R0, 2), asm.Return()}
	noop := asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}

	t.Run("entry has own tail call and mid loses reachability", func(t *testing.T) {
		orig := append(asm.Instructions(nil), makeSubprog("entry", "entry", btf.GlobalFunc,
			asm.Instructions{asm.FnTailCall.Call(), asm.Call.Label("mid"), asm.Return()})...)
		orig = append(orig, makeSubprog("mid", "mid", btf.StaticFunc,
			asm.Instructions{asm.Call.Label("leaf_tail"), asm.Return()})...)
		orig = append(orig, makeSubprog("leaf_tail", "leaf_tail", btf.StaticFunc, tail)...)

		hooked := append(asm.Instructions(nil), makeSubprog("entry", "entry", btf.GlobalFunc,
			asm.Instructions{asm.FnTailCall.Call(), asm.Call.Label("mid"), asm.Return()})...)
		hooked = append(hooked, makeSubprog("hook", "hook", btf.StaticFunc, noop)...)
		hooked = append(hooked, makeSubprog("mid", "mid", btf.StaticFunc,
			asm.Instructions{asm.Call.Label("leaf_tail"), asm.Return()})...)
		hooked = append(hooked, makeSubprog("leaf_tail", "leaf_tail", btf.StaticFunc, tailHooked)...)

		if lost, err := losesTailCallReachability(orig); err != nil || lost {
			t.Fatalf("orig lost=%v err=%v, want false", lost, err)
		}
		if lost, err := losesTailCallReachability(hooked); err != nil || !lost {
			t.Fatalf("hooked lost=%v err=%v, want true", lost, err)
		}
		if introduced, err := introducesTailCallReachabilityLoss(orig, hooked); err != nil || !introduced {
			t.Fatalf("introduced=%v err=%v, want true", introduced, err)
		}
	})

	t.Run("sibling tail call masks entry loss while mid loses reachability", func(t *testing.T) {
		orig := append(asm.Instructions(nil), makeSubprog("entry", "entry", btf.GlobalFunc,
			asm.Instructions{asm.Call.Label("mid"), asm.Call.Label("sibling_tail"), asm.Return()})...)
		orig = append(orig, makeSubprog("mid", "mid", btf.StaticFunc,
			asm.Instructions{asm.Call.Label("leaf_tail"), asm.Return()})...)
		orig = append(orig, makeSubprog("leaf_tail", "leaf_tail", btf.StaticFunc, tail)...)
		orig = append(orig, makeSubprog("sibling_tail", "sibling_tail", btf.StaticFunc, tail)...)

		hooked := append(asm.Instructions(nil), makeSubprog("entry", "entry", btf.GlobalFunc,
			asm.Instructions{asm.Call.Label("mid"), asm.Call.Label("sibling_tail"), asm.Return()})...)
		hooked = append(hooked, makeSubprog("hook", "hook", btf.StaticFunc, noop)...)
		hooked = append(hooked, makeSubprog("mid", "mid", btf.StaticFunc,
			asm.Instructions{asm.Call.Label("leaf_tail"), asm.Return()})...)
		hooked = append(hooked, makeSubprog("leaf_tail", "leaf_tail", btf.StaticFunc, tailHooked)...)
		hooked = append(hooked, makeSubprog("sibling_tail", "sibling_tail", btf.StaticFunc, tail)...)

		if lost, err := losesTailCallReachability(orig); err != nil || lost {
			t.Fatalf("orig lost=%v err=%v, want false", lost, err)
		}
		if lost, err := losesTailCallReachability(hooked); err != nil || !lost {
			t.Fatalf("hooked lost=%v err=%v, want true", lost, err)
		}
		if introduced, err := introducesTailCallReachabilityLoss(orig, hooked); err != nil || !introduced {
			t.Fatalf("introduced=%v err=%v, want true", introduced, err)
		}
	})

	t.Run("newly broken second subprogram when first was already broken", func(t *testing.T) {
		orig := append(asm.Instructions(nil), makeSubprog("entry", "entry", btf.GlobalFunc,
			asm.Instructions{asm.Call.Label("broken1"), asm.Call.Label("sub2"), asm.Return()})...)
		orig = append(orig, makeSubprog("broken1", "broken1", btf.StaticFunc,
			asm.Instructions{asm.Call.Label("leaf1"), asm.Return()})...)
		orig = append(orig, makeSubprog("sub2", "sub2", btf.StaticFunc,
			asm.Instructions{asm.Call.Label("leaf2"), asm.Return()})...)
		orig = append(orig, makeSubprog("leaf1", "leaf1", btf.StaticFunc, tailNoop)...)
		orig = append(orig, makeSubprog("leaf2", "leaf2", btf.StaticFunc, tail)...)
		orig = append(orig, makeSubprog("noop", "noop", btf.StaticFunc, noop)...)

		if introduced, err := introducesTailCallReachabilityLoss(orig, orig); err != nil || introduced {
			t.Fatalf("unchanged introduced=%v err=%v, want false", introduced, err)
		}

		hooked := append(asm.Instructions(nil), makeSubprog("entry", "entry", btf.GlobalFunc,
			asm.Instructions{asm.Call.Label("broken1"), asm.Call.Label("sub2"), asm.Return()})...)
		hooked = append(hooked, makeSubprog("hook", "hook", btf.StaticFunc, noop)...)
		hooked = append(hooked, makeSubprog("broken1", "broken1", btf.StaticFunc,
			asm.Instructions{asm.Call.Label("leaf1"), asm.Return()})...)
		hooked = append(hooked, makeSubprog("sub2", "sub2", btf.StaticFunc,
			asm.Instructions{asm.Call.Label("leaf2"), asm.Return()})...)
		hooked = append(hooked, makeSubprog("leaf1", "leaf1", btf.StaticFunc, tailNoop)...)
		hooked = append(hooked, makeSubprog("leaf2", "leaf2", btf.StaticFunc, tailHooked)...)
		hooked = append(hooked, makeSubprog("noop", "noop", btf.StaticFunc, noop)...)

		if introduced, err := introducesTailCallReachabilityLoss(orig, hooked); err != nil || !introduced {
			t.Fatalf("second broken introduced=%v err=%v, want true", introduced, err)
		}
	})

	t.Run("duplicate static function names track loss per occurrence", func(t *testing.T) {
		// Two static functions both named "dup" in BTF, distinguished by call target symbols.
		orig := append(asm.Instructions(nil), makeSubprog("entry", "entry", btf.GlobalFunc,
			asm.Instructions{asm.Call.Label("dup1"), asm.Call.Label("dup2"), asm.Return()})...)
		orig = append(orig, makeSubprog("dup", "dup1", btf.StaticFunc,
			asm.Instructions{asm.Call.Label("leaf1"), asm.Return()})...)
		orig = append(orig, makeSubprog("dup", "dup2", btf.StaticFunc,
			asm.Instructions{asm.Call.Label("leaf2"), asm.Return()})...)
		orig = append(orig, makeSubprog("leaf1", "leaf1", btf.StaticFunc, tailNoop)...)
		orig = append(orig, makeSubprog("leaf2", "leaf2", btf.StaticFunc, tail)...)
		orig = append(orig, makeSubprog("noop", "noop", btf.StaticFunc, noop)...)

		hooked := append(asm.Instructions(nil), makeSubprog("entry", "entry", btf.GlobalFunc,
			asm.Instructions{asm.Call.Label("dup1"), asm.Call.Label("dup2"), asm.Return()})...)
		hooked = append(hooked, makeSubprog("hook", "hook", btf.StaticFunc, noop)...)
		hooked = append(hooked, makeSubprog("dup", "dup1", btf.StaticFunc,
			asm.Instructions{asm.Call.Label("leaf1"), asm.Return()})...)
		hooked = append(hooked, makeSubprog("dup", "dup2", btf.StaticFunc,
			asm.Instructions{asm.Call.Label("leaf2"), asm.Return()})...)
		hooked = append(hooked, makeSubprog("leaf1", "leaf1", btf.StaticFunc, tailNoop)...)
		hooked = append(hooked, makeSubprog("leaf2", "leaf2", btf.StaticFunc, tailHooked)...)
		hooked = append(hooked, makeSubprog("noop", "noop", btf.StaticFunc, noop)...)

		if introduced, err := introducesTailCallReachabilityLoss(orig, hooked); err != nil || !introduced {
			t.Fatalf("duplicate static introduced=%v err=%v, want true", introduced, err)
		}
	})

	t.Run("transformLookupGuarded probes when entry also tail-calls directly", func(t *testing.T) {
		// p (has own tail call) -> mid -> leaf (has map lookup + tail call).
		// Hooking leaf's lookup makes mid lose tail_call_reachable even though marked[p] stays true.
		spec := subprogramTailLookupFixture()
		entry := asm.Instructions{
			asm.Mov.Reg(asm.R6, asm.R1),
			asm.LoadMapPtr(asm.R2, 0).WithReference("jmp"),
			asm.Mov.Imm(asm.R3, 0),
			asm.FnTailCall.Call(),
			asm.Mov.Reg(asm.R1, asm.R6),
			asm.Call.Label("mid"),
			asm.Return(),
		}
		entry[0] = btf.WithFuncMetadata(entry[0].WithSymbol("p").WithSource(asm.Comment("p")), xdpFunc("p"))
		mid := asm.Instructions{
			asm.Call.Label("leaf"),
			asm.Return(),
		}
		mid[0] = btf.WithFuncMetadata(mid[0].WithSymbol("mid").WithSource(asm.Comment("mid")), tailGuardFunc("mid", btf.StaticFunc))
		leaf := asm.Instructions{
			asm.Mov.Reg(asm.R6, asm.R1),
			asm.StoreImm(asm.RFP, -4, 0, asm.Word),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -4),
			asm.LoadMapPtr(asm.R1, 0).WithReference("sessions"),
			asm.FnMapLookupElem.Call(),
			asm.Mov.Reg(asm.R1, asm.R6),
			asm.LoadMapPtr(asm.R2, 0).WithReference("jmp"),
			asm.Mov.Imm(asm.R3, 0),
			asm.FnTailCall.Call(),
			asm.Mov.Imm(asm.R0, 2),
			asm.Return(),
		}
		leaf[0] = btf.WithFuncMetadata(leaf[0].WithSymbol("leaf").WithSource(asm.Comment("leaf")), tailGuardFunc("leaf", btf.StaticFunc))
		spec.Programs["p"].Instructions = append(append(entry, mid...), leaf...)

		probeErr := errors.New("intermediate subprog lost tail_call_reachable")
		req := autoReq()
		req.Stack.LowestOffset = -16
		calls := 0
		plan, err := transformLookupGuarded(spec, req, func() error { calls++; return probeErr })
		if calls != 1 || !errors.Is(err, ErrRefused) || len(plan.skipped) != 1 ||
			!strings.Contains(plan.skipped[0].Reason, probeErr.Error()) {
			t.Fatalf("calls=%d plan=%+v err=%v", calls, plan, err)
		}
	})
}

func TestTailCallReachabilityAsyncCallback(t *testing.T) {
	tail := asm.Instructions{asm.FnTailCall.Call(), asm.Mov.Imm(asm.R0, 2), asm.Return()}
	noop := asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}
	loadCB := asm.Instruction{OpCode: asm.LoadImmOp(asm.DWord), Dst: asm.R2, Src: asm.PseudoFunc, Constant: -1}.WithReference("cb")

	t.Run("async timer callback in leaf does not mask new hook loss", func(t *testing.T) {
		origLeaf := asm.Instructions{asm.FnTailCall.Call(), loadCB, asm.FnTimerSetCallback.Call(), asm.Mov.Imm(asm.R0, 2), asm.Return()}
		hookedLeaf := asm.Instructions{asm.FnTailCall.Call(), loadCB, asm.FnTimerSetCallback.Call(), asm.Call.Label("hook"), asm.Mov.Imm(asm.R0, 2), asm.Return()}

		orig := append(asm.Instructions(nil), makeSubprog("entry", "entry", btf.GlobalFunc,
			asm.Instructions{asm.FnTailCall.Call(), asm.Call.Label("mid"), asm.Return()})...)
		orig = append(orig, makeSubprog("mid", "mid", btf.StaticFunc,
			asm.Instructions{asm.Call.Label("leaf"), asm.Return()})...)
		orig = append(orig, makeSubprog("leaf", "leaf", btf.StaticFunc, origLeaf)...)
		orig = append(orig, makeSubprog("cb", "cb", btf.StaticFunc, noop)...)

		hooked := append(asm.Instructions(nil), makeSubprog("entry", "entry", btf.GlobalFunc,
			asm.Instructions{asm.FnTailCall.Call(), asm.Call.Label("mid"), asm.Return()})...)
		hooked = append(hooked, makeSubprog("hook", "hook", btf.StaticFunc, noop)...)
		hooked = append(hooked, makeSubprog("mid", "mid", btf.StaticFunc,
			asm.Instructions{asm.Call.Label("leaf"), asm.Return()})...)
		hooked = append(hooked, makeSubprog("leaf", "leaf", btf.StaticFunc, hookedLeaf)...)
		hooked = append(hooked, makeSubprog("cb", "cb", btf.StaticFunc, noop)...)

		if introduced, err := introducesTailCallReachabilityLoss(orig, orig); err != nil || introduced {
			t.Fatalf("unchanged async introduced=%v err=%v, want false", introduced, err)
		}
		if introduced, err := introducesTailCallReachabilityLoss(orig, hooked); err != nil || !introduced {
			t.Fatalf("async leaf hooked introduced=%v err=%v, want true", introduced, err)
		}

		// If orig leaf already calls a normal non-tail subprogram, mid was already
		// broken whether cb is live or dead.
		nativeBroken := append(asm.Instructions(nil), makeSubprog("entry", "entry", btf.GlobalFunc,
			asm.Instructions{asm.FnTailCall.Call(), asm.Call.Label("mid"), asm.Return()})...)
		nativeBroken = append(nativeBroken, makeSubprog("mid", "mid", btf.StaticFunc,
			asm.Instructions{asm.Call.Label("leaf"), asm.Return()})...)
		nativeBroken = append(nativeBroken, makeSubprog("leaf", "leaf", btf.StaticFunc,
			asm.Instructions{asm.FnTailCall.Call(), loadCB, asm.FnTimerSetCallback.Call(), asm.Call.Label("noop"), asm.Mov.Imm(asm.R0, 2), asm.Return()})...)
		nativeBroken = append(nativeBroken, makeSubprog("cb", "cb", btf.StaticFunc, noop)...)
		nativeBroken = append(nativeBroken, makeSubprog("noop", "noop", btf.StaticFunc, noop)...)

		if introduced, err := introducesTailCallReachabilityLoss(nativeBroken, nativeBroken); err != nil || introduced {
			t.Fatalf("native broken async introduced=%v err=%v, want false", introduced, err)
		}
	})

	t.Run("linear walk matches recursive reference and handles deep duplicate calls", func(t *testing.T) {
		recWalk := func(funcs []stackFunc) []bool {
			marked := make([]bool, len(funcs))
			for i := range funcs {
				marked[i] = funcs[i].tailCall
			}
			local := false
			var walk func(int, []int)
			walk = func(i int, callers []int) {
				callers = append(callers, i)
				for _, callee := range funcs[i].walk {
					local = funcs[callee].tailCall
					walk(callee, callers)
				}
				if local {
					for _, caller := range callers {
						marked[caller] = true
					}
				}
			}
			walk(0, nil)
			return marked
		}
		cases := [][]stackFunc{
			{{walk: []int{1}, callees: []int{1}}, {tailCall: true, walk: []int{2}, callees: []int{2}}, {}},
			{{walk: []int{1}, callees: []int{1}}, {walk: []int{2, 3}, callees: []int{2, 3}}, {tailCall: true}, {}},
			{{tailCall: true, walk: []int{1}, callees: []int{1}}, {walk: []int{2}, callees: []int{2}}, {tailCall: true, walk: []int{3}, callees: []int{3}}, {}},
			{{walk: []int{1, 2}, callees: []int{1, 2}}, {walk: []int{3}, callees: []int{3}}, {tailCall: true}, {tailCall: true, walk: []int{4}, callees: []int{4}}, {}},
			{{walk: []int{1}, callees: []int{1}}, {walk: []int{2, 3}, callees: []int{2, 3}}, {tailCall: true, walk: []int{3}, callees: []int{3}}, {}},
		}
		for idx, funcs := range cases {
			order, err := stackTopoOrder(funcs)
			if err != nil {
				t.Fatal(err)
			}
			got := simulateBuggyTailWalk(funcs, order, reachableFromEntry(funcs))
			want := recWalk(funcs)
			for i := range want {
				if got[i] != want[i] {
					t.Fatalf("case %d func %d: got %v, want %v (all got=%v want=%v)", idx, i, got[i], want[i], got, want)
				}
			}
		}
		// 8-level chain with 32 duplicate calls at each level would take 32^8 recursive calls.
		_ = tail
		const depth = 8
		stress := make([]stackFunc, depth+1)
		for i := range depth {
			w := make([]int, 32)
			for j := range w {
				w[j] = i + 1
			}
			stress[i] = stackFunc{walk: w, callees: []int{i + 1}}
		}
		stress[depth] = stackFunc{tailCall: true}
		order, err := stackTopoOrder(stress)
		if err != nil {
			t.Fatal(err)
		}
		got := simulateBuggyTailWalk(stress, order, reachableFromEntry(stress))
		for i, m := range got {
			if !m {
				t.Fatalf("stress func %d not marked", i)
			}
		}
	})

	t.Run("mixed live and dead async callbacks across sibling tail callers", func(t *testing.T) {
		loadCBA := asm.Instruction{OpCode: asm.LoadImmOp(asm.DWord), Dst: asm.R2, Src: asm.PseudoFunc, Constant: -1}.WithReference("cbA")
		loadCBB := asm.Instruction{OpCode: asm.LoadImmOp(asm.DWord), Dst: asm.R2, Src: asm.PseudoFunc, Constant: -1}.WithReference("cbB")

		orig := append(asm.Instructions(nil), makeSubprog("entry", "entry", btf.GlobalFunc,
			asm.Instructions{asm.FnTailCall.Call(), asm.Call.Label("mid"), asm.Return()})...)
		orig = append(orig, makeSubprog("mid", "mid", btf.StaticFunc,
			asm.Instructions{asm.Call.Label("subA"), asm.Call.Label("subB"), asm.Return()})...)
		orig = append(orig, makeSubprog("subA", "subA", btf.StaticFunc,
			asm.Instructions{asm.FnTailCall.Call(), loadCBA, asm.FnTimerSetCallback.Call(), asm.Mov.Imm(asm.R0, 2), asm.Return()})...)
		orig = append(orig, makeSubprog("subB", "subB", btf.StaticFunc,
			asm.Instructions{asm.FnTailCall.Call(), loadCBB, asm.FnTimerSetCallback.Call(), asm.Mov.Imm(asm.R0, 2), asm.Return()})...)
		orig = append(orig, makeSubprog("cbA", "cbA", btf.StaticFunc, noop)...)
		orig = append(orig, makeSubprog("cbB", "cbB", btf.StaticFunc, noop)...)

		hooked := append(asm.Instructions(nil), makeSubprog("entry", "entry", btf.GlobalFunc,
			asm.Instructions{asm.FnTailCall.Call(), asm.Call.Label("mid"), asm.Return()})...)
		hooked = append(hooked, makeSubprog("hook", "hook", btf.StaticFunc, noop)...)
		hooked = append(hooked, makeSubprog("mid", "mid", btf.StaticFunc,
			asm.Instructions{asm.Call.Label("subA"), asm.Call.Label("subB"), asm.Return()})...)
		hooked = append(hooked, makeSubprog("subA", "subA", btf.StaticFunc,
			asm.Instructions{asm.FnTailCall.Call(), loadCBA, asm.FnTimerSetCallback.Call(), asm.Call.Label("hook"), asm.Mov.Imm(asm.R0, 2), asm.Return()})...)
		hooked = append(hooked, makeSubprog("subB", "subB", btf.StaticFunc,
			asm.Instructions{asm.FnTailCall.Call(), loadCBB, asm.FnTimerSetCallback.Call(), asm.Mov.Imm(asm.R0, 2), asm.Return()})...)
		hooked = append(hooked, makeSubprog("cbA", "cbA", btf.StaticFunc, noop)...)
		hooked = append(hooked, makeSubprog("cbB", "cbB", btf.StaticFunc, noop)...)

		if introduced, err := introducesTailCallReachabilityLoss(orig, orig); err != nil || introduced {
			t.Fatalf("unchanged mixed async introduced=%v err=%v, want false", introduced, err)
		}
		if introduced, err := introducesTailCallReachabilityLoss(orig, hooked); err != nil || !introduced {
			t.Fatalf("mixed live/dead async introduced=%v err=%v, want true", introduced, err)
		}
	})

	t.Run("many async callbacks use conservative O(V+E) interval fallback", func(t *testing.T) {
		const count = 8 // > 6 triggers the O(V+E) interval bound
		build := func(entryTail bool, hookIn string, nativeBroken bool) asm.Instructions {
			var entryBody asm.Instructions
			if entryTail {
				entryBody = append(entryBody, asm.FnTailCall.Call())
			}
			if hookIn == "entry" {
				entryBody = append(entryBody, asm.Call.Label("hook"))
			}
			entryBody = append(entryBody, asm.Call.Label("mid"), asm.Return())

			var midBody asm.Instructions
			if hookIn == "mid" {
				midBody = append(midBody, asm.Call.Label("hook"))
			}
			for i := range count {
				midBody = append(midBody, asm.Call.Label("sub"+string(rune('0'+i))))
			}
			midBody = append(midBody, asm.Return())

			out := append(asm.Instructions(nil), makeSubprog("entry", "entry", btf.GlobalFunc, entryBody)...)
			if hookIn != "" {
				out = append(out, makeSubprog("hook", "hook", btf.StaticFunc, noop)...)
			}
			out = append(out, makeSubprog("mid", "mid", btf.StaticFunc, midBody)...)
			for i := range count {
				subName := "sub" + string(rune('0'+i))
				cbName := "cb" + string(rune('0'+i))
				load := asm.Instruction{OpCode: asm.LoadImmOp(asm.DWord), Dst: asm.R2, Src: asm.PseudoFunc, Constant: -1}.WithReference(cbName)
				body := asm.Instructions{asm.FnTailCall.Call(), load, asm.FnTimerSetCallback.Call()}
				if nativeBroken {
					body = append(body, asm.Call.Label("noop"))
				}
				if hookIn == "sub0" && i == 0 {
					body = append(body, asm.Call.Label("hook"))
				}
				body = append(body, asm.Mov.Imm(asm.R0, 2), asm.Return())
				out = append(out, makeSubprog(subName, subName, btf.StaticFunc, body)...)
			}
			for i := range count {
				cbName := "cb" + string(rune('0'+i))
				out = append(out, makeSubprog(cbName, cbName, btf.StaticFunc, noop)...)
			}
			if nativeBroken {
				out = append(out, makeSubprog("noop", "noop", btf.StaticFunc, noop)...)
			}
			return out
		}
		orig := build(true, "", false)
		if introduced, err := introducesTailCallReachabilityLoss(orig, orig); err != nil || introduced {
			t.Fatalf("K=8 unchanged introduced=%v err=%v, want false", introduced, err)
		}
		if introduced, err := introducesTailCallReachabilityLoss(orig, build(true, "entry", false)); err != nil || introduced {
			t.Fatalf("K=8 entry-only hook (entry tailCall) introduced=%v err=%v, want false", introduced, err)
		}
		if introduced, err := introducesTailCallReachabilityLoss(build(false, "", false), build(false, "entry", false)); err != nil || introduced {
			t.Fatalf("K=8 entry-only hook (no entry tailCall) introduced=%v err=%v, want false", introduced, err)
		}
		if introduced, err := introducesTailCallReachabilityLoss(orig, build(true, "mid", false)); err != nil || introduced {
			t.Fatalf("K=8 mid-only hook introduced=%v err=%v, want false", introduced, err)
		}
		if introduced, err := introducesTailCallReachabilityLoss(orig, build(true, "sub0", false)); err != nil || !introduced {
			t.Fatalf("K=8 sub0 hooked introduced=%v err=%v, want true", introduced, err)
		}
		broken := build(true, "", true)
		if introduced, err := introducesTailCallReachabilityLoss(broken, broken); err != nil || introduced {
			t.Fatalf("K=8 native broken introduced=%v err=%v, want false", introduced, err)
		}

		// Case 1 (Round 4): sub0 already has a mandatory call (noop) in orig;
		// adding hook to sub0 cannot introduce a new loss under any assignment.
		buildSub0AlreadyBroken := func(hookSub0 bool) asm.Instructions {
			var midBody asm.Instructions
			for i := range count {
				midBody = append(midBody, asm.Call.Label("sub"+string(rune('0'+i))))
			}
			midBody = append(midBody, asm.Return())
			out := append(asm.Instructions(nil), makeSubprog("entry", "entry", btf.GlobalFunc,
				asm.Instructions{asm.FnTailCall.Call(), asm.Call.Label("mid"), asm.Return()})...)
			if hookSub0 {
				out = append(out, makeSubprog("hook", "hook", btf.StaticFunc, noop)...)
			}
			out = append(out, makeSubprog("mid", "mid", btf.StaticFunc, midBody)...)
			for i := range count {
				subName := "sub" + string(rune('0'+i))
				cbName := "cb" + string(rune('0'+i))
				load := asm.Instruction{OpCode: asm.LoadImmOp(asm.DWord), Dst: asm.R2, Src: asm.PseudoFunc, Constant: -1}.WithReference(cbName)
				body := asm.Instructions{asm.FnTailCall.Call(), load, asm.FnTimerSetCallback.Call()}
				if i == 0 {
					body = append(body, asm.Call.Label("noop"))
				}
				if hookSub0 && i == 0 {
					body = append(body, asm.Call.Label("hook"))
				}
				body = append(body, asm.Mov.Imm(asm.R0, 2), asm.Return())
				out = append(out, makeSubprog(subName, subName, btf.StaticFunc, body)...)
			}
			for i := range count {
				cbName := "cb" + string(rune('0'+i))
				out = append(out, makeSubprog(cbName, cbName, btf.StaticFunc, noop)...)
			}
			out = append(out, makeSubprog("noop", "noop", btf.StaticFunc, noop)...)
			return out
		}
		if introduced, err := introducesTailCallReachabilityLoss(buildSub0AlreadyBroken(false), buildSub0AlreadyBroken(true)); err != nil || introduced {
			t.Fatalf("K=8 sub0 already calls noop + hook introduced=%v err=%v, want false", introduced, err)
		}

		// Case 2 (Round 4): entry (with own tail call) calls sub (tail call, hooked)
		// and references 8 optional callbacks where cb0 -> leaf_tail. cb0 is unchanged
		// and has no new incoming path, so hooking sub introduces no loss when entry
		// has its own tail call, and DOES introduce loss when entry lacks one.
		buildSiblingCallback := func(entryTail, hookSub bool) asm.Instructions {
			var entryBody asm.Instructions
			if entryTail {
				entryBody = append(entryBody, asm.FnTailCall.Call())
			}
			entryBody = append(entryBody, asm.Call.Label("sub"))
			for i := range count {
				cbName := "cb" + string(rune('0'+i))
				load := asm.Instruction{OpCode: asm.LoadImmOp(asm.DWord), Dst: asm.R2, Src: asm.PseudoFunc, Constant: -1}.WithReference(cbName)
				entryBody = append(entryBody, load, asm.FnTimerSetCallback.Call())
			}
			entryBody = append(entryBody, asm.Return())

			subBody := asm.Instructions{asm.FnTailCall.Call()}
			if hookSub {
				subBody = append(subBody, asm.Call.Label("hook"))
			}
			subBody = append(subBody, asm.Mov.Imm(asm.R0, 2), asm.Return())

			out := append(asm.Instructions(nil), makeSubprog("entry", "entry", btf.GlobalFunc, entryBody)...)
			if hookSub {
				out = append(out, makeSubprog("hook", "hook", btf.StaticFunc, noop)...)
			}
			out = append(out, makeSubprog("sub", "sub", btf.StaticFunc, subBody)...)
			out = append(out, makeSubprog("cb0", "cb0", btf.StaticFunc, asm.Instructions{asm.Call.Label("leaf_tail"), asm.Return()})...)
			for i := 1; i < count; i++ {
				cbName := "cb" + string(rune('0'+i))
				out = append(out, makeSubprog(cbName, cbName, btf.StaticFunc, noop)...)
			}
			out = append(out, makeSubprog("leaf_tail", "leaf_tail", btf.StaticFunc,
				asm.Instructions{asm.FnTailCall.Call(), asm.Call.Label("noop"), asm.Mov.Imm(asm.R0, 2), asm.Return()})...)
			out = append(out, makeSubprog("noop", "noop", btf.StaticFunc, noop)...)
			return out
		}
		if introduced, err := introducesTailCallReachabilityLoss(buildSiblingCallback(true, false), buildSiblingCallback(true, true)); err != nil || introduced {
			t.Fatalf("K=8 sibling optional callback (entry tailCall) introduced=%v err=%v, want false", introduced, err)
		}
		if introduced, err := introducesTailCallReachabilityLoss(buildSiblingCallback(false, false), buildSiblingCallback(false, true)); err != nil || !introduced {
			t.Fatalf("K=8 sibling optional callback (no entry tailCall) introduced=%v err=%v, want true", introduced, err)
		}
	})
}
