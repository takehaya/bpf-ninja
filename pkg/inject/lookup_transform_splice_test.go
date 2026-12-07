package inject

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// twoTailSubprogramsFixture is subprogramTailLookupFixture whose entry first
// calls another static subprogram, first, which looks up the map other and
// then tail-calls. It returns the offsets of the two tail calls, first's and
// sub's.
func twoTailSubprogramsFixture() (*ebpf.CollectionSpec, []uint32) {
	spec := subprogramTailLookupFixture()
	insns := spec.Programs["p"].Instructions
	entryFn := btf.FuncMetadata(&insns[0])
	firstFn := &btf.Func{Name: "first", Linkage: btf.StaticFunc, Type: entryFn.Type}
	entry := asm.Instructions{
		btf.WithFuncMetadata(asm.Mov.Reg(asm.R6, asm.R1).WithSymbol("p").WithSource(asm.Comment("entry")), entryFn),
		asm.Call.Label("first"), asm.Mov.Reg(asm.R1, asm.R6), asm.Mov.Imm(asm.R2, 1), asm.Call.Label("sub"), asm.Mov.Imm(asm.R0, 2), asm.Return(),
	}
	first := asm.Instructions{
		btf.WithFuncMetadata(asm.Mov.Reg(asm.R6, asm.R1).WithSymbol("first").WithSource(asm.Comment("first")), firstFn),
		asm.StoreImm(asm.RFP, -4, 0, asm.Word), asm.Mov.Reg(asm.R2, asm.RFP), asm.Add.Imm(asm.R2, -4),
		asm.LoadMapPtr(asm.R1, 0).WithReference("other"), asm.FnMapLookupElem.Call(),
		asm.Mov.Reg(asm.R1, asm.R6), asm.LoadMapPtr(asm.R2, 0).WithReference("jmp"), asm.Mov.Imm(asm.R3, 0), asm.FnTailCall.Call(),
		asm.Mov.Imm(asm.R0, 0), asm.Return(),
	}
	other := *spec.Maps["sessions"]
	other.Name = "other"
	spec.Maps["other"] = &other
	insns = append(append(entry, first...), insns[4:]...) // the fixture's entry is four instructions
	spec.Programs["p"].Instructions = insns
	var tails []uint32
	for it := insns.Iterate(); it.Next(); {
		if it.Ins.IsBuiltinCall() && asm.BuiltinFunc(it.Ins.Constant) == asm.FnTailCall {
			tails = append(tails, uint32(it.Offset))
		}
	}
	return spec, tails
}

func transformPlanSummary(plan lookupPlan) string {
	var b strings.Builder
	for _, hook := range plan.hooks {
		fmt.Fprintf(&b, "hook %s %s", hook.Name, hook.Kind)
		for _, site := range hook.Sites {
			fmt.Fprintf(&b, " %s@%d", site.FuncName, site.SitePC)
		}
		b.WriteString("\n")
	}
	for _, site := range plan.skipped {
		fmt.Fprintf(&b, "skipped %s %s@%d floor %d: %s\n", site.Op, site.FuncName, site.SitePC, site.Floor, site.Reason)
	}
	return b.String()
}

// A failed probe costs the groups and the tail-call hook that lose a tail
// call's reachability, each tried on top of what is already kept. With sub's
// tail call dropped, the hook at first's tail call is safe again and stays.
func TestTailCallGuardKeepsSafeTailHook(t *testing.T) {
	const unsafe = "kernel tail-call reachability probe did not establish safe JIT behavior: probe failed"
	probe := func() error { return errors.New("probe failed") }
	request := func(drop map[uint32]string) LookupRequest {
		req := autoReq()
		req.Stack.LowestOffset, req.TailCalls, req.Drop = -16, true, drop
		return req
	}

	spec, _ := twoTailSubprogramsFixture()
	plan, err := transformLookupGuarded(spec, request(nil), probe)
	want := "hook lookup_hook_other lookup first@13\n" +
		"skipped lookup sub@27 floor 0: " + unsafe + "\n" +
		"skipped tail_call first@18 floor -16: " + unsafe + "\n" +
		"skipped tail_call sub@32 floor -16: " + unsafe + "\n"
	if got := transformPlanSummary(plan); err != nil || got != want {
		t.Fatalf("err %v, plan:\n%swant:\n%s", err, got, want)
	}
	if n := funcCount(spec.Programs["p"].Instructions); n != 4 {
		t.Fatalf("%d functions, want p, first, sub and one hook", n)
	}

	spec, tails := twoTailSubprogramsFixture()
	plan, err = transformLookupGuarded(spec, request(map[uint32]string{tails[1]: ""}), probe)
	want = "hook lookup_hook_other lookup first@13\n" +
		"hook lookup_hook_tail_call tail_call first@18\n" +
		"skipped tail_call sub@32 floor 0: dropped\n" +
		"skipped lookup sub@27 floor 0: " + unsafe + "\n"
	if got := transformPlanSummary(plan); err != nil || got != want {
		t.Fatalf("err %v, plan:\n%swant:\n%s", err, got, want)
	}
	out := spec.Programs["p"].Instructions
	if n := funcCount(out); n != 5 {
		t.Fatalf("%d functions, want p, first, sub and two hooks", n)
	}
	if calls := slices.DeleteFunc(slices.Clone(out), func(ins asm.Instruction) bool { return ins.Reference() != "lookup_hook_tail_call" }); len(calls) != 1 {
		t.Fatalf("%d calls of the tail-call hook, want one", len(calls))
	}
}

// With a per-frame audit, a tail call in a function without a floor is
// skipped; a request left with no tail-call site and no other hook refuses.
func TestTailCallWithoutFrameFloor(t *testing.T) {
	req := LookupRequest{ProgramName: "caller", Entry: true, TailCalls: true, HookName: "obs",
		Stack: StackAudit{Frames: map[string]int16{"caller": 0}, Source: "verifier"}}
	const skipped = "skipped tail_call sub@12 floor 0: stack floor unavailable for this function\n"
	plan, err := transformLookupGuarded(subTailCallerFixture(), req, nil)
	if got, want := transformPlanSummary(plan), "hook obs_entry entry\n"+skipped; err != nil || got != want {
		t.Fatalf("err %v, plan:\n%swant:\n%s", err, got, want)
	}
	req.Entry = false
	plan, err = transformLookupGuarded(subTailCallerFixture(), req, nil)
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "no tail-call site can be hooked (1 skipped)") || transformPlanSummary(plan) != skipped {
		t.Fatalf("err %v, plan:\n%s", err, transformPlanSummary(plan))
	}
}

// A delete or a lookup whose key may point into a read-only map takes
// untrusted hooks, the miss hook included, or static ones under
// StaticUntrusted.
func TestReadOnlyArgDeleteAndMissHooks(t *testing.T) {
	for _, tc := range []struct {
		helper asm.BuiltinFunc
		hooks  []string
	}{
		{asm.FnMapDeleteElem, []string{"lookup_hook_h_delete delete any"}},
		{asm.FnMapLookupElem, []string{"lookup_hook_h lookup hit", "lookup_hook_h_miss lookup miss"}},
	} {
		for _, static := range []bool{false, true} {
			spec := readOnlyArgFixture()
			insns := spec.Programs["p"].Instructions
			update := slices.IndexFunc(insns, func(ins asm.Instruction) bool {
				return ins.IsBuiltinCall() && asm.BuiltinFunc(ins.Constant) == asm.FnMapUpdateElem
			})
			insns[update] = tc.helper.Call()
			req := autoReq()
			req.Lookups, req.Deletes, req.StaticUntrusted, req.Stack.LowestOffset = LookupAny, CallAny, static, -8
			plan, err := transformLookup(spec, req)
			if err != nil || len(plan.skipped) != 0 {
				t.Fatalf("%v static=%v: err %v skipped %+v", tc.helper, static, err, plan.skipped)
			}
			var got []string
			for _, hook := range plan.hooks {
				if hook.Untrusted == static || hook.Static != static {
					t.Errorf("%v static=%v: hook %+v", tc.helper, static, hook)
				}
				got = append(got, fmt.Sprintf("%s %s %s", hook.Name, hook.Kind, hook.When))
			}
			if !slices.Equal(got, tc.hooks) {
				t.Errorf("%v static=%v: hooks %q, want %q", tc.helper, static, got, tc.hooks)
			}
		}
	}
}

// A call that passes the context in a register and carries a symbol gives
// the symbol to the load inserted before it: a branch to the call must set
// the register first.
func TestPassLoadTakesCallSymbol(t *testing.T) {
	spec := passSiteFixture(false)
	insns := spec.Programs["p"].Instructions
	call := slices.IndexFunc(insns, func(ins asm.Instruction) bool { return ins.IsFunctionCall() && ins.Reference() == "leaf" })
	insns[call] = insns[call].WithSymbol("to_leaf")
	plan, err := transformLookup(spec, passRequest())
	if err != nil || len(plan.sites) != 1 || len(plan.skipped) != 0 {
		t.Fatalf("plan = %+v err = %v", plan, err)
	}
	out := spec.Programs["p"].Instructions
	at := slices.IndexFunc(out, func(ins asm.Instruction) bool { return ins.Symbol() == "to_leaf" })
	if at < 0 || at+1 >= len(out) {
		t.Fatalf("no to_leaf in\n%v", out)
	}
	load, moved := out[at], out[at+1]
	if want := asm.LoadMem(asm.R5, asm.RFP, -24, asm.DWord); load.OpCode != want.OpCode || load.Dst != want.Dst || load.Src != want.Src || load.Offset != want.Offset {
		t.Errorf("to_leaf is %v, want the context load %v", load, want)
	}
	if !moved.IsFunctionCall() || moved.Reference() != "leaf" || moved.Symbol() != "" {
		t.Errorf("after to_leaf comes %v, want the unlabelled call of leaf", moved)
	}
}
