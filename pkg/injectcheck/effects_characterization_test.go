package injectcheck

// Characterization of the postlude check, checkAfter, through Check. The
// pairs in testdata/characterization are Check inputs recorded from the
// test suites of this package and of pkg/inject: a lookup with a value copy,
// a push with generic hook arguments, a push with a result guard, and a tail
// call with dispatch arguments. Each mutation below rewrites postlude
// instructions in place (one rewrites the plan) and gets exactly the recorded
// verdict, so the table also pins which of several errors the walk finds
// first.

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/cilium/ebpf/asm"
)

func TestCharacterizationPostlude(t *testing.T) {
	set := func(at int, ins asm.Instruction) func(*Pair) {
		return func(p *Pair) { p.Transformed[at] = ins }
	}
	edit := func(at int, f func(*asm.Instruction)) func(*Pair) {
		return func(p *Pair) { f(&p.Transformed[at]) }
	}
	all := func(mutations ...func(*Pair)) func(*Pair) {
		return func(p *Pair) {
			for _, mutate := range mutations {
				mutate(p)
			}
		}
	}
	load := func(dst asm.Register, off int16) asm.Instruction { return asm.LoadMem(dst, asm.RFP, off, asm.DWord) }
	store := func(off int16, src asm.Register) asm.Instruction { return asm.StoreMem(asm.RFP, off, src, asm.DWord) }
	branch := func(ins asm.Instruction, off int16) asm.Instruction {
		ins.Offset = off
		return ins
	}
	for _, tc := range []struct {
		name, pair string
		mutate     func(p *Pair)
		want       string
	}{
		{"lookup-copy", "lookup-copy", func(*Pair) {}, "accepted: {Instructions:10 Sites:1 Hooks:1}"},
		{"push-generic", "push-generic", func(*Pair) {}, "accepted: {Instructions:11 Sites:1 Hooks:1}"},
		{"push-guard", "push-guard", func(*Pair) {}, "accepted: {Instructions:11 Sites:1 Hooks:2}"},
		{"tail-dispatch", "tail-dispatch", func(*Pair) {}, "accepted: {Instructions:14 Sites:1 Hooks:1}"},

		// A lookup with a value copy, floor -8: context at -16, key at -24,
		// result at -32. Its postlude is out 8..18:
		//	 8 *(fp-32) = r0      12 *(fp-48) = r1    16 r3 += -48
		//	 9 if r0 != 0 goto 11 13 r1 = *(fp-16)    17 call hook
		//	10 goto 18            14 r2 = *(fp-24)    18 r0 = *(fp-32)
		//	11 r1 = *(r0+0)       15 r3 = fp
		// Stores.
		{"store-outside-frame", "lookup-copy", set(12, store(-8, asm.R1)), "rejection store_bounds: site 5: inserted store outside reserved frame"},
		{"store-outside-frame-before-read", "lookup-copy", set(12, store(-8, asm.R4)), "rejection store_bounds: site 5: inserted store outside reserved frame"},
		{"store-undefined-before-shape", "lookup-copy", set(14, store(-56, asm.R4)), "rejection register_undefined: site 5: read of undefined R4 at postlude 6"},
		{"store-callee-saved", "lookup-copy", set(14, store(-56, asm.R6)), "rejection register_read: site 5: inserted read of R6 outside helper observation"},
		{"store-not-a-copy", "lookup-copy", set(14, store(-56, asm.R1)), "rejection store_shape: site 5: store is not result spill or lookup value copy"},
		{"store-copy-other-width", "lookup-copy", set(12, asm.StoreMem(asm.RFP, -48, asm.R1, asm.Word)), "rejection store_shape: site 5: store is not result spill or lookup value copy"},
		{"store-copy-into-fixed-slots", "lookup-copy", edit(12, func(ins *asm.Instruction) { ins.Offset = -40 }), "rejection store_shape: site 5: store is not result spill or lookup value copy"},
		{"store-second-result-spill", "lookup-copy", set(14, store(-32, asm.R0)), "rejection store_shape: site 5: store is not result spill or lookup value copy"},
		// Loads.
		{"load-clobbers-callee-saved", "lookup-copy", set(14, load(asm.R6, -24)), "rejection load_clobber: site 5: inserted load clobbers R6"},
		{"load-result-early", "lookup-copy", set(14, load(asm.R0, -32)), "rejection result_load: site 5: R0 load outside final restore"},
		{"load-result-early-before-spill", "lookup-copy", set(14, load(asm.R0, -56)), "rejection result_load: site 5: R0 load outside final restore"},
		{"load-unspilled", "lookup-copy", set(14, load(asm.R2, -56)), "rejection spill_uninitialized: site 5: load from uninitialized/nonmatching spill -56"},
		{"load-other-width", "lookup-copy", set(14, asm.LoadMem(asm.R2, asm.RFP, -24, asm.Word)), "rejection spill_uninitialized: site 5: load from uninitialized/nonmatching spill -24"},
		{"load-copy-negative-offset", "lookup-copy", edit(11, func(ins *asm.Instruction) { ins.Offset = -1 }), "rejection copy_shape: site 5: non-stack load is not lookup value copy"},
		{"load-copy-without-store", "lookup-copy", set(14, asm.LoadMem(asm.R1, asm.R0, 0, asm.DWord)), "rejection copy_shape: site 5: non-stack load is not lookup value copy"},
		{"load-copy-other-register", "lookup-copy", edit(11, func(ins *asm.Instruction) { ins.Dst = asm.R2 }), "rejection copy_shape: site 5: non-stack load is not lookup value copy"},
		// ALU.
		{"alu-result", "lookup-copy", set(15, asm.Mov.Reg(asm.R0, asm.RFP)), "rejection alu_clobber: site 5: inserted ALU clobbers R0"},
		{"alu-callee-saved-before-encoding", "lookup-copy", edit(15, func(ins *asm.Instruction) { ins.Dst, ins.Offset = asm.R6, 1 }), "rejection alu_clobber: site 5: inserted ALU clobbers R6"},
		{"alu-offset-before-read", "lookup-copy", all(set(15, asm.Mov.Reg(asm.R3, asm.R6)), edit(15, func(ins *asm.Instruction) { ins.Offset = 1 })), "rejection alu_encoding: site 5: unsupported ALU encoding"},
		{"alu-reads-callee-saved", "lookup-copy", set(15, asm.Mov.Reg(asm.R3, asm.R6)), "rejection register_read: site 5: inserted read of R6 outside helper observation"},
		{"alu-source-before-destination", "lookup-copy", set(15, asm.Or.Reg(asm.R3, asm.R4)), "rejection register_undefined: site 5: read of undefined R4 at postlude 7"},
		{"alu-destination-before-operation", "lookup-copy", set(15, asm.Sub.Imm(asm.R3, 1)), "rejection register_undefined: site 5: read of undefined R3 at postlude 7"},
		{"alu-operation", "lookup-copy", set(16, asm.Sub.Imm(asm.R3, 1)), "rejection alu_operation: site 5: ALU operation Sub outside helper observation"},
		{"pointer-not-a-frame-pointer", "lookup-copy", set(16, asm.Add.Imm(asm.R2, -48)), "rejection pointer_calculation: site 5: not a reserved-frame pointer calculation"},
		{"pointer-32-bit-add", "lookup-copy", set(16, asm.Add.Imm32(asm.R3, -48)), "rejection pointer_calculation: site 5: not a reserved-frame pointer calculation"},
		{"pointer-register-add", "lookup-copy", set(16, asm.Add.Reg(asm.R3, asm.R2)), "rejection pointer_calculation: site 5: not a reserved-frame pointer calculation"},
		{"pointer-above-floor", "lookup-copy", edit(16, func(ins *asm.Instruction) { ins.Constant = -8 }), "rejection pointer_calculation: site 5: not a reserved-frame pointer calculation"},
		{"pointer-32-bit-move", "lookup-copy", set(15, asm.Mov.Reg32(asm.R3, asm.RFP)), "rejection pointer_calculation: site 5: not a reserved-frame pointer calculation"},
		{"pointer-twice", "lookup-copy", all(set(14, asm.Mov.Reg(asm.R3, asm.RFP)), set(15, asm.Add.Imm(asm.R3, -400)), set(16, asm.Add.Imm(asm.R3, -400))), "rejection pointer_bounds: site 5: frame pointer outside reserved stack"},
		// Branches.
		{"jump-backward", "lookup-copy", edit(10, func(ins *asm.Instruction) { ins.Offset = -1 }), "rejection branch_forward: site 5: non-forward postlude branch"},
		{"jump-escapes", "lookup-copy", edit(10, func(ins *asm.Instruction) { ins.Offset = 9 }), "rejection branch_escape: site 5: branch escapes site postlude"},
		{"jump-escapes-before-encoding", "lookup-copy", edit(10, func(ins *asm.Instruction) { ins.Offset, ins.Dst = 9, asm.R1 }), "rejection branch_escape: site 5: branch escapes site postlude"},
		{"jump-noncanonical", "lookup-copy", edit(10, func(ins *asm.Instruction) { ins.Dst = asm.R1 }), "rejection branch_encoding: site 5: noncanonical site jump"},
		{"jump-noncanonical-before-landing", "lookup-copy", edit(10, func(ins *asm.Instruction) { ins.Offset, ins.Constant = 1, 1 }), "rejection branch_encoding: site 5: noncanonical site jump"},
		{"jump-lands-inside", "lookup-copy", edit(10, func(ins *asm.Instruction) { ins.Offset = 1 }), "rejection lookup_structure: site 5: lookup jump lands inside the postlude"},
		// The miss arm never changes R0, so its jump may skip the restore.
		{"jump-past-restore", "lookup-copy", edit(10, func(ins *asm.Instruction) { ins.Offset = 8 }), "accepted: {Instructions:10 Sites:1 Hooks:1}"},
		{"guard-other-register", "lookup-copy", edit(9, func(ins *asm.Instruction) { ins.Dst = asm.R1 }), "rejection branch_guard: site 5: branch not a helper result guard"},
		{"guard-32-bit", "lookup-copy", set(9, branch(asm.JNE.Imm32(asm.R0, 0, ""), 1)), "rejection branch_guard: site 5: branch not a helper result guard"},
		{"guard-nonzero", "lookup-copy", edit(9, func(ins *asm.Instruction) { ins.Constant = 1 }), "rejection branch_guard: site 5: branch not a helper result guard"},
		{"guard-escapes-before-shape", "lookup-copy", edit(9, func(ins *asm.Instruction) { ins.Offset, ins.Dst = 10, asm.R1 }), "rejection branch_escape: site 5: branch escapes site postlude"},
		// JEQ swaps the arms: the fall-through is the hit, which jumps to the
		// end without its hook, and is walked before the miss that calls it.
		{"guard-arms-swapped", "lookup-copy", set(9, branch(asm.JEq.Imm(asm.R0, 0, ""), 1)), "rejection call_target: site 5: site 5 planned hit hook is not called"},
		{"guard-both-arms-skip-hook", "lookup-copy", edit(9, func(ins *asm.Instruction) { ins.Offset = 0 }), "rejection call_target: site 5: site 5 planned hit hook is not called"},
		// Calls.
		{"call-context-not-loaded", "lookup-copy", set(13, load(asm.R1, -24)), "rejection hook_arguments: site 5: R1 is not the saved context"},
		{"call-twice", "lookup-copy", func(p *Pair) { p.Transformed[16] = p.Transformed[17] }, "rejection multiple_calls: site 5: multiple hooks on one site path"},
		{"call-other-hook-before-twice", "lookup-copy", func(p *Pair) {
			p.Transformed[16], p.Transformed[17] = p.Transformed[17], asm.Call.Label("done")
		}, "rejection call_target: site 5: inserted call targets non-hook 21"},
		// Other instructions.
		{"store-immediate", "lookup-copy", set(15, asm.StoreImm(asm.RFP, -56, 0, asm.Word)), "rejection postlude_instruction: site 5: instruction outside helper observation: StMemW dst: rfp src: r0 off: -56 imm: 0"},
		{"load-immediate", "lookup-copy", set(15, asm.LoadImm(asm.R3, 0, asm.DWord)), "rejection postlude_instruction: site 5: instruction outside helper observation: LdImmDW dst: r3 imm: 0"},
		// Framing and structure, which checkAfter checks before any path.
		{"result-not-saved", "lookup-copy", edit(8, func(ins *asm.Instruction) { ins.Offset = -56 }), "rejection result_save_restore: site 5: missing full-width R0 save/restore"},
		{"result-not-restored", "lookup-copy", edit(18, func(ins *asm.Instruction) { ins.Offset = -24 }), "rejection result_save_restore: site 5: missing full-width R0 save/restore"},
		{"lookup-without-guard", "lookup-copy", set(9, asm.Mov.Imm(asm.R3, 0)), "rejection lookup_structure: site 5: not a lookup branch/call structure"},
		{"lookup-without-call", "lookup-copy", set(17, asm.Mov.Imm(asm.R3, 0)), "rejection lookup_structure: site 5: not a lookup branch/call structure"},
		{"lookup-helper-call", "lookup-copy", set(15, asm.FnKtimeGetNs.Call()), "rejection lookup_structure: site 5: not a lookup branch/call structure"},
		{"lookup-exit", "lookup-copy", set(15, asm.Return()), "rejection lookup_structure: site 5: not a lookup branch/call structure"},

		// A push with generic hook arguments, floor -32: context at -40, key
		// at -48, result (and the flags before it) at -56, map at -64. Its
		// postlude is out 19..36: 19 reloads the flags, 20 saves R0, 21..30
		// pack the hook's R2, and
		//	31 r1 = *(fp-40)   33 r4 = *(fp-48)   35 call hook
		//	32 r3 = 0          34 r5 = *(fp-64)   36 r0 = *(fp-56)
		{"generic-r3-not-zero", "push-generic", set(32, asm.Mov.Imm(asm.R3, 1)), "rejection hook_arguments: site 8: generic hook arguments R3-R5 have wrong provenance or order"},
		{"generic-r4-not-the-key", "push-generic", set(33, load(asm.R4, -64)), "rejection hook_arguments: site 8: generic hook arguments R3-R5 have wrong provenance or order"},
		{"generic-r5-not-the-map", "push-generic", set(34, load(asm.R5, -48)), "rejection hook_arguments: site 8: generic hook arguments R3-R5 have wrong provenance or order"},
		{"generic-context-first", "push-generic", all(set(31, load(asm.R1, -48)), set(32, asm.Mov.Imm(asm.R3, 1))), "rejection hook_arguments: site 8: R1 is not the saved context"},
		{"generic-flags-not-reloaded", "push-generic", set(19, asm.Mov.Imm(asm.R2, 0)), "rejection result_save_restore: site 8: missing full-width R0 save/restore"},
		{"generic-result-saved-twice", "push-generic", set(21, store(-56, asm.R0)), "rejection store_shape: site 8: store is not result spill or lookup value copy"},
		{"generic-pack-operation", "push-generic", set(21, asm.Xor.Imm(asm.R2, 255)), "rejection alu_operation: site 8: ALU operation Xor outside helper observation"},
		{"generic-jump", "push-generic", set(32, branch(asm.Ja.Label(""), 0)), "rejection helper_structure: site 8: not a non-lookup helper branch/call structure"},
		{"generic-lookup-guard", "push-generic", set(32, branch(asm.JEq.Imm(asm.R0, 0, ""), 0)), "rejection branch_guard: site 8: branch not a helper result guard"},
		{"generic-helper-call", "push-generic", set(32, asm.FnKtimeGetNs.Call()), "rejection postlude_instruction: site 8: instruction outside helper observation: Call FnKtimeGetNs"},
		{"generic-exit", "push-generic", set(32, asm.Return()), "rejection postlude_instruction: site 8: instruction outside helper observation: Exit"},

		// A push with a result guard, floor -32, and a hook on its error arm
		// only. Its postlude is out 14..24:
		//	14 r4 = *(fp-56)            18 w2 = w0          22 r3 = *(fp-48)
		//	15 *(fp-56) = r0            19 r4 |= r2         23 call hook
		//	16 if w0 s>= 0 goto 24      20 r1 = *(fp-40)    24 r0 = *(fp-56)
		//	17 r4 <<= 32                21 w2 = 10
		{"guard-64-bit", "push-guard", set(16, branch(asm.JSGE.Imm(asm.R0, 0, ""), 7)), "rejection branch_guard: site 8: branch not a helper result guard"},
		{"guard-lookup-condition", "push-guard", set(16, branch(asm.JEq.Imm32(asm.R0, 0, ""), 7)), "rejection branch_guard: site 8: branch not a helper result guard"},
		{"guard-register-source", "push-guard", set(16, branch(asm.JSGE.Reg32(asm.R0, asm.R4, ""), 7)), "rejection branch_guard: site 8: branch not a helper result guard"},
		// The success arm lands on the call: the error arm is walked first
		// and accepted, and the success arm has no target.
		{"guard-success-arm-calls", "push-guard", edit(16, func(ins *asm.Instruction) { ins.Offset = 6 }), "rejection call_target: site 8: site 8 has no target for success"},
		{"guard-and-jump", "push-guard", set(22, branch(asm.Ja.Label(""), 1)), "rejection helper_structure: site 8: not a non-lookup helper branch/call structure"},
		{"guard-unplanned-arm", "push-guard", func(p *Pair) { p.Premises.Targets[1].When = TargetAny }, "rejection call_target: site 8: site 8 has no target for error"},
		// The success arm never changes R0, so it may skip the restore.
		{"guard-past-restore", "push-guard", edit(16, func(ins *asm.Instruction) { ins.Offset = 8 }), "accepted: {Instructions:11 Sites:1 Hooks:2}"},

		// A tail call with dispatch arguments, floor 0: context at -8, key at
		// -16, map at -32. Its postlude is out 22..28:
		//	22 r1 = *(fp-8)   24 r3 = fp      26 r4 = 0          28 call hook
		//	23 w2 = 12        25 r3 += -16    27 r5 = *(fp-32)
		{"dispatch-r3-not-the-key-slot", "tail-dispatch", edit(25, func(ins *asm.Instruction) { ins.Constant = -32 }), "rejection hook_arguments: site 11: dispatch tail-call arguments R3-R5 have wrong provenance or order"},
		{"dispatch-r4-not-zero", "tail-dispatch", set(26, asm.Mov.Imm(asm.R4, 1)), "rejection hook_arguments: site 11: dispatch tail-call arguments R3-R5 have wrong provenance or order"},
		{"dispatch-r5-not-the-map", "tail-dispatch", set(27, load(asm.R5, -16)), "rejection hook_arguments: site 11: dispatch tail-call arguments R3-R5 have wrong provenance or order"},
		{"dispatch-context-first", "tail-dispatch", all(set(22, load(asm.R1, -16)), set(26, asm.Mov.Imm(asm.R4, 1))), "rejection hook_arguments: site 11: R1 is not the saved context"},
		{"tail-reads-r0", "tail-dispatch", set(26, asm.Mov.Reg(asm.R4, asm.R0)), "rejection register_undefined: site 11: read of undefined R0 at postlude 4"},
		{"tail-spills-r0", "tail-dispatch", set(23, store(-24, asm.R0)), "rejection register_undefined: site 11: read of undefined R0 at postlude 1"},
		{"tail-loads-r0", "tail-dispatch", set(23, load(asm.R0, -8)), "rejection result_load: site 11: R0 load outside final restore"},
		{"tail-guard", "tail-dispatch", set(23, branch(asm.JSGE.Imm32(asm.R0, 0, ""), 0)), "rejection helper_structure: site 11: not a non-lookup helper branch/call structure"},
		{"tail-without-call", "tail-dispatch", set(28, asm.Mov.Imm(asm.R4, 0)), "rejection helper_structure: site 11: not a non-lookup helper branch/call structure"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := characterizationPair(t, tc.pair)
			tc.mutate(&p)
			if got := characterize(p); got != tc.want {
				t.Errorf("got  %s\nwant %s", got, tc.want)
			}
		})
	}
}

// Check refuses a register past R10 before it reaches a postlude, so that
// rejection of the walk takes a direct call. The other shapes here are
// shorter to build than to mutate a fixture into: a guard after the hook
// call, and a postlude as long as the path budget.
func TestCharacterizationPostludeDirect(t *testing.T) {
	hook := asm.Call.Label("hook")
	out := asm.Instructions{hook, asm.Mov.Imm(asm.R0, 0).WithSymbol("hook"), asm.Return()}
	pcs, idx := slots(out)
	save, restore := asm.StoreMem(asm.RFP, -32, asm.R0, asm.DWord), asm.LoadMem(asm.R0, asm.RFP, -32, asm.DWord)
	context := asm.LoadMem(asm.R1, asm.RFP, -16, asm.DWord)
	guard := asm.JSGE.Imm32(asm.R0, 0, "")
	guard.Offset = 1
	// padded is an accepted postlude of n instructions.
	padded := func(n int) asm.Instructions {
		is := asm.Instructions{save}
		for len(is) < n-3 {
			is = append(is, asm.Mov.Imm(asm.R2, 0))
		}
		return append(is, context, hook, restore)
	}
	for _, tc := range []struct {
		name string
		is   asm.Instructions
		want string
	}{
		{"accepted", asm.Instructions{save, context, hook, restore}, "accepted"},
		{"invalid-register", asm.Instructions{save, asm.Mov.Imm(asm.Register(11), 0), hook, restore}, "rejection register_invalid: invalid register"},
		{"invalid-register-before-store-bounds", asm.Instructions{save, asm.StoreMem(asm.RFP, 0, asm.Register(11), asm.DWord), hook, restore}, "rejection register_invalid: invalid register"},
		// The hook is called before the guard, on any result, and the
		// success arm then skips the restore.
		{"result-unrestored-on-success-arm", asm.Instructions{save, context, hook, guard, restore}, "rejection result_path: R0 not restored on every path"},
		{"budget-last-step", padded(postludeBudget - 1), "accepted"},
		{"budget-exceeded", padded(postludeBudget), "rejection path_budget: postlude path budget exceeded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			js := make([]int, len(tc.is)) // out 0 is the hook call
			targets := targetBindings{targetKey{5, TargetAny}: {hook: 1}}
			err := checkAfter(5, asm.FnMapDeleteElem.Call(), nil, tc.is, out, pcs, idx, js, map[int]bool{1: true}, targets, -8, true, nil)
			got := "accepted"
			var rejection *Rejection
			if errors.As(err, &rejection) {
				got = "rejection " + string(rejection.Kind) + ": " + err.Error()
			} else if err != nil {
				got = "error: " + err.Error()
			}
			if got != tc.want {
				t.Errorf("got  %s\nwant %s", got, tc.want)
			}
		})
	}
}

// liveNames lists the registers of a liveness mask, or "-" for none.
func liveNames(mask uint16) string {
	var names []string
	for r := asm.R0; r <= asm.RFP; r++ {
		if mask&(1<<r) != 0 {
			names = append(names, fmt.Sprintf("r%d", r))
		}
	}
	if mask > allRegs {
		names = append(names, fmt.Sprintf("%#x", mask&^allRegs))
	}
	if len(names) == 0 {
		return "-"
	}
	return strings.Join(names, " ")
}

// Characterization of liveness, called directly on small originals: the
// registers each instruction class reads and writes, the successors of each
// kind of jump, and a backward edge that takes a second sweep. Check resolves
// every edge of the original and refuses a register past R10 before it
// computes liveness, so the errors and the all-registers fallback are out of
// its reach. want lists the registers live before each instruction, and then
// at the final sentinel.
func TestCharacterizationLiveness(t *testing.T) {
	to := func(ins asm.Instruction, off int16) asm.Instruction {
		ins.Offset = off
		return ins
	}
	call := asm.OpCode(asm.JumpClass).SetJumpOp(asm.Call)
	kfunc := asm.Instruction{OpCode: call, Src: asm.PseudoKfuncCall, Constant: 7}
	gotol := asm.Instruction{OpCode: asm.OpCode(asm.Jump32Class).SetJumpOp(asm.Ja), Constant: 1}
	for _, tc := range []struct {
		name string
		in   asm.Instructions
		want string
	}{
		{"alu", asm.Instructions{
			asm.Mov.Reg(asm.R1, asm.R2), asm.Add.Reg(asm.R3, asm.R1), asm.Mov.Imm(asm.R4, 5),
			asm.Mov.Reg32(asm.R0, asm.R3), asm.Add.Imm(asm.R0, 1), asm.Neg.Imm(asm.R0, 0), asm.Return(),
		}, "r2 r3; r1 r3; r3; r3; r0; r0; r0; -"},
		{"memory", asm.Instructions{
			asm.LoadMem(asm.R2, asm.R1, 0, asm.Word), asm.StoreMem(asm.RFP, -8, asm.R2, asm.DWord),
			asm.StoreImm(asm.R3, 0, 0, asm.Word), asm.StoreXAdd(asm.R4, asm.R5, asm.DWord),
			asm.Mov.Imm(asm.R0, 0), asm.Return(),
		}, "r1 r3 r4 r5 r10; r2 r3 r4 r5 r10; r3 r4 r5; r4 r5; -; r0; -"},
		{"wide-immediate", asm.Instructions{
			asm.LoadImm(asm.R1, 1<<40, asm.DWord), functionPointer(asm.R2, "f"),
			asm.Mov.Reg(asm.R0, asm.R1).WithSymbol("f"), asm.Add.Reg(asm.R0, asm.R2), asm.Return(),
		}, "-; r1; r1 r2; r0 r2; r0; -"},
		// A legacy packet load reads every register and writes its Dst, R0.
		{"packet-load", asm.Instructions{
			asm.Mov.Imm(asm.R0, 0), asm.Mov.Reg(asm.R6, asm.R1), asm.LoadAbs(0, asm.Word),
			asm.LoadInd(asm.R0, asm.R7, 0, asm.Byte), asm.Return(),
		}, "r1 r2 r3 r4 r5 r7 r8 r9 r10; r0 r1 r2 r3 r4 r5 r7 r8 r9 r10; r0 r1 r2 r3 r4 r5 r6 r7 r8 r9 r10; r0 r1 r2 r3 r4 r5 r6 r7 r8 r9 r10; r0; -"},
		{"branches", asm.Instructions{
			to(asm.JEq.Imm(asm.R1, 0, ""), 3), to(asm.JGT.Reg32(asm.R2, asm.R3, ""), 2),
			asm.Mov.Reg(asm.R0, asm.R4), to(asm.Ja.Label(""), 1),
			asm.Mov.Reg(asm.R0, asm.R5), asm.Return(),
		}, "r1 r2 r3 r4 r5; r2 r3 r4 r5; r4; r0; r5; r0; -"},
		// gotol takes its target from the constant and has no fall-through.
		{"long-jump", asm.Instructions{
			gotol, asm.Mov.Reg(asm.R0, asm.R1), asm.Mov.Reg(asm.R0, asm.R2), asm.Return(),
		}, "r2; r1 r2; r2; r0; -"},
		// A helper reads its arguments and writes R0-R5; a helper with no
		// known prototype and a kernel function read R1-R5.
		{"helper-calls", asm.Instructions{
			asm.FnKtimeGetNs.Call(), asm.FnMapLookupElem.Call(), asm.BuiltinFunc(9999).Call(),
			{OpCode: call, Constant: -1}, kfunc, asm.FnMapUpdateElem.Call(),
			asm.Add.Reg(asm.R0, asm.R6), asm.Return(),
		}, "r6; r1 r2 r6; r1 r2 r3 r4 r5 r6; r1 r2 r3 r4 r5 r6; r1 r2 r3 r4 r5 r6; r1 r2 r3 r4 r6; r0 r6; r0; -"},
		// A subprogram call reads what its callee does, of R1-R5.
		{"subprogram-call", asm.Instructions{
			asm.Call.Label("sub"), asm.Return(),
			asm.Mov.Reg(asm.R0, asm.R2).WithSymbol("sub"), asm.Add.Reg(asm.R0, asm.R6), asm.Return(),
		}, "r2; r0; r2 r6; r0 r6; r0; -"},
		// The backward branch at 3 makes R0-R3 live at 1 only on a second sweep.
		{"loop", asm.Instructions{
			asm.Mov.Imm(asm.R0, 0), asm.Add.Reg(asm.R0, asm.R1), asm.Mov.Reg(asm.R1, asm.R2),
			to(asm.JNE.Imm(asm.R3, 0, ""), -3), asm.Return(),
		}, "r1 r2 r3; r0 r1 r2 r3; r0 r2 r3; r0 r1 r2 r3; r0; -"},
		// A register past R10 stands for all of them, read or written.
		{"invalid-source-register", asm.Instructions{asm.Mov.Reg(asm.R1, asm.Register(11)), asm.Return()}, "r0 r1 r2 r3 r4 r5 r6 r7 r8 r9 r10; r0; -"},
		{"invalid-destination-register", asm.Instructions{asm.Mov.Imm(asm.Register(11), 0), asm.Return()}, "-; r0; -"},

		{"jump-past-the-end", asm.Instructions{to(asm.Ja.Label(""), 5), asm.Return()}, "rejection edge_slot: edge at 0 targets non-instruction slot 6"},
		{"jump-into-a-wide-instruction", asm.Instructions{
			to(asm.Ja.Label(""), 1), asm.LoadImm(asm.R1, 0, asm.DWord), asm.Return(),
		}, "rejection edge_slot: edge at 0 targets non-instruction slot 2"},
		{"jump-already-resolved", asm.Instructions{to(asm.Ja.Label("end"), 0), asm.Return().WithSymbol("end")}, "rejection edge_resolved: already resolved symbolic edge at 0"},
		{"jump-ambiguous", asm.Instructions{asm.Ja.Label("end"), asm.Return().WithSymbol("end"), asm.Return().WithSymbol("end")}, `rejection symbol_ambiguous: ambiguous symbol "end"`},
		{"call-unresolved", asm.Instructions{asm.Call.Label("missing"), asm.Return()}, `rejection symbol_unresolved: unresolved symbol "missing"`},
		// Jumps are resolved first, in order; calls during the sweeps, from the end.
		{"first-unresolved-jump", asm.Instructions{asm.JEq.Imm(asm.R1, 0, "a"), asm.Ja.Label("b"), asm.Return()}, `rejection symbol_unresolved: unresolved symbol "a"`},
		{"last-unresolved-call", asm.Instructions{asm.Call.Label("a"), asm.Call.Label("b"), asm.Return()}, `rejection symbol_unresolved: unresolved symbol "b"`},
		{"jump-before-call", asm.Instructions{asm.Call.Label("a"), asm.Ja.Label("b"), asm.Return()}, `rejection symbol_unresolved: unresolved symbol "b"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pcs, idx := slots(tc.in)
			live, err := liveness(tc.in, pcs, idx)
			var got string
			var rejection *Rejection
			switch {
			case errors.As(err, &rejection):
				got = "rejection " + string(rejection.Kind) + ": " + err.Error()
			case err != nil:
				got = "error: " + err.Error()
			default:
				names := make([]string, len(live))
				for i, mask := range live {
					names[i] = liveNames(mask)
				}
				got = strings.Join(names, "; ")
			}
			if err != nil && live != nil {
				t.Errorf("liveness returned %v with its error", live)
			}
			if got != tc.want {
				t.Errorf("got  %s\nwant %s", got, tc.want)
			}
		})
	}
}
