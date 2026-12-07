package injectcheck

// Check and the pair decoder report the same error for the same input on
// every run. Each input below carries two errors that one loop over a map
// finds; the loop takes its keys in ascending order, so the error is that of
// the lowest site, function start or field name, whatever the map's order.

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/cilium/ebpf/asm"
)

// untransformed is a pair whose transformed stream is the original followed
// by one hook, `r0 = 0; exit`, that nothing calls. Check refuses it at the
// latest when it finds the targets unused, which is after every phase a test
// here aims at.
func untransformed(in asm.Instructions, premises Premises) Pair {
	hook := len(in)
	out := append(append(asm.Instructions{}, in...), asm.Mov.Imm(asm.R0, 0).WithSymbol("hook"), asm.Return())
	original := make([]int, len(in))
	for i := range original {
		original[i] = i
	}
	for i := range premises.Targets {
		premises.Targets[i].Hook = hook
	}
	return Pair{
		Format: FormatVersion, Original: Instructions(in), Transformed: Instructions(out),
		Certificate: Certificate{Original: original, Hooks: []Span{{hook, hook + 2}}},
		Premises:    premises,
	}
}

func functionPointer(dst asm.Register, name string) asm.Instruction {
	ins := asm.LoadImm(dst, -1, asm.DWord).WithReference(name)
	ins.Src = asm.PseudoFunc
	return ins
}

// loopCall is the six instructions of bpf_loop(1, name, fp-8, 0).
func loopCall(name string) asm.Instructions {
	return asm.Instructions{
		asm.Mov.Imm(asm.R1, 1), functionPointer(asm.R2, name),
		asm.Mov.Reg(asm.R3, asm.RFP), asm.Add.Imm(asm.R3, -8), asm.Mov.Imm(asm.R4, 0), asm.FnLoop.Call(),
	}
}

// twoCallbacks is an entry that hands fp-8 to two callbacks, cbA at 14 and
// cbB at 16, through bpf_loop.
func twoCallbacks() asm.Instructions {
	in := append(loopCall("cbA"), loopCall("cbB")...) // 0..5 and 6..11
	return append(in,
		asm.Mov.Imm(asm.R0, 0), asm.Return(), // 12, 13
		asm.Mov.Imm(asm.R0, 0).WithSymbol("cbA"), asm.Return(), // 14, 15
		asm.Mov.Imm(asm.R0, 0).WithSymbol("cbB"), asm.Return(), // 16, 17
	)
}

// deadSlot is entry, which ends in an exit, followed by the function sub,
// which jumps over its second instruction: a frame floor may start there, in
// no function's body, and give the two sites after it another floor than
// their function's start. With n the length of entry, sub starts at n, the
// floor at n+1, and the sites are n+2 and n+3.
func deadSlot(entry ...asm.Instruction) asm.Instructions {
	jump := asm.Ja.Label("")
	jump.Offset = 1
	return append(entry,
		jump.WithSymbol("sub"), asm.Mov.Imm(asm.R0, 0),
		asm.Mov.Imm(asm.R0, 0), asm.Mov.Imm(asm.R0, 0), asm.Return(),
	)
}

func TestFirstErrorIsDeterministic(t *testing.T) {
	callback := &CtxSource{Param: 2, Arg: -8}
	passed := &CtxSource{Pass: []PassFrame{{Start: 2, Reg: 5}}}
	call := []ArgRole{ArgCtx, ArgSite, ArgRet}
	// The targets are listed against the order of the report, which must not
	// be the order of the input either.
	for _, tc := range []struct {
		name string
		pair Pair
		want string
	}{
		{"call targets", untransformed(twoCallbacks(), Premises{Targets: []SiteTarget{
			{Site: 8, When: TargetAny, Args: call}, {Site: 2, When: TargetAny, Args: call}}}),
			"input error input.target: call target at 2 is not a call of a helper outside the map helpers or of a kernel function"},
		{"entry sites with a context source", untransformed(twoCallbacks(), Premises{LowestOffset: -8, Targets: []SiteTarget{
			{Site: 10, When: TargetAny, Ctx: &CtxSource{Reg: 6}}, {Site: 4, When: TargetAny, Ctx: &CtxSource{Reg: 6}},
			{Site: 14, When: TargetAny, Ctx: callback}}}),
			"rejection ctx_provenance: entry site 4 names a context source, which would rewrite the slot callbacks read"},
		{"callback arguments below the entry floor", untransformed(twoCallbacks(), Premises{Targets: []SiteTarget{
			{Site: 16, When: TargetAny, Ctx: callback}, {Site: 14, When: TargetAny, Ctx: callback}}}),
			"rejection ctx_provenance: the callback at 14 gets fp-8, below the entry floor 0"},
		{"callback sites on another floor", untransformed(deadSlot(append(loopCall("sub"), asm.Mov.Imm(asm.R0, 0), asm.Return())...), Premises{LowestOffset: -8,
			Frames: []FrameFloor{{0, -8}, {9, -16}}, Targets: []SiteTarget{
				{Site: 11, When: TargetAny, Ctx: callback}, {Site: 10, When: TargetAny, Ctx: callback}}}),
			"rejection ctx_provenance: callback site 10 has floor -16, but the callback at 8 stores the context below floor -8"},
		{"passed-context sites on another floor", untransformed(deadSlot(asm.Call.Label("sub"), asm.Return()), Premises{LowestOffset: -8,
			Frames: []FrameFloor{{0, -8}, {3, -16}}, Targets: []SiteTarget{
				{Site: 5, When: TargetAny, Ctx: passed}, {Site: 4, When: TargetAny, Ctx: passed}}}),
			"rejection ctx_provenance: site 4 has floor -16, but its function at 2 stores the context below floor -8"},
		{"callback prologues", untransformed(twoCallbacks(), Premises{LowestOffset: -8, Targets: []SiteTarget{
			{Site: 16, When: TargetAny, Ctx: callback}, {Site: 14, When: TargetAny, Ctx: callback}}}),
			"rejection ctx_provenance: callback at 14 reads an entry context slot that is never spilled"},
		{"unused targets", untransformed(twoCallbacks(), Premises{Targets: []SiteTarget{
			{Site: 9, When: TargetAny}, {Site: 3, When: TargetAny}}}),
			"rejection call_target: planned site target is not called: site=3 when=any hook=18"},
		{"unused targets of one site", untransformed(twoCallbacks(), Premises{Targets: []SiteTarget{
			{Site: 3, When: TargetMiss}, {Site: 3, When: TargetHit}}}),
			"rejection call_target: planned site target is not called: site=3 when=hit hook=18"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seen := map[string]int{}
			for range 200 {
				seen[characterize(tc.pair)]++
			}
			if len(seen) != 1 || seen[tc.want] == 0 {
				t.Errorf("got %v\nwant only %q", seen, tc.want)
			}
		})
	}
}

// Two fields the format does not have: the decoder names the first by name.
func TestUnknownFieldIsDeterministic(t *testing.T) {
	data, err := json.Marshal(untransformed(twoCallbacks(), Premises{}))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, data, want string }{
		{"top level", `{"zeta":1,"alpha":2,` + string(data[1:]), `input.json: unknown field "alpha"`},
		{"nested", `{"request":0,"premises":{"zeta":1,"lowest_offset":0,"targets":[]},"certificate":{"alpha":2,"original":[0]},"format":7,"original":[],"transformed":[]}`,
			`input.json: certificate: unknown field "alpha"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seen := map[string]int{}
			for range 200 {
				var p Pair
				err := json.Unmarshal([]byte(tc.data), &p)
				var input *InputError
				if !errors.As(err, &input) {
					t.Fatalf("got %v, want an input error", err)
				}
				seen[fmt.Sprintf("%s: %v", input.Kind, err)]++
			}
			if len(seen) != 1 || seen[tc.want] == 0 {
				t.Errorf("got %v\nwant only %q", seen, tc.want)
			}
		})
	}
}
