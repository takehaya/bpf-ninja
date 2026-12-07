package injectcheck

// Characterization of Check on the shapes the other fixtures of this package
// lack: a callback context, a passed context (taken in a free register, and
// saved), and a wrapped lookup. The pairs in testdata/characterization are
// accepted outputs of pkg/inject, which this package cannot import. Each
// mutation below is refused with exactly the recorded kind and reason, so the
// table also pins the order in which Check finds an error.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/cilium/ebpf/asm"
)

func characterizationPair(t *testing.T, name string) Pair {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "characterization", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var p Pair
	if err := json.Unmarshal(data, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// dropTransformed removes transformed instruction at and keeps the
// certificate and the targets aligned. It suits an instruction outside every
// hook and wrapper that no raw-offset edge crosses.
func dropTransformed(p *Pair, at int) {
	p.Transformed = slices.Delete(p.Transformed, at, at+1)
	for i, j := range p.Certificate.Original {
		if j > at {
			p.Certificate.Original[i]--
		}
	}
	for _, spans := range [][]Span{p.Certificate.Hooks, p.Certificate.Wrappers} {
		for i := range spans {
			if spans[i].Start > at {
				spans[i].Start--
				spans[i].End--
			}
		}
	}
	for i := range p.Premises.Targets {
		if p.Premises.Targets[i].Hook > at {
			p.Premises.Targets[i].Hook--
		}
	}
}

func characterize(p Pair) string {
	counts, err := Check(asm.Instructions(p.Original), asm.Instructions(p.Transformed), p.Certificate, p.Premises)
	var input *InputError
	var rejection *Rejection
	switch {
	case err == nil:
		return fmt.Sprintf("accepted: %+v", counts)
	case errors.As(err, &input):
		return fmt.Sprintf("input error %s: %v", input.Kind, err)
	case errors.As(err, &rejection):
		return fmt.Sprintf("rejection %s: %v", rejection.Kind, err)
	}
	return fmt.Sprintf("error: %v", err)
}

func TestCharacterization(t *testing.T) {
	passOf := func(p *Pair) []PassFrame { return p.Premises.Targets[0].Ctx.Pass }
	for _, tc := range []struct {
		name, pair string
		mutate     func(p *Pair)
		want       string
	}{
		{"callback", "callback", func(*Pair) {}, "accepted: {Instructions:20 Sites:1 Hooks:1}"},
		{"pass", "pass", func(*Pair) {}, "accepted: {Instructions:14 Sites:1 Hooks:1}"},
		{"pass-saved", "pass-saved", func(*Pair) {}, "accepted: {Instructions:18 Sites:1 Hooks:1}"},
		{"wrapper", "wrapper", func(*Pair) {}, "accepted: {Instructions:13 Sites:1 Hooks:1}"},

		// Trusted floors.
		{"frame-floor-above-frame", "pass", func(p *Pair) {
			p.Premises.Frames = []FrameFloor{{0, -8}, {4, 8}}
		}, "input error input.stack_floor: frames[1].lowest_offset must be in [-512,0], got 8"},
		{"frame-starts-not-increasing", "pass", func(p *Pair) {
			p.Premises.Frames = []FrameFloor{{0, -8}, {0, -8}}
		}, "input error input.stack_floor: frames must have increasing starts within the original program"},
		{"frame-start-outside-original", "pass", func(p *Pair) {
			p.Premises.Frames = []FrameFloor{{0, -8}, {14, -8}}
		}, "input error input.stack_floor: frames must have increasing starts within the original program"},
		{"frames-not-from-zero", "pass", func(p *Pair) {
			p.Premises.Frames = []FrameFloor{{4, -8}}
		}, "input error input.stack_floor: frames must start at original instruction 0"},

		// Hook and wrapper ranges.
		{"hook-range", "pass", func(p *Pair) { p.Certificate.Hooks[0].End = 99 }, "input error hook_range: invalid hook range {Start:23 End:99}"},
		{"hook-overlaps-original", "pass", func(p *Pair) { p.Certificate.Hooks[0].Start = 22 }, "input error hook_overlap: overlapping hook at 22"},
		{"hook-twice", "pass", func(p *Pair) {
			p.Certificate.Hooks = append(p.Certificate.Hooks, p.Certificate.Hooks[0])
		}, "input error hook_overlap: overlapping hook at 23"},
		{"wrapper-range", "wrapper", func(p *Pair) { p.Certificate.Wrappers[0].End = 99 }, "input error hook_range: invalid wrapper range {Start:12 End:99}"},
		{"wrapper-overlaps-hook", "wrapper", func(p *Pair) { p.Certificate.Wrappers[0].Start = 11 }, "input error hook_overlap: overlapping wrapper at 11"},

		// A wrapped lookup: out 30 loads the context into R4, out 31 calls the
		// wrapper at out 12..23.
		{"wrapper-not-called", "wrapper", func(p *Pair) { p.Transformed[31] = asm.FnMapLookupElem.Call() }, "rejection wrapper_call: a wrapper is not called by any site"},
		{"wrapper-without-prelude", "wrapper", func(p *Pair) { dropTransformed(p, 30) }, "rejection wrapper_prelude: site 10 loads no context for its wrapper"},
		{"wrapper-not-in-certificate", "wrapper", func(p *Pair) { p.Certificate.Wrappers = nil }, "rejection original_reference: original 10 reference changed"},
		{"wrapper-prelude-other-register", "wrapper", func(p *Pair) { p.Transformed[30] = asm.Mov.Reg(asm.R4, asm.R7) }, "rejection wrapper_prelude: site 10: not the planned context load into R4"},
		{"wrapper-prelude-unplanned-source", "wrapper", func(p *Pair) { p.Premises.Targets[0].Ctx = &CtxSource{Reg: 7} }, "rejection wrapper_prelude: site 10: not the planned context load into R4"},
		{"wrapper-body-argument", "wrapper", func(p *Pair) { p.Transformed[19] = asm.Mov.Reg(asm.R3, asm.R6) }, "rejection wrapper_shape: site 10 wrapper: not the planned lookup wrapper body"},
		{"wrapper-without-arguments", "wrapper", func(p *Pair) {
			p.Premises.Targets[0].Args, p.Premises.Targets[0].SitePC = nil, 0
		}, "input error input.target: site 10 wrapper: wrapped site 10 target has no planned arguments"},
		{"wrapper-site-edge", "wrapper", func(p *Pair) { p.Transformed[31].Constant = 0 }, "rejection edge_resolved: transformed call: already resolved symbolic edge at 31"},
		// Its wrapper: out 14 is the lookup, out 16 the guard, and out 21 the
		// hook call of the hit arm.
		{"wrapper-per-cpu-lookup", "wrapper", func(p *Pair) {
			p.Original[10], p.Transformed[14] = asm.FnMapLookupPercpuElem.Call(), asm.FnMapLookupPercpuElem.Call()
		}, "accepted: {Instructions:13 Sites:1 Hooks:1}"},
		{"wrapper-other-helper", "wrapper", func(p *Pair) {
			p.Original[10], p.Transformed[14] = asm.FnMapDeleteElem.Call(), asm.FnMapDeleteElem.Call()
		}, "rejection wrapper_shape: site 10 wrapper: only a lookup helper can move into a wrapper"},
		{"wrapper-no-planned-arm", "wrapper", func(p *Pair) { p.Premises.Targets[0].When = TargetError }, "rejection call_target: site 10 wrapper: wrapped site 10 has no planned hook"},
		{"wrapper-other-arm", "wrapper", func(p *Pair) { p.Premises.Targets[0].When = TargetMiss }, "rejection wrapper_shape: site 10 wrapper: not the planned lookup wrapper body"},
		{"wrapper-calls-no-hook", "wrapper", func(p *Pair) { p.Transformed[21] = asm.Call.Label("sub") }, "rejection call_target: site 10 wrapper: inserted call targets non-hook 24"},
		{"wrapper-calls-a-helper", "wrapper", func(p *Pair) { p.Transformed[21] = asm.FnKtimeGetNs.Call() }, "rejection wrapper_shape: site 10 wrapper: not the planned lookup wrapper body"},

		// A callback context: `r3 = r10 - 8; bpf_loop(1, cb, r3, 0)` in the
		// entry, and the load and store at out 11 and 12 that start cb.
		{"callback-other-argument", "callback", func(p *Pair) { p.Premises.Targets[0].Ctx.Arg = -16 }, "rejection ctx_provenance: the callback at 10 gets r2 = fp-8, not the premise's r2 = fp-16"},
		{"callback-other-parameter", "callback", func(p *Pair) { p.Premises.Targets[0].Ctx.Param = 4 }, "rejection ctx_provenance: the callback at 10 gets r2 = fp-8, not the premise's r4 = fp-8"},
		{"callback-argument-below-floor", "callback", func(p *Pair) {
			p.Original[5].Constant, p.Transformed[6].Constant, p.Premises.Targets[0].Ctx.Arg = -16, -16, -16
		}, "rejection ctx_provenance: the callback at 10 gets fp-16, below the entry floor -8"},
		{"callback-also-called", "callback", func(p *Pair) {
			p.Original[2], p.Transformed[3] = asm.Call.Label("cb"), asm.Call.Label("cb")
		}, "rejection ctx_provenance: the callback at 10 is also called directly"},
		{"callback-argument-not-a-frame-pointer", "callback", func(p *Pair) {
			p.Original[4], p.Transformed[5] = asm.Mov.Reg(asm.R3, asm.R1), asm.Mov.Reg(asm.R3, asm.R1)
		}, "rejection ctx_provenance: the callback at 10: the callback context is not R10 plus a constant"},
		{"callback-branch-into-arguments", "callback", func(p *Pair) {
			// Original 2 and its copy both jump four slots on, to `r4 = 0`.
			jump := asm.JEq.Imm(asm.R1, 0, "")
			jump.Offset = 4
			p.Original[2], p.Transformed[3] = jump, jump
		}, "rejection ctx_provenance: a branch lands at 6, between the callback context at 4 and the helper call at 7"},
		{"callback-premise-outside-a-callback", "pass", func(p *Pair) {
			p.Premises.Targets[0].Ctx = &CtxSource{Param: 2, Arg: -8}
		}, "rejection ctx_provenance: site 12 is not in a function used as a callback"},
		{"callback-prologue-load", "callback", func(p *Pair) { p.Transformed[11].Offset = 0 }, "rejection ctx_provenance: callback at 10 does not start with the context load its premise names"},
		{"callback-prologue-store", "callback", func(p *Pair) { p.Transformed[12].Offset = -24 }, "rejection ctx_provenance: callback at 10 does not start with the context load its premise names"},
		{"callback-reference-past-prologue", "callback", func(p *Pair) {
			p.Transformed[13] = p.Transformed[13].WithSymbol("cb")
			p.Transformed[11] = p.Transformed[11].WithSymbol("")
		}, "rejection edge_target: edge 3 targets 13; expected 11 (original 10)"},
		{"callback-frame-inside", "callback", func(p *Pair) {
			p.Premises.Frames = []FrameFloor{{0, -8}, {12, -8}}
		}, "rejection ctx_provenance: a frame floor starts at 12, inside the entry or a callback"},
		{"callback-frame-at-start", "callback", func(p *Pair) {
			p.Premises.Frames = []FrameFloor{{0, -8}, {10, -8}}
		}, "accepted: {Instructions:20 Sites:1 Hooks:1}"},
		{"callback-entry-never-spilled", "callback", func(p *Pair) { dropTransformed(p, 0) }, "rejection ctx_provenance: callback at 10 reads an entry context slot that is never spilled"},
		{"callback-no-source", "callback", func(p *Pair) { p.Premises.Targets[0].Ctx = nil }, "rejection edge_target: edge 3 targets 11; expected 13 (original 10)"},

		// A passed context: out 3 loads it into R5 before the call to sub,
		// whose first instruction, out 6, stores R5.
		{"pass-store-other-register", "pass", func(p *Pair) { p.Transformed[6].Src = asm.R4 }, "rejection ctx_provenance: the function at 4 does not start by storing r5 in its context slot"},
		{"pass-load-other-register", "pass", func(p *Pair) { p.Transformed[3].Dst = asm.R4 }, "rejection ctx_provenance: the call at 2 to the function at 4 does not load the context into r5 first"},
		{"pass-premise-other-register", "pass", func(p *Pair) { passOf(p)[0].Reg = 4 }, "rejection ctx_provenance: the function at 4 does not start by storing r4 in its context slot"},
		{"pass-premise-not-a-function", "pass", func(p *Pair) { passOf(p)[0].Start = 5 }, "rejection ctx_provenance: the function at 5 the context is passed to is never called directly"},
		{"pass-premise-misses-site", "pass", func(p *Pair) { passOf(p)[0].Start = 13 }, "rejection ctx_provenance: site 12 is not reachable from the function at 13 its context premise names"},
		{"pass-premise-on-a-callback", "callback", func(p *Pair) {
			p.Premises.Targets[0].Ctx = &CtxSource{Pass: []PassFrame{{Start: 10, Reg: 5}}}
		}, "rejection ctx_provenance: the function at 10 the context is passed to is used as a callback"},
		{"pass-frame-inside", "pass", func(p *Pair) {
			p.Premises.Frames = []FrameFloor{{0, -8}, {5, -8}}
		}, "rejection ctx_provenance: a frame floor starts at 5, inside a function the context is passed through"},
		{"pass-frame-at-start", "pass", func(p *Pair) {
			p.Premises.Frames = []FrameFloor{{0, -8}, {4, -8}}
		}, "accepted: {Instructions:14 Sites:1 Hooks:1}"},
		{"pass-entry-never-spilled", "pass", func(p *Pair) { dropTransformed(p, 0) }, "rejection ctx_provenance: the call at 2 loads an entry context slot that is never spilled"},
		{"pass-branch-past-load", "pass-saved", func(p *Pair) { p.Transformed[13].Offset = 2 }, "rejection edge_target: edge 4 targets 16; expected 15 (original 6)"},
		{"pass-register-read-first", "pass-saved", func(p *Pair) { passOf(p)[1].Saved = false }, "rejection ctx_provenance: the function at 3 reads r1 before writing it, so it cannot take the context there"},
		{"pass-caller-without-premise", "pass-saved", func(p *Pair) {
			p.Premises.Targets[0].Ctx.Pass = passOf(p)[:1]
		}, "rejection ctx_provenance: the call at 6 to the function at 8 is in a function with no passed context"},
		{"pass-premises-disagree", "pass-saved", func(p *Pair) { passOf(p)[1] = PassFrame{Start: 8, Reg: 4} }, "input error input.target: inconsistent passed-context premises for the function at 8"},
		{"pass-saved-store-other-register", "pass-saved", func(p *Pair) { p.Transformed[11].Src = asm.R2 }, "rejection ctx_provenance: the function at 3 does not start by storing r1 in its context slot"},

		// Target plans, without a context source so that the reason has no pointer.
		{"target-arguments-not-an-abi", "pass", func(p *Pair) {
			p.Premises.Targets[0].Ctx, p.Premises.Targets[0].Args = nil, []ArgRole{ArgCtx, ArgValue}
		}, "input error input.target: invalid hook arguments in site target {Site:12 When:any Hook:23 Ctx:<nil> Args:[ctx value] SitePC:77 ArgReg:0}"},
		{"target-site-pc-without-site", "pass", func(p *Pair) {
			p.Premises.Targets[0].Ctx, p.Premises.Targets[0].Args = nil, nil
		}, "input error input.target: site PC without a site argument in site target {Site:12 When:any Hook:23 Ctx:<nil> Args:[] SitePC:77 ArgReg:0}"},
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

func characterizeError(err error) string {
	var input *InputError
	var rejection *Rejection
	switch {
	case err == nil:
		return "accepted"
	case errors.As(err, &input):
		return fmt.Sprintf("input error %s: %v", input.Kind, err)
	case errors.As(err, &rejection):
		return fmt.Sprintf("rejection %s: %v", rejection.Kind, err)
	}
	return fmt.Sprintf("error: %v", err)
}

// Characterization of checkBefore, called directly, in a frame with floor
// -16: context at -24, key at -32, result at -40, map at -48 and value at
// -56. Every prelude it accepts is listed, by helper, with and without the
// map spill and a context source. Check validates a context source before a
// prelude is checked, and builds no empty prelude, so those cases take a
// direct call.
func TestCharacterizationPrelude(t *testing.T) {
	store := func(off int16, r asm.Register) asm.Instruction { return asm.StoreMem(asm.RFP, off, r, asm.DWord) }
	key, keepMap := store(-32, asm.R2), store(-48, asm.R1)
	lookup, update, push, tail := asm.FnMapLookupElem.Call(), asm.FnMapUpdateElem.Call(), asm.FnMapPushElem.Call(), asm.FnTailCall.Call()
	other := asm.FnProbeRead.Call()
	reg, slot := &CtxSource{Reg: 7}, &CtxSource{Slot: -16}
	fromSlot := asm.Instructions{asm.LoadMem(asm.R0, asm.RFP, -16, asm.DWord), store(-24, asm.R0)}
	for _, tc := range []struct {
		name   string
		helper asm.Instruction
		is     asm.Instructions
		floor  int
		ctx    *CtxSource
		call   *targetBinding
		want   string
	}{
		{"lookup", lookup, asm.Instructions{key}, -16, nil, nil, "accepted"},
		{"lookup-map", lookup, asm.Instructions{key, keepMap}, -16, nil, nil, "accepted"},
		{"lookup-map-first", lookup, asm.Instructions{keepMap, key}, -16, nil, nil, "rejection prelude_shape: not a helper observation spill sequence"},
		{"lookup-key-from-r3", lookup, asm.Instructions{store(-32, asm.R3)}, -16, nil, nil, "rejection prelude_shape: not a helper observation spill sequence"},
		{"lookup-nothing", lookup, nil, -16, nil, nil, "rejection prelude_shape: not a helper observation spill sequence"},
		{"lookup-context-register", lookup, asm.Instructions{key, store(-24, asm.R7)}, -16, reg, nil, "accepted"},
		{"lookup-map-context-register", lookup, asm.Instructions{key, keepMap, store(-24, asm.R7)}, -16, reg, nil, "accepted"},
		{"lookup-context-slot", lookup, append(asm.Instructions{key}, fromSlot...), -16, slot, nil, "accepted"},
		{"lookup-map-context-slot", lookup, append(asm.Instructions{key, keepMap}, fromSlot...), -16, slot, nil, "accepted"},
		{"lookup-context-first", lookup, asm.Instructions{store(-24, asm.R7), key}, -16, reg, nil, "rejection ctx_provenance: callee context initialization does not match its premise"},
		{"lookup-context-missing", lookup, asm.Instructions{key}, -16, reg, nil, "rejection ctx_provenance: callee context initialization does not match its premise"},
		{"lookup-context-other-register", lookup, asm.Instructions{key, store(-24, asm.R8)}, -16, reg, nil, "rejection ctx_provenance: callee context initialization does not match its premise"},
		{"lookup-context-unplanned", lookup, asm.Instructions{key, store(-24, asm.R7)}, -16, nil, nil, "rejection prelude_shape: not a helper observation spill sequence"},
		// A context source outside the two a prelude copies has no prelude.
		{"context-caller-saved-register", lookup, asm.Instructions{key, store(-24, asm.R5)}, -16, &CtxSource{Reg: 5}, nil, "rejection ctx_provenance: callee context initialization does not match its premise"},
		{"context-register-and-slot", lookup, asm.Instructions{key, store(-24, asm.R7)}, -16, &CtxSource{Reg: 7, Slot: -16}, nil, "rejection ctx_provenance: callee context initialization does not match its premise"},
		{"context-slot-below-floor", lookup, asm.Instructions{key, asm.LoadMem(asm.R0, asm.RFP, -24, asm.DWord), store(-24, asm.R0)}, -16, &CtxSource{Slot: -24}, nil, "rejection ctx_provenance: callee context initialization does not match its premise"},
		{"context-slot-unaligned", lookup, asm.Instructions{key, asm.LoadMem(asm.R0, asm.RFP, -12, asm.DWord), store(-24, asm.R0)}, -16, &CtxSource{Slot: -12}, nil, "rejection ctx_provenance: callee context initialization does not match its premise"},
		{"context-slot-zero", lookup, asm.Instructions{key, asm.LoadMem(asm.R0, asm.RFP, 0, asm.DWord), store(-24, asm.R0)}, -16, &CtxSource{}, nil, "rejection ctx_provenance: callee context initialization does not match its premise"},

		{"update", update, asm.Instructions{key, store(-40, asm.R4), store(-48, asm.R3)}, -16, nil, nil, "accepted"},
		{"update-map", update, asm.Instructions{key, store(-40, asm.R4), store(-56, asm.R3), keepMap}, -16, nil, nil, "accepted"},
		{"update-map-value-in-map-slot", update, asm.Instructions{key, store(-40, asm.R4), store(-48, asm.R3), keepMap}, -16, nil, nil, "rejection prelude_shape: not a helper observation spill sequence"},
		{"update-context-slot", update, append(asm.Instructions{key, store(-40, asm.R4), store(-48, asm.R3)}, fromSlot...), -16, slot, nil, "accepted"},
		{"update-without-flags", update, asm.Instructions{key, store(-48, asm.R3)}, -16, nil, nil, "rejection prelude_shape: not a helper observation spill sequence"},
		{"push", push, asm.Instructions{key, store(-40, asm.R3)}, -16, nil, nil, "accepted"},
		{"push-map", push, asm.Instructions{key, store(-40, asm.R3), keepMap}, -16, nil, nil, "accepted"},
		{"push-context-register", push, asm.Instructions{key, store(-40, asm.R3), store(-24, asm.R7)}, -16, reg, nil, "accepted"},
		{"push-as-lookup", push, asm.Instructions{key}, -16, nil, nil, "rejection prelude_shape: not a helper observation spill sequence"},

		// A tail call keeps its index, R3, and its map, R2; its context
		// comes from R1 or not at all, whatever the premise names.
		{"tail", tail, asm.Instructions{store(-32, asm.R3)}, -16, nil, nil, "accepted"},
		{"tail-context", tail, asm.Instructions{store(-32, asm.R3), store(-24, asm.R1)}, -16, nil, nil, "accepted"},
		{"tail-map", tail, asm.Instructions{store(-32, asm.R3), store(-48, asm.R2)}, -16, nil, nil, "accepted"},
		{"tail-map-context", tail, asm.Instructions{store(-32, asm.R3), store(-48, asm.R2), store(-24, asm.R1)}, -16, nil, nil, "accepted"},
		{"tail-key-from-r2", tail, asm.Instructions{key}, -16, nil, nil, "rejection prelude_shape: not a helper observation spill sequence"},
		{"tail-context-with-premise", tail, asm.Instructions{store(-32, asm.R3), store(-24, asm.R1)}, -16, reg, nil, "accepted"},
		{"tail-context-from-premise", tail, asm.Instructions{store(-32, asm.R3), store(-24, asm.R7)}, -16, reg, nil, "rejection ctx_provenance: callee context initialization does not match its premise"},

		// A call target: the argument register to the key slot, if any, and
		// the context initialization; none of a map helper's spills.
		{"call-nothing", other, asm.Instructions{}, -16, nil, &targetBinding{call: true}, "accepted"},
		{"call-argument", other, asm.Instructions{store(-32, asm.R3)}, -16, nil, &targetBinding{call: true, argReg: 3}, "accepted"},
		{"call-other-argument", other, asm.Instructions{key}, -16, nil, &targetBinding{call: true, argReg: 3}, "rejection prelude_shape: not a helper observation spill sequence"},
		{"call-unplanned-argument", other, asm.Instructions{key}, -16, nil, &targetBinding{call: true}, "rejection prelude_shape: not a helper observation spill sequence"},
		{"call-context", other, asm.Instructions{store(-24, asm.R7)}, -16, reg, &targetBinding{call: true}, "accepted"},
		{"call-argument-context", other, append(asm.Instructions{key}, fromSlot...), -16, slot, &targetBinding{call: true, argReg: 2}, "accepted"},
		{"call-context-first", other, asm.Instructions{store(-24, asm.R7), key}, -16, reg, &targetBinding{call: true, argReg: 2}, "rejection ctx_provenance: callee context initialization does not match its premise"},
		{"call-context-invalid", other, asm.Instructions{store(-24, asm.R5)}, -16, &CtxSource{Reg: 5}, &targetBinding{call: true}, "rejection ctx_provenance: callee context initialization does not match its premise"},
		{"call-map-helper-spills", lookup, asm.Instructions{key, keepMap}, -16, nil, &targetBinding{call: true, argReg: 2}, "rejection prelude_shape: not a helper observation spill sequence"},

		// Floor -496 puts the key slot at the stack bottom, -512.
		{"key-at-stack-bottom", lookup, asm.Instructions{store(-512, asm.R2)}, -496, nil, nil, "accepted"},
		{"map-below-stack-bottom", lookup, asm.Instructions{store(-512, asm.R2), store(-528, asm.R1)}, -496, nil, nil, "rejection spill_bounds: stack spill outside frame"},
		{"key-below-stack-bottom", lookup, asm.Instructions{store(-520, asm.R2)}, -504, nil, nil, "rejection spill_bounds: stack spill outside frame"},
		{"other-shape-below-stack-bottom", lookup, asm.Instructions{store(-520, asm.R3)}, -504, nil, nil, "rejection prelude_shape: not a helper observation spill sequence"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := characterizeError(checkBefore(tc.helper, tc.is, tc.floor, -16, tc.ctx, tc.call)); got != tc.want {
				t.Errorf("got  %s\nwant %s", got, tc.want)
			}
		})
	}
}

// Characterization of checkWrapper, called directly, for the bodies the
// wrapper fixture lacks: both arms, in either order, the miss arm alone, and
// a hit arm behind `if r0 != 0`. The wrapper is out 0 up to the two hooks
// that end out, hit and miss, each `r0 = 0; exit`.
func TestCharacterizationWrapper(t *testing.T) {
	const site = 3
	typed, typedMiss := []ArgRole{ArgCtx, ArgSite, ArgKey, ArgValue}, []ArgRole{ArgCtx, ArgSite, ArgKey}
	generic := []ArgRole{ArgCtx, ArgSite, ArgKey, ArgValue, ArgMap}
	onHit := asm.Instructions{
		asm.Mov.Reg(asm.R1, asm.R6), asm.Mov.Imm32(asm.R2, 11), asm.Mov.Reg(asm.R3, asm.R7), asm.Mov.Reg(asm.R4, asm.R0), asm.Call.Label("hit"),
	}
	onMiss := asm.Instructions{asm.Mov.Reg(asm.R1, asm.R6), asm.Mov.Imm32(asm.R2, 11), asm.Mov.Reg(asm.R3, asm.R7), asm.Call.Label("miss")}
	onAny := func(hook string) asm.Instructions {
		return asm.Instructions{
			asm.Mov.Reg(asm.R1, asm.R6), asm.Mov.Imm32(asm.R2, 11), asm.Mov.Reg(asm.R3, asm.R7), asm.Mov.Reg(asm.R4, asm.R0), asm.Mov.Reg(asm.R5, asm.R9), asm.Call.Label(hook),
		}
	}
	calling := func(arm asm.Instructions, hook string) asm.Instructions {
		arm = slices.Clone(arm)
		arm[len(arm)-1] = asm.Call.Label(hook)
		return arm
	}
	guard := func(ins asm.Instruction, off int) asm.Instruction {
		ins.Offset = int16(off)
		return ins
	}
	ifMiss, ifHit, skip := asm.JEq.Imm(asm.R0, 0, ""), asm.JNE.Imm(asm.R0, 0, ""), asm.Ja.Label("")
	head := asm.Instructions{asm.Mov.Reg(asm.R6, asm.R4), asm.Mov.Reg(asm.R7, asm.R2), asm.FnMapLookupElem.Call(), asm.Mov.Reg(asm.R8, asm.R0)}
	headMap := asm.Instructions{asm.Mov.Reg(asm.R6, asm.R4), asm.Mov.Reg(asm.R7, asm.R2), asm.Mov.Reg(asm.R9, asm.R1), asm.FnMapLookupElem.Call(), asm.Mov.Reg(asm.R8, asm.R0)}
	tail := asm.Instructions{asm.Mov.Reg(asm.R0, asm.R8), asm.Return()}
	// The bodies of a wrapper: the guard, and the arms in the order they run.
	hitThenMiss := func(hit, miss asm.Instructions) asm.Instructions {
		return slices.Concat(asm.Instructions{guard(ifMiss, len(hit)+1)}, hit, asm.Instructions{guard(skip, len(miss))}, miss)
	}
	missThenHit := func(hit, miss asm.Instructions) asm.Instructions {
		return slices.Concat(asm.Instructions{guard(ifHit, len(miss)+1)}, miss, asm.Instructions{guard(skip, len(hit))}, hit)
	}
	hitOnly := slices.Concat(asm.Instructions{guard(ifMiss, len(onHit))}, onHit)
	hitOnlyInverted := slices.Concat(asm.Instructions{guard(ifHit, 1), guard(skip, len(onHit))}, onHit)
	missOnly := slices.Concat(asm.Instructions{guard(ifHit, len(onMiss))}, onMiss)
	missOnlyInverted := slices.Concat(asm.Instructions{guard(ifMiss, 1), guard(skip, len(onMiss))}, onMiss)
	both := map[TargetWhen][]ArgRole{TargetHit: typed, TargetMiss: typedMiss}
	for _, tc := range []struct {
		name   string
		helper asm.Instruction
		plan   map[TargetWhen][]ArgRole // the hook of hit is "hit", of miss "miss", of any "hit"
		is     asm.Instructions
		want   string
	}{
		{"hit", head[2], map[TargetWhen][]ArgRole{TargetHit: typed}, slices.Concat(head, hitOnly, tail), "accepted hit"},
		{"hit-inverted", head[2], map[TargetWhen][]ArgRole{TargetHit: typed}, slices.Concat(head, hitOnlyInverted, tail), "accepted hit"},
		{"miss", head[2], map[TargetWhen][]ArgRole{TargetMiss: typedMiss}, slices.Concat(head, missOnly, tail), "accepted miss"},
		{"miss-inverted", head[2], map[TargetWhen][]ArgRole{TargetMiss: typedMiss}, slices.Concat(head, missOnlyInverted, tail), "rejection wrapper_shape: not the planned lookup wrapper body"},
		{"hit-then-miss", head[2], both, slices.Concat(head, hitThenMiss(onHit, onMiss), tail), "accepted hit miss"},
		{"miss-then-hit", head[2], both, slices.Concat(head, missThenHit(onHit, onMiss), tail), "accepted hit miss"},
		{"any-hit-first", head[2], map[TargetWhen][]ArgRole{TargetAny: generic}, slices.Concat(headMap, hitThenMiss(onAny("hit"), onAny("hit")), tail), "accepted any"},
		{"any-miss-first", head[2], map[TargetWhen][]ArgRole{TargetAny: generic}, slices.Concat(headMap, missThenHit(onAny("hit"), onAny("hit")), tail), "accepted any"},
		{"any-and-miss", head[2], map[TargetWhen][]ArgRole{TargetAny: generic, TargetMiss: typedMiss}, slices.Concat(headMap, hitThenMiss(onAny("hit"), onMiss), tail), "accepted any miss"},
		{"any-without-map-copy", head[2], map[TargetWhen][]ArgRole{TargetAny: generic}, slices.Concat(head, hitThenMiss(onAny("hit"), onAny("hit")), tail), "rejection wrapper_shape: not the planned lookup wrapper body"},
		{"map-copy-unplanned", head[2], both, slices.Concat(headMap, hitThenMiss(onHit, onMiss), tail), "rejection wrapper_shape: not the planned lookup wrapper body"},
		{"only-hit-planned", head[2], map[TargetWhen][]ArgRole{TargetHit: typed}, slices.Concat(head, hitThenMiss(onHit, onMiss), tail), "rejection wrapper_shape: not the planned lookup wrapper body"},
		{"only-hit-called", head[2], both, slices.Concat(head, hitOnly, tail), "rejection wrapper_shape: not the planned lookup wrapper body"},
		// Each call must be to the hook of the arm it is on.
		{"hit-then-miss-hooks-swapped", head[2], both, slices.Concat(head, hitThenMiss(calling(onHit, "miss"), calling(onMiss, "hit")), tail), "rejection call_target: site 3 hit call targets hook 19; expected 17"},
		{"miss-then-hit-hooks-swapped", head[2], both, slices.Concat(head, missThenHit(calling(onHit, "miss"), calling(onMiss, "hit")), tail), "rejection call_target: site 3 miss call targets hook 17; expected 19"},
		{"hit-then-miss-second-hook", head[2], both, slices.Concat(head, hitThenMiss(onHit, calling(onMiss, "hit")), tail), "rejection call_target: site 3 miss call targets hook 17; expected 19 hit"},
		{"hit-calls-miss-hook", head[2], map[TargetWhen][]ArgRole{TargetHit: typed}, slices.Concat(head, slices.Concat(asm.Instructions{guard(ifMiss, len(onHit))}, calling(onHit, "miss")), tail), "rejection call_target: site 3 hit call targets hook 14; expected 12"},
		{"miss-calls-hit-hook", head[2], map[TargetWhen][]ArgRole{TargetMiss: typedMiss}, slices.Concat(head, slices.Concat(asm.Instructions{guard(ifHit, len(onMiss))}, calling(onMiss, "hit")), tail), "rejection call_target: site 3 miss call targets hook 11; expected 13"},
		{"call-not-a-hook", head[2], map[TargetWhen][]ArgRole{TargetHit: typed}, slices.Concat(head, slices.Concat(asm.Instructions{guard(ifMiss, len(onHit))}, calling(onHit, "tail")), tail), "rejection call_target: inserted call targets non-hook 15"},
		{"call-unresolved", head[2], map[TargetWhen][]ArgRole{TargetHit: typed}, slices.Concat(head, slices.Concat(asm.Instructions{guard(ifMiss, len(onHit))}, calling(onHit, "nowhere")), tail), `rejection symbol_unresolved: unresolved symbol "nowhere"`},
		// What is checked before the body, in this order.
		{"not-a-lookup", asm.FnMapDeleteElem.Call(), map[TargetWhen][]ArgRole{}, slices.Concat(head, hitOnly, tail), "rejection wrapper_shape: only a lookup helper can move into a wrapper"},
		{"kernel-function", asm.Instruction{OpCode: head[2].OpCode, Src: asm.PseudoKfuncCall, Constant: 1}, map[TargetWhen][]ArgRole{}, slices.Concat(head, hitOnly, tail), "rejection wrapper_shape: only a lookup helper can move into a wrapper"},
		{"no-planned-arm", head[2], map[TargetWhen][]ArgRole{TargetError: typed}, slices.Concat(head, hitOnly, tail), "rejection call_target: wrapped site 3 has no planned hook"},
		{"hit-without-arguments", head[2], map[TargetWhen][]ArgRole{TargetHit: nil, TargetMiss: typedMiss}, slices.Concat(head, hitThenMiss(onHit, onMiss), tail), "input error input.target: wrapped site 3 target has no planned arguments"},
		{"miss-without-arguments", head[2], map[TargetWhen][]ArgRole{TargetHit: typed, TargetMiss: nil}, slices.Concat(head, hitThenMiss(onHit, onMiss), tail), "input error input.target: wrapped site 3 target has no planned arguments"},
		// The rest of the wrapper.
		{"per-cpu", asm.FnMapLookupPercpuElem.Call(), map[TargetWhen][]ArgRole{TargetHit: typed},
			slices.Concat(asm.Instructions{head[0], head[1], asm.FnMapLookupPercpuElem.Call(), head[3]}, hitOnly, tail), "accepted hit"},
		{"other-helper-inside", asm.FnMapLookupPercpuElem.Call(), map[TargetWhen][]ArgRole{TargetHit: typed}, slices.Concat(head, hitOnly, tail), "rejection wrapper_shape: not the planned lookup wrapper body"},
		{"site-immediate", head[2], map[TargetWhen][]ArgRole{TargetHit: typed},
			slices.Concat(head, asm.Instructions{guard(ifMiss, len(onHit)), onHit[0], asm.Mov.Imm32(asm.R2, 12)}, onHit[2:], tail), "rejection wrapper_shape: not the planned lookup wrapper body"},
		{"result-not-returned", head[2], map[TargetWhen][]ArgRole{TargetHit: typed}, slices.Concat(head, hitOnly, asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}), "rejection wrapper_shape: not the planned lookup wrapper body"},
		{"instruction-after-exit", head[2], map[TargetWhen][]ArgRole{TargetHit: typed}, slices.Concat(head, hitOnly, tail, asm.Instructions{asm.Return()}), "rejection wrapper_shape: not the planned lookup wrapper body"},
		{"empty", head[2], map[TargetWhen][]ArgRole{TargetHit: typed}, nil, "rejection wrapper_shape: not the planned lookup wrapper body"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := Span{0, len(tc.is)}
			out := slices.Concat(tc.is, asm.Instructions{
				asm.Mov.Imm(asm.R0, 0).WithSymbol("hit"), asm.Return(),
				asm.Mov.Imm(asm.R0, 0).WithSymbol("miss"), asm.Return().WithSymbol("tail"),
			})
			hooks := map[int]bool{w.End: true, w.End + 2: true}
			targets := targetBindings{}
			for when, args := range tc.plan {
				hook := w.End
				if when == TargetMiss {
					hook += 2
				}
				targets[targetKey{site, when}] = &targetBinding{hook: hook, args: args, sitePC: 11}
			}
			pcs, idx := slots(out)
			got := characterizeError(checkWrapper(site, tc.helper, out, pcs, idx, w, hooks, targets))
			// The targets a call was checked against, as hookCall marks them.
			for _, key := range targets.sorted() {
				if targets[key].used {
					got += fmt.Sprintf(" %s", key.when)
				}
			}
			if got != tc.want {
				t.Errorf("got  %s\nwant %s", got, tc.want)
			}
		})
	}
}
