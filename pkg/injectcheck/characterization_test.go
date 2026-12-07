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
