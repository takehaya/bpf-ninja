package program

import (
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/hook"
	"github.com/takehaya/bpf-ninja/internal/record"
)

// These tests cover the parts of attachTarget that need no kernel object.
// The attach itself runs only in the privileged tests.

func TestTargetSite(t *testing.T) {
	plan := &attachPlan{snapFD: 9}
	tf := filter.TargetFilters{Args: []filter.ArgFilter{{ParamName: "site", ParamIndex: 1, ParamSize: 4, Op: filter.OpEqual, Value: 7}}}
	filterRec := &record.Layout{Mode: record.ModeFilter, Fields: []record.Field{{Name: "site", ParamIndex: 1, Size: 4}}}
	entryRec := &record.Layout{Mode: record.ModeEntry}

	got := plan.targetSite(3, 12, tf, filterRec)
	if got.slot != 3 || got.rec != filterRec || !reflect.DeepEqual(got.filters, tf) {
		t.Errorf("site = %+v", got)
	}
	// Only a record in filter mode snapshots its fields, under snapKey.
	if got.snap == nil || *got.snap != (fieldSnap{fd: 9, key: 12, layout: filterRec}) {
		t.Errorf("filter-mode snapshot = %+v", got.snap)
	}
	for name, rec := range map[string]*record.Layout{"no record": nil, "entry mode": entryRec} {
		if got := plan.targetSite(3, 12, tf, rec); got.snap != nil || got.rec != rec || got.slot != 3 {
			t.Errorf("%s: site = %+v", name, got)
		}
	}
}

func TestGeneratedCtxUncheckedNote(t *testing.T) {
	availability := attach.FuncAvailability{Reason: attach.FuncPresent, BTFFuncPresent: true, FuncTypeID: 4}
	got := generatedCtxUncheckedNote(attach.Target{ProgID: 42, FuncName: "ninja_sessions", Availability: availability, Generated: true})
	want := attach.TargetDiagnostic{
		ProgID: 42, FuncName: "ninja_sessions", Availability: availability,
		Reason: attach.TargetStaticCtxUnchecked,
		Detail: "generated hook; the context argument is the saved program context, which rests on the stack floor",
	}
	if got != want {
		t.Errorf("note = %+v, want %+v", got, want)
	}
}

// hookText is what h's packet prologue and its identity read build, or
// their errors: the two parts a static form replaces.
func hookText(h *hook.Hook) string {
	prologue, prologueErr := h.PacketPrologue()
	identity, identityErr := h.Identity(asm.R3)
	return fmt.Sprintf("prologue:\n%v%v\nidentity:\n%v%v", prologue, prologueErr, identity, identityErr)
}

// outerVlanTagText is the error of h's outer VLAN tag loader, which names
// the static function in the forms that refuse the flag; "none" without one.
func outerVlanTagText(h *hook.Hook) string {
	if h.OuterVlanTag == nil {
		return "none"
	}
	_, err := h.OuterVlanTag()
	return fmt.Sprint(err)
}

// TestStaticProbeReadHook checks which static form each hook kind takes:
// XDP and netfilter have their own, every other kind the tc one.
func TestStaticProbeReadHook(t *testing.T) {
	forms := map[hook.Kind]func(h *hook.Hook, isFexit bool) *hook.Hook{
		hook.KindXDP:       func(h *hook.Hook, isFexit bool) *hook.Hook { return staticXDPHook(h, isFexit) },
		hook.KindTC:        func(h *hook.Hook, _ bool) *hook.Hook { return staticTCHook(h, "static_fn") },
		hook.KindCgroupSKB:    func(h *hook.Hook, _ bool) *hook.Hook { return staticTCHook(h, "static_fn") },
		hook.KindNetfilter:    func(h *hook.Hook, isFexit bool) *hook.Hook { return staticNFHook(h, "static_fn", isFexit) },
		hook.KindSocketFilter: func(h *hook.Hook, _ bool) *hook.Hook { return staticTCHook(h, "static_fn") },
		hook.KindSockOps:      func(h *hook.Hook, _ bool) *hook.Hook { return staticSockOpsHook(h) },
	}
	for kind, form := range forms {
		h, ok := hook.ByName(kind)
		if !ok {
			t.Fatalf("no %s hook", kind)
		}
		for _, isFexit := range []bool{false, true} {
			got, want := staticProbeReadHook(h, "static_fn", isFexit), form(h, isFexit)
			if got == h {
				t.Fatalf("%s: the hook itself, not a static form", kind)
			}
			if got.Kind != kind || hookText(got) != hookText(want) {
				t.Errorf("%s fexit=%v:\n%s\nwant\n%s", kind, isFexit, hookText(got), hookText(want))
			}
			if hookText(got) == hookText(h) {
				t.Errorf("%s fexit=%v: the static form reads the context as the hook does", kind, isFexit)
			}
			// The function name reaches the forms that report it.
			if outerVlanTagText(got) != outerVlanTagText(want) {
				t.Errorf("%s: outer VLAN tag %s, want %s", kind, outerVlanTagText(got), outerVlanTagText(want))
			}
		}
	}
	// The entry and exit forms of XDP and netfilter differ, so the stage
	// reaches the form.
	for _, kind := range []hook.Kind{hook.KindXDP, hook.KindNetfilter} {
		h, _ := hook.ByName(kind)
		if hookText(staticProbeReadHook(h, "f", false)) == hookText(staticProbeReadHook(h, "f", true)) {
			t.Errorf("%s: the entry and exit forms are the same", kind)
		}
	}
}

// TestObserverInsns checks which builder each shape of capture takes and
// that every map and value of the plan and the site reaches it: the FDs are
// all different, so a builder given another one builds other instructions.
func TestObserverInsns(t *testing.T) {
	h, _ := hook.ByName(hook.KindXDP)
	static := staticXDPHook(h, true)
	entryOut, err := compileFilter("eth/ipv4/tcp", true, false, ebpf.XDP)
	if err != nil {
		t.Fatal(err)
	}
	exitOut, err := compileFilter("eth/ipv4/udp", true, true, ebpf.XDP)
	if err != nil {
		t.Fatal(err)
	}
	entry := compiledStage{out: entryOut, pktRefs: referencedSets(entryOut.Extractions)}
	exit := compiledStage{out: exitOut, pktRefs: referencedSets(exitOut.Extractions)}
	layout := &record.Layout{Mode: record.ModeFilter, Fields: []record.Field{{Name: "site", ParamIndex: 1, Size: 4}}}
	tf := filter.TargetFilters{Args: []filter.ArgFilter{{ParamName: "site", ParamIndex: 1, ParamSize: 4, Op: filter.OpEqual, Value: 7}}}
	const (
		eventsFD, scratchFD, statsFD, holdFD, holdStopFD, snapFD, gateFD = 11, 12, 13, 14, 15, 16, 17
		entryCapLen, returnOffset                                        = 128, 48
	)
	base := attachPlan{
		hook: h, emit: EmitEntry, entryCapLen: entryCapLen,
		eventsFD: eventsFD, holdFD: holdFD, holdStopFD: holdStopFD, statsFD: statsFD, scratchFD: scratchFD, gateFD: gateFD, snapFD: snapFD,
	}
	text := func(insns asm.Instructions, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprint(insns)
	}

	gated := base
	gated.gated, gated.stages, gated.comp = true, []Stage{{}, {IsFexit: true}}, []compiledStage{entry, exit}
	site := gated.targetSite(0, 0, tf, nil)
	if got, want := text(gated.observerInsns(0, site, h, 0, false)),
		text(buildGatedEntryInsns(h, entryOut, tf, holdFD, holdStopFD, statsFD, scratchFD, nil, entry.pktRefs, EmitEntry, entryCapLen, gateFD)); got != want {
		t.Errorf("gated entry:\n%s\nwant\n%s", got, want)
	}
	if got, want := text(gated.observerInsns(1, site, h, returnOffset, false)),
		text(buildGatedExitInsns(h, exitOut, tf, eventsFD, holdFD, statsFD, scratchFD, nil, exit.pktRefs, EmitEntry, entryCapLen, returnOffset, gateFD, false)); got != want {
		t.Errorf("gated exit:\n%s\nwant\n%s", got, want)
	}
	// A static function's exit: its own hook, the return value by helper and
	// the deferred prologue.
	if got, want := text(gated.observerInsns(1, site, static, fexitReturnViaHelper, true)),
		text(buildGatedExitInsns(static, exitOut, tf, eventsFD, holdFD, statsFD, scratchFD, nil, exit.pktRefs, EmitEntry, entryCapLen, fexitReturnViaHelper, gateFD, true)); got != want {
		t.Errorf("gated static exit:\n%s\nwant\n%s", got, want)
	}

	// A recording capture builds the record program for every site, with the
	// site's own layout, id and snapshot.
	recording := base
	recording.recording, recording.stages, recording.comp = true, []Stage{{IsFexit: true}}, []compiledStage{exit}
	site = recording.targetSite(4, 6, tf, layout)
	if got, want := text(recording.observerInsns(0, site, h, returnOffset, false)),
		text(buildRecordingInsns(h, exitOut, tf, eventsFD, scratchFD, statsFD, true, returnOffset, nil, exit.pktRefs, gateFD, layout, 5, &fieldSnap{fd: snapFD, key: 6, layout: layout})); got != want {
		t.Errorf("recording:\n%s\nwant\n%s", got, want)
	}
	site = recording.targetSite(1, 1, tf, nil)
	if got, want := text(recording.observerInsns(0, site, h, returnOffset, false)),
		text(buildRecordingInsns(h, exitOut, tf, eventsFD, scratchFD, statsFD, true, returnOffset, nil, exit.pktRefs, gateFD, nil, 2, nil)); got != want {
		t.Errorf("recording without a layout:\n%s\nwant\n%s", got, want)
	}

	for _, st := range []struct {
		stage Stage
		comp  compiledStage
		ret   int16
	}{{Stage{}, entry, 0}, {Stage{IsFexit: true}, exit, returnOffset}} {
		plain := base
		plain.stages, plain.comp = []Stage{st.stage}, []compiledStage{st.comp}
		site = plain.targetSite(2, 2, tf, nil)
		if got, want := text(plain.observerInsns(0, site, h, st.ret, false)),
			text(buildTracingInsnsForHook(h, st.comp.out, tf, eventsFD, scratchFD, statsFD, st.stage.IsFexit, st.ret, nil, st.comp.pktRefs, gateFD)); got != want {
			t.Errorf("plain fexit=%v:\n%s\nwant\n%s", st.stage.IsFexit, got, want)
		}
	}
}

// An entry stage has no return value and a target without a function name is
// not a static function: neither answer opens the target's BTF, which a Probe
// without an extension guard could not do.
func TestTargetChecksWithoutBTF(t *testing.T) {
	p := &Probe{}
	for _, probeRead := range []bool{false, true} {
		if off, err := p.stageReturnOffset(Stage{}, attach.Target{FuncName: "fn"}, probeRead); off != 0 || err != nil {
			t.Errorf("entry stage, probeRead=%v: offset %d, %v", probeRead, off, err)
		}
	}
	for _, kind := range []hook.Kind{hook.KindXDP, hook.KindTC, hook.KindCgroupSKB, hook.KindNetfilter} {
		h, _ := hook.ByName(kind)
		if static, err := p.staticTarget(h, attach.Target{ProgID: 7}); static || err != nil {
			t.Errorf("%s target without a function: static=%v, %v", kind, static, err)
		}
	}
}

// settleTarget records the owner of the programs a successful call attached
// and of no earlier one; after an error it leaves the earlier ones alone.
func TestSettleTarget(t *testing.T) {
	before, first, second := new(ebpf.Program), new(ebpf.Program), new(ebpf.Program)
	p := &Probe{progs: []*ebpf.Program{before, first, second}}
	p.settleTarget(attach.Target{ProgID: 42}, 1, 0, nil)
	if len(p.owner) != 2 || p.owner[first] != 42 || p.owner[second] != 42 {
		t.Errorf("owner = %v", p.owner)
	}
	if len(p.progs) != 3 {
		t.Errorf("progs = %d, want 3", len(p.progs))
	}
	// A failed call that attached nothing closes nothing and records nothing.
	p = &Probe{progs: []*ebpf.Program{before}}
	p.settleTarget(attach.Target{ProgID: 42}, 1, 0, errors.New("refused"))
	if len(p.progs) != 1 || p.progs[0] != before || len(p.links) != 0 || p.owner != nil {
		t.Errorf("after an error: progs=%d links=%d owner=%v", len(p.progs), len(p.links), p.owner)
	}
}
