// Package program dynamically builds and attaches a single fentry or fexit tracing program.
// Filters are compiled with kunai, or with cbpfc in enable_libpcap builds.
package program

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/capture"
	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/hook"
	"github.com/takehaya/bpf-ninja/internal/record"
	"github.com/takehaya/bpf-ninja/internal/setmap"
	"github.com/takehaya/bpf-ninja/pkg/kunai"
	"github.com/takehaya/bpf-ninja/pkg/kunai/ast"
	"github.com/takehaya/bpf-ninja/pkg/kunai/codegen"
)

// ErrCBPFUnavailable explains how to enable legacy filter compilation.
var ErrCBPFUnavailable = errors.New("--cbpf is unavailable in this build; use the default DSL or rebuild with CGO_ENABLED=1 go build -tags enable_libpcap ./cmd/bpf-ninja (requires libpcap development files)")

// Probe は fentry/fexit のトレーシングポイント群。単一ターゲットなら
// progs/links は1要素、multi-attach (複数の (prog, func) ペア) では
// 各ペアに1本ずつ載り、全プローブが同じ sharded ringbuf に emit する。
type Probe struct {
	// CounterLinks identifies inject-run's links for follower admission only.
	CounterLinks func(uint32) map[uint32]bool
	// EventsMap and InnerMaps are the sharded rings of a capture. A --stat
	// probe has no rings; it puts the map-in-map Barrier updates here.
	EventsMap *ebpf.Map
	InnerMaps []*ebpf.Map // non-nil only in per-CPU sharded mode
	// StatsMap contains per-CPU export outcome counters (see ExportStats).
	StatsMap   *ebpf.Map
	closedTags *ebpf.Map
	// Gated captures only: the per-CPU hold slots and the flag that stops
	// fentry from writing holds before the links are detached.
	holdMap, holdStop *ebpf.Map
	IsFexit           bool
	Warnings          []string // resolver / codegen non-fatal notices; the CLI prints them with WriteWarnings
	TargetDiagnostics []attach.TargetDiagnostic
	// AttachedTargetIndices indexes targets accepted by every requested stage.
	AttachedTargetIndices []int

	// --arg-echo diagnostic mode: non-nil EchoRing means this probe emits
	// the target function's integer args (EchoParams, in order) to a
	// dedicated ringbuf instead of capturing packets.
	EchoRing   *ebpf.Map
	EchoParams []attach.FuncParamInfo

	statReadMu sync.Mutex // protect map lifetime during readings, independent of follower admission
	detachOnce sync.Once
	detachErr  error
	quiesced   atomic.Bool
	closeOnce  sync.Once
	closeErr   error

	extensionGuard *attach.ExtensionGuard
	maps           []*ebpf.Map

	// mu guards the fields below: AttachFollower changes the observers of a
	// running probe while another goroutine may stop it.
	mu       sync.Mutex
	progs    []*ebpf.Program // one per attached (target prog, func) pair
	links    []link.Link     // parallel to progs
	detached bool            // Quiesce closed the links; nothing attaches after it
	// plan is kept so a later target gets observers built like the initial
	// ones (see follow.go). owner maps each observer to its target program
	// ID; snapFree hands followers their own snapshot keys.
	plan          *attachPlan
	owner         map[*ebpf.Program]uint32
	followerSnap  map[*ebpf.Program]int
	snapFree      []int
	followerNhoff map[*ebpf.Program]int
	nhoffFree     []int
}

type targetAttachResults struct {
	attached    []int
	diagnostics []attach.TargetDiagnostic
	errs        []error
}

func (r *targetAttachResults) didAttach(target int) { r.attached = append(r.attached, target) }

func (r *targetAttachResults) refused(t attach.Target, reason string, err error) {
	r.diagnostics = append(r.diagnostics, attach.TargetDiagnostic{
		ProgID: t.ProgID, FuncName: t.FuncName, Availability: t.Availability,
		Reason: reason, Detail: err.Error(), Skipped: true,
	})
	r.errs = append(r.errs, fmt.Errorf("program (id=%d) function %q: %w", t.ProgID, t.FuncName, err))
}

func (r targetAttachResults) err() error {
	if len(r.attached) > 0 {
		return nil
	}
	return fmt.Errorf("no target attached: %w", errors.Join(r.errs...))
}

func closeTargetResources[T interface{ Close() error }](resources []T, start int) []T {
	for i := len(resources) - 1; i >= start; i-- {
		_ = resources[i].Close()
	}
	return resources[:start]
}

// Program returns the first underlying tracing program. Exposed so that
// benchmarks (E2 / B2) can call Program.Test() to measure the per-
// packet runtime cost of the filter via BPF_PROG_TEST_RUN. Not
// intended for general callers — production code should manipulate
// the probe through Close() / EventsMap.
func (p *Probe) Program() *ebpf.Program {
	if len(p.progs) == 0 {
		return nil
	}
	return p.progs[0]
}

// AttachCount reports how many (target prog, func) pairs this probe is
// attached to.
func (p *Probe) AttachCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.links)
}

// Quiesce detaches all producers and waits for preexisting non-sleepable BPF
// invocations before readers take their final watermark. Maps stay open.
func (p *Probe) Quiesce() error {
	p.detachOnce.Do(func() {
		var errs []error
		// Detaching a link rewrites the trampoline, and an invocation still
		// running the old image skips its fexit, so a gated capture first
		// stops writing holds and waits for the invocations that did, while
		// both probes are still in place.
		if p.holdStop != nil {
			if err := p.holdStop.Update(uint32(0), uint32(1), ebpf.UpdateAny); err != nil {
				errs = append(errs, fmt.Errorf("stopping gated holds: %w", err))
			} else {
				errs = append(errs, p.Barrier())
			}
		}
		p.mu.Lock()
		for i := len(p.links) - 1; i >= 0; i-- {
			errs = append(errs, p.links[i].Close())
		}
		p.links = nil
		p.detached = true
		p.mu.Unlock()
		errs = append(errs, p.Barrier())
		p.quiesced.Store(true)
		p.detachErr = errors.Join(errs...)
	})
	return p.detachErr
}

// Detach stops producers while retaining maps for reader drain.
func (p *Probe) Detach() error { return p.Quiesce() }

// Barrier uses the map-in-map update syscall's RCU grace period. Linux's
// maybe_wait_bpf_programs waits for running BPF invocations before returning.
// Replacing slot zero with the same map preserves its contents and all routes.
// Our tracing and XDP programs are non-sleepable (never BPF_F_SLEEPABLE).
func (p *Probe) Barrier() error {
	if p.EventsMap == nil || len(p.InnerMaps) == 0 {
		return nil
	}
	if err := p.EventsMap.Update(uint32(0), p.InnerMaps[0], ebpf.UpdateAny); err != nil {
		return fmt.Errorf("waiting for BPF producers: %w", err)
	}
	return nil
}

func (p *Probe) Close() error {
	p.closeOnce.Do(func() {
		p.statReadMu.Lock()
		defer p.statReadMu.Unlock()
		errs := []error{p.Quiesce()}
		p.mu.Lock()
		for _, pr := range p.progs {
			errs = append(errs, pr.Close())
		}
		if p.plan != nil && p.plan.stat != nil && p.plan.stat.keyState != nil {
			errs = append(errs, p.plan.stat.closeKeyState())
		}
		p.mu.Unlock()
		for _, m := range p.maps {
			errs = append(errs, m.Close())
		}
		if p.plan != nil && p.plan.stat != nil {
			p.plan.stat.keepBudget(0, 0)
		}
		p.closeErr = errors.Join(errs...)
	})
	return p.closeErr
}

// Stage is one capture point on the same set of targets — the entry
// (fentry) or the exit (fexit) of each target function — with its own
// filter expression. The entry expression is evaluated against the
// packet as the program received it; the exit expression against the
// packet as the program left it (after adjust_head, encap, decap, …)
// plus the verdict (`where action == …`).
type Stage struct {
	StatBudget   *StatBudget // shared by all counters of one inject-run
	InjectedStat bool        // allow stat del to stop additions before detaching
	IsFexit      bool
	RawReturn    bool // explicit --func capture: keep raw return bits instead of collapsing non-zero actions
	Expr         string
	Stats        []StatSpec // one table per --stat
	StatSites    [][]uint32 // known site PCs per target for by arg:site
}

// LoadMultiExit observes the exit of each target with a shared filter.
func LoadMultiExit(targets []attach.Target, expr string, filters []filter.TargetFilters, useDSL bool, sets []*setmap.Set) (*Probe, error) {
	return LoadMultiPoint(targets, []Stage{{Expr: expr, IsFexit: true}}, filters, useDSL, sets, EmitBoth)
}

// LoadMultiPoint attaches the given stages of every target into one
// shared sharded ringbuf.
//
// One stage is the plain entry or exit capture. Two stages (entry and
// exit) are a gated capture: a packet is emitted only if it matched the
// entry filter as the program received it AND the exit filter as the
// program left it (plus the verdict). The entry image is kept in a
// per-CPU hold slot until the exit decides (see gated.go); emit selects
// whether the entry image, the exit image, or both are emitted. Both
// records carry the verdict and the same Packet.PacketID and land in
// the same per-CPU shard, entry first.
func LoadMultiPoint(targets []attach.Target, stages []Stage, filters []filter.TargetFilters, useDSL bool, sets []*setmap.Set, emit Emit) (*Probe, error) {
	return LoadMultiPointRecord(targets, stages, filters, useDSL, sets, emit, nil)
}

// LoadMultiPointRecord is LoadMultiPoint for a single-stage capture that
// records decision state. records has one layout per target (nil where the
// target records nothing); target i writes site_id i+1 into its metadata,
// so the reader can pick the layout. nil records is LoadMultiPoint.
func LoadMultiPointRecord(targets []attach.Target, stages []Stage, filters []filter.TargetFilters, useDSL bool, sets []*setmap.Set, emit Emit, records []*record.Layout) (*Probe, error) {
	return loadMultiPointRecord(targets, stages, filters, useDSL, sets, emit, records, false)
}

// LoadMultiPointRecordFollow reserves the snapshot keys needed by followers.
func LoadMultiPointRecordFollow(targets []attach.Target, stages []Stage, filters []filter.TargetFilters, useDSL bool, sets []*setmap.Set, emit Emit, records []*record.Layout) (*Probe, error) {
	return loadMultiPointRecord(targets, stages, filters, useDSL, sets, emit, records, true)
}

func loadMultiPointRecord(targets []attach.Target, stages []Stage, filters []filter.TargetFilters, useDSL bool, sets []*setmap.Set, emit Emit, records []*record.Layout, following bool) (*Probe, error) {
	stages, gated, err := checkCaptureShape(targets, stages, filters, records)
	if err != nil {
		return nil, err
	}
	progType := targets[0].EffectiveHookType()
	h, err := sharedTargetHook(targets, progType)
	if err != nil {
		return nil, err
	}
	if err := checkIdentHook(h); err != nil {
		return nil, err
	}
	comp, anyFexit, anyScratch, err := compileStages(stages, useDSL, progType, sets)
	if err != nil {
		return nil, err
	}

	label, _ := tracingLabel(anyFexit)
	if gated {
		label = "gated"
	}

	outerMap, innerMaps, err := createShardedRingbuf(label)
	if err != nil {
		return nil, err
	}

	probe := &Probe{
		EventsMap: outerMap, InnerMaps: innerMaps,
		IsFexit: anyFexit,
		maps:    append([]*ebpf.Map{outerMap}, innerMaps...),
	}
	for _, c := range comp {
		probe.Warnings = append(probe.Warnings, c.out.Warnings...)
	}

	if err := probe.initExportStats(); err != nil {
		_ = probe.Close()
		return nil, err
	}
	statsFD := probe.StatsMap.FD()

	// Gated capture: the per-CPU hold slot carrying the entry image
	// (header only when just the exit image is emitted).
	holdFD, holdStopFD := 0, 0
	entryCapLen := 0
	if gated {
		holdFD, holdStopFD, entryCapLen, err = probe.createGatedHold(comp[0].out.Capture.MaxCapLen, emit)
		if err != nil {
			_ = probe.Close()
			return nil, err
		}
	}

	// Filter scratch buffer: kunai/cBPF eval cannot read xdp_buff packet
	// memory as a scalar region, so runFilter copies a 256-byte prefix
	// into PTR_TO_MAP_VALUE first. Output staging is no longer needed
	// here — the bpf_ringbuf_reserve+submit path writes the metadata +
	// packet bytes directly into the reserved ring slot. Stages run
	// sequentially on a CPU, so one per-CPU scratch serves all of them.
	scratchFD := 0
	if anyScratch {
		scratchFD, err = probe.createScratch(label)
		if err != nil {
			_ = probe.Close()
			return nil, err
		}
	}

	snapFD, maxFields, err := probe.createRecordSnapshot(label, targets, records, following)
	if err != nil {
		_ = probe.Close()
		return nil, err
	}

	gateFD, err := probe.createSetGate(sets, filters)
	if err != nil {
		_ = probe.Close()
		return nil, err
	}

	nhoffFD := 0
	if h.Kind == hook.KindFlowDissector && anyFexit {
		nhoffFD, err = probe.createFlowDissectorNhoff(len(targets))
		if err != nil {
			_ = probe.Close()
			return nil, err
		}
	}

	// Instructions are built per target: the packet-filter part depends
	// only on progType and the shared maps, but arg-filter offsets are
	// resolved against each target func's own BTF param layout.
	probe.extensionGuard, err = attach.NewExtensionGuard()
	if err != nil {
		_ = probe.Close()
		return nil, err
	}
	plan := &attachPlan{
		hook: h, stages: stages, comp: comp, gated: gated, emit: emit, entryCapLen: entryCapLen,
		eventsFD: outerMap.FD(), holdFD: holdFD, holdStopFD: holdStopFD, statsFD: statsFD,
		scratchFD: scratchFD, gateFD: gateFD, snapFD: snapFD, nhoffFD: nhoffFD, recording: records != nil,
		slots: len(targets), maxFields: maxFields, records: records,
	}
	probe.plan = plan
	if len(stages[0].Stats) > 0 {
		if err := probe.createStatMaps(targets, filters, following, anyScratch); err != nil {
			_ = probe.Close()
			return nil, err
		}
	}
	if err := probe.attachTargets(plan, targets, filters, records); err != nil {
		_ = probe.Close()
		return nil, err
	}
	return probe, nil
}

// checkCaptureShape refuses a capture whose targets, stages, filters and
// record layouts do not fit together. It returns the stages to capture,
// entry before exit, and whether they form a gated capture.
func checkCaptureShape(targets []attach.Target, stages []Stage, filters []filter.TargetFilters, records []*record.Layout) ([]Stage, bool, error) {
	if records != nil && (len(records) != len(targets) || len(stages) != 1 || len(targets) > 255) {
		return nil, false, fmt.Errorf("a recording capture takes one stage and one layout per target (1..255 targets)")
	}
	if len(targets) == 0 {
		return nil, false, fmt.Errorf("no attach targets")
	}
	if len(stages) == 0 {
		return nil, false, fmt.Errorf("no capture stages")
	}
	gated := len(stages) > 1
	if gated {
		for _, s := range stages {
			if len(s.Stats) > 0 {
				return nil, false, errors.New("counters require a single stage")
			}
		}
		var err error
		if stages, err = gatedStages(targets, stages); err != nil {
			return nil, false, err
		}
	}
	if filters != nil && len(filters) != len(targets) {
		return nil, false, fmt.Errorf("filters length %d does not match %d targets", len(filters), len(targets))
	}
	return stages, gated, nil
}

// gatedStages checks the stages and the target of a gated (entry + exit)
// capture and returns the stages ordered entry, exit.
func gatedStages(targets []attach.Target, stages []Stage) ([]Stage, error) {
	if len(stages) != 2 || stages[0].IsFexit == stages[1].IsFexit {
		return nil, fmt.Errorf("a gated capture takes exactly one entry and one exit stage")
	}
	if stages[0].IsFexit { // entry first, so comp[0] is the entry stage
		stages = []Stage{stages[1], stages[0]}
	}
	if len(targets) != 1 {
		return nil, fmt.Errorf("a gated (entry + exit) capture takes exactly one target function; the per-CPU hold cannot follow nested or multi-stage targets")
	}
	return stages, nil
}

// sharedTargetHook returns the hook every target attaches through. progType
// is the first target's effective hook type.
func sharedTargetHook(targets []attach.Target, progType ebpf.ProgramType) (*hook.Hook, error) {
	h, ok := hook.ByProgramType(progType)
	if !ok {
		return nil, hook.UnsupportedTypeError(progType)
	}
	// Same-hook, not same-progType: SchedCLS and SchedACT targets share
	// the tc hook (identical prologue and capabilities) and may mix.
	for _, t := range targets[1:] {
		th, tok := hook.ByProgramType(t.EffectiveHookType())
		if !tok {
			return nil, hook.UnsupportedTypeError(t.EffectiveHookType())
		}
		if th != h {
			return nil, fmt.Errorf("mixed target hooks (%s and %s); attach one bpf-ninja per hook", h.Kind, th.Kind)
		}
	}
	return h, nil
}

// compileStages compiles each stage's filter and reports whether any stage
// is an exit stage (anyFexit) and whether any has a filter body (anyMain).
func compileStages(stages []Stage, useDSL bool, progType ebpf.ProgramType, sets []*setmap.Set) (comp []compiledStage, anyFexit, anyScratch bool, err error) {
	// One compile per stage: entry and exit see different packet
	// layouts and capabilities (the verdict only exists at exit).
	comp = make([]compiledStage, len(stages))
	gated := len(stages) > 1
	for i, st := range stages {
		// DSL `field in @set` extracts packet fields into a host key buffer;
		// build the slot resolver so kunai emits the extraction stores.
		var slots *pktSetSlots
		if len(sets) > 0 {
			slots = newPktSetSlots(sets)
		}
		lenSrc := pktLenTracingR8
		if gated && st.IsFexit {
			lenSrc = pktLenGatedExitHold
		}
		var values []*ast.ArithExpr
		for _, table := range st.Stats {
			for _, v := range table.Values {
				values = append(values, v.Expr)
			}
			if table.Field != nil {
				values = append(values, table.Field)
			}
		}
		out, err := compileFilterWithMode(st.Expr, useDSL, st.IsFexit, st.RawReturn, lenSrc, progType, slots, values...)
		if slots != nil && slots.allocErr() != nil {
			return nil, false, false, slots.allocErr() // clearer than the downstream codegen error
		}
		if err != nil {
			return nil, false, false, err
		}
		if err := finishCompile(&out, slots); err != nil {
			return nil, false, false, err
		}
		comp[i] = compiledStage{out: out, slots: slots, pktRefs: referencedSets(out.Extractions)}
		anyFexit = anyFexit || st.IsFexit
		anyScratch = anyScratch || (len(out.Main) > 0 && !out.Capture.NoPacketRead)
	}
	return comp, anyFexit, anyScratch, nil
}

// createGatedHold creates the per-CPU hold slots of a gated capture and the
// flag that stops fentry from writing them, and returns their FDs with the
// entry capture length the hold is sized for. entryMaxCapLen is the entry
// stage's compiled capture length.
func (p *Probe) createGatedHold(entryMaxCapLen int, emit Emit) (holdFD, holdStopFD, entryCapLen int, err error) {
	entryCapLen = entryMaxCapLen
	if entryCapLen <= 0 {
		entryCapLen = defaultCapLen
	}
	if err := validateCapLen(entryCapLen); err != nil {
		return 0, 0, 0, err
	}
	holdSize := int(holdBytes())
	if emit != EmitExit {
		holdSize += entryCapLen
	}
	holdMap, err := ebpf.NewMap(&ebpf.MapSpec{
		Name: "ninja_gated_hold", Type: ebpf.PerCPUArray,
		KeySize: 4, ValueSize: uint32(holdSize), MaxEntries: uint32(holdSlots),
	})
	if err != nil {
		return 0, 0, 0, fmt.Errorf("creating hold map: %w", err)
	}
	p.maps = append(p.maps, holdMap)
	p.holdMap = holdMap
	holdFD = holdMap.FD()
	stop, err := ebpf.NewMap(&ebpf.MapSpec{
		Name: "ninja_hold_stop", Type: ebpf.Array,
		KeySize: 4, ValueSize: 4, MaxEntries: 1,
	})
	if err != nil {
		return 0, 0, 0, fmt.Errorf("creating hold stop map: %w", err)
	}
	p.maps = append(p.maps, stop)
	p.holdStop = stop
	holdStopFD = stop.FD()
	return holdFD, holdStopFD, entryCapLen, nil
}

// createScratch creates the per-CPU filter scratch buffer and returns its FD.
func (p *Probe) createScratch(label string) (int, error) {
	scratchMap, err := ebpf.NewMap(&ebpf.MapSpec{
		Name: fmt.Sprintf("ninja_%s_sc", label), Type: ebpf.PerCPUArray,
		KeySize: 4, ValueSize: scratchBufSize, MaxEntries: 1,
	})
	if err != nil {
		return 0, fmt.Errorf("creating scratch map: %w", err)
	}
	p.maps = append(p.maps, scratchMap)
	return scratchMap.FD(), nil
}

// createRecordSnapshot creates the filter-record snapshot map when a target
// records in filter mode. It returns the map's FD, 0 without one, and the
// widest filter record (maxFields).
//
// Per-CPU snapshot of each filter-mode record field, written as the
// filter compares and read back when the block is filled, so the record
// is the value the condition tested rather than a re-read. Each target
// snapshots under its own key (attachTarget); a capture at a generated
// hook reserves keys for the programs it follows (AttachFollower).
func (p *Probe) createRecordSnapshot(label string, targets []attach.Target, records []*record.Layout, following bool) (snapFD, maxFields int, err error) {
	for i := range records {
		if records[i] != nil && records[i].Mode == record.ModeFilter {
			maxFields = max(maxFields, len(records[i].Fields))
		}
	}
	if maxFields <= 0 {
		return 0, maxFields, nil
	}
	spare := recordSnapshotEntries(targets, following) - len(targets)
	for k := len(targets) + spare - 1; k >= len(targets); k-- {
		p.snapFree = append(p.snapFree, k)
	}
	snapMap, err := ebpf.NewMap(&ebpf.MapSpec{
		Name: fmt.Sprintf("ninja_%s_rec", label), Type: ebpf.PerCPUArray,
		KeySize: 4, ValueSize: uint32(8 * maxFields), MaxEntries: uint32(len(targets) + spare),
	})
	if err != nil {
		return 0, 0, fmt.Errorf("creating record snapshot map: %w", err)
	}
	p.maps = append(p.maps, snapMap)
	return snapMap.FD(), maxFields, nil
}

// createSetGate initialises the tag barrier when the capture has sets, its
// own or in a target's arg filters, and returns the gate's FD, 0 without one.
func (p *Probe) createSetGate(sets []*setmap.Set, filters []filter.TargetFilters) (int, error) {
	hasSets := len(sets) > 0
	for _, tf := range filters {
		hasSets = hasSets || len(tf.Sets) > 0
	}
	if !hasSets {
		return 0, nil
	}
	return p.initTagBarrier()
}

// createFlowDissectorNhoff creates the per-CPU array that carries each target's
// validated entry L3 offset (nhoff) across fentry and fexit so fexit never
// reads flow_keys->nhoff after the target mutates it.
func (p *Probe) createFlowDissectorNhoff(initialTargets int) (int, error) {
	maxEntries := max(16, initialTargets+followerSnapKeys)
	for k := maxEntries - 1; k >= initialTargets; k-- {
		p.nhoffFree = append(p.nhoffFree, k)
	}
	nhoffMap, err := ebpf.NewMap(&ebpf.MapSpec{
		Name:       "ninja_fd_nhoff",
		Type:       ebpf.PerCPUArray,
		KeySize:    4,
		ValueSize:  16,
		MaxEntries: uint32(maxEntries),
	})
	if err != nil {
		return 0, fmt.Errorf("creating flow-dissector nhoff map: %w", err)
	}
	p.maps = append(p.maps, nhoffMap)
	return nhoffMap.FD(), nil
}

// attachTargets attaches the plan's observers to every target, in order, and
// records which targets attached and which were refused. It fails when a
// target fails the whole load or when no target attached.
func (p *Probe) attachTargets(plan *attachPlan, targets []attach.Target, filters []filter.TargetFilters, records []*record.Layout) error {
	// Validate every requested argument before loading even the first
	// observer. A bad filter must not turn into a partial capture.
	sites := make([]targetSite, len(targets))
	for i, t := range targets {
		var tf filter.TargetFilters
		if filters != nil {
			tf = filters[i]
		}
		var rec *record.Layout
		if records != nil {
			rec = records[i]
		}
		if err := checkArgumentPositions(p.extensionGuard, t, tf, rec, plan.stat, nil); err != nil {
			return fmt.Errorf("program (id=%d): %w", t.ProgID, err)
		}
		sites[i] = plan.targetSite(i, i, tf, rec)
	}
	var results targetAttachResults
	for i, t := range targets {
		notes, reason, err := p.attachTarget(plan, i, t, sites[i])
		results.diagnostics = append(results.diagnostics, notes...)
		if err != nil && reason == "" {
			return err
		}
		if err != nil {
			results.refused(t, reason, err)
			continue
		}
		results.didAttach(i)
	}
	if err := results.err(); err != nil {
		return err
	}
	p.TargetDiagnostics = results.diagnostics
	p.AttachedTargetIndices = results.attached
	return nil
}

func recordSnapshotEntries(targets []attach.Target, following bool) int {
	if following {
		for _, target := range targets {
			if target.Generated {
				return len(targets) + followerSnapKeys
			}
		}
	}
	return len(targets)
}

// compiledStage is one stage's filter, compiled once for every target.
type compiledStage struct {
	out     codegen.Output
	slots   *pktSetSlots
	pktRefs []string
}

// attachPlan is what the observers of every target of one capture share:
// the hook, the compiled stages and the capture's maps. Only the
// instruction stream differs per target (argument offsets from the target's
// BTF, the static context read, the fexit return slot).
type attachPlan struct {
	hook        *hook.Hook
	stages      []Stage // entry before exit when gated
	comp        []compiledStage
	gated       bool
	emit        Emit
	entryCapLen int

	eventsFD, holdFD, holdStopFD, statsFD, scratchFD, gateFD int
	// snapFD is the filter-record snapshot map, 0 when no site records in
	// filter mode. nhoffFD is the flow-dissector per-CPU L3 offset stash
	// map, 0 when not a flow-dissector capture with fexit. recording selects
	// the record program layout, in which a site writes its id even when it
	// has no layout of its own.
	snapFD    int
	nhoffFD   int
	recording bool
	// slots is the number of initial targets, so of site ids; records is
	// their layouts (nil when the capture records nothing) and maxFields
	// the widest filter record the snapshot map holds.
	slots, maxFields int
	records          []*record.Layout
	// stat is the counter maps shared by the observers of a --stat run.
	// checkOnly plans and charges them without creating any.
	stat      *statRun
	checkOnly bool
}

// targetSite is what the observers of one target are built from beside the
// plan: its filters, its site and its record.
type targetSite struct {
	filters filter.TargetFilters
	slot    int            // the target writes site id slot+1
	counter int            // a follower shares a capture site but has its own counter and snapshot key
	rec     *record.Layout // nil records nothing
	snap    *fieldSnap     // the snapshot of a filter-mode record's fields, nil without one
}

// targetSite returns the site of the target at slot. A record in filter mode
// snapshots its fields under snapKey.
func (plan *attachPlan) targetSite(slot, snapKey int, tf filter.TargetFilters, rec *record.Layout) targetSite {
	var snap *fieldSnap
	if rec != nil && rec.Mode == record.ModeFilter {
		snap = &fieldSnap{fd: plan.snapFD, key: snapKey, layout: rec}
	}
	return targetSite{filters: tf, slot: slot, counter: snapKey, rec: rec, snap: snap}
}

// attachTarget builds and attaches the observers of t, one per stage.
//
// A non-empty reason means this target was refused and the capture can go
// on without it; an error with an empty reason fails the whole load. Either
// way we close all programs and links added by this call. notes are
// diagnostics that do not refuse the target.
func (p *Probe) attachTarget(plan *attachPlan, nhoffSlot int, t attach.Target, site targetSite) (notes []attach.TargetDiagnostic, reason string, err error) {
	h := plan.hook
	startProgs, startLinks := len(p.progs), len(p.links)
	unlock := func() {}
	defer func() { p.settleTarget(t, startProgs, startLinks, err); unlock() }()
	// Once, before the target's first observer, so the target's own
	// observers never count.
	if unlock, reason, err = p.checkTracedTailCallTarget(t); err != nil {
		return notes, reason, err
	}
	static, err := p.staticTarget(h, t)
	if err != nil {
		return notes, attach.TargetStaticCtxRefused, err
	}
	// A standalone flow-dissector fexit gets its companion fentry first:
	// nothing may be loaded for the function once its fexit is attached
	// (tailcall_guard.go).
	if plan.needsNhoffEntry() {
		if reason, err = p.attachFlowDissectorNhoffEntry(plan, nhoffSlot, t, static); err != nil {
			return notes, reason, err
		}
	}
	// Load every stage before the first attach, for the same reason.
	firstObserver := len(p.progs)
	generatedCtxUnchecked, canExit := false, false
	for si := len(plan.stages) - 1; si >= 0; si-- {
		st := plan.stages[si]
		stLabel, attachType := tracingLabel(st.IsFexit)
		targetHook := h
		probeRead := false
		if static {
			probeRead, err = plan.staticProbeRead(t, site.filters, attachType)
			if err != nil {
				return notes, attach.TargetStaticCtxRefused, err
			}
			if probeRead && !plan.packetFree() {
				if t.Generated && skipGeneratedCtxProof && !generatedCtxUnchecked {
					notes = append(notes, generatedCtxUncheckedNote(t))
					generatedCtxUnchecked = true
				}
				targetHook = staticProbeReadHook(h, t.FuncName, st.IsFexit)
			}
		}
		if h.Kind == hook.KindFlowDissector {
			targetHook = flowDissectorStageHook(h, probeRead, st.IsFexit, plan.nhoffFD, uint32(nhoffSlot))
		}
		var returnOffset int16
		returnOffset, err = p.stageReturnOffset(st, t, probeRead)
		if err != nil {
			return notes, "", err
		}
		var insns asm.Instructions
		insns, err = plan.observerInsns(si, site, targetHook, returnOffset, probeRead)
		if err != nil {
			return notes, "", err
		}
		if err = loadTracingProbe(p, t.Program, fmt.Sprintf("bpf_ninja_%s", stLabel), t.FuncName, attachType, insns, t.AllowDispatcherSlot, t.Availability); err != nil {
			return notes, attach.TargetObserverLoadFailed, err
		}
		canExit = probeRead || h.PrologueCanExit
	}
	if err = p.attachStages(plan, p.progs[firstObserver:], t); err != nil {
		return notes, attach.TargetObserverLoadFailed, err
	}
	plan.stat.bind(site.counter, p.progs[len(p.progs)-1], canExit, site.filters.StatArgs) // --stat has one stage
	return notes, "", nil
}

// needsNhoffEntry reports whether the observer reads the packet at a
// flow-dissector's exit without an entry stage of its own.
func (plan *attachPlan) needsNhoffEntry() bool {
	return plan.hook.Kind == hook.KindFlowDissector && !plan.gated && len(plan.stages) == 1 && plan.stages[0].IsFexit && !plan.packetFree()
}

// attachStages attaches progs, which attachTarget loaded from the last stage
// to the first. A gated capture so attaches its fexit first: no fentry can
// take a depth or fill the hold before its consumer exists.
func (p *Probe) attachStages(plan *attachPlan, progs []*ebpf.Program, t attach.Target) error {
	for i, prog := range progs {
		label, attachType := tracingLabel(plan.stages[len(plan.stages)-1-i].IsFexit)
		if err := attachLoadedProbe(p, prog, t.Program, fmt.Sprintf("bpf_ninja_%s", label), t.FuncName, attachType); err != nil {
			return err
		}
	}
	return nil
}

func flowDissectorStageHook(h *hook.Hook, probeRead, isFexit bool, nhoffFD int, slot uint32) *hook.Hook {
	if probeRead {
		return staticFlowDissectorHook(h, isFexit, nhoffFD, slot)
	}
	return hook.FlowDissectorStageHook(h, isFexit, nhoffFD, slot)
}

// attachFlowDissectorNhoffEntry attaches a companion fentry probe for a
// standalone flow-dissector fexit capture so the validated entry L3 offset is
// stashed before the target mutates flow_keys->nhoff. attachTarget attaches
// it before the fexit. Either order is safe for the stash: the fentry clears
// valid before it stores the ctx pointer, the offset and valid = 1, and the
// fexit uses the stash only when the ctx pointer matches and valid is 1, and
// clears it; otherwise it falls back to the skb's network header.
func (p *Probe) attachFlowDissectorNhoffEntry(plan *attachPlan, nhoffSlot int, t attach.Target, static bool) (string, error) {
	entryProbeRead := false
	if static {
		var err error
		entryProbeRead, err = staticCtxProbeRead(plan.hook, t, ebpf.AttachTraceFEntry)
		if err != nil {
			return attach.TargetStaticCtxRefused, err
		}
	}
	entryHook := flowDissectorStageHook(plan.hook, entryProbeRead, false, plan.nhoffFD, uint32(nhoffSlot))
	entryInsns, err := entryHook.PacketPrologue()
	if err != nil {
		return "", err
	}
	entryInsns = finishProgram(entryInsns, codegen.Output{}, 0)
	if err := tryAttachTracingProbe(p, t.Program, "bpf_ninja_nhoff", t.FuncName, ebpf.AttachTraceFEntry, entryInsns, t.AllowDispatcherSlot, t.Availability); err != nil {
		return attach.TargetObserverLoadFailed, err
	}
	return "", nil
}

// settleTarget ends an attachTarget call that started with startProgs
// programs and startLinks links. On error it closes new links and programs,
// including any loaded but never attached. On success it records their owner.
func (p *Probe) settleTarget(t attach.Target, startProgs, startLinks int, err error) {
	if err != nil {
		p.links = closeTargetResources(p.links, startLinks)
		p.progs = closeTargetResources(p.progs, startProgs)
		return
	}
	if p.owner == nil {
		p.owner = map[*ebpf.Program]uint32{}
	}
	for _, pr := range p.progs[startProgs:] {
		p.owner[pr] = t.ProgID
	}
}

// staticTarget reports whether t names a static function of a program at a
// packet hook: its observers may have to read the context the kernel no
// longer types (staticCtxProbeRead).
func (p *Probe) staticTarget(h *hook.Hook, t attach.Target) (bool, error) {
	static := false
	if h != nil && t.FuncName != "" {
		spec, specErr := p.extensionGuard.Spec(t.Program)
		if specErr != nil {
			return false, specErr
		}
		var fn *btf.Func
		if specErr := spec.TypeByName(t.FuncName, &fn); specErr != nil {
			return false, specErr
		}
		static = fn.Linkage == btf.StaticFunc
	}
	return static, nil
}

// staticCtxProbeRead reports whether the observer of the static function t
// at attachType has to read the context with bpf_probe_read_kernel
// (staticNeedsProbeRead). When it has to, the function's context argument is
// checked as well; an error of either check refuses the target.
func staticCtxProbeRead(h *hook.Hook, t attach.Target, attachType ebpf.AttachType) (bool, error) {
	probeRead, err := staticNeedsProbeRead(h, t.Program, t.FuncName, attachType, t.Availability)
	if err == nil && probeRead {
		err = checkStaticCtxArgForTarget(t.Program, t.FuncName, t.Generated)
	}
	return probeRead, err
}

// A packet-free count without arguments can skip the context check. At exit
// the return slot still depends on the prototype.
func (plan *attachPlan) staticProbeRead(t attach.Target, tf filter.TargetFilters, attachType ebpf.AttachType) (bool, error) {
	switch {
	case !plan.packetFree() || !tf.Empty() || len(tf.StatArgs) > 0:
		return staticCtxProbeRead(plan.hook, t, attachType)
	case attachType == ebpf.AttachTraceFEntry:
		return false, nil
	}
	return staticNeedsProbeRead(plan.hook, t.Program, t.FuncName, attachType, t.Availability)
}

// generatedCtxUncheckedNote is the diagnostic of a generated hook whose
// context argument was not proven (skipGeneratedCtxProof).
func generatedCtxUncheckedNote(t attach.Target) attach.TargetDiagnostic {
	return attach.TargetDiagnostic{
		ProgID: t.ProgID, FuncName: t.FuncName, Availability: t.Availability,
		Reason: attach.TargetStaticCtxUnchecked,
		Detail: "generated hook; the context argument is the saved program context, which rests on the stack floor",
	}
}

// staticProbeReadHook is h for an observer of the static function funcName
// that reads the context with bpf_probe_read_kernel.
func staticProbeReadHook(h *hook.Hook, funcName string, isFexit bool) *hook.Hook {
	switch h.Kind {
	case hook.KindXDP:
		return staticXDPHook(h, isFexit)
	case hook.KindNetfilter:
		return staticNFHook(h, funcName, isFexit)
	case hook.KindFlowDissector:
		return staticFlowDissectorHook(h, isFexit, 0, 0)
	case hook.KindSkReuseport:
		return staticSkReuseportHook(h, isFexit)
	case hook.KindSockOps:
		return staticSockOpsHook(h)
	case hook.KindSkMsg:
		return staticSkMsgHook(h)
	default:
		return staticTCHook(h, funcName)
	}
}

// stageReturnOffset is where the observer of stage st of t finds the return
// value: zero at the entry, which has none; at the exit the context slot
// after the function's parameters, or fexitReturnViaHelper when the observer
// reads the context with bpf_probe_read_kernel.
func (p *Probe) stageReturnOffset(st Stage, t attach.Target, probeRead bool) (int16, error) {
	if !st.IsFexit {
		return 0, nil
	}
	spec, specErr := p.extensionGuard.Spec(t.Program)
	if specErr != nil {
		return 0, specErr
	}
	returnOffset, err := fexitReturnOffsetFromSpec(spec, t.FuncName)
	if err != nil {
		return 0, fmt.Errorf("fexit target %s: %w", t.FuncName, err)
	}
	if probeRead {
		// The kernel discarded the static prototype, so ask it for
		// the return value instead of using a BTF-derived ctx slot.
		returnOffset = fexitReturnViaHelper
	}
	return returnOffset, nil
}

// observerInsns builds the observer of stage si for the target at site.
// targetHook is the plan's hook or its form for a static function
// (staticProbeReadHook), returnOffset the fexit return slot.
func (plan *attachPlan) observerInsns(si int, site targetSite, targetHook *hook.Hook, returnOffset int16, probeRead bool) (asm.Instructions, error) {
	st, c := plan.stages[si], plan.comp[si]
	tf := site.filters
	switch {
	case plan.stat != nil:
		return plan.buildStatInsns(targetHook, c, site, st.IsFexit, returnOffset)
	case plan.gated && !st.IsFexit:
		return buildGatedEntryInsns(targetHook, c.out, tf, plan.holdFD, plan.holdStopFD, plan.statsFD, plan.scratchFD, c.slots, c.pktRefs, plan.emit, plan.entryCapLen, plan.gateFD)
	case plan.gated:
		return buildGatedExitInsns(targetHook, c.out, tf, plan.eventsFD, plan.holdFD, plan.statsFD, plan.scratchFD, c.slots, c.pktRefs, plan.emit, plan.entryCapLen, returnOffset, plan.gateFD, probeRead || targetHook.PrologueCanExit)
	case plan.recording:
		return buildRecordingInsns(targetHook, c.out, tf, plan.eventsFD, plan.scratchFD, plan.statsFD, st.IsFexit, returnOffset, c.slots, c.pktRefs, plan.gateFD, site.rec, uint8(site.slot+1), site.snap)
	default:
		return buildTracingInsnsForHook(targetHook, c.out, tf, plan.eventsFD, plan.scratchFD, plan.statsFD, st.IsFexit, returnOffset, c.slots, c.pktRefs, plan.gateFD)
	}
}

// validateTracingTarget checks targetProg is a type bpf-ninja can attach a
// fentry/fexit probe to, returning its program type.
func validateTracingTarget(targetProg *ebpf.Program) (ebpf.ProgramType, error) {
	info, err := targetProg.Info()
	if err != nil {
		return 0, fmt.Errorf("reading target program info: %w", err)
	}
	id, _ := info.ID()
	pt, err := attach.ProgramHookType(uint32(id), info.Type)
	if err != nil {
		return 0, err
	}
	if _, ok := hook.ByProgramType(pt); !ok {
		return 0, hook.UnsupportedTypeError(pt)
	}
	return pt, nil
}

// tracingLabel maps entry/exit to the short label (used in map/program
// names) and the BPF tracing attach type.
func tracingLabel(isFexit bool) (string, ebpf.AttachType) {
	if isFexit {
		return "exit", ebpf.AttachTraceFExit
	}
	return "entry", ebpf.AttachTraceFEntry
}

// attachTracingProbe loads insns as a Tracing program named `name`,
// attaches it to funcName on targetProg, and appends prog+link to probe.
// Callable multiple times to build up a multi-attach probe; on failure it
// closes probe (unwinding maps and any attaches already made).
// LoadArgEcho uses this wrapper for its single observer.
func attachTracingProbe(probe *Probe, targetProg *ebpf.Program, name, funcName string, attachType ebpf.AttachType, insns asm.Instructions, allowDispatcherSlot bool, availability attach.FuncAvailability) error {
	if err := tryAttachTracingProbe(probe, targetProg, name, funcName, attachType, insns, allowDispatcherSlot, availability); err != nil {
		_ = probe.Close()
		return err
	}
	return nil
}

// tryAttachTracingProbe leaves existing attachments intact on failure so a
// multi-target capture can skip only the target the kernel refused. The
// caller closes what it added to probe (settleTarget, or Probe.Close).
func tryAttachTracingProbe(probe *Probe, targetProg *ebpf.Program, name, funcName string, attachType ebpf.AttachType, insns asm.Instructions, allowDispatcherSlot bool, availability attach.FuncAvailability) error {
	if err := loadTracingProbe(probe, targetProg, name, funcName, attachType, insns, allowDispatcherSlot, availability); err != nil {
		return err
	}
	return attachLoadedProbe(probe, probe.progs[len(probe.progs)-1], targetProg, name, funcName, attachType)
}

// loadTracingProbe checks and loads insns, then appends the program to
// probe without attaching it.
func loadTracingProbe(probe *Probe, targetProg *ebpf.Program, name, funcName string, attachType ebpf.AttachType, insns asm.Instructions, allowDispatcherSlot bool, availability attach.FuncAvailability) error {
	var run *statRun
	if probe.plan != nil {
		run = probe.plan.stat
	}
	if err := checkObserverHelpers(insns, run); err != nil {
		return err
	}
	if err := codegen.ValidateJumpDisplacements(insns); err != nil {
		return err
	}
	if availability.Unavailable() {
		return fmt.Errorf("function %q: %s", funcName, availability.Explain())
	}
	if probe.extensionGuard == nil {
		var err error
		probe.extensionGuard, err = attach.NewExtensionGuard()
		if err != nil {
			return err
		}
	}
	if err := probe.extensionGuard.Check(targetProg, funcName, allowDispatcherSlot); err != nil {
		return err
	}
	if err := checkWideArgTarget(probe.extensionGuard, targetProg, funcName); err != nil {
		return err
	}
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name: name, Type: ebpf.Tracing, AttachType: attachType,
		AttachTo: funcName, AttachTarget: targetProg,
		Instructions: insns, License: "GPL",
	})
	if err != nil {
		var ve *ebpf.VerifierError
		if run != nil && len(run.tables) > 1 && errors.As(err, &ve) && slices.ContainsFunc(ve.Log, func(line string) bool {
			return strings.Contains(line, "BPF program is too large. Processed")
		}) {
			err = fmt.Errorf("--stat tables are too complex together. Use fewer tables or fewer min/max columns: %w", err)
		}
		return tracingLoadError(name, funcName, availability, err)
	}
	probe.progs = append(probe.progs, prog)
	return nil
}

// attachLoadedProbe attaches prog, which loadTracingProbe appended to probe,
// and appends its link.
func attachLoadedProbe(probe *Probe, prog, targetProg *ebpf.Program, name, funcName string, attachType ebpf.AttachType) error {
	l, err := link.AttachTracing(link.TracingOptions{Program: prog, AttachType: attachType})
	if err != nil {
		busy := tailCallBusyHint(err, kernelHasTailCallAttachBug(), func() bool { return performsTailCall(targetProg) })
		return fmt.Errorf("attaching %s to %s: %w", name, funcName, busy)
	}
	probe.links = append(probe.links, l)
	return nil
}

// Keep the original error chain and full verifier log when preflight was unknown.
func tracingLoadError(name, funcName string, availability attach.FuncAvailability, err error) error {
	if availability.Reason == attach.FuncUnknown || availability.Reason == "" {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return fmt.Errorf("loading %s (%s) program (%s): %w\n%+v", name, funcName, availability.Explain(), err, ve)
		}
		return fmt.Errorf("loading %s (%s) program (%s): %w", name, funcName, availability.Explain(), err)
	}
	return fmt.Errorf("loading %s (%s) program: %w", name, funcName, err)
}

// --- Filter compilation ---
//
// Two paths share the runFilter contract (R0=scratch start, R1=scratch
// end, filter sets R2 and ends at "filter_result"):
//
//   useDSL=false: tcpdump expression → cBPF → eBPF via cbpfc (requires the enable_libpcap build tag)
//   useDSL=true:  bpf-ninja DSL → eBPF via kunai.Compile (default)
//
// See docs/ja/dsl-introduction.md for an introduction to the DSL. The codegen
// ABI this wrapper plugs into is documented in
// pkg/kunai/codegen/codegen.go (KunaiStackTop and the package doc).

func compileFilter(expr string, useDSL, isFexit bool, progType ebpf.ProgramType) (codegen.Output, error) {
	return compileFilterWithSlots(expr, useDSL, isFexit, progType, nil)
}

// compileFilterWithSlots is compileFilter plus a DSL set-slot resolver:
// when non-nil it lets `field in @set` predicates extract packet fields
// into host stack slots (the host does the map lookup afterward).
func compileFilterWithSlots(expr string, useDSL, isFexit bool, progType ebpf.ProgramType, slots *pktSetSlots) (codegen.Output, error) {
	return compileFilterWithSlotsRaw(expr, useDSL, isFexit, false, progType, slots)
}

type pktLenSource int

const (
	pktLenR9 pktLenSource = iota
	pktLenTracingR8
	pktLenGatedExitHold
)

type tracingPacketLenFetcher struct {
	fromHold     bool
	vlanAdjustFn func(dst, scratch asm.Register) (asm.Instructions, error)
	err          error
}

// EmitFetch loads orig_len for pkt_len() in tracing hooks.
// Note: on multi-buffer XDP (BPF_F_XDP_HAS_FRAGS) targets, orig_len counts
// only the linear segment (matching hook.xdpPacketPrologue; documented in
// spec/lean/DECISIONS.md D-056 and pinned by TestBpfOrigLenXDPFrags).
func (f *tracingPacketLenFetcher) EmitFetch(dst asm.Register) asm.Instructions {
	var insns asm.Instructions
	if f.fromHold {
		insns = asm.Instructions{asm.LoadMem(dst, asm.R8, holdExitLen, asm.Word)}
	} else {
		insns = asm.Instructions{asm.Mov.Reg32(dst, asm.R8)}
	}
	if f.vlanAdjustFn != nil {
		adj, err := f.vlanAdjustFn(dst, asm.R2)
		if err != nil {
			if f.err == nil {
				f.err = fmt.Errorf("resolving outer VLAN length adjustment: %w", err)
			}
			return insns
		}
		insns = append(insns, adj...)
	}
	return insns
}

func buildFilterCaps(h *hook.Hook, isFexit, rawReturn bool, lenSrc pktLenSource, slots *pktSetSlots) (codegen.Capabilities, *tracingPacketLenFetcher) {
	var caps codegen.Capabilities
	var lenFetcher *tracingPacketLenFetcher
	if h != nil {
		if isFexit {
			caps = h.FexitCaps()
			caps.Lang.ActionFetcher = savedReturnFetcher{collapseNonZero: h.CollapseNonZeroAction && !rawReturn}
		} else {
			caps = h.EntryCaps()
		}
		var vlanAdjFn func(dst, scratch asm.Register) (asm.Instructions, error)
		if TCVlanReinsert && h.OuterVlanTag != nil {
			caps.Host.VlanInMetadata = false
			if lenSrc != pktLenR9 && h.OuterVlanLenAdjust != nil {
				vlanAdjFn = h.OuterVlanLenAdjust
			}
		}
		if lenSrc != pktLenR9 {
			lenFetcher = &tracingPacketLenFetcher{
				fromHold:     lenSrc == pktLenGatedExitHold,
				vlanAdjustFn: vlanAdjFn,
			}
			caps.Lang.PacketLenFetcher = lenFetcher
		}
	}
	// DSL `field in @set`: hand kunai the host slot resolver so it can
	// extract packet fields into the host key buffer (host does the map
	// lookup after the filter — kunai stays map-agnostic).
	if slots != nil {
		caps.Lang.SetSlots = slots
	}
	return caps, lenFetcher
}

func compileFilterWithSlotsRaw(expr string, useDSL, isFexit, rawReturn bool, progType ebpf.ProgramType, slots *pktSetSlots) (codegen.Output, error) {
	return compileFilterWithMode(expr, useDSL, isFexit, rawReturn, pktLenTracingR8, progType, slots)
}

func compileFilterWithMode(expr string, useDSL, isFexit, rawReturn bool, lenSrc pktLenSource, progType ebpf.ProgramType, slots *pktSetSlots, values ...*ast.ArithExpr) (codegen.Output, error) {
	if len(values) > 0 {
		if !useDSL {
			return codegen.Output{}, errors.New("--stat packet expressions require the DSL, remove --cbpf")
		}
		if expr == "" {
			expr = "where true"
		}
	}
	// Empty expression == capture everything: no filter to compile,
	// callers wrap the zero Output with their own prologue/epilogue.
	// Centralised here so attach modes (entry/exit/xdp) don't
	// each reimplement the empty-filter policy and drift apart.
	if expr == "" {
		return codegen.Output{}, nil
	}
	if !useDSL {
		return compileCBPF(expr, progType)
	}
	h, _ := hook.ByProgramType(progType)
	caps, lenFetcher := buildFilterCaps(h, isFexit, rawReturn, lenSrc, slots)
	caps.Host.WideValues = len(values) > 0
	out, err := kunai.CompileWithValues(expr, values, caps)
	if err != nil {
		hint := dslHintFor(expr)
		// Kunai reports --stat expressions separately as "value N".
		// Prefixing the implicit "where true" with a layer is invalid.
		if len(values) > 0 && strings.HasPrefix(err.Error(), "value ") {
			hint = "check the fields and labels in --stat against the filter. " +
				"For ipv4.src on XDP or tc, try 'eth/ipv4'. See 'bpf-ninja --dsl-help ipv4' for fields"
		}
		if h != nil && h.OuterVlanTag != nil && caps.Host.VlanInMetadata && vlanInMetadataError(err) {
			hint = "the outer VLAN tag is in skb metadata at this hook; --tc-vlan-reinsert puts it back so the filter can match it"
		}
		return out, fmt.Errorf("DSL filter compile failed: %w\n\nhint: %s", err, hint)
	}
	if lenFetcher != nil && lenFetcher.err != nil {
		return codegen.Output{}, lenFetcher.err
	}
	return out, nil
}

// --- eBPF program generation ---
//
// レジスタ割り当て (callee-saved):
//   R6 = ctx (xdp_buff / sk_buff / bpf_nf_ctx)
//   R7 = パケット先頭
//   R8 = orig_len (tracing: prologue から epilogue まで。kunai は書かない。
//        gated は hold ポインタに使う前に退避する。XDP-native では data_end)
//   R9 = パケット長 (window。skb では linear head)
//
// スタックレイアウト (R10 からの負オフセット)。packet filter を越えて生きる
// host スロットは -8/-12/-48。orig_len は R8 または hold に置き、
// gated entry が -72 に退避するのは filter 後。
//   -8:  matched tag (u64 slot)
//   -12: canonical fexit return value (u32)
//   -16: map lookup の key
//   -24: scratch buffer ポインタ (フィルタ時のみ)。gated exit は filter
//        前まで invocation 番号の退避にも使う。capture では shard の lookup
//        から submit まで submit の flag (emitWakeFlag) を置く
//   [-40, -24): DSL packet-set のキーバッファ (filter 中から set lookup
//        まで。setslots.go)
//   -32: ringbuf 予約スロットのポインタ (reserve 以降)。deferred prologue の
//        gated exit は filter 前から最初の reserve まで hold ポインタを置く。
//        reserve の直前は emitWakeFlag が閾値を一時的に置く
//   -40: copy size (u32、epilogue)。--record filter はその前に snapshot
//        ポインタ (u64、-40..-33) をここに退避する
//   -48: tracing args ポインタの退避
//   -56: bpf_ktime_get_ns の退避 (epilogue)
//   -64: record block の valid bits (entry record のみ; epilogue で死んだ
//        kunai/set-key 領域を再利用)。filter record は snapshot map から
//        埋めるのでこのスロットを使わない。
//   -72: gated entry の orig_len 退避 (filter 後から hold 書き込みまで)
//   -128..-121: pointer-member read temporary (arg filters only; dead before
//               set filters and runFilter, which owns KunaiStackTop=-56 downward).
//               record の snapshot store も R3 の退避にここを使う
//               (ninja_<label>_rec per-CPU array にフィールドを tee する)
//   -57..-120: set filter のキーバッファ (emitSetFilters; runFilter の
//              前で死ぬ。kunai は KunaiStackTop=-56 以深を所有するが
//              それは runFilter 内のみ live — phase ordering で共存)
//   -60..-120: cBPF scratch M[0..15] (--cbpf; filter_pcap.go の StackOffset。
//              kunai と同じく KunaiStackTop の下で、filter の実行中だけ live)
//   -136, -144: static XDP と netfilter が共用する identity read の退避
//               (probeReadIdentity; staticXDPHook と staticNFHook)
//   -320..-145: static context read の一時領域 (static_xdp.go; prologue 後は死ぬ)
//
// 実際の on-wire フォーマットの正典は internal/capture/capture.go の
// コメント。現行は ringbuf reserve/submit で 32B のメタデータヘッダを
// パケットの前に置く:
//   [metadata (32B)] [パケットデータ (caplen B)]
//   metadata: u64 kernel_ts_ns + u32 action + u8 mode + u8 site_id
//             + u16 caplen + u32 tag + u64 packet_id (offset 20)
//             + u32 orig_len (offset 28)

// scratchBufSize is an alias for codegen.ScratchBufSize so this file's
// existing references (map size, runFilter caps) keep their concise
// names without losing the single-source-of-truth.
const scratchBufSize = codegen.ScratchBufSize

// DefaultCapLen is the packet prefix length captured when no DSL
// capture clause narrowed the request and no --snaplen override was
// passed. Matches libpcap's default snaplen for tcpdump.
const DefaultCapLen = 1500

// MaxCapLen is the maximum per-packet capture length the ringbuf
// metadata's 16-bit caplen field (capture.OffsetCapLen) can represent.
const MaxCapLen = math.MaxUint16

func validateCapLen(n int) error {
	if n > MaxCapLen {
		return fmt.Errorf("capture length %d exceeds maximum %d (--snaplen / capture limit)", n, MaxCapLen)
	}
	return nil
}

func finishCompile(out *codegen.Output, slots *pktSetSlots) error {
	if slots != nil {
		if err := slots.validateComplete(out.Extractions); err != nil {
			return err
		}
	}
	// `capture all` keeps the default length unless another clause asks
	// for more.
	if out.Capture.CaptureAll && out.Capture.MaxCapLen < DefaultCapLen {
		out.Capture.MaxCapLen = 0
	}
	if SnaplenOverride > 0 {
		out.Capture.MaxCapLen = SnaplenOverride
	}
	return validateCapLen(out.Capture.MaxCapLen)
}

// SnaplenOverride, when > 0, forces the per-packet capture length
// regardless of any DSL capture clause or default. Set once by the
// CLI's --snaplen flag before calling LoadEntry / LoadExit /
// LoadXDPNative; zero means "use the per-filter MaxCapLen, falling
// back to DefaultCapLen". Process-global because the kunai/codegen
// compile chain has no callsite-level cap-override hook today.
var SnaplenOverride int

// BPF_RB_NO_WAKEUP makes bpf_ringbuf_submit skip the kernel's reader
// wakeup, so only a reader that polls sees the record.
const BPF_RB_NO_WAKEUP uint32 = 1

// bpf_ringbuf_query's selectors, from include/uapi/linux/bpf.h.
const (
	bpfRBAvailData = 0
	bpfRBRingSize  = 1
)

// wakeFlagSlot carries the submit flag from emitWakeFlag to the submit.
// Its users before the capture (the filter's scratch pointer, the gated
// exit's invocation number) are dead once the filter has matched.
const wakeFlagSlot = -24

// ringbufSubmitFlag loads the flags argument of bpf_ringbuf_submit (R2) in
// every emit path (captureXDPNative, captureWithRingbuf, gated), and of the
// discard after a failed copy: a flag of 0 would let the kernel queue its
// wakeup whenever the reader has caught up. It follows
// capture.NoWakeup (--no-wakeup), which also keeps the fast reader
// polling. Both read it once, at build and at reader start, so they agree
// as long as it is set before either and not changed afterwards.
func ringbufSubmitFlag() asm.Instruction {
	if capture.NoWakeup {
		return asm.Mov.Imm(asm.R2, int32(BPF_RB_NO_WAKEUP))
	}
	return asm.LoadMem(asm.R2, asm.R10, wakeFlagSlot, asm.DWord)
}

// emitWakeFlag runs in emitShardedRBReserve between the shard lookup and
// the reserve, with R0 = the shard's ring, and leaves R0 as it found it.
// It stores BPF_RB_FORCE_WAKEUP at wakeFlagSlot when this record takes the
// ring's backlog across a multiple of a quarter of the ring, else
// BPF_RB_NO_WAKEUP. The kernel's own rule wakes a reader that has caught
// up, which is almost every record when the reader keeps up, and each
// wakeup stalls this CPU for about a microsecond. A quarter ring leaves
// three quarters for the burst that arrives while the reader wakes; the
// fast reader's bounded wait collects records below it. Two capture
// programs that interleave on one CPU between this query and the reserve
// can miss a crossing. A later multiple still wakes the reader, but if
// every crossing up to a full ring is missed while it sleeps, reserves
// fail and the records are dropped (counted as ringbuf_reserve_fail) until
// the bounded wait reads the ring. Branch-free, so the verifier walks the
// rest of the program once. Clobbers R1-R5 and reservedSlot: the reserve
// overwrites T there, and a failed reserve leaves T, which nothing reads.
// Emits nothing under capture.NoWakeup, whose flag is a constant.
func emitWakeFlag(reserveSize int32) asm.Instructions {
	if capture.NoWakeup {
		return nil
	}
	recLen := (8 + reserveSize + 7) &^ 7 // the ring's 8-byte header, then the sample rounded up to 8
	return asm.Instructions{
		asm.StoreMem(asm.R10, wakeFlagSlot, asm.R0, asm.DWord), // the ring, until the flag replaces it
		asm.Mov.Reg(asm.R1, asm.R0),
		asm.Mov.Imm(asm.R2, bpfRBRingSize),
		asm.FnRingbufQuery.Call(),
		asm.RSh.Imm(asm.R0, 2), // T, a power of two like the ring
		asm.StoreMem(asm.R10, reservedSlot, asm.R0, asm.DWord),
		asm.LoadMem(asm.R1, asm.R10, wakeFlagSlot, asm.DWord),
		asm.Mov.Imm(asm.R2, bpfRBAvailData),
		asm.FnRingbufQuery.Call(), // R0 = backlog before this record
		asm.Mov.Reg(asm.R1, asm.R0),
		asm.Add.Imm(asm.R1, recLen),
		asm.Xor.Reg(asm.R1, asm.R0), // >= T exactly when the record crosses a multiple of T
		asm.LoadMem(asm.R2, asm.R10, reservedSlot, asm.DWord),
		asm.Sub.Imm(asm.R2, 1),
		asm.Sub.Reg(asm.R2, asm.R1),
		asm.RSh.Imm(asm.R2, 63),                      // the sign of T-1-x: 1 when crossed (both stay below 2^63)
		asm.Add.Imm(asm.R2, int32(BPF_RB_NO_WAKEUP)), // 1, or 2 (BPF_RB_FORCE_WAKEUP) when crossed
		asm.LoadMem(asm.R0, asm.R10, wakeFlagSlot, asm.DWord),
		asm.StoreMem(asm.R10, wakeFlagSlot, asm.R2, asm.DWord),
	}
}

// HWTimestampKfuncID is set when --rx-hwts resolves bpf_xdp_metadata_rx_timestamp.
// The probe falls back to bpf_ktime_get_ns for each packet the NIC leaves
// unstamped. Neither timestamp gets a wall-clock offset in this mode.
var HWTimestampKfuncID uint32

// emitKfuncCall assembles a BPF call instruction targeting the kfunc
// with the given BTF type ID. cilium/ebpf v0.21.0 does not expose a
// public helper for this (asm.PseudoKfuncCall is the wire constant
// but no asm.Func.Kfunc(id) wrapper exists), so we hand-build the
// instruction with the kfunc-call wire encoding.
func emitKfuncCall(kfuncID uint32) asm.Instruction {
	return asm.Instruction{
		OpCode:   asm.OpCode(asm.JumpClass).SetJumpOp(asm.Call),
		Src:      asm.PseudoKfuncCall,
		Constant: int64(kfuncID),
	}
}

// resolveKfuncID looks up a BTF type ID for the named kfunc in the
// running kernel's BTF dump. Returns the ID and nil on success, or
// 0 plus a descriptive error when the kernel doesn't expose the
// kfunc. All ResolveXxxKfunc public wrappers share this body.
func resolveKfuncID(name string) (uint32, error) {
	ks, err := btf.LoadKernelSpec()
	if err != nil {
		return 0, fmt.Errorf("loading kernel BTF: %w", err)
	}
	var fn *btf.Func
	if err := ks.TypeByName(name, &fn); err != nil {
		return 0, fmt.Errorf("kfunc %s not in kernel BTF: %w", name, err)
	}
	id, err := ks.TypeID(fn)
	if err != nil {
		return 0, fmt.Errorf("resolving kfunc %s BTF ID: %w", name, err)
	}
	return uint32(id), nil
}

// ResolveHWTimestampKfunc resolves bpf_xdp_metadata_rx_timestamp.
// Available on ice + Linux 6.8+; callers should fall back to
// bpf_ktime_get_ns when the resolve fails.
func ResolveHWTimestampKfunc() error {
	id, err := resolveKfuncID("bpf_xdp_metadata_rx_timestamp")
	if err != nil {
		return err
	}
	HWTimestampKfuncID = id
	return nil
}

// RingbufSize is the byte capacity of the BPF ringbuf events map.
// Must be a power of two and a multiple of PAGE_SIZE. Larger rings
// absorb more burst at the cost of memory (multiplied by per-CPU
// shard count). Set via --ringbuf-size at startup.
var RingbufSize uint32 = 64 * 1024 * 1024

const (
	defaultCapLen = DefaultCapLen
	// Must stay in sync with capture.MetadataSize; asserted by
	// TestMetadataSizeMatchesCapture in metadata_size_test.go.
	metadataSize = 32
)

func buildTracingInsns(filterOut codegen.Output, tf filter.TargetFilters, eventsFD, scratchFD, statsFD int, isFexit bool, returnOffset int16, progType ebpf.ProgramType, slots *pktSetSlots, pktRefs []string, gateFD int) (asm.Instructions, error) {
	h, ok := hook.ByProgramType(progType)
	if !ok {
		return nil, hook.UnsupportedTypeError(progType)
	}
	return buildTracingInsnsForHook(h, filterOut, tf, eventsFD, scratchFD, statsFD, isFexit, returnOffset, slots, pktRefs, gateFD)
}

func buildTracingInsnsForHook(h *hook.Hook, filterOut codegen.Output, tf filter.TargetFilters, eventsFD, scratchFD, statsFD int, isFexit bool, returnOffset int16, slots *pktSetSlots, pktRefs []string, gateFD int) (asm.Instructions, error) {
	return buildRecordingInsns(h, filterOut, tf, eventsFD, scratchFD, statsFD, isFexit, returnOffset, slots, pktRefs, gateFD, nil, 0, nil)
}

// buildRecordingInsns is buildTracingInsnsForHook with the record block
// of captureWithRecord; rec nil and siteID 0 build the same program.
func buildRecordingInsns(h *hook.Hook, filterOut codegen.Output, tf filter.TargetFilters, eventsFD, scratchFD, statsFD int, isFexit bool, returnOffset int16, slots *pktSetSlots, pktRefs []string, gateFD int, rec *record.Layout, siteID uint8, snap *fieldSnap) (asm.Instructions, error) {
	insns, err := buildFilterGate(h, filterOut, tf, scratchFD, slots, pktRefs, isFexit, returnOffset, snap)
	if err != nil {
		return nil, err
	}
	insns = append(insns, emitTagBarrier(gateFD)...)
	ident, err := emitIdentStash(h)
	if err != nil {
		return nil, err
	}
	insns = append(insns, ident...)
	// Single-stage records carry packet id 0; the prologue left orig_len in R8.
	packetID := asm.Instructions{asm.Mov.Imm(asm.R1, 0)}
	insns = append(insns, captureWithRecord(eventsFD, statsFD, isFexit, filterOut.Capture.MaxCapLen, packetID, origLenFromR8, rec, siteID, snap)...)
	insns = finishProgram(append(insns, emitExportTerminals(statsFD)...), filterOut, 0)
	if err := codegen.ValidateJumpDisplacements(insns); err != nil {
		return nil, err
	}
	return insns, nil
}

// finishProgram appends the tail every generated program shares: the
// "exit" label returning ret, then the bpf2bpf subprograms (currently
// only DSL bpf_loop chain callbacks) past that final Return. The
// kernel also needs BTF func_info for the outer program in that case,
// so the first insn is tagged with codegen's canonical func proto.
func finishProgram(insns asm.Instructions, filterOut codegen.Output, ret int32) asm.Instructions {
	insns = append(insns, asm.Mov.Imm(asm.R0, ret).WithSymbol("exit"), asm.Return())
	if len(filterOut.Callbacks) > 0 {
		insns[0] = btf.WithFuncMetadata(insns[0], codegen.MainFilterFuncBTF("bpf_ninja_filter"))
		insns = append(insns, filterOut.Callbacks...)
	}
	return insns
}

// buildFilterGate is the front half of every tracing program: the
// hook prologue (args[0] = the host packet ctx, a trusted BTF pointer
// the trampoline guarantees) followed by buildFilterBody. Falls through
// on match; every miss jumps to the "exit" label the caller must define.
func buildFilterGate(h *hook.Hook, filterOut codegen.Output, tf filter.TargetFilters, scratchFD int, slots *pktSetSlots, pktRefs []string, isFexit bool, returnOffset int16, snap *fieldSnap) (asm.Instructions, error) {
	insns, err := h.PacketPrologue()
	if err != nil {
		return nil, err
	}
	if isFexit {
		insns = append(insns, loadSavedReturn(returnOffset)...)
	}
	body, err := buildFilterBody(h, filterOut, tf, scratchFD, slots, pktRefs, snap, "")
	if err != nil {
		return nil, err
	}
	return append(insns, body...), nil
}

// buildFilterBody is the filter part of the gate (no prologue): tag
// reset, arg filters, set filters, the kunai/cBPF filter and the DSL set
// lookups. Assumes R6=ctx, R7=data, R8=orig_len, R9=len from the prologue
// and leaves R6-R9 as they are. A nonempty copyFail names the counter
// terminal for a packet that could not be copied.
func buildFilterBody(h *hook.Hook, filterOut codegen.Output, tf filter.TargetFilters, scratchFD int, slots *pktSetSlots, pktRefs []string, snap *fieldSnap, copyFail string) (asm.Instructions, error) {
	var insns asm.Instructions
	// Default the tag to 0 before any set lookup can overwrite it, so a
	// captured packet that matched no set (or a set-less filter) reports 0.
	insns = append(insns, emitTagSlotZero()...)
	insns = append(insns, buildArgFilter(tf.Args, snap)...)
	// Slots an argument filter already read; the set path reuses those reads
	// and records its own, so every field is read once.
	var written map[int16]bool
	if snap != nil {
		written = map[int16]bool{}
		for _, f := range tf.Args {
			if off := snap.off(f.ParamIndex, f.Deref, f.Pointer, f.Offset, f.ParamSize, f.Signed); off >= 0 {
				written[off] = true
			}
		}
	}
	insns = append(insns, emitSetFilters(tf.Sets, snap, written, slots)...)
	// DSL `field in @set`: zero the packet-key buffer, run the filter
	// (kunai extracts fields into it), then look each referenced set up
	// (miss → skip capture). ANDs with arg filters and the kunai verdict.
	if slots != nil {
		insns = append(insns, slots.emitPktSetKeyZeroing(pktRefs)...)
	}
	if len(filterOut.Main) > 0 && filterOut.Capture.NoPacketRead {
		if filterOut.WireFrame && h != nil && h.WireFrameErr != nil {
			return nil, h.WireFrameErr
		}
		insns = append(insns, runFilterNoPacket(filterOut.Main)...)
	} else {
		var vlan asm.Instructions
		if filterOut.WireFrame {
			var err error
			if vlan, err = outerVlanTag(h); err != nil {
				return nil, err
			}
		}
		insns = append(insns, runFilter(filterOut.Main, scratchFD, filterScanLen(filterOut), vlan, copyFail)...)
	}
	if slots != nil {
		insns = append(insns, slots.emitPktSetLookups(pktRefs)...)
	}
	return insns, nil
}

// ObserverPrefetch, when true, makes runFilter always probe_read the
// full scratchBufSize (512 B) regardless of the chain-specific
// FilterMinPrefix kunai computes. Sacrifices filter-eval CPU time
// (the R32-fix 20× → 1× win) in exchange for warming the ice driver
// L1 dcache, which an internal measurement
// showed accelerates production XDP_TX programs by ≈ 70 %. The
// trade-off is visible to operators; default off because the
// production-XDP-vs-observer-throughput Pareto curve preferences
// vary by deployment.
var ObserverPrefetch bool

// TCVlanReinsert, when true, makes the tc host put the outer VLAN tag the
// kernel keeps in skb metadata back into a DSL filter's bytes, so the
// filter matches the frame as it was on the wire (`eth/vlan[tci==100]/…`
// matches an 802.1Q frame, `eth/ipv4/tcp` does not). Off by default: the
// filter reads the bytes as the kernel holds them, where `eth/ipv4/tcp`
// also matches a tagged frame, a mandatory outer tag is a compile-time
// type error and an optional one is absent on a single-tagged frame.
// Hooks without a metadata tag ignore it.
var TCVlanReinsert bool

// filterScanLen picks the bpf_probe_read_kernel size for runFilter:
// the kunai-computed FilterMinPrefix when available (clamped to
// [1, scratchBufSize]), otherwise the conservative scratchBufSize.
// Zero from codegen means "analyser bailed" — fall back to the full
// scratch read so the verifier doesn't reject the filter for accessing
// past R1. ObserverPrefetch=true bypasses the dynamic sizing.
func filterScanLen(out codegen.Output) int {
	if ObserverPrefetch {
		return scratchBufSize
	}
	n := out.Capture.FilterMinPrefix
	if n <= 0 || n > scratchBufSize {
		return scratchBufSize
	}
	return n
}

// vlanInMetadataError reports whether a compile error is kunai's type
// error for a mandatory outer VLAN tag at a host that keeps the tag in
// skb metadata.
func vlanInMetadataError(err error) bool {
	return errors.Is(err, codegen.ErrVlanInMetadata)
}

// outerVlanTag is the hook's OuterVlanTag loader, or nil when the hook
// has none (the packet bytes already are the wire frame).
func outerVlanTag(h *hook.Hook) (asm.Instructions, error) {
	if h == nil || h.OuterVlanTag == nil {
		return nil, nil
	}
	return h.OuterVlanTag()
}

// runFilterNoPacket runs a compiled kunai filter whose CaptureInfo.NoPacketRead
// is true (no layer expressions, e.g. `where action == SK_DROP`), bypassing
// the per-CPU scratch map lookup and bpf_probe_read_kernel packet copy.
func runFilterNoPacket(filter asm.Instructions) asm.Instructions {
	if len(filter) == 0 {
		return nil
	}
	insns := append(asm.Instructions(nil), filter...)
	return append(insns, asm.JEq.Imm(asm.R2, 0, "exit").WithSymbol("filter_result"))
}

// runFilter は scratch buffer にヘッダをコピーして cbpfc フィルタを実行する。
// scanLen is the number of packet bytes bpf_probe_read_kernel copies in
// and the upper bound exposed to the filter via R1; sized per-chain
// from codegen.Output.Capture.FilterMinPrefix to avoid copying 512 B
// when the filter only needs (e.g.) 54 B.
//
// vlan, when non-nil, loads the outer VLAN tag the kernel keeps in
// metadata (hook.Hook.OuterVlanTag). With a tag, the copy is the wire
// frame: the MAC addresses, the 4-byte tag, then the bytes from the
// ethertype on, so the filter's R1 bound grows by 4. R9 stays the
// length of the bytes in the packet (capture copies those).
func runFilter(filter asm.Instructions, scratchFD, scanLen int, vlan asm.Instructions, copyFail string) asm.Instructions {
	if len(filter) == 0 {
		return nil
	}
	if scanLen <= 0 || scanLen > scratchBufSize {
		scanLen = scratchBufSize
	}

	insns := asm.Instructions{
		// scratch buffer を取得
		asm.LoadMapPtr(asm.R1, scratchFD),
		asm.Mov.Reg(asm.R2, asm.R10), asm.Add.Imm(asm.R2, -16),
		asm.StoreImm(asm.R2, 0, 0, asm.Word),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "exit"),
		asm.StoreMem(asm.R10, -24, asm.R0, asm.DWord),
	}
	var checkCopy asm.Instructions
	if copyFail != "" {
		checkCopy = asm.Instructions{asm.JNE.Imm(asm.R0, 0, copyFail)}
	}
	if vlan != nil {
		insns = append(insns, wireFrameCopy(vlan, scanLen, checkCopy)...)
	}
	insns = append(insns, asm.Instructions{
		// ヘッダコピー: bpf_probe_read_kernel(scratch, min(pkt_len, scanLen), data)。
		// コピー長を R9 (線形ヘッド長) でもクランプする。固定 scanLen の
		// ままだとヘッドが scanLen より短い skb で先の kernel メモリを読み、
		// 読み先が unmapped だと helper が失敗して scratch 全体が
		// ゼロ化され、本物のヘッダまで消えて filter が false negative
		// になる。probe_read_kernel は size 0 も許容する
		// (ARG_CONST_SIZE_OR_ZERO) ので下限のガードは不要。
		asm.LoadMem(asm.R1, asm.R10, -24, asm.DWord).WithSymbol("plain_copy"),
		asm.Mov.Reg(asm.R2, asm.R9),
		asm.JLE.Imm(asm.R2, int32(scanLen), "copy_len_ok"),
		asm.Mov.Imm(asm.R2, int32(scanLen)),
		asm.Mov.Reg(asm.R3, asm.R7).WithSymbol("copy_len_ok"),
		asm.FnProbeReadKernel.Call(),
	}...)
	insns = append(insns, checkCopy...)
	insns = append(insns, asm.Instructions{
		// R0 = scratch 先頭, R1 = scratch + min(pkt_len, scanLen)
		asm.LoadMem(asm.R0, asm.R10, -24, asm.DWord),
		asm.Mov.Reg(asm.R1, asm.R9),
		asm.JLE.Imm(asm.R1, int32(scanLen), "len_ok"),
		asm.Mov.Imm(asm.R1, int32(scanLen)),
		asm.Add.Reg(asm.R1, asm.R0).WithSymbol("len_ok"),
	}...)
	insns = append(insns, filter...)
	insns = append(insns, asm.JEq.Imm(asm.R2, 0, "exit").WithSymbol("filter_result"))
	return insns
}

// wireFrameCopy copies the packet into the scratch buffer (at stack
// -24) with the outer VLAN tag put back: bytes 0..12 are the MAC
// addresses, 12..16 the tag (TPID, TCI in network order), and the
// packet's bytes from its ethertype on follow. It sets R0 = scratch and
// R1 = min(len + 4, scanLen) and joins runFilter at "len_ok". Without a
// tag, or with a packet shorter than the MAC addresses, it falls through
// to the plain copy at "plain_copy".
func wireFrameCopy(vlan asm.Instructions, scanLen int, checkCopy asm.Instructions) asm.Instructions {
	insns := append(asm.Instructions{}, vlan...)
	insns = append(insns,
		asm.JEq.Imm(asm.R2, 0, "plain_copy"),
		asm.JLT.Imm(asm.R9, 12, "plain_copy"),
		asm.LoadMem(asm.R1, asm.R10, -24, asm.DWord),
		asm.StoreMem(asm.R1, 12, asm.R2, asm.Half),
		asm.HostTo(asm.BE, asm.R3, asm.Half),
		asm.StoreMem(asm.R1, 14, asm.R3, asm.Half),
		// bpf_probe_read_kernel(scratch, 12, data): the MAC addresses
		asm.Mov.Imm(asm.R2, 12),
		asm.Mov.Reg(asm.R3, asm.R7),
		asm.FnProbeReadKernel.Call(),
	)
	insns = append(insns, checkCopy...)
	if rest := int32(scanLen - 16); rest > 0 {
		// bpf_probe_read_kernel(scratch + 16, min(len - 12, scanLen - 16), data + 12)
		insns = append(insns,
			asm.LoadMem(asm.R1, asm.R10, -24, asm.DWord),
			asm.Add.Imm(asm.R1, 16),
			asm.Mov.Reg(asm.R2, asm.R9),
			asm.Sub.Imm(asm.R2, 12),
			asm.JLE.Imm(asm.R2, rest, "vlan_rest_ok"),
			asm.Mov.Imm(asm.R2, rest),
			asm.Mov.Reg(asm.R3, asm.R7).WithSymbol("vlan_rest_ok"),
			asm.Add.Imm(asm.R3, 12),
			asm.FnProbeReadKernel.Call(),
		)
		insns = append(insns, checkCopy...)
	}
	return append(insns,
		asm.LoadMem(asm.R0, asm.R10, -24, asm.DWord),
		asm.Mov.Reg(asm.R1, asm.R9),
		asm.Add.Imm(asm.R1, 4),
		asm.JLE.Imm(asm.R1, int32(scanLen), "len_ok"),
		asm.Mov.Imm(asm.R1, int32(scanLen)),
		asm.Ja.Label("len_ok"),
	)
}

// origLenFromR8 loads the orig_len the packet prologue left in R8 into R1.
var origLenFromR8 = asm.Instructions{asm.Mov.Reg(asm.R1, asm.R8)}

// captureWithRingbuf is the tracing-mode capture epilogue: reserve a
// fixed-size slot in the BPF ringbuf, write metadata + copy packet
// bytes directly into the slot, then submit. This is the
// reserve+submit shape (one fewer memcpy than bpf_ringbuf_output, which
// internally memcpy's the data buffer into the reserved slot before
// commit).
//
// On-wire RawSample is the full reservation (metadataSize + maxCapLen
// bytes); the caplen field in the metadata header tells userspace how
// many of the trailing payload bytes are real (the producer always
// writes 8 + caplen useful bytes; the rest of the slot is unwritten
// memory but the ringbuf submit makes the entire reservation visible
// regardless).
//
// Stack layout assumptions on entry:
//
//	R6 = ctx (xdp_buff* or sk_buff*)
//	R7 = data start
//	R9 = pkt_len
//	origLen loads orig_len into R1 (from R8, or from the hold at a gated exit)
//	stack[-12] = canonical fexit action; stack[-48] = saved tracing args ptr
//
// Local stack slots used here:
//
//	stack[-8]  = u64 tag slot (low 32 bits = set-map value, 0 if none)
//	stack[-24] = u64 submit flag (emitWakeFlag)
//	stack[-32] = reserved-slot ptr (PTR_TO_MEM, mem_size = metadataSize + maxCapLen)
//	stack[-40] = u32 saved copy_size (preserved across the
//	             bpf_probe_read_kernel call, which clobbers R0..R5)
//
// Verifier acceptance hinges on the reserve size being a known
// compile-time constant — we always pass int32(metadataSize+maxCapLen)
// as an immediate, never a register-derived value. See
// docs/paper/PLAN_bpf_ringbuf risk register entry "Verifier rejects
// bpf_ringbuf_reserve with non-constant size".
func captureWithRingbuf(eventsFD, statsFD int, isFexit bool, maxCapLen int, packetID, origLen asm.Instructions) asm.Instructions {
	return captureWithRecord(eventsFD, statsFD, isFexit, maxCapLen, packetID, origLen, nil, 0, nil)
}

// captureWithRecord is captureWithRingbuf with a decision-state block:
// origLen (like packetID) loads into R1 and must not clobber R0 or R3.
// with a non-nil rec, the block (fixed by rec) goes between the metadata
// and the packet bytes, the mode byte carries capture.ModeRecordFlag and
// siteID goes into metadata byte 13. A nil rec and zero siteID emit
// exactly captureWithRingbuf's instructions. With RecordIdent the ident
// block (see emitIdentStash, which the caller ran) goes before the record's.
func captureWithRecord(eventsFD, statsFD int, isFexit bool, maxCapLen int, packetID, origLen asm.Instructions, rec *record.Layout, siteID uint8, snap *fieldSnap) asm.Instructions {
	if maxCapLen <= 0 {
		maxCapLen = defaultCapLen
	}
	dataOff := metadataSize + identSize()
	if rec != nil {
		dataOff += int32(rec.Size())
	}
	reserveSize := dataOff + int32(maxCapLen)

	insns := asm.Instructions{
		// --- kernel_ts_ns = bpf_ktime_get_ns() ---
		// Saved on stack before any other helper call so the R0
		// return from bpf_ringbuf_reserve doesn't clobber it.
		// stack[-56] is below the args[] slot at -48 used by fexit
		// for arg fetching.
		asm.FnKtimeGetNs.Call(),
		asm.StoreMem(asm.R10, -56, asm.R0, asm.DWord),

		// cpu_id at stack[-16] overwrites the filter scratch lookup
		// key (line above) — both are u32 and the key is dead after
		// the filter_result label.
		asm.FnGetSmpProcessorId.Call(),
		asm.StoreMem(asm.R10, -16, asm.R0, asm.Word),
	}
	insns = append(insns, emitShardedRBReserve(eventsFD, statsFD, reserveSize)...)
	if rec != nil {
		insns = append(insns, emitRecordBlock(rec, snap)...)
	}
	insns = append(insns, emitIdentCopy(asm.R0, metadataSize, asm.R10, identSlots)...)
	insns = append(insns,
		// --- Write kernel_ts_ns into slot[0..8] ---
		asm.LoadMem(asm.R1, asm.R10, -56, asm.DWord),
		asm.StoreMem(asm.R0, 0, asm.R1, asm.DWord),
	)

	// --- Write the packet id into slot[20..28] (packetID → R1) ---
	insns = append(insns, packetID...)
	insns = append(insns, asm.StoreMem(asm.R0, 20, asm.R1, asm.DWord))

	// --- Write action+mode metadata at slot[8..14] ---
	mode := int64(0)
	if isFexit {
		mode = 1
	}
	if rec != nil {
		mode = recordMode(uint8(mode))
	}
	mode = identMode(mode)
	if isFexit {
		insns = append(insns,
			asm.LoadMem(asm.R2, asm.R10, savedReturnSlot, asm.Word),
			asm.StoreMem(asm.R0, 8, asm.R2, asm.Word),
			asm.StoreImm(asm.R0, 12, mode, asm.Byte), // mode = 1 (exit)
		)
	} else {
		insns = append(insns,
			asm.StoreImm(asm.R0, 8, 0, asm.Word),
			asm.StoreImm(asm.R0, 12, mode, asm.Byte),
		)
	}
	insns = append(insns,
		asm.StoreImm(asm.R0, 13, int64(siteID), asm.Byte), // site_id (0 = legacy)
	)

	// --- copy_size = min(pkt_len, maxCapLen) → caplen field + save ---
	insns = append(insns,
		asm.Mov.Reg(asm.R3, asm.R9),
		asm.JLE.Imm(asm.R3, int32(maxCapLen), "rb_cap_ok"),
		asm.Mov.Imm(asm.R3, int32(maxCapLen)),
		asm.StoreMem(asm.R10, -40, asm.R3, asm.Word).WithSymbol("rb_cap_ok"),
		asm.StoreMem(asm.R0, 14, asm.R3, asm.Half),
	)

	// --- Write tag metadata at slot[16..20] (0 unless a set matched) ---
	// tagSlot is a full 8-byte slot; the low 32 bits go into the u32 field.
	insns = append(insns,
		asm.LoadMem(asm.R1, asm.R10, tagSlot, asm.DWord),
		asm.StoreMem(asm.R0, 16, asm.R1, asm.Word),
	)
	// --- orig_len at slot[28..32] (origLen → R1) ---
	insns = append(insns, origLen...)
	insns = append(insns, asm.StoreMem(asm.R0, 28, asm.R1, asm.Word))

	// --- bpf_probe_read_kernel(R0 + dataOff, copy_size, packet_ptr) ---
	insns = append(insns,
		asm.Mov.Reg(asm.R1, asm.R0), asm.Add.Imm(asm.R1, dataOff),
		asm.Mov.Reg(asm.R2, asm.R3),
		asm.Mov.Reg(asm.R3, asm.R7),
		asm.FnProbeReadKernel.Call(),
		asm.JNE.Imm(asm.R0, 0, "rb_copy_fail"),
	)

	// --- bpf_ringbuf_submit(reservation_ptr, ringbufSubmitFlag()) ---
	// Same flag plumbing as captureXDPNative — must honour
	// --no-wakeup uniformly across attach modes (the CLI flag
	// promises "every ringbuf submit", and the R22 sharded-ringbuf
	// hoist brought the tracing path under the same fast-reader as
	// XDP-native).
	insns = append(insns,
		asm.LoadMem(asm.R1, asm.R10, -32, asm.DWord),
		ringbufSubmitFlag(),
		asm.FnRingbufSubmit.Call(),
	)
	return insns
}

// buildArgFilter generates eBPF instructions to filter based on function arguments.
// Arguments are accessed from the fentry/fexit args array stored at stack[-48].
//
// The args array layout for fentry is:
//
//	args[0] = first parameter (xdp_buff *)
//	args[1] = second parameter
//	args[N] = N+1th parameter
//
// For each filter, we load the argument value and compare it.
// If any filter doesn't match, we jump to "exit".
// emitArgLoad loads a size-byte integer arg at base+offset into dst,
// sign-extending sub-word signed values to 64-bit. Byte/Half/Word loads
// zero-extend into dst; for signed params the LSh/ArSh pair widens the
// sign bit so JSLT/JSGT comparisons and int64 rendering are correct (e.g.
// int8 -1 loaded as 0xFF becomes 0xFFFFFFFFFFFFFFFF). Shared by the
// arg-filter gate and the arg-echo emitter so the sign-extend invariant
// lives in one place.
func emitArgLoad(dst, base asm.Register, offset int16, size uint32, signed bool) asm.Instructions {
	insns := asm.Instructions{asm.LoadMem(dst, base, offset, asmSizeFor(size))}
	return extendArg(insns, dst, size, signed)
}

func extendArg(insns asm.Instructions, dst asm.Register, size uint32, signed bool) asm.Instructions {
	if signed && size < 8 {
		shift := int32((8 - size) * 8)
		insns = append(insns, asm.LSh.Imm(dst, shift), asm.ArSh.Imm(dst, shift))
	}
	return insns
}

// emitIntArgLoad reads an integer argument or status field into R3. The verifier
// allows only u64-aligned offsets into the tracing args, so a non-zero offset
// shifts down from the whole word: the field must be unsigned and end at the top
// of the word, as status.flags does.
func emitIntArgLoad(base asm.Register, index int, offset, size uint32, signed bool) asm.Instructions {
	if offset != 0 {
		return asm.Instructions{
			asm.LoadMem(asm.R3, base, int16(index*8), asm.DWord),
			asm.RSh.Imm(asm.R3, int32(offset*8)),
		}
	}
	return emitArgLoad(asm.R3, base, int16(index*8), size, signed)
}

// asmSizeFor maps a 1/2/4/8-byte width to the matching load/store size.
func asmSizeFor(n uint32) asm.Size {
	switch n {
	case 1:
		return asm.Byte
	case 2:
		return asm.Half
	case 4:
		return asm.Word
	}
	return asm.DWord
}

// argMemberTmp is an eight-byte scratch slot below the set key buffer.
// Individual pointer reads use it; it is never live across packet filtering.
const argMemberTmp = -128

// emitArgPointerLoad returns the raw pointer in R3, preserving R6-R9.
func emitArgPointerLoad(index int, fail string) asm.Instructions {
	return asm.Instructions{
		// Direct ctx loads try to translate a program-defined struct to a
		// vmlinux type. GetFuncArg retrieves the raw pointer without that cast.
		asm.LoadMem(asm.R1, asm.R10, -48, asm.DWord),
		asm.Mov.Imm(asm.R2, int32(index)),
		// Kernels before 6.3 (6.1.y before 6.1.100) check the output slot as a
		// read, so initialise it. cilium/ebpf cannot marshal an 8-byte StoreImm.
		asm.StoreImm(asm.R10, argMemberTmp, 0, asm.Word),
		asm.StoreImm(asm.R10, argMemberTmp+4, 0, asm.Word),
		asm.Mov.Reg(asm.R3, asm.R10),
		asm.Add.Imm(asm.R3, argMemberTmp),
		asm.FnGetFuncArg.Call(),
		asm.JNE.Imm(asm.R0, 0, fail),
		asm.LoadMem(asm.R3, asm.R10, argMemberTmp, asm.DWord),
	}
}

// emitArgMemberLoad returns the scalar in R3, preserving R6-R9. Both a null
// pointer and a failed kernel read take the caller's failure branch.
func emitArgMemberLoad(index int, offset, size uint32, signed bool, fail string) asm.Instructions {
	insns := emitArgPointerLoad(index, fail)
	insns = append(insns,
		asm.JEq.Imm(asm.R3, 0, fail),
		asm.Add.Imm(asm.R3, int32(offset)),
		asm.Mov.Reg(asm.R1, asm.R10),
		asm.Add.Imm(asm.R1, argMemberTmp),
		asm.Mov.Imm(asm.R2, int32(size)),
		asm.FnProbeReadKernel.Call(),
		asm.JNE.Imm(asm.R0, 0, fail),
	)
	return append(insns, emitArgLoad(asm.R3, asm.R10, argMemberTmp, size, signed)...)
}

func buildArgFilter(filters []filter.ArgFilter, snap *fieldSnap) asm.Instructions {
	if len(filters) == 0 {
		return nil
	}
	if snap != nil {
		return buildRecordingArgFilter(filters, snap)
	}

	var insns asm.Instructions
	// Integer loads preserve R2. Member reads restore it after the helper call.
	insns = append(insns, asm.LoadMem(asm.R2, asm.R10, -48, asm.DWord))

	for _, f := range filters {
		if f.Pointer {
			insns = append(insns, emitArgPointerLoad(f.ParamIndex, "exit")...)
			insns = append(insns, asm.LoadMem(asm.R2, asm.R10, -48, asm.DWord))
		} else if f.Deref {
			insns = append(insns, emitArgMemberLoad(f.ParamIndex, f.Offset, f.ParamSize, f.Signed, "exit")...)
			insns = append(insns, asm.LoadMem(asm.R2, asm.R10, -48, asm.DWord))
		} else {
			insns = append(insns, emitIntArgLoad(asm.R2, f.ParamIndex, f.Offset, f.ParamSize, f.Signed)...)
		}
		insns = append(insns, emitArgCompare(f)...)
	}

	return insns
}

// emitArgCompare jumps to "exit" when R3 (the loaded argument value) fails
// filter f. R3 is preserved.
func emitArgCompare(f filter.ArgFilter) asm.Instructions {
	jLT, jGT, jGE := asm.JLT, asm.JGT, asm.JGE
	if f.Signed {
		jLT, jGT, jGE = asm.JSLT, asm.JSGT, asm.JSGE
	}
	var insns asm.Instructions
	switch f.Op {
	case filter.OpEqual:
		insns = appendCmpJump(insns, asm.JNE, f.Value)
	case filter.OpNotEqual:
		insns = appendCmpJump(insns, asm.JEq, f.Value)
	case filter.OpGreaterEqual:
		insns = appendCmpJump(insns, jLT, f.Value)
	case filter.OpLess:
		insns = appendCmpJump(insns, jGE, f.Value)
	case filter.OpLessEqual:
		insns = appendCmpJump(insns, jGT, f.Value)
	case filter.OpRange:
		insns = appendCmpJump(insns, jLT, f.Value)
		insns = appendCmpJump(insns, jGT, f.MaxValue)
	}
	return insns
}

// buildRecordingArgFilter reads each deduplicated field once, runs all of
// its comparisons on that read, and snapshots it once, so the recorded value
// is the value every condition on the field tested, not a later re-read.
func buildRecordingArgFilter(filters []filter.ArgFilter, snap *fieldSnap) asm.Instructions {
	// Group on the field itself, not its snapshot slot: fields missing from
	// the layout all have slot -1 but are different reads.
	type field struct {
		index        int
		deref, ptr   bool
		offset, size uint32
		signed       bool
	}
	type group struct {
		rep   filter.ArgFilter
		conds []filter.ArgFilter
	}
	var order []field
	groups := map[field]*group{}
	for _, f := range filters {
		k := field{f.ParamIndex, f.Deref, f.Pointer, f.Offset, f.ParamSize, f.Signed}
		g := groups[k]
		if g == nil {
			g = &group{rep: f}
			groups[k] = g
			order = append(order, k)
		}
		g.conds = append(g.conds, f)
	}
	insns := asm.Instructions{asm.LoadMem(asm.R2, asm.R10, -48, asm.DWord)}
	for _, k := range order {
		g := groups[k]
		f := g.rep
		off := snap.off(f.ParamIndex, f.Deref, f.Pointer, f.Offset, f.ParamSize, f.Signed)
		switch {
		case f.Pointer:
			insns = append(insns, emitArgPointerLoad(f.ParamIndex, "exit")...)
		case f.Deref:
			insns = append(insns, emitArgMemberLoad(f.ParamIndex, f.Offset, f.ParamSize, f.Signed, "exit")...)
		default:
			insns = append(insns, emitIntArgLoad(asm.R2, f.ParamIndex, f.Offset, f.ParamSize, f.Signed)...)
		}
		// Snapshot the single read (emitSnapStore reloads R3 and R2), then run
		// every condition on that value.
		if off >= 0 {
			insns = append(insns, emitSnapStore(snap.fd, snap.key, off)...)
		} else {
			insns = append(insns, asm.LoadMem(asm.R2, asm.R10, -48, asm.DWord))
		}
		for _, c := range g.conds {
			insns = append(insns, emitArgCompare(c)...)
		}
	}
	return insns
}

// setKeyBase is the stack offset of the set-filter key buffer:
// fp-120..fp-57, sized for setmap.MaxKeySize (64 B). It is written and
// consumed strictly before runFilter jumps into the packet filter, whose
// kunai codegen owns everything at/below KunaiStackTop (-56) — temporal
// reuse, not a partition (see the stack layout comment above).
const setKeyBase = -120

// emitSetFilters emits one pinned-map membership check per set filter:
// zero the key buffer (hash maps hash every key byte including padding,
// and the verifier requires the full key range initialized), build each
// key field from the target function's args, then bpf_map_lookup_elem —
// a NULL result jumps to "exit" (skip capture), so multiple sets and
// plain arg-filters AND together naturally.
// emitSetFilters builds each set key and looks it up. When recording (snap
// != nil), a key field whose record slot was already read — by an argument
// filter or an earlier set — is loaded back from the snapshot instead of
// re-read, so every field is read exactly once and the recorded value is the
// one the key used. written tracks which slots already hold their single
// read; emitSetFilters adds to it.
func emitSetFilters(sets []filter.SetFilter, snap *fieldSnap, written map[int16]bool, slots *pktSetSlots) asm.Instructions {
	var insns asm.Instructions
	for _, s := range sets {
		// Only zero the key buffer when the fields leave padding gaps: hash
		// maps hash every key byte, and the verifier requires the full key
		// range initialized. Gapless keys (every scalar key, and structs
		// that tile [0,KeySize)) have every byte overwritten by the field
		// stores below, so the zeroing is pure per-packet waste there.
		if keyHasGaps(s) {
			// No 64-bit store-immediate in the BPF ISA — zero via a register.
			insns = append(insns, asm.Mov.Imm(asm.R3, 0))
			for off := 0; off < int(s.KeySize); off += 8 {
				insns = append(insns, asm.StoreMem(asm.R10, int16(setKeyBase+off), asm.R3, asm.DWord))
			}
		}

		// R2 = tracing args ptr (reload per set: lookup clobbers R0-R5, and
		// no callee-saved register is free — R6-R9 hold the capture prelude).
		insns = append(insns, asm.LoadMem(asm.R2, asm.R10, -48, asm.DWord))
		for _, f := range s.Fields {
			off := int16(-1)
			if snap != nil {
				off = snap.off(f.ParamIdx, f.Deref, false, f.Offset, f.ParamSize, f.ParamSigned)
			}
			switch {
			case off >= 0 && written[off]:
				// Reuse the single read that an argument filter or an earlier
				// set already snapshotted for this field (R2 restored).
				insns = append(insns, emitSnapLoad(snap.fd, snap.key, off)...)
			case f.Deref:
				// Load at param width, sign-extending signed params so a
				// narrow negative arg fills the wider key field the same way a
				// signed value written into the map would (ParamSize <=
				// FieldSize is enforced at resolve time); store at field width.
				insns = append(insns, emitArgMemberLoad(f.ParamIdx, f.Offset, f.ParamSize, f.ParamSigned, "exit")...)
				insns = append(insns, asm.LoadMem(asm.R2, asm.R10, -48, asm.DWord))
			default:
				insns = append(insns, emitIntArgLoad(asm.R2, f.ParamIdx, f.Offset, f.ParamSize, f.ParamSigned)...)
			}
			if off >= 0 && !written[off] {
				insns = append(insns, emitSnapStore(snap.fd, snap.key, off)...)
				written[off] = true
			}
			insns = append(insns, asm.StoreMem(asm.R10, int16(setKeyBase+int(f.FieldOff)), asm.R3, asmSizeFor(f.FieldSize)))
		}

		insns = append(insns, emitSetLookup(setMapFD(s.Map), setKeyBase, int(s.TagWidth), s.StateOff, slots.tagStore(s.SetName))...)
	}
	return insns
}

// setMapFD is a --set map's FD; tests replace it to build set filters
// without creating maps.
var setMapFD = (*ebpf.Map).FD

// tagSlot holds the matched set's value (the tag) between the set lookup
// and the capture epilogue that writes it into the metadata. It is a full
// 8-byte slot at -8 (a sub-register 4-byte stack fill is rejected by the
// 6.1 verifier as "invalid size of register fill"), used by nobody else:
// clear of the pkt-key buffer ([-40,-24)), the epilogue slots
// (-16/-32/-40/-48/-56), and kunai's region (KunaiStackTop=-56). Always
// zeroed in the prelude so the no-set path yields tag 0.
const tagSlot = -8

// emitTagSlotZero defaults tagSlot to 0 (no 64-bit store-immediate in the
// BPF ISA, so zero via a register).
func emitTagSlotZero() asm.Instructions {
	return asm.Instructions{
		asm.Mov.Imm(asm.R3, 0),
		asm.StoreMem(asm.R10, tagSlot, asm.R3, asm.DWord),
	}
}

// emitSetLookup emits the shared membership tail: look the pinned map
// (mapFD) up with the key at R10+keyOff; a NULL result jumps to "exit"
// (skip capture), so stacked lookups AND together. When the value layout
// carries a state field (stateOff >= 0), a non-active entry (state != 0,
// i.e. capped/finalized) is treated as a miss too — the kernel stops
// producing records the moment the capture process parks the entry,
// without the entry being deleted. On a hit with a tag store it copies the tag (tagSize
// bytes at value offset 0) into tagSlot so the capture epilogue can
// carry it out; stacked lookups store in source order, so the last
// matched set wins. tagSize is the value's tag field width (1/2/4/8);
// narrow loads zero-extend and an 8-byte tag keeps only its low 32 bits
// when written to the u32 metadata field. Clobbers R0-R5. Shared by the
// arg-based emitSetFilters and the packet-based emitPktSetLookups
// (setslots.go).
func emitSetLookup(mapFD int, keyOff int16, tagSize, stateOff int, tagStore asm.Instructions) asm.Instructions {
	insns := asm.Instructions{
		asm.LoadMapPtr(asm.R1, mapFD),
		asm.Mov.Reg(asm.R2, asm.R10),
		asm.Add.Imm(asm.R2, int32(keyOff)),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "exit"),
	}
	if stateOff >= 0 {
		insns = append(insns,
			asm.LoadMem(asm.R1, asm.R0, int16(stateOff), asm.Byte),
			asm.JNE.Imm(asm.R1, 0, "exit"),
		)
	}
	if len(tagStore) == 0 {
		return insns
	}
	// R0 = value ptr (non-NULL past the jump). Read the tag only for the
	// exact loadable widths; an externally-pinned map with an odd value
	// size (3/5/6/7) would over-read (asmSizeFor rounds up to DWord) and
	// fail the verifier, so such a hit contributes tag 0. Either way this
	// matched set WRITES tagSlot, so last-match-wins stays deterministic:
	// an odd-sized last set does not silently inherit an earlier set's tag.
	// Narrow loads zero-extend R1, so the DWord store is correct for all.
	switch tagSize {
	case 1, 2, 4, 8:
		insns = append(insns, asm.LoadMem(asm.R1, asm.R0, 0, asmSizeFor(uint32(tagSize))))
	default:
		insns = append(insns, asm.Mov.Imm(asm.R1, 0))
	}
	insns = append(insns, tagStore...)
	return insns
}

// keyHasGaps reports whether the set's key has any byte not covered by a
// field (padding), which must be zeroed for a correct hash lookup. Fields
// are laid out in ascending offset order by resolution.
func keyHasGaps(s filter.SetFilter) bool {
	var covered uint32
	for _, f := range s.Fields {
		if f.FieldOff != covered {
			return true // hole before this field
		}
		covered += f.FieldSize
	}
	return covered != s.KeySize // trailing padding
}

// appendCmpJump appends a conditional jump-to-exit comparing R3 against value.
// Uses an immediate operand when the value fits in int32, otherwise loads into R4.
func appendCmpJump(insns asm.Instructions, op asm.JumpOp, value uint64) asm.Instructions {
	if value <= 0x7FFFFFFF {
		return append(insns, op.Imm(asm.R3, int32(value), "exit"))
	}
	return append(insns,
		asm.LoadImm(asm.R4, int64(value), asm.DWord),
		op.Reg(asm.R3, asm.R4, "exit"),
	)
}
