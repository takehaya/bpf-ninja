package program

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync/atomic"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/hook"
	"github.com/takehaya/bpf-ninja/internal/record"
	"github.com/takehaya/bpf-ninja/internal/setmap"
	"github.com/takehaya/bpf-ninja/pkg/kunai/ast"
	"github.com/takehaya/bpf-ninja/pkg/kunai/codegen"
	"golang.org/x/sys/unix"
)

// --stat counts the matching calls of each target in per-CPU maps. Every observed (program, function) has a slot, its
// key in the table, for as long as the probe lives. The values are never
// reset, so a slot is not given to a second target, not even after a failed
// attach or a rollback.

// StatFollowerSlots is the number of slots reserved for programs loaded after
// the start, when the run follows a hook.
const StatFollowerSlots = followerSnapKeys

// noPacketLabel starts the block that counts a call without a packet.
const noPacketLabel = "stat_no_packet"

// ErrStatSlotsUsed is returned for a follower when every slot has been given
// out.
var ErrStatSlotsUsed = fmt.Errorf("all %d counter slots for functions of programs loaded later are used", StatFollowerSlots)

// StatValue assigns one Kunai result to a sum column.
type StatValue struct {
	Column int
	Expr   *ast.ArithExpr
}

func signedValue(e *ast.ArithExpr) bool {
	return e != nil && (e.Negative || e.Op == ast.ArithSub || signedValue(e.Left) || signedValue(e.Right))
}

// StatSpec describes one table. Column indices are local to the table.
// StatArgs in the target filters numbers columns across all tables.
type StatSpec struct {
	MaxEntries int // key rows across all slots, zero selects the table default
	Columns    []string
	Forms      []string // empty or "sum" for sums
	By         string
	Field      *ast.ArithExpr
	Values     []StatValue
}

type statTable struct {
	// columns names the sums after the call count.
	columns        []string
	forms          []string
	offsets        []int16
	lost, negative []int16
	initial        [][]byte
	sparse         *ebpf.MapSpec // one userspace-seeded hash entry per injected load
	group          *statGrouping
	// args describes which columns sum arguments. The offsets, widths and
	// signs themselves come from each target, including later loads.
	args                  map[int]filter.StatArg
	values                codegen.ValueSlots
	expressions           []StatValue
	packets               map[int]bool // which columns use Kunai results
	missing               []int16      // byte offset of each missing count, zero for infallible sums
	table                 *ebpf.Map
	tableFD               int
	columnBase, valueBase int    // first argument index and first Kunai result
	suffix                string // unique branch labels for later tables
}

type statRun struct {
	stopFD    int // only inject-run needs a final snapshot while still attached
	captureOn *ebpf.Map
	tables    []*statTable
	aux       *ebpf.Map // calls without a readable packet
	auxFD     int
	// packetFree is set when neither the filter nor a column reads the
	// packet: the observers then skip the packet prologue and count calls
	// without a packet too.
	packetFree   bool
	copiesPacket bool // a scratch read can fail even if the prologue cannot exit
	// next is the slot of the next follower, limit the number of slots.
	next, limit int
	budget      *StatBudget
	mapBytes    uint64 // maximum per-CPU table storage, summed for the memory check

	readBytes uint64 // estimated space for a full reading, including previous values
	keyState  []byte // shared with observers that insert keys
	slots     map[int]*statSlot
}

// statSlot is what the probe knows of one attached target.
type statSlot struct {
	observer *ebpf.Program
	signed   [][]bool
	misses   uint64 // recursion_misses from earlier observers of this slot
	// noPacket is set when the prologue or scratch copy can fail.
	noPacket bool
}

// StatSample is one reading of a slot. Each slice has one value per possible
// CPU.
type StatSample struct {
	// With by, Keys holds the per-key counters instead of Calls, Columns and Missing.
	Keys           map[StatKey]StatSample
	Dynamic        bool  // the observer discovers keys at run time
	KeyLimit       int   // nonzero if the table cannot hold all keys
	OnlyOther      bool  // no room for this later slot in this table
	InsertFailures int64 // failed BPF insertions, excluding races
	Calls          []uint64
	Extremes       map[int]*StatExtreme
	Buckets        [][][]uint64 // per column, bucket, CPU
	Columns        [][]uint64   // in the order of the columns given to LoadStat
	Missing        [][]uint64   // per column, nil at columns that cannot fail
	Signed         []bool       // interpret each CPU's change as signed for this column
	// NoPacket counts the calls that ended without a packet; nil for a target
	// where that cannot happen or where such calls are in Calls.
	NoPacket []uint64
	// RecursionMisses counts the calls the kernel did not pass to the
	// observer because it was already running on that CPU.
	RecursionMisses uint64
}

// StatExtreme is a cumulative minimum or maximum, already combined
// across CPUs. A missing value is distinct from zero and MaxUint64.
type StatExtreme struct {
	Form           string
	Value          uint64
	Valid          bool
	Lost, Negative []uint64
}

func (e *StatExtreme) observe(v uint64) {
	if !e.Valid || e.Form == "min" && v < e.Value || e.Form == "max" && v > e.Value {
		e.Value, e.Valid = v, true
	}
}

// LoadStat attaches observers that count the calls of each target that match
// stage's filter and sum lengths, packet expressions or arguments. Target i counts in
// slot i. Following site keys requires the site list of each injected load.
func LoadStat(targets []attach.Target, stage Stage, filters []filter.TargetFilters, useDSL bool, sets []*setmap.Set, following bool) (*Probe, error) {
	probe, needsScratch, err := planStat(targets, stage, filters, useDSL, sets)
	if err != nil {
		return nil, err
	}
	if err := probe.createStatMaps(targets, filters, following, needsScratch); err != nil {
		_ = probe.Close()
		return nil, err
	}
	if probe.extensionGuard, err = attach.NewExtensionGuard(); err != nil {
		_ = probe.Close()
		return nil, err
	}
	if err := probe.attachTargets(probe.plan, targets, filters, nil); err != nil {
		_ = probe.Close()
		return nil, err
	}
	return probe, nil
}

// InjectedStatCheck models one probe during replacement, without creating
// kernel objects. Give all probes a copy of the same supervisor budget.
type InjectedStatCheck struct {
	Stage Stage
	plan  *attachPlan
}

// Check validates one load. The first pays for the shared maps. Later loads
// resolve their own keys and reserve one row per sparse table.
func (c *InjectedStatCheck) Check(t attach.Target, tf filter.TargetFilters, sites []uint32) error {
	if c.plan != nil {
		if err := c.plan.checkFollowerHook(t); err != nil {
			return err
		}
		run := c.plan.stat
		if run.next >= run.limit {
			return ErrStatSlotsUsed
		}
		maps, reads := run.mapBytes, run.readBytes
		if err := run.prepareFollower(run.next, t, sites); err != nil {
			run.keepBudget(maps, reads)
			return err
		}
		run.next++
		return nil
	}
	stage := c.Stage
	stage.StatSites = [][]uint32{sites}
	targets, filters := []attach.Target{t}, []filter.TargetFilters{tf}
	probe, needsScratch, err := planStat(targets, stage, filters, true, nil)
	if err != nil {
		return err
	}
	probe.plan.checkOnly = true
	if err = probe.createStatMaps(targets, filters, true, needsScratch); err != nil {
		if probe.plan.stat != nil {
			probe.plan.stat.keepBudget(0, 0)
		}
		return err
	}
	c.plan = probe.plan
	return nil
}

func planStat(targets []attach.Target, stage Stage, filters []filter.TargetFilters, useDSL bool, sets []*setmap.Set) (*Probe, bool, error) {
	stages, _, err := checkCaptureShape(targets, []Stage{stage}, filters, nil)
	if err != nil {
		return nil, false, err
	}
	progType := targets[0].EffectiveHookType()
	h, err := sharedTargetHook(targets, progType)
	if err != nil {
		return nil, false, err
	}
	comp, isFexit, needsScratch, err := compileStages(stages, useDSL, progType, sets)
	if err != nil {
		return nil, false, err
	}
	probe := &Probe{IsFexit: isFexit, Warnings: comp[0].out.Warnings}
	probe.plan = &attachPlan{hook: h, stages: stages, comp: comp, slots: len(targets)}
	return probe, needsScratch, nil
}

func (st *statTable) targetArgs(all map[int]filter.StatArg) map[int]filter.StatArg {
	var args map[int]filter.StatArg
	for i := range st.columns {
		if a, ok := all[st.columnBase+i]; ok {
			if args == nil {
				args = make(map[int]filter.StatArg)
			}
			args[i] = a
		}
	}
	return args
}

func (p *Probe) bindStatValues(st *statTable) error {
	st.values = p.plan.comp[0].out.Values
	st.packets = make(map[int]bool)
	for j, v := range st.expressions {
		i := v.Column
		_, arg := st.args[i]
		if i < 0 || i >= len(st.columns) || arg || st.packets[i] {
			return fmt.Errorf("invalid packet sum index %d", i)
		}
		if st.values.MaxFieldBits[st.valueBase+j] > 64 {
			return fmt.Errorf("column %s: slice the field to at most 64 bits", st.columns[i])
		}
		st.packets[i] = true
		if st.form(i) == "sum" && st.values.MaxFieldBits[st.valueBase+j] == 64 {
			p.Warnings = append(p.Warnings, fmt.Sprintf("stat: %s adds 64-bit values; overflow between readings cannot be detected", st.columns[i]))
		}
	}
	return nil
}

func (p *Probe) createStatMaps(targets []attach.Target, filters []filter.TargetFilters, following, needsScratch bool) error {
	plan := p.plan
	specs := plan.stages[0].Stats
	if len(specs) == 0 {
		return errors.New("no counter tables")
	}
	sites := slices.ContainsFunc(specs, func(s StatSpec) bool { return s.By == "arg:site" })
	slots := recordSnapshotEntries(targets, following && (!sites || plan.stages[0].InjectedStat))
	st := &statRun{
		budget: plan.stages[0].StatBudget, next: plan.slots, limit: slots, slots: map[int]*statSlot{},
		packetFree:   plan.eventsFD == 0 && !readsPacket(plan.comp[0].out),
		copiesPacket: needsScratch,
	}
	plan.stat = st
	if plan.eventsFD != 0 {
		if err := plan.comp[0].keepCaptureTag(filters); err != nil {
			return err
		}
	}
	var args map[int]filter.StatArg
	if len(filters) > 0 {
		args = filters[0].StatArgs
	}
	col, value := 0, 0
	for i, spec := range specs {
		if len(spec.Forms) != 0 && len(spec.Forms) != len(spec.Columns) {
			return errors.New("wrong number of column forms")
		}
		t := &statTable{forms: spec.Forms, columns: spec.Columns, expressions: spec.Values, columnBase: col, valueBase: value}
		t.args = t.targetArgs(args)
		if i > 0 {
			t.suffix = fmt.Sprintf("_t%d", i+1)
		}
		if err := p.bindStatValues(t); err != nil {
			return err
		}
		col += len(spec.Columns)
		value += len(spec.Values)
		group, err := plan.statGrouping(spec, value, targets, filters)
		if err != nil {
			return err
		}
		if spec.Field != nil {
			value++
		}
		t.group = group
		st.packetFree = st.packetFree && !t.needsLength()
		st.tables = append(st.tables, t)
		if err := p.createStatTable(t, i+1, slots); err != nil {
			return err
		}
	}
	for i := range args {
		if i < 0 || i >= col {
			return fmt.Errorf("argument sum index %d outside %d columns", i, col)
		}
	}
	if plan.checkOnly {
		return p.createStatShared(slots, needsScratch)
	}
	if err := p.createKeyState(); err != nil {
		return err
	}
	// Seed all initial targets before any of their observers are bound.
	warnings, err := p.refreshTags(true)
	if err != nil {
		return err
	}
	p.Warnings = append(p.Warnings, warnings...)
	return p.createStatShared(slots, needsScratch)
}

func (p *Probe) createStatTable(st *statTable, number, slots int) error {
	spec := st.mapSpec(slots)
	spec.Name = fmt.Sprintf("ninja_table_%d", number)
	if st.group != nil {
		p.plan.stat.prepareGroup(st.group, spec)
	} else if p.plan.stages[0].InjectedStat {
		// Keep the slot limit, but allocate per-CPU values only as loads arrive.
		spec.Type, spec.Flags = ebpf.PerCPUHash, unix.BPF_F_NO_PREALLOC
		row := *spec
		row.MaxEntries = 1
		st.sparse = &row
	}
	estimate := *spec
	if st.sparse != nil {
		estimate.MaxEntries = uint32(p.plan.slots)
	}
	size, err := p.checkStatMemory(&estimate)
	if err != nil || p.plan.checkOnly {
		return err
	}
	if st.table, err = p.newStatMap(spec); err != nil {
		return fmt.Errorf("%w (%s)", err, size)
	}
	st.tableFD = st.table.FD()
	if st.sparse != nil || slices.Contains(st.forms, "min") && !st.dynamic() {
		cpus, err := ebpf.PossibleCPU()
		if err != nil {
			return err
		}
		row := make([]byte, spec.ValueSize)
		for i, f := range st.forms {
			if f == "min" {
				binary.NativeEndian.PutUint64(row[st.offsets[i]:], ^uint64(0))
			}
		}
		st.initial = make([][]byte, cpus)
		for cpu := range st.initial {
			st.initial[cpu] = row
		}
	}
	if st.group != nil {
		return st.seed()
	}
	for slot := range p.plan.slots {
		if err := st.initSlot(slot); err != nil {
			return err
		}
	}
	return nil
}

// Initialize a slot exactly once, before the observer can run.
func (st *statTable) initSlot(slot int) error {
	if st.initial == nil {
		return nil
	}
	return st.table.Update(uint32(slot), st.initial, ebpf.UpdateAny)
}

// All tables share a single packet prologue and quiescence barrier.
func (p *Probe) createStatShared(slots int, needsScratch bool) error {
	plan, st := p.plan, p.plan.stat
	var err error
	aux := &ebpf.MapSpec{Name: "ninja_table_aux", Type: ebpf.PerCPUArray, KeySize: 4, ValueSize: 8, MaxEntries: uint32(slots)}
	if !st.packetFree && st.budget != nil {
		if _, err = p.checkStatMemory(aux); err != nil {
			return err
		}
	}
	if plan.checkOnly {
		return nil
	}
	if !st.packetFree {
		if st.aux, err = p.newStatMap(aux); err != nil {
			return err
		}
		st.auxFD = st.aux.FD()
	}
	if plan.eventsFD != 0 {
		// The capture already owns the scratch, nhoff and barrier maps.
		st.captureOn, err = p.newStatMap(&ebpf.MapSpec{Name: "ninja_capture_on", Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1})
		if err != nil {
			return err
		}
		return p.SetStatCapture(true)
	}
	if needsScratch {
		label, _ := tracingLabel(p.IsFexit)
		if plan.scratchFD, err = p.createScratch(label); err != nil {
			return err
		}
	}
	if plan.hook.Kind == hook.KindFlowDissector && p.IsFexit && !st.packetFree {
		if plan.nhoffFD, err = p.createFlowDissectorNhoff(plan.slots); err != nil {
			return err
		}
	}
	// A counting probe has no rings, so Barrier gets a map-in-map of its own.
	inner := &ebpf.MapSpec{Name: "ninja_stat_in", Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1}
	innerMap, err := p.newStatMap(inner)
	if err != nil {
		return err
	}
	outer, err := p.newStatMap(&ebpf.MapSpec{
		Name: "ninja_stat_wait", Type: ebpf.ArrayOfMaps, KeySize: 4, ValueSize: 4, MaxEntries: 1, InnerMap: inner,
	})
	if err != nil {
		return err
	}
	p.EventsMap, p.InnerMaps = outer, []*ebpf.Map{innerMap}
	if plan.stages[0].InjectedStat {
		st.stopFD = innerMap.FD()
	}
	return nil
}

// SetStatCapture switches only record export. The same probes and
// counters stay attached across changes.
func (p *Probe) SetStatCapture(on bool) error {
	if p.plan == nil || p.plan.stat == nil || p.plan.stat.captureOn == nil {
		return errors.New("no capture with counters")
	}
	var value uint32
	if on {
		value = 1
	}
	return p.plan.stat.captureOn.Update(uint32(0), value, ebpf.UpdateAny)
}

func (p *Probe) newStatMap(spec *ebpf.MapSpec) (*ebpf.Map, error) {
	m, err := ebpf.NewMap(spec)
	if err != nil {
		return nil, fmt.Errorf("creating counter map %s: %w", spec.Name, err)
	}
	p.maps = append(p.maps, m)
	return m, nil
}

// HistBuckets includes zero, bit lengths 1..64 and a separate negative count.
const HistBuckets = 66

func (st *statTable) form(i int) string {
	if len(st.forms) == 0 || st.forms[i] == "" {
		return "sum"
	}
	return st.forms[i]
}

// Lay out the fields once for the BTF type, the observer and the reader.
func (st *statTable) mapSpec(slots int) *ebpf.MapSpec {
	u64 := &btf.Int{Name: "__u64", Size: 8}
	u32 := &btf.Int{Name: "__u32", Size: 4}
	value := &btf.Struct{Name: "ninja_stat_value"}
	add := func(name string, n uint32) int16 {
		off := value.Size
		var typ btf.Type = u64
		if n > 1 {
			typ = &btf.Array{Type: u64, Index: u32, Nelems: n}
		}
		value.Members = append(value.Members, btf.Member{Name: name, Type: typ, Offset: btf.Bits(off * 8)})
		value.Size += 8 * n
		return int16(off)
	}
	add("calls", 1)
	st.offsets = make([]int16, len(st.columns))
	st.missing = make([]int16, len(st.columns))
	st.lost, st.negative = make([]int16, len(st.columns)), make([]int16, len(st.columns))
	for i, name := range st.columns {
		n := uint32(1)
		if st.form(i) == "hist" {
			n = HistBuckets
		}
		st.offsets[i] = add(name, n)
	}
	for i, name := range st.columns {
		if st.packets[i] || st.args[i].Param.Deref {
			st.missing[i] = add(name+"_missing", 1)
		}
		if st.form(i) == "min" || st.form(i) == "max" {
			st.lost[i] = add(name+"_lost", 1)
			st.negative[i] = add(name+"_negative", 1)
		}
	}
	return &ebpf.MapSpec{Type: ebpf.PerCPUArray, KeySize: 4, ValueSize: value.Size, MaxEntries: uint32(slots), Key: u32, Value: value}
}

// readsPacket reports whether a compiled filter needs anything the packet
// prologue provides. A filter that reads no packet bytes can still use the
// packet length, which the prologue leaves in a register.
func readsPacket(out codegen.Output) bool {
	if len(out.Main) == 0 {
		return false
	}
	return !out.Capture.NoPacketRead || slices.ContainsFunc(out.Main, func(ins asm.Instruction) bool {
		return ins.Src >= asm.R6 && ins.Src <= asm.R9 || ins.Dst >= asm.R6 && ins.Dst <= asm.R9
	})
}

// packetFree reports whether the plan's observers count without looking at
// the packet.
func (plan *attachPlan) packetFree() bool { return plan.stat != nil && plan.stat.packetFree }

// buildStatInsns builds the observer that counts the matching calls of the
// target at slot.
func (plan *attachPlan) buildStatInsns(h *hook.Hook, c compiledStage, site targetSite, isFexit bool, returnOffset int16) (asm.Instructions, error) {
	st := plan.stat
	tf, slot := site.filters, site.counter
	// The packet-free head only saves the arguments pointer, for the argument
	// filters and the return value.
	insns := asm.Instructions{asm.StoreMem(asm.R10, -48, asm.R1, asm.DWord)}
	noPacket := false
	if !st.packetFree {
		prologue, err := h.PacketPrologue()
		if err != nil {
			return nil, err
		}
		insns, noPacket = redirectStatExits(prologue, noPacketLabel)
	}
	if isFexit {
		insns = append(insns, loadSavedReturn(returnOffset)...)
	}
	body, err := buildFilterBody(h, c.out, tf, plan.scratchFD, c.slots, c.pktRefs, site.snap, noPacketLabel)
	if err != nil {
		return nil, err
	}
	insns = append(insns, body...)
	insns = append(insns, emitTagBarrier(plan.gateFD)...)
	add, err := st.emitTables(h, isFexit, slot, tf.StatArgs)
	if err != nil {
		return nil, err
	}
	insns = append(insns, add...)
	if st.captureOn != nil {
		ident, err := emitIdentStash(h)
		if err != nil {
			return nil, err
		}
		// A failed identity read loses a counted packet before reservation.
		ident, _ = redirectStatExits(ident, "rb_copy_count")
		insns = append(insns, plan.emitStatCapture(c, site, isFexit, ident)...)
	}
	if noPacket || st.copiesPacket {
		count := emitCounterInc(st.auxFD, uint32(slot), "exit")
		count[0] = count[0].WithSymbol(noPacketLabel)
		if st.captureOn == nil { // Capture terminals already jump to exit.
			insns = append(insns, asm.Ja.Label("exit"))
		}
		insns = append(insns, count...)
	}
	if st.stopFD != 0 {
		insns = append(injectedStatGuard(st.stopFD), insns...)
	}
	return finishProgram(insns, c.out, 0), nil
}

// Count before checking the switch or reserving ring space. Every enabled
// call reaches exactly one of the ordinary capture accounting terminals.
func (plan *attachPlan) emitStatCapture(c compiledStage, site targetSite, isFexit bool, ident asm.Instructions) asm.Instructions {
	ins := asm.Instructions{
		asm.StoreImm(asm.R10, -16, 0, asm.Word),
		asm.LoadMapPtr(asm.R1, plan.stat.captureOn.FD()),
		asm.Mov.Reg(asm.R2, asm.R10), asm.Add.Imm(asm.R2, -16), asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "rb_lookup_fail"), asm.LoadMem(asm.R1, asm.R0, 0, asm.Word), asm.JNE.Imm(asm.R1, 1, "exit"),
	}
	// The tables have consumed the packet values that overlap identSlots.
	ins = append(ins, ident...)
	var id uint8
	if plan.recording {
		id = uint8(site.slot + 1)
	}
	packetID := asm.Instructions{asm.Mov.Imm(asm.R1, 0)}
	ins = append(ins, captureWithRecord(plan.eventsFD, plan.statsFD, isFexit, c.out.Capture.MaxCapLen, packetID, origLenFromR8, site.rec, id, site.snap)...)
	return append(ins, emitExportTerminals(plan.statsFD)...)
}

// redirectStatExits sends early exits to the counter for this stage.
func redirectStatExits(insns asm.Instructions, label string) (asm.Instructions, bool) {
	out, found := slices.Clone(insns), false
	for i := range out {
		if out[i].Reference() == "exit" {
			out[i], found = out[i].WithReference(label), true
		}
	}
	return out, found
}

// Argument helpers need a callee-saved register for the map value.
// Keep the context live for subsequent length reads (including tc VLAN).
func (run *statRun) emitTables(h *hook.Hook, exit bool, slot int, args map[int]filter.StatArg) (asm.Instructions, error) {
	var ins asm.Instructions
	for i, t := range run.tables {
		add, err := t.emitAdd(h, exit, slot, t.targetArgs(args))
		if err != nil {
			return nil, err
		}
		save := !run.packetFree && len(t.args) > 0 && (i+1 < len(run.tables) || run.captureOn != nil)
		if save {
			ins = append(ins, asm.StoreMem(asm.R10, -136, asm.R6, asm.DWord))
		}
		ins = append(ins, add...)
		if save {
			ins = append(ins, asm.LoadMem(asm.R6, asm.R10, -136, asm.DWord))
		}
	}
	return ins, nil
}

// Only shorthand lengths need a separate fetch. The compiled filter
// already accounts for any packet reads in Kunai values and keys.
func (st *statTable) needsLength() bool {
	return len(st.columns) > len(st.args)+len(st.packets)
}

// emitAdd shares the lookup across all columns. Fetch the length once, before any
// helper calls for pointer members, while the prologue registers are live.
func (st *statTable) emitAdd(h *hook.Hook, isFexit bool, slot int, args map[int]filter.StatArg) (asm.Instructions, error) {
	var insns asm.Instructions
	if st.group == nil {
		insns = emitCounterInc(st.tableFD, uint32(slot), "exit")
	} else {
		insns = st.group.emitLookup(st.tableFD, slot, h.CollapseNonZeroAction, st.suffix)
	}
	if len(args) != len(st.args) {
		return nil, errors.New("wrong number of argument sums")
	}
	if st.needsLength() {
		_, length := buildFilterCaps(h, isFexit, false, pktLenTracingR8, nil)
		insns = append(insns, length.EmitFetch(asm.R1)...)
		if length.err != nil {
			return nil, length.err
		}
	}
	for i := range st.columns {
		if _, ok := st.args[i]; !ok && !st.packets[i] {
			insns = append(insns, st.emitValue(i, asm.R0, asm.R1, false)...)
		}
	}
	for j, v := range st.expressions {
		insns = append(insns, st.emitPacketValue(v, st.valueBase+j)...)
	}
	if len(args) == 0 {
		return insns, nil
	}
	// R0 is clobbered by get_func_arg and probe_read_kernel.
	insns = append(insns, asm.Mov.Reg(asm.R6, asm.R0))
	for i := range st.columns {
		a, ok := args[i]
		first, want := st.args[i]
		if ok != want || a.Param.Deref != first.Param.Deref {
			return nil, fmt.Errorf("inconsistent operand for sum %s", st.columns[i])
		}
		if ok {
			insns = append(insns, st.emitStatArg(i, a)...)
		}
	}
	return insns, nil
}

func (st *statTable) emitPacketValue(v StatValue, j int) asm.Instructions {
	i := v.Column
	load := asm.LoadMem(asm.R1, asm.R10, st.values.Offsets[j], asm.DWord)
	mask := asm.LoadMem(asm.R1, asm.R10, st.values.Present, asm.DWord)
	if st.form(i) == "sum" {
		// An absent result has a zero word. Sums can add it unconditionally.
		return asm.Instructions{load, statAdd(asm.R0, asm.R1, st.offsets[i]), mask,
			asm.RSh.Imm(asm.R1, int32(j)), asm.And.Imm(asm.R1, 1), asm.Xor.Imm(asm.R1, 1), statAdd(asm.R0, asm.R1, st.missing[i])}
	}
	// For other forms an absent value must bypass even the zero bucket.
	value := st.emitValue(i, asm.R0, asm.R1, signedValue(v.Expr))
	present := asm.JSet.Imm(asm.R1, 1<<j, "")
	present.Offset = 3
	skip := asm.Ja.Label("")
	skip.Offset = int16(1 + len(value))
	return append(asm.Instructions{mask, present, asm.Mov.Imm(asm.R1, 1), statAdd(asm.R0, asm.R1, st.missing[i]), skip, load}, value...)
}

func (st *statTable) emitValue(i int, base, src asm.Register, signed bool) asm.Instructions {
	if st.form(i) == "min" || st.form(i) == "max" {
		return st.emitExtreme(i, base, src, signed)
	}
	if st.form(i) == "hist" {
		return emitHistogram(base, src, st.offsets[i], signed)
	}
	return asm.Instructions{statAdd(base, src, st.offsets[i])}
}

// CMPXCHG compares against R0 and replaces it with the previous word.
// Preserve the map pointer in R5 and the length in R1 across all attempts.
func (st *statTable) emitExtreme(i int, base, src asm.Register, signed bool) asm.Instructions {
	done := fmt.Sprintf("stat_done_%d%s", i, st.suffix)
	off := st.offsets[i]
	ins := asm.Instructions{asm.Mov.Reg(asm.R5, base), asm.Mov.Reg(asm.R2, src)}
	if signed {
		nonnegative := asm.JSGE.Imm(asm.R2, 0, "")
		nonnegative.Offset = 3
		ins = append(ins, nonnegative, asm.Mov.Imm(asm.R3, 1), statAdd(asm.R5, asm.R3, st.negative[i]), asm.Ja.Label(done))
	}
	ins = append(ins, asm.LoadMem(asm.R0, asm.R5, off, asm.DWord))
	skip := asm.JGE
	if st.form(i) == "min" && st.dynamic() {
		// A BPF-created per-CPU row starts at zero on every CPU.
		ins = append(ins, asm.Xor.Imm(asm.R2, -1))
		skip = asm.JLE
	} else if st.form(i) == "max" {
		skip = asm.JLE
	}
	cas := asm.CmpXchg.Mem(asm.R5, asm.R2, asm.DWord, off)
	// cilium/ebpf v0.22 otherwise marshals a plain atomic add.
	cas.Constant = int64(asm.CmpXchg >> 8)
	for range 4 {
		ins = append(ins, skip.Reg(asm.R2, asm.R0, done), asm.Mov.Reg(asm.R3, asm.R0), cas, asm.JEq.Reg(asm.R0, asm.R3, done))
	}
	// Even a failed exchange can reveal that another writer won with a
	// better value. Only count a loss if the candidate still matters.
	return append(ins, skip.Reg(asm.R2, asm.R0, done), asm.Mov.Imm(asm.R3, 1), statAdd(asm.R5, asm.R3, st.lost[i]), asm.Mov.Reg(asm.R0, asm.R5).WithSymbol(done))
}

// Compute bits.Len64 without branching on every bit group. For a group
// of width n, -(x >> n) has its top bit set exactly when the upper half
// is nonzero. Shift by n or zero and accumulate that shift in R2.
// R1 (the length) and the row pointer survive for the next column.
func emitHistogram(base, src asm.Register, off int16, signed bool) asm.Instructions {
	ins := asm.Instructions{asm.Mov.Reg(asm.R3, src), asm.Mov.Imm(asm.R2, 0)}
	if signed {
		// A negative word has bit length 64. Give it bucket 65.
		ins = append(ins, asm.Mov.Reg(asm.R2, src), asm.RSh.Imm(asm.R2, 63))
	}
	for k := int32(5); k >= 0; k-- {
		ins = append(ins, asm.Mov.Reg(asm.R4, asm.R3), asm.RSh.Imm(asm.R4, 1<<k),
			asm.Neg.Imm(asm.R4, 0), asm.RSh.Imm(asm.R4, 63), asm.LSh.Imm(asm.R4, k),
			asm.RSh.Reg(asm.R3, asm.R4), asm.Add.Reg(asm.R2, asm.R4))
	}
	// R2 is at most 63 plus the sign bit. Mask the final bit in R3
	// so the verifier can bound the bucket at 65 without another branch.
	return append(ins, asm.And.Imm(asm.R3, 1), asm.Add.Reg(asm.R2, asm.R3),
		asm.LSh.Imm(asm.R2, 3), asm.Add.Reg(asm.R2, base), asm.Mov.Imm(asm.R4, 1), statAdd(asm.R2, asm.R4, off))
}

func statAdd(base, src asm.Register, offset int16) asm.Instruction {
	add := asm.StoreXAdd(base, src, asm.DWord)
	add.Offset = offset
	return add
}

func (st *statTable) emitStatArg(i int, a filter.StatArg) asm.Instructions {
	p := a.Param
	fail := fmt.Sprintf("stat_missing_%d", i) + st.suffix
	var insns asm.Instructions
	signed := p.Signed && !a.BigEndian
	if p.Deref {
		insns = emitArgMemberLoad(p.Index, p.Offset, p.Size, signed, fail)
	} else {
		insns = append(insns, asm.LoadMem(asm.R2, asm.R10, -48, asm.DWord))
		insns = append(insns, emitIntArgLoad(asm.R2, p.Index, p.Offset, p.Size, signed)...)
	}
	if a.BigEndian {
		insns = append(insns, asm.HostTo(asm.BE, asm.R3, asmSizeFor(p.Size)))
		insns = extendArg(insns, asm.R3, p.Size, p.Signed)
	}
	insns = append(insns, st.emitValue(i, asm.R6, asm.R3, p.Signed)...)
	if p.Deref {
		// Both paths continue with the next column.
		skip := asm.Ja.Label("")
		skip.Offset = 2
		insns = append(insns, skip, asm.Mov.Imm(asm.R1, 1).WithSymbol(fail), statAdd(asm.R6, asm.R1, st.missing[i]))
	}
	return insns
}

// bind records the observer that counts in slot; st is nil in a capture.
// canExit tells whether the packet prologue can end without a packet.
func (st *statRun) bind(slot int, observer *ebpf.Program, canExit bool, args map[int]filter.StatArg) {
	if st == nil {
		return
	}
	if s := st.slots[slot]; s != nil {
		// Same injected load, with its original column layout and misses.
		s.observer = observer
		return
	}
	signs := make([][]bool, len(st.tables))
	for j, t := range st.tables {
		signed := make([]bool, len(t.columns))
		for _, v := range t.expressions {
			signed[v.Column] = signedValue(v.Expr)
		}
		for i, a := range t.targetArgs(args) {
			signed[i] = a.Param.Signed
		}
		signs[j] = signed
	}
	st.slots[slot] = &statSlot{observer: observer, signed: signs, noPacket: st.copiesPacket || canExit && !st.packetFree}
}

// AttachStatFollower attaches counting observers to t, a program loaded after
// the start, and returns the slot they count in. A slot is used up by an
// attach that fails.
func (p *Probe) AttachStatFollower(site int, t attach.Target, tf filter.TargetFilters, rec *record.Layout) (int, []attach.TargetDiagnostic, error) {
	return p.attachStatFollower(site, t, tf, rec, false, nil)
}

func (p *Probe) attachStatFollower(site int, t attach.Target, tf filter.TargetFilters, rec *record.Layout, injected bool, sites []uint32) (int, []attach.TargetDiagnostic, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.detached:
		return 0, nil, ErrProbeStopped
	case p.plan == nil || p.plan.stat == nil:
		return 0, nil, errors.New("this probe does not count")
	}
	if err := p.plan.checkFollowerHook(t); err != nil {
		return 0, nil, err
	}
	if p.plan.records != nil {
		if site < 0 || site >= len(p.plan.records) || !record.SameComment(p.plan.records[site], rec) {
			return 0, nil, ErrLayoutChanged
		}
	} else if rec != nil {
		return 0, nil, ErrLayoutChanged
	}
	if injected {
		guard, err := attach.NewExtensionGuard()
		if err != nil {
			return 0, nil, err
		}
		p.extensionGuard = guard
	} else if err := p.admitFollower(t); err != nil {
		return 0, nil, err
	}
	st := p.plan.stat
	if err := checkArgumentPositions(p.extensionGuard, t, tf, rec, st, nil); err != nil {
		return 0, nil, err
	}
	if st.next >= st.limit {
		return 0, nil, ErrStatSlotsUsed
	}
	slot := st.next
	st.next++
	maps, reads := st.mapBytes, st.readBytes
	// A refused startup slot never gets new tags. Copy from an attached point.
	limited, err := st.initFollower(slot, p.AttachedTargetIndices[0], t, sites)
	if err != nil {
		st.abandon(slot, maps, reads)
		return slot, nil, fmt.Errorf("initializing counter slot %d: %w", slot, err)
	}
	notes, reason, err := p.attachTarget(p.plan, slot, t, p.plan.targetSite(site, slot, tf, rec))
	if err != nil {
		st.abandon(slot, maps, reads)
	}
	if err != nil && reason != "" {
		err = fmt.Errorf("%s: %w", reason, err)
	}
	if len(limited) > 0 && err == nil {
		notes = append(notes, attach.TargetDiagnostic{ProgID: t.ProgID, FuncName: t.FuncName, Reason: StatKeyLimitReached, Detail: fmt.Sprintf("counting only other in tables %v. Increase max_entries after the key", limited)})
	}
	return slot, notes, err
}

// detachStatObservers closes the observers of the program with the given ID
// and keeps the last recursion_misses of each slot, which cannot be read once
// its program is closed. Called with p.mu held.
func (p *Probe) detachStatObservers(progID uint32) {
	var links, progs []io.Closer
	keep := 0
	for i, pr := range p.progs {
		if p.owner[pr] != progID {
			p.progs[keep], p.links[keep] = pr, p.links[i]
			keep++
			continue
		}
		links, progs = append(links, p.links[i]), append(progs, pr)
	}
	p.progs, p.links = p.progs[:keep], p.links[:keep]
	closeStatObservers(links, p.Barrier, func() {
		for _, s := range p.plan.stat.slots {
			if s.observer != nil && p.owner[s.observer] == progID {
				if n, err := recursionMisses(s.observer); err == nil {
					s.misses += n
				}
				s.observer = nil
			}
		}
	}, progs)
	for _, pr := range progs {
		delete(p.owner, pr.(*ebpf.Program))
	}
}

// closeStatObservers detaches observers in the order that loses no count: the
// links, a wait for the calls still running, the last read, the programs.
func closeStatObservers(links []io.Closer, barrier func() error, read func(), progs []io.Closer) {
	for _, l := range links {
		_ = l.Close()
	}
	_ = barrier()
	read()
	for _, pr := range progs {
		_ = pr.Close()
	}
}

func recursionMisses(observer *ebpf.Program) (uint64, error) {
	stats, err := observer.Stats()
	if err != nil {
		return 0, fmt.Errorf("reading the observer's recursion_misses: %w", err)
	}
	return stats.RecursionMisses, nil
}

// ReadStat reads the counters of slot. The CPUs, and the calls and the
// columns, are not read at one instant while the observers run; after Quiesce
// they agree.
func (p *Probe) ReadStat(slot int) ([]StatSample, error) {
	samples, err := p.ReadStats([]int{slot})
	return samples[slot], err
}

// ReadStats walks each dynamic table once, even when it spans many loads.
// Slots are never reused. Only observer metadata needs the follower lock.
// A concurrent attach writes to a new slot, visible on the next reading.
func (p *Probe) ReadStats(slots []int) (map[int][]StatSample, error) {
	p.statReadMu.Lock()
	defer p.statReadMu.Unlock()
	run := p.plan.stat
	samples := make(map[int][]StatSample, len(slots))
	for _, slot := range slots {
		row, err := p.statMetadata(slot)
		if err != nil {
			return nil, err
		}
		samples[slot] = row
	}
	for i, st := range run.tables {
		if err := st.readTable(i, samples); err != nil {
			return nil, fmt.Errorf("table %d: %w", i+1, err)
		}
	}
	return samples, nil
}

func (p *Probe) statMetadata(slot int) ([]StatSample, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	run := p.plan.stat
	s := run.slots[slot]
	if s == nil {
		return nil, fmt.Errorf("counter slot %d has no target", slot)
	}
	var noPacket []uint64
	if s.noPacket {
		if err := run.aux.Lookup(uint32(slot), &noPacket); err != nil {
			return nil, fmt.Errorf("reading the calls without a packet of slot %d: %w", slot, err)
		}
	}
	misses := s.misses
	if s.observer != nil {
		current, err := recursionMisses(s.observer)
		if err != nil {
			return nil, err
		}
		misses += current
	}
	samples := make([]StatSample, len(run.tables))
	for i := range samples {
		samples[i] = StatSample{NoPacket: noPacket, RecursionMisses: misses, Signed: s.signed[i]}
	}
	return samples, nil
}

func (st *statTable) readTable(i int, samples map[int][]StatSample) error {
	if st.dynamic() {
		if err := st.readRuntime(i, samples); err != nil {
			return err
		}
	}
	for slot, row := range samples {
		meta := row[i]
		if !st.dynamic() {
			out, err := st.readSlot(slot, meta.Signed)
			if err != nil {
				return fmt.Errorf("slot %d: %w", slot, err)
			}
			out.NoPacket, out.RecursionMisses, out.Signed = meta.NoPacket, meta.RecursionMisses, meta.Signed
			row[i] = out
		}
		if g := st.group; g != nil {
			row[i].OnlyOther = g.limited[slot]
			if g.limited[slot] || g.truncated || g.tags != nil && atomic.LoadInt64(g.remaining) == 0 || st.dynamic() && atomic.LoadInt64(g.runtime.inserted) == int64(g.limit) {
				row[i].KeyLimit = g.limit
			}
			if st.dynamic() {
				row[i].InsertFailures = atomic.LoadInt64(g.runtime.failures)
			}
		}
	}
	return nil
}

func (st *statTable) readSlot(slot int, signed []bool) (StatSample, error) {
	if st.group == nil {
		return st.readCounters(slot, uint32(slot))
	}
	out := StatSample{Keys: make(map[StatKey]StatSample, len(st.group.keys[slot]))}
	for key := range st.group.keys[slot] {
		row, err := st.readCounters(slot, st.group.mapKey(slot, key))
		if err != nil {
			return StatSample{}, err
		}
		row.Signed = signed
		out.Keys[key] = row
	}
	return out, nil
}

func (st *statTable) readCounters(slot int, key any) (StatSample, error) {
	var values [][]byte
	if err := st.table.Lookup(key, &values); err != nil {
		return StatSample{}, fmt.Errorf("reading counter slot %d: %w", slot, err)
	}
	return st.decodeCounters(values), nil
}

func (st *statTable) decodeCounters(values [][]byte) StatSample {
	out := StatSample{Calls: make([]uint64, len(values))}
	if len(st.columns) == 0 {
		for cpu, v := range values {
			out.Calls[cpu] = binary.NativeEndian.Uint64(v)
		}
		return out
	}
	st.initCounters(&out, len(values))
	for cpu, v := range values {
		out.Calls[cpu] = binary.NativeEndian.Uint64(v)
		for i := range st.columns {
			if off := st.missing[i]; off != 0 {
				out.Missing[i] = append(out.Missing[i], binary.NativeEndian.Uint64(v[off:]))
			}
			if e := out.Extremes[i]; e != nil {
				st.readExtreme(e, i, v)
				continue
			}
			data := v[st.offsets[i]:]
			if out.Buckets[i] != nil {
				for j, b := range out.Buckets[i] {
					b[cpu] = binary.NativeEndian.Uint64(data[8*j:])
				}
			} else {
				out.Columns[i] = append(out.Columns[i], binary.NativeEndian.Uint64(data))
			}

		}
	}
	return out
}

func (st *statTable) initCounters(out *StatSample, cpus int) {
	out.Buckets = make([][][]uint64, len(st.columns))
	out.Columns = make([][]uint64, len(st.columns))
	out.Missing = make([][]uint64, len(st.columns))
	for i := range st.columns {
		if st.lost[i] != 0 {
			if out.Extremes == nil {
				out.Extremes = make(map[int]*StatExtreme)
			}
			out.Extremes[i] = &StatExtreme{Form: st.form(i)}
		}
		if st.form(i) == "hist" {
			out.Buckets[i] = make([][]uint64, HistBuckets)
			buckets := make([]uint64, HistBuckets*cpus)
			for j := range out.Buckets[i] {
				out.Buckets[i][j] = buckets[j*cpus : (j+1)*cpus]
			}
		}
	}
}

func (st *statTable) readExtreme(e *StatExtreme, i int, v []byte) {
	lost := binary.NativeEndian.Uint64(v[st.lost[i]:])
	neg := binary.NativeEndian.Uint64(v[st.negative[i]:])
	e.Lost = append(e.Lost, lost)
	e.Negative = append(e.Negative, neg)
	absent := lost + neg
	if off := st.missing[i]; off != 0 {
		absent += binary.NativeEndian.Uint64(v[off:])
	}
	if binary.NativeEndian.Uint64(v) > absent {
		value := binary.NativeEndian.Uint64(v[st.offsets[i]:])
		if e.Form == "min" && st.dynamic() {
			value = ^value
		}
		e.observe(value)
	}
}

// StatTableHasBTF reports whether the kernel accepted the table's types, so
// that bpftool shows the columns by name. Counting does not depend on it.
func (p *Probe) StatTableHasBTF() bool {
	for _, t := range p.plan.stat.tables {
		info, err := t.table.Info()
		if err != nil {
			return false
		}
		if _, ok := info.BTFID(); !ok {
			return false
		}
	}
	return true
}
