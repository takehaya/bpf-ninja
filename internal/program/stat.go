package program

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/hook"
	"github.com/takehaya/bpf-ninja/internal/setmap"
	"github.com/takehaya/bpf-ninja/pkg/kunai/ast"
	"github.com/takehaya/bpf-ninja/pkg/kunai/codegen"
)

// --stat counts the matching calls of each target in a per-CPU map instead
// of capturing packets. Every observed (program, function) has a slot, its
// key in the table, for as long as the probe lives. The values are never
// reset, so a slot is not given to a second target, not even after a failed
// attach or a rollback.

// statFollowerSlots is the number of slots reserved for programs loaded after
// the start, when the run follows a hook.
const statFollowerSlots = followerSnapKeys

// noPacketLabel starts the block that counts a call without a packet.
const noPacketLabel = "stat_no_packet"

// ErrStatSlotsUsed is returned for a follower when every slot has been given
// out.
var ErrStatSlotsUsed = fmt.Errorf("all %d counter slots for functions of programs loaded later are used", statFollowerSlots)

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
	Columns []string
	By      string
	Field   *ast.ArithExpr
	Values  []StatValue
}

type statTable struct {
	// columns names the sums after the call count.
	columns []string
	group   *statGrouping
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
	tables []*statTable
	aux    *ebpf.Map // calls that ended in the packet prologue
	auxFD  int
	// packetFree is set when neither the filter nor a column reads the
	// packet: the observers then skip the packet prologue and count calls
	// without a packet too.
	packetFree bool
	// next is the slot of the next follower, limit the number of slots.
	next, limit int

	slots map[int]*statSlot
}

// statSlot is what the probe knows of one attached target.
type statSlot struct {
	// observer counts the calls; nil once it was detached, and misses is then
	// its last recursion_misses.
	observer *ebpf.Program
	signed   [][]bool
	misses   uint64
	// noPacket is set when the packet prologue can end without a packet.
	noPacket bool
}

// StatSample is one reading of a slot. Each slice has one value per possible
// CPU.
type StatSample struct {
	// With by, Keys holds the per-key counters instead of Calls, Columns and Missing.
	Keys    map[StatKey]StatSample
	Calls   []uint64
	Columns [][]uint64 // in the order of the columns given to LoadStat
	Missing [][]uint64 // per column, nil at columns that cannot fail
	Signed  []bool     // interpret each CPU's change as signed for this column
	// NoPacket counts the calls that ended without a packet; nil for a target
	// where that cannot happen or where such calls are in Calls.
	NoPacket []uint64
	// RecursionMisses counts the calls the kernel did not pass to the
	// observer because it was already running on that CPU.
	RecursionMisses uint64
}

// LoadStat attaches observers that count the calls of each target that match
// stage's filter and sum lengths, packet expressions or arguments. Target i counts in
// slot i. Only ungrouped runs can reserve slots for later programs.
func LoadStat(targets []attach.Target, stage Stage, filters []filter.TargetFilters, useDSL bool, sets []*setmap.Set, following bool) (*Probe, error) {
	stages, _, err := checkCaptureShape(targets, []Stage{stage}, filters, nil)
	if err != nil {
		return nil, err
	}
	progType := targets[0].EffectiveHookType()
	h, err := sharedTargetHook(targets, progType)
	if err != nil {
		return nil, err
	}
	comp, isFexit, needsScratch, err := compileStages(stages, useDSL, progType, sets)
	if err != nil {
		return nil, err
	}
	probe := &Probe{IsFexit: isFexit, Warnings: comp[0].out.Warnings}
	probe.plan = &attachPlan{hook: h, stages: stages, comp: comp, slots: len(targets)}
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
		st.packets[i] = true
		if st.values.MaxFieldBits[st.valueBase+j] == 64 {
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
	grouped := slices.ContainsFunc(specs, func(s StatSpec) bool { return s.By != "" })
	slots := recordSnapshotEntries(targets, following && !grouped)
	st := &statRun{next: plan.slots, limit: slots, slots: map[int]*statSlot{}, packetFree: !readsPacket(plan.comp[0].out)}
	plan.stat = st
	var args map[int]filter.StatArg
	if len(filters) > 0 {
		args = filters[0].StatArgs
	}
	col, value := 0, 0
	for i, spec := range specs {
		t := &statTable{columns: spec.Columns, expressions: spec.Values, columnBase: col, valueBase: value}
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
		st.packetFree = st.packetFree && len(t.columns) == len(t.args)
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
	warnings, err := p.RefreshStatTags()
	if err != nil {
		return err
	}
	p.Warnings = append(p.Warnings, warnings...)
	return p.createStatShared(slots, needsScratch)
}

func (p *Probe) createStatTable(st *statTable, number, slots int) error {
	spec := statTableSpec(st.fields(), slots)
	spec.Name = fmt.Sprintf("ninja_table_%d", number)
	if st.group != nil {
		st.group.configure(spec)
	}
	var err error
	if st.table, err = p.newStatMap(spec); err != nil {
		return err
	}
	st.tableFD = st.table.FD()
	if st.group != nil {
		return st.seed()
	}
	return nil
}

// All tables share a single packet prologue and quiescence barrier.
func (p *Probe) createStatShared(slots int, needsScratch bool) error {
	plan, st := p.plan, p.plan.stat
	var err error
	if !st.packetFree {
		if st.aux, err = p.newStatMap(&ebpf.MapSpec{
			Name: "ninja_table_aux", Type: ebpf.PerCPUArray, KeySize: 4, ValueSize: 8, MaxEntries: uint32(slots),
		}); err != nil {
			return err
		}
		st.auxFD = st.aux.FD()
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
	return nil
}

func (p *Probe) newStatMap(spec *ebpf.MapSpec) (*ebpf.Map, error) {
	m, err := ebpf.NewMap(spec)
	if err != nil {
		return nil, fmt.Errorf("creating counter map %s: %w", spec.Name, err)
	}
	p.maps = append(p.maps, m)
	return m, nil
}

// statTableSpec is the table: the slot is the key, and the value is a struct
// of u64 members, calls and then the columns, which bpftool shows by name.
func statTableSpec(columns []string, slots int) *ebpf.MapSpec {
	u64 := &btf.Int{Name: "__u64", Size: 8}
	value := &btf.Struct{Name: "ninja_stat_value"}
	for i, name := range append([]string{"calls"}, columns...) {
		value.Members = append(value.Members, btf.Member{Name: name, Type: u64, Offset: btf.Bits(i * 64)})
		value.Size += 8
	}
	return &ebpf.MapSpec{
		Name: "ninja_table_1", Type: ebpf.PerCPUArray, KeySize: 4, ValueSize: value.Size, MaxEntries: uint32(slots),
		Key: &btf.Int{Name: "__u32", Size: 4}, Value: value,
	}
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
func (plan *attachPlan) buildStatInsns(h *hook.Hook, c compiledStage, tf filter.TargetFilters, isFexit bool, returnOffset int16, slot int) (asm.Instructions, error) {
	st := plan.stat
	// The packet-free head only saves the arguments pointer, for the argument
	// filters and the return value.
	insns := asm.Instructions{asm.StoreMem(asm.R10, -48, asm.R1, asm.DWord)}
	noPacket := false
	if !st.packetFree {
		prologue, err := h.PacketPrologue()
		if err != nil {
			return nil, err
		}
		insns, noPacket = redirectPrologueExits(prologue)
	}
	if isFexit {
		insns = append(insns, loadSavedReturn(returnOffset)...)
	}
	body, err := buildFilterBody(h, c.out, tf, plan.scratchFD, c.slots, c.pktRefs, nil)
	if err != nil {
		return nil, err
	}
	insns = append(insns, body...)
	add, err := st.emitTables(h, isFexit, slot, tf.StatArgs)
	if err != nil {
		return nil, err
	}
	insns = append(insns, add...)
	if noPacket {
		count := emitCounterInc(st.auxFD, uint32(slot), "exit")
		count[0] = count[0].WithSymbol(noPacketLabel)
		insns = append(append(insns, asm.Ja.Label("exit")), count...)
	}
	return finishProgram(insns, c.out, 0), nil
}

// redirectPrologueExits returns a packet prologue whose jumps to "exit", the
// calls without a packet, go to noPacketLabel, and whether it has any.
func redirectPrologueExits(prologue asm.Instructions) (asm.Instructions, bool) {
	out, found := slices.Clone(prologue), false
	for i := range out {
		if out[i].Reference() == "exit" {
			out[i], found = out[i].WithReference(noPacketLabel), true
		}
	}
	return out, found
}

// fields appends the fallible columns' missing counts after the sums.
func (st *statTable) fields() []string {
	fields := slices.Clone(st.columns)
	st.missing = make([]int16, len(st.columns))
	for i, name := range st.columns {
		if st.packets[i] || st.args[i].Param.Deref {
			st.missing[i] = int16(8 * (1 + len(fields)))
			fields = append(fields, name+"_missing")
		}
	}
	return fields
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
		save := len(t.args) > 0 && i+1 < len(run.tables)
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
	if len(st.columns) > len(args)+len(st.packets) {
		_, length := buildFilterCaps(h, isFexit, false, pktLenTracingR8, nil)
		insns = append(insns, length.EmitFetch(asm.R1)...)
		if length.err != nil {
			return nil, length.err
		}
	}
	for i := range st.columns {
		if _, ok := st.args[i]; !ok && !st.packets[i] {
			insns = append(insns, statAdd(asm.R0, asm.R1, int16(8*(i+1))))
		}
	}
	for j, v := range st.expressions {
		i := v.Column
		// A missing word is zero. Add the inverted presence bit to missing.
		insns = append(insns, asm.LoadMem(asm.R1, asm.R10, st.values.Offsets[st.valueBase+j], asm.DWord),
			statAdd(asm.R0, asm.R1, int16(8*(i+1))),
			asm.LoadMem(asm.R1, asm.R10, st.values.Present, asm.DWord),
			asm.RSh.Imm(asm.R1, int32(st.valueBase+j)), asm.And.Imm(asm.R1, 1), asm.Xor.Imm(asm.R1, 1),
			statAdd(asm.R0, asm.R1, st.missing[i]))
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
			insns = append(insns, emitStatArg(i, a, st.missing[i], st.suffix)...)
		}
	}
	return insns, nil
}

func statAdd(base, src asm.Register, offset int16) asm.Instruction {
	add := asm.StoreXAdd(base, src, asm.DWord)
	add.Offset = offset
	return add
}

func emitStatArg(i int, a filter.StatArg, missing int16, suffix string) asm.Instructions {
	p := a.Param
	fail := fmt.Sprintf("stat_missing_%d", i) + suffix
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
	insns = append(insns, statAdd(asm.R6, asm.R3, int16(8*(i+1))))
	if p.Deref {
		// Both paths continue with the next column.
		skip := asm.Ja.Label("")
		skip.Offset = 2
		insns = append(insns, skip, asm.Mov.Imm(asm.R1, 1).WithSymbol(fail), statAdd(asm.R6, asm.R1, missing))
	}
	return insns
}

// bind records the observer that counts in slot; st is nil in a capture.
// canExit tells whether the packet prologue can end without a packet.
func (st *statRun) bind(slot int, observer *ebpf.Program, canExit bool, args map[int]filter.StatArg) {
	if st == nil {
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
	st.slots[slot] = &statSlot{observer: observer, signed: signs, noPacket: canExit && !st.packetFree}
}

// AttachStatFollower attaches counting observers to t, a program loaded after
// the start, and returns the slot they count in. A slot is used up by an
// attach that fails.
func (p *Probe) AttachStatFollower(t attach.Target, tf filter.TargetFilters) (int, []attach.TargetDiagnostic, error) {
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
	if err := p.admitFollower(t); err != nil {
		return 0, nil, err
	}
	st := p.plan.stat
	if st.next >= st.limit {
		return 0, nil, ErrStatSlotsUsed
	}
	slot := st.next
	st.next++
	notes, reason, err := p.attachTarget(p.plan, slot, slot, slot, t, tf, nil)
	if err != nil && reason != "" {
		err = fmt.Errorf("%s: %w", reason, err)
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
					s.misses = n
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
		var err error
		if misses, err = recursionMisses(s.observer); err != nil {
			return nil, err
		}
	}
	samples := make([]StatSample, len(run.tables))
	for i, t := range run.tables {
		out, err := t.readSlot(slot, s.signed[i])
		if err != nil {
			return nil, fmt.Errorf("table %d: %w", i+1, err)
		}
		out.NoPacket, out.RecursionMisses, out.Signed = noPacket, misses, s.signed[i]
		samples[i] = out
	}
	return samples, nil
}

func (st *statTable) readSlot(slot int, signed []bool) (StatSample, error) {
	if st.group == nil {
		return st.readCounters(slot, uint32(slot))
	}
	out := StatSample{Keys: make(map[StatKey]StatSample)}
	for key := range st.group.keys[slot] {
		row, err := st.readCounters(slot, key.words(slot))
		if err != nil {
			return StatSample{}, err
		}
		row.Signed = signed
		out.Keys[key] = row
	}
	return out, nil
}

func (st *statTable) readCounters(slot int, key any) (StatSample, error) {
	out := StatSample{Columns: make([][]uint64, len(st.columns)), Missing: make([][]uint64, len(st.columns))}
	var values [][]byte
	if err := st.table.Lookup(key, &values); err != nil {
		return StatSample{}, fmt.Errorf("reading counter slot %d: %w", slot, err)
	}
	for _, v := range values {
		out.Calls = append(out.Calls, binary.NativeEndian.Uint64(v))
		for i := range st.columns {
			out.Columns[i] = append(out.Columns[i], binary.NativeEndian.Uint64(v[8*(i+1):]))
			if off := st.missing[i]; off != 0 {
				out.Missing[i] = append(out.Missing[i], binary.NativeEndian.Uint64(v[off:]))
			}
		}
	}
	return out, nil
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
