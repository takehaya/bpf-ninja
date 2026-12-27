package program

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/hook"
	"github.com/takehaya/bpf-ninja/internal/setmap"
)

const testTableFD, testAuxFD = 21, 22

func TestStatPacketFieldHint(t *testing.T) {
	key := statPacketValue(t, 0, "ipv4.src").Expr
	for _, expr := range []string{"", "where true", "eth"} {
		_, err := compileFilterWithMode(expr, true, false, false, pktLenTracingR8, ebpf.XDP, nil, key)
		if err == nil || !strings.Contains(err.Error(), "'eth/ipv4'") {
			t.Errorf("filter %q: want a usable IPv4 filter for the missing layer, got %v", expr, err)
		}
	}
	if _, err := compileFilterWithMode("eth/ipv4", true, false, false, pktLenTracingR8, ebpf.XDP, nil, key); err != nil {
		t.Fatalf("suggested filter: %v", err)
	}
}

// statPlan is the plan of a counting run with one stage, without its maps.
func statPlan(t *testing.T, progType ebpf.ProgramType, stage Stage, columns ...string) *attachPlan {
	t.Helper()
	h, ok := hook.ByProgramType(progType)
	if !ok {
		t.Fatalf("no hook for %s", progType)
	}
	comp, _, needsScratch, err := compileStages([]Stage{stage}, true, progType, nil)
	if err != nil {
		t.Fatal(err)
	}
	table := &statTable{columns: columns, tableFD: testTableFD}
	if len(stage.Stats) > 0 {
		table.expressions = stage.Stats[0].Values
	}
	table.mapSpec(1)
	st := &statRun{copiesPacket: needsScratch, tables: []*statTable{table}, slots: map[int]*statSlot{}}
	if st.packetFree = len(columns) == 0 && !readsPacket(comp[0].out); !st.packetFree {
		st.auxFD = testAuxFD
	}
	return &attachPlan{hook: h, stages: []Stage{stage}, comp: comp, scratchFD: 23, stat: st}
}

func (plan *attachPlan) statInsns(t *testing.T, tf filter.TargetFilters, slot int) asm.Instructions {
	t.Helper()
	insns, err := plan.observerInsns(0, plan.targetSite(slot, slot, tf, nil), plan.hook, 48, false)
	if err != nil {
		t.Fatal(err)
	}
	return insns
}

func mapLoads(insns asm.Instructions) map[int]int {
	loads := map[int]int{}
	for _, ins := range insns {
		if ins.IsLoadFromMap() {
			loads[int(uint32(ins.Constant))]++
		}
	}
	return loads
}

func references(insns asm.Instructions, label string) int {
	n := 0
	for _, ins := range insns {
		if ins.Reference() == label {
			n++
		}
	}
	return n
}

// Counting only calls reads nothing of the packet, so the observer has no
// prologue and no way to end without counting but the filter's.
func TestStatCallsHasNoPrologue(t *testing.T) {
	arg := filter.TargetFilters{Args: []filter.ArgFilter{{ParamName: "site", ParamIndex: 1, ParamSize: 4, Op: filter.OpEqual, Value: 7}}}
	for _, progType := range []ebpf.ProgramType{ebpf.XDP, ebpf.SchedCLS, ebpf.SockOps, ebpf.SkMsg, ebpf.FlowDissector, ebpf.SkReuseport} {
		plan := statPlan(t, progType, Stage{})
		if !plan.packetFree() {
			t.Fatalf("%s: calls without a filter reads the packet", progType)
		}
		insns := plan.statInsns(t, filter.TargetFilters{}, 5)
		body, err := buildFilterBody(plan.hook, plan.comp[0].out, filter.TargetFilters{}, 0, nil, nil, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		want := append(asm.Instructions{asm.StoreMem(asm.R10, -48, asm.R1, asm.DWord)}, body...)
		want = append(want, emitCounterInc(testTableFD, 5, "exit")...)
		want = append(want, asm.Mov.Imm(asm.R0, 0).WithSymbol("exit"), asm.Return())
		if got := fmt.Sprint(insns); got != fmt.Sprint(want) {
			t.Errorf("%s: calls:\n%s\nwant\n%s", progType, got, want)
		}
		if got := mapLoads(plan.statInsns(t, arg, 5)); len(got) != 1 || got[testTableFD] != 1 {
			t.Errorf("%s: calls with an argument filter uses maps %v, want only the table", progType, got)
		}
	}
}

// Summing the packet length needs the prologue, and a call whose prologue
// ends without a packet is counted as such instead of being lost.
func TestStatBytesCountsPrologueExits(t *testing.T) {
	plan := statPlan(t, ebpf.SockOps, Stage{Expr: "where pkt_len() > 60"}, "bytes")
	if plan.packetFree() {
		t.Fatal("bytes does not read the packet")
	}
	insns := plan.statInsns(t, filter.TargetFilters{}, 3)
	prologue, err := plan.hook.PacketPrologue()
	if err != nil {
		t.Fatal(err)
	}
	exits := references(prologue, "exit")
	if exits == 0 {
		t.Fatal("the sock-ops prologue has no exit; the fixture checks nothing")
	}
	if got := references(insns[:len(prologue)], noPacketLabel); got != exits {
		t.Errorf("%d prologue exits count a call without a packet, want %d", got, exits)
	}
	if got := references(insns[:len(prologue)], "exit"); got != 0 {
		t.Errorf("%d prologue exits count nothing", got)
	}
	if got := mapLoads(insns); got[testTableFD] != 1 || got[testAuxFD] != 1 {
		t.Errorf("maps used %v, want the table and the calls without a packet once each", got)
	}
	var adds []int16
	for _, ins := range insns {
		if ins.OpCode == asm.StoreXAddOp(asm.DWord) {
			adds = append(adds, ins.Offset)
		}
	}
	if !slices.Equal(adds, []int16{0, 8, 0}) {
		t.Errorf("counters are added to at offsets %v, want calls and bytes, then the calls without a packet", adds)
	}
	// The XDP prologue always finds the packet.
	if got := mapLoads(statPlan(t, ebpf.XDP, Stage{}, "bytes").statInsns(t, filter.TargetFilters{}, 3)); got[testAuxFD] != 0 {
		t.Errorf("an XDP observer counts calls without a packet: maps %v", got)
	}
}

// The probe tells which slots can have calls without a packet from the hook,
// not from the instructions, so the two must agree for every hook in its
// normal and its static form.
func TestStatPrologueExitsMatchHook(t *testing.T) {
	seen := 0
	for progType := ebpf.ProgramType(1); progType < 64; progType++ {
		h, ok := hook.ByProgramType(progType)
		if !ok {
			continue
		}
		seen++
		for _, isFexit := range []bool{false, true} {
			for _, probeRead := range []bool{false, true} {
				form := h
				switch {
				case h.Kind == hook.KindFlowDissector:
					form = flowDissectorStageHook(h, probeRead, isFexit, 1, 0)
				case probeRead:
					form = staticProbeReadHook(h, "fn", isFexit)
				}
				prologue, err := form.PacketPrologue()
				if err != nil {
					t.Fatalf("%s: %v", h.Kind, err)
				}
				if _, found := redirectStatExits(prologue, noPacketLabel); found != (probeRead || h.PrologueCanExit) {
					t.Errorf("%s fexit=%v static=%v: prologue exits found: %v, expected %v", h.Kind, isFexit, probeRead, found, !found)
				}
			}
		}
	}
	if seen < 8 {
		t.Fatalf("only %d hooks checked", seen)
	}
}

// A filter that reads no packet bytes may still use the length the prologue
// leaves in a register, and then needs the prologue.
func TestStatReadsPacket(t *testing.T) {
	for _, tc := range []struct {
		stage Stage
		want  bool
	}{
		{Stage{}, false},
		{Stage{Expr: "where action == XDP_DROP", IsFexit: true}, false},
		{Stage{Expr: "where pkt_len() > 100"}, true},
		{Stage{Expr: "eth/ipv4/tcp"}, true},
	} {
		out, err := compileFilter(tc.stage.Expr, true, tc.stage.IsFexit, ebpf.XDP)
		if err != nil {
			t.Fatal(err)
		}
		if got := readsPacket(out); got != tc.want {
			t.Errorf("%q reads the packet: %v, want %v", tc.stage.Expr, got, tc.want)
		}
	}
}

func TestStatTableSpec(t *testing.T) {
	spec := (&statTable{columns: []string{"bytes", "len"}}).mapSpec(7)
	if spec.Type != ebpf.PerCPUArray || spec.KeySize != 4 || spec.ValueSize != 24 || spec.MaxEntries != 7 {
		t.Fatalf("table %+v", spec)
	}
	value := spec.Value.(*btf.Struct)
	var members []string
	for _, m := range value.Members {
		members = append(members, fmt.Sprintf("%s@%d", m.Name, m.Offset.Bytes()))
	}
	if value.Size != spec.ValueSize || !slices.Equal(members, []string{"calls@0", "bytes@8", "len@16"}) {
		t.Fatalf("value struct of %d bytes with members %v", value.Size, members)
	}
}

type closeStep func()

func (c closeStep) Close() error { c(); return nil }

// The last read has to come after the running calls ended and before the
// programs are closed: recursion_misses goes with them.
func TestCloseStatObserversOrder(t *testing.T) {
	var steps []string
	step := func(name string) io.Closer { return closeStep(func() { steps = append(steps, name) }) }
	closeStatObservers([]io.Closer{step("link"), step("link")},
		func() error { steps = append(steps, "barrier"); return errors.New("ignored") },
		func() { steps = append(steps, "read") }, []io.Closer{step("program"), step("program")})
	if want := []string{"link", "link", "barrier", "read", "program", "program"}; !slices.Equal(steps, want) {
		t.Fatalf("steps %v, want %v", steps, want)
	}
}

// A member sum following a filter on that member must read it again.
func TestStatArgInstructions(t *testing.T) {
	plan := statPlan(t, ebpf.XDP, Stage{}, "value")
	p := attach.FuncParamInfo{Name: "q->value", Index: 1, Size: 2, Deref: true, Signed: true}
	args := map[int]filter.StatArg{0: {Param: p, BigEndian: true}}
	plan.stat.tables[0].args = args
	plan.stat.tables[0].mapSpec(1)
	plan.stat.packetFree = true
	insns := plan.statInsns(t, filter.TargetFilters{StatArgs: args, Args: []filter.ArgFilter{{ParamName: p.Name, ParamIndex: p.Index, ParamSize: p.Size, Deref: true, Op: filter.OpEqual, Value: 1}}}, 0)
	if err := checkObserverHelpers(insns, nil); err != nil {
		t.Fatal(err)
	}
	reads := 0
	for _, ins := range insns {
		if ins == asm.FnProbeReadKernel.Call() {
			reads++
		}
	}
	if reads != 2 || mapLoads(insns)[testTableFD] != 1 || references(insns, "stat_missing_0") != 3 {
		t.Fatalf("want filter read, one table lookup and separate fallible read:\n%v", insns)
	}
}

func TestStatValueCompilation(t *testing.T) {
	stage := Stage{Expr: "eth/ipv6", Stats: []StatSpec{{Values: []StatValue{statPacketValue(t, 0, "ipv6.src[64:128]")}}}}
	plan := statPlan(t, ebpf.XDP, stage, "src")
	p := Probe{plan: plan}
	if err := p.bindStatValues(plan.stat.tables[0]); err != nil || len(p.Warnings) != 1 || !strings.Contains(p.Warnings[0], "64-bit") {
		t.Fatalf("warning %v err %v", p.Warnings, err)
	}
	if _, _, _, err := compileStages([]Stage{stage}, false, ebpf.XDP, nil); err == nil || !strings.Contains(err.Error(), "--cbpf") {
		t.Errorf("cbpf: %v", err)
	}
	stage.Expr = "eth"
	if _, _, _, err := compileStages([]Stage{stage}, true, ebpf.XDP, nil); err == nil || !strings.Contains(err.Error(), "ipv6") {
		t.Errorf("absent layer: %v", err)
	}
}

func TestStatKeyLayout(t *testing.T) {
	target := attach.Target{Generated: true, Params: []attach.FuncParamInfo{{Name: "site", Index: 1, Size: 4}}}
	for _, tc := range []struct {
		pt     ebpf.ProgramType
		stage  Stage
		member string
		size   uint32
	}{
		{ebpf.XDP, Stage{Stats: []StatSpec{{By: "action"}}, IsFexit: true}, "action", 12},
		{ebpf.SocketFilter, Stage{Stats: []StatSpec{{By: "action"}}, IsFexit: true}, "action", 6},
		{ebpf.XDP, Stage{Stats: []StatSpec{{By: "arg:site"}}, StatSites: [][]uint32{{1, 1, 8}, {4}}}, "arg_site", 5},
	} {
		plan := statPlan(t, tc.pt, tc.stage)
		g, err := plan.statGrouping(tc.stage.Stats[0], 0, []attach.Target{target, target}, nil)
		if err != nil {
			t.Fatal(err)
		}
		spec := (&statTable{}).mapSpec(2)
		g.configure(spec)
		if spec.Type != ebpf.PerCPUHash || spec.MaxEntries != tc.size || spec.KeySize != 12 || spec.Key.(*btf.Struct).Members[2].Name != tc.member {
			t.Fatalf("key %s spec %+v", tc.member, spec)
		}
		plan.stat.tables[0].group = g
		ins := plan.statInsns(t, filter.TargetFilters{}, 0)
		if err := checkObserverHelpers(ins, nil); err != nil || mapLoads(ins)[testTableFD] != 2 {
			t.Fatalf("lookups: %v %v", mapLoads(ins), err)
		}
		if tc.pt == ebpf.SocketFilter && !slices.Contains(ins, asm.Mov.Imm(asm.R3, 1)) {
			t.Error("nonzero return not collapsed")
		}
	}
}

func TestStatBySetErrors(t *testing.T) {
	def := &setmap.Definition{ValFields: []setmap.KeyField{{Size: 4}}}
	c := compiledStage{slots: newPktSetSlots([]*setmap.Set{{SpecRef: setmap.SpecRef{Name: "a"}, Def: def}})}
	if err := c.selectStatTag("b", nil); err == nil || !strings.Contains(err.Error(), "--set") {
		t.Errorf("undeclared: %v", err)
	}
	if err := c.selectStatTag("a", nil); err == nil || !strings.Contains(err.Error(), "--arg-filter") {
		t.Errorf("unused: %v", err)
	}
	c.pktRefs = []string{"a"}
	filters := []filter.TargetFilters{{Sets: []filter.SetFilter{{SetName: "a"}}}}
	if err := c.selectStatTag("a", filters); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Errorf("duplicate: %v", err)
	}
}

func TestStatByFieldWidth(t *testing.T) {
	for _, field := range []string{"ip.dst", "ip.src[0:9]", "ip.total_length"} {
		stage := Stage{Expr: "eth/ipv4@ip", Stats: []StatSpec{{By: field, Field: statPacketValue(t, 0, field).Expr}}}
		plan := statPlan(t, ebpf.XDP, stage)
		if g, err := plan.statGrouping(stage.Stats[0], 0, []attach.Target{{}}, nil); err != nil || g.runtime == nil {
			t.Errorf("by %s: %v", field, err)
		}
	}
}

func TestStatWideColumnRejected(t *testing.T) {
	stage := Stage{Expr: "eth/ipv6", Stats: []StatSpec{{Values: []StatValue{statPacketValue(t, 0, "ipv6.src")}}}}
	plan := statPlan(t, ebpf.XDP, stage, "addr")
	p := Probe{plan: plan}
	if err := p.bindStatValues(plan.stat.tables[0]); err == nil || !strings.Contains(err.Error(), "64 bits") {
		t.Fatalf("wide sum: %v", err)
	}
}

func TestStatRetKey(t *testing.T) {
	g := statGrouping{runtime: &runtimeKeys{}, by: "arg:ret", args: []attach.FuncParamInfo{
		{Signed: true, RetSigned: true, Size: 4, RetSize: 4},
		{Size: 8},
		{Signed: true, Size: 4}, // ordinary argument named ret
		{Size: 4, RetSize: 4},
	}}
	for _, tc := range []struct {
		slot     uint32
		value    int64
		name     string
		unsigned bool
	}{
		{0, -22, "EINVAL", false}, {0, -524, "ENOTSUPP", false}, {0, 22, "", false}, {0, -65558, "", false},
		{1, -22, "", true}, {2, -22, "", false}, {3, 4294967274, "", false},
	} {
		got := g.decodeKey(runtimeKey{Slot: tc.slot, Low: uint64(tc.value)})
		if got.Value != tc.value || got.Name != tc.name || got.Unsigned != tc.unsigned {
			t.Errorf("%+v: %+v", tc, got)
		}
	}
}

func TestStatVLANCopyFailures(t *testing.T) {
	withTCVlanReinsert(t)
	plan := statPlan(t, ebpf.SchedCLS, Stage{Expr: "eth/vlan/ipv4/tcp"})
	ins := plan.statInsns(t, filter.TargetFilters{}, 0)
	reads := 0
	for i, op := range ins {
		if op == asm.FnProbeReadKernel.Call() {
			reads++
			if ins[i+1].Reference() != noPacketLabel {
				t.Errorf("unchecked scratch read at %d", i)
			}
		}
	}
	if reads != 3 {
		t.Errorf("got %d reads, want MAC, payload and plain copies", reads)
	}
}

func TestStatReattachPreservesMisses(t *testing.T) {
	run := statRun{slots: map[int]*statSlot{3: {misses: 7}}}
	newObserver := new(ebpf.Program)
	run.bind(3, newObserver, false, nil)
	if s := run.slots[3]; s.observer != newObserver || s.misses != 7 {
		t.Fatalf("slot after reattach: %+v", s)
	}
}

func TestStatEntryBudgets(t *testing.T) {
	for _, tc := range []struct {
		entries int
		hist    bool
		want    int
	}{
		{0, false, 16384}, {0, true, 1024}, {1, false, 1}, {50000, true, 50000},
	} {
		spec := StatSpec{By: "ipv4.dst", Field: statPacketValue(t, 0, "ipv4.dst").Expr, MaxEntries: tc.entries}
		if tc.hist {
			spec.Columns = []string{"h"}
			spec.Forms = []string{"hist"}
		}
		plan := statPlan(t, ebpf.XDP, Stage{Expr: "eth/ipv4", Stats: []StatSpec{spec}})
		g, err := plan.statGrouping(spec, 0, make([]attach.Target, 3), nil)
		if err != nil {
			t.Fatal(err)
		}
		m := (&statTable{}).mapSpec(3)
		run := statRun{limit: 3}
		run.prepareGroup(g, m)
		if *g.remaining != int64(tc.want) || m.MaxEntries != uint32(tc.want+3) || m.Flags != 0 {
			t.Fatalf("%+v: %d left, %v", tc, *g.remaining, m)
		}
	}
	plan := statPlan(t, ebpf.XDP, Stage{IsFexit: true})
	for _, bad := range []StatSpec{{MaxEntries: 1}, {By: "action", MaxEntries: -1}, {By: "action", MaxEntries: MaxStatEntries + 1}} {
		if _, err := plan.statGrouping(bad, 0, []attach.Target{{}}, nil); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	g, err := plan.statGrouping(StatSpec{By: "action", MaxEntries: MaxStatEntries}, 0, []attach.Target{{}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	m := (&statTable{}).mapSpec(1)
	run := statRun{limit: 1}
	run.prepareGroup(g, m)
	if m.MaxEntries != 6 {
		t.Fatalf("fixed set allocated %d rows", m.MaxEntries)
	}
}

func TestStatTableMemory(t *testing.T) {
	m := &ebpf.MapSpec{Name: "table", Type: ebpf.PerCPUHash, MaxEntries: 50001, ValueSize: 8}
	run := statRun{}
	size, n, err := run.tableSize(m, 128, 400<<20, 400<<20)
	if err != nil || n != 51201024 || !strings.Contains(size, "50001 rows x 128 possible CPUs x 8 bytes = 51201024 bytes") {
		t.Fatal(size, n, err)
	}
	if _, _, err := run.tableSize(m, 128, 400<<20, 400<<20); err == nil || !strings.Contains(err.Error(), "quarter of memory") {
		t.Fatal("ignored preceding table")
	}
	for _, tc := range []struct {
		value        uint32
		total, avail uint64
		want         string
	}{
		{536, 4 << 30, 4 << 30, "3430468608 bytes"}, {8, 8 << 30, 64 << 20, "half of available memory"}, {8, 8 << 30, 240 << 20, "three quarters of available memory"}, {32769, 1 << 50, 1 << 50, "32768 bytes per CPU"},
	} {
		m.ValueSize = tc.value
		if _, _, err := new(statRun).tableSize(m, 128, tc.total, tc.avail); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}

func TestStatSharedBudget(t *testing.T) {
	var budget StatBudget
	first, second := statRun{budget: &budget}, statRun{budget: &budget}
	m := &ebpf.MapSpec{Name: "table", Type: ebpf.PerCPUHash, MaxEntries: 50001, ValueSize: 8}
	reserve := func(run *statRun) error { _, _, err := run.tableSize(m, 128, 400<<20, 400<<20); return err }
	if err := reserve(&first); err != nil {
		t.Fatal(err)
	}
	if err := reserve(&second); err == nil || !strings.Contains(err.Error(), "115202304 bytes") {
		t.Fatalf("shared storage: %v", err)
	}
	if left := budget.Without([]*Probe{{plan: &attachPlan{stat: &first}}, {}}); left.mapBytes != 0 || left.readBytes != 0 || budget.mapBytes == 0 {
		t.Fatal("wrong budget without the first table", left, &budget)
	}
	first.keepBudget(0, 0)
	if err := reserve(&second); err != nil {
		t.Fatal(err)
	}
	second.keepBudget(0, 0)
	if budget.mapBytes != 0 || budget.readBytes != 0 {
		t.Fatal("leaked budget")
	}
}

// Every hook of an inject-run is checked alone but charged to one budget.
func TestStatBudgetManyHooks(t *testing.T) {
	const memory = 32 << 30
	m := &ebpf.MapSpec{Name: "table", Type: ebpf.PerCPUHash, MaxEntries: MaxStatEntries + 1 + StatFollowerSlots, ValueSize: 8}
	admitted := func(budget func() *StatBudget) int {
		for i := range 16 {
			run := statRun{budget: budget()}
			if _, _, err := run.tableSize(m, 128, memory, memory); err != nil {
				if !strings.Contains(err.Error(), "three quarters of available memory") {
					t.Fatal(err)
				}
				return i
			}
		}
		return 16
	}
	var shared StatBudget
	if n := admitted(func() *StatBudget { return &shared }); n != 4 {
		t.Errorf("one budget admitted %d tables, want 4", n)
	}
	if n := admitted(func() *StatBudget { return new(StatBudget) }); n != 16 {
		t.Errorf("separate budgets admitted %d tables, want 16", n)
	}
}

func TestStatIPv4Keys(t *testing.T) {
	for _, tc := range []struct{ proto, field, want string }{
		{"icmp", "icmp.redirect.gateway", "192.0.2.1"},
		{"igmp", "igmp.group", "192.0.2.1"},
		{"igmp", "igmp.group[0:32]", ""},
		{"dhcp", "dhcp.xid", ""},
	} {
		g := statGrouping{by: tc.field, runtime: &runtimeKeys{protocol: tc.proto, width: 32}}
		if got := g.decodeKey(runtimeKey{Low: 0xc0000201}); got.Address != tc.want {
			t.Errorf("%s: got %q, want %q", tc.field, got.Address, tc.want)
		}
	}
}

func TestCheckInjectedStatLoads(t *testing.T) {
	target := attach.Target{FuncName: "rec", HookType: ebpf.XDP, Generated: true, Params: []attach.FuncParamInfo{{Name: "site", Size: 4}}}
	budget := new(StatBudget)
	check := InjectedStatCheck{Stage: Stage{StatBudget: budget, InjectedStat: true, Expr: "eth",
		Stats: []StatSpec{{}, {By: "arg:site", MaxEntries: 4}}}}
	if err := check.Check(target, filter.TargetFilters{}, []uint32{1}); err != nil {
		t.Fatal(err)
	}
	before := budget.Without(nil)
	if err := check.Check(target, filter.TargetFilters{}, nil); err == nil || !strings.Contains(err.Error(), "no sites") {
		t.Fatalf("missing sites: %v", err)
	}
	if err := check.Check(target, filter.TargetFilters{}, []uint32{2}); err != nil {
		t.Fatal(err)
	}
	// Only the successful follower adds an ungrouped row. The grouped and
	// auxiliary maps already include every slot.
	row := new(StatBudget)
	single := InjectedStatCheck{Stage: Stage{StatBudget: row, InjectedStat: true, Stats: []StatSpec{{}}}}
	if err := single.Check(target, filter.TargetFilters{}, nil); err != nil {
		t.Fatal(err)
	}
	if budget.mapBytes != before.mapBytes+row.mapBytes || budget.readBytes != before.readBytes+row.readBytes {
		t.Fatalf("second load charged %d+%d bytes, want %d+%d", budget.mapBytes-before.mapBytes, budget.readBytes-before.readBytes, row.mapBytes, row.readBytes)
	}
}
