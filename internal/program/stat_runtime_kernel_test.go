package program

import (
	"encoding/binary"
	"slices"
	"sync"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/testutil"
	"golang.org/x/sys/unix"
)

func TestBpfStatRuntimeKeys(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	target := attach.Target{Program: loadDummyXDP(t), FuncName: xdpFuncName, Type: ebpf.XDP}
	key := func(s string) StatSpec { return StatSpec{By: s, Field: statPacketValue(t, 0, s).Expr} }
	stage := Stage{Expr: "eth/vlan?/ipv4@ip/tcp", Stats: []StatSpec{key("ip.dst"), key("eth.src"), key("vlan.tci"), key("tcp.dport"), {}}}
	stage.Stats[0].Columns = []string{"bytes"}
	p, err := LoadMultiPoint([]attach.Target{target}, []Stage{stage}, nil, true, nil, EmitBoth)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	for _, port := range []uint16{0, 80, 80} {
		pkt := tcpPacket(1, 0, port)
		copy(pkt[6:], []byte{0x02, 0, 0, 1, 2, 3})
		copy(pkt[30:], []byte{192, 0, 2, 1})
		if _, err := target.Program.Run(&ebpf.RunOptions{Data: pkt}); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.Quiesce(); err != nil {
		t.Fatal(err)
	}
	if stats, err := p.ExportStats(); err != nil || stats.Submitted != 3 {
		t.Fatalf("export %+v %v", stats, err)
	}
	s, err := p.ReadStat(0)
	if err != nil {
		t.Fatal(err)
	}
	if !p.StatTableHasBTF() || sumCPUs(s[4].Calls) != 3 {
		t.Fatal("plain count or BTF")
	}
	for i, want := range []map[StatKey]uint64{
		{{Value: 0xc0000201, Address: "192.0.2.1"}: 3},
		{{Value: 0x020000010203, Address: "02:00:00:01:02:03"}: 3},
		{{Other: true}: 3},
		{{Value: 0}: 1, {Value: 80}: 2},
	} {
		for k, n := range want {
			if sumCPUs(s[i].Keys[k].Calls) != n || i == 0 && sumCPUs(s[i].Keys[k].Columns[0]) != 64*n {
				t.Fatalf("table %d want %+v x %d got %+v", i, k, n, s[i].Keys)
			}
		}
	}
}

func TestBpfStatRuntimeIPv6(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	target := attach.Target{Program: loadDummyXDP(t), FuncName: xdpFuncName, Type: ebpf.XDP}
	stage := Stage{IsFexit: true, Expr: "eth/ipv6@ip", Stats: []StatSpec{{By: "ip.dst", Field: statPacketValue(t, 0, "ip.dst").Expr, Columns: []string{"low"}, Forms: []string{"min"}}, {}}}
	p := loadStatOrFail(t, []attach.Target{target}, stage, nil)
	for _, v := range []byte{0, 1, 1} {
		pkt := make([]byte, 64)
		pkt[12], pkt[13], pkt[14], pkt[20] = 0x86, 0xdd, 0x60, 59
		pkt[38], pkt[39], pkt[53] = 0x20, v, 1
		if _, err := target.Program.Run(&ebpf.RunOptions{Data: pkt}); err != nil {
			t.Fatal(err)
		}
	}
	s := readStatOrFail(t, p, 0)
	for i, addr := range []string{"2000::1", "2001::1"} {
		k := StatKey{High: uint64(0x2000+i) << 48, Value: 1, Wide: true, Address: addr}
		row := s.Keys[k]
		if sumCPUs(row.Calls) != uint64(i+1) || row.Extremes[0].Value != 64 {
			t.Fatalf("key %+v: %+v", k, s.Keys)
		}
	}
}

func TestBpfStatRuntimeConcurrent(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	target := attach.Target{Program: loadDummyXDP(t), FuncName: xdpFuncName, Type: ebpf.XDP}
	stage := Stage{Expr: "eth/ipv4/tcp", Stats: []StatSpec{{By: "tcp.dport", Field: statPacketValue(t, 0, "tcp.dport").Expr, Columns: []string{"low"}, Forms: []string{"min"}, Values: []StatValue{statPacketValue(t, 0, "ipv4.ttl")}}, {}}}
	p := loadStatOrFail(t, []attach.Target{target}, stage, nil)
	cpus := affinityCPUs(t)
	var wg sync.WaitGroup
	const count = defaultStatEntries + 100
	// Leave room for in-flight reservations for the same key. Fill
	// the last rows in order to make the exact cutoff deterministic.
	const concurrent = defaultStatEntries - 8
	start, done := make(chan struct{}), make(chan struct{})
	for i, cpu := range cpus[:min(len(cpus), 4)] {
		wg.Go(func() {
			unpin, err := pinThread(cpu)
			if err != nil {
				t.Error(err)
				return
			}
			defer func() {
				if err := unpin(); err != nil {
					t.Error(err)
				}
			}()
			pkt := tcpPacket(1, 80, 0)
			pkt[22] = byte(40 - i)
			<-start
			for j := range concurrent {
				binary.BigEndian.PutUint16(pkt[36:], uint16(j))
				if _, err := target.Program.Run(&ebpf.RunOptions{Data: pkt}); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	go func() { wg.Wait(); close(done) }()
	close(start)
	prev := map[StatKey]uint64{}
	for {
		select {
		case <-done:
			for i := range min(len(cpus), 4) {
				for j := concurrent; j < count; j++ {
					pkt := tcpPacket(1, 80, uint16(j))
					pkt[22] = byte(40 - i)
					if _, err := target.Program.Run(&ebpf.RunOptions{Data: pkt}); err != nil {
						t.Fatal(err)
					}
				}
			}
			checkRuntimeTotals(t, p, prev, uint64(min(len(cpus), 4)), count)
			return
		default:
			s := readStatOrFail(t, p, 0)
			for k, n := range prev {
				if sumCPUs(s.Keys[k].Calls) < n {
					t.Errorf("key %+v decreased", k)
				}
			}
			for k, row := range s.Keys {
				prev[k] = sumCPUs(row.Calls)
			}
		}
	}
}

func checkRuntimeTotals(t *testing.T, p *Probe, prev map[StatKey]uint64, workers, count uint64) {
	t.Helper()
	if err := p.Quiesce(); err != nil {
		t.Fatal(err)
	}
	s, err := p.ReadStat(0)
	if err != nil {
		t.Fatal(err)
	}
	var all uint64
	for k, row := range s[0].Keys {
		n := sumCPUs(row.Calls)
		all += n
		if !k.Other && (n != workers || k.Value < 0 || k.Value >= defaultStatEntries || row.Extremes[0].Value != 41-workers) {
			t.Fatalf("key %+v calls %d want %d, min %+v", k, n, workers, row.Extremes[0])
		}
		if n < prev[k] || n > 0 && (!row.Extremes[0].Valid || row.Extremes[0].Value < 41-workers || row.Extremes[0].Value > 40) {
			t.Fatalf("key %+v calls %d min %+v", k, n, row.Extremes[0])
		}
	}
	other := sumCPUs(s[0].Keys[StatKey{Other: true}].Calls)
	t.Logf("keys %d other %d calls %d workers %d", len(s[0].Keys)-1, other, all, workers)
	if all != workers*count || all != sumCPUs(s[1].Calls) || s[0].RecursionMisses != 0 || len(s[0].Keys) != defaultStatEntries+1 || other != workers*(count-defaultStatEntries) {
		t.Fatal("wrong total or limit")
	}
}

func TestBpfStatRuntimeArguments(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	prog := loadXDPByName(t, argMemberSource, "member_target")
	target := followerTarget(t, progID(t, prog), "sdf_classify")
	p := loadStatOrFail(t, []attach.Target{target}, Stage{Stats: []StatSpec{
		{By: "arg:q->target.small"}, {By: "arg:n"}, {By: "arg:q->seid"}, {},
	}}, nil)
	if !p.plan.packetFree() {
		t.Fatal("argument keys should not require packets")
	}
	for _, v := range []byte{0, 1, 0} {
		runWithMarker(t, prog, v)
	}
	s, err := p.ReadStat(0)
	if err != nil {
		t.Fatal(err)
	}
	for i, k := range []int64{-7, 7, 5} {
		n := sumCPUs(s[i].Keys[StatKey{Value: k}].Calls)
		other := sumCPUs(s[i].Keys[StatKey{Other: true}].Calls)
		if n != []uint64{2, 3, 2}[i] || n+other != 3 || n+other != sumCPUs(s[3].Calls) {
			t.Fatalf("key %d calls %d other %d", k, n, other)
		}
	}
}

func TestBpfStatRuntimeFollower(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	first := loadXDPByName(t, multiNoinlineSource("first"), "first")
	second := loadXDPByName(t, multiNoinlineSource("second"), "second")
	target := followerTarget(t, progID(t, first), "capture_pt")
	target.Generated = true
	later := followerTarget(t, progID(t, second), "capture_pt")
	stage := Stage{Expr: "eth/ipv4/tcp", Stats: []StatSpec{{MaxEntries: 2, By: "tcp.dport", Field: statPacketValue(t, 0, "tcp.dport").Expr}, {}}}
	p := loadStatOrFail(t, []attach.Target{target}, stage, nil)

	runTCP(t, first, 1, 80, 80)
	checkStatKeys(t, p, map[StatKey][]uint64{{Value: 80}: {1}})
	for i := 1; i <= 2; i++ {
		slot, notes, err := p.AttachStatFollower(0, later, filter.TargetFilters{}, nil)
		if err != nil || len(notes) != (i-1) {
			t.Fatalf("slot %d %v %v", slot, notes, err)
		}
		for _, port := range []uint16{80, 81, 81, 80} {
			runTCP(t, second, 1, 80, port)
		}
		s, err := p.ReadStat(slot)
		if err != nil {
			t.Fatal(err)
		}
		if sumCPUs(s[0].Keys[StatKey{Value: 80}].Calls) != uint64(4-i*2) || sumCPUs(s[0].Keys[StatKey{Other: true}].Calls) != uint64(i*2) || sumCPUs(s[1].Calls) != 4 {
			t.Fatalf("slot %d %+v", slot, s)
		}
		p.DetachFollowers(later.ProgID)
	}
	checkStatKeys(t, p, map[StatKey][]uint64{{Value: 80}: {1}})
}

// Replace just the helper return to exercise allocation and nested update
// failure deterministically. For EEXIST, force the first lookup to miss so
// every subsequent call races an already inserted key.
func TestBpfStatRuntimeInsertFailure(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	for _, tc := range []struct {
		name  string
		errno int32
	}{{"memory", -int32(unix.ENOMEM)}, {"busy", -int32(unix.EBUSY)}, {"race", 0}} {
		t.Run(tc.name, func(t *testing.T) {
			prog := loadDummyXDP(t)
			target := attach.Target{Program: prog, FuncName: xdpFuncName, Type: ebpf.XDP}
			stage := Stage{Expr: "eth/ipv4/tcp", Stats: []StatSpec{{By: "tcp.dport", Field: statPacketValue(t, 0, "tcp.dport").Expr, Columns: []string{"low"}, Forms: []string{"min"}}, {}}}
			plan := statPlan(t, ebpf.XDP, stage)
			plan.slots = 1
			p := &Probe{plan: plan}
			defer func() { _ = p.Close() }()
			if err := p.createStatMaps([]attach.Target{target}, nil, false, true); err != nil {
				t.Fatal(err)
			}
			ins := plan.statInsns(t, filter.TargetFilters{}, 0)
			i := slices.Index(ins, asm.FnMapUpdateElem.Call())
			if i < 0 {
				t.Fatal("no insertion")
			}
			k := StatKey{Other: true}
			left := int64(defaultStatEntries)
			if tc.errno != 0 {
				ins[i] = asm.Mov.Imm32(asm.R0, tc.errno)
			} else {
				first := slices.IndexFunc(ins[:i], func(op asm.Instruction) bool { return op.Reference() == "stat_found" })
				if first < 0 {
					t.Fatal("missing hit branch")
				}
				ins[first] = asm.Mov.Imm(asm.R0, 0)
				k = StatKey{Value: 443}
				left--
			}
			if err := attachTracingProbe(p, prog, "stat_fault", target.FuncName, ebpf.AttachTraceFEntry, ins, false, target.Availability); err != nil {
				t.Fatal(err)
			}
			plan.stat.bind(0, p.progs[0], false, nil)
			for range 3 {
				runTCP(t, prog, 1, 80, 443)
			}
			s, err := p.ReadStat(0)
			if err != nil {
				t.Fatal(err)
			}
			row := s[0].Keys[k]
			if (tc.errno == 0 && s[0].InsertFailures != 0) || (tc.errno != 0 && s[0].InsertFailures != 3) {
				t.Fatalf("errno %d: reported %d failures", tc.errno, s[0].InsertFailures)
			}
			if sumCPUs(row.Calls) != 3 || sumCPUs(s[1].Calls) != 3 || row.Extremes[0].Value != 64 || *plan.stat.tables[0].group.remaining != left {
				t.Fatalf("%v left %d", s, *plan.stat.tables[0].group.remaining)
			}
		})
	}
}

func TestBpfStatRuntimeHistogram(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	target := attach.Target{Program: loadDummyXDP(t), FuncName: xdpFuncName, Type: ebpf.XDP}
	spec := StatSpec{By: "tcp.dport", Field: statPacketValue(t, 0, "tcp.dport").Expr, Columns: []string{"length"}, Forms: []string{"hist"}}
	p := loadStatOrFail(t, []attach.Target{target}, Stage{Expr: "eth/ipv4/tcp", Stats: []StatSpec{spec, {}}}, nil)
	for i := range 1026 {
		runTCP(t, target.Program, 1, 80, uint16(i))
	}
	s, err := p.ReadStat(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(s[0].Keys) != 1025 || sumCPUs(s[1].Calls) != 1026 || *p.plan.stat.tables[0].group.remaining != 0 {
		t.Fatalf("rows %d calls %d remaining %d", len(s[0].Keys), sumCPUs(s[1].Calls), *p.plan.stat.tables[0].group.remaining)
	}
	for k, row := range s[0].Keys {
		n := uint64(1)
		if k.Other {
			n = 2
		}
		if k.Value >= 1024 || sumCPUs(row.Calls) != n || sumCPUs(row.Buckets[0][7]) != n {
			t.Errorf("key %+v: %+v", k, row)
		}
	}
}

// A failed packet copy must not feed zero-filled bytes to the filter or tables.
func TestBpfStatCopyFault(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	target := attach.Target{Program: loadDummyXDP(t), FuncName: xdpFuncName, Type: ebpf.XDP}
	const field = "eth.ethertype"
	spec := StatSpec{By: field, Field: statPacketValue(t, 0, field).Expr,
		Columns: []string{"ether", "low", "buckets"}, Forms: []string{"sum", "min", "hist"}}
	for i := range spec.Columns {
		spec.Values = append(spec.Values, statPacketValue(t, i, field))
	}
	for _, name := range []string{"control", "fault"} {
		t.Run(name, func(t *testing.T) {
			plan := statPlan(t, ebpf.XDP, Stage{Expr: "eth", Stats: []StatSpec{spec}})
			plan.slots = 1
			p := &Probe{plan: plan}
			defer func() { _ = p.Close() }()
			if err := p.createStatMaps([]attach.Target{target}, nil, false, true); err != nil {
				t.Fatal(err)
			}
			ins := plan.statInsns(t, filter.TargetFilters{}, 0)
			if name == "fault" {
				i := slices.Index(ins, asm.FnProbeReadKernel.Call())
				if i < 0 {
					t.Fatal("no packet read")
				}
				ins = slices.Insert(ins, i, asm.Mov.Imm(asm.R3, 1))
			}
			if err := attachTracingProbe(p, target.Program, "stat_copy", target.FuncName, ebpf.AttachTraceFEntry, ins, false, target.Availability); err != nil {
				t.Fatal(err)
			}
			plan.stat.bind(0, p.progs[0], false, nil)
			for range 3 {
				runTCP(t, target.Program, 0, 80, 443)
			}
			s := readStatOrFail(t, p, 0)
			if name == "fault" {
				other := s.Keys[StatKey{Other: true}]
				if sumCPUs(s.NoPacket) != 3 || len(s.Keys) != 1 || sumCPUs(other.Calls) != 0 || other.Extremes[1].Valid || sumCPUs(other.Buckets[2][0]) != 0 {
					t.Errorf("unreadable %v, keys %d, other calls %v", s.NoPacket, len(s.Keys), other.Calls)
				}
				return
			}
			r := s.Keys[StatKey{Value: 2048}]
			if sumCPUs(s.NoPacket) != 0 || sumCPUs(r.Calls) != 3 || sumCPUs(r.Columns[0]) != 6144 || r.Extremes[1].Value != 2048 || sumCPUs(r.Buckets[2][12]) != 3 {
				t.Errorf("IPv4 calls and totals %v, unreadable %v", r.totals(), s.NoPacket)
			}
		})
	}
}

// Both functions run once per packet. The slot is part of the key,
// so each port needs two rows in each grouped table.
func TestBpfStatTableBudgets(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	prog := loadXDPByName(t, multiNoinlineSource("first"), "first")
	id := progID(t, prog)
	targets := []attach.Target{followerTarget(t, id, "first"), followerTarget(t, id, "capture_pt")}
	stage := Stage{Expr: "eth/ipv4/tcp"}
	for _, n := range []int{2, 4} {
		stage.Stats = append(stage.Stats, StatSpec{By: "tcp.dport", Field: statPacketValue(t, 0, "tcp.dport").Expr, MaxEntries: n, Columns: []string{"bytes"}})
	}
	stage.Stats = append(stage.Stats, StatSpec{})
	p := loadStatOrFail(t, targets, stage, nil)
	for _, port := range []uint16{10, 20, 30, 10, 20, 10} {
		runTCP(t, prog, 1, 80, port)
	}
	samples, err := p.ReadStats([]int{1, 0})
	if err != nil {
		t.Fatal(err)
	}
	for slot := range 2 {
		tables := samples[slot]
		if sumCPUs(tables[2].Calls) != 6 {
			t.Fatal(tables)
		}
		for i, want := range [][]uint64{{3, 0, 3}, {3, 2, 1}} {
			if tables[i].KeyLimit != 2*(i+1) || len(tables[i].Keys) != i+2 || tables[i].InsertFailures != 0 {
				t.Fatal(tables[i])
			}
			for j, k := range []StatKey{{Value: 10}, {Value: 20}, {Other: true}} {
				row := tables[i].Keys[k]
				if sumCPUs(row.Calls) != want[j] || want[j] != 0 && sumCPUs(row.Columns[0]) != 64*want[j] {
					t.Errorf("slot %d table %d key %+v: %+v", slot, i, k, row)
				}
			}
		}
	}
}
