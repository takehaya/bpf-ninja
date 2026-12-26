package program

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/testutil"
)

func TestBpfStatExtremes(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	target := attach.Target{Program: loadDummyXDP(t), Type: ebpf.XDP, FuncName: xdpFuncName}
	spec := StatSpec{Columns: []string{"low", "high", "neg", "absent", "bytes"}, Forms: []string{"min", "max", "max", "min", "sum"}}
	for i, expr := range []string{"ipv4.ttl", "ipv4.ttl", "ipv4.ttl - 100", "vlan.tci"} {
		spec.Values = append(spec.Values, statPacketValue(t, i, expr))
	}
	stage := Stage{Expr: "eth/vlan?/ipv4", Stats: []StatSpec{spec, {Columns: []string{"low", "high"}, Forms: []string{"min", "max"}, By: "ipv4.protocol", Field: statPacketValue(t, 0, "ipv4.protocol").Expr}}}
	p := loadStatOrFail(t, []attach.Target{target}, stage, nil)
	if s := readStatOrFail(t, p, 0); s.Extremes[0].Valid || s.Extremes[1].Valid {
		t.Fatal("empty extrema are present")
	}
	cpus := affinityCPUs(t)
	var wg sync.WaitGroup
	for j, cpu := range cpus {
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
			for _, ttl := range []byte{60, 10, 90, 40} {
				pkt := tcpPacket(0, 80, 443)
				pkt[22] = ttl + byte(j%10)
				if _, err := target.Program.Run(&ebpf.RunOptions{Data: pkt}); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	if err := p.Quiesce(); err != nil {
		t.Fatal(err)
	}
	samples, err := p.ReadStat(0)
	if err != nil {
		t.Fatal(err)
	}
	s := samples[0]
	n := uint64(4 * len(cpus))
	if sumCPUs(s.Calls) != n || sumCPUs(s.Columns[4]) != n*64 || !s.Extremes[0].Valid || s.Extremes[0].Value != 10 || !s.Extremes[1].Valid || s.Extremes[1].Value != 90+uint64(min(len(cpus)-1, 9)) {
		t.Fatalf("calls %v min %+v max %+v", s.Calls, s.Extremes[0], s.Extremes[1])
	}
	if s.Extremes[2].Valid || sumCPUs(s.Extremes[2].Negative) != n || s.Extremes[3].Valid || sumCPUs(s.Missing[3]) != n {
		t.Fatalf("negative %+v missing %+v", s.Extremes[2], s.Missing)
	}
	for _, e := range s.Extremes {
		if sumCPUs(e.Lost) != 0 {
			t.Fatal(e)
		}
	}
	key := samples[1].Keys[StatKey{Value: 6}]
	if sumCPUs(key.Calls) != n || key.Extremes[0].Value != 64 || key.Extremes[1].Value != 64 {
		t.Fatalf("grouped %+v", key)
	}
}

func TestBpfStatExtremeRetries(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	for _, failures := range []int{0, 3, 4} {
		target := attach.Target{Program: loadDummyXDP(t), Type: ebpf.XDP, FuncName: xdpFuncName}
		stage := Stage{Stats: []StatSpec{{Columns: []string{"low"}, Forms: []string{"min"}}}}
		plan := statPlan(t, ebpf.XDP, stage)
		plan.slots = 1
		p := &Probe{plan: plan}
		defer func() { _ = p.Close() }()
		if err := p.createStatMaps([]attach.Target{target}, nil, false, false); err != nil {
			t.Fatal(err)
		}
		ins := plan.statInsns(t, filter.TargetFilters{}, 0)
		// Force the expected word to disagree with the initialized minimum.
		var cas []int
		for i, op := range ins {
			if op.OpCode == asm.CmpXchg.OpCode(asm.DWord) && op.Constant == 0xf1 {
				cas = append(cas, i)
			}
		}
		if len(cas) != 4 {
			t.Fatalf("got %d cmpxchg instructions, want 4", len(cas))
		}
		for _, i := range slices.Backward(cas[:failures]) {
			ins = slices.Insert(ins, i-1, asm.Mov.Imm(asm.R0, 0))
		}
		prog, err := ebpf.NewProgramWithOptions(&ebpf.ProgramSpec{Type: ebpf.Tracing, AttachType: ebpf.AttachTraceFEntry, AttachTo: xdpFuncName, AttachTarget: target.Program, Instructions: ins, License: "GPL"}, ebpf.ProgramOptions{LogLevel: ebpf.LogLevelInstruction | ebpf.LogLevelStats, LogSizeStart: 1 << 20})
		if err != nil {
			t.Fatal(err)
		}
		log := prog.VerifierLog
		_ = prog.Close()
		if !strings.Contains(log, "cmpxchg") {
			t.Fatalf("no cmpxchg in verifier log: %s", log)
		}
		if failures == 0 {
			for line := range strings.SplitSeq(log, "\n") {
				if strings.Contains(line, "cmpxchg") {
					t.Log(line)
					break
				}
			}
		}
		if err := attachTracingProbe(p, target.Program, "stat_retry", xdpFuncName, ebpf.AttachTraceFEntry, ins, false, target.Availability); err != nil {
			t.Fatal(err)
		}
		plan.stat.bind(0, p.progs[0], false, nil)
		for range 3 {
			runWithMarker(t, target.Program, 0)
		}
		s := readStatOrFail(t, p, 0)
		e := s.Extremes[0]
		want := uint64(0)
		if failures == 4 {
			want = 3
		}
		if sumCPUs(s.Calls) != 3 || sumCPUs(e.Lost) != want || sumCPUs(s.Missing[0]) != 0 || e.Valid != (failures < 4) || e.Valid && e.Value != 64 {
			t.Fatalf("%d failures: %+v, missing %v", failures, e, s.Missing)
		}
	}
}

func TestBpfStatExtremeArguments(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	prog := loadXDPByName(t, argMemberSource, "member_target")
	target := followerTarget(t, progID(t, prog), "sdf_classify")
	tf := statArgs(t, target, "q->target.small", "q->seid", "q->target.small", "q->seid", "")
	stage := Stage{Stats: []StatSpec{
		{Columns: []string{"small", "id"}, Forms: []string{"min", "max"}},
		{Columns: []string{"small", "id", "bytes"}, Forms: []string{"hist", "min", "sum"}},
	}}
	p := loadStatOrFail(t, []attach.Target{target}, stage, []filter.TargetFilters{tf})
	stage.Stats[1].Columns = stage.Stats[1].Columns[:2]
	stage.Stats[1].Forms = stage.Stats[1].Forms[:2]
	argsOnly := loadStatOrFail(t, []attach.Target{target}, stage, []filter.TargetFilters{tf})
	for _, k := range []byte{0, 1, 0} {
		runWithMarker(t, prog, k)
	}
	s, err := p.ReadStat(0)
	if err != nil {
		t.Fatal(err)
	}
	if a, err := argsOnly.ReadStat(0); err != nil || sumCPUs(a[1].Buckets[0][65]) != 2 || a[1].Extremes[1].Value != 5 {
		t.Fatalf("argument tables: %v %v", a, err)
	}
	if e := s[0].Extremes[0]; e.Valid || sumCPUs(e.Negative) != 2 || sumCPUs(s[0].Missing[0]) != 1 || s[0].Extremes[1].Value != 5 {
		t.Fatal(s[0])
	}
	if sumCPUs(s[1].Buckets[0][65]) != 2 || sumCPUs(s[1].Missing[0]) != 1 || s[1].Extremes[1].Value != 5 || sumCPUs(s[1].Columns[2]) != 192 {
		t.Fatal(s[1])
	}
}

func TestBpfStatExtremeFollower(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	first := loadXDPByName(t, multiNoinlineSource("xdp_gen1"), "xdp_gen1")
	second := loadXDPByName(t, multiNoinlineSource("xdp_gen2"), "xdp_gen2")
	target := followerTarget(t, progID(t, first), "capture_pt")
	target.Generated = true
	p := loadStatOrFail(t, []attach.Target{target}, Stage{Stats: []StatSpec{{Columns: []string{"min"}, Forms: []string{"min"}}}}, nil)
	slot, _, err := p.AttachStatFollower(0, followerTarget(t, progID(t, second), "capture_pt"), filter.TargetFilters{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	runWithMarker(t, second, 0)
	if s := readStatOrFail(t, p, slot); !s.Extremes[0].Valid || s.Extremes[0].Value != 64 {
		t.Fatal(s.Extremes[0])
	}
}

func TestBpfStatEightGroupedTables(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	target := attach.Target{Program: loadDummyXDP(t), Type: ebpf.XDP, FuncName: xdpFuncName}
	stage := Stage{Expr: "eth/ipv4/tcp"}
	for _, by := range []string{"tcp.sport", "tcp.dport", "ipv4.src", "ipv4.dst", "eth.src", "eth.dst", "ipv4.total_length", "ipv4.src[0:16]"} {
		stage.Stats = append(stage.Stats, StatSpec{
			By: by, Field: statPacketValue(t, 0, by).Expr,
			Columns: []string{"low", "high", "sizes", "bytes"}, Forms: []string{"min", "max", "hist", "sum"},
		})
	}
	p, err := LoadStat([]attach.Target{target}, stage, nil, true, nil, false)
	if err != nil {
		t.Fatal(strings.SplitN(err.Error(), "\n", 2)[0])
	}
	defer func() { _ = p.Close() }()
	checkGroupedLengths(t, target, p)
}

// With twice the columns and capture, some kernels reach their verifier
// limit. A refusal must identify the combination and say how to reduce it.
func TestBpfStatComplexCapture(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	target := attach.Target{Program: loadDummyXDP(t), Type: ebpf.XDP, FuncName: xdpFuncName}
	stage := Stage{Expr: "eth/vlan?/ipv4/tcp", IsFexit: true}
	for range 8 {
		stage.Stats = append(stage.Stats, StatSpec{
			By: "tcp.dport", Field: statPacketValue(t, 0, "tcp.dport").Expr,
			Columns: []string{"lo", "hi", "sizes", "bytes", "lo2", "hi2", "sizes2", "bytes2"},
			Forms:   []string{"min", "max", "hist", "sum", "min", "max", "hist", "sum"},
		})
	}
	p, err := LoadMultiPoint([]attach.Target{target}, []Stage{stage}, nil, true, nil, EmitBoth)
	if err != nil {
		line, _, _ := strings.Cut(err.Error(), "\n")
		var ve *ebpf.VerifierError
		if !errors.As(err, &ve) || !strings.Contains(line, "--stat tables are too complex together") || !strings.Contains(line, "fewer tables or fewer min/max columns") {
			t.Fatal(line)
		}
		t.Log(line)
		return
	}
	defer func() { _ = p.Close() }()
	checkGroupedLengths(t, target, p)
}

func checkGroupedLengths(t *testing.T, target attach.Target, p *Probe) {
	t.Helper()
	runTCP(t, target.Program, 1, 80, 443)
	tables, err := p.ReadStat(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(tables) != 8 {
		t.Fatalf("got %d tables, want 8", len(tables))
	}
	for i, table := range tables {
		if len(table.Keys) != 2 || sumCPUs(table.Keys[StatKey{Other: true}].Calls) != 0 {
			t.Fatalf("table %d: want one key and empty other", i+1)
		}
		for k, row := range table.Keys {
			if k.Other {
				continue
			}
			for j := 0; j < len(row.Columns); j += 4 {
				if sumCPUs(row.Calls) != 1 || row.Extremes[j].Value != 64 || row.Extremes[j+1].Value != 64 || sumCPUs(row.Buckets[j+2][7]) != 1 || sumCPUs(row.Columns[j+3]) != 64 {
					t.Errorf("table %d: unexpected length counts for %v at column %d", i+1, k, j)
				}
			}
		}
	}
}
