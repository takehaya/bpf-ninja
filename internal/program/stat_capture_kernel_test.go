package program

import (
	"fmt"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/capture/fastrb"
	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/setmap"
	"github.com/takehaya/bpf-ninja/internal/testutil"
)

func TestBpfStatCaptureFullRing(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	old := RingbufSize
	RingbufSize = 65536
	defer func() { RingbufSize = old }()
	prog := loadDummyXDP(t)
	target := attach.Target{Program: prog, FuncName: xdpFuncName, Type: ebpf.XDP}
	stage := Stage{Stats: []StatSpec{{}, {Columns: []string{"bytes", "len"}, Forms: []string{"sum", "hist"}}}}
	p, err := LoadMultiPoint([]attach.Target{target}, []Stage{stage}, nil, true, nil, EmitBoth)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	if n, err := tracingLinksOn(progID(t, prog), 0); err != nil || len(n) != 1 {
		t.Fatalf("links %d, want 1: %v", n, err)
	}
	unpin, err := pinThread(affinityCPUs(t)[0])
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := unpin(); err != nil {
			t.Error(err)
		}
	}()
	const calls = 2048
	for range calls {
		runWithMarker(t, prog, 42)
	}
	if err := p.Quiesce(); err != nil {
		t.Fatal(err)
	}
	samples, err := p.ReadStat(0)
	if err != nil {
		t.Fatal(err)
	}
	if sumCPUs(samples[0].Calls) != calls || sumCPUs(samples[1].Calls) != calls || sumCPUs(samples[1].Columns[0]) != calls*64 || sumCPUs(samples[1].Buckets[1][7]) != calls {
		t.Fatal("a full ring changed the counters")
	}
	stats, err := p.ExportStats()
	if err != nil {
		t.Fatal(err)
	}
	var records uint64
	for _, m := range p.InnerMaps {
		reader, err := fastrb.New(m.FD(), int(m.MaxEntries()))
		if err != nil {
			t.Fatal(err)
		}
		for {
			before := records
			reader.ReadBatch(func(rec []byte) {
				records++
				if rec[metadataSize] != 42 {
					t.Errorf("unexpected record %x", rec[:metadataSize])
				}
			})
			if records == before {
				break
			}
		}
		_ = reader.Close()
	}
	if records == 0 || records != stats.Submitted || stats.ReserveFail == 0 || stats.LookupMiss != 0 || stats.CopyFail != 0 || records+stats.ReserveFail+stats.LookupMiss+stats.CopyFail != calls {
		t.Fatalf("calls %d records %d stats %+v", calls, records, stats)
	}
	t.Logf("calls=%d records=%d reserve_fail=%d", calls, records, stats.ReserveFail)
}

func TestBpfStatCaptureToggle(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	t.Run("plain", checkStatCaptureToggle)
	t.Run("ident", func(t *testing.T) {
		recordIdent(t)
		checkStatCaptureToggle(t)
	})
}

func checkStatCaptureToggle(t *testing.T) {
	prog := loadDummyXDP(t)
	target := attach.Target{Program: prog, FuncName: xdpFuncName, Type: ebpf.XDP}
	a, b := statSet(t, "a", "port:u16"), statSet(t, "b", "port:u16")
	addStatTag(t, a, 80, 11)
	addStatTag(t, b, 443, 22)
	stage := Stage{IsFexit: true, Expr: "eth/ipv4/tcp[sport in @a, dport in @b]", Stats: []StatSpec{
		{By: "@a", Columns: []string{"bytes"}},
		{By: "action", Columns: []string{"min", "max"}, Forms: []string{"min", "max"}, Values: []StatValue{statPacketValue(t, 0, "tcp.sport"), statPacketValue(t, 1, "tcp.dport")}},
	}}
	hist := StatSpec{}
	for i, expr := range []string{"tcp.sport", "tcp.dport", "ipv4.ttl", "ipv4.ihl", "ipv4.protocol", "pkt_len() - 14"} {
		hist.Columns = append(hist.Columns, fmt.Sprintf("h%d", i))
		hist.Forms = append(hist.Forms, "hist")
		hist.Values = append(hist.Values, statPacketValue(t, i, expr))
	}
	stage.Stats = append(stage.Stats, hist)
	p, err := LoadMultiPoint([]attach.Target{target}, []Stage{stage}, nil, true, []*setmap.Set{a, b}, EmitBoth)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	for i, on := range []bool{true, false, true} {
		if i > 0 {
			if err := p.SetStatCapture(on); err != nil {
				t.Fatal(err)
			}
		}
		runTCP(t, prog, byte(i+1), 80, 443)
		runTCP(t, prog, byte(i+4), 80, 444)
	}
	if err := p.Quiesce(); err != nil {
		t.Fatal(err)
	}
	// The fourth and fifth packet values use the same slots as the ident.
	got := readCapture(t, p)
	tags := map[byte]uint32{}
	for _, pkt := range got[1] {
		if len(pkt.Data) != 64 || (pkt.Ident[0]>>63 == 1) != RecordIdent || pkt.Ident[1] != 0 {
			t.Fatalf("exit capture: %d bytes, ident %#x", len(pkt.Data), pkt.Ident)
		}
		tags[pkt.Data[0]] = pkt.Tag
	}
	if len(tags) != 2 || tags[1] != 22 || tags[3] != 22 {
		t.Fatalf("captured tags %v", tags)
	}
	stats, err := p.ExportStats()
	if err != nil || stats.Submitted != 2 {
		t.Fatalf("export %+v %v", stats, err)
	}
	checkStatKeys(t, p, map[StatKey][]uint64{{Value: 11}: {3, 192}, {Other: true}: {0, 0}})
	samples, err := p.ReadStat(0)
	if err != nil {
		t.Fatal(err)
	}
	pass := samples[1].Keys[StatKey{Value: 2, Name: "XDP_PASS"}]
	if sumCPUs(pass.Calls) != 3 || pass.Extremes[0].Value != 80 || pass.Extremes[1].Value != 443 {
		t.Fatalf("action %+v", pass)
	}
	for i, bucket := range []int{7, 9, 0, 3, 3, 6} {
		if sumCPUs(samples[2].Buckets[i][bucket]) != 3 {
			t.Errorf("histogram %d: %v", i, samples[2].Buckets[i])
		}
	}
	plan := p.plan
	info, err := plan.stat.captureOn.Info()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("capture switch map %s", info.Name)
	ins, err := plan.observerInsns(0, plan.targetSite(0, 0, filter.TargetFilters{}, nil), plan.hook, 8, false)
	if err != nil {
		t.Fatal(err)
	}
	if RecordIdent {
		// A static context read can fail after the tables have been updated.
		static := staticProbeReadHook(plan.hook, xdpFuncName, true)
		insns, err := plan.observerInsns(0, plan.targetSite(0, 0, filter.TargetFilters{}, nil), static, 8, true)
		if err != nil || references(insns, "rb_copy_count") != 1 {
			t.Fatalf("static ident read failure must count as a copy failure: %v", err)
		}
	}
	obs, err := ebpf.NewProgramWithOptions(&ebpf.ProgramSpec{Type: ebpf.Tracing, AttachType: ebpf.AttachTraceFExit, AttachTo: xdpFuncName, AttachTarget: prog, Instructions: ins, License: "GPL"}, ebpf.ProgramOptions{LogLevel: ebpf.LogLevelStats, LogSizeStart: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = obs.Close() }()
	t.Logf("combined observer %d instructions: %s", ins.Size()/8, strings.TrimSpace(obs.VerifierLog))
}
