package program

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/cilium/ebpf"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/setmap"
	"github.com/takehaya/bpf-ninja/internal/testutil"
)

func checkStatKeys(t *testing.T, p *Probe, want map[StatKey][]uint64) {
	t.Helper()
	s := readStatOrFail(t, p, 0)
	for k, counts := range want {
		if row, ok := s.Keys[k]; !ok || !slices.Equal(row.totals(), counts) {
			t.Errorf("key %+v: present %v totals %v want %v", k, ok, row.totals(), counts)
		}
	}
	for k, row := range s.Keys {
		if want[k] == nil && sumCPUs(row.Calls) != 0 {
			t.Errorf("unexpected key %+v totals %v", k, row.totals())
		}
	}
}

func TestBpfStatByAction(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	src := strings.Replace(dslSetTargetSrc, "return 2;", `
 unsigned char *p = (void *)(long)ctx->data;
 if ((void *)(p+1) > (void *)(long)ctx->data_end) return XDP_ABORTED;
 return p[0];`, 1)
	target := attach.Target{Program: loadXDPByName(t, src, "xdp_set_e2e_target"), FuncName: "xdp_set_e2e_target", Type: ebpf.XDP}
	run := func(by string) *Probe {
		p := loadStatOrFail(t, []attach.Target{target}, Stage{IsFexit: true, Expr: "eth/ipv4/tcp", Stats: []StatSpec{{By: by, Values: []StatValue{statPacketValue(t, 1, "tcp.dport")}}}}, nil, "bytes", "port")
		for _, v := range []byte{0, 1, 1, 2, 77, 77, 77} {
			runTCP(t, target.Program, v, 80, 443)
		}
		if err := p.Quiesce(); err != nil {
			t.Fatal(err)
		}
		return p
	}
	plain := readStatOrFail(t, run(""), 0).totals()
	p := run("action")
	if m := p.plan.stat.tables[0].table; m.MaxEntries() != 6 || m.Type() != ebpf.PerCPUHash || !p.StatTableHasBTF() {
		t.Fatalf("counter map %s, want typed hash with 6 entries", m)
	}
	checkStatKeys(t, p, map[StatKey][]uint64{
		{Value: 0, Name: "XDP_ABORTED"}: {1, 64, 443},
		{Value: 1, Name: "XDP_DROP"}:    {2, 128, 886},
		{Value: 2, Name: "XDP_PASS"}:    {1, 64, 443},
		{Other: true}:                   {3, 192, 1329},
	})
	all := make([]uint64, len(plain))
	for _, row := range readStatOrFail(t, p, 0).Keys {
		for i, v := range row.totals() {
			all[i] += v
		}
	}
	if !slices.Equal(all, plain) || !slices.Equal(all, []uint64{7, 448, 3101}) {
		t.Fatalf("all %v, plain %v", all, plain)
	}
}

func statSet(t *testing.T, name, schema string) *setmap.Set {
	t.Helper()
	pin := fmt.Sprintf("/sys/fs/bpf/ninja_stat_%d_%s", os.Getpid(), name)
	if err := setmap.Create(pin, schema, "", 2048); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(pin) })
	s, err := setmap.OpenSet(setmap.SpecRef{Name: name, Path: pin})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Def.Close)
	return s
}

func addStatTag(t *testing.T, s *setmap.Set, port, tag uint32) {
	t.Helper()
	if err := s.Def.Add(map[string]string{"port": fmt.Sprint(port)}, setmap.EntryValue{Tag: uint64(tag)}); err != nil {
		t.Fatal(err)
	}
}

func loadStatSets(t *testing.T, target attach.Target, stage Stage, tf filter.TargetFilters, sets ...*setmap.Set) *Probe {
	t.Helper()
	stage.Stats[0].Columns = []string{"bytes"}
	p, err := LoadStat([]attach.Target{target}, stage, []filter.TargetFilters{tf}, true, sets, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	if p.plan.stat.limit != 1 {
		t.Fatal("grouped run reserved follower slots")
	}
	return p
}

func TestBpfStatBySet(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	a, b := statSet(t, "a", "port:u16"), statSet(t, "b", "port:u16")
	addStatTag(t, a, 80, 10)
	addStatTag(t, a, 81, 10)
	addStatTag(t, b, 443, 20)
	target := attach.Target{Program: loadDummyXDP(t), FuncName: xdpFuncName, Type: ebpf.XDP}
	for _, by := range []string{"@a", "@b"} {
		t.Run(by, func(t *testing.T) {
			p := loadStatSets(t, target, Stage{Expr: "eth/ipv4/tcp[sport in @a, dport in @b]", Stats: []StatSpec{{By: by}}}, filter.TargetFilters{}, a, b)
			for _, port := range []uint16{80, 81, 82} {
				runTCP(t, target.Program, 1, port, 443)
			}
			runTCP(t, target.Program, 1, 80, 444)
			tag := map[string]int64{"@a": 10, "@b": 20}[by]
			checkStatKeys(t, p, map[StatKey][]uint64{{Value: tag}: {2, 128}, {Other: true}: {0, 0}})
		})
	}
}

func TestBpfStatByMixedSets(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	a, b := statSet(t, "a", "port:u32"), statSet(t, "b", "port:u16")
	addStatTag(t, a, 7, 31)
	addStatTag(t, b, 443, 32)
	src := strings.Replace(statDeadCtxSource, "KEEP", `asm volatile("" : : "r"(ctx));`, 1)
	prog := loadXDPByName(t, src, "dead_ctx")
	target := followerTarget(t, progID(t, prog), "classify")
	tf := filter.TargetFilters{Sets: []filter.SetFilter{{SetName: "a", Map: a.Def.Map, KeySize: 4, TagWidth: 4, StateOff: a.Def.StateOff(), Fields: []filter.SetKeyField{{ParamIdx: 1, ParamSize: 4, FieldSize: 4}}}}}
	for _, by := range []string{"@a", "@b"} {
		t.Run(by, func(t *testing.T) {
			p := loadStatSets(t, target, Stage{Expr: "eth/ipv4/tcp[dport in @b]", Stats: []StatSpec{{By: by}}}, tf, a, b)
			for _, port := range []uint16{443, 444, 443} {
				runTCP(t, prog, 1, 80, port)
			}
			tag := map[string]int64{"@a": 31, "@b": 32}[by]
			checkStatKeys(t, p, map[StatKey][]uint64{{Value: tag}: {2, 128}, {Other: true}: {0, 0}})
		})
	}
}

func TestBpfStatTagRefresh(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	a := statSet(t, "a", "port:u16")
	target := attach.Target{Program: loadDummyXDP(t), FuncName: xdpFuncName, Type: ebpf.XDP}
	p := loadStatSets(t, target, Stage{Expr: "eth/ipv4/tcp[dport in @a]", Stats: []StatSpec{{By: "@a", MaxEntries: 1024}}}, filter.TargetFilters{}, a)
	refresh := func(n int) {
		t.Helper()
		warnings, err := p.RefreshStatTags()
		if err != nil || len(warnings) != n || n == 1 && !strings.Contains(warnings[0], "tag 42") {
			t.Fatalf("refresh: %v %v", warnings, err)
		}
	}
	send := func() { runTCP(t, target.Program, 0, 80, 443) }
	send() // set miss
	addStatTag(t, a, 443, 42)
	send() // tag not yet known
	refresh(0)
	send()
	refresh(0)
	send()
	if n, err := a.Def.SetState(42, setmap.StateCapped); err != nil || n != 1 {
		t.Fatalf("cap %d: %v", n, err)
	}
	send()
	refresh(1)
	refresh(0)
	checkStatKeys(t, p, map[StatKey][]uint64{{Value: 42}: {2, 128}, {Other: true}: {1, 64}})
	for i := range uint32(1024) {
		addStatTag(t, a, 1000+i, 1000+i)
	}
	refresh(0)
	runTCP(t, target.Program, 0, 80, 2023)
	if len(p.plan.stat.tables[0].group.keys[0]) != 1024+1 {
		t.Fatal("wrong key limit")
	}
	checkStatKeys(t, p, map[StatKey][]uint64{{Value: 42}: {2, 128}, {Other: true}: {2, 128}})
}

// Pass known results in the low word and nonzero flags in the high word,
// including a kernel-only errno and two results outside the seeded set.
func TestBpfStatByStatus(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	const src = `
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
__attribute__((noinline, btf_decl_tag("bpf-ninja:hook")))
int report_status(struct xdp_md *ctx, __u64 status) {
    asm volatile("" : : "r"(ctx), "r"(status));
    return 0;
}
SEC("xdp")
int status_target(struct xdp_md *ctx) {
    unsigned char *p = (void *)(long)ctx->data;
    if ((void *)(p+1) > (void *)(long)ctx->data_end) return XDP_ABORTED;
    int ret = *p == 1 ? -17 : *p == 2 ? -524 : *p == 3 ? -134 : *p == 4 ? 1 : 0;
    report_status(ctx, (3ULL << 32) | (__u32)ret);
    return XDP_PASS;
}
char _license[] SEC("license") = "GPL";
`
	prog := loadXDPByName(t, src, "status_target")
	target := followerTarget(t, progID(t, prog), "report_status")
	tf := statArgs(t, target, "status.ret")
	p := loadStatOrFail(t, []attach.Target{target}, Stage{Stats: []StatSpec{{By: "arg:status.ret"}}}, []filter.TargetFilters{tf}, "ret")
	if m := p.plan.stat.tables[0].table; len(p.plan.stat.tables[0].group.keys[0]) != 136 || m.Flags()&unix.BPF_F_NO_PREALLOC == 0 || !p.StatTableHasBTF() || !p.plan.packetFree() {
		t.Fatal("expected 135 results and other, without packet reads")
	}
	for _, v := range []byte{0, 1, 1, 2, 3, 4} {
		runWithMarker(t, prog, v)
	}
	checkStatKeys(t, p, map[StatKey][]uint64{
		{Value: 0}:                      {1, 0},
		{Value: -17, Name: "EEXIST"}:    {2, ^uint64(33)},
		{Value: -524, Name: "ENOTSUPP"}: {1, ^uint64(523)},
		{Other: true}:                   {2, ^uint64(132)},
	})
}

func TestBpfStatByField(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	target := attach.Target{Program: loadDummyXDP(t), FuncName: xdpFuncName, Type: ebpf.XDP}
	for _, tc := range []struct {
		field   string
		entries uint32
		want    map[StatKey][]uint64
	}{
		{"ip.protocol", 257, map[StatKey][]uint64{{Value: 6}: {3, 192, 5}, {Other: true}: {0, 0, 0}}},
		{"ip.ihl", 17, map[StatKey][]uint64{{Value: 5}: {3, 192, 5}, {Other: true}: {0, 0, 0}}},
		{"tag.tci[12:16]", 17, map[StatKey][]uint64{{Value: 0}: {1, 64, 0}, {Value: 5}: {1, 64, 5}, {Other: true}: {1, 64, 0}}},
	} {
		t.Run(tc.field, func(t *testing.T) {
			stage := Stage{Expr: "eth/vlan@tag?/ipv4@ip", Stats: []StatSpec{{By: tc.field, Field: statPacketValue(t, 0, tc.field).Expr, Values: []StatValue{statPacketValue(t, 1, "tag.tci")}}}}
			p := loadStatOrFail(t, []attach.Target{target}, stage, nil, "bytes", "tag")
			if m := p.plan.stat.tables[0].table; m.MaxEntries() != tc.entries || !p.StatTableHasBTF() {
				t.Fatalf("map: %v", m)
			}
			for _, v := range []int{-1, 0, 5} {
				pkt := tcpPacket(1, 80, 443)
				if v >= 0 {
					pkt = slices.Insert(pkt[:60], 12, 0x81, 0, 0, byte(v))
				}
				if _, err := target.Program.Run(&ebpf.RunOptions{Data: pkt}); err != nil {
					t.Fatal(err)
				}
			}
			checkStatKeys(t, p, tc.want)
			var missing uint64
			for _, row := range readStatOrFail(t, p, 0).Keys {
				missing += sumCPUs(row.Missing[1])
			}
			if missing != 1 {
				t.Errorf("tag missing=%d want 1", missing)
			}
		})
	}
}

func TestBpfStatTables(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	a, b := statSet(t, "a", "port:u16"), statSet(t, "b", "port:u16")
	addStatTag(t, a, 80, 10)
	addStatTag(t, b, 443, 20)
	target := attach.Target{Program: loadDummyXDP(t), FuncName: xdpFuncName, Type: ebpf.XDP}
	stage := Stage{Expr: "eth/ipv4/tcp[sport in @a, dport in @b]", Stats: []StatSpec{
		{By: "@a", Columns: []string{"src"}, Values: []StatValue{statPacketValue(t, 0, "tcp.sport")}},
		{By: "@b", Columns: []string{"dst"}, Values: []StatValue{statPacketValue(t, 0, "tcp.dport")}},
		{By: "ipv4.protocol", Field: statPacketValue(t, 0, "ipv4.protocol").Expr},
		{Columns: []string{"bytes"}},
	}}
	p, err := LoadStat([]attach.Target{target}, stage, nil, true, []*setmap.Set{a, b}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	for _, port := range []uint16{80, 81, 80} {
		runTCP(t, target.Program, 1, port, 443)
	}
	runTCP(t, target.Program, 1, 80, 444)
	if err := p.Quiesce(); err != nil {
		t.Fatal(err)
	}
	samples, err := p.ReadStat(0)
	if err != nil || len(samples) != 4 || !p.StatTableHasBTF() {
		t.Fatalf("tables %d err %v", len(samples), err)
	}
	for i, want := range [][]uint64{{2, 160}, {2, 886}, {2}, {2, 128}} {
		m, err := p.plan.stat.tables[i].table.Info()
		if err != nil || m.Name != fmt.Sprintf("ninja_table_%d", i+1) {
			t.Fatalf("map %v %v", m, err)
		}
		row := samples[i]
		if i < 3 {
			row = row.Keys[StatKey{Value: []int64{10, 20, 6}[i]}]
		}
		if !slices.Equal(row.totals(), want) {
			t.Errorf("table %d counts %v want %v", i, row.totals(), want)
		}
	}
}

func TestBpfStatByFollower(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	a := statSet(t, "ports", "port:u16")
	for i := range uint32(1024) {
		addStatTag(t, a, i+1, i+1)
	}
	first := loadXDPByName(t, multiNoinlineSource("first"), "first")
	second := loadXDPByName(t, multiNoinlineSource("second"), "second")
	target := followerTarget(t, progID(t, first), "capture_pt")
	target.Generated = true
	later := followerTarget(t, progID(t, second), "capture_pt")
	for _, exit := range []bool{false, true} {
		t.Run(fmt.Sprintf("exit=%v", exit), func(t *testing.T) {
			stage := Stage{Expr: "eth/ipv4/tcp[dport in @ports]", IsFexit: exit, RawReturn: exit, Stats: []StatSpec{
				{By: "@ports", MaxEntries: 2048, Columns: []string{"low"}, Forms: []string{"min"}},
				{By: "ipv4.protocol", Field: statPacketValue(t, 0, "ipv4.protocol").Expr},
				{},
			}}
			p, err := LoadStat([]attach.Target{target}, stage, nil, true, []*setmap.Set{a}, true)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = p.Close() }()
			run := p.plan.stat
			left := run.tables[0].group.remaining
			if *left != 1024 || run.tables[0].table.Flags()&unix.BPF_F_NO_PREALLOC == 0 {
				t.Fatalf("remaining=%d map=%v", *left, run.tables[0].table)
			}

			runTCP(t, first, 0, 80, 443)
			for i := 1; i <= 2; i++ {
				start := time.Now()
				slot, notes, err := p.AttachStatFollower(0, later, filter.TargetFilters{}, nil)
				elapsed := time.Since(start)
				t.Logf("slot %d attach %s", slot, elapsed)
				limited := slices.ContainsFunc(notes, func(n attach.TargetDiagnostic) bool { return n.Reason == StatKeyLimitReached })
				if err != nil || slot != i || elapsed >= time.Second || limited != (i == 2) || *left != 0 {
					t.Fatalf("slot %d notes %v err %v budget %d", slot, notes, err, *left)
				}
				runTCP(t, second, 0, 80, 443)
				runTCP(t, second, 0, 80, 443)
				if _, err := p.RefreshStatTags(); err != nil {
					t.Fatal(err)
				}
				s, err := p.ReadStat(slot)
				if err != nil {
					t.Fatal(err)
				}
				for j, key := range []StatKey{{Value: 443}, {Value: 6}} {
					if limited && j == 0 {
						key = StatKey{Other: true}
					}
					row := s[j].Keys[key]
					if sumCPUs(row.Calls) != 2 || sumCPUs(s[2].Calls) != 2 || limited && j == 0 && len(s[j].Keys) != 1 || j == 0 && row.Extremes[0].Value != 64 {
						t.Fatalf("slot %d table %d calls %v keys %d", slot, j, row.Calls, len(s[j].Keys))
					}
				}
				p.DetachFollowers(later.ProgID)
			}
			if got := sumCPUs(readStatOrFail(t, p, 0).Keys[StatKey{Value: 443}].Calls); got != 1 {
				t.Fatalf("initial calls %d", got)
			}
		})
	}
}

func statTagTarget(t *testing.T, name string) attach.Target {
	t.Helper()
	prog := loadXDPByName(t, multiNoinlineSource(name), name)
	target := followerTarget(t, progID(t, prog), "capture_pt")
	target.Generated = true
	return target
}

func TestBpfStatTagRefreshAfterRollback(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	first, later := statTagTarget(t, "first"), statTagTarget(t, "later")
	skipped := first
	skipped.FuncName = "missing"
	a := statSet(t, "a", "port:u16")
	stage := Stage{Expr: "eth/ipv4/tcp[dport in @a]", Stats: []StatSpec{{By: "@a"}, {}}}
	p, err := LoadStat([]attach.Target{skipped, first}, stage, nil, true, []*setmap.Set{a}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	attachLater := func(want int) {
		t.Helper()
		if slot, notes, err := p.AttachStatFollower(1, later, filter.TargetFilters{}, nil); err != nil || slot != want || len(notes) != 0 {
			t.Fatalf("slot %d, want %d: %v %v", slot, want, notes, err)
		}
	}
	refresh := func(port uint32) {
		t.Helper()
		addStatTag(t, a, port, port)
		if _, err := p.RefreshStatTags(); err != nil {
			t.Fatal(err)
		}
	}
	refresh(80)
	attachLater(2)
	runTCP(t, later.Program, 0, 1, 80)
	p.DetachFollowers(later.ProgID)
	attachLater(3)
	*p.plan.stat.tables[0].group.remaining = 2 // just enough for both live points
	refresh(443)
	for slot, prog := range map[int]*ebpf.Program{1: first.Program, 3: later.Program} {
		runTCP(t, prog, 0, 1, 443)
		s, err := p.ReadStat(slot)
		if err != nil {
			t.Fatal(err)
		}
		if sumCPUs(s[0].Keys[StatKey{Value: 443}].Calls) != 1 || sumCPUs(s[0].Keys[StatKey{Other: true}].Calls) != 0 || sumCPUs(s[1].Calls) != 1 {
			t.Errorf("slot %d: %v", slot, s)
		}
	}
	old := readStatOrFail(t, p, 2)
	if len(old.Keys) != 2 || sumCPUs(old.Keys[StatKey{Value: 80}].Calls) != 1 {
		t.Errorf("rolled back slot should retain only tag 80 and other: %v", old.Keys)
	}
}

func TestBpfStatFollowerSeedFailure(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	first, later := statTagTarget(t, "first"), statTagTarget(t, "later")
	a := statSet(t, "a", "port:u16")
	for _, port := range []uint32{80, 443, 8080} {
		addStatTag(t, a, port, port)
	}
	stage := Stage{Expr: "eth/ipv4/tcp[dport in @a]", Stats: []StatSpec{{By: "@a"}, {By: "@a"}, {}}}
	p, err := LoadStat([]attach.Target{first}, stage, nil, true, []*setmap.Set{a}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	run := p.plan.stat
	for _, st := range run.tables[:2] {
		*st.group.remaining = 6
	}
	for i := range 2 {
		// Only the userspace seeder sees the small map. Fail on the
		// first insert, then partway through the second table.
		tab := run.tables[i]
		real := tab.table
		small, err := ebpf.NewMap(&ebpf.MapSpec{Type: real.Type(), KeySize: real.KeySize(), ValueSize: real.ValueSize(), MaxEntries: 2})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = small.Close() }()
		tab.table = small
		if i == 0 {
			for _, key := range []StatKey{{Other: true}, {Value: 80}} {
				if err := tab.insert(0, key); err != nil {
					t.Fatal(err)
				}
			}
		}
		slot, _, err := p.AttachStatFollower(0, later, filter.TargetFilters{}, nil)
		tab.table = real
		if !errors.Is(err, unix.E2BIG) || slot != i+1 {
			t.Fatalf("slot %d, want full map at slot %d: %v", slot, i+1, err)
		}
		for j, m := range []*ebpf.Map{run.tables[0].table, run.tables[1].table, small} {
			for _, key := range []StatKey{{Other: true}, {Value: 80}, {Value: 443}, {Value: 8080}} {
				var values [][]byte
				if err := m.Lookup(key.words(slot), &values); !errors.Is(err, ebpf.ErrKeyNotExist) {
					t.Errorf("slot %d kept row %+v in map %d: %v", slot, key, j, err)
				}
			}
		}
		for j, st := range run.tables[:2] {
			if *st.group.remaining != 6 {
				t.Errorf("slot %d: table %d has room for %d keys, want 6", slot, j, *st.group.remaining)
			}
		}
	}
	slot, notes, err := p.AttachStatFollower(0, later, filter.TargetFilters{}, nil)
	if err != nil || len(notes) != 0 || slot != 3 {
		t.Fatalf("slot %d: %v %v", slot, notes, err)
	}
	runTCP(t, later.Program, 0, 80, 443)
	s, err := p.ReadStat(slot)
	if err != nil {
		t.Fatal(err)
	}
	for _, table := range s[:2] {
		if sumCPUs(table.Keys[StatKey{Value: 443}].Calls) != 1 || sumCPUs(table.Keys[StatKey{Other: true}].Calls) != 0 || sumCPUs(s[2].Calls) != 1 {
			t.Errorf("unexpected counts: %v", s)
		}
	}
}

// A load whose attach fails takes no memory from those that follow.
func TestBpfInjectedStatRefund(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	first, later := statTagTarget(t, "first"), statTagTarget(t, "later")
	var budget StatBudget
	stage := Stage{Expr: "eth", InjectedStat: true, StatBudget: &budget, Stats: []StatSpec{{Columns: []string{"bytes"}}, {}}}
	check := budget.Without(nil)
	stage.StatBudget = check
	planned := InjectedStatCheck{Stage: stage}
	if err := planned.Check(first, filter.TargetFilters{}, nil); err != nil {
		t.Fatal(err)
	}
	stage.StatBudget = &budget
	p, err := LoadStat([]attach.Target{first}, stage, []filter.TargetFilters{{}}, true, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	if check.mapBytes != budget.mapBytes || check.readBytes != budget.readBytes || check.mapBytes == 0 {
		t.Errorf("checked for %d+%d bytes, used %d+%d", check.mapBytes, check.readBytes, budget.mapBytes, budget.readBytes)
	}
	rows := func() int {
		n := 0
		for _, st := range p.plan.stat.tables {
			var key []byte
			var values [][]byte
			it := st.table.Iterate()
			for it.Next(&key, &values) {
				n++
			}
			if err := it.Err(); err != nil {
				t.Fatal(err)
			}
		}
		return n
	}
	maps, reads, before := budget.mapBytes, budget.readBytes, rows()
	missing := later
	missing.FuncName = "missing"
	for range 3 {
		if _, _, err := p.AttachInjectedStat(missing, filter.TargetFilters{}, nil); err == nil {
			t.Fatal("attached to a function that does not exist")
		}
		if n := rows(); budget.mapBytes != maps || budget.readBytes != reads || n != before {
			t.Fatalf("%d+%d bytes and %d rows after a failed attach, want %d+%d and %d", budget.mapBytes, budget.readBytes, n, maps, reads, before)
		}
	}
	slot, _, err := p.AttachInjectedStat(later, filter.TargetFilters{}, nil)
	if err != nil || budget.mapBytes <= maps || rows() <= before {
		t.Fatalf("slot %d: %v, %d bytes", slot, err, budget.mapBytes)
	}
	if err := planned.Check(later, filter.TargetFilters{}, nil); err != nil {
		t.Fatal(err)
	}
	if check.mapBytes != budget.mapBytes || check.readBytes != budget.readBytes {
		t.Errorf("checked for %d+%d bytes with follower, used %d+%d", check.mapBytes, check.readBytes, budget.mapBytes, budget.readBytes)
	}
	runTCP(t, later.Program, 0, 1, 80)
	if s, err := p.ReadStat(slot); err != nil || sumCPUs(s[0].Calls) != 1 || sumCPUs(s[1].Calls) != 1 {
		t.Errorf("%v %v", s, err)
	}
	if err := p.Close(); err != nil || budget.mapBytes != 0 || budget.readBytes != 0 {
		t.Errorf("%v, %d+%d bytes left", err, budget.mapBytes, budget.readBytes)
	}
}
