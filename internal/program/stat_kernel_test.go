package program

import (
	"encoding/binary"
	"errors"
	"math/bits"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/testutil"
	"github.com/takehaya/bpf-ninja/pkg/kunai/parser"
)

func loadStatOrFail(t *testing.T, targets []attach.Target, stage Stage, filters []filter.TargetFilters, columns ...string) *Probe {
	t.Helper()
	if len(stage.Stats) == 0 {
		stage.Stats = []StatSpec{{}}
	}
	if columns != nil {
		stage.Stats[0].Columns = columns
	}
	probe, err := LoadStat(targets, stage, filters, true, nil, true)
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			t.Fatalf("verifier error:\n%+v", ve)
		}
		t.Fatalf("LoadStat: %v", err)
	}
	t.Cleanup(func() { _ = probe.Close() })
	return probe
}

func readStatOrFail(t *testing.T, probe *Probe, slot int) StatSample {
	t.Helper()
	samples, err := probe.ReadStat(slot)
	if err != nil {
		t.Fatal(err)
	}
	s := samples[0]
	if s.RecursionMisses != 0 {
		t.Fatalf("slot %d: recursion_misses %d, want 0", slot, s.RecursionMisses)
	}
	return s
}

func sumCPUs(values []uint64) (sum uint64) {
	for _, v := range values {
		sum += v
	}
	return sum
}

// totals is a sample summed over the CPUs: the calls, then the columns.
func (s StatSample) totals() []uint64 {
	out := []uint64{sumCPUs(s.Calls)}
	for _, c := range s.Columns {
		out = append(out, sumCPUs(c))
	}
	return out
}

// statColumnNames reads the names of the table's columns back from the kernel.
func statColumnNames(t *testing.T, probe *Probe) []string {
	t.Helper()
	info, err := probe.plan.stat.tables[0].table.Info()
	if err != nil {
		t.Fatal(err)
	}
	id, ok := info.BTFID()
	if !ok || !probe.StatTableHasBTF() {
		t.Fatal("the kernel took the table without its types")
	}
	handle, err := btf.NewHandleFromID(id)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = handle.Close() }()
	spec, err := handle.Spec(nil)
	if err != nil {
		t.Fatal(err)
	}
	var value *btf.Struct
	if err := spec.TypeByName("ninja_stat_value", &value); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, m := range value.Members {
		names = append(names, m.Name)
	}
	return names
}

// TestBpfStatCounts runs a known number of packets and compares the counts
// exactly: 15 TCP packets (7 of 64 bytes, 5 of 100, 3 of 1400) and 4 others
// of 200 bytes.
func TestBpfStatCounts(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	const (
		calls, bytesAll       = 19, 7*64 + 5*100 + 3*1400 + 4*200
		tcpCalls, tcpBytes    = 15, 7*64 + 5*100 + 3*1400
		longCalls, l3BytesAll = 12, tcpBytes - tcpCalls*14
	)
	xdp := attach.Target{Program: loadDummyXDP(t), FuncName: xdpFuncName, Type: ebpf.XDP}
	tc := attach.Target{Program: loadDummyTC(t), FuncName: tcFuncName, Type: ebpf.SchedCLS}
	static := attach.Target{Program: loadStaticTCTarget(t), FuncName: "static_hook", Type: ebpf.SchedCLS}
	dissector := attach.Target{Program: loadDummyFlowDissector(t, "fd_prog_test", 0), FuncName: "fd_prog_test", Type: ebpf.FlowDissector}
	for _, c := range []struct {
		name    string
		target  attach.Target
		stage   Stage
		columns []string
		want    []uint64
	}{
		{"xdp-calls", xdp, Stage{}, nil, []uint64{calls}},
		{"xdp-bytes", xdp, Stage{}, []string{"bytes"}, []uint64{calls, bytesAll}},
		{"xdp-two-columns", xdp, Stage{}, []string{"bytes", "len"}, []uint64{calls, bytesAll, bytesAll}},
		{"xdp-tcp-calls", xdp, Stage{Expr: "eth/ipv4/tcp"}, nil, []uint64{tcpCalls}},
		{"xdp-tcp-bytes", xdp, Stage{Expr: "eth/ipv4/tcp"}, []string{"bytes"}, []uint64{tcpCalls, tcpBytes}},
		{"xdp-length-filter", xdp, Stage{Expr: "where pkt_len() > 64"}, nil, []uint64{longCalls}},
		{"xdp-exit-pass", xdp, Stage{Expr: "where action == XDP_PASS", IsFexit: true}, nil, []uint64{calls}},
		{"xdp-exit-drop", xdp, Stage{Expr: "where action == XDP_DROP", IsFexit: true}, nil, []uint64{0}},
		{"xdp-exit-bytes", xdp, Stage{Expr: "eth/ipv4/tcp where action == XDP_PASS", IsFexit: true}, []string{"bytes"}, []uint64{tcpCalls, tcpBytes}},
		{"tc-calls", tc, Stage{}, nil, []uint64{calls}},
		{"tc-bytes", tc, Stage{}, []string{"bytes"}, []uint64{calls, bytesAll}},
		{"static-calls", static, Stage{}, nil, []uint64{calls}},
		{"static-bytes", static, Stage{}, []string{"bytes"}, []uint64{calls, bytesAll}},
		{"static-exit-calls", static, Stage{Expr: "where action == TC_ACT_SHOT", IsFexit: true}, nil, []uint64{calls}},
		{"static-exit-bytes", static, Stage{Expr: "eth/ipv4/tcp where action == TC_ACT_SHOT", IsFexit: true}, []string{"bytes"}, []uint64{tcpCalls, tcpBytes}},
		{"flow-dissector-exit-calls", dissector, Stage{IsFexit: true}, nil, []uint64{calls}},
		{"flow-dissector-exit-bytes", dissector, Stage{Expr: "ipv4/tcp", IsFexit: true}, []string{"bytes"}, []uint64{tcpCalls, l3BytesAll}},
	} {
		t.Run(c.name, func(t *testing.T) {
			probe := loadStatOrFail(t, []attach.Target{c.target}, c.stage, nil, c.columns...)
			run := func(n int, data []byte) {
				for range n {
					if _, err := c.target.Program.Run(&ebpf.RunOptions{Data: data}); err != nil {
						t.Fatal(err)
					}
				}
			}
			sized := func(n int) []byte { return append(tcpPacket(1, 1234, 443), make([]byte, n-64)...) }
			run(7, sized(64))
			run(5, sized(100))
			if early := readStatOrFail(t, probe, 0).totals()[0]; early > c.want[0] {
				t.Errorf("%d calls after 12 of 19 packets, more than the %d of the whole run", early, c.want[0])
			}
			run(3, sized(1400))
			run(4, make([]byte, 200))
			if err := probe.Quiesce(); err != nil {
				t.Fatal(err)
			}
			run(2, sized(64)) // after the observers were detached
			s := readStatOrFail(t, probe, 0)
			if got := s.totals(); !slices.Equal(got, c.want) {
				t.Errorf("counts %v, want %v", got, c.want)
			}
			if n := sumCPUs(s.NoPacket); n != 0 {
				t.Errorf("%d calls without a packet, want 0", n)
			}
			if got, want := statColumnNames(t, probe), append([]string{"calls"}, c.columns...); !slices.Equal(got, want) {
				t.Errorf("table columns %v, want %v", got, want)
			}
		})
	}
}

// TestBpfStatTargetsHaveOwnSlots counts at three functions of one program,
// one of them with an argument filter that does not match.
func TestBpfStatTargetsHaveOwnSlots(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	prog := loadXDPByName(t, fexitLayoutSource, "layout_target")
	var targets []attach.Target
	for _, name := range []string{"one", "two", "three"} {
		targets = append(targets, followerTarget(t, progID(t, prog), name))
	}
	filters := []filter.TargetFilters{
		{},
		{Args: []filter.ArgFilter{{ParamName: "a", ParamIndex: 1, ParamSize: 4, Op: filter.OpEqual, Value: 99}}},
		{Args: []filter.ArgFilter{{ParamName: "a", ParamIndex: 1, ParamSize: 4, Op: filter.OpEqual, Value: 98}}},
	}
	for _, columns := range [][]string{nil, {"bytes"}} {
		probe := loadStatOrFail(t, targets, Stage{}, filters, columns...)
		for range 6 {
			runWithMarker(t, prog, 1)
		}
		for slot, want := range []uint64{6, 6, 0} {
			for i, got := range readStatOrFail(t, probe, slot).totals() {
				if want := []uint64{want, 64 * want}[i]; got != want {
					t.Errorf("columns %v, slot %d (%s): value %d is %d, want %d", columns, slot, targets[slot].FuncName, i, got, want)
				}
			}
		}
		if err := probe.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// runOnEveryCPU runs prog on every CPU at once, each on a thread bound to it,
// until each has made at least minRuns runs and stop is closed. wait returns
// the number of runs. Each run is a system call of its own: a batch that a
// signal interrupts is started again, and its first runs would be missing from
// the number.
func runOnEveryCPU(t *testing.T, prog *ebpf.Program, minRuns uint64, stop <-chan struct{}) (wait func() uint64) {
	t.Helper()
	var wg sync.WaitGroup
	var runs atomic.Uint64
	for _, cpu := range affinityCPUs(t) {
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
			data := make([]byte, 64)
			for done := uint64(0); ; done++ {
				if done >= minRuns {
					select {
					case <-stop:
						return
					default:
					}
				}
				if _, err := prog.Run(&ebpf.RunOptions{Data: data}); err != nil {
					t.Error(err)
					return
				}
				runs.Add(1)
			}
		})
	}
	return func() uint64 { wg.Wait(); return runs.Load() }
}

// TestBpfStatEveryCPU counts calls made on every CPU at once.
func TestBpfStatEveryCPU(t *testing.T) {
	const minRuns = 5000
	prog := loadDummyXDP(t)
	probe := loadStatOrFail(t, []attach.Target{{Program: prog, FuncName: xdpFuncName, Type: ebpf.XDP}}, Stage{}, nil, "bytes")
	stop := make(chan struct{})
	close(stop)
	runs := runOnEveryCPU(t, prog, minRuns, stop)()
	if err := probe.Quiesce(); err != nil {
		t.Fatal(err)
	}
	s := readStatOrFail(t, probe, 0)
	if got := s.totals(); !slices.Equal(got, []uint64{runs, 64 * runs}) {
		t.Errorf("counts %v, want %d calls of 64 bytes", got, runs)
	}
	for _, cpu := range affinityCPUs(t) {
		if s.Calls[cpu] < minRuns {
			t.Errorf("CPU %d counted %d calls, want at least %d", cpu, s.Calls[cpu], minRuns)
		}
	}
}

// TestBpfStatDetachWhileRunning detaches the observers while the program runs
// on every CPU. The counts then stand still, and the calls and the bytes
// agree on every CPU: no call was still running when they were read.
func TestBpfStatDetachWhileRunning(t *testing.T) {
	prog := loadDummyXDP(t)
	id := progID(t, prog)
	target := followerTarget(t, id, xdpFuncName)
	stop := make(chan struct{})
	wait := runOnEveryCPU(t, prog, 0, stop)
	defer func() { close(stop); wait() }()
	for name, detach := range map[string]func(p *Probe) error{
		"end":      (*Probe).Quiesce,
		"rollback": func(p *Probe) error { p.DetachFollowers(id); return nil },
	} {
		t.Run(name, func(t *testing.T) {
			for round := range 25 {
				probe := loadStatOrFail(t, []attach.Target{target}, Stage{}, nil, "bytes")
				for deadline := time.Now().Add(10 * time.Second); readStatOrFail(t, probe, 0).totals()[0] == 0; {
					if time.Now().After(deadline) {
						t.Fatal("no call counted in 10 seconds")
					}
				}
				if err := detach(probe); err != nil {
					t.Fatal(err)
				}
				first := readStatOrFail(t, probe, 0)
				time.Sleep(2 * time.Millisecond)
				if second := readStatOrFail(t, probe, 0); !slices.Equal(first.Calls, second.Calls) || !slices.Equal(first.Columns[0], second.Columns[0]) {
					t.Fatalf("round %d: the counts moved after the detach: %v, then %v", round, first, second)
				}
				for cpu, calls := range first.Calls {
					if first.Columns[0][cpu] != 64*calls {
						t.Fatalf("round %d: CPU %d has %d calls and %d bytes", round, cpu, calls, first.Columns[0][cpu])
					}
				}
				if err := probe.Close(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

// TestBpfStatFollowerSlots gives every later program a slot of its own that
// starts at 0 and is not given out again, neither after its observers were
// detached nor after a failed attach.
func TestBpfStatFollowerSlots(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	gen1 := loadXDPByName(t, multiNoinlineSource("xdp_gen1"), "xdp_gen1")
	gen2 := loadXDPByName(t, multiNoinlineSource("xdp_gen2"), "xdp_gen2")
	id2 := progID(t, gen2)
	initial := followerTarget(t, progID(t, gen1), "capture_pt")
	initial.Generated = true // so that the probe reserves slots for later programs
	probe := loadStatOrFail(t, []attach.Target{initial}, Stage{}, nil)
	follower := followerTarget(t, id2, "capture_pt")
	check := func(when string, want ...uint64) {
		t.Helper()
		for slot, want := range want {
			if probe.plan.stat.slots[slot] == nil {
				continue
			}
			if got := readStatOrFail(t, probe, slot).totals()[0]; got != want {
				t.Fatalf("%s: slot %d has %d calls, want %d", when, slot, got, want)
			}
		}
	}
	follow := func(want int) {
		t.Helper()
		if slot, _, err := probe.AttachStatFollower(0, follower, filter.TargetFilters{}, nil); err != nil || slot != want {
			t.Fatalf("AttachStatFollower: slot %d, %v; want slot %d", slot, err, want)
		}
	}
	run := func(n1, n2 int) {
		t.Helper()
		for range n1 {
			runWithMarker(t, gen1, 1)
		}
		for range n2 {
			runWithMarker(t, gen2, 2)
		}
	}

	follow(1)
	run(3, 2)
	check("following", 3, 2)
	probe.DetachFollowers(id2)
	if n := probe.ObserverLinks(id2); n != 0 {
		t.Fatalf("%d observers left on the later program", n)
	}
	run(1, 4)
	check("detached", 4, 2)

	missing := follower
	missing.FuncName = "no_such_function"
	if _, _, err := probe.AttachStatFollower(0, missing, filter.TargetFilters{}, nil); err == nil {
		t.Fatal("attached to a function that does not exist")
	}
	follow(3)
	run(0, 1)
	check("following again", 4, 2, 0, 1)

	probe.plan.stat.next = probe.plan.stat.limit - 1
	follow(probe.plan.stat.limit - 1)
	links := probe.ObserverLinks(id2)
	if _, _, err := probe.AttachStatFollower(0, follower, filter.TargetFilters{}, nil); !errors.Is(err, ErrStatSlotsUsed) {
		t.Fatalf("beyond the last slot: %v, want ErrStatSlotsUsed", err)
	}
	if n := probe.ObserverLinks(id2); n != links {
		t.Fatalf("%d observers after the refusal, %d before", n, links)
	}
	if err := probe.Quiesce(); err != nil {
		t.Fatal(err)
	}
	check("at the end", 4, 2, 0, 1)
	if _, _, err := probe.AttachStatFollower(0, follower, filter.TargetFilters{}, nil); !errors.Is(err, ErrProbeStopped) {
		t.Fatalf("after Quiesce: %v, want ErrProbeStopped", err)
	}
}

// TestBpfStatSockOpsNoPacket compares counters on the same TCP exchange.
// Calls and constant sums include every callback. Counting bytes puts calls
// without a packet in NoPacket and not in Calls.
func TestBpfStatSockOpsNoPacket(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	cgPath, enterSelf := testutil.ScratchCgroup2(t, "bpfninja-stat-sockops")
	spec, err := ebpf.LoadCollectionSpec(testutil.CompileBPFSource(t, sockOpsTestSource))
	if err != nil {
		t.Fatal(err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("load collection: %+v", err)
	}
	t.Cleanup(coll.Close)
	target := attach.Target{Program: coll.Programs["sockops_test"], FuncName: "sockops_test", Type: ebpf.SockOps}
	onlyCalls := loadStatOrFail(t, []attach.Target{target}, Stage{}, nil)
	withConstant := loadStatOrFail(t, []attach.Target{target}, Stage{Stats: []StatSpec{
		{}, {Columns: []string{"one"}, Values: []StatValue{statPacketValue(t, 0, "1")}},
	}}, nil)
	withBytes := loadStatOrFail(t, []attach.Target{target}, Stage{}, nil, "bytes")
	combined, err := LoadMultiPoint([]attach.Target{target}, []Stage{{Stats: []StatSpec{{}}}}, nil, true, nil, EmitBoth)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = combined.Close() })

	lnk, err := link.AttachCgroup(link.CgroupOptions{Path: cgPath, Attach: ebpf.AttachCGroupSockOps, Program: target.Program})
	if err != nil {
		t.Fatalf("AttachCgroup: %v", err)
	}
	t.Cleanup(func() { _ = lnk.Close() })
	enterSelf()
	runLoopbackTCPExchange(t)
	// The sockets may still be closing; the fixture's own count is only
	// comparable once no callback can run.
	if err := lnk.Close(); err != nil {
		t.Fatal(err)
	}
	for _, p := range []*Probe{onlyCalls, withConstant, withBytes, combined} {
		if err := p.Quiesce(); err != nil {
			t.Fatal(err)
		}
	}
	var callbacks, stateCallbacks uint64
	for i, v := range []*uint64{&callbacks, &stateCallbacks} {
		if err := coll.Maps["stats"].Lookup(uint32(i), v); err != nil {
			t.Fatal(err)
		}
	}
	a, b := readStatOrFail(t, onlyCalls, 0), readStatOrFail(t, withBytes, 0)
	if got := a.totals()[0]; got != callbacks || a.NoPacket != nil {
		t.Errorf("calls alone: %d calls, no packet %v; want %d calls and no such count", got, a.NoPacket, callbacks)
	}
	tables, err := withConstant.ReadStat(0)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range [][]uint64{{callbacks}, {callbacks, callbacks}} {
		table := tables[i]
		if !slices.Equal(table.totals(), want) || table.NoPacket != nil {
			t.Errorf("with sum(1), table %d: got %v, no packet %v, want %v and no such count", i+1, table.totals(), table.NoPacket, want)
		}
	}
	got, noPacket := b.totals(), sumCPUs(b.NoPacket)
	if c := readStatOrFail(t, combined, 0); sumCPUs(c.NoPacket) != noPacket || sumCPUs(c.Calls) != got[0] {
		t.Errorf("capture counts %v, want %d calls and %d without a packet", c, got[0], noPacket)
	}
	if got[0]+noPacket != callbacks {
		t.Errorf("with bytes: %d calls and %d without a packet, want %d together", got[0], noPacket, callbacks)
	}
	if stateCallbacks == 0 || noPacket < stateCallbacks || got[0] == 0 || got[1] == 0 {
		t.Errorf("with bytes: %d calls, %d bytes, %d without a packet, among them %d state callbacks", got[0], got[1], noPacket, stateCallbacks)
	}
}

// statDeadCtxSource has a static function whose ctx clang drops without KEEP:
// value is then passed in R1, while BTF still lists classify(ctx, value).
const statDeadCtxSource = `
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
volatile int g = 7;
__attribute__((noinline))
static int classify(struct xdp_md *ctx, int value) {
    KEEP
    asm volatile("" : "+r"(value));
    return value == 7 ? 2 : 1;
}
SEC("xdp")
int dead_ctx(struct xdp_md *ctx) { return classify(ctx, g); }
char _license[] SEC("license") = "GPL";
`

// TestBpfStatStaticArgFilter checks that an argument filter, a sum and a key
// are refused at a static function whose arguments are not where BTF puts
// them, although counting calls does not read the packet. Without them it
// counts.
func TestBpfStatStaticArgFilter(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	for _, c := range []struct {
		name, keep, expr string
		refused          bool
		want             uint64
		spec             StatSpec
	}{
		{"live ctx, match", `asm volatile("" : : "r"(ctx));`, "value==7", false, 10, StatSpec{}},
		{"live ctx, no match", `asm volatile("" : : "r"(ctx));`, "value!=7", false, 0, StatSpec{}},
		{"dead ctx, match", "", "value==7", true, 0, StatSpec{}},
		{"dead ctx, no match", "", "value!=7", true, 0, StatSpec{}},
		{"dead ctx, no filter", "", "", false, 10, StatSpec{}},
		{"dead ctx, sum", "", "", true, 0, StatSpec{Columns: []string{"sum(value)"}}},
		{"dead ctx, key", "", "", true, 0, StatSpec{By: "arg:value"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			prog := loadXDPByName(t, strings.Replace(statDeadCtxSource, "KEEP", c.keep, 1), "dead_ctx")
			target := followerTarget(t, progID(t, prog), "classify")
			var filters []filter.TargetFilters
			if c.expr != "" {
				args, err := filter.ParseAndValidateFilters([]string{c.expr}, target.Params)
				if err != nil {
					t.Fatal(err)
				}
				filters = []filter.TargetFilters{{Args: args}}
			}
			if len(c.spec.Columns) > 0 {
				i := slices.IndexFunc(target.Params, func(p attach.FuncParamInfo) bool { return p.Name == "value" })
				filters = []filter.TargetFilters{{StatArgs: map[int]filter.StatArg{0: {Param: target.Params[i]}}}}
			}
			if c.refused {
				probe, err := LoadStat([]attach.Target{target}, Stage{Stats: []StatSpec{c.spec}}, filters, true, nil, false)
				if probe != nil {
					_ = probe.Close()
				}
				if err == nil || !strings.Contains(err.Error(), "cannot verify argument position for \"value\"") {
					t.Fatalf("LoadStat: %v, want a refusal", err)
				}
				return
			}
			probe := loadStatOrFail(t, []attach.Target{target}, Stage{}, filters)
			for range 10 {
				runWithMarker(t, prog, 1)
			}
			if got := readStatOrFail(t, probe, 0).totals()[0]; got != c.want {
				t.Errorf("%d calls, want %d", got, c.want)
			}
		})
	}
}

// TestBpfStatVLANReinsertBytes counts at the exit of a program that moves a
// VLAN tag into the sk_buff's metadata: --tc-vlan-reinsert adds its 4 bytes.
func TestBpfStatVLANReinsertBytes(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	coll, err := ebpf.LoadCollection(testutil.CompileBPFSource(t, `
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
SEC("tc")
int push_tag(struct __sk_buff *skb) { bpf_skb_vlan_push(skb, bpf_htons(0x8100), 100); return 0; }
char _license[] SEC("license") = "GPL";
`))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(coll.Close)
	target := attach.Target{Program: coll.Programs["push_tag"], FuncName: "push_tag", Type: ebpf.SchedCLS}
	old := TCVlanReinsert
	t.Cleanup(func() { TCVlanReinsert = old })
	for reinsert, want := range map[bool][]uint64{false: {3, 3 * 64}, true: {3, 3 * 68}} {
		TCVlanReinsert = reinsert
		probe := loadStatOrFail(t, []attach.Target{target}, Stage{IsFexit: true}, nil, "bytes")
		for range 3 {
			if _, err := target.Program.Run(&ebpf.RunOptions{Data: tcpPacket(1, 1234, 443)}); err != nil {
				t.Fatal(err)
			}
		}
		if got := readStatOrFail(t, probe, 0).totals(); !slices.Equal(got, want) {
			t.Errorf("reinsert=%v: counts %v, want %v", reinsert, got, want)
		}
	}
}

func statPacketValue(t *testing.T, i int, expr string) StatValue {
	t.Helper()
	v, err := parser.ParseValue(expr)
	if err != nil {
		t.Fatal(err)
	}
	return StatValue{Column: i, Expr: v}
}

func TestBpfStatPacketSums(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	target := attach.Target{Program: loadDummyXDP(t), FuncName: xdpFuncName, Type: ebpf.XDP}
	stage := Stage{Expr: "eth/vlan@tag?/ipv4@ip/tcp", Stats: []StatSpec{{}}}
	for i, expr := range []string{"ip.total_length - ip.ihl * 4", "tag.tci", "tcp.dport", "pkt_len() - 14", "ip.ttl - 65", "ip.ihl", "ip.protocol", "tcp.sport"} {
		stage.Stats[0].Values = append(stage.Stats[0].Values, statPacketValue(t, i, expr))
	}
	p := loadStatOrFail(t, []attach.Target{target}, stage, nil, "payload", "tag", "port", "length", "ttl", "ihl", "protocol", "sport")
	// Grow the IP header on the second packet. Only the values need TCP's offset.
	a := tcpPacket(0, 1234, 443)
	a[17], a[22] = 50, 64
	b := slices.Insert(slices.Clone(a), 34, 0, 0, 0, 0)
	b[14], b[17] = 0x46, 54
	b = slices.Insert(b, 12, 0x81, 0, 0, 7)
	for _, pkt := range [][]byte{a, b, a, make([]byte, 64)} {
		if _, err := target.Program.Run(&ebpf.RunOptions{Data: pkt}); err != nil {
			t.Fatal(err)
		}
	}
	s := readStatOrFail(t, p, 0)
	if !slices.Equal(s.totals(), []uint64{3, 90, 7, 1329, 158, ^uint64(2), 16, 18, 3702}) || !slices.Equal(s.Signed, []bool{true, false, false, true, true, false, false, false}) {
		t.Fatalf("totals %v signs %v", s.totals(), s.Signed)
	}
	for i, n := range []uint64{0, 2, 0, 0, 0, 0, 0, 0} {
		if got := sumCPUs(s.Missing[i]); got != n {
			t.Errorf("column %d missing %d want %d", i, got, n)
		}
	}
}

func TestBpfStatMixedSums(t *testing.T) {
	f := loadArgIndexFixture(t)
	target := f.targets["idx_sessions_update"]
	tf := statArgs(t, target, "", "status.ret", "", "key[0]")
	stage := Stage{Stats: []StatSpec{{Values: []StatValue{statPacketValue(t, 2, "pkt_len() - 14")}}}}
	p := loadStatOrFail(t, []attach.Target{target}, stage, []filter.TargetFilters{tf}, "bytes", "ret", "data", "key")
	f.resetSessions()
	for _, k := range []byte{1, 1, 2} {
		runWithMarker(t, target.Program, k)
	}
	s := readStatOrFail(t, p, 0)
	if !slices.Equal(s.totals(), []uint64{3, 192, ^uint64(16), 150, 4}) || sumCPUs(s.Missing[2]) != 0 || sumCPUs(s.Missing[3]) != 0 {
		t.Errorf("totals %v missing %v", s.totals(), s.Missing)
	}
}

func TestBpfStatHistogram(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	target := attach.Target{Program: loadDummyXDP(t), FuncName: xdpFuncName, Type: ebpf.XDP}
	spec := StatSpec{Columns: []string{"bytes", "src", "size", "delta", "tag", "length"}, Forms: []string{"sum", "hist", "hist", "hist", "hist", "sum"},
		Values: []StatValue{statPacketValue(t, 1, "ipv6.src[64:128]"), statPacketValue(t, 3, "pkt_len() - 65"), statPacketValue(t, 4, "vlan.tci")}}
	p := loadStatOrFail(t, []attach.Target{target}, Stage{Expr: "eth/vlan?/ipv6", Stats: []StatSpec{spec}}, nil)
	pkt := make([]byte, 64)
	pkt[12], pkt[13], pkt[14], pkt[19], pkt[20] = 0x86, 0xdd, 0x60, 10, 59
	values := []uint64{0, 1, ^uint64(0)}
	for j := range 64 {
		n := uint64(1) << j
		values = append(values, n-1, n, n+1)
	}
	want := [HistBuckets]uint64{}
	for _, n := range values {
		binary.BigEndian.PutUint64(pkt[30:], n)
		if _, err := target.Program.Run(&ebpf.RunOptions{Data: pkt}); err != nil {
			t.Fatal(err)
		}
		want[bits.Len64(n)]++
	}
	s := readStatOrFail(t, p, 0)
	n := uint64(len(values))
	if !p.StatTableHasBTF() || sumCPUs(s.Calls) != n || sumCPUs(s.Columns[0]) != 64*n || sumCPUs(s.Columns[5]) != 64*n || sumCPUs(s.Missing[4]) != n {
		t.Fatalf("totals %v missing %v", s.totals(), s.Missing)
	}
	for i, expected := range map[int][HistBuckets]uint64{1: want, 2: {7: n}, 3: {65: n}, 4: {}} {
		total := sumCPUs(s.Missing[i])
		for j, count := range expected {
			got := sumCPUs(s.Buckets[i][j])
			if got != count {
				t.Errorf("column %d bucket %d got %d want %d", i, j, got, count)
			}
			total += got
		}
		if total != n {
			t.Errorf("column %d buckets and missing %d, calls %d", i, total, n)
		}
	}
}

func TestBpfStatHistogramKeyLimit(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	target := attach.Target{Program: loadDummyXDP(t), FuncName: xdpFuncName, Type: ebpf.XDP}
	spec := StatSpec{MaxEntries: 128, Columns: []string{"length"}, Forms: []string{"hist"}, By: "ipv4.ttl", Field: statPacketValue(t, 0, "ipv4.ttl").Expr}
	p := loadStatOrFail(t, []attach.Target{target}, Stage{Expr: "eth/ipv4", Stats: []StatSpec{spec}}, nil)
	if m := p.plan.stat.tables[0].table; m.MaxEntries() != 129 || m.ValueSize() != 536 {
		t.Fatal(m)
	}
	pkt := tcpPacket(0, 123, 443)
	for _, ttl := range []byte{127, 128, 255} {
		pkt[22] = ttl
		if _, err := target.Program.Run(&ebpf.RunOptions{Data: pkt}); err != nil {
			t.Fatal(err)
		}
	}
	s := readStatOrFail(t, p, 0)
	for k, n := range map[StatKey]uint64{{Value: 127}: 1, {Other: true}: 2} {
		row := s.Keys[k]
		if sumCPUs(row.Calls) != n || sumCPUs(row.Buckets[0][7]) != n {
			t.Errorf("key %v calls %v", k, row.Calls)
		}
	}
}
