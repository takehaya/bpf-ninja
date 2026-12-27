//go:build linux && amd64

package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/takehaya/bpf-ninja/internal/follow"
	"github.com/takehaya/bpf-ninja/internal/program"
	"github.com/takehaya/bpf-ninja/internal/testutil"
	"github.com/takehaya/bpf-ninja/pkg/inject"
	"github.com/takehaya/bpf-ninja/pkg/syscallhook"
)

// The second load has two sites instead of one. Each key succeeds once
// per program and subsequent BPF_NOEXIST updates return -EEXIST.
func loadStatUpdates(t *testing.T, sites int) (*ebpf.Program, syscallhook.Injection) {
	t.Helper()
	src := strings.Replace(followFixture(1), "SEC(\"xdp\")", `
static long (*update)(void *, const void *, const void *, __u64) = (void *) 2;
SEC("xdp")`, 1)
	start, end := strings.Index(src, "    struct pol *p ="), strings.Index(src, "    return XDP_PASS;")
	src = src[:start] + "    struct pol value = { .pol_rc = 1 };\n" +
		strings.Repeat("    update(&pols, &key, &value, BPF_NOEXIST);\n", sites) + src[end:]
	elf, err := os.ReadFile(testutil.CompileBPFSource(t, src))
	if err != nil {
		t.Fatal(err)
	}
	res, err := inject.TransformLookup(elf, inject.LookupRequest{
		ELFSHA256: fmt.Sprintf("%x", sha256.Sum256(elf)), ProgramName: "follow_target", Auto: true,
		Updates: inject.CallAny, HookName: "rec", Stack: inject.StackAudit{LowestOffset: -64},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Hooks) != 1 || len(res.Hooks[0].Sites) != sites {
		t.Fatal(res.Hooks)
	}
	coll, err := ebpf.NewCollection(res.Spec)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(coll.Close)
	prog := coll.Programs["follow_target"]
	info, err := prog.Info()
	if err != nil {
		t.Fatal(err)
	}
	id, _ := info.ID()
	return prog, syscallhook.Injection{ProgID: uint32(id), Tag: info.Tag, Type: info.Type, Hooks: res.Hooks}
}

func TestBpfInjectStatBy(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	const name = "rec_pols_update"
	tables := []string{"bytes by arg:site", "bytes by arg:status.ret", "bytes by arg:key->policy_index", "bytes by eth.dst", "bytes"}
	for _, backfill := range []bool{false, true} {
		t.Run(fmt.Sprintf("backfill=%v", backfill), func(t *testing.T) {
			o := new(counterOwner)
			if !backfill {
				c, err := newCounter(name, tables, nil, "eth")
				if err != nil {
					t.Fatal(err)
				}
				o.counters = []*ownedCounter{c}
			}
			var opts syscallhook.Options
			stop, err := startInjectionServer(&opts, o, t.Logf)
			if err != nil {
				t.Fatal(err)
			}
			defer stop()
			add := []string{"add", "--func", name, "--filter", "eth"}
			for _, table := range tables {
				add = append(add, "--stat", table)
			}
			var loads []syscallhook.Injection
			var programs []*ebpf.Program
			for n := 1; n <= 2; n++ {
				p, l := loadStatUpdates(t, n)
				loads = append(loads, l)
				programs = append(programs, p)
				start := time.Now()
				opts.OnInject(l)
				t.Logf("grouped hold, %d sites: %s", n, time.Since(start))
				if n == 1 && backfill {
					statCLI(t, add...)
				}
				sendPolicies(t, p, 1, 2, 1)
				statCLI(t, add...)
			}
			c := o.counters[0]
			checkInjectedGroups(t, loads, statCLI(t, "--json", "*"))
			if out := statCLI(t, "*"); !strings.Contains(out, "arg:site") || !strings.Contains(out, "-17 (EEXIST)") {
				t.Fatal(out)
			}
			final := func(reply follow.StatReply) error {
				checkInjectedGroups(t, loads, reply.Output)
				for i, p := range programs {
					point := c.points[i]
					before, err := point.readStat(point.slot)
					if err != nil {
						t.Fatal(err)
					}
					sendPolicies(t, p, 1, 3) // change one existing key and insert a new key if still running
					after, err := point.readStat(point.slot)
					if err != nil || !reflect.DeepEqual(before, after) {
						t.Fatalf("key or count changed before the client confirmed: %v", err)
					}
				}
				return nil
			}
			_, err = o.request(follow.StatRequest{Op: "del", Func: name, JSON: true, Final: final})
			if err != nil {
				t.Fatal(err)
			}
			for _, l := range loads {
				if tracingLinksForProgram(t, l.ProgID) != 0 {
					t.Fatal("link left after deletion")
				}
			}
		})
	}
}

func checkInjectedGroups(t *testing.T, loads []syscallhook.Injection, out string) {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(out))
	for table, by := range []string{"arg:site", "arg:status.ret", "arg:key->policy_index", "eth.dst", ""} {
		for i, l := range loads {
			n := uint64(i + 1)
			next := func() statLine {
				var r statLine
				if err := dec.Decode(&r); err != nil || r.Type != "stat" || r.By != by || r.Stat != table+1 || r.ProgID != l.ProgID || r.State != statFollow || len(r.Values) != 1 || r.Values[0].Total != r.Calls.Total*64 {
					t.Fatalf("table %d prog %d: %v %+v\n%s", table, l.ProgID, err, r, out)
				}
				return r
			}
			all := next()
			if all.Key != nil || all.Other || all.Calls.Total != 3*n {
				t.Fatal(out)
			}
			if by == "" {
				continue
			}
			var want map[int64]uint64
			switch by {
			case "arg:site":
				want = map[int64]uint64{}
				for _, site := range l.Hooks[0].Sites {
					want[int64(site.SitePC)] = 3
				}
			case "arg:status.ret":
				want = map[int64]uint64{0: 2, -17: 3*n - 2}
			case "arg:key->policy_index":
				want = map[int64]uint64{1: 2 * n, 2: n}
			case "eth.dst":
				want = map[int64]uint64{1 << 40: 2 * n, 2 << 40: n}
			}
			for len(want) > 0 {
				r := next()
				if r.Key == nil || want[r.Key.Value] != r.Calls.Total || r.Calls.Total == 0 || by == "eth.dst" && r.Key.Address == "" || by == "arg:status.ret" && r.Key.Value == -17 && r.Key.Name != "EEXIST" {
					t.Fatal(out)
				}
				delete(want, r.Key.Value)
			}
			if r := next(); !r.Other || r.Key != nil || r.Calls.Total != 0 {
				t.Fatal(out)
			}
		}
	}
	var st statStatusJSON
	if err := dec.Decode(&st); err != nil || st.Status != "complete" || *st.Retained != 2 || *st.FollowAttached != 2 || strings.Contains(out, "delta") || strings.Contains(out, "interval_ms") {
		t.Fatal(out)
	}
}

// Nine generations fit in table 3. The other six fixed tables still
// have space, even though the combined key count exceeds 16,384.
func TestBpfInjectStatByLimit(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	tables := []string{"hist(pkt_len()) by eth.dst", "calls", "calls by eth.dst[0:8] max_entries 2304"}
	for range 6 {
		tables = append(tables, "calls by eth.dst[0:8]")
	}
	c, err := newCounter("rec_pols_update", tables, nil, "eth")
	if err != nil {
		t.Fatal(err)
	}
	o := &counterOwner{counters: []*ownedCounter{c}}
	defer func() { _ = o.close() }()
	for i := range 10 {
		p, l := loadStatUpdates(t, 1)
		start := time.Now()
		o.onInject(nil)(l)
		if elapsed := time.Since(start); elapsed >= follow.HoldDeadline {
			t.Fatalf("load %d exceeded the hold: %s", i, elapsed)
		}
		if i == 0 {
			for k := range 130 {
				sendPolicies(t, p, byte(k))
				if k%8 == 7 {
					time.Sleep(time.Millisecond) // allow the kernel to refill its allocation cache
				}
			}
		} else {
			sendPolicies(t, p, 1)
		}
	}
	reply, err := o.request(follow.StatRequest{Op: "read", Func: "*", JSON: true})
	if err != nil || strings.Count(reply.Diagnostic, program.StatKeyLimitReached) != 1 || !strings.Contains(reply.Output, `"status":"complete"`) {
		t.Fatalf("limit: %v %s", err, reply.Diagnostic)
	}
	dec := json.NewDecoder(strings.NewReader(reply.Output))
	for table := range tables {
		for i := range 10 {
			want := uint64(1)
			if i == 0 {
				want = 130
			}
			next := func() statLine {
				var r statLine
				if err := dec.Decode(&r); err != nil || r.Stat != table+1 || r.ProgID != c.points[i].progID || r.State != statFollow {
					t.Fatalf("table %d load %d: %v %+v", table, i, err, r)
				}
				return r
			}
			if r := next(); r.Other || r.Key != nil || r.Calls.Total != want {
				t.Fatalf("total: %+v", r)
			}
			if table == 1 {
				continue
			}
			var keys uint64
			for {
				r := next()
				if r.Other {
					var other uint64
					switch {
					case i == 9 && table == 2:
						other = 1

					}
					if r.Calls.Total != other || keys+other != want {
						t.Fatalf("table %d load %d: keys %d other %d, want %d + %d", table, i, keys, r.Calls.Total, want-other, other)
					}
					break
				}
				if r.Key == nil {
					t.Fatal("missing other")
				}
				keys += r.Calls.Total
			}
		}
	}
}

func TestBpfInjectStatByMissingArgument(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	c, err := newCounter("rec_pols", []string{"calls by arg:value->port"}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	o := &counterOwner{counters: []*ownedCounter{c}}
	defer func() { _ = o.close() }()
	for _, gen := range []int{1, 2} {
		p, id, closeProgram := loadFollowGeneration(t, gen)
		defer closeProgram()
		o.onInject(nil)(counterInjection(t, p, id, c.name))
		sendPolicies(t, p, 1)
	}
	reply, err := o.request(follow.StatRequest{Op: "read", Func: "*", JSON: true})
	if err != nil || !strings.Contains(reply.Output, `"value":1001`) ||
		strings.Count(reply.Output, `"state":"skipped"`) != 1 || !strings.Contains(reply.Output, "filter_unresolved") ||
		!strings.Contains(reply.Output, `"status":"incomplete"`) {
		t.Fatalf("%v %s", err, reply.Output)
	}
}

// The first lookup has an invalid flag. The second uses loopback in a fresh network
// namespace where forwarding is disabled.
const helperResultSource = `
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
SEC("xdp") int results(struct xdp_md *ctx) {
    struct bpf_fib_lookup p = { .family = 2, .ifindex = 1 };
    bpf_fib_lookup(ctx, &p, sizeof(p), 1U << 31);
    p.ipv4_dst = __builtin_bswap32(0xc0000201);
    if (bpf_fib_lookup(ctx, &p, sizeof(p), 0) != BPF_FIB_LKUP_RET_FWD_DISABLED)
        return XDP_DROP;
    bpf_ktime_get_ns();
    return XDP_PASS;
}
char _license[] SEC("license") = "GPL";
`

func TestBpfStatHelperResults(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	elf, err := os.ReadFile(testutil.CompileBPFSource(t, helperResultSource))
	if err != nil {
		t.Fatal(err)
	}
	kernel, err := btf.LoadKernelSpec()
	if err != nil {
		t.Fatal(err)
	}
	res, err := inject.TransformLookup(elf, inject.LookupRequest{
		ELFSHA256: fmt.Sprintf("%x", sha256.Sum256(elf)), ProgramName: "results", HookName: "rec",
		Stack: inject.StackAudit{LowestOffset: -64}, Kernel: kernel, StaticUntrusted: true, Calls: []string{"bpf_fib_lookup", "bpf_ktime_get_ns"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Hooks) != 2 || len(res.Skipped) != 0 {
		t.Fatalf("hooks %+v, skipped %+v", res.Hooks, res.Skipped)
	}
	coll, err := ebpf.NewCollection(res.Spec)
	if err != nil {
		t.Fatal(err)
	}
	defer coll.Close()
	prog := coll.Programs["results"]
	info, err := prog.Info()
	if err != nil {
		t.Fatal(err)
	}
	id, _ := info.ID()
	load := syscallhook.Injection{ProgID: uint32(id), Type: info.Type, Tag: info.Tag, Hooks: res.Hooks}
	for _, tc := range []struct {
		hook, filter string
		want         int64
	}{
		{"rec_bpf_fib_lookup", "", 2},
		{"rec_bpf_fib_lookup", "ret<0", 1},
		{"rec_bpf_fib_lookup", "ret<5", 1},
		{"rec_bpf_fib_lookup", "ret==-22", 1},
		{"rec_bpf_fib_lookup", "ret<=-1", 1},
		{"rec_bpf_ktime_get_ns", "", 1},
	} {
		t.Run(strings.TrimSpace(tc.hook+" "+tc.filter), func(t *testing.T) {
			// The program runs in this goroutine's namespace. A new one copies the
			// host's setting, and bpf_fib_lookup must report that forwarding is off.
			devBoundNetNS(t)
			if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("0"), 0o644); err != nil {
				t.Fatal(err)
			}
			var filters []string
			if tc.filter != "" {
				filters = []string{tc.filter}
			}
			c, err := newCounter(tc.hook, []string{"calls by arg:ret", "(sum(arg:ret),hist(arg:ret),min(arg:ret),max(arg:ret))"}, filters, "")
			if err != nil {
				t.Fatal(err)
			}
			o := &counterOwner{counters: []*ownedCounter{c}}
			defer func() {
				if err := o.close(); err != nil {
					t.Error(err)
				}
			}()
			o.onInject(nil)(load)
			sendPolicies(t, prog, 1)
			reply, err := o.request(follow.StatRequest{Op: "read", Func: "*", JSON: true})
			if err != nil || !strings.Contains(reply.Output, `"status":"complete"`) {
				t.Fatalf("%v: %+v", err, reply)
			}
			keys, values := helperResults(t, reply.Output, tc.want)
			if tc.hook == "rec_bpf_ktime_get_ns" {
				p := c.points[0]
				samples, err := p.readStat(p.slot)
				if err != nil || samples[1].Signed[0] || values[0].Total.Sign() <= 0 {
					t.Fatalf("ktime: %v, %s", err, reply.Output)
				}
				t.Logf("unsigned timestamp %s", values[0].Total)
				return
			}
			table, err := o.request(follow.StatRequest{Op: "read", Func: "*"})
			if err != nil || !strings.Contains(table.Output, "-22 (EINVAL)") {
				t.Fatalf("%v: %s", err, table.Output)
			}
			t.Log(table.Output)
			if keys[-22] != "EINVAL" || values[0].Total.Cmp(big.NewInt(-22+5*(tc.want-1))) != 0 || values[1].Buckets[65].Total.Int64() != 1 {
				t.Fatal(reply.Output)
			}
			if code, ok := keys[5]; tc.want == 2 && (!ok || code != "" || values[1].Buckets[3].Total.Int64() != 1) {
				t.Fatal(reply.Output)
			}
			for _, v := range values[2:] {
				if v.Negative.Total.Int64() != 1 || (tc.want == 1 && v.Total != nil) || (tc.want == 2 && v.Total.String() != "5") {
					t.Fatal(reply.Output)
				}
			}
		})
	}
}

// Read the key rows from the first table and the aggregates from the second.
func helperResults(t *testing.T, output string, want int64) (map[int64]string, []statValueJSON) {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(output))
	keys := map[int64]string{}
	for {
		var row statRowJSON
		if err := dec.Decode(&row); err != nil {
			t.Fatalf("%v: %s", err, output)
		}
		if row.Stat == 2 {
			if row.Calls.Total.Int64() != want || len(keys) != int(want) || len(*row.Values) != 4 {
				t.Fatalf("keys %v, calls %v", keys, row.Calls)
			}
			return keys, *row.Values
		}
		if row.Key != nil {
			if row.Calls.Total.Int64() != 1 {
				t.Fatal(output)
			}
			keys[row.Key.Value] = row.Key.Name
		}
	}
}

type pausedStatOutput struct {
	started, resume chan struct{}
}

func (w *pausedStatOutput) Write(data []byte) (int, error) {
	select {
	case <-w.started:
	default:
		close(w.started)
		<-w.resume
	}
	return len(data), nil
}

func TestBpfInjectStatDuringRead(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	c, err := newCounter("rec_pols_update", []string{"calls by eth.dst max_entries 2", "calls"}, nil, "eth")
	if err != nil {
		t.Fatal(err)
	}
	first, firstLoad := loadStatUpdates(t, 1)
	later, laterLoad := loadStatUpdates(t, 1)
	o := &counterOwner{counters: []*ownedCounter{c}}
	defer func() { _ = o.close() }()
	load := o.onInject(nil)
	load(firstLoad)
	sendPolicies(t, first, 1)
	pause := &pausedStatOutput{make(chan struct{}), make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		_, err := o.request(follow.StatRequest{Op: "read", Func: "*", JSON: true, Output: pause})
		done <- err
	}()
	select {
	case <-pause.started:
	case err := <-done:
		t.Fatalf("read ended before writing: %v", err)
	case <-time.After(5 * time.Second):
		close(pause.resume)
		t.Fatal("no output")
	}
	sendPolicies(t, first, 1, 1)
	start := time.Now()
	load(laterLoad)
	elapsed := time.Since(start)
	sendPolicies(t, later, 1, 1)
	close(pause.resume)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	t.Logf("reload during paused output: %s", elapsed)
	reply, err := o.request(follow.StatRequest{Op: "read", Func: "*", JSON: true})
	if err != nil || elapsed >= follow.HoldDeadline || strings.Count(reply.Output, `"calls":{"total":3}`) != 3 || strings.Count(reply.Output, `"calls":{"total":2}`) != 3 || !strings.Contains(reply.Output, `"status":"complete"`) {
		t.Fatalf("reload: %v %s %s", err, reply.Output, reply.Diagnostic)
	}
}
