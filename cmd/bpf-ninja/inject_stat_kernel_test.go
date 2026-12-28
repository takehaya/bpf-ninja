//go:build linux && amd64

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/takehaya/bpf-ninja/internal/follow"
	"github.com/takehaya/bpf-ninja/internal/testutil"
	"github.com/takehaya/bpf-ninja/pkg/inject"
	"github.com/takehaya/bpf-ninja/pkg/syscallhook"
)

func counterInjection(t *testing.T, prog *ebpf.Program, id uint32, names ...string) syscallhook.Injection {
	t.Helper()
	info, err := prog.Info()
	if err != nil {
		t.Fatal(err)
	}
	inj := syscallhook.Injection{Type: info.Type, ProgID: id, Tag: info.Tag}
	for _, name := range names {
		inj.Hooks = append(inj.Hooks, inject.LookupHook{Name: name})
	}
	return inj
}

func TestBpfInjectStat(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	c, err := newCounter("rec_pols", []string{"bytes"}, []string{"value->pol_rc>=2"}, "")
	if err != nil {
		t.Fatal(err)
	}
	o := &counterOwner{counters: []*ownedCounter{c}}
	var opts syscallhook.Options
	stop, err := startInjectionServer(&opts, o, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	stop = sync.OnceFunc(stop)
	defer stop()
	gen1, id1, drop1 := loadFollowGeneration(t, 1)
	load1 := counterInjection(t, gen1, id1, "rec_pols")
	var plain syscallhook.Options
	end, err := startInjectionServer(&plain, nil, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	plain.OnInject(load1)
	t.Logf("hold without a counter: %s", time.Since(start))
	end()
	start = time.Now()
	opts.OnInject(load1)
	t.Logf("first load hold with one counter: %s", time.Since(start))
	sendPolicies(t, gen1, 1, 2, 3)
	drop1()
	// Even after the loader drops every reference, the program can be
	// reopened by ID and run. A refcount snapshot cannot exclude this.
	old, err := ebpf.NewProgramFromID(ebpf.ProgramID(id1))
	if err != nil {
		t.Fatal(err)
	}
	sendPolicies(t, old, 3)
	_ = old.Close()
	gen2, id2, _ := loadFollowGeneration(t, 2)
	load2 := counterInjection(t, gen2, id2, "rec_pols")
	start = time.Now()
	opts.OnInject(load2)
	t.Logf("reload hold with one counter: %s", time.Since(start))
	sendPolicies(t, gen2, 2, 1, 2, 3, 3)
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			got, err := (follow.Options{}).StatCommand(os.Getpid(), follow.StatRequest{Op: "read", Func: "*", JSON: true})
			if err != nil {
				t.Error(err)
				return
			}
			dec := json.NewDecoder(strings.NewReader(got.Output))
			for i, n := range []uint64{3, 4} {
				var row statLine
				if err := dec.Decode(&row); err != nil || row.ProgID != []uint32{id1, id2}[i] || row.State != statFollow || row.Calls.Total != n || len(row.Values) != 1 || row.Values[0].Total != 64*n {
					t.Errorf("row %d: %v, %s", i, err, got.Output)
					return
				}
			}
			var st struct {
				Status   string
				Retained int `json:"retained_programs"`
			}
			if err := dec.Decode(&st); err != nil || st.Status != "complete" || st.Retained != 2 || strings.Contains(got.Output, "delta") {
				t.Errorf("status: %v, %s", err, got.Output)
			}
		})
	}
	wg.Wait()
	stop()
	for _, id := range []uint32{id1, id2} {
		if n := tracingLinksForProgram(t, id); n != 0 {
			t.Fatalf("%d links after stop", n)
		}
	}
}

func TestBpfInjectStatCapture(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	c, err := newCounter("rec_pols", []string{"calls"}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	o := &counterOwner{counters: []*ownedCounter{c}}
	var opts syscallhook.Options
	stop, err := startInjectionServer(&opts, o, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	gen1, id1, _ := loadFollowGeneration(t, 1)
	opts.OnInject(counterInjection(t, gen1, id1, "rec_pols"))
	out := filepath.Join(t.TempDir(), "with-counter.pcapng")
	cap := startCapture(t, "-p", fmt.Sprint(id1), "--func", "rec_pols", "-w", out, "-c", "9", "--no-cpu-affinity", "-v")
	cap.waitFor("subscribed to 1 inject-run process(es)")
	cap.waitFor("capturing (")
	sendPolicies(t, gen1, 1, 2, 3)
	gen2, id2, _ := loadFollowGeneration(t, 2)
	// Put the counter first, even when polling beats the announcement.
	o.onInject(nil)(counterInjection(t, gen2, id2, "rec_pols"))
	cap.waitFor(fmt.Sprintf("FOLLOW GAP: prog=%d func=rec_pols reason=late", id2))
	sendPolicies(t, gen2, 1, 2, 3)
	gen3, id3, _ := loadFollowGeneration(t, 1)
	opts.OnInject(counterInjection(t, gen3, id3, "rec_pols"))
	cap.waitFor(fmt.Sprintf("following rec_pols to program id=%d: attached while its load was held", id3))
	sendPolicies(t, gen3, 1, 2, 3)
	logs := cap.finish()
	if len(epbInterfaces(t, out)) != 9 || strings.Contains(logs, "observed_by_other") {
		t.Fatal(logs)
	}
	got, err := o.request(follow.StatRequest{Op: "read", Func: "*", JSON: true})
	if err != nil || strings.Count(got.Output, `"calls":{"total":3}`) != 3 {
		t.Fatalf("%v %s", err, got.Output)
	}
}

func TestBpfInjectStatForeground(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	o, _, err := ruleCounters(t, `[{"program":"ingress","auto":true,"hook":"rec","stat":[
		{"func":"rec_pols","count":"calls by arg:key->policy_index max_entries 1"},
		{"func":"rec_pols","count":"bytes"}]}]`)
	if err != nil {
		t.Fatal(err)
	}
	server, err := follow.Listen(follow.Options{Stat: o.request, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = server.Close()
		start := time.Now()
		_, stderr, err := captureStdio(t, o.close)
		t.Logf("shutdown with two tables across two loads: %s", time.Since(start))
		if err != nil || stderr != "stat: rec_pols@ingress ended with inject-run, calls=5\n" {
			t.Errorf("shutdown: %v %q", err, stderr)
		}
	}()
	load := func(gen int) (*ebpf.Program, uint32) {
		prog, id, _ := loadFollowGeneration(t, gen)
		inj := counterInjection(t, prog, id, "rec_pols")
		inj.RuleProgram = "ingress"
		// Attach the counter first so the foreground follower must identify its link.
		o.onInject(nil)(inj)
		return prog, id
	}
	first, id := load(1)
	var later uint32
	row, status, stderr := runStat(t, func(next func() statLine) {
		next()
		sendPolicies(t, first, 1, 2)
		second, id2 := load(2)
		later = id2
		server.Announce(id2, []string{"rec_pols"})
		sendPolicies(t, second, 1, 2, 3)
		// The row appears once stat knows the load was held. An earlier stop counts as a gap.
		for next().ProgID != id2 && !t.Failed() {
		}
	}, "--stat", "calls", "--func", "rec_pols", "-p", fmt.Sprint(id))
	if row.ProgID != later || row.State != statFollow || row.Calls.Total != 3 || status.Status != "complete" {
		t.Errorf("last row %+v, status %q\n%s", row, status.Status, stderr)
	}
}

// The loader makes its first test run before calling stat. Its stdout
// and stderr stay separate from the supervisor's counter output.
func TestBpfInjectStatLoader(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	if path := os.Getenv("BPF_NINJA_STAT_CHILD"); path != "" {
		loadReadyProgram(t, path)
		var out strings.Builder
		cmd := newRootCommand()
		cmd.Writer = &out
		if err := cmd.Run(context.Background(), []string{"bpf-ninja", "stat", "--json", "*"}); err != nil {
			t.Fatal(err)
		}
		if strings.Count(out.String(), `"calls":{"total":1}`) != 3 || !strings.Contains(out.String(), `"by":"arg:site","key":`) || !strings.Contains(out.String(), `"stat":2`) || !strings.Contains(out.String(), `"status":"complete"`) {
			t.Fatalf("stat: %s", out.String())
		}
		return
	}
	t.Setenv("BPF_NINJA_STAT_CHILD", filepath.Join(t.TempDir(), "result"))
	t.Setenv("BPF_NINJA_INJECT_CONFIG", `[{"program":"ready","auto":true,"hook":"lookup"}]`)
	if err := newRootCommand().Run(context.Background(), []string{"bpf-ninja", "inject-run", "--stat", "(calls, bytes)", "--stat", "min(pkt_len()) by arg:site", "--func", "lookup_sessions", "--", os.Args[0], "-test.run=^TestBpfInjectStatLoader$"}); err != nil {
		t.Fatal(err)
	}
}

// Exit without running any Go cleanup. The target stays live in the parent.
func TestBpfInjectStatCrash(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	if arg := os.Getenv("BPF_NINJA_CRASH_TARGET"); arg != "" {
		n, err := strconv.ParseUint(arg, 10, 32)
		if err != nil {
			t.Fatal(err)
		}
		prog, err := ebpf.NewProgramFromID(ebpf.ProgramID(n))
		if err != nil {
			t.Fatal(err)
		}
		c, err := newCounter("rec_pols", []string{"calls"}, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		o := &counterOwner{counters: []*ownedCounter{c}}
		o.onInject(nil)(counterInjection(t, prog, uint32(n), "rec_pols"))
		if tracingLinksForProgram(t, uint32(n)) != 1 {
			t.Fatal("no counter")
		}
		os.Exit(42)
	}
	prog, id, _ := loadFollowGeneration(t, 1)
	cmd := exec.Command(os.Args[0], "-test.run=^TestBpfInjectStatCrash$")
	cmd.Env = append(os.Environ(), fmt.Sprintf("BPF_NINJA_CRASH_TARGET=%d", id))
	out, err := cmd.CombinedOutput()
	if err == nil || cmd.ProcessState.ExitCode() != 42 {
		t.Fatalf("%s: %v", out, err)
	}
	if n := tracingLinksForProgram(t, id); n != 0 {
		t.Fatalf("%d links after crash", n)
	}
	sendPolicies(t, prog, 1)
}

// The two generations have separate slots in both maps, with one observer
// per program and shared follow diagnostics.
func TestBpfInjectStatTables(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	tables := []string{"(bytes, ttl=sum(ipv4.ttl + 1))", "(rc=sum(arg:value->pol_rc), dist=hist(ipv4.ttl), lo=min(ipv4.ttl), hi=max(arg:value->pol_rc))"}
	c, err := newCounter("rec_pols", tables, []string{"value->pol_rc>=2"}, "eth/ipv4[ttl>=2]")
	if err != nil {
		t.Fatal(err)
	}
	o := &counterOwner{counters: []*ownedCounter{c}}
	var opts syscallhook.Options
	stop, err := startInjectionServer(&opts, o, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	var ids []uint32
	for i, ttls := range [][]byte{{4, 8, 16}, {2, 3}} {
		prog, id, _ := loadFollowGeneration(t, i+1)
		ids = append(ids, id)
		opts.OnInject(counterInjection(t, prog, id, "rec_pols"))
		if n := tracingLinksForProgram(t, id); n != 1 {
			t.Fatalf("program %d has %d links: %s", id, n, statCLI(t, "--json", "*"))
		}
		send := func(index, ttl byte) {
			data := make([]byte, 64)
			data[0], data[12], data[14], data[17], data[22] = index, 8, 0x45, 50, ttl
			if _, err := prog.Run(&ebpf.RunOptions{Data: data}); err != nil {
				t.Fatal(err)
			}
		}
		send(1, 64) // rejected by the argument filter
		send(2, 1)  // rejected by the packet filter
		for j, ttl := range ttls {
			send(byte(2+j%2), ttl)
		}
	}
	// Re-adding a startup definition must preserve every generation.
	statCLI(t, "add", "--func", c.name, "--arg-filter", c.args[0], "--filter", c.expr, "--stat", tables[0], "--stat", tables[1])
	for _, args := range [][]string{{"--json", "*"}, {"del", "--json", c.name}} {
		out := statCLI(t, args...)
		dec := json.NewDecoder(strings.NewReader(out))
		for table := 1; table <= 2; table++ {
			for i, id := range ids {
				var row statRowJSON
				if err := dec.Decode(&row); err != nil || row.Stat != table || row.ProgID != id || row.Point != i+1 || row.Slot == nil || *row.Slot != i || row.Calls.Total.Int64() != int64(3-i) {
					t.Fatalf("table %d program %d: %v %s", table, id, err, out)
				}
				v := *row.Values
				if table == 1 {
					if len(v) != 2 || v[0].Total.Int64() != int64(64*(3-i)) || v[1].Total.Int64() != []int64{31, 7}[i] {
						t.Fatal(out)
					}
					continue
				}
				if len(v) != 4 || v[0].Total.Int64() != []int64{7, 5}[i] || len(v[1].Buckets) != 66 || v[2].Total.Int64() != []int64{4, 2}[i] || v[3].Total.Int64() != 3 {
					t.Fatal(out)
				}
				for k, bucket := range v[1].Buckets {
					want := []map[int]int64{{3: 1, 4: 1, 5: 1}, {2: 2}}[i][k]
					if bucket.Total.Int64() != want {
						t.Fatalf("bucket %d: %s", k, out)
					}
				}
			}
		}
		var st statStatusJSON
		if err := dec.Decode(&st); err != nil || st.Status != "complete" || *st.FollowAttached != 2 || *st.FollowHeld != 2 || *st.Retained != 2 || strings.Contains(out, "delta") {
			t.Fatalf("status: %v %s", err, out)
		}
	}
}

// Exercise the complete discovery -> config -> first call path, including
// delivery of the supervisor's selected rule to the counter owner.
func TestBpfRuleStatLoader(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	if path := os.Getenv("BPF_NINJA_RULE_STAT_CHILD"); path != "" {
		loadReadyProgram(t, path)
		if os.Getenv("BPF_NINJA_INJECT_CONFIG") == "" {
			out := statCLI(t, "--json")
			if strings.Contains(out, `"type":"stat"`) || !strings.Contains(out, `"retained_programs":0`) {
				t.Fatal(out)
			}
			return
		}
		out := statCLI(t, "--json", "*")
		if strings.Count(out, `"calls":{"total":1}`) != 2 || !strings.Contains(out, `"stat":2`) ||
			!strings.Contains(out, `"func":"ninja_sessions"`) || !strings.Contains(out, `"total":64`) ||
			!strings.Contains(out, `"status":"complete"`) {
			t.Fatal(out)
		}
		return
	}
	dir := t.TempDir()
	t.Setenv("BPF_NINJA_RULE_STAT_CHILD", filepath.Join(dir, "result"))
	t.Setenv("BPF_NINJA_INJECT_CONFIG", "")
	listing := filepath.Join(dir, "listing.json")
	run := func(flags ...string) {
		args := append([]string{"bpf-ninja", "inject-run"}, flags...)
		if err := newRootCommand().Run(context.Background(), append(args, "--", os.Args[0], "-test.run=^TestBpfRuleStatLoader$")); err != nil {
			t.Fatal(err)
		}
	}
	run("--lookups-json", listing, "--lookups-kinds", "lookups", "--stat", "calls", "--stat", "bytes")
	data, err := os.ReadFile(listing)
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Programs []struct{ Rule json.RawMessage }
	}
	if err := json.Unmarshal(data, &file); err != nil || len(file.Programs) != 1 {
		t.Fatalf("%v %s", err, data)
	}
	t.Setenv("BPF_NINJA_INJECT_CONFIG", "["+string(file.Programs[0].Rule)+"]")
	run()
}

func TestBpfRuleStatReload(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	o, _, err := ruleCounters(t, `[{"program":"p","auto":true,"hook":"rec","stat":[
		{"func":"rec_*","count":"calls","arg_filter":["value->pol_rc>=2"],"filter":"eth"},
		{"func":"*pols","count":"sum(arg:value->port)","arg_filter":["value->pol_rc>=2"],"filter":"eth"}]}]`)
	if err != nil {
		t.Fatal(err)
	}
	var opts syscallhook.Options
	stop, err := startInjectionServer(&opts, o, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	load := func(rule string, generation int) uint32 {
		prog, id, _ := loadFollowGeneration(t, generation)
		inj := counterInjection(t, prog, id, "rec_pols")
		inj.RuleProgram = rule
		opts.OnInject(inj)
		sendPolicies(t, prog, 1, 2, 3)
		return id
	}
	first := load("p", 1)
	if id := load("unselected", 1); tracingLinksForProgram(t, id) != 0 {
		t.Fatal("counter crossed rules")
	}
	load("p", 2) // the new value type has no port
	statCLI(t, "add", "--func", "rec_pols@p", "--stat", "calls", "--stat", "sum(arg:value->port)", "--arg-filter", "value->pol_rc>=2", "--filter", "eth")
	for _, args := range [][]string{{"--json", "*"}, {"del", "--json", "rec_pols"}} {
		out := statCLI(t, args...)
		if strings.Count(out, `"calls":{"total":2}`) != 2 || !strings.Contains(out, `"total":2005`) ||
			strings.Count(out, `"state":"skipped"`) != 2 || !strings.Contains(out, "port") || !strings.Contains(out, `"status":"incomplete"`) {
			t.Fatal(out)
		}
	}
	last := load("p", 1)
	if tracingLinksForProgram(t, first) != 0 || tracingLinksForProgram(t, last) != 0 || strings.Contains(statCLI(t, "--json", "*"), "rec_pols") {
		t.Fatal("counter survived deletion or returned on reload")
	}
}

func TestBpfStatSelect(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	o, _, err := ruleCounters(t, `[
 {"program":"ingress","auto":true,"hook":"rec","stat":[{"func":"rec_pols","count":"bytes"}]},
 {"program":"egress","auto":true,"hook":"rec","stat":[{"func":"rec_pols","count":"calls"}]}]`)
	if err != nil {
		t.Fatal(err)
	}
	var opts syscallhook.Options
	stop, err := serveInjection(&opts, o, t.Logf, "./loader")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	load := func(rule string) (*ebpf.Program, uint32, func()) {
		p, id, drop := loadFollowGeneration(t, 1)
		inj := counterInjection(t, p, id, "rec_pols")
		inj.RuleProgram, inj.Func, inj.Program = rule, rule, rule
		opts.OnInject(inj)
		return p, id, drop
	}
	statCLI(t, "add", "--func", "rec_*@later*", "--stat", "calls")
	x, xid, drop := load("ingress")
	y, yid, _ := load("egress")
	sendPolicies(t, x, 1, 2, 3)
	sendPolicies(t, y, 1, 2)
	t.Logf("list\n%s", statCLI(t))
	t.Logf("selected\n%s", statCLI(t, "rec_pols@ingress"))
	rows := statCLI(t, "rec_*", "--json")
	if strings.Count(rows, `"type":"stat"`) != 2 || strings.Count(rows, `"total":192`) != 1 || !strings.Contains(rows, `"program":"ingress"`) || !strings.Contains(rows, `"program":"egress"`) {
		t.Fatal(rows)
	}
	drop()
	z, zid, _ := load("ingress")
	sendPolicies(t, z, 1, 2)
	statCLI(t, "reattach", "*@ingress", "rec_pols@ingress")
	list := statCLI(t, "--json")
	rows = statCLI(t, "--json", "rec_pols@ingress")
	t.Logf("after reattach\n%s%s", statCLI(t), statCLI(t, "rec_pols@ingress"))
	if !strings.Contains(list, `"loaded":1,"calls":5`) || strings.Count(rows, `"state":"gone"`) != 1 || strings.Count(rows, `"state":"follow"`) != 1 || !strings.Contains(rows, `"total":192`) || !strings.Contains(rows, `"total":128`) {
		t.Fatalf("%s\n%s", list, rows)
	}
	var third uint32
	final := func(reply follow.StatReply) error {
		if !strings.Contains(reply.Output, `"program":"ingress"`) || strings.Contains(reply.Output, `"egress"`) {
			return fmt.Errorf("wrong deletion: %s", reply.Output)
		}
		p, id, _ := load("later1")
		third = id
		sendPolicies(t, p, 1)
		sendPolicies(t, y, 1, 2, 3)
		return nil
	}
	_, err = o.request(follow.StatRequest{Op: "del", Func: "rec_pols@ingress", JSON: true, Final: final})
	if err != nil {
		t.Fatal(err)
	}
	_, newID, _ := load("ingress")
	for id, n := range map[uint32]int{xid: 0, zid: 0, newID: 0, yid: 1, third: 1} {
		if got := tracingLinksForProgram(t, id); got != n {
			t.Fatalf("prog %d links=%d want %d", id, got, n)
		}
	}
	list = statCLI(t, "--json")
	if !strings.Contains(list, `"state":"deleted"`) || !strings.Contains(list, `"loaded":1,"calls":5`) || !strings.Contains(list, `"loaded":1,"calls":1`) {
		t.Fatal(list)
	}
	statCLI(t, "del", "rec_*")
	statCLI(t, "add", "--func", "rec_pols", "--stat", "calls")
	if rows = statCLI(t, "--json", "*"); strings.Count(rows, `"calls":{"total":0}`) != 4 {
		t.Fatal(rows)
	}
}

func TestBpfStatTop(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	var opts syscallhook.Options
	stop, err := serveInjection(&opts, nil, t.Logf, "./loader")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	p, id, _ := loadFollowGeneration(t, 1)
	inj := counterInjection(t, p, id, "rec_pols")
	inj.RuleProgram, inj.Program, inj.Func = "ingress", "ingress", "ingress"
	opts.OnInject(inj)
	const hook = "rec_pols@ingress"
	statCLI(t, "add", "--func", hook, "--stat", "bytes by arg:key->policy_index max_entries 3")
	sendPolicies(t, p, 1, 2, 2, 3, 3, 3)
	short := statCLI(t, "--top", "1", hook)
	t.Logf("top\n%s", short)
	text := strings.Join(strings.Fields(short), " ")
	for _, part := range []string{"(all) 6 - 384", "follow 3 3 - 192", "(2 more) 3 - 192", "other 0 - 0"} {
		if !strings.Contains(text, part) {
			t.Fatal(short)
		}
	}
	for _, args := range [][]string{{"--top", "0", hook}, {"--top", "2", hook}, {hook}} {
		out := statCLI(t, args...)
		if strings.Contains(out, "more") || strings.Count(out, "follow") != 5 {
			t.Fatal(out)
		}
	}
	if out := statCLI(t, "--json", hook); strings.Count(out, `"key":`) != 3 {
		t.Fatal(out)
	}
	if out := statCLI(t, "del", hook, "--top", "1"); out != short {
		t.Fatalf("delete: %s, read: %s", out, short)
	}
}
