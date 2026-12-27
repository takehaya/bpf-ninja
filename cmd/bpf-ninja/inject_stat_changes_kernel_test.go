//go:build linux && amd64

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/takehaya/bpf-ninja/internal/follow"
	"github.com/takehaya/bpf-ninja/internal/program"
	"github.com/takehaya/bpf-ninja/internal/testutil"
	"github.com/takehaya/bpf-ninja/pkg/inject"
	"github.com/takehaya/bpf-ninja/pkg/syscallhook"
)

func statCLI(t *testing.T, args ...string) string {
	t.Helper()
	var out strings.Builder
	cmd := newRootCommand()
	cmd.Writer = &out
	if err := cmd.Run(context.Background(), append([]string{"bpf-ninja", "stat"}, args...)); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func counterMaps(t *testing.T) map[ebpf.MapID]bool {
	t.Helper()
	ids := map[ebpf.MapID]bool{}
	var id ebpf.MapID
	for {
		next, err := ebpf.MapGetNextID(id)
		if errors.Is(err, os.ErrNotExist) {
			return ids
		}
		if err != nil {
			t.Fatal(err)
		}
		id = next
		m, err := ebpf.NewMapFromID(id)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		info, err := m.Info()
		_ = m.Close()
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(info.Name, "ninja_table") || strings.HasPrefix(info.Name, "ninja_stat_") {
			ids[id] = true
		}
	}
}

func TestBpfInjectStatChange(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	var opts syscallhook.Options
	stop, err := startInjectionServer(&opts, nil, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	base := counterMaps(t)
	p, id, _ := loadLookupGeneration(t, 1, "rec", inject.LookupAny)
	other, otherID, _ := loadLookupGeneration(t, 1, "rec", inject.LookupAny)
	opts.OnInject(counterInjection(t, p, id, "rec_pols", "rec_pols_miss"))
	sendPolicies(t, p, 1, 4)
	if n := tracingLinksForProgram(t, id); n != 0 {
		t.Fatal("attached without --stat")
	}
	add := []string{"add", "--pid", fmt.Sprint(os.Getpid()), "--func", "rec_pols",
		"--stat", "(bytes, field=sum(eth.ethertype + 5))",
		"--stat", "(lo=min(arg:value->pol_rc), hi=max(arg:value->pol_rc), dist=hist(pkt_len()))",
		"--arg-filter", "value->pol_rc>=2", "--filter", "eth"}
	statCLI(t, add...)
	maps := counterMaps(t)
	// A previous test's maps can disappear between the two reads.
	// Track only the IDs created since the first read.
	for id := range base {
		delete(maps, id)
	}
	if len(maps) == 0 {
		t.Fatal("no counter maps")
	}
	sendPolicies(t, p, 1, 2, 3, 4)
	statCLI(t, add...)
	statCLI(t, "add", "--func", "rec_pols_miss", "--stat", "calls")
	sendPolicies(t, p, 3, 4, 5)
	sendPolicies(t, other, 2, 3)
	if n := tracingLinksForProgram(t, otherID); n != 0 {
		t.Fatalf("attached to unrelated program %d", otherID)
	}
	if n := tracingLinksForProgram(t, id); n != 2 {
		t.Fatalf("got %d links, want 2", n)
	}
	read := statCLI(t, "--json", "*")
	if strings.Count(read, `"calls":{"total":3}`) != 2 || strings.Count(read, `"stat":2`) != 1 ||
		!strings.Contains(read, `"total":192`) || !strings.Contains(read, `"total":15`) || !strings.Contains(read, `"calls":{"total":2}`) {
		t.Fatal(read)
	}
	del := statCLI(t, "del", "rec_pols")
	text := strings.Join(strings.Fields(del), " ")
	for _, want := range []string{"STAT 1", "STAT 2", "rec_pols follow 3 - 192 - 15", "rec_pols follow 3 - 2 0 - 0 - 0 - 3", "dist POINT 1 RANGE TOTAL DELTA 64..127 3 -"} {
		if !strings.Contains(text, want) || strings.Contains(text, "rec_pols_miss") {
			t.Fatalf("want %q in %s", want, del)
		}
	}
	if n := tracingLinksForProgram(t, id); n != 1 {
		t.Fatalf("links after del: %d", n)
	}
	sendPolicies(t, p, 2, 4)
	if got := statCLI(t, "--json", "*"); !strings.Contains(got, `"calls":{"total":3}`) || strings.Contains(got, `"func":"rec_pols"`) {
		t.Fatal(got)
	}
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		left := counterMaps(t)
		found := false
		for id := range maps {
			found = found || left[id]
		}
		if !found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("deleted counter's maps still live: %v of %v", left, maps)
		}
	}
	statCLI(t, "del", "rec_pols_miss")
	statCLI(t, add...)
	if got := statCLI(t, "--json", "*"); !strings.Contains(got, `"calls":{"total":0}`) || !strings.Contains(got, `"point":3`) {
		t.Fatal(got)
	}
}

func TestBpfInjectStatAddDuringLoad(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	o := new(counterOwner)
	var opts syscallhook.Options
	stop, err := startInjectionServer(&opts, o, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	p, id, _ := loadFollowGeneration(t, 1)
	opts.OnInject(counterInjection(t, p, id, "rec_pols"))
	p2, id2, _ := loadFollowGeneration(t, 2)
	inj := counterInjection(t, p2, id2, "rec_pols")
	// Hold backfill inside its first attach while the next load arrives.
	unlock, err := program.LockFollowers()
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	added := make(chan error, 1)
	go func() {
		_, err := o.request(follow.StatRequest{
			Op: "add", Func: "rec_pols", Stat: "calls",
			MoreStats: []string{"(bytes, min(arg:value->pol_rc), max(arg:value->pol_rc), hist(pkt_len()))"},
		})
		added <- err
	}()
	for deadline := time.Now().Add(time.Second); o.mu.TryLock(); {
		o.mu.Unlock()
		if time.Now().After(deadline) {
			t.Fatal("backfill did not start")
		}
		time.Sleep(time.Millisecond)
	}
	// Release only after this callback starts the competing worker.
	o.onInject(func(syscallhook.Injection) { unlock() })(inj)
	if err := <-added; err != nil {
		t.Fatal(err)
	}
	sendPolicies(t, p, 1, 2)
	sendPolicies(t, p2, 1, 2, 3)
	for _, id := range []uint32{id, id2} {
		if n := tracingLinksForProgram(t, id); n != 1 {
			t.Fatalf("program %d has %d links", id, n)
		}
	}
	// Run before the client confirms the final counts. The links are still
	// present, but the counts must already be stable.
	c := o.counters[0]
	received := false
	final := func(reply follow.StatReply) error {
		received = true
		if strings.Count(reply.Output, `"calls":{"total":2}`) != 2 || strings.Count(reply.Output, `"calls":{"total":3}`) != 2 ||
			!strings.Contains(reply.Output, `"total":128`) || !strings.Contains(reply.Output, `"total":192`) || !strings.Contains(reply.Output, `"status":"complete"`) {
			t.Fatal(reply.Output)
		}
		if tracingLinksForProgram(t, id) != 1 {
			t.Fatal("detached before the client confirmed")
		}
		sendPolicies(t, p, 1)
		again, err := (counterView{counters: []*ownedCounter{c}}).write(follow.StatRequest{JSON: true}, nil)
		if err != nil || strings.Count(again.Output, `"calls":{"total":2}`) != 2 || !strings.Contains(again.Output, `"total":128`) {
			t.Fatalf("counter kept running: %v %s", err, again.Output)
		}
		return nil
	}
	_, err = o.request(follow.StatRequest{Op: "del", Func: c.name, JSON: true, Final: final})
	if err != nil || !received || tracingLinksForProgram(t, id) != 0 || tracingLinksForProgram(t, id2) != 0 {
		t.Fatalf("del received=%t: %v", received, err)
	}
}

func TestBpfInjectStatRefused(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	c, err := newCounter("rec_pols", []string{"calls"}, []string{"value->port==1001"}, "")
	if err != nil {
		t.Fatal(err)
	}
	o := &counterOwner{counters: []*ownedCounter{c}}
	defer func() { _ = o.close() }()
	prog, id, _ := loadFollowGeneration(t, 2)
	inj := counterInjection(t, prog, id, "rec_pols")
	o.onInject(nil)(inj)
	sendPolicies(t, prog, 1, 2)
	out, err := o.request(follow.StatRequest{Op: "read", Func: "*", JSON: true})
	if err != nil || !strings.Contains(out.Output, `"state":"skipped"`) || !strings.Contains(out.Output, "filter_unresolved") || !strings.Contains(out.Output, `"status":"incomplete"`) {
		t.Fatalf("%v: %s", err, out.Output)
	}
	for _, change := range []func(*injectedLoad){
		func(l *injectedLoad) { l.tag = "wrong" },
		func(l *injectedLoad) { l.seen = 0 },
		func(l *injectedLoad) { l.kind = ebpf.SchedCLS },
	} {
		other := new(counterOwner)
		l := loadIdentity(inj)
		change(&l)
		other.remember(l)
		_, err := other.request(follow.StatRequest{Op: "add", Func: "rec_pols", Stat: "calls"})
		if err == nil || !strings.Contains(err.Error(), "no longer matches") {
			t.Fatal(err)
		}
		out, err := other.request(follow.StatRequest{Op: "read", Func: "*", JSON: true})
		if err != nil || !strings.Contains(out.Output, "no longer matches") || tracingLinksForProgram(t, id) != 0 {
			t.Fatalf("%v: %s", err, out.Output)
		}
		_ = other.close()
	}
}

func TestBpfInjectStatOutputFailure(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	server, err := follow.Listen(follow.Options{Stat: func(req follow.StatRequest) (follow.StatReply, error) {
		reply := follow.StatReply{Output: "counts\n", Diagnostic: "stat status=complete recursion_misses=0\n"}
		if req.Final != nil {
			return follow.StatReply{}, req.Final(reply)
		}
		return reply, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	for _, op := range [][]string{nil, {"del", "hook"}} {
		app := newRootCommand()
		var diag strings.Builder
		app.Writer, app.ErrWriter = new(failFirstStatWrite), &diag
		err := app.Run(t.Context(), append([]string{"bpf-ninja", "stat", "--pid", fmt.Sprint(os.Getpid())}, op...))
		if !errors.Is(err, syscall.ENOSPC) || !strings.Contains(diag.String(), "stat status=incomplete") {
			t.Errorf("stat %v: %v, %s", op, err, diag.String())
		}
	}
}

// Two hooks share the memory budget of their inject-run. The guest's free
// memory fits the full table of one hook and not of both.
func TestBpfInjectStatBudget(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	mem, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		t.Fatal(err)
	}
	var free, cpus int
	_, line, _ := strings.Cut(string(mem), "MemAvailable:")
	if _, err := fmt.Sscan(line, &free); err != nil {
		t.Fatal(err)
	}
	if cpus, err = ebpf.PossibleCPU(); err != nil {
		t.Fatal(err)
	}
	// Storage, metadata and the estimated reading of a row with a histogram.
	perRow := 3*8*67*cpus + 128 + 2048 + 384*66
	limit := free*1024/perRow*3/4*7/10 - 1 - program.StatFollowerSlots
	if limit > program.MaxStatEntries {
		t.Skipf("%d kB of memory is too much for one table", free)
	}
	o, _, err := ruleCounters(t, fmt.Sprintf(`[{"program":"p","auto":true,"hook":"rec","stat":[{"func":"*","count":"hist(pkt_len()) by arg:key->policy_index max_entries %d"}]}]`, limit))
	if err != nil {
		t.Fatal(err)
	}
	o.logf = t.Logf
	defer func() { _ = o.close() }()
	load := func() (*ebpf.Program, uint32) {
		p, id, _ := loadLookupGeneration(t, 1, "rec", inject.LookupAny)
		inj := counterInjection(t, p, id, "rec_pols", "rec_pols_miss")
		inj.RuleProgram = "p"
		o.onInject(nil)(inj)
		sendPolicies(t, p, 1, 3, 4)
		return p, id
	}
	read := func(name string) string {
		r, err := o.request(follow.StatRequest{Op: "read", Func: name, JSON: true})
		if err != nil {
			t.Fatal(err)
		}
		return r.Output
	}
	_, id := load()
	if out := read("rec_pols"); !strings.Contains(out, `"calls":{"total":2}`) || !strings.Contains(out, `"status":"complete"`) {
		t.Fatal(out)
	}
	if out := read("rec_pols_miss"); !strings.Contains(out, `"state":"skipped"`) || !strings.Contains(out, fmt.Sprintf("%d rows x %d possible CPUs", limit+1+program.StatFollowerSlots, cpus)) || !strings.Contains(out, "three quarters of available memory") || strings.Contains(out, `"calls"`) {
		t.Fatal(out)
	}
	if n := tracingLinksForProgram(t, id); n != 1 {
		t.Fatalf("%d links", n)
	}
	if _, err := o.request(follow.StatRequest{Op: "del", Func: "rec_pols", Final: func(follow.StatReply) error { return nil }}); err != nil {
		t.Fatal(err)
	}
	load()
	if out := read("rec_pols_miss"); strings.Count(out, `"state":"skipped"`) != 1 || !strings.Contains(out, `"calls":{"total":1}`) {
		t.Fatal(out)
	}
}

// The client leaves with the final counts on the wire. They stay readable,
// while the program versions that only the counter kept alive go away.
func TestBpfStatDelUnconfirmed(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	o := new(counterOwner)
	var opts syscallhook.Options
	stop, err := startInjectionServer(&opts, o, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	base := counterMaps(t)
	statCLI(t, "add", "--func", "rec_pols", "--stat", "bytes", "--stat", "calls by arg:key->policy_index")
	a, aid, drop := loadFollowGeneration(t, 1)
	opts.OnInject(counterInjection(t, a, aid, "rec_pols"))
	sendPolicies(t, a, 1, 2, 3)
	drop()
	b, bid, _ := loadFollowGeneration(t, 2)
	opts.OnInject(counterInjection(t, b, bid, "rec_pols"))
	sendPolicies(t, b, 1, 1)
	if prog, err := ebpf.NewProgramFromID(ebpf.ProgramID(aid)); err != nil {
		t.Fatalf("the counter did not keep the first version: %v", err)
	} else {
		_ = prog.Close()
	}

	conn, in := rawStat(t, "@"+follow.DefaultNamespace+"/0", `{"op":"del","func":"rec_pols"}`)
	var first follow.StatReply
	for !first.Snapshot {
		if err := in.Decode(&first); err != nil {
			t.Fatal(err)
		}
	}
	// Still attached, but no longer counting.
	sendPolicies(t, b, 2)
	_ = conn.Close()
	if list := strings.Join(strings.Fields(statCLI(t)), " "); !strings.Contains(list, "rec_pols bytes 0 5 stopped") || !strings.Contains(list, "arg:key->policy_index 0 5 stopped") {
		t.Errorf("list: %s", list)
	}
	if prog, err := ebpf.NewProgramFromID(ebpf.ProgramID(aid)); !errors.Is(err, os.ErrNotExist) {
		if prog != nil {
			_ = prog.Close()
		}
		t.Errorf("first version still loaded: %v", err)
	}
	c, cid, _ := loadFollowGeneration(t, 1)
	opts.OnInject(counterInjection(t, c, cid, "rec_pols"))
	sendPolicies(t, b, 3)
	sendPolicies(t, c, 1, 2)
	for _, id := range []uint32{bid, cid} {
		if n := tracingLinksForProgram(t, id); n != 0 || len(o.links[id]) != 0 {
			t.Errorf("program %d has %d links, index %v", id, n, o.links[id])
		}
	}
	live := func() int {
		n := 0
		for id := range counterMaps(t) {
			if !base[id] {
				n++
			}
		}
		return n
	}
	if live() == 0 {
		t.Error("the counter's maps are gone")
	}
	second := statCLI(t, "del", "rec_pols")
	if strings.Join(strings.Fields(second), " ") != strings.ReplaceAll(rowsOf(first), "rec_pols follow ", "rec_pols stopped ") || !strings.Contains(rowsOf(first), "rec_pols follow 3 - 192") || !strings.Contains(rowsOf(first), "rec_pols follow 2 - 128") {
		t.Errorf("first\n%s\nsecond\n%s", first.Output, second)
	}
	for end := time.Now().Add(3 * time.Second); live() != 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("maps left after the confirmed deletion")
		}
	}
	statCLI(t, "add", "--func", "rec_pols", "--stat", "bytes")
	sendPolicies(t, c, 1)
	if rows := statCLI(t, "--json", "*"); strings.Count(rows, `"calls":{"total":1}`) != 1 || strings.Count(rows, `"calls":{"total":0}`) != 1 {
		t.Error(rows)
	}
}

func TestBpfStatReplace(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	o := new(counterOwner)
	var opts syscallhook.Options
	stop, err := startInjectionServer(&opts, o, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	p, id, _ := loadLookupGeneration(t, 1, "rec", inject.LookupAny)
	opts.OnInject(counterInjection(t, p, id, "rec_pols", "rec_pols_miss"))
	statCLI(t, "add", "--func", "rec_pols", "--stat", "bytes")
	sendPolicies(t, p, 1, 2)
	refused := func(want string, args ...string) {
		t.Helper()
		var out strings.Builder
		cmd := newRootCommand()
		cmd.Writer = &out
		err := cmd.Run(t.Context(), append([]string{"bpf-ninja", "stat", "add", "--func", "rec_*"}, args...))
		if err == nil || !strings.Contains(err.Error(), want) || out.Len() != 0 {
			t.Fatalf("%v: want %q, got %v, %s", args, want, err, out.String())
		}
		sendPolicies(t, p, 3)
	}
	refused(`rec_pols already counts "bytes"`, "--stat", "calls")
	refused("bytes of counter values", "--replace", "--stat", "hist(pkt_len()) by arg:key->policy_index max_entries 1000000")
	refused("filter_unresolved", "--replace", "--stat", "sum(arg:nothing)")
	refused("nothing replaced: rec_pols cannot count", "--replace", "--stat", "calls", "--filter", "eth", "--arg-filter", "nothing==1")

	// The counter went on through every refusal. Its last counts come first.
	final := statCLI(t, "add", "--func", "rec_*", "--stat", "calls", "--replace", "--json")
	if strings.Count(final, `"type":"stat"`) != 1 || !strings.Contains(final, `"calls":{"total":6}`) || !strings.Contains(final, `"total":384`) || !strings.Contains(final, `"status":"complete"`) {
		t.Fatal(final)
	}
	sendPolicies(t, p, 1, 4)
	read := func() string { return strings.Join(strings.Fields(statCLI(t)), " ") }
	if got := read(); !strings.Contains(got, "rec_pols calls 1 1 counting") || !strings.Contains(got, "rec_pols_miss calls 1 1 counting") {
		t.Fatal(got)
	}
	if n := tracingLinksForProgram(t, id); n != 2 {
		t.Fatalf("%d links", n)
	}

	// The client leaves before it has the counts.
	conn, in := rawStat(t, "@"+follow.DefaultNamespace+"/0", `{"op":"add","func":"rec_pols","stat":"bytes","replace":true}`)
	var first follow.StatReply
	for !first.Snapshot {
		if err := in.Decode(&first); err != nil {
			t.Fatal(err)
		}
	}
	_ = conn.Close()
	statCLI(t, "add", "--func", "rec_pols_miss", "--stat", "bytes", "--skip-existing")
	if got := read(); !strings.Contains(got, "rec_pols calls 0 1 stopped") || !strings.Contains(got, "rec_pols_miss calls 1 1 counting") {
		t.Fatal(got)
	}
	if n := tracingLinksForProgram(t, id); n != 1 {
		t.Fatalf("%d links beside a stopped counter", n)
	}
	if second := statCLI(t, "del", "rec_pols"); strings.Join(strings.Fields(second), " ") != strings.ReplaceAll(rowsOf(first), "rec_pols follow ", "rec_pols stopped ") {
		t.Errorf("first\n%s\nsecond\n%s", first.Output, second)
	}
	other, otherID, _ := loadLookupGeneration(t, 1, "rec", inject.LookupAny)
	opts.OnInject(counterInjection(t, other, otherID, "rec_pols", "rec_pols_miss"))
	if n := tracingLinksForProgram(t, otherID); n != 1 {
		t.Errorf("%d links on a later load, want only rec_pols_miss", n)
	}
	statCLI(t, "add", "--func", "rec_pols", "--stat", "bytes")
	sendPolicies(t, p, 1)
	sendPolicies(t, other, 1, 2)
	if got := read(); !strings.Contains(got, "rec_pols bytes 2 3 counting") {
		t.Fatal(got)
	}
}
