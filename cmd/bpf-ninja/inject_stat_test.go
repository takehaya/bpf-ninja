//go:build linux && amd64

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/follow"
	"github.com/takehaya/bpf-ninja/internal/program"
	"github.com/takehaya/bpf-ninja/pkg/inject"
	"github.com/takehaya/bpf-ninja/pkg/syscallhook"
	"github.com/urfave/cli/v3"
)

// Construct a concrete counter without a rule for tests of a single hook.
func newCounter(name string, stats, args []string, expr string) (*ownedCounter, error) {
	r, err := newCounterRequest(name, stats, args, expr)
	if err != nil {
		return nil, err
	}
	return r.def, nil
}

func TestInjectStatFlags(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want int
	}{
		{nil, 0}, {[]string{"--stat", "calls", "--func", "hook", "--mode", "exit"}, -1}, {[]string{"--func", "hook"}, -1}, {[]string{"--stat", "calls"}, -1},
		{[]string{"--stat", "calls", "--func", "x", "--func", "y", "--func", "x"}, 2},
		{[]string{"--stat", "(bytes, sum(arg:site))", "--func", "x", "--filter", "eth/ipv4", "--arg-filter", "site!=1"}, 1},
		{[]string{"--stat", "calls", "--stat", "bytes", "--func", "hook"}, 1},
		{[]string{"--stat", "calls", "--stat", "bytes by arg:site", "--func", "hook"}, 1},
		{[]string{"--stat", "calls by action", "--func", "hook"}, -1},
		{[]string{"--stat", "calls by @ports", "--func", "hook"}, -1},
		{[]string{"--stat", "calls", "--func", "hook", "-w", "out.pcap"}, -1},
		{[]string{"--stat", "calls", "--func", "x", "--arg-filter", "@set"}, -1},
		{[]string{"--stat", "calls", "--func", "x", "--filter", "eth["}, -1},
	} {
		root := newRootCommand()
		got := -1
		root.Command("inject-run").Action = func(_ context.Context, cmd *cli.Command) error {
			if err := checkCounterFlags(cmd); err != nil {
				return err
			}
			o, _, err := initialCounters(cmd, nil, nil)
			if err == nil {
				got = 0
				if o != nil {
					got = len(o.requests)
				}
			}
			return err
		}
		err := root.Run(context.Background(), append([]string{"bpf-ninja", "inject-run"}, tc.args...))
		if got != tc.want {
			t.Errorf("%v: got %d (%v), want %d", tc.args, got, err, tc.want)
		}
	}
}

func TestInjectStatEnd(t *testing.T) {
	check := func(o *counterOwner, want string) {
		t.Helper()
		out, stderr, err := captureStdio(t, o.close)
		if err != nil || out != "" || stderr != want {
			t.Errorf("close: %v, stdout %q, stderr %q, want %q", err, out, stderr, want)
		}
	}
	check(new(counterOwner), "")
	o := new(counterOwner)
	f := newFakeLoads(t, o)
	f.run("add *@p calls")
	f.load("p", "bad", "good")
	f.exit("p")
	f.load("p", "good")
	o.counters[0].points[0].readStat = func(int) ([]program.StatSample, error) {
		return nil, errors.New("map closed")
	}
	check(o, "stat: bad@p ended with inject-run, read failed: reading point 1: map closed\n"+
		"stat: good@p ended with inject-run, calls=2\n")

	o = new(counterOwner)
	f = newFakeLoads(t, o)
	f.run("add miss@p calls")
	f.attaching = func(_ *ownedCounter, l injectedLoad) error {
		return fmt.Errorf("load %d:\nmissing parameter", l.id)
	}
	f.load("p", "miss")
	f.load("p", "miss")
	check(o, "stat: miss@p ended with inject-run, no counts available: load 2:\\nmissing parameter\n")
}

func TestInjectStatSkipped(t *testing.T) {
	c, err := newCounter("hook", []string{"calls"}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	o := &counterOwner{counters: []*ownedCounter{c}}
	o.refused(syscallhook.Refusal{Outcome: "original_loaded", Reason: "rewrite failed"})
	o.refused(syscallhook.Refusal{Outcome: "load_refused"})
	o.onInject(nil)(syscallhook.Injection{Hooks: []inject.LookupHook{{Name: "hook"}}})
	out, err := o.request(follow.StatRequest{Op: "read", Func: "*", JSON: true})
	if err != nil || strings.Count(out.Output, `"state":"skipped"`) != 2 || strings.Contains(out.Output, `"calls"`) || !strings.Contains(out.Output, "rewrite failed") || !strings.Contains(out.Output, `"status":"incomplete"`) {
		t.Fatalf("%v: %s", err, out.Output)
	}
}

func TestInjectStatHoldBound(t *testing.T) {
	c, err := newCounter("hook", []string{"calls by arg:site"}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	o := &counterOwner{counters: []*ownedCounter{c}}
	o.mu.Lock()
	returned := make(chan struct{})
	go func() {
		o.onInject(func(syscallhook.Injection) { time.Sleep(follow.HoldDeadline / 2) })(syscallhook.Injection{Hooks: []inject.LookupHook{{Name: "hook"}}})
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(follow.HoldDeadline + 300*time.Millisecond):
		t.Error("counter extended the capture hold")
	}
	o.mu.Unlock()
	<-returned
	if err := o.close(); err != nil || len(c.points) != 1 || c.points[0].gapMs < 1000 {
		t.Fatalf("late worker: %v %+v", err, c.points)
	}
}

func TestInjectStatRequests(t *testing.T) {
	o := new(counterOwner)
	for _, bad := range []follow.StatRequest{
		{}, {Op: "read", Func: "rec@"}, {Op: "read", ProgID: 2}, {Op: "links"}, {Op: "links", ProgID: 3, Stat: "calls"},
		{Op: "add", Func: "x", Stat: "calls", ProgID: 3}, {Op: "add", Func: "x", Stat: "calls", JSON: true},
		{Op: "add", Func: "x", Stat: "bogus"}, {Op: "add", Func: "not a hook", Stat: "calls"},
		{Op: "add", Func: "x", Stat: "calls", Filter: "eth["}, {Op: "add", Func: "x", Stat: "calls", Args: []string{"@map"}},
		{Op: "del", Func: "x", Stat: "calls"}, {Op: "del"}, {Op: "del", Func: "x", Replace: true, Final: gotFinal},
		{Op: "add", Func: "x", Stat: "calls", Replace: true}, {Op: "add", Func: "x", Stat: "calls", SkipExisting: true, Replace: true, Final: gotFinal},
	} {
		if _, err := o.request(bad); err == nil || len(o.counters) != 0 {
			t.Fatalf("accepted %+v", bad)
		}
	}
	add := follow.StatRequest{Op: "add", Func: "hook", Stat: "calls"}
	for range 2 {
		if _, err := o.request(add); err != nil {
			t.Fatal(err)
		}
	}
	if len(o.requests) != 1 {
		t.Fatal("duplicate request")
	}
	// Nothing is counted yet, so the last request stands.
	for _, other := range []follow.StatRequest{
		{Op: "add", Func: "hook", Stat: "bytes"},
		{Op: "add", Func: "hook", Stat: "calls", Args: []string{"site==7"}},
		{Op: "add", Func: "hook", Stat: "calls", Filter: "eth"},
	} {
		r, err := o.request(other)
		if err != nil || !strings.HasPrefix(r.Diagnostic, "stat: replaces waiting hook@* (") || len(o.requests) != 1 {
			t.Fatalf("%+v: %+v %v", other, r, err)
		}
	}
	del := follow.StatRequest{Op: "del", Func: "hook", Final: func(follow.StatReply) error { return context.Canceled }}
	if _, err := o.request(del); err == nil || len(o.counters) != 0 {
		t.Fatal("print failure did not finish removal")
	}
	if _, err := o.request(del); err == nil || !strings.Contains(err.Error(), "no counter") {
		t.Fatalf("del twice: %v", err)
	}
	o.stopping.Store(true)
	if _, err := o.request(add); err == nil || len(o.counters) != 0 {
		t.Fatal("registered during shutdown")
	}
}

func gotFinal(follow.StatReply) error { return nil }

func statServer(t *testing.T, o *counterOwner) (*follow.Server, follow.Options) {
	t.Helper()
	opts := follow.Options{Namespace: fmt.Sprintf("test/%s/%d", t.Name(), os.Getpid()), PeerUID: uint32(os.Getuid()), Stall: 500 * time.Millisecond, Logf: t.Logf, Stat: o.request}
	server, err := follow.Listen(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	return server, opts
}

func TestInjectStatShutdownDuringDelete(t *testing.T) {
	c, err := newCounter("hook", []string{"calls"}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	o := &counterOwner{counters: []*ownedCounter{c}}
	started, release := make(chan struct{}), make(chan struct{})
	start := sync.OnceFunc(func() { close(started) })
	o.point(c, 42, 0).readStat = func(int) ([]program.StatSample, error) {
		start()
		<-release
		return []program.StatSample{{Calls: []uint64{3}}}, nil
	}
	server, opts := statServer(t, o)
	done := make(chan error, 1)
	go func() { _, err := opts.StatCommand(0, follow.StatRequest{Op: "del", Func: "hook"}); done <- err }()
	select {
	case <-started:
	case err := <-done:
		t.Fatalf("no reading: %v", err)
	}
	o.stopping.Store(true)
	closed := make(chan error, 1)
	go func() { closed <- server.Close() }()
	if err := <-done; err == nil || !strings.Contains(err.Error(), "no final counts received") {
		t.Fatalf("client during shutdown: %v", err)
	}
	close(release)
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
	if len(o.counters) != 0 || len(o.stopped) != 1 {
		t.Fatalf("%d counting, %d stopped", len(o.counters), len(o.stopped))
	}
	probe := new(program.Probe)
	o.stopped[0].probes[ebpf.XDP] = probe
	if _, stderr, err := captureStdio(t, o.close); err != nil || stderr != "stat: hook ended with inject-run, calls=3\n" {
		t.Fatalf("stopped counter: %q %v", stderr, err)
	}
	if _, err := probe.AttachFollower(0, attach.Target{}, filter.TargetFilters{}, nil); !errors.Is(err, program.ErrProbeStopped) {
		t.Fatalf("shutdown left the stopped counter open: %v", err)
	}
}

// rawStat sends one request without the client's checks and confirmations.
func rawStat(t *testing.T, address, request string) (net.Conn, *json.Decoder) {
	t.Helper()
	conn, err := net.Dial("unix", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	in := json.NewDecoder(conn)
	var hello struct {
		Type string `json:"type"`
	}
	if _, err := fmt.Fprintf(conn, `{"type":"stat","version":%d,"stat_version":4,"pid":%d}`+"\n", follow.Version, os.Getpid()); err != nil {
		t.Fatal(err)
	}
	if err := in.Decode(&hello); err != nil || hello.Type != "stat" {
		t.Fatal(hello, err)
	}
	if _, err := fmt.Fprintln(conn, request); err != nil {
		t.Fatal(err)
	}
	return conn, in
}

func TestStatQueuedReaderLeaves(t *testing.T) {
	o := new(counterOwner)
	server, opts := statServer(t, o)
	queue := o.commandQueue()
	queue <- struct{}{}
	defer func() { <-queue }()
	conn, in := rawStat(t, fmt.Sprintf("@%s/%d", opts.Namespace, server.Slot()), `{"op":"read"}`)
	var reply follow.StatReply
	if err := in.Decode(&reply); err != nil || !reply.Busy || o.readers.Load() != 1 {
		t.Fatalf("queued reader: %+v %v", reply, err)
	}
	_ = conn.Close()
	end := time.Now().Add(2 * opts.Stall)
	for o.readers.Load() != 0 {
		if time.Now().After(end) {
			t.Fatal("departed client still holds its slot")
		}
		time.Sleep(time.Millisecond)
	}
}

// A client that leaves the queue changes nothing.
func TestStatDelClientGone(t *testing.T) {
	c, err := newCounter("h", []string{"calls"}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	o := &counterOwner{counters: []*ownedCounter{c}}
	server, opts := statServer(t, o)
	queue := o.commandQueue()
	queue <- struct{}{}
	for _, request := range []string{`{"op":"del","func":"h"}`, `{"op":"add","func":"x","stat":"calls"}`} {
		conn, in := rawStat(t, fmt.Sprintf("@%s/%d", opts.Namespace, server.Slot()), request)
		var reply follow.StatReply
		if err := in.Decode(&reply); err != nil || !reply.Busy {
			t.Fatalf("queued request: %+v %v", reply, err)
		}
		_ = conn.Close()
	}
	<-queue
	// Closing the server waits for both handlers.
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	if len(o.counters) != 1 || len(o.stopped) != 0 || len(o.requests) != 0 {
		t.Fatalf("executed for nobody: %d counters, %d stopped, requests %+v", len(o.counters), len(o.stopped), o.requests)
	}
}

func TestStatDelUnconfirmed(t *testing.T) {
	c, err := newCounter("h", []string{"calls"}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	c.rule = "p"
	o := &counterOwner{counters: []*ownedCounter{c}}
	o.point(c, 42, 0).readStat = func(int) ([]program.StatSample, error) {
		return []program.StatSample{{Calls: []uint64{3}}}, nil
	}
	o.refuse(c.counterKey, errors.New("one table refused"))
	server, opts := statServer(t, o)
	conn, in := rawStat(t, fmt.Sprintf("@%s/%d", opts.Namespace, server.Slot()), `{"op":"del","func":"h@p"}`)
	var first follow.StatReply
	for !first.Snapshot {
		if err := in.Decode(&first); err != nil {
			t.Fatal(err)
		}
	}
	_ = conn.Close()
	request := func(req follow.StatRequest) (follow.StatReply, error) { return opts.StatCommand(0, req) }

	list, err := request(follow.StatRequest{Op: "read"})
	if text := strings.Join(strings.Fields(list.Output), " "); err != nil || !strings.HasSuffix(text, "p h calls 0 3 stopped") || !strings.Contains(list.Diagnostic, "run stat del 'h@p'") {
		t.Errorf("list: %+v %v", list, err)
	}
	read, err := request(follow.StatRequest{Op: "read", Func: "h"})
	stopped := strings.Replace(rowsOf(first), "42 h follow 3", "42 h stopped 3", 1)
	if err != nil || rowsOf(read) != stopped || !strings.Contains(read.Diagnostic, "run stat del 'h@p'") {
		t.Errorf("read: %+v, first %+v, %v", read, first, err)
	}
	if r, err := request(follow.StatRequest{Op: "read", Func: "h", JSON: true}); err != nil || !strings.Contains(r.Output, `"state":"stopped"`) || !strings.Contains(r.Output, `"calls":{"total":3}`) {
		t.Errorf("stopped JSON: %+v %v", r, err)
	}
	if _, err := request(follow.StatRequest{Op: "add", Func: "h", Stat: "calls"}); err == nil || !strings.Contains(err.Error(), "h@p holds final counts, run stat del 'h@p' first") {
		t.Errorf("add: %v", err)
	}
	if _, err := request(follow.StatRequest{Op: "reattach", Hooks: []string{"h"}}); err == nil || !strings.Contains(err.Error(), "no counter") {
		t.Errorf("reattach: %v", err)
	}
	o.onInject(nil)(syscallhook.Injection{RuleProgram: "p", Hooks: []inject.LookupHook{{Name: "h"}}})
	if len(c.points) != 1 || len(o.counters) != 0 || o.tableCount(o.origins()) != 1 {
		t.Errorf("a load changed a stopped counter: %+v", o)
	}
	second, err := request(follow.StatRequest{Op: "del", Func: "h@p"})
	if err != nil || !strings.Contains(rowsOf(second), "42 h stopped 3") || rowsOf(second) != stopped || second.Diagnostic != first.Diagnostic || !strings.Contains(first.Diagnostic, "follow_gaps=1") {
		t.Errorf("second del: %+v, first %+v, %v", second, first, err)
	}
	if len(o.stopped) != 0 || o.tableCount(o.origins()) != 0 || len(o.issues) != 0 {
		t.Errorf("not freed: %+v", o)
	}
	if _, err := request(follow.StatRequest{Op: "del", Func: "h@p"}); err == nil || !strings.Contains(err.Error(), "no counter") {
		t.Errorf("third del: %v", err)
	}
	if _, err := request(follow.StatRequest{Op: "add", Func: "h@p", Stat: "calls"}); err == nil || !strings.Contains(err.Error(), errNoneCounted.Error()) || len(o.counters) != 1 {
		t.Errorf("add after del: %v", err) // the load above had no program ID
	}
}

func rowsOf(r follow.StatReply) string { return strings.Join(strings.Fields(r.Output), " ") }

type blockedWriter struct {
	entered, release chan struct{}
	once             sync.Once
	n                int
}

func (w *blockedWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.entered) })
	<-w.release
	w.n += len(p)
	return len(p), nil
}

// Printing can take as long as the user looks at it. The supervisor has
// already finished the request by then.
func TestStatBlockedTerminal(t *testing.T) {
	for _, op := range []string{"read", "del"} {
		t.Run(op, func(t *testing.T) {
			c, err := newCounter("h", []string{"calls"}, nil, "")
			if err != nil {
				t.Fatal(err)
			}
			o := &counterOwner{counters: []*ownedCounter{c}}
			for i := range 1000 {
				o.point(c, uint32(i+1), 0).skip(errors.New(strings.Repeat("x", 2000)))
			}
			_, opts := statServer(t, o)
			out := &blockedWriter{entered: make(chan struct{}), release: make(chan struct{})}
			opts.StatOutput = out
			done := make(chan error, 1)
			go func() {
				_, err := opts.StatCommand(0, follow.StatRequest{Op: op, Func: "h", JSON: true})
				done <- err
			}()
			select {
			case <-out.entered:
			case err := <-done:
				t.Fatalf("no output: %v", err)
			}
			queue := o.commandQueue()
			select {
			case queue <- struct{}{}:
			case <-time.After(time.Second):
				t.Fatal("the terminal holds the command queue")
			}
			if want := map[string]int{"read": 1, "del": 0}[op]; len(o.counters) != want || len(o.stopped) != 0 {
				t.Errorf("%d counting, %d stopped", len(o.counters), len(o.stopped))
			}
			<-queue
			time.Sleep(3 * opts.Stall)
			close(out.release)
			if err := <-done; err != nil || out.n < 2_000_000 {
				t.Errorf("%d bytes, %v", out.n, err)
			}
		})
	}
}

func TestStatSlowTable(t *testing.T) {
	c, err := newCounter("h", []string{"calls"}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	o := &counterOwner{counters: []*ownedCounter{c}}
	_, opts := statServer(t, o)
	o.point(c, 42, 0).readStat = func(int) ([]program.StatSample, error) {
		time.Sleep(3 * opts.Stall)
		return []program.StatSample{{Calls: []uint64{3}}}, nil
	}
	for _, op := range []string{"read", "del"} {
		if r, err := opts.StatCommand(0, follow.StatRequest{Op: op, Func: "h", JSON: true}); err != nil || !strings.Contains(r.Output, `"calls":{"total":3}`) {
			t.Errorf("%s: %+v %v", op, r, err)
		}
	}
	if len(o.counters)+len(o.stopped) != 0 {
		t.Error("counter left")
	}
}

func TestInjectStatUnknownBeforeAdd(t *testing.T) {
	o := new(counterOwner)
	o.onInject(nil)(syscallhook.Injection{Hooks: []inject.LookupHook{{Name: "h"}}})
	add := func(name string) error {
		_, err := o.request(follow.StatRequest{Op: "add", Func: name, Stat: "calls"})
		return err
	}
	if err := add("h"); !errors.Is(err, errNoneCounted) || !strings.Contains(err.Error(), "stat: h point 1: program") {
		t.Fatalf("no loaded program counted: %v", err)
	}
	if err := add("other"); err != nil {
		t.Fatal(err)
	}
	reply, err := o.request(follow.StatRequest{Op: "read", Func: "*", JSON: true})
	if err != nil || strings.Count(reply.Output, `"state":"skipped"`) != 1 || !strings.Contains(reply.Output, `"func":"h"`) || !strings.Contains(reply.Output, `"status":"incomplete"`) {
		t.Fatalf("unknown program ID: %v %s", err, reply.Output)
	}
}

func TestInjectStatTableStatus(t *testing.T) {
	c, err := newCounter("hook", []string{"calls", "lo=min(ipv4.ttl)"}, nil, "eth/ipv4")
	if err != nil {
		t.Fatal(err)
	}
	o := &counterOwner{counters: []*ownedCounter{c}}
	p := o.point(c, 42, 0)
	p.slot = 3
	var misses uint64
	p.readStat = func(slot int) ([]program.StatSample, error) {
		if slot != 3 {
			t.Fatalf("slot %d", slot)
		}
		return []program.StatSample{
			{Calls: []uint64{5}, RecursionMisses: misses},
			{Calls: []uint64{5}, RecursionMisses: misses, Missing: [][]uint64{{1}}, Extremes: map[int]*program.StatExtreme{
				0: {Form: "min", Value: 3, Valid: true, Lost: []uint64{1}, Negative: []uint64{0}},
			}},
		}, nil
	}
	read := func() string {
		reply, err := o.request(follow.StatRequest{Op: "read", Func: "*", JSON: true})
		if err != nil {
			t.Fatal(err)
		}
		return reply.Output
	}
	out := read()
	if !strings.Contains(out, `"status":"incomplete"`) || !strings.Contains(out, `"lost_updates":{"total":1}`) || !strings.Contains(out, `"missing":{"total":1}`) || strings.Count(out, `"slot":3`) != 2 {
		t.Fatal(out)
	}
	misses = 7
	o.point(c, 43, 0).skip(fmt.Errorf("attach failed"))
	out = read()
	if strings.Count(out, `"state":"skipped"`) != 2 || strings.Count(out, `"stat":2`) != 2 || !strings.Contains(out, `"recursion_misses":7`) || !strings.Contains(out, `"follow_gaps":1`) {
		t.Fatal(out)
	}
}

func TestStatInventoryLostUpdates(t *testing.T) {
	c, err := newCounter("h", []string{"lo=min(ipv4.ttl)", "calls"}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	o := &counterOwner{counters: []*ownedCounter{c}}
	p := o.point(c, 42, 0)
	p.linkID = 11
	p.readStat = func(int) ([]program.StatSample, error) {
		return []program.StatSample{
			{Calls: []uint64{5}, Extremes: map[int]*program.StatExtreme{0: {Form: "min", Value: 3, Valid: true, Lost: []uint64{1}, Negative: []uint64{0}}}},
			{Calls: []uint64{5}},
		}, nil
	}
	r, err := o.request(follow.StatRequest{Op: "read"})
	if err != nil || !strings.Contains(rowsOf(r), "h lo=min(ipv4.ttl) 1 5 incomplete") || !strings.Contains(rowsOf(r), "h calls 1 5 counting") || !strings.Contains(r.Diagnostic, "status=incomplete") {
		t.Errorf("%v %+v", err, r)
	}
}

func TestInjectStatTableRequests(t *testing.T) {
	o := new(counterOwner)
	// Direct requests must be checked even when they bypass the CLI.
	for _, tc := range []struct {
		req  follow.StatRequest
		want string
	}{
		{follow.StatRequest{Op: "read", MoreStats: []string{"calls"}}, "invalid stat request"},
		{follow.StatRequest{Op: "links", ProgID: 1, MoreStats: []string{"calls"}}, "program ID"},
		{follow.StatRequest{Op: "del", Func: "hook", MoreStats: []string{"calls"}, Final: func(follow.StatReply) error { return nil }}, "invalid stat request"},
		{follow.StatRequest{Op: "add", Func: "hook", MoreStats: []string{"calls"}}, "empty"},
		{follow.StatRequest{Op: "add", Func: "hook", Stat: "calls", MoreStats: []string{"bytes by action"}}, "verdict"},
		{follow.StatRequest{Op: "add", Func: "hook", Stat: "calls by @ports"}, "pinned set"},
		{follow.StatRequest{Op: "add", Func: "hook", Stat: "(sum(1),sum(2),sum(3),sum(4),sum(5),sum(6),sum(7),sum(8))", MoreStats: []string{"calls by ipv4.dst"}}, "across all tables"},
		{follow.StatRequest{Op: "add", Func: "hook", Stat: "calls", MoreStats: []string{"(a=sum(1),a=min(1))"}}, "two columns"},
		{follow.StatRequest{Op: "add", Func: "hook", Stat: "calls", MoreStats: []string{"(bytes,sum(1),sum(2),sum(3),sum(4),sum(5),sum(6),sum(7),sum(8))"}}, "8 value columns"},
		{follow.StatRequest{Op: "add", Func: "hook", Stat: "(hist(1),min(2),max(3),sum(4))", MoreStats: []string{"(sum(1),sum(2),sum(3),sum(4))", "hist(5)"}}, "across all tables"},
		{follow.StatRequest{Op: "add", Func: "hook", Stat: "calls", MoreStats: []string{"bytes"}, Filter: "eth capture headers"}, "capture clause"},
	} {
		if _, err := o.request(tc.req); err == nil || !strings.Contains(err.Error(), tc.want) || len(o.counters) != 0 {
			t.Errorf("%+v: got %v, want %q", tc.req, err, tc.want)
		}
	}
	// Lengths and arguments do not use any of the eight packet slots.
	full := "(bytes, sum(arg:site), sum(1), hist(2), min(3), max(4))"
	if _, err := o.request(follow.StatRequest{Op: "add", Func: "full", Stat: full, MoreStats: []string{full}}); err != nil {
		t.Fatal(err)
	}
	o = new(counterOwner)
	add := follow.StatRequest{Op: "add", Func: "hook", Stat: "sum(ipv4.ttl) by arg:status.ret", MoreStats: []string{"(bytes,lo=min(ipv4.ttl))"}, Filter: "eth/ipv4"}
	if _, err := o.request(add); err != nil {
		t.Fatal(err)
	}
	first := o.requests[0].def
	if _, err := o.request(add); err != nil || len(o.requests) != 1 || o.requests[0].def != first {
		t.Fatalf("repeat replaced counter: %v", err)
	}
	o.registerLoad(syscallhook.Injection{Hooks: []inject.LookupHook{{Name: "hook"}}})
	for _, more := range [][]string{nil, {"(bytes,lo=min(ipv4.ttl)) by ipv4.dst"}, {"bytes", "lo=min(ipv4.ttl)"}, {"(bytes,lo=max(ipv4.ttl))"}, {"(bytes,lo=min(ipv4.ttl + 1))"}, {"(bytes,lo=min(ipv4.ttl))", "calls"}} {
		add.MoreStats = more
		if _, err := o.request(add); err == nil || !strings.Contains(err.Error(), "hook already counts") || o.requests[0].def != first {
			t.Fatalf("accepted changed tables %v: %v", more, err)
		}
	}
}

func TestInjectStatLimits(t *testing.T) {
	o := new(counterOwner)
	add := follow.StatRequest{Op: "add", Func: "hook", Stat: "calls by arg:site", MoreStats: []string{"bytes by ipv4.dst"}}
	for i := range maxCounterTables / 2 {
		add.Func = fmt.Sprintf("hook%d", i)
		if _, err := o.request(add); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := o.request(add); err != nil {
		t.Fatalf("identical request at limit: %v", err)
	}
	add.Func = "more"
	if _, err := o.request(add); err == nil || !strings.Contains(err.Error(), "tables across all hooks") {
		t.Fatalf("table limit: %v", err)
	}
	if err := o.del(follow.StatRequest{Func: "hook0", Final: func(follow.StatReply) error { return nil }}); err != nil {
		t.Fatal(err)
	}
	if _, err := o.request(add); err != nil {
		t.Fatalf("no capacity after del: %v", err)
	}

	// Failed loads must not grow the list of points forever.
	o = new(counterOwner)
	if _, err := o.request(add); err != nil {
		t.Fatal(err)
	}
	o.onInject(nil)(syscallhook.Injection{Hooks: []inject.LookupHook{{Name: add.Func}}})
	for range 1 + program.StatFollowerSlots + 1 {
		o.refused(syscallhook.Refusal{Outcome: "original_loaded", Reason: "rewrite failed"})
	}
	reply, err := o.request(follow.StatRequest{Op: "read", Func: "*", JSON: true})
	if err != nil || len(o.counters[0].points) != 1+program.StatFollowerSlots ||
		!strings.Contains(reply.Output, `"follow_over_limit":2`) || !strings.Contains(reply.Output, `"status":"incomplete"`) ||
		!strings.Contains(reply.Diagnostic, "2 loads not counted") {
		t.Fatalf("point limit: %v, %d points, %.300s", err, len(o.counters[0].points), reply.Diagnostic)
	}
	o.remembered = maxRememberedHooks
	o.remember(injectedLoad{id: 10, hooks: map[string][]uint32{"other": {2}}})
	add.Func = "other"
	if _, err := o.request(add); err == nil || !strings.Contains(err.Error(), "load history") || len(o.loads) != 0 {
		t.Fatalf("lost load not reported: %v", err)
	}
}

func TestStatReattachSelection(t *testing.T) {
	o := new(counterOwner)
	for _, name := range []string{"a", "b"} {
		if _, err := o.request(follow.StatRequest{Op: "add", Func: name, Stat: "calls"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range []follow.StatRequest{
		{Op: "read", Hooks: []string{"a"}},
		{Op: "reattach", Func: "a"},
		{Op: "reattach", Stat: "calls"},
		{Op: "reattach", ProgID: 1},
		{Op: "reattach", Hooks: []string{"a", "unknown"}},
		{Op: "reattach", Hooks: []string{""}},
	} {
		if _, err := o.request(bad); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
	o.registerLoad(syscallhook.Injection{Hooks: []inject.LookupHook{{Name: "a"}, {Name: "b"}}})
	reply, err := o.request(follow.StatRequest{Op: "reattach", Hooks: []string{"b", "a", "b"}})
	if err != nil || reply.Output != "b freed=0 reattached=0 left_alone=0 skipped=0\na freed=0 reattached=0 left_alone=0 skipped=0\n" {
		t.Fatalf("%+v %v", reply, err)
	}
	// The load snapshot is fixed before any links close. An earlier
	// failure and a subsequent load on the same hook are both outside it.
	a, b := o.counters[0], o.counters[1]
	// A point that an earlier command detached is selected again.
	o.point(a, 1, 0).skip(errors.New("unavailable"))
	o.point(a, 2, 0).linkID = 11
	o.point(b, 2, 0).linkID = 12
	detached := o.point(a, 3, 0)
	detached.skip(errors.New("held"))
	detached.resume = 13
	results, versions, err := o.reattachPoints(nil)
	o.point(a, 4, 0).linkID = 14
	if err != nil || len(results) != 2 || len(versions) != 2 || len(versions[0]) != 2 || len(versions[1]) != 1 ||
		versions[0][0].oldLink != 11 || versions[0][1].oldLink != 12 || versions[1][0].oldLink != 13 {
		t.Fatalf("%v %+v", err, versions)
	}
}

func TestStatReattachWait(t *testing.T) {
	open := linkOpen
	defer func() { linkOpen = open }()
	points := []reattachPoint{{oldLink: 11}, {oldLink: 12}}
	polls := 0
	linkOpen = func(id uint32) error {
		if id == 12 {
			if polls++; polls < 3 {
				return nil
			}
		}
		return os.ErrNotExist
	}
	waitLinksGone(points)
	if polls != 3 {
		t.Errorf("returned after %d polls, want 3", polls)
	}
	for _, err := range []error{nil, os.ErrPermission} {
		linkOpen = func(uint32) error { return err }
		start := time.Now()
		waitLinksGone(points)
		if took := time.Since(start); took < 50*time.Millisecond || took > 500*time.Millisecond {
			t.Errorf("link %v: gave up after %s, want about 50ms", err, took)
		}
	}
}

func TestStatReattachRetry(t *testing.T) {
	for _, tc := range []struct {
		attempts []error
		want     error
	}{
		{[]error{nil}, nil},
		{[]error{errLoadGone}, errLoadGone},
		{[]error{context.Canceled, nil}, nil},
		{[]error{context.Canceled, errLoadGone}, errLoadGone},
		{[]error{context.Canceled, context.DeadlineExceeded}, context.DeadlineExceeded},
	} {
		n := 0
		err := retryReattach(func() error {
			n++
			if n > len(tc.attempts) {
				t.Fatal("extra attempt")
			}
			return tc.attempts[n-1]
		})
		if !errors.Is(err, tc.want) || n != len(tc.attempts) {
			t.Fatalf("attempts=%d err=%v want %+v", n, err, tc)
		}
	}
}

func TestInjectStatSlowRead(t *testing.T) {
	c, err := newCounter("h", []string{"calls"}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	o := &counterOwner{counters: []*ownedCounter{c}}
	entered, release := make(chan struct{}), make(chan struct{})
	p := o.point(c, 42, 0)
	p.readStat = func(int) ([]program.StatSample, error) {
		select {
		case <-entered:
		default:
			close(entered)
		}
		<-release
		return []program.StatSample{{Calls: []uint64{3}}}, nil
	}
	results := make(chan error, 3)
	read := func() {
		r, err := o.request(follow.StatRequest{Op: "read", Func: "*", JSON: true})
		if err == nil && !strings.Contains(r.Output, `"calls":{"total":3}`) {
			err = fmt.Errorf("missing counts: %s", r.Output)
		}
		results <- err
	}
	go read()
	<-entered
	if !o.mu.TryLock() {
		close(release)
		t.Fatal("a held load would block behind a reading")
	}
	o.point(c, 43, 0).skip(errors.New("later"))
	o.mu.Unlock()
	go read()
	go read()
	select {
	case err := <-results:
		if err == nil || !strings.Contains(err.Error(), "retry") {
			t.Errorf("extra read: %v", err)
		}
	case <-time.After(time.Second):
		t.Error("unbounded queue of readers")
	}
	close(release)
	for range 2 {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
}

func startInjectionServer(opts *syscallhook.Options, owner *counterOwner, logf func(string, ...any)) (func(), error) {
	return serveInjection(opts, owner, logf, "")
}
