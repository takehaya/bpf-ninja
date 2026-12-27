package follow

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestStatSocket(t *testing.T) {
	opts := testOptions(t)
	payload := strings.Repeat("row\n", 20000)
	var calls atomic.Int32
	opts.Stat = func(r StatRequest) (StatReply, error) {
		calls.Add(1)
		switch r.Op {
		case "links":
			return StatReply{Links: []uint32{r.ProgID + 1}}, nil
		case "read":
			return StatReply{Output: payload}, nil
		default:
			return StatReply{}, fmt.Errorf("bad request")
		}
	}
	s := listen(t, opts)
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			got, err := opts.StatCommand(os.Getpid(), StatRequest{Op: "read"})
			if err != nil || got.Output != payload {
				t.Errorf("read %d bytes: %v", len(got.Output), err)
			}
		})
	}
	wg.Wait()
	if ids := opts.CounterLinks(33); len(ids) != 1 || !ids[34] {
		t.Fatalf("links %v", ids)
	}
	if n, _ := s.Announce(33, []string{"hook"}); n != 0 {
		t.Fatal("a reader subscribed")
	}
	bad := opts
	bad.PeerUID++
	if _, err := bad.StatCommand(0, StatRequest{Op: "read"}); err == nil {
		t.Fatal("client accepted a different UID")
	}
	missing := os.Getpid() + 1
	want := fmt.Sprintf("no inject-run with PID %d in this network namespace (both commands must run as root). Run 'bpf-ninja stat' to list PIDs", missing)
	if _, err := opts.StatCommand(missing, StatRequest{Op: "read"}); err == nil || err.Error() != want {
		t.Errorf("wrong PID: %v, want %q", err, want)
	}
	for _, line := range []string{
		`{"op":"read","top":-1}`, `{"op":"del","top":0,"json":true}`, `{"op":"add","top":1}`, `{"op":"read","top":null}`,
		`{"op":"read","hooks":[]}`, `{"op":"reattach","hooks":null}`, `{"op":"reattach","args":[]}`,
		`{"op":"read","bogus":1}`, `{"op":"add","op":"read"}`, `{"Op":"read"}`,
		`{"op":"add","args":null}`, `{"op":"read"}{}`, `{"op":"add","stat":"calls","more_stats":null}`,
		`{"op":"add","stat":"calls","more_stats":[],"more_stats":[]}`,
		`{"op":"add","stat":"bytes","more_stats":[{"op":"del"}]}`,
		`{"op":"add","stat":"calls","write":"x"}`, `{"op":"read","more_stats":[]}`,
		`{"op":"del","replace":true}`, `{"op":"read","skip_existing":true}`, `{"op":"add","replace":"yes"}`,
		`{"op":"add","skip_existing":true,"top":1}`,
	} {
		w := rawPeer(t, opts, message{Type: typeStat, Version: Version, StatVersion: statVersion})
		if _, err := w.receive(time.Second); err != nil {
			t.Fatal(err)
		}
		_, _ = fmt.Fprintln(w.conn, line)
		if _, err := w.receive(time.Second); err == nil {
			t.Fatal("accepted malformed request")
		}
	}
	listen(t, opts)
	if r, err := opts.StatCommand(0, StatRequest{Op: "read"}); err != nil || r.Output != payload+payload {
		t.Fatal("missing supervisors", err)
	}
	if _, err := opts.StatCommand(0, StatRequest{Op: "add"}); err == nil || !strings.Contains(err.Error(), "--pid") {
		t.Fatal("ambiguous mutation")
	}
	if calls.Load() != 15 {
		t.Fatalf("handler called %d times", calls.Load())
	}
}

func TestStatServerShutdown(t *testing.T) {
	opts := testOptions(t)
	started, release := make(chan struct{}), make(chan struct{})
	opts.Stat = func(StatRequest) (StatReply, error) {
		close(started)
		<-release
		return StatReply{}, nil
	}
	s, err := Listen(opts)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := opts.StatCommand(0, StatRequest{Op: "read"}); done <- err }()
	<-started
	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	if err := <-done; err == nil || !strings.Contains(err.Error(), fmt.Sprintf("PID %d ", os.Getpid())) ||
		!strings.Contains(err.Error(), "connection closed before the full snapshot arrived. Check whether inject-run is still running") {
		t.Errorf("shutdown during read: %v", err)
	}
	select {
	case err := <-closed:
		t.Fatalf("did not wait for handler: %v", err)
	default:
	}
	close(release)
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
}

func TestStatServerRejectsWrongUser(t *testing.T) {
	opts := testOptions(t)
	opts.PeerUID++
	opts.Stat = func(StatRequest) (StatReply, error) {
		t.Error("unauthorized stat request reached handler")
		return StatReply{}, nil
	}
	listen(t, opts)
	opts.PeerUID--
	if _, err := opts.StatCommand(0, StatRequest{Op: "add", Func: "hook", Stat: "calls"}); err == nil {
		t.Fatal("server accepted another user")
	}
}

func TestStatRequestSize(t *testing.T) {
	opts := testOptions(t)
	var calls atomic.Int32
	opts.Stat = func(r StatRequest) (StatReply, error) {
		calls.Add(1)
		if r.Stat != "calls" || len(r.MoreStats) != 2 || r.MoreStats[0] != "hist(pkt_len())" || !strings.HasSuffix(r.MoreStats[1], "min(arg:value->rc)") {
			t.Error("tables changed in transit")
		}
		return StatReply{}, nil
	}
	listen(t, opts)
	// Include JSON escaping of the arrow and the trailing newline.
	req := StatRequest{Op: "add", Func: "hook", Stat: "calls", MoreStats: []string{"hist(pkt_len())", "min(arg:value->rc)"}}
	line, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	req.MoreStats[1] = strings.Repeat(" ", bufio.MaxScanTokenSize-len(line)-1) + req.MoreStats[1]
	if _, err := opts.StatCommand(0, req); err != nil {
		t.Fatal(err)
	}
	req.MoreStats[1] = " " + req.MoreStats[1]
	if _, err := opts.StatCommand(0, req); !errors.Is(err, errStatTooLarge) {
		t.Fatalf("client size check: %v", err)
	}
	// A peer can bypass the client check. The handler must never see it.
	w := rawPeer(t, opts, message{Type: typeStat, Version: Version, StatVersion: statVersion})
	if _, err := w.receive(time.Second); err != nil {
		t.Fatal(err)
	}
	if err := w.out.Encode(req); err != nil {
		t.Fatal(err)
	}
	var reply StatReply
	if err := json.NewDecoder(w.conn).Decode(&reply); err != nil || reply.Error != errStatTooLarge.Error() || calls.Load() != 1 {
		t.Fatalf("server size check: %v %+v, %d calls", err, reply, calls.Load())
	}
}

func TestStatStream(t *testing.T) {
	opts := testOptions(t)
	payload := strings.Repeat("長い行\n", 120000)
	var printed strings.Builder
	opts.StatOutput = &printed
	opts.Stat = func(req StatRequest) (StatReply, error) {
		if req.Output == nil {
			return StatReply{}, errors.New("stream not negotiated")
		}
		if n, err := req.Output.Write([]byte(payload)); err != nil || n != len(payload) {
			return StatReply{}, fmt.Errorf("sent %d: %v", n, err)
		}
		reply := StatReply{Diagnostic: "done"}
		if req.Final != nil {
			return StatReply{}, req.Final(reply)
		}
		return reply, nil
	}
	listen(t, opts)
	for _, op := range []string{"read", "del"} {
		printed.Reset()
		reply, err := opts.StatCommand(os.Getpid(), StatRequest{Op: op})
		if err != nil || printed.String() != payload || reply.Output != "" || reply.Diagnostic != "done" {
			t.Fatalf("%s: received %d bytes, reply %+v, %v", op, printed.Len(), reply, err)
		}
	}
}

func TestStatStreamOutputFailure(t *testing.T) {
	opts := testOptions(t)
	opts.StatOutput = failedStatOutput{}
	opts.Stat = func(req StatRequest) (StatReply, error) {
		if _, err := io.WriteString(req.Output, "counts\n"); err != nil {
			return StatReply{}, err
		}
		reply := StatReply{Diagnostic: "stat status=complete recursion_misses=0\n"}
		if req.Final == nil {
			return reply, nil
		}
		return StatReply{Diagnostic: "replaced\n"}, req.Final(reply)
	}
	listen(t, opts)
	for _, op := range []string{"read", "add"} {
		reply, err := opts.StatCommand(os.Getpid(), StatRequest{Op: op, Replace: op == "add"})
		want := "stat status=incomplete recursion_misses=0\n"
		if op == "add" {
			want += "replaced\n"
		}
		if !errors.Is(err, syscall.ENOSPC) || reply.Diagnostic != want {
			t.Errorf("%s: %v, diagnostic %q, want %q", op, err, reply.Diagnostic, want)
		}
	}
}

type failedStatOutput struct{}

func (failedStatOutput) Write([]byte) (int, error) { return 0, syscall.ENOSPC }

func TestStatStoppedSupervisor(t *testing.T) {
	opts := testOptions(t)
	opts.Command = "./active"
	var calls atomic.Int32
	opts.Stat = func(r StatRequest) (StatReply, error) {
		calls.Add(1)
		if r.Op == "read" {
			if r.PID != os.Getpid() {
				return StatReply{}, errors.New("wrong PID")
			}
			_, err := r.Output.Write([]byte("active\n"))
			return StatReply{}, err
		}
		return StatReply{}, nil
	}
	if ns := os.Getenv("TEST_STOPPED_STAT_NS"); ns != "" {
		opts.Namespace = ns
		listen(t, opts)
		fmt.Println("ready")
		time.Sleep(30 * time.Second)
		return
	}
	listen(t, opts)
	child := exec.Command(os.Args[0], "-test.run=^TestStatStoppedSupervisor$", "--", "./paused", "private-argument")
	child.Env = append(os.Environ(), "TEST_STOPPED_STAT_NS="+opts.Namespace)
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
	if line, err := bufio.NewReader(stdout).ReadString('\n'); err != nil || line != "ready\n" {
		t.Fatal(line, err)
	}
	if err = child.Process.Signal(syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	// The signal is sent before every thread of the child has stopped. Until
	// then it can still answer the first request.
	var status syscall.WaitStatus
	if _, err = syscall.Wait4(child.Process.Pid, &status, syscall.WUNTRACED, nil); err != nil || !status.Stopped() {
		t.Fatal(status, err)
	}
	var out strings.Builder
	opts.StatOutput = &out
	for _, op := range []string{"read", "add"} {
		start := time.Now()
		_, err := opts.StatCommand(0, StatRequest{Op: op})
		if err == nil || !strings.Contains(err.Error(), fmt.Sprint(child.Process.Pid)) || !strings.Contains(err.Error(), "./paused") || strings.Contains(err.Error(), "private-argument") || time.Since(start) > statStall+time.Second {
			t.Fatalf("%s: %v", op, err)
		}
		if op == "add" && (!strings.Contains(err.Error(), "--pid") || !strings.Contains(err.Error(), "./active")) {
			t.Fatal(err)
		}
	}
	if calls.Load() != 1 || out.String() != "active\n" {
		t.Fatal(calls.Load(), out.String())
	}
	if _, err := opts.StatCommand(os.Getpid(), StatRequest{Op: "add"}); err != nil || calls.Load() != 2 {
		t.Fatal(err)
	}
}

func TestStatVersions(t *testing.T) {
	opts := testOptions(t)
	opts.Stat = func(r StatRequest) (StatReply, error) {
		if r.Op != "links" {
			t.Error("legacy mutation reached owner")
		}
		return StatReply{Links: []uint32{4}}, nil
	}
	listen(t, opts)
	for _, op := range []string{"read", "del", "links"} {
		w := rawPeer(t, opts, message{Type: typeStat, Version: Version})
		if _, err := w.receive(time.Second); err != nil {
			t.Fatal(err)
		}
		if err := w.out.Encode(StatRequest{Op: op}); err != nil {
			t.Fatal(err)
		}
		var reply StatReply
		if err := json.NewDecoder(w.conn).Decode(&reply); err != nil {
			t.Fatal(err)
		}
		if op == "links" && len(reply.Links) != 1 || op != "links" && !strings.Contains(reply.Error, "incompatible") {
			t.Fatal(op, reply)
		}
	}
	old := testOptions(t)
	ln, err := net.Listen("unix", old.address(0))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	done := make(chan bool, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			done <- false
			return
		}
		defer func() { _ = conn.Close() }()
		w := newWire(conn.(*net.UnixConn))
		_, _ = w.receive(time.Second)
		_ = w.send(message{Type: typeStat, Version: Version}, time.Second)
		done <- !w.in.Scan()
	}()
	if _, err := old.StatCommand(0, StatRequest{Op: "del", Func: "h"}); err == nil || !strings.Contains(err.Error(), "incompatible") || !<-done {
		t.Fatal(err)
	}
}

// A request can take much longer than the stall limit, before and between
// chunks, as long as the supervisor shows that it runs.
func TestStatBusy(t *testing.T) {
	opts := testOptions(t)
	opts.Stall = 400 * time.Millisecond
	opts.Stat = func(req StatRequest) (StatReply, error) {
		for range 2 {
			time.Sleep(3 * opts.Stall)
			if _, err := req.Output.Write([]byte("row\n")); err != nil {
				return StatReply{}, err
			}
		}
		if req.Final != nil {
			err := req.Final(StatReply{})
			time.Sleep(3 * opts.Stall)
			return StatReply{}, err
		}
		return StatReply{}, req.Alive()
	}
	listen(t, opts)
	for _, op := range []string{"read", "del"} {
		t.Run(op, func(t *testing.T) {
			t.Parallel()
			var out strings.Builder
			opts := opts
			opts.StatOutput = &out
			if reply, err := opts.StatCommand(0, StatRequest{Op: op}); err != nil || reply.Diagnostic != "" || out.String() != "row\nrow\n" {
				t.Fatalf("%+v %q %v", reply, out.String(), err)
			}
		})
	}
}

// A supervisor that stops in the middle of a request sends nothing more.
func TestStatSilentSupervisor(t *testing.T) {
	opts := testOptions(t)
	opts.Stall = 300 * time.Millisecond
	ln, err := net.Listen("unix", opts.address(0))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			w := newWire(conn.(*net.UnixConn))
			_, _ = w.receive(time.Second)
			_ = w.send(message{Type: typeStat, Version: Version, StatVersion: statVersion, Stream: true}, time.Second)
			_ = w.in.Scan()
			time.Sleep(200 * time.Millisecond)
			_ = w.out.Encode(StatReply{Busy: true})
		}
	}()
	for op, want := range map[string]string{"read": "i/o timeout", "del": "no final counts received"} {
		start := time.Now()
		_, err := opts.StatCommand(0, StatRequest{Op: op})
		if took := time.Since(start); err == nil || !strings.Contains(err.Error(), want) || took < 450*time.Millisecond || took > 2*time.Second {
			t.Errorf("%s: %v after %s", op, err, took)
		}
	}
}

func TestStatClientGone(t *testing.T) {
	opts := testOptions(t)
	opts.Stall = 200 * time.Millisecond
	results := make(chan error, 1)
	entered, closed, resumed := make(chan struct{}), make(chan struct{}), make(chan struct{})
	opts.Stat = func(req StatRequest) (StatReply, error) {
		entered <- struct{}{}
		<-closed
		switch req.Func {
		case "alive":
			results <- req.Alive()
		case "final":
			results <- req.Final(StatReply{})
		case "stalled":
			if _, err := req.Output.Write(make([]byte, 4<<20)); err != nil {
				// Part of a frame is on the wire. Even if the client reads
				// again, no other frame may follow it.
				resumed <- struct{}{}
				time.Sleep(opts.Stall / 2)
				results <- req.Alive()
			} else {
				results <- nil
			}
		}
		return StatReply{}, nil
	}
	listen(t, opts)
	for _, tc := range []struct {
		name  string
		leave bool
	}{
		{"alive", true},
		{"final", true},
		{"final", false},   // reads nothing and confirms nothing
		{"stalled", false}, // reads nothing while chunks arrive
	} {
		w := rawPeer(t, opts, message{Type: typeStat, Version: Version, StatVersion: statVersion})
		if _, err := w.receive(time.Second); err != nil {
			t.Fatal(err)
		}
		if err := w.out.Encode(StatRequest{Op: "del", Func: tc.name, Stream: true}); err != nil {
			t.Fatal(err)
		}
		<-entered
		if tc.leave {
			_ = w.conn.Close()
		}
		closed <- struct{}{}
		if tc.name == "stalled" {
			<-resumed
			go func() { _, _ = io.Copy(io.Discard, w.conn) }()
		}
		select {
		case err := <-results:
			if err == nil {
				t.Errorf("%+v: no error", tc)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%+v: still waiting", tc)
		}
	}
}

// The final counts are complete once the client has them. What the
// supervisor says afterwards is only a warning.
func TestStatUnconfirmedDeletion(t *testing.T) {
	opts := testOptions(t)
	var out strings.Builder
	opts.StatOutput = &out
	opts.Stat = func(req StatRequest) (StatReply, error) {
		if _, err := req.Output.Write([]byte("rows\n")); err != nil {
			return StatReply{}, err
		}
		if req.Func == "before" {
			return StatReply{}, errors.New("reading failed")
		}
		return StatReply{}, errors.Join(req.Final(StatReply{Diagnostic: "status\n"}), errors.New("closing failed"))
	}
	listen(t, opts)
	reply, err := opts.StatCommand(0, StatRequest{Op: "del", Func: "after"})
	if err != nil || out.String() != "rows\n" || !strings.HasPrefix(reply.Diagnostic, "status\n") || !strings.Contains(reply.Diagnostic, "closing failed") {
		t.Errorf("after the snapshot: %+v %q %v", reply, out.String(), err)
	}
	out.Reset()
	if _, err = opts.StatCommand(0, StatRequest{Op: "del", Func: "before"}); err == nil || !strings.Contains(err.Error(), "reading failed") || out.Len() != 0 {
		t.Errorf("before the snapshot: %q %v", out.String(), err)
	}
}

// An add that ends counters delivers their final counts like a deletion, and
// says afterwards what became of the new counter.
func TestStatReplacement(t *testing.T) {
	opts := testOptions(t)
	var out strings.Builder
	opts.StatOutput = &out
	opts.Stat = func(req StatRequest) (StatReply, error) {
		last := StatReply{Diagnostic: "added\n"}
		if req.Final == nil || req.Func == "none" {
			return last, nil
		}
		if _, err := req.Output.Write([]byte("rows\n")); err != nil {
			return StatReply{}, err
		}
		if err := req.Final(StatReply{Diagnostic: "status\n"}); err != nil || req.Func == "ended" {
			return last, err
		}
		return StatReply{}, errors.New("not attached")
	}
	listen(t, opts)
	for _, tc := range []struct{ name, output, diagnostic, err string }{
		{"none", "", "added\n", ""},
		{"ended", "rows\n", "status\nadded\n", ""},
		{"lost", "rows\n", "status\n", `the final counts are complete, but the new counter is not confirmed, see "bpf-ninja stat": not attached`},
	} {
		out.Reset()
		reply, err := opts.StatCommand(0, StatRequest{Op: "add", Func: tc.name, Replace: true})
		if out.String() != tc.output || reply.Diagnostic != tc.diagnostic || (err == nil) != (tc.err == "") || err != nil && !strings.HasSuffix(err.Error(), tc.err) {
			t.Errorf("%s: %q %+v %v", tc.name, out.String(), reply, err)
		}
	}
	if reply, err := opts.StatCommand(0, StatRequest{Op: "add", Func: "ended"}); err != nil || reply.Diagnostic != "added\n" {
		t.Errorf("plain add got a snapshot: %+v %v", reply, err)
	}
}
