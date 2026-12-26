package follow

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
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
	if _, err := opts.StatCommand(os.Getpid()+1, StatRequest{Op: "read"}); err == nil {
		t.Fatal("wrong pid")
	}
	for _, line := range []string{
		`{"op":"read","top":-1}`, `{"op":"del","top":0,"json":true}`, `{"op":"add","top":1}`, `{"op":"read","top":null}`,
		`{"op":"read","hooks":[]}`, `{"op":"reattach","hooks":null}`, `{"op":"reattach","args":[]}`,
		`{"op":"read","bogus":1}`, `{"op":"add","op":"read"}`, `{"Op":"read"}`,
		`{"op":"add","args":null}`, `{"op":"read"}{}`, `{"op":"add","stat":"calls","more_stats":null}`,
		`{"op":"add","stat":"calls","more_stats":[],"more_stats":[]}`,
		`{"op":"add","stat":"bytes","more_stats":[{"op":"del"}]}`,
		`{"op":"add","stat":"calls","write":"x"}`, `{"op":"read","more_stats":[]}`,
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
	if err := <-done; err == nil {
		t.Fatal("read succeeded after shutdown")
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
	opts.PrintFinal = func(r StatReply) error {
		if printed.String() != payload || r.Diagnostic != "done" || r.Output != "" {
			return errors.New("acknowledging partial snapshot")
		}
		return nil
	}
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
		if err != nil || printed.String() != payload || reply.Output != "" || op == "read" && reply.Diagnostic != "done" {
			t.Fatalf("%s: received %d bytes, reply %+v, %v", op, printed.Len(), reply, err)
		}
	}
}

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
	var out strings.Builder
	opts.StatOutput = &out
	for _, op := range []string{"read", "add"} {
		start := time.Now()
		_, err := opts.StatCommand(0, StatRequest{Op: op})
		if err == nil || !strings.Contains(err.Error(), fmt.Sprint(child.Process.Pid)) || !strings.Contains(err.Error(), "./paused") || strings.Contains(err.Error(), "private-argument") || time.Since(start) > readTimeout+time.Second {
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
