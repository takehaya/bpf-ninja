package follow

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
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
	for _, line := range []string{`{"op":"read","bogus":1}`, `{"op":"add","op":"read"}`, `{"Op":"read"}`, `{"op":"read","args":null}`, `{"op":"read"}{}`, strings.Repeat(" ", 65536) + `{"op":"read"}`} {
		w := rawPeer(t, opts, message{Type: typeStat, Version: Version})
		if _, err := w.receive(time.Second); err != nil {
			t.Fatal(err)
		}
		_, _ = fmt.Fprintln(w.conn, line)
		if _, err := w.receive(time.Second); err == nil {
			t.Fatal("accepted malformed request")
		}
	}
	listen(t, opts)
	if _, err := opts.StatCommand(0, StatRequest{Op: "read"}); err == nil {
		t.Fatal("ambiguous request")
	}
	if calls.Load() != 13 {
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
