//go:build linux && amd64

package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/takehaya/bpf-ninja/internal/follow"
	"github.com/takehaya/bpf-ninja/pkg/inject"
	"github.com/takehaya/bpf-ninja/pkg/syscallhook"
	"github.com/urfave/cli/v3"
)

func TestInjectStatFlags(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want int
	}{
		{nil, 0}, {[]string{"--func", "hook"}, -1}, {[]string{"--stat", "calls"}, -1},
		{[]string{"--stat", "calls", "--func", "x", "--func", "y", "--func", "x"}, 2},
		{[]string{"--stat", "(bytes, sum(arg:site))", "--func", "x", "--filter", "eth/ipv4", "--arg-filter", "site!=1"}, 1},
		{[]string{"--stat", "calls", "--stat", "bytes", "--func", "hook"}, -1},
		{[]string{"--stat", "calls", "--func", "x", "--arg-filter", "@set"}, -1},
		{[]string{"--stat", "calls", "--func", "x", "--filter", "eth["}, -1},
	} {
		root := newRootCommand()
		got := -1
		root.Command("inject-run").Action = func(_ context.Context, cmd *cli.Command) error {
			o, err := initialCounters(cmd)
			if err == nil {
				got = 0
				if o != nil {
					got = len(o.counters)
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

func TestInjectStatSkipped(t *testing.T) {
	c, err := newCounter("hook", "calls", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	o := &counterOwner{counters: []*ownedCounter{c}}
	o.refused(syscallhook.Refusal{Outcome: "original_loaded", Reason: "rewrite failed"})
	o.refused(syscallhook.Refusal{Outcome: "load_refused"})
	o.onInject(nil)(syscallhook.Injection{Hooks: []inject.LookupHook{{Name: "hook"}}})
	out, err := o.request(follow.StatRequest{Op: "read", JSON: true})
	if err != nil || strings.Count(out.Output, `"state":"skipped"`) != 2 || strings.Contains(out.Output, `"calls"`) || !strings.Contains(out.Output, "rewrite failed") || !strings.Contains(out.Output, `"status":"incomplete"`) {
		t.Fatalf("%v: %s", err, out.Output)
	}
}

func TestInjectStatHoldBound(t *testing.T) {
	c, err := newCounter("hook", "calls", nil, "")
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
