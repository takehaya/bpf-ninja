package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"github.com/vishvananda/netlink"

	"github.com/takehaya/bpf-ninja/internal/testutil"
	"github.com/takehaya/bpf-ninja/pkg/inject"
)

const statTargetSource = `
#include <linux/bpf.h>
#define SEC(NAME) __attribute__((section(NAME), used))
SEC("xdp") int stat_target(struct xdp_md *ctx) { return XDP_PASS; }
char _license[] SEC("license") = "GPL";
`

func loadStatTarget(t *testing.T) (prog *ebpf.Program, id uint32) {
	t.Helper()
	coll, err := ebpf.LoadCollection(testutil.CompileBPFSource(t, statTargetSource))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(coll.Close)
	prog = coll.Programs["stat_target"]
	info, err := prog.Info()
	if err != nil {
		t.Fatal(err)
	}
	progID, _ := info.ID()
	return prog, uint32(progID)
}

// statLine has the fields of a --json line these tests compare.
type statLine struct {
	Type, State, Status string
	SkipReason          string `json:"skip_reason"`
	ProgID              uint32 `json:"prog_id"`
	Calls               struct{ Total uint64 }
	Hit, Miss           *statCount
	Rate                lookupRate `json:"hit_rate"`
	Values              []struct{ Total uint64 }
}

// runStat runs a --stat --json command on this goroutine, whose thread may be
// in a network namespace of its own. drive runs beside it: next returns the
// next line, and the run is interrupted when drive returns. runStat returns
// the last row, the status and stderr.
func runStat(t *testing.T, drive func(next func() statLine), argv ...string) (row, status statLine, stderr string) {
	t.Helper()
	// Also catch the signal here, so that it cannot end the test when the
	// run has already returned.
	caught := make(chan os.Signal, 1)
	signal.Notify(caught, syscall.SIGINT)
	defer signal.Stop(caught)

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	prevOut, prevErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = outW, w
	defer func() { os.Stdout, os.Stderr = prevOut, prevErr }()

	errText, driven := make(chan string, 1), make(chan struct{})
	go func() { b, _ := io.ReadAll(r); errText <- string(b) }()
	lines := make(chan statLine, 64)
	go func() {
		defer close(lines)
		for sc := bufio.NewScanner(outR); sc.Scan(); {
			var l statLine
			if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
				t.Errorf("stdout has %q: %v", sc.Text(), err)
			}
			lines <- l
		}
	}()
	record := func(l statLine) {
		if l.Type == "status" {
			status = l
		} else {
			row = l
		}
	}
	go func() {
		defer close(driven)
		drive(func() statLine {
			select {
			case l := <-lines:
				record(l)
				return l
			case <-time.After(20 * time.Second):
				t.Error("no line within 20 seconds")
				return statLine{}
			}
		})
		_ = syscall.Kill(os.Getpid(), syscall.SIGINT)
		for l := range lines {
			record(l)
		}
	}()
	err = newRootCommand().Run(t.Context(), append([]string{"bpf-ninja", "--json"}, argv...))
	_, _ = outW.Close(), w.Close()
	stderr = <-errText
	<-driven
	if err != nil {
		t.Fatalf("%v: %v\n%s", argv, err, stderr)
	}
	return row, status, stderr
}

// TestBpfStatReloadCLI loads the target's program again while its first
// generation is counted. A function that is not a hook is not followed: the
// row stays as it was and the run is complete.
func TestBpfStatReloadCLI(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	gen1, id1 := loadStatTarget(t)
	row, status, stderr := runStat(t, func(next func() statLine) {
		next()
		sendPolicies(t, gen1, 1, 2, 3, 4, 5)
		for next().Calls.Total != 5 && !t.Failed() {
		}
		gen2, _ := loadStatTarget(t)
		sendPolicies(t, gen2, 1, 2, 3)
		next()
		next()
	}, "--stat", "(calls, bytes)", "-p", fmt.Sprint(id1))
	if row.ProgID != id1 || row.State != statNoFollow || row.Calls.Total != 5 || len(row.Values) != 1 || row.Values[0].Total != 5*64 {
		t.Errorf("last row %+v, want 5 calls of 64 bytes at prog %d, %s", row, id1, statNoFollow)
	}
	if status.Status != "complete" || !strings.Contains(stderr, "func stat_target: not following reloads; if the program is replaced, counting stops") {
		t.Errorf("status %q, stderr:\n%s", status.Status, stderr)
	}
}

// TestBpfStatInterfaceReplacedCLI gives the counted interface another program.
func TestBpfStatInterfaceReplacedCLI(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	devBoundNetNS(t)
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	gen1, id1 := loadStatTarget(t)
	gen2, _ := loadStatTarget(t)
	l, err := link.AttachXDP(link.XDPOptions{Program: gen1, Interface: lo.Attrs().Index, Flags: link.XDPGenericMode})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	row, status, stderr := runStat(t, func(next func() statLine) {
		if state := next().State; state != statNoFollow {
			t.Errorf("state %q before the replacement, want %s", state, statNoFollow)
		}
		sendPolicies(t, gen1, 1, 2, 3, 4)
		for next().Calls.Total != 4 && !t.Failed() {
		}
		if err := l.Update(gen2); err != nil {
			t.Error(err)
			return
		}
		sendPolicies(t, gen2, 1, 2, 3)
		next()
		next()
	}, "--stat", "calls", "-i", "lo")
	if row.ProgID != id1 || row.State != statReplaced || row.Calls.Total != 4 {
		t.Errorf("last row %+v, want 4 calls at prog %d, %s", row, id1, statReplaced)
	}
	if status.Status != "incomplete" {
		t.Errorf("status %q, want incomplete; stderr:\n%s", status.Status, stderr)
	}
}

// Exercise both sides of a real injected lookup, including the JSON
// point rows that remain available with --sum-progs.
func TestBpfStatLookupCLI(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	prog, id, _ := loadLookupGeneration(t, 1, "ninja", inject.LookupAny)
	row, status, stderr := runStat(t, func(next func() statLine) {
		a, b, p := next(), next(), next()
		if a.Type != "stat" || b.Type != "stat" || p.Type != "lookup" || p.Rate.Total != nil {
			t.Errorf("first reading: %+v %+v %+v", a, b, p)
			return
		}
		sendPolicies(t, prog, 1, 2, 3, 4, 5)
	}, "--lookup-stats", "pols", "--sum-progs", "--no-follow", "-p", fmt.Sprint(id))
	if row.Type != "lookup" || row.ProgID != id || row.Hit == nil || row.Miss == nil || row.Hit.Total.String() != "3" || row.Miss.Total.String() != "2" || row.Rate.Total == nil || *row.Rate.Total != 0.6 || status.Status != "complete" {
		t.Errorf("last reading: %+v %+v, %s", row, status, stderr)
	}
}

// A member needed only for a sum must be resolved again after a reload.
// The second program still has rec_pols, but its value has no port.
func TestBpfStatArgFollowerCLI(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	first, id, _ := loadFollowGeneration(t, 1)
	var later uint32
	row, status, stderr := runStat(t, func(next func() statLine) {
		next()
		sendPolicies(t, first, 1, 2, 3, 4)
		_, later, _ = loadFollowGeneration(t, 2)
		for range 15 {
			l := next()
			if t.Failed() {
				return
			}
			if l.ProgID == later {
				return
			}
			if l.ProgID != id || l.Calls.Total != 3 || len(l.Values) != 1 || l.Values[0].Total != 3006 {
				t.Errorf("first generation: %+v", l)
				return
			}
		}
		t.Error("no row for the second program")
	}, "--stat", "sum(arg:value->port)", "--func", "rec_pols", "-p", fmt.Sprint(id))
	if row.ProgID != later || row.State != statSkipped || !strings.Contains(row.SkipReason, "filter_unresolved") || !strings.Contains(row.SkipReason, "port") || status.Status != "incomplete" {
		t.Errorf("last row %+v, status %+v\n%s", row, status, stderr)
	}
}
