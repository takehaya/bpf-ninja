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
	c, err := newCounter("rec_pols", "bytes", []string{"value->pol_rc>=2"}, "")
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
			got, err := (follow.Options{}).StatCommand(os.Getpid(), follow.StatRequest{Op: "read", JSON: true})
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
	c, err := newCounter("rec_pols", "calls", nil, "")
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
	got, err := o.request(follow.StatRequest{Op: "read", JSON: true})
	if err != nil || strings.Count(got.Output, `"calls":{"total":3}`) != 3 {
		t.Fatalf("%v %s", err, got.Output)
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
		if err := cmd.Run(context.Background(), []string{"bpf-ninja", "stat", "--json"}); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), `"calls":{"total":1}`) || !strings.Contains(out.String(), `"status":"complete"`) {
			t.Fatalf("stat: %s", out.String())
		}
		return
	}
	t.Setenv("BPF_NINJA_STAT_CHILD", filepath.Join(t.TempDir(), "result"))
	t.Setenv("BPF_NINJA_INJECT_CONFIG", `[{"program":"ready","map":"sessions","hook":"lookup_hook"}]`)
	if err := newRootCommand().Run(context.Background(), []string{"bpf-ninja", "inject-run", "--stat", "(calls, bytes)", "--func", "lookup_hook", "--", os.Args[0], "-test.run=^TestBpfInjectStatLoader$"}); err != nil {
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
		c, err := newCounter("rec_pols", "calls", nil, "")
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
