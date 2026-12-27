package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/program"
	"github.com/takehaya/bpf-ninja/internal/record"
)

// fakeStatProbe counts nothing by itself: a test sets the samples. It gives a
// later program the next slot, also when the attach then fails.
type fakeStatProbe struct {
	*fakeFollowProbe
	next    int
	limit   int
	refuse  map[string]error // by function name
	samples map[int]program.StatSample
	readErr error
	calls   []string // Quiesce, ReadStat and Close in order
}

func (p *fakeStatProbe) AttachStatFollower(site int, t attach.Target, tf filter.TargetFilters, rec *record.Layout) (int, []attach.TargetDiagnostic, error) {
	if p.next >= p.limit {
		return 0, nil, program.ErrStatSlotsUsed
	}
	slot := p.next
	p.next++
	if err := p.refuse[t.FuncName]; err != nil {
		return slot, nil, err
	}
	notes, err := p.AttachFollower(slot, t, tf, nil)
	return slot, notes, err
}

func (p *fakeStatProbe) ReadStat(slot int) ([]program.StatSample, error) {
	p.calls = append(p.calls, "read")
	if p.readErr != nil {
		return nil, p.readErr
	}
	s, ok := p.samples[slot]
	if !ok {
		s = program.StatSample{Calls: []uint64{0}}
	}
	return []program.StatSample{s}, nil
}
func (p *fakeStatProbe) Quiesce() error { p.calls = append(p.calls, "quiesce"); return nil }
func (p *fakeStatProbe) Close() error   { p.calls = append(p.calls, "close"); return nil }

func newFakeStatProbe(initial uint32, slots int) *fakeStatProbe {
	return &fakeStatProbe{fakeFollowProbe: &fakeFollowProbe{observed: map[uint32]int{initial: 1}}, next: slots, limit: slots + 1024,
		samples: map[int]program.StatSample{}}
}

// clock is a time source that moves a second at each reading.
func clock() func() time.Time {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	return func() time.Time { now = now.Add(time.Second); return now }
}

// rowText lists the rows as "point:prog/func@slot state".
func rowText(s *statRows) []string {
	var out []string
	for _, r := range s.rows {
		text := fmt.Sprintf("%d:%d/%s@%d %s", r.point, r.progID, r.funcName, r.slot, r.state)
		if r.pending {
			text += " pending"
		}
		out = append(out, text)
	}
	return out
}

func TestStatCounterWraps(t *testing.T) {
	var c statCounter
	c.update([]uint64{math.MaxUint64, 5})
	if want := "18446744073709551620"; c.total.String() != want {
		t.Fatalf("total %s, want %s", &c.total, want)
	}
	// CPU 0 counts on past 2^64, CPU 1 by one.
	c.update([]uint64{1, 6})
	if c.delta.String() != "3" || c.total.String() != "18446744073709551623" {
		t.Fatalf("after the wrap: delta %s, total %s", &c.delta, &c.total)
	}
	c.update([]uint64{1, 6})
	if c.delta.Sign() != 0 {
		t.Fatalf("no change: delta %s", &c.delta)
	}
}

// Every pair of a program and a function has a row, also the pairs the
// resolver skipped and those the attach refused.
func TestStatInitialRows(t *testing.T) {
	var stderr bytes.Buffer
	s := &statRows{stderr: &stderr}
	resolved := []attach.TargetDiagnostic{
		{ProgID: 41, FuncName: "inlined_fn", Reason: attach.FuncAbsent, Skipped: true},
		{ProgID: 42, FuncName: "xdp_main", Reason: attach.TargetStaticCtxUnchecked},
	}
	targets := []attach.Target{
		{ProgID: 42, FuncName: "xdp_main"}, {ProgID: 43, FuncName: "xdp_main"},
		{ProgID: 43, FuncName: "ninja_sessions", Generated: true}, {ProgID: 44, FuncName: "busy_fn"},
	}
	refused := []attach.TargetDiagnostic{{ProgID: 44, FuncName: "busy_fn", Reason: attach.TargetTailCallGuardRefused, Detail: "already attached", Skipped: true}}
	s.addInitial(resolved, targets, refused, []int{0, 1, 2}, true)
	want := []string{
		"1:41/inlined_fn@0 skipped", "2:42/xdp_main@0 nofollow", "3:43/xdp_main@1 nofollow",
		"4:43/ninja_sessions@2 follow", "5:44/busy_fn@3 skipped",
	}
	if got := rowText(s); !slices.Equal(got, want) {
		t.Fatalf("rows %q, want %q", got, want)
	}
	if s.rows[0].skipReason != resolved[0].String() || s.rows[4].skipReason != refused[0].String() {
		t.Errorf("reasons %q and %q", s.rows[0].skipReason, s.rows[4].skipReason)
	}
	s.printStartNotices()
	wantNotices := `stat: point 2: prog 42 func xdp_main: not following reloads; if the program is replaced, counting stops
stat: point 3: prog 43 func xdp_main: not following reloads; if the program is replaced, counting stops
stat: point 4: prog 43 func ninja_sessions is a hook: CALLS counts calls, and one packet can call a hook several times
`
	if stderr.String() != wantNotices {
		t.Errorf("notices:\n%swant\n%s", &stderr, wantNotices)
	}

	noFollow := &statRows{stderr: io.Discard}
	noFollow.addInitial(nil, targets[2:3], nil, []int{0}, false)
	if got := rowText(noFollow); !slices.Equal(got, []string{"1:43/ninja_sessions@0 nofollow"}) {
		t.Errorf("with --no-follow: %q", got)
	}
}

// statFollow is a run that follows hook_a and hook_b of program 5, both
// attached.
func newStatFollow(progs map[uint32]*followProgram) (*fakeStatProbe, *fakeFollowSource, *statRows, *followManager, *bytes.Buffer) {
	var stderr bytes.Buffer
	probe := newFakeStatProbe(5, 2)
	src := &fakeFollowSource{now: 10 * time.Second, maxID: 5, progs: progs, openErr: map[uint32]error{}}
	targets := []attach.Target{followTarget(5, "hook_a"), followTarget(5, "hook_b")}
	rows := &statRows{stderr: &stderr}
	rows.addInitial(nil, targets, nil, []int{0, 1}, true)
	m := newFollowManager(statProbeFollower{probe, rows}, src, targets, []int{0, 1}, followConfig{
		stderr: &stderr, logf: func(string, ...any) {},
		filters: func(attach.Target) (filter.TargetFilters, error) { return filter.TargetFilters{}, nil },
		onGap:   rows.followGap, onObserved: rows.programObserved,
	})
	return probe, src, rows, m, &stderr
}

func laterProgram(id uint32) *followProgram {
	return &followProgram{loadedAt: 9 * time.Second, targets: []attach.Target{followTarget(id, "hook_a"), followTarget(id, "hook_b")}}
}

func TestStatFollowRows(t *testing.T) {
	initial := []string{"1:5/hook_a@0 follow", "2:5/hook_b@1 follow"}

	t.Run("attached late", func(t *testing.T) {
		_, src, rows, m, stderr := newStatFollow(map[uint32]*followProgram{6: laterProgram(6)})
		src.maxID = 6
		m.poll()
		if got := rowText(rows); !slices.Equal(got, append(slices.Clone(initial), "3:6/hook_a@2 follow", "4:6/hook_b@3 follow")) {
			t.Fatalf("rows %q", got)
		}
		m.settle(6, false)
		if r := rows.rows[2]; r.gaps != 1 || r.gapMs != 1000 || r.state != statFollow {
			t.Errorf("a late attach: row %+v", r)
		}
		if n := strings.Count(stderr.String(), "now also counting prog 6; rows of earlier programs stay and may stop increasing"); n != 2 {
			t.Errorf("%d notices of prog 6, want one per function:\n%s", n, stderr)
		}
		if st := rows.finalStatus(&m.stats, nil); st.complete {
			t.Error("complete after a gap")
		}
	})

	// The second function is watched by someone else: the first is detached
	// again. Neither has counts, and their slots are not used again.
	t.Run("rolled back", func(t *testing.T) {
		probe, src, rows, m, stderr := newStatFollow(map[uint32]*followProgram{6: laterProgram(6), 7: laterProgram(7)})
		probe.refuse = map[string]error{"hook_b": program.ErrObservedByOther}
		src.maxID = 6
		m.poll()
		if got := rowText(rows); !slices.Equal(got, append(slices.Clone(initial), "3:6/hook_a@2 skipped", "4:6/hook_b@0 skipped")) {
			t.Fatalf("rows %q", got)
		}
		if !strings.HasPrefix(rows.rows[2].skipReason, "observed_by_other: ") || strings.Contains(stderr.String(), "now also counting") {
			t.Errorf("reason %q, stderr:\n%s", rows.rows[2].skipReason, stderr)
		}
		rd := &statReader{probe: probe, rows: rows, now: clock()}
		probe.samples[2] = program.StatSample{Calls: []uint64{7}}
		r, err := rd.read()
		if err != nil {
			t.Fatal(err)
		}
		if row := r.rows[2]; row.calls != nil || row.misses != nil || row.followGaps.Total.String() != "1" {
			t.Errorf("the rolled back row shows counts: %+v", row)
		}
		probe.refuse = nil
		src.maxID = 7
		m.poll()
		if got := rowText(rows)[4:]; !slices.Equal(got, []string{"5:7/hook_a@4 follow", "6:7/hook_b@5 follow"}) {
			t.Errorf("rows of the next program %q", got)
		}
	})

	// Rows of a program show up together, once all its functions are done.
	t.Run("shown together", func(t *testing.T) {
		probe, src, rows, m, _ := newStatFollow(map[uint32]*followProgram{6: laterProgram(6)})
		rd := &statReader{probe: probe, rows: rows, now: clock()}
		var during []int
		m.cfg.filters = func(at attach.Target) (filter.TargetFilters, error) {
			r, err := rd.read()
			if err != nil {
				t.Fatal(err)
			}
			during = append(during, len(r.rows))
			if at.FuncName == "hook_a" {
				return filter.TargetFilters{}, errors.New("no member port")
			}
			return filter.TargetFilters{}, nil
		}
		src.maxID = 6
		m.poll()
		if r, err := rd.read(); err != nil || !slices.Equal(during, []int{2, 2}) || len(r.rows) != 4 {
			t.Errorf("%v rows while attaching, then %d (%v); want 2, 2, then 4", during, len(r.rows), err)
		}
		if got := rowText(rows)[2:]; !slices.Equal(got, []string{"3:6/hook_a@0 skipped", "4:6/hook_b@2 follow"}) {
			t.Errorf("rows %q", got)
		}
	})

	// A program that the poller has not reached at the stop is in the last
	// reading too.
	t.Run("found at the stop", func(t *testing.T) {
		probe, src, rows, m, _ := newStatFollow(map[uint32]*followProgram{6: laterProgram(6)})
		src.maxID = 6
		close(m.done) // the poll goroutine never ran
		m.stop()
		r, err := (&statReader{probe: probe, rows: rows, now: clock()}).read()
		if err != nil {
			t.Fatal(err)
		}
		if got := rowText(rows)[2:]; len(r.rows) != 4 || !slices.Equal(got, []string{"3:6/hook_a@0 skipped", "4:6/hook_b@0 skipped"}) {
			t.Errorf("%d rows shown, want 4; later rows %q", len(r.rows), got)
		}
	})

	t.Run("over the limit", func(t *testing.T) {
		probe, src, rows, m, _ := newStatFollow(map[uint32]*followProgram{6: laterProgram(6)})
		probe.limit = 3
		src.maxID = 6
		m.poll()
		if got := rowText(rows); !slices.Equal(got, append(slices.Clone(initial), "3:6/hook_a@2 follow")) || rows.overLimit != 1 {
			t.Errorf("rows %q and %d over the limit", got, rows.overLimit)
		}
		if st := rows.finalStatus(nil, nil); st.complete || st.overLimit != 1 {
			t.Errorf("status %+v", st)
		}
	})

	// A program that cannot be read has no function to give the gap to.
	t.Run("unknown", func(t *testing.T) {
		_, src, rows, m, stderr := newStatFollow(nil)
		src.maxID, src.openErr[6] = 6, syscall.ENOMEM
		m.poll()
		src.openErr[6] = os.ErrNotExist
		m.poll()
		if got := rowText(rows); !slices.Equal(got, initial) || rows.rows[0].gaps != 0 {
			t.Errorf("rows %q", got)
		}
		if n := strings.Count(stderr.String(), "stat: the follow gap of prog 6 belongs to no row; it is only in the status\n"); n != 1 {
			t.Errorf("%d notices, want 1:\n%s", n, stderr)
		}
		if st := rows.finalStatus(&m.stats, nil); st.complete || m.stats.gaps.Load() != 1 {
			t.Errorf("status %s with %s", st, &m.stats)
		}
	})
}

// newStatOutputTest is a run with a plain function, a hook and a refused
// function.
func newStatOutputTest(json bool) (*statReader, *statOutput, *fakeStatProbe, *bytes.Buffer, *bytes.Buffer) {
	var stdout, stderr bytes.Buffer
	columns := []statColumn{{name: "bytes", expr: statPktLen}}
	rows := &statRows{columns: columns, stderr: &stderr}
	rows.addInitial(nil, []attach.Target{{ProgID: 42, FuncName: "xdp_main"}, followTarget(42, "ninja_sessions"), {ProgID: 43, FuncName: "f"}},
		[]attach.TargetDiagnostic{{ProgID: 43, FuncName: "f", Reason: "observer_load_failed", Detail: "a <b>", Skipped: true}}, []int{0, 1}, true)
	probe := newFakeStatProbe(42, 3)
	sample := func(calls, size uint64, noPacket []uint64) program.StatSample {
		return program.StatSample{Calls: []uint64{calls, 1}, Columns: [][]uint64{{calls * size, size}}, NoPacket: noPacket}
	}
	probe.samples[0], probe.samples[1] = sample(9, 100, nil), sample(3, 60, []uint64{0, 2})
	rd := &statReader{probe: probe, rows: rows, now: clock()}
	return rd, &statOutput{stdout: &stdout, stderr: &stderr, json: json, mode: "entry", columns: columns, following: true}, probe, &stdout, &stderr
}

func printTwoReadings(t *testing.T, rd *statReader, out *statOutput, probe *fakeStatProbe) {
	t.Helper()
	for range 2 {
		r, err := rd.read()
		if err != nil {
			t.Fatal(err)
		}
		if err := out.reading(r); err != nil {
			t.Fatal(err)
		}
		probe.samples[0] = program.StatSample{Calls: []uint64{19, 1}, Columns: [][]uint64{{1900, 100}}, RecursionMisses: 4}
	}
	stats := &followStats{}
	stats.attached.Add(2)
	stats.held.Add(2)
	if err := out.status(rd.rows.finalStatus(stats, nil)); err != nil {
		t.Fatal(err)
	}
}

func TestStatTable(t *testing.T) {
	rd, out, probe, stdout, stderr := newStatOutputTest(false)
	printTwoReadings(t, rd, out, probe)
	want := `POINT  PROG  FUNC            STATE     CALLS  DELTA  bytes  DELTA  RMISS  DELTA  GAPS  DELTA  GAP_MS  NOPKT  DELTA
1      42    xdp_main        nofollow     10      -   1000      -      0      -     -      -       -      -      -
2      42    ninja_sessions  follow        4      -    240      -      0      -     0      -       0      2      -
3      43    f               skipped       -      -      -      -      -      -     -      -       -      -      -

POINT  PROG  FUNC            STATE     CALLS  DELTA  bytes  DELTA  RMISS  DELTA  GAPS  DELTA  GAP_MS  NOPKT  DELTA
1      42    xdp_main        nofollow     20     10   2000   1000      4      4     -      -       -      -      -
2      42    ninja_sessions  follow        4      0    240      0      0      0     0      0       0      2      0
3      43    f               skipped       -      -      -      -      -      -     -      -       -      -      -
`
	if stdout.String() != want {
		t.Errorf("table:\n%swant\n%s", stdout, want)
	}
	if want := "stat status=incomplete recursion_misses=4 follow_attached=2 follow_held=2 follow_gaps=0 follow_gap_ms=0\n"; stderr.String() != want {
		t.Errorf("status %q, want %q", stderr, want)
	}
}

// TestStatJSON pins the documented lines: field names, their order, and which
// fields the first reading and a skipped row leave out.
func TestStatJSON(t *testing.T) {
	rd, out, probe, stdout, stderr := newStatOutputTest(true)
	printTwoReadings(t, rd, out, probe)
	want := `{"type":"stat","stat":1,"time":"2026-12-25T10:00:01Z","point":1,"slot":0,"prog_id":42,"func":"xdp_main","mode":"entry","state":"nofollow","calls":{"total":10},"values":[{"name":"bytes","form":"sum","expr":"pkt_len()","total":1000,"missing":{"total":0}}],"recursion_misses":{"total":0}}
{"type":"stat","stat":1,"time":"2026-12-25T10:00:01Z","point":2,"slot":1,"prog_id":42,"func":"ninja_sessions","mode":"entry","state":"follow","calls":{"total":4},"values":[{"name":"bytes","form":"sum","expr":"pkt_len()","total":240,"missing":{"total":0}}],"no_packet":{"total":2},"recursion_misses":{"total":0},"follow_gaps":{"total":0},"follow_gap_ms":{"total":0}}
{"type":"stat","stat":1,"time":"2026-12-25T10:00:01Z","point":3,"prog_id":43,"func":"f","mode":"entry","state":"skipped","skip_reason":"program (id=43) function \"f\": observer_load_failed: a <b>"}
{"type":"stat","stat":1,"time":"2026-12-25T10:00:02Z","interval_ms":1000,"point":1,"slot":0,"prog_id":42,"func":"xdp_main","mode":"entry","state":"nofollow","calls":{"total":20,"delta":10},"values":[{"name":"bytes","form":"sum","expr":"pkt_len()","total":2000,"delta":1000,"missing":{"total":0,"delta":0}}],"recursion_misses":{"total":4,"delta":4}}
{"type":"stat","stat":1,"time":"2026-12-25T10:00:02Z","interval_ms":1000,"point":2,"slot":1,"prog_id":42,"func":"ninja_sessions","mode":"entry","state":"follow","calls":{"total":4,"delta":0},"values":[{"name":"bytes","form":"sum","expr":"pkt_len()","total":240,"delta":0,"missing":{"total":0,"delta":0}}],"no_packet":{"total":2,"delta":0},"recursion_misses":{"total":0,"delta":0},"follow_gaps":{"total":0,"delta":0},"follow_gap_ms":{"total":0,"delta":0}}
{"type":"stat","stat":1,"time":"2026-12-25T10:00:02Z","interval_ms":1000,"point":3,"prog_id":43,"func":"f","mode":"entry","state":"skipped","skip_reason":"program (id=43) function \"f\": observer_load_failed: a <b>"}
{"type":"status","status":"incomplete","recursion_misses":4,"follow_attached":2,"follow_held":2,"follow_gaps":0,"follow_gap_ms":0}
`
	if stdout.String() != want {
		t.Errorf("lines:\n%swant\n%s", stdout, want)
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr %q, want nothing", stderr)
	}
}

// Without --stat's packet columns a row still has an empty list of values.
func TestStatJSONWithoutColumns(t *testing.T) {
	out := &statOutput{mode: "exit"}
	zero := &statCount{}
	line := out.jsonRow(&statReading{}, statRowReading{point: 1, state: statNoFollow, calls: zero, misses: zero})
	if line.Values == nil || len(*line.Values) != 0 {
		t.Errorf("values %v, want an empty list", line.Values)
	}
}

func TestStatFinalStatus(t *testing.T) {
	gap := &followStats{}
	gap.gaps.Add(1)
	for _, tc := range []struct {
		name    string
		change  func(s *statRows)
		follow  *followStats
		readErr error
		want    string
	}{
		{"plain", func(*statRows) {}, nil, nil, "complete"},
		{"followed", func(*statRows) {}, &followStats{}, nil, "complete"},
		{"recursion misses", func(s *statRows) { s.rows[0].misses.update([]uint64{1}) }, nil, nil, "incomplete"},
		{"gap", func(*statRows) {}, gap, nil, "incomplete"},
		{"replaced", func(s *statRows) { s.rows[0].replaced = true }, nil, nil, "incomplete"},
		{"over the limit", func(s *statRows) { s.overLimit = 1 }, nil, nil, "incomplete"},
		{"last reading failed", func(*statRows) {}, nil, errors.New("no"), "incomplete"},
	} {
		s := &statRows{stderr: io.Discard}
		s.addInitial(nil, []attach.Target{{ProgID: 1, FuncName: "f"}}, nil, []int{0}, true)
		tc.change(s)
		if got := s.finalStatus(tc.follow, tc.readErr).String(); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
}

// A nofollow row is replaced immediately. A new program may still be
// waiting for the follower to attach its hook.
func TestStatReplaced(t *testing.T) {
	rows := &statRows{stderr: io.Discard}
	rows.addInitial(nil, []attach.Target{{ProgID: 1, FuncName: "f"}, followTarget(1, "hook_a")}, nil, []int{0, 1}, true)
	var now uint32
	rd := &statReader{probe: newFakeStatProbe(1, 2), rows: rows, now: clock(), replacement: func() uint32 { return now }}
	states := func() (out []string) {
		rd.checkReplacement(false)
		r, err := rd.read()
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range r.rows {
			out = append(out, row.state)
		}
		return out
	}
	if got := states(); !slices.Equal(got, []string{statNoFollow, statFollow}) {
		t.Errorf("before: %q", got)
	}
	now = 2
	if got := states(); !slices.Equal(got, []string{statReplaced, statFollow}) {
		t.Errorf("after: %q", got)
	}
	now = 0
	if got := states(); !slices.Equal(got, []string{statReplaced, statFollow}) {
		t.Errorf("the calls of the time between are missing, but the state went back: %q", got)
	}
}

func TestRunStatLoop(t *testing.T) {
	stopped := make(chan os.Signal, 1)
	stopped <- syscall.SIGINT

	t.Run("reads after the detach", func(t *testing.T) {
		rd, out, probe, stdout, _ := newStatOutputTest(true)
		if err := runStatLoop(rd, out, nil, 0, stopped); err != nil {
			t.Fatal(err)
		}
		if want := []string{"quiesce", "read", "read", "close"}; !slices.Equal(probe.calls, want) {
			t.Errorf("probe calls %q, want %q", probe.calls, want)
		}
		if n := strings.Count(stdout.String(), "\n"); n != 4 || !strings.HasSuffix(stdout.String(), `{"type":"status","status":"complete","recursion_misses":0}`+"\n") {
			t.Errorf("output:\n%s", stdout)
		}
	})

	t.Run("last reading fails", func(t *testing.T) {
		rd, out, probe, stdout, _ := newStatOutputTest(true)
		stopped <- syscall.SIGINT
		probe.readErr = errors.New("lookup failed")
		err := runStatLoop(rd, out, nil, 0, stopped)
		if err == nil || !strings.Contains(err.Error(), "reading the final counts: point 1: prog 42 func xdp_main: lookup failed") {
			t.Errorf("error %v", err)
		}
		if want := `{"type":"status","status":"incomplete","recursion_misses":0}` + "\n"; stdout.String() != want {
			t.Errorf("output %q, want %q", stdout, want)
		}
		if probe.calls[len(probe.calls)-1] != "close" {
			t.Errorf("probe calls %q, want a close at the end", probe.calls)
		}
	})

	t.Run("a reading fails", func(t *testing.T) {
		rd, out, probe, stdout, stderr := newStatOutputTest(true)
		probe.readErr = errors.New("lookup failed")
		stop := make(chan os.Signal)
		reads := 0
		rd.replacement = func() uint32 {
			if reads++; reads == 2 {
				probe.readErr = nil
				go func() { stop <- syscall.SIGINT }()
			}
			return 0
		}
		if err := runStatLoop(rd, out, nil, time.Millisecond, stop); err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(stderr.String(), "warning: stat: this reading is left out: point 1: prog 42 func xdp_main: lookup failed\n"); n != 1 {
			t.Errorf("%d warnings, want 1:\n%s", n, stderr)
		}
		first, _, _ := strings.Cut(stdout.String(), "\n")
		if !strings.Contains(first, `"calls":{"total":10}`) || strings.Contains(first, "interval_ms") {
			t.Errorf("the first good reading is not the first one shown:\n%s", first)
		}
	})
}

func TestStatArgResolution(t *testing.T) {
	targets := []attach.Target{
		{ProgID: 4, FuncName: "first", Params: []attach.FuncParamInfo{{Name: "id", Size: 4, Index: 1, Signed: true}}},
		{ProgID: 8, FuncName: "second", Params: []attach.FuncParamInfo{{Name: "id", Size: 2, Index: 2}}},
	}
	resolve := func(expr string) (*argFilters, error) {
		cols, err := parseStatColumns(expr)
		if err != nil {
			t.Fatal(err)
		}
		return resolveArgFilters(newRootCommand(), targets, nil, &statRequest{columns: cols})
	}
	af, err := resolve("(bytes,sum(arg:id))")
	if err != nil {
		t.Fatal(err)
	}
	for i, tf := range af.perTarget {
		if got := tf.StatArgs[1].Param; got != targets[i].Params[0] {
			t.Errorf("target %d: %+v", i, got)
		}
	}
	if _, err := resolve("sum(be32(arg:id))"); err == nil || !strings.Contains(err.Error(), "second (id=8)") || !strings.Contains(err.Error(), "be32 needs 4 bytes") {
		t.Error(err)
	}
	targets[1].Params = nil
	if _, err := resolve("sum(arg:id)"); err == nil || !strings.Contains(err.Error(), "second (id=8)") || !strings.Contains(err.Error(), `"id" not found`) {
		t.Error(err)
	}
	if _, err := af.resolve(targets[1]); err == nil {
		t.Error("accepted follower without id")
	}
	targets = targets[:1]
	targets[0].Params[0].Bool = true
	if _, err := resolve("sum(arg:id)"); err == nil || !strings.Contains(err.Error(), "boolean") {
		t.Error(err)
	}
	targets[0].Params[0].Bool = false
	targets[0].Params[0].Size = 8
	_, stderr, err := captureStdio(t, func() error { _, err := resolve("sum(be64(arg:id))"); return err })
	if err != nil || !strings.Contains(stderr, "overflow") {
		t.Errorf("%v, stderr %q", err, stderr)
	}
}

func TestStatArgReadings(t *testing.T) {
	cols, err := parseStatColumns("v=sum(arg:value->small)")
	if err != nil {
		t.Fatal(err)
	}
	rows := &statRows{columns: cols, stderr: io.Discard}
	rows.addInitial(nil, []attach.Target{{ProgID: 1, FuncName: "f"}, {ProgID: 2, FuncName: "f"}}, nil, []int{0, 1}, false)
	probe := newFakeStatProbe(1, 2)
	rd := &statReader{rows: rows, probe: probe, now: clock()}
	sample := func(a, b, n uint64) program.StatSample {
		return program.StatSample{Calls: []uint64{n + 2, 1}, Columns: [][]uint64{{a, b}}, Missing: [][]uint64{{n, 0}}, Signed: []bool{true}}
	}
	probe.samples[0] = sample(^uint64(6), 3, 1)
	probe.samples[1] = sample(1, ^uint64(2), 0)
	r, err := rd.read()
	if err != nil {
		t.Fatal(err)
	}
	o := statOutput{columns: cols, sumProgs: true}
	if got := strings.Join(o.tableRows(r)[1], " "); got != "1,2 1,2 f nofollow 7 - -6 - 1 - 0 -" {
		t.Error(got)
	}
	// CPU 0 crosses zero (-7 to 2), CPU 1 drops by 10 (3 to -7).
	probe.samples[0] = sample(2, ^uint64(6), 3)
	r, err = rd.read()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(o.tableRows(r)[1], " "); got != "1,2 1,2 f nofollow 9 2 -7 -1 3 2 0 0" {
		t.Error(got)
	}
	v := (*o.jsonRow(r, r.rows[0]).Values)[0]
	if v.Total.String() != "-5" || v.Delta.String() != "-1" || v.Missing.Total.String() != "3" || v.Missing.Delta.String() != "2" {
		t.Fatal(v)
	}
}

func TestStatBreakdown(t *testing.T) {
	cols, err := parseStatColumns("sum(ipv4.ttl - 65)")
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	rows := &statRows{columns: cols, stderr: &stderr}
	rows.addInitial(nil, []attach.Target{{ProgID: 42, FuncName: "f"}}, nil, []int{0}, false)
	probe := newFakeStatProbe(42, 1)
	rd := statReader{probe: probe, rows: rows, now: clock()}
	out := statOutput{by: "action", columns: cols, stdout: &stdout, stderr: &stderr}
	sample := func(c, v, m uint64) program.StatSample {
		return program.StatSample{Calls: []uint64{c}, Columns: [][]uint64{{v}}, Missing: [][]uint64{{m}}, Signed: []bool{true}}
	}
	drop, other := program.StatKey{Value: 1, Name: "XDP_DROP"}, program.StatKey{Other: true}
	keys := map[program.StatKey]program.StatSample{
		drop: sample(2, ^uint64(0), 1), other: sample(0, 0, 0), {Value: 2, Name: "XDP_PASS"}: sample(0, 0, 0),
	}
	probe.samples[0] = program.StatSample{Keys: keys, NoPacket: []uint64{9}, RecursionMisses: 4}
	first, err := rd.read()
	if err != nil {
		t.Fatal(err)
	}
	if got := out.tableRows(first); len(got) != 4 || got[0][4] != "action" || got[1][4] != "(all)" || got[2][4] != "XDP_DROP (1)" || got[3][4] != "other" || got[3][5] != "0" || got[3][6] != "-" {
		t.Fatalf("first table %v", got)
	}
	keys[drop] = sample(4, ^uint64(2), 1)
	keys[other] = sample(3, 7, 2)
	second, err := rd.read()
	if err != nil {
		t.Fatal(err)
	}
	table := out.tableRows(second)
	if !slices.Equal(table[1][4:], []string{"(all)", "7", "5", "4", "5", "3", "2", "4", "0", "9", "0"}) || table[2][8] != "-2" || table[2][11] != "-" || table[3][13] != "-" {
		t.Errorf("second table %v", table)
	}
	out.json = true
	if err := out.reading(second); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 3 {
		t.Fatal(stdout.String())
	}
	for i, line := range lines {
		var v statRowJSON
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			t.Fatal(err)
		}
		if v.By != "action" || v.Point != 1 || v.Slot == nil || *v.Slot != 0 || (v.RecursionMisses != nil) != (i == 0) || (v.NoPacket != nil) != (i == 0) || (v.Key != nil) != (i == 1) || v.Other != (i == 2) {
			t.Errorf("row %d: %s", i, line)
		}
		if i == 1 && (v.Key == nil || *v.Key != drop || v.Calls.Total.Int64() != 4 || (*v.Values)[0].Missing.Total.Int64() != 1) {
			t.Error(line)
		}
	}
}

func TestStatCombinedKeys(t *testing.T) {
	var rows []statRowReading
	for i := 1; i <= 2; i++ {
		for _, key := range []*program.StatKey{nil, {Value: 0, Name: "same"}, {Value: 1, Name: "same"}, {Other: true}} {
			row := statRowReading{point: i, progID: uint32(i), funcName: "f", state: statNoFollow, key: key, calls: &statCount{Total: big.NewInt(int64(i))}}
			rows = append(rows, row)
		}
	}
	grouped := tableGroups(rows)
	if len(grouped) != 4 {
		t.Fatalf("got %d groups want all, 0, 1 and other", len(grouped))
	}
	for i, r := range grouped {
		if r.calls.Total.Int64() != 3 || statKeyLabel("action", r.key) != []string{"(all)", "same (0)", "same (1)", "other"}[i] || !slices.Equal(r.points, []int{1, 2}) {
			t.Errorf("group %d %+v", i, r)
		}
	}
}

func TestStatKeyNames(t *testing.T) {
	for _, tc := range []struct {
		by, name string
		value    int64
		label    string
	}{
		{"arg:status.ret", "EEXIST", -17, "-17 (EEXIST)"},
		{"arg:ret", "EINVAL", -22, "-22 (EINVAL)"},
		{"arg:status.ret", "ENOTSUPP", -524, "-524 (ENOTSUPP)"},
		{"arg:status.ret", "", 0, "0"},
		{"action", "TC_ACT_UNSPEC", -1, "TC_ACT_UNSPEC (-1)"},
		{"ipv4.protocol", "", 17, "17"},
	} {
		k := &program.StatKey{Value: tc.value, Name: tc.name}
		if got := statKeyLabel(tc.by, k); got != tc.label {
			t.Errorf("%s: got %q want %q", tc.by, got, tc.label)
		}
	}
}

func TestStatSeparateTables(t *testing.T) {
	var buf bytes.Buffer
	o := statOutput{stdout: &buf, more: []statTableRequest{{by: "action"}}}
	r := statReading{rows: []statRowReading{{point: 1, funcName: "f"}}, more: [][]statRowReading{{{point: 1, funcName: "f"}}}}
	if err := o.reading(&r); err != nil {
		t.Fatal(err)
	}
	if s := buf.String(); !strings.HasPrefix(s, "STAT 1\nPOINT") || !strings.Contains(s, "\n\nSTAT 2\nPOINT") || strings.Count(s, "action") != 1 {
		t.Fatalf("tables: %s", s)
	}
}

func TestStatHistogramOutput(t *testing.T) {
	req, err := parseStat("size=hist(pkt_len()) by action")
	if err != nil {
		t.Fatal(err)
	}
	cols := req.columns
	rows := &statRows{columns: cols, stderr: io.Discard}
	rows.addLocked(&statRow{state: statNoFollow, funcName: "f"})
	rows.addLocked(&statRow{state: statNoFollow, funcName: "f", slot: 1})
	p := newFakeStatProbe(1, 2)
	rd := statReader{probe: p, rows: rows, now: clock()}
	var buf bytes.Buffer
	o := statOutput{columns: cols, by: "action", stdout: &buf, sumProgs: true, number: 1}
	for n := uint64(1); n <= 2; n++ {
		b := make([][]uint64, program.HistBuckets)
		b[64] = []uint64{n, 1}
		for i := range 2 {
			p.samples[i] = program.StatSample{Keys: map[program.StatKey]program.StatSample{{Other: true}: {Calls: []uint64{n, 1}, Buckets: [][][]uint64{b}, Columns: [][]uint64{nil}}}}
		}
		r, err := rd.read()
		if err != nil {
			t.Fatal(err)
		}
		if n == 1 {
			continue
		}
		if err := o.reading(r); err != nil {
			t.Fatal(err)
		}
		if s := strings.Join(strings.Fields(buf.String()), " "); !strings.Contains(s, "size POINT 1,2 action (all)") || strings.Count(s, "9223372036854775808..18446744073709551615 6 2") != 2 {
			t.Fatal(s)
		}
		line, err := json.Marshal(o.jsonRow(r, r.rows[0]))
		if err != nil || !strings.Contains(string(line), `"form":"hist","expr":"pkt_len()","buckets":[`) || !strings.Contains(string(line), `"total":3,"delta":1`) {
			t.Fatalf("%s %v", line, err)
		}
	}
}

func TestStatExtremeOutput(t *testing.T) {
	req, err := parseStat("(lo=min(arg:key[0]),hi=max(pkt_len()))")
	if err != nil {
		t.Fatal(err)
	}
	cols := req.columns
	rows := &statRows{columns: cols, stderr: io.Discard}
	p := newFakeStatProbe(1, 3)
	for i, v := range []uint64{0, 21, 15} {
		rows.addLocked(&statRow{state: statNoFollow, funcName: "f", slot: i})
		p.samples[i] = program.StatSample{Calls: []uint64{3}, Missing: [][]uint64{{0}, nil}, Extremes: map[int]*program.StatExtreme{
			0: {Form: "min", Value: v, Valid: i != 0, Negative: []uint64{1}, Lost: []uint64{0}},
			1: {Form: "max", Value: v, Valid: i != 0, Negative: []uint64{0}, Lost: []uint64{0}},
		}}
	}
	rd := statReader{probe: p, rows: rows, now: clock()}
	o := statOutput{columns: cols, sumProgs: true, number: 1}
	if _, err := rd.read(); err != nil {
		t.Fatal(err)
	}
	if !rows.finalStatus(nil, nil).complete {
		t.Fatal("negatives made run incomplete")
	}
	p.samples[0].Extremes[0].Lost = []uint64{2}
	r, err := rd.read()
	if err != nil {
		t.Fatal(err)
	}
	if rows.finalStatus(nil, nil).complete {
		t.Fatal("lost updates went unreported")
	}
	if got := strings.Join(o.tableRows(r)[1], " "); got != "1,2,3 0,0,0 f nofollow 9 0 15 3 0 2 2 0 0 21 0 0 0 0 0 0" {
		t.Error(got)
	}
	line := o.jsonRow(r, r.rows[0])
	v := (*line.Values)[0]
	if v.Total != nil || v.Delta != nil || v.LostUpdates.Delta.Int64() != 2 || v.Missing.Total.Sign() != 0 {
		t.Fatal(v)
	}
	b, err := json.Marshal(v)
	if err != nil || !strings.Contains(string(b), `"lost_updates":{"total":2,"delta":2}`) {
		t.Errorf("%s %v", b, err)
	}
}

func TestStatKeyLimitNotice(t *testing.T) {
	var stderr bytes.Buffer
	s := statRows{stderr: &stderr}
	for i, fn := range []string{"hit", "miss"} {
		s.followerAttached(attach.Target{ProgID: 42, FuncName: fn}, i, true)
	}
	s.programObserved(42)
	s.programObserved(42)
	if strings.Count(stderr.String(), "other") != 1 || !strings.Contains(stderr.String(), "prog 42") {
		t.Fatal(stderr.String())
	}
}

func TestStatRuntimeOrder(t *testing.T) {
	var rows []statRowReading
	for i := range 2 {
		r := statRow{point: i, progID: uint32(i + 1), funcName: "f"}
		point := statRowReading{dynamic: true}
		got := r.breakdown(&point, map[program.StatKey]program.StatSample{
			{Other: true}: {Calls: []uint64{8}},
			{Wide: true, High: 1, Value: 1, Address: "0:0:0:1::1"}: {Calls: []uint64{uint64(2 + i)}},
			{Wide: true, Value: 1, Address: "::1"}:                 {Calls: []uint64{2}},
			{Wide: true, Value: 2, Address: "::2"}:                 {Calls: []uint64{3}},
		}, false)
		if got[0].key.Value != 2 || !got[3].key.Other || point.calls.Total.Int64() != int64(15+i) {
			t.Fatalf("point %d rows %+v", i, got)
		}
		rows = append(rows, got...)
	}
	groups := tableGroups(rows)
	if len(groups) != 4 {
		t.Fatalf("got %d rows", len(groups))
	}
	for i, label := range []string{"::2", "0:0:0:1::1", "::1", "other"} {
		if g := groups[i]; statKeyLabel("ipv6.dst", g.key) != label || g.calls.Total.Int64() != []int64{6, 5, 4, 16}[i] {
			t.Errorf("row %d: %+v", i, g)
		}
	}
}

func TestStatRuntimeJSON(t *testing.T) {
	for _, tc := range []struct {
		k           program.StatKey
		label, want string
	}{
		{program.StatKey{Value: -1, Unsigned: true}, "18446744073709551615", `{"value":18446744073709551615}`},
		{program.StatKey{Value: -1}, "-1", `{"value":-1}`},
		{program.StatKey{Value: 1, Wide: true, Address: "::1"}, "::1", `{"value":1,"value_hi":0,"address":"::1"}`},
		{program.StatKey{Value: -1, High: 1, Wide: true}, "36893488147419103231", `{"value":18446744073709551615,"value_hi":1}`},
	} {
		b, err := json.Marshal(tc.k)
		if err != nil || string(b) != tc.want || statKeyLabel("", &tc.k) != tc.label {
			t.Errorf("%+v: %s %v", tc.k, b, err)
		}
	}
}

func statNumbers(total, delta int64) *statCount {
	return &statCount{Total: big.NewInt(total), Delta: big.NewInt(delta)}
}

func TestStatSumProgs(t *testing.T) {
	r := &statReading{hasPrev: true, rows: []statRowReading{
		{point: 1, progID: 42, funcName: "f", state: statFollow, calls: statNumbers(20, 7), missing: []*statCount{statNumbers(0, 0)}, columns: []*statCount{statNumbers(200, 70)}, misses: statNumbers(0, 0)},
		{point: 2, progID: 42, funcName: "g", state: statFollow, calls: statNumbers(3, 3), missing: []*statCount{statNumbers(0, 0)}, columns: []*statCount{statNumbers(30, 30)}, misses: statNumbers(0, 0)},
		{point: 3, progID: 57, funcName: "f", state: statNoFollow, calls: statNumbers(5, 2), missing: []*statCount{statNumbers(0, 0)}, columns: []*statCount{statNumbers(50, 20)}, misses: statNumbers(1, 0)},
		{point: 4, progID: 58, funcName: "f", state: statSkipped},
	}}
	var out bytes.Buffer
	o := statOutput{stdout: &out, sumProgs: true, columns: []statColumn{{name: "bytes", expr: statPktLen}}}
	got := o.tableRows(r)
	if len(got) != 3 || strings.Join(got[1], " ") != "1,3,4 42,57,58 f skipped* 25 9 250 90 1 0" || got[2][4] != "3" {
		t.Fatal(got)
	}
	// A skipped point may precede every measurement of its function.
	firstSkipped := &statReading{rows: []statRowReading{r.rows[3], r.rows[0]}}
	if got := strings.Join(o.tableRows(firstSkipped)[1], " "); got != "4,1 58,42 f skipped* 20 7 200 70 0 0" {
		t.Fatal(got)
	}
	o.json = true
	if err := o.reading(r); err != nil {
		t.Fatal(err)
	}
	before := out.String()
	out.Reset()
	o.sumProgs = false
	if err := o.reading(r); err != nil || out.String() != before || strings.Count(before, "\n") != 4 {
		t.Errorf("unexpected JSON %v: %s", err, before)
	}
}

func TestStatPendingRows(t *testing.T) {
	probe, src, rows, m, _ := newStatFollow(map[uint32]*followProgram{6: laterProgram(6)})
	m.connected, src.maxID = 1, 6
	m.poll()
	probe.samples[2] = program.StatSample{Calls: []uint64{1}}
	rd := statReader{probe: probe, rows: rows, now: clock()}
	read := func() []statRowReading {
		r, err := rd.read()
		if err != nil {
			t.Fatal(err)
		}
		return r.rows
	}
	if got := read(); len(got) != 2 {
		t.Errorf("published pending rows: %+v", got)
	}
	src.now += followAnnounceGrace
	m.expirePending()
	got := read()
	if len(got) != 4 || m.stats.gaps.Load() != 2 {
		t.Fatalf("after grace period: %+v, %s", got, &m.stats)
	}
	for i, r := range got[2:] {
		if r.progID != 6 || r.followGaps == nil || r.followGaps.Total.Int64() != 1 || r.calls.Total.Int64() != int64(1-i) {
			t.Errorf("after grace period: %+v", r)
		}
	}
}

func TestStatRollbackAfterFilterFailure(t *testing.T) {
	probe, src, rows, m, _ := newStatFollow(map[uint32]*followProgram{6: laterProgram(6)})
	m.cfg.filters = func(target attach.Target) (filter.TargetFilters, error) {
		if target.FuncName == "hook_a" {
			return filter.TargetFilters{}, errors.New("no member port")
		}
		return filter.TargetFilters{}, nil
	}
	probe.refuse = map[string]error{"hook_b": program.ErrObservedByOther}
	m.connected, src.maxID = 1, 6
	m.poll()
	if len(rows.rows) != 4 || m.stats.gaps.Load() != 2 || m.stats.gapMs.Load() != 2000 {
		t.Errorf("rows %v, %s", rowText(rows), &m.stats)
	}
	for i, reason := range []string{gapFilterUnresolved, gapObservedByOther} {
		r := rows.rows[2+i]
		if r.pending || r.state != statSkipped || !strings.HasPrefix(r.skipReason, reason+":") || r.gaps != 1 || r.gapMs != 1000 {
			t.Errorf("%s: reason %q, gaps %d, ms %d, pending %t", r.funcName, r.skipReason, r.gaps, r.gapMs, r.pending)
		}
	}
}

func TestStatHookNamedUnknown(t *testing.T) {
	for _, state := range []string{statFollow, statSkipped} {
		p := laterProgram(6)
		p.targets = []attach.Target{followTarget(6, "unknown")}
		probe, src, rows, m, _ := newStatFollow(map[uint32]*followProgram{6: p})
		m.slots["unknown"] = 0
		m.names[0] = "unknown"
		rows.rows[0].funcName = "unknown"
		if state == statSkipped {
			probe.refuse = map[string]error{"unknown": program.ErrStatKeyUnresolved}
		}
		src.maxID = 6
		m.poll()
		r := rows.followerRowLocked(6, "unknown")
		if r == nil || r.pending || r.state != state || r.gaps != 1 || r.gapMs != 1000 {
			t.Errorf("want %s with one gap, got %+v", state, r)
		}
	}
}

type failFirstStatWrite struct {
	buf    bytes.Buffer
	failed bool
}

func (w *failFirstStatWrite) Write(p []byte) (int, error) {
	if !w.failed {
		w.failed = true
		return 0, syscall.ENOSPC
	}
	return w.buf.Write(p)
}

func TestStatWriteFailure(t *testing.T) {
	for _, interval := range []time.Duration{0, time.Millisecond} {
		rd, out, _, _, _ := newStatOutputTest(true)
		w := new(failFirstStatWrite)
		out.stdout = w
		stop := make(chan os.Signal, 1)
		if interval == 0 {
			stop <- syscall.SIGTERM
		}
		err := runStatLoop(rd, out, nil, interval, stop)
		if !errors.Is(err, syscall.ENOSPC) || !strings.Contains(w.buf.String(), `"status":"incomplete"`) {
			t.Errorf("interval %v: %v, output %s", interval, err, w.buf.String())
		}
	}
}

func TestStatReplacementCoverage(t *testing.T) {
	for _, tc := range []struct {
		name string
		id   uint32
		want []string
	}{
		{"both attached", 6, []string{statFollow, statFollow}},
		{"only hit attached", 7, []string{statFollow, statReplaced}},
		{"preloaded", 4, []string{statReplaced, statReplaced}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probe, _, rows, _, _ := newStatFollow(nil)
			rd := statReader{rows: rows, probe: probe, now: clock(), boundaryID: 5, replacement: func() uint32 { return tc.id }}
			rd.checkReplacement(false)
			if rows.rows[0].replaced != (tc.id == 4) {
				t.Error("wrong coverage before settlement")
			}
			rows.followerAttached(followTarget(6, "hook_a"), 2, false)
			rows.followerAttached(followTarget(6, "hook_b"), 3, false)
			rows.followerAttached(followTarget(7, "hook_a"), 4, false)
			rows.followGap(7, "hook_b", gapFilterUnresolved, 1, errors.New("bad filter"))
			rows.programObserved(6)
			rows.programObserved(7)
			rd.checkReplacement(true)
			r, err := rd.read()
			if err != nil {
				t.Fatal(err)
			}
			for i, want := range tc.want {
				if row := r.rows[i]; row.state != want || row.followGaps == nil {
					t.Errorf("hook %d: %+v, want %s with gap counters", i, row, want)
				}
			}
			if r.rows[2].state != statFollow || r.rows[3].state != statFollow || r.rows[5].state != statSkipped {
				t.Errorf("changed a follower: %+v", r.rows)
			}
		})
	}
}

func TestStatRowNotices(t *testing.T) {
	var stderr bytes.Buffer
	s := statRows{stderr: &stderr}
	p := &statRow{funcName: "f", progID: 42}
	for range 2 {
		s.reportKeys(0, p, program.StatSample{KeyLimit: 12, InsertFailures: 3})
		s.reportKeys(1, p, program.StatSample{})
	}
	if msg := stderr.String(); strings.Count(msg, "max_entries") != 1 || strings.Count(msg, "3 key insertions failed") != 1 || !strings.Contains(msg, "table 1") || strings.Contains(msg, "table 2") {
		t.Fatal(msg)
	}
}

func TestStatLargeText(t *testing.T) {
	r := &statReading{rows: make([]statRowReading, 4100)}
	for i := range r.rows {
		r.rows[i] = statRowReading{point: i + 1, progID: 42, funcName: "hook", state: statFollow, calls: &statCount{Total: big.NewInt(int64(i))}}
	}
	r.rows[4099].noPacket = &statCount{Total: big.NewInt(1)}
	r.rows[4099].funcName = "longer_hook"
	var out bytes.Buffer
	o := statOutput{stdout: &out}
	if err := o.reading(r); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 4101 || !strings.Contains(lines[0], "NOPKT") || len(lines[1]) != len(lines[4100]) || !strings.Contains(lines[4100], "4099") {
		t.Fatal(len(lines), lines[0], lines[1], lines[len(lines)-1])
	}
}

// tableRows lays a reading out as text cells, the headings first.
func (o *statOutput) tableRows(r *statReading) [][]string {
	noPacket := false
	for _, row := range r.rows {
		noPacket = noPacket || row.noPacket != nil
	}
	return o.textRows(o.textGroups(r.rows), noPacket)
}

func TestStatTop(t *testing.T) {
	count := func(n, d int64) *statCount { return &statCount{Total: big.NewInt(n), Delta: big.NewInt(d)} }
	cols, err := parseStatColumns("(bytes, s=sum(ipv4.ttl), lo=min(ipv4.ttl), hi=max(ipv4.ttl), dist=hist(ipv4.ttl))")
	if err != nil {
		t.Fatal(err)
	}
	row := func(key, n int64) statRowReading {
		lo := &statCount{extreme: "min", Total: big.NewInt(10 - key), Negative: count(1, 1), LostUpdates: count(1, 0)}
		hi := &statCount{extreme: "max", Total: big.NewInt(key + 10), Negative: count(1, 0), LostUpdates: count(2, 1)}
		hist := &statCount{Buckets: []*statCount{count(n-2, 0), count(1, 1)}}
		return statRowReading{point: 1, progID: 3, funcName: "f", state: statFollow, key: &program.StatKey{Value: key}, calls: count(n, 1),
			columns: []*statCount{count(64*n, 64), count(-n, -1), lo, hi, hist}, missing: []*statCount{count(0, 0), count(1, 0), count(0, 0), count(0, 0), count(1, 0)}}
	}
	rows := []statRowReading{{point: 1, progID: 3, funcName: "f", state: statFollow}, row(1, 3), row(2, 8), row(3, 8), row(4, 4), row(0, 20)}
	rows[5].key.Other = true
	for _, r := range rows[1:] {
		rows[0].addValues(r)
	}
	var b bytes.Buffer
	o := statOutput{stdout: &b, columns: cols, by: "ipv4.protocol", top: 2}
	reading := &statReading{rows: rows}
	table := o.tableRows(reading)
	if len(table) != 6 || table[1][4] != "(all)" || table[1][5] != "43" || table[2][4] != "2" || table[3][4] != "3" || table[5][4] != "other" || table[5][5] != "20" {
		t.Fatal(table)
	}
	if got := strings.Join(table[4], " "); got != "1 3 f follow (2 more) 7 2 448 128 -7 -2 2 0 6 2 2 2 0 0 0 14 2 0 4 2 0 0 2 0 - -" {
		t.Errorf("rest: %s", got)
	}
	if err := o.reading(reading); err != nil {
		t.Fatal(err)
	}
	text := strings.Join(strings.Fields(b.String()), " ")
	if !strings.Contains(text, "dist POINT 1 ipv4.protocol (2 more) RANGE TOTAL DELTA 0 3 0 1 2 2") || strings.Count(text, "dist POINT") != 5 {
		t.Error(text)
	}
	for _, top := range []int{0, 3, 4, 5, math.MaxInt} {
		o.top = top
		if got := o.tableRows(reading); len(got) != 7 || got[5][4] != "1" || got[6][4] != "other" {
			t.Errorf("top %d: %v", top, got)
		}
	}
	o.top, o.json = 1, true
	b.Reset()
	if err := o.reading(reading); err != nil {
		t.Fatal(err)
	}
	jsonRows := b.String()
	b.Reset()
	o.top = 0
	if err := o.reading(reading); err != nil || b.String() != jsonRows || strings.Count(jsonRows, `"key":`) != 4 || strings.Contains(jsonRows, "more") {
		t.Fatal(err, jsonRows)
	}
}

func TestStatTopGroups(t *testing.T) {
	var rows []statRowReading
	for i, name := range []string{"f", "g", "f"} {
		for j, val := range [][]int64{{17, 9, 7, 1, 0}, {7, 1, 2, 3, 1}, {14, 0, 7, 6, 1}}[i] {
			r := statRowReading{point: i + 1, progID: uint32(i + 1), funcName: name, state: statFollow, calls: &statCount{Total: big.NewInt(val)}}
			if j != 0 {
				r.key = &program.StatKey{Value: int64(j), Other: j == 4}
			}
			rows = append(rows, r)
		}
	}
	o := statOutput{top: 1, by: "arg:site"}
	groups := o.textGroups(rows)
	if len(groups) != 12 || groups[1].key.Value != 1 || groups[5].key.Value != 3 || groups[9].key.Value != 2 {
		t.Fatal(groups)
	}
	o.sumProgs = true
	groups = o.textGroups(rows)
	if len(groups) != 8 || groups[1].key.Value != 2 || groups[1].calls.Total.Int64() != 14 || groups[2].moreKeys != 2 || groups[2].calls.Total.Int64() != 16 || groups[5].key.Value != 3 || groups[6].calls.Total.Int64() != 3 {
		t.Fatal(groups)
	}
	var out bytes.Buffer
	o.stdout = &out
	o.more = []statTableRequest{{by: "arg:site"}}
	if err := o.reading(&statReading{rows: rows, more: [][]statRowReading{rows}}); err != nil || strings.Count(out.String(), "(2 more)") != 4 {
		t.Fatal(err, out.String())
	}
}

func TestStatTopLarge(t *testing.T) {
	var out bytes.Buffer
	o := statOutput{stdout: &out, by: "arg:x", top: defaultTop}
	rows := []statRowReading{{calls: &statCount{Total: big.NewInt(5000)}}}
	for i := range 5000 {
		rows = append(rows, statRowReading{dynamic: true, key: &program.StatKey{Value: int64(i)}, calls: &statCount{Total: big.NewInt(1)}})
	}
	rows = append(rows, statRowReading{key: &program.StatKey{Other: true}, calls: &statCount{Total: big.NewInt(0)}})
	if err := o.reading(&statReading{rows: rows}); err != nil || strings.Count(out.String(), "\n") != 24 || !strings.Contains(out.String(), "(4980 more)") {
		t.Fatal(err, out.Len())
	}
}
