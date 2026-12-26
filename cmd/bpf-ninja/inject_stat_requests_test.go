//go:build linux && amd64

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/follow"
	"github.com/takehaya/bpf-ninja/internal/program"
	"github.com/takehaya/bpf-ninja/pkg/inject"
	"github.com/takehaya/bpf-ninja/pkg/syscallhook"
)

// fakeLoads stands in for the kernel. Every counter that is attached reads
// one call per load and 64 bytes.
type fakeLoads struct {
	t    *testing.T
	o    *counterOwner
	live map[uint32]string
	last uint32
}

func newFakeLoads(t *testing.T, o *counterOwner) *fakeLoads {
	f := &fakeLoads{t: t, o: o, live: map[uint32]string{}}
	attach0, open0, find0 := attachCounter, openLoad, findHook
	t.Cleanup(func() { attachCounter, openLoad, findHook = attach0, open0, find0 })
	openLoad = func(l *injectedLoad) (*ebpf.Program, error) {
		if _, ok := f.live[l.id]; !ok {
			return nil, errLoadGone
		}
		return nil, nil
	}
	findHook = func(injectedLoad, *ebpf.Program, string) (attach.Target, error) { return attach.Target{}, nil }
	attachCounter = func(_ *counterOwner, c *ownedCounter, p *ownedPoint, l injectedLoad) error {
		if _, ok := f.live[l.id]; !ok {
			return errLoadGone
		}
		p.linkID, p.load = l.id, l.identity()
		p.readStat = func(int) ([]program.StatSample, error) {
			samples := make([]program.StatSample, len(c.req.tables))
			for i := range samples {
				samples[i] = program.StatSample{Calls: []uint64{1}, Columns: [][]uint64{{64}}, Missing: [][]uint64{{0}}}
			}
			return samples, nil
		}
		return nil
	}
	return f
}

func (f *fakeLoads) load(rule string, hooks ...string) {
	f.last++
	f.live[f.last] = rule
	inj := syscallhook.Injection{ProgID: f.last, RuleProgram: rule, Program: rule, Func: rule}
	for _, h := range hooks {
		inj.Hooks = append(inj.Hooks, inject.LookupHook{Name: h})
	}
	f.o.onInject(nil)(inj)
}

// exit ends all programs of a rule. Their counters let go as in stat reattach.
func (f *fakeLoads) exit(rule string) {
	for id, r := range f.live {
		if r == rule {
			delete(f.live, id)
		}
	}
	for _, c := range f.o.counters {
		for _, p := range c.points {
			if _, ok := f.live[p.progID]; !ok && p.linkID != 0 {
				p.state, p.linkID = statGone, 0
			}
		}
	}
}

// run executes one command and returns what the user reads: final counts,
// messages, or the error. A list has its rows only.
func (f *fakeLoads) run(line string) string {
	f.t.Helper()
	op, rest, _ := strings.Cut(line, " ")
	args := strings.Fields(rest)
	var seen []string
	messages := func(r follow.StatReply) {
		for _, l := range strings.Split(strings.TrimSuffix(r.Diagnostic, "\n"), "\n") {
			if l != "" && !strings.HasPrefix(l, "stat: status=") {
				seen = append(seen, l)
			}
		}
	}
	final := func(r follow.StatReply) error {
		dec := json.NewDecoder(strings.NewReader(r.Output))
		for dec.More() {
			var row struct {
				Type, Program, Func string
				Stat                int
				Calls               struct{ Total int }
			}
			if err := dec.Decode(&row); err != nil {
				return err
			}
			if row.Type == "stat" {
				seen = append(seen, fmt.Sprintf("final %s@%s stat %d calls %d", row.Func, row.Program, max(1, row.Stat), row.Calls.Total))
			}
		}
		messages(r)
		return nil
	}
	var req follow.StatRequest
	switch op {
	case "load":
		f.load(args[0], args[1:]...)
		return ""
	case "exit":
		f.exit(rest)
		return ""
	case "list":
		r, err := f.o.request(follow.StatRequest{Op: "read"})
		if err != nil {
			f.t.Fatal(err)
		}
		for _, l := range strings.Split(strings.TrimSpace(r.Output), "\n")[1:] {
			seen = append(seen, strings.Join(strings.Fields(l)[1:], " "))
		}
		return strings.Join(seen, "\n")
	case "del":
		req = follow.StatRequest{Op: "del", Func: rest, JSON: true, Final: final}
	case "add":
		req = follow.StatRequest{Op: "add", Func: args[0]}
		for _, a := range args[1:] {
			if req.Stat == "" {
				req.Stat = strings.ReplaceAll(a, "_", " ")
			} else {
				req.MoreStats = append(req.MoreStats, strings.ReplaceAll(a, "_", " "))
			}
		}
	default:
		f.t.Fatalf("unknown step %q", line)
	}
	r, err := f.o.request(req)
	messages(r)
	if err != nil {
		text := err.Error()
		if errors.Is(err, errNoCounter) {
			text, _, _ = strings.Cut(text, "\n") // the list follows
		}
		seen = append(seen, "error: "+text)
	}
	return strings.Join(seen, "\n")
}

const twoRules = `[
	{"program":"ingress","auto":true,"hook":"h","stat":[{"func":"rec_pols","count":"bytes"}]},
	{"program":"egress","auto":true,"hook":"h","stat":[{"func":"rec_pols","count":"calls"}]}]`

type screenTest struct {
	name, config string
	steps        [][2]string // command and what the user reads
}

func (tc screenTest) run(t *testing.T) *fakeLoads {
	t.Helper()
	o := new(counterOwner)
	if tc.config != "" {
		var err error
		if o, _, err = ruleCounters(t, tc.config); err != nil {
			t.Fatal(err)
		}
	}
	f := newFakeLoads(t, o)
	for i, step := range tc.steps {
		if got := f.run(step[0]); got != step[1] {
			t.Errorf("step %d, %s:\n%s\nwant:\n%s", i+1, step[0], got, step[1])
		}
	}
	return f
}

const ways = `
to change a counter: stat del 'rec_pols@ingress' (prints its final counts), then stat add with every --stat`

// The documented rule, command by command.
func TestStatSequences(t *testing.T) {
	const ingress = "load ingress rec_pols rec_pols_miss rec_fib"
	const deleted = " stays deleted on later loads until added again"
	for _, tc := range []screenTest{
		{"1 count one hook", "", [][2]string{
			{ingress, ""},
			{"add rec_pols@ingress calls", ""},
			{"list", "ingress rec_fib - 0 - uncounted\ningress rec_pols calls 1 1 counting\ningress rec_pols_miss - 0 - uncounted"},
		}},
		{"2 count all", "", [][2]string{
			{"load ingress rec_pols", ""},
			{"add * calls", ""},
			{"load egress rec_pols", ""},
			{"list", "egress rec_pols calls 1 1 counting\ningress rec_pols calls 1 1 counting"},
		}},
		{"3 count one, then the rest", "", [][2]string{
			{ingress, ""},
			{"add rec_pols@ingress bytes", ""},
			{"add *@ingress calls", `error: nothing added: rec_pols@ingress already counts "bytes"` + ways},
			{"list", "ingress rec_fib - 0 - uncounted\ningress rec_pols bytes 1 1 counting\ningress rec_pols_miss - 0 - uncounted"},
		}},
		{"3b the same before the load", "", [][2]string{
			{"add rec_pols@ingress bytes", "stat: waiting for hook rec_pols@ingress"},
			{"add *@ingress calls", "stat: replaces waiting rec_pols@ingress (bytes)\nstat: waiting for hook *@ingress"},
			{"load ingress rec_pols rec_fib", ""},
			{"list", "ingress rec_fib calls 1 1 counting\ningress rec_pols calls 1 1 counting"},
		}},
		{"4 narrow a pattern", "", [][2]string{
			{ingress, ""},
			{"add rec_* calls", ""},
			{"add rec_pols* calls", "stat: nothing new, every hook that matches rec_pols*@* already counts this"},
			{"del rec_fib", "final rec_fib@ingress stat 1 calls 1\nstat: rec_fib@*" + deleted},
			{"load egress rec_pols rec_fib", ""},
			{"list", "egress rec_fib - 0 - deleted\negress rec_pols calls 1 1 counting\ningress rec_fib - 0 - deleted\n" +
				"ingress rec_pols calls 1 1 counting\ningress rec_pols_miss calls 1 1 counting"},
		}},
		{"5 change what is counted", "", [][2]string{
			{"load ingress rec_pols", ""},
			{"add rec_pols@ingress calls", ""},
			{"add rec_pols@ingress bytes", `error: nothing added: rec_pols@ingress already counts "calls"` + ways},
			{"del rec_pols@ingress", "final rec_pols@ingress stat 1 calls 1\nstat: rec_pols@ingress" + deleted},
			{"add rec_pols@ingress bytes", ""},
			{"list", "ingress rec_pols bytes 1 1 counting"},
		}},
		{"6 stop one program of several", twoRules, [][2]string{
			{"load ingress rec_pols", ""},
			{"load egress rec_pols", ""},
			{"del rec_pols@egress", "final rec_pols@egress stat 1 calls 1\nstat: rec_pols@egress" + deleted},
			{"load egress rec_pols", ""},
			{"list", "egress rec_pols - 0 - deleted\ningress rec_pols bytes 1 1 counting"},
		}},
		{"6b then all", strings.Replace(twoRules, "egress", "later", 1), [][2]string{
			{"load ingress rec_pols", ""},
			{"del rec_pols", "final rec_pols@ingress stat 1 calls 1\nstat: deletes waiting rec_pols@later (calls)\nstat: rec_pols@*" + deleted},
			{"load later rec_pols", ""},
			{"list", "ingress rec_pols - 0 - deleted\nlater rec_pols - 0 - deleted"},
		}},
		{"7 stop all but one", "", [][2]string{
			{ingress, ""},
			{"add rec_* calls", ""},
			{"del *", "final rec_fib@ingress stat 1 calls 1\nfinal rec_pols@ingress stat 1 calls 1\nfinal rec_pols_miss@ingress stat 1 calls 1\nstat: *@*" + deleted},
			{"add rec_pols@ingress calls", ""},
			{"list", "ingress rec_fib - 0 - deleted\ningress rec_pols calls 1 1 counting\ningress rec_pols_miss - 0 - deleted"},
		}},
		{"8 undo the deletion of a rule entry", `[{"program":"ingress","auto":true,"hook":"h","stat":[
			{"func":"rec_pols","count":"bytes by arg:site"},{"func":"*","count":"calls"}]}]`, [][2]string{
			{"load ingress rec_pols", ""},
			{"list", "ingress rec_pols bytes by arg:site 1 1 counting\ningress rec_pols calls 1 1 counting"},
			{"del rec_pols@ingress", "final rec_pols@ingress stat 1 calls 1\nfinal rec_pols@ingress stat 2 calls 1\nstat: rec_pols@ingress" + deleted},
			{"load ingress rec_pols", ""},
			{"list", "ingress * calls 0 - waiting\ningress rec_pols - 0 - deleted"},
			{"add rec_pols@ingress bytes_by_arg:site calls", ""},
			{"list", "ingress * calls 0 - waiting\ningress rec_pols bytes by arg:site 2 2 counting\ningress rec_pols calls 2 2 counting"},
		}},
		{"9 a typo", "", [][2]string{
			{"load ingress rec_pols", ""},
			{"add rec_plos@ingress calls", "stat: waiting for hook rec_plos@ingress"},
			{"del rec_polls@ingress", `error: no counter or waiting request matches "rec_polls@ingress", nothing deleted`},
		}},
		{"9b a typo below a pattern", `[{"program":"ingress","auto":true,"hook":"h","stat":[{"func":"*","count":"calls"}]}]`, [][2]string{
			{"load ingress rec_pols", ""},
			{"del rec_plos@ingress", "stat: nothing to stop now, rec_plos@ingress only affects later loads\nstat: rec_plos@ingress" + deleted},
			{"list", "ingress rec_pols calls 1 1 counting"},
		}},
		{"10 a pattern before the load", "", [][2]string{
			{"add rec_*@later* calls", "stat: waiting for hook rec_*@later*"},
			{"list", "later* rec_* calls 0 - waiting"},
			{"load later1 rec_pols", ""},
			{"list", "later1 rec_pols calls 1 1 counting"},
			{"del rec_pols@later1", "final rec_pols@later1 stat 1 calls 1\nstat: rec_pols@later1" + deleted},
			{"list", "later* rec_* calls 0 - waiting\nlater1 rec_pols - 0 - deleted"},
			{"load later2 rec_pols", ""},
			{"list", "later1 rec_pols - 0 - deleted\nlater2 rec_pols calls 1 1 counting"},
		}},
		{"11 repeated loads", twoRules, [][2]string{
			{"load ingress rec_pols", ""},
			{"load ingress rec_pols", ""},
			{"del rec_pols@ingress", "final rec_pols@ingress stat 1 calls 1\nfinal rec_pols@ingress stat 1 calls 1\nstat: rec_pols@ingress" + deleted},
			{"load ingress rec_pols", ""},
			{"list", "egress rec_pols calls 0 - waiting\ningress rec_pols - 0 - deleted"},
			{"add rec_pols@ingress calls", ""},
			{"load ingress rec_pols", ""},
			{"list", "egress rec_pols calls 0 - waiting\ningress rec_pols calls 4 4 counting"},
		}},
		{"12 between two loads", twoRules, [][2]string{
			{"load ingress rec_pols", ""},
			{"add rec_pols bytes", "stat: replaces waiting rec_pols@egress (calls)"},
			{"load egress rec_pols", ""},
			{"list", "egress rec_pols bytes 1 1 counting\ningress rec_pols bytes 1 1 counting"},
		}},
		{"12b after both loads", twoRules, [][2]string{
			{"load ingress rec_pols", ""},
			{"load egress rec_pols", ""},
			{"add rec_pols bytes", `error: nothing added: rec_pols@egress already counts "calls"` + strings.Replace(ways, "ingress", "egress", 1)},
		}},
		{"13 a wide add after a narrow deletion", "", [][2]string{
			{"load ingress rec_pols rec_fib", ""},
			{"add rec_* calls", ""},
			{"del rec_fib@ingress", "final rec_fib@ingress stat 1 calls 1\nstat: rec_fib@ingress" + deleted},
			{"add * calls", "stat: counts rec_fib@ingress again, it was deleted"},
			{"list", "ingress rec_fib calls 1 1 counting\ningress rec_pols calls 1 1 counting"},
		}},
		{"14 a program that is gone", "", [][2]string{
			{"load ingress rec_pols", ""},
			{"add rec_pols@ingress calls", ""},
			{"exit ingress", ""},
			{"add rec_pols@ingress bytes", `error: nothing added: rec_pols@ingress already counts "calls"` + ways},
			{"list", "ingress rec_pols calls 0 1 gone"},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) { tc.run(t) })
	}
}

// Random commands against the rule written out for each single hook. The
// hooks and programs differ in every way that the patterns can tell apart.
func TestStatSelectionModel(t *testing.T) {
	type hook struct {
		decided, live      bool
		want, counts       string // definition, "" for none
		id, points, loaded int
	}
	keys := map[counterKey]*hook{}
	var selectors []string
	for _, name := range []string{"h", "ha", "h_m", "g", "g_m"} {
		for _, rule := range []string{"x", "x2", "x3", "y", "y2"} {
			keys[counterKey{name, rule}] = nil
		}
	}
	for _, name := range []string{"*", "h", "h_m", "h*", "*_m", "h*_m"} {
		for _, rule := range []string{"*", "x", "x2", "x*", "*2"} {
			selectors = append(selectors, name+"@"+rule)
		}
	}
	pick := func(r *rand.Rand, from []string) string { return from[r.IntN(len(from))] }
	for seed := range uint64(500) {
		r := rand.New(rand.NewPCG(seed, 1))
		for k := range keys {
			keys[k] = new(hook)
		}
		o := new(counterOwner)
		if seed%2 == 1 { // two entries of a rule add up at h_m
			var err error
			if o, _, err = ruleCounters(t, `[{"program":"x","auto":true,"hook":"h","stat":[{"func":"h*","count":"calls"},{"func":"*_m","count":"bytes"}]}]`); err != nil {
				t.Fatal(err)
			}
			for k, h := range keys {
				if k.rule == "x" {
					h.want = map[string]string{"h": "calls", "ha": "calls", "h_m": "calls, bytes", "g_m": "bytes"}[k.name]
					h.decided = h.want != ""
				}
			}
		}
		f := newFakeLoads(t, o)
		var trace []string
		for range 12 {
			var line string
			s, def := pick(r, selectors), pick(r, []string{"calls", "bytes"})
			selected, _ := parseSelector(s)
			conflict, stops, wanted := false, false, false
			for k, h := range keys {
				if selected.matches(k) {
					conflict = conflict || h.counts != "" && h.counts != def
					stops = stops || h.counts != ""
					wanted = wanted || h.want != ""
				}
			}
			failed := false
			update := func(k counterKey, h *hook) {}
			switch pick(r, []string{"add", "add", "del", "load", "load", "load", "exit"}) {
			case "load":
				rule, name := pick(r, []string{"x", "x2", "x3", "y", "y2"}), pick(r, []string{"h", "ha", "h_m", "g", "g_m"})
				line = "load " + rule + " " + name
				selected = counterKey{name, rule}
				update = func(k counterKey, h *hook) {
					h.live = true
					h.loaded++
					if h.counts != "" {
						h.points++
					}
				}
			case "exit":
				rule := pick(r, []string{"x", "x2", "y"})
				line = "exit " + rule
				selected = counterKey{"*", rule}
				update = func(k counterKey, h *hook) { h.live, h.loaded = false, 0 }
			case "del":
				line, failed = "del "+s, !stops && !wanted
				update = func(k counterKey, h *hook) { h.decided, h.want, h.counts, h.points, h.id = true, "", "", 0, 0 }
			case "add":
				line, failed = "add "+s+" "+def, conflict
				update = func(k counterKey, h *hook) { h.decided, h.want = true, def }
			}
			screen := f.run(line)
			trace = append(trace, line+"\n"+screen)
			refused := strings.Contains(screen, "error: ")
			if strings.HasPrefix(line, "del") && !refused {
				failed = false // it can overlap an add whose hooks there are all deleted
			}
			if refused != failed {
				t.Fatalf("seed %d: refused %t, want %t\n%s", seed, refused, failed, strings.Join(trace, "\n"))
			}
			waits := false
			for k, h := range keys {
				if !failed && selected.matches(k) {
					update(k, h)
				}
				if h.counts == "" && h.want != "" && h.live {
					h.counts, h.points = h.want, h.loaded
				}
				c := o.find(k)
				attached := 0
				if c != nil {
					for _, p := range c.points {
						if p.readStat != nil { // else a load without this hook
							attached++
						}
					}
				}
				switch {
				case c == nil && h.counts == "":
				case c == nil || c.describe() != h.counts || attached != h.points || h.id != 0 && c.id != h.id:
					t.Fatalf("seed %d: %s: got %+v, want %+v\n%s", seed, k, c, h, strings.Join(trace, "\n"))
				default:
					h.id = c.id
				}
				waits = waits || h.want != ""
			}
			list := f.run("list")
			for k, h := range keys {
				if deleted := strings.Contains(list+"\n", fmt.Sprintf("%s %s - 0 - deleted\n", k.rule, k.name)); deleted != (h.live && h.counts == "" && h.decided && h.want == "") {
					t.Fatalf("seed %d: %s deleted %t, want %+v\n%s\n%s", seed, k, deleted, h, strings.Join(trace, "\n"), list)
				}
			}
			if waits && len(o.counters) == 0 && !strings.Contains(list, "waiting") {
				t.Fatalf("seed %d: nothing waits\n%s", seed, strings.Join(trace, "\n"))
			}
		}
	}
}

// Eight names are enough to see what a pattern does.
func TestStatManyNotes(t *testing.T) {
	o := new(counterOwner)
	f := newFakeLoads(t, o)
	var want []string
	for i := range 11 {
		name := fmt.Sprintf("h%02d@later", i)
		f.run("add " + name + " calls")
		want = append(want, "stat: deletes waiting "+name+" (calls)")
	}
	want = append(want[:8], "stat: and 3 more", "stat: *@* stays deleted on later loads until added again")
	if got := f.run("del *"); !strings.HasSuffix(got, strings.Join(want, "\n")) || strings.Count(got, "\n") != 10 {
		t.Error(got)
	}
}

func TestStatExitedPrograms(t *testing.T) {
	o := new(counterOwner)
	f := newFakeLoads(t, o)
	for i := range maxCounterTables + 1 {
		f.load(fmt.Sprintf("old%d", i), "rec_pols")
	}
	clear(f.live)
	f.load("ingress", "rec_pols")
	if got := f.run("add rec_* calls"); got != "" || len(o.counters) != 1 || o.tableCount(o.origins()) != 1 {
		t.Errorf("%s: %d counters", got, len(o.counters))
	}
}

// A counter of a hook cannot fail for a load that no request counts, and a
// load without hooks does not make a name exist.
func TestStatFallbackSelected(t *testing.T) {
	o, _, err := ruleCounters(t, `[
		{"program":"plain","auto":true,"hook":"h"},
		{"program":"counted","auto":true,"hook":"h","stat":[{"func":"rec_*","count":"calls"},{"func":"other","count":"calls"}]}]`)
	if err != nil {
		t.Fatal(err)
	}
	f := newFakeLoads(t, o)
	f.load("counted", "rec_pols")
	fall := func(rule string) {
		o.refused(syscallhook.Refusal{RuleProgram: rule, Program: rule, Outcome: "original_loaded", Reason: "unsupported"})
	}
	read := func(s string) follow.StatReply {
		r, err := o.request(follow.StatRequest{Op: "read", Func: s})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	fall("plain")
	if r := read("rec_pols"); !strings.Contains(r.Diagnostic, "status=complete") {
		t.Error(r.Diagnostic)
	}
	f.run("del rec_fib@counted")
	fall("counted")
	for s, want := range map[string]string{"rec_pols": "follow_gaps=1 ", "other": "follow_gaps=1 ", "*@plain": "miss", "no_such@counted": "miss", "rec_fib@counted": "miss", "no_such": "miss"} {
		if r := read(s); r.Miss != (want == "miss") || !r.Miss && !strings.Contains(r.Diagnostic, want) || r.Miss && !strings.Contains(r.Diagnostic, "COMMAND") {
			t.Errorf("%s: want %s, got %+v", s, want, r)
		}
	}
}

// A refusal is kept until a client has read it, also without a counter.
func TestStatDelRefusalUndelivered(t *testing.T) {
	o, _, err := ruleCounters(t, `[{"program":"p","auto":true,"hook":"h","stat":[{"func":"*","count":"calls"},{"func":"h","count":"bytes","filter":"eth"}]}]`)
	if err != nil {
		t.Fatal(err)
	}
	f := newFakeLoads(t, o)
	f.load("p", "h")
	if _, err := o.request(follow.StatRequest{Op: "del", Func: "h@p", Final: func(follow.StatReply) error { return errors.New("client gone") }}); err == nil || len(o.counters)+len(o.stopped) != 0 {
		t.Fatal(err, o.counters)
	}
	for i, refused := range []bool{true, false} {
		if got := f.run("del h@p"); strings.Contains(got, "error: ") || strings.Contains(got, "different filters") != refused {
			t.Errorf("del %d: %s", i+2, got)
		}
	}
}
