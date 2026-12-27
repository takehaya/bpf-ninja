//go:build linux && amd64

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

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
	// These fail or observe an attach and the check before a replacement.
	attaching, checking func(*ownedCounter, injectedLoad) error
}

func newFakeLoads(t *testing.T, o *counterOwner) *fakeLoads {
	f := &fakeLoads{t: t, o: o, live: map[uint32]string{}}
	attach0, check0, open0, find0 := attachCounter, checkCounter, openLoad, findHook
	t.Cleanup(func() { attachCounter, checkCounter, openLoad, findHook = attach0, check0, open0, find0 })
	openLoad = func(l *injectedLoad) (*ebpf.Program, error) {
		if _, ok := f.live[l.id]; !ok {
			return nil, errLoadGone
		}
		return nil, nil
	}
	findHook = func(injectedLoad, *ebpf.Program, string) (attach.Target, error) { return attach.Target{}, nil }
	checkCounter = func(c *ownedCounter, w pastHook, _ *program.InjectedStatCheck) error {
		if _, err := openLoad(&w.l); err != nil {
			return err
		}
		if f.checking != nil {
			return f.checking(c, w.l)
		}
		return nil
	}
	attachCounter = func(_ *counterOwner, c *ownedCounter, p *ownedPoint, l injectedLoad) error {
		if _, ok := f.live[l.id]; !ok {
			return errLoadGone
		}
		if f.attaching != nil {
			if err := f.attaching(c, l); err != nil {
				return err
			}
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
			switch {
			case a == "--skip-existing":
				req.SkipExisting = true
			case a == "--replace":
				req.Replace, req.JSON, req.Final = true, true, final
			case req.Stat == "":
				req.Stat = strings.ReplaceAll(a, "_", " ")
			default:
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
to change a counter: stat del 'rec_pols@ingress' (prints its final counts), then stat add with every --stat
or add --skip-existing to count only the rest, or --replace to end that counter`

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

// Keep the command list separately from the decisions for individual hooks.
// A request without a winning hook still needs its own row in the inventory.
type modelRequest struct {
	selector counterKey
	count    string
	rule     bool
}

type modelRequests []modelRequest

func (list modelRequests) change(op string, s counterKey, count string, counting bool) modelRequests {
	switch op {
	case "skip":
		for _, q := range list {
			if q.selector.matches(s) {
				return list
			}
		}
		return append(modelRequests{{s, count, false}}, list...)
	case "del":
		count = ""
	case "add", "replace":
		// A narrower request can be omitted only when it would count
		// the same hooks and would not have its own waiting row.
		var last *modelRequest
		rules := 0
		for i, q := range list {
			if s.overlaps(q.selector) {
				last = &list[i]
				if q.rule {
					rules++
				}
			}
		}
		if counting && last != nil && last.count == count && last.selector.matches(s) && (!last.rule || rules == 1) {
			return list
		}
	default:
		return list
	}
	list = slices.DeleteFunc(list, func(q modelRequest) bool { return s.matches(q.selector) })
	return append(list, modelRequest{s, count, false})
}

// A rule can supply multiple tables. An add or a del decides on its own.
func (list modelRequests) markWinners(k counterKey, used map[int]bool) {
	rule := false
	for i, q := range slices.Backward(list) {
		if rule && !q.rule {
			return
		}
		if q.selector.matches(k) {
			used[i] = true
			if !q.rule {
				return
			}
			rule = true
		}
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
		var requests modelRequests
		if seed%2 == 1 { // two entries of a rule add up at h_m
			var err error
			if o, _, err = ruleCounters(t, `[{"program":"x","auto":true,"hook":"h","stat":[{"func":"h*","count":"calls"},{"func":"*_m","count":"bytes"}]}]`); err != nil {
				t.Fatal(err)
			}
			requests = modelRequests{{counterKey{"h*", "x"}, "calls", true}, {counterKey{"*_m", "x"}, "bytes", true}}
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
			conflict, stops, wanted, kept := false, false, false, false
			for k, h := range keys {
				if selected.matches(k) {
					conflict = conflict || h.counts != "" && h.counts != def
					stops = stops || h.counts != ""
					wanted = wanted || h.want != ""
					kept = kept || h.decided && h.want != def
				}
			}
			failed := false
			update := func(k counterKey, h *hook) {}
			op := pick(r, []string{"add", "add", "skip", "replace", "del", "load", "load", "load", "exit"})
			switch op {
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
			case "skip":
				line = "add " + s + " " + def + " --skip-existing"
				update = func(k counterKey, h *hook) {
					if !h.decided {
						h.decided, h.want = true, def
					}
				}
			case "replace":
				line = "add " + s + " " + def + " --replace"
				update = func(k counterKey, h *hook) {
					h.decided, h.want = true, def
					if h.counts != def {
						h.counts, h.points, h.id = "", 0, 0
					}
				}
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
			if op == "skip" && kept && !strings.Contains(screen, "stat: keeps ") {
				t.Fatalf("seed %d: silent skip\n%s", seed, strings.Join(trace, "\n"))
			}
			if strings.Contains(screen, "stat: waiting for hook ") {
				read, err := o.request(follow.StatRequest{Op: "read", Func: s})
				if err != nil || read.Miss {
					t.Fatalf("seed %d: waiting selector %s missing: %v\n%s", seed, s, err, strings.Join(trace, "\n"))
				}
			}
			if !failed {
				requests = requests.change(op, selected, def, stops && !conflict)
			}
			used := map[int]bool{}
			tables := 0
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
				if h.counts != "" {
					requests.markWinners(k, used)
					tables += 1 + strings.Count(h.counts, ", ")
				}
			}
			list := f.run("list")
			for k, h := range keys {
				if deleted := strings.Contains(list+"\n", fmt.Sprintf("%s %s - 0 - deleted\n", k.rule, k.name)); deleted != (h.live && h.counts == "" && h.decided && h.want == "") {
					t.Fatalf("seed %d: %s deleted %t, want %+v\n%s\n%s", seed, k, deleted, h, strings.Join(trace, "\n"), list)
				}
			}
			waiting := 0
			for i, q := range requests {
				if q.count == "" || used[i] {
					continue
				}
				waiting++
				if !q.rule {
					tables++
				}
				row := fmt.Sprintf("%s %s %s 0 - waiting", q.selector.rule, q.selector.name, q.count)
				if !slices.Contains(strings.Split(list, "\n"), row) {
					t.Fatalf("seed %d: missing %s\n%s\n%s", seed, row, strings.Join(trace, "\n"), list)
				}
			}
			if strings.Count(list, " - waiting") != waiting || o.tableCount(o.origins()) != tables {
				t.Fatalf("seed %d: want %d waiting rows and %d tables\n%s\n%s", seed, waiting, tables, strings.Join(trace, "\n"), list)
			}
		}
	}
}

func TestStatSkipExisting(t *testing.T) {
	f := screenTest{"", twoRules, [][2]string{
		{"load ingress rec_pols rec_fib", ""},
		{"add rec_a@later bytes", "stat: waiting for hook rec_a@later"},
		{"add rec_b@later calls", "stat: waiting for hook rec_b@later"},
		{"del rec_b@later", "stat: nothing to stop now, rec_b@later only affects later loads\nstat: deletes waiting rec_b@later (calls)\n" +
			"stat: rec_b@later stays deleted on later loads until added again"},
		// egress has a rule entry that asks for the same.
		{"add rec_* calls --skip-existing", "stat: keeps rec_pols@ingress (bytes)\nstat: keeps rec_pols@egress (calls)\nstat: keeps rec_a@later (bytes)\nstat: keeps rec_b@later (deleted)"},
		{"load later rec_a rec_b rec_c", ""},
		{"load egress rec_pols", ""},
		{"list", "egress rec_pols calls 1 1 counting\ningress rec_fib calls 1 1 counting\ningress rec_pols bytes 1 1 counting\n" +
			"later rec_a bytes 1 1 counting\nlater rec_b - 0 - deleted\nlater rec_c calls 1 1 counting"},
		{"add rec_c@later bytes --skip-existing", "stat: keeps rec_c@later (calls)\nstat: keeps rec_*@* (calls)\nstat: nothing added, every hook that matches rec_c@later is already decided"},
	}}.run(t)
	if o := f.o; len(o.requests) != 5 || o.requests[0].selector.name != "rec_*" {
		t.Errorf("not in front: %+v", o.requests)
	}
}

func TestStatReplace(t *testing.T) {
	screenTest{"", twoRules, [][2]string{
		{"load ingress rec_pols rec_fib", ""},
		{"add rec_fib@ingress calls", ""},
		{"add * calls --replace", "final rec_pols@ingress stat 1 calls 1\nstat: *@* now counts calls"},
		{"list", "ingress rec_fib calls 1 1 counting\ningress rec_pols calls 1 1 counting"},
		{"load egress rec_pols", ""},
		{"add rec_pols bytes calls --replace", "final rec_pols@egress stat 1 calls 1\nfinal rec_pols@ingress stat 1 calls 1\nstat: rec_pols@* now counts bytes, calls"},
		{"exit egress", ""},
		{"add rec_pols@egress calls --replace", "final rec_pols@egress stat 1 calls 1\nfinal rec_pols@egress stat 2 calls 1\nstat: waiting for hook rec_pols@egress"},
		{"add rec_plos calls --replace", "stat: waiting for hook rec_plos@*"},
		{"list", "* rec_plos calls 0 - waiting\negress rec_pols calls 0 - waiting\ningress rec_fib calls 1 1 counting\ningress rec_pols bytes 1 1 counting\ningress rec_pols calls 1 1 counting"},
	}}.run(t)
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

// replaceSetup counts rec_pols of ingress as bytes and rec_fib as calls. A
// waiting request covers egress.
func replaceSetup(t *testing.T) (*fakeLoads, *ownedCounter, *ownedCounter) {
	f := screenTest{"", "", [][2]string{
		{"load ingress rec_pols rec_fib", ""},
		{"add rec_pols@egress sum(1)", "stat: waiting for hook rec_pols@egress"},
		{"add rec_pols@ingress bytes", ""},
		{"add rec_fib@ingress calls", ""},
	}}.run(t)
	return f, f.o.find(counterKey{"rec_pols", "ingress"}), f.o.find(counterKey{"rec_fib", "ingress"})
}

// Without delivery the old counter stays stopped and nothing is added. The
// loads that came meanwhile follow the old requests, with a gap.
func TestStatReplaceUndelivered(t *testing.T) {
	f, old, same := replaceSetup(t)
	o := f.o
	lost := errors.New("client gone")
	_, err := o.request(follow.StatRequest{Op: "add", Func: "rec_*", Stat: "calls", Replace: true, Final: func(follow.StatReply) error {
		f.load("ingress", "rec_pols", "rec_fib")
		f.load("egress", "rec_pols")
		if c := o.find(counterKey{"rec_pols", "egress"}); c != nil {
			t.Errorf("counted under a request that was about to go: %+v", c)
		}
		return lost
	}})
	if !errors.Is(err, lost) || !strings.HasPrefix(err.Error(), "nothing added: final counts not delivered, counter kept stopped") {
		t.Fatal(err)
	}
	if !old.stopped || len(o.stopped) != 1 || len(old.points) != 1 || o.find(same.counterKey) != same || len(same.points) != 2 {
		t.Errorf("old %+v, same %+v", old, same)
	}
	late := o.find(counterKey{"rec_pols", "egress"})
	if late == nil || late.describe() != "sum(1)" || len(late.points) != 1 || late.points[0].gaps != 1 || late.points[0].linkID == 0 {
		t.Errorf("window load: %+v", late)
	}
	const stopped = "rec_pols@ingress holds final counts, run stat del 'rec_pols@ingress' first"
	for _, step := range [][2]string{
		{"list", "egress rec_pols sum(1) 1 1 incomplete\ningress rec_fib calls 2 2 counting\ningress rec_pols bytes 0 1 stopped"},
		{"add rec_* calls --replace", "error: " + stopped},
		{"load ingress rec_pols", ""},
		{"del rec_pols@ingress", "final rec_pols@ingress stat 1 calls 1\nstat: rec_pols@ingress stays deleted on later loads until added again"},
	} {
		if got := f.run(step[0]); got != step[1] {
			t.Errorf("%s:\n%s\nwant:\n%s", step[0], got, step[1])
		}
	}
}

// Only loads that arrived during delivery missed part of the new count.
func TestStatReplaceLoadMeanwhile(t *testing.T) {
	f, old, same := replaceSetup(t)
	_, err := f.o.request(follow.StatRequest{Op: "add", Func: "rec_*", Stat: "calls", Replace: true, Final: func(follow.StatReply) error {
		f.load("ingress", "rec_pols")
		f.load("egress", "rec_pols")
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	for rule, points := range map[string]int{"ingress": 2, "egress": 1} {
		c := f.o.find(counterKey{"rec_pols", rule})
		if c == nil || c == old || c.describe() != "calls" || len(c.points) != points {
			t.Errorf("%s: %+v", rule, c)
		}
	}
	r, err := f.o.request(follow.StatRequest{Op: "read", Func: "rec_pols"})
	if err != nil || !strings.Contains(r.Diagnostic, "status=incomplete") || !strings.Contains(r.Diagnostic, "follow_gaps=2 ") {
		t.Errorf("delivery gaps: %s %v", r.Diagnostic, err)
	}
	if len(f.o.stopped) != 0 || f.o.find(same.counterKey) != same {
		t.Errorf("%+v", f.o)
	}
}

// What can refuse the new counter does so while the old one still counts.
func TestStatReplaceRefused(t *testing.T) {
	f, old, _ := replaceSetup(t)
	f.checking = func(c *ownedCounter, _ injectedLoad) error {
		if c.describe() == "sum(2)" {
			return errors.New("no memory left")
		}
		return nil
	}
	many := " " + strings.TrimSpace(strings.Repeat("calls ", maxCounterTables/2))
	for _, step := range [][2]string{
		{"add rec_pols@ingress sum(2) --replace", `error: nothing replaced: rec_pols@ingress cannot count "sum(2)": no memory left`},
		{"add rec_pols@ingress bogus --replace", ""},
		{"add rec_*@ingress" + many + " --replace", ""},
	} {
		got := f.run(step[0])
		if step[1] != "" && got != step[1] || !strings.HasPrefix(got, "error: ") || strings.Contains(got, "final") {
			t.Errorf("%s:\n%s\nwant:\n%s", step[0], got, step[1])
		}
		if f.o.find(old.counterKey) != old || old.stopped || old.points[0].linkID == 0 || len(f.o.requests) != 3 {
			t.Fatalf("%s changed something: %+v", step[0], f.o)
		}
	}
	// A new failure at the attach leaves a counter that says so.
	f.attaching = func(*ownedCounter, injectedLoad) error { return errors.New("verifier") }
	if got := f.run("add rec_pols@ingress sum(3) --replace"); !strings.HasPrefix(got, "final rec_pols@ingress stat 1 calls 1\n") || !strings.Contains(got, errNoneCounted.Error()) || !strings.Contains(got, "verifier") {
		t.Error(got)
	}
	if got := f.run("list"); !strings.Contains(got, "ingress rec_pols sum(3) 0 - incomplete") {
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

// Each table fits on its own. Together they exceed the expression limit.
func refusedHook(t *testing.T) *fakeLoads {
	t.Helper()
	o, _, err := ruleCounters(t, `[{"program":"p","auto":true,"hook":"h","stat":[
		{"func":"*","count":"sum(ipv4.ttl)"},
		{"func":"h","count":"(a=sum(1),b=sum(2),c=sum(3),d=sum(4),e=sum(5),f=sum(6),g=sum(7),i=sum(8))"}]}]`)
	if err != nil {
		t.Fatal(err)
	}
	f := newFakeLoads(t, o)
	f.load("p", "h")
	return f
}

func TestStatRefusedHook(t *testing.T) {
	o := refusedHook(t).o
	for _, name := range []string{"", "h@p"} {
		r, err := o.request(follow.StatRequest{Op: "read", Func: name, JSON: true})
		if err != nil || !strings.Contains(r.Output, `"status":"incomplete"`) ||
			!strings.Contains(r.Diagnostic, "9 packet expressions") || strings.Contains(r.Diagnostic, "waiting for hook h@p") {
			t.Errorf("%q: %+v %v", name, r, err)
		}
		if name == "" && (strings.Count(r.Output, `"func":"h"`) != 1 || !strings.Contains(r.Output, `"state":"refused"`)) {
			t.Error(r.Output)
		}
	}
	o.refuse(counterKey{"h", "p"}, fmt.Errorf("refused %q\nreason", "h"))
	if r, err := o.request(follow.StatRequest{Op: "read"}); err != nil || !strings.Contains(r.Diagnostic, `refused "h"\nreason`) {
		t.Errorf("%+v %v", r, err)
	}
}

// A refusal is kept until a client has read it, also without a counter.
func TestStatDelRefusalUndelivered(t *testing.T) {
	f := refusedHook(t)
	o := f.o
	if _, err := o.request(follow.StatRequest{Op: "del", Func: "h@p", Final: func(follow.StatReply) error { return errors.New("client gone") }}); err == nil || len(o.counters)+len(o.stopped) != 0 {
		t.Fatal(err, o.counters)
	}
	for i, refused := range []bool{true, false} {
		if got := f.run("del h@p"); strings.Contains(got, "error: ") || strings.Contains(got, "9 packet expressions") != refused {
			t.Errorf("del %d: %s", i+2, got)
		}
	}
}

// A load can wait for the lock while the replacement begins.
func TestStatReplaceEarlierLoad(t *testing.T) {
	f, _, _ := replaceSetup(t)
	o := f.o
	f.live[90] = "egress"
	early := syscallhook.Injection{ProgID: 90, RuleProgram: "egress", Hooks: []inject.LookupHook{{Name: "rec_pols"}}}
	l := loadIdentity(early)
	_, err := o.request(follow.StatRequest{Op: "add", Func: "rec_*", Stat: "calls", Replace: true, Final: func(follow.StatReply) error {
		o.mu.Lock()
		defer o.mu.Unlock()
		o.countLoad(early, l, time.Now())
		return errors.New("client gone")
	}})
	if c := o.find(counterKey{"rec_pols", "egress"}); err == nil || c == nil || len(c.points) != 1 || c.points[0].gaps != 1 {
		t.Errorf("%v %+v", err, c)
	}
}

// Late trouble cannot bring the ended counter back. The error says so.
func TestStatReplaceLateRefusal(t *testing.T) {
	f, old, _ := replaceSetup(t)
	_, err := f.o.request(follow.StatRequest{Op: "add", Func: "rec_pols", Stat: "calls", Replace: true, Final: func(follow.StatReply) error {
		f.o.remembered = maxRememberedHooks + 1
		return nil
	}})
	if err == nil || !strings.HasPrefix(err.Error(), "the counters were deleted, but nothing added: stat add: load history exceeded") {
		t.Error(err)
	}
	if got := f.run("list"); f.o.find(old.counterKey) != nil || len(f.o.stopped) != 0 || !strings.Contains(got, "egress rec_pols sum(1) 0 - waiting") || !strings.Contains(got, "ingress rec_pols - 0 - deleted") {
		t.Error(got)
	}
}

func TestStatFinalKeys(t *testing.T) {
	for _, op := range []string{"read", "del", "add"} {
		for _, top := range []*int{nil, new(1)} {
			o := new(counterOwner)
			f := newFakeLoads(t, o)
			f.load("p", "hook")
			if _, err := o.request(follow.StatRequest{Op: "add", Func: "hook", Stat: "calls by arg:site"}); err != nil {
				t.Fatal(err)
			}
			keys := map[program.StatKey]program.StatSample{{Other: true}: {Calls: []uint64{0}}}
			for i := range 50 {
				keys[program.StatKey{Value: int64(i)}] = program.StatSample{Calls: []uint64{1}}
			}
			o.counters[0].points[0].readStat = func(int) ([]program.StatSample, error) {
				return []program.StatSample{{Keys: keys}}, nil
			}
			req := follow.StatRequest{Op: op, Func: "hook", Top: top}
			if op == "add" {
				req.Replace, req.Stat = true, "bytes"
			}
			var final follow.StatReply
			req.Final = func(r follow.StatReply) error { final = r; return nil }
			r, err := o.request(req)
			if err != nil {
				t.Fatal(err)
			}
			want := 20
			if req.EndsCounters() {
				r, want = final, 50
			}
			if top != nil {
				want = *top
			}
			text := rowsOf(r)
			for i := range 50 {
				key := fmt.Sprintf("hook follow %d 1 -", i)
				if strings.Contains(text, key) != (i < want) {
					t.Fatalf("%s: expected keys 0..%d, mismatch at %d\n%s", op, want-1, i, r.Output)
				}
			}
		}
	}
}

func TestStatFallbackInventory(t *testing.T) {
	o, _, err := ruleCounters(t, `[{"program":"a","auto":true,"hook":"h","stat":[{"func":"x*","count":"calls"},{"func":"y","count":"calls"}]}]`)
	if err != nil {
		t.Fatal(err)
	}
	f := newFakeLoads(t, o)
	f.load("a", "x1")
	_, err = o.request(follow.StatRequest{Op: "del", Func: "x1@a", Final: func(follow.StatReply) error { return errors.New("client gone") }})
	if err == nil || len(o.stopped) != 1 {
		t.Fatal("expected a stopped counter", err)
	}
	o.refused(syscallhook.Refusal{RuleProgram: "a", Program: "a", Outcome: "original_loaded", Reason: "rewrite failed"})
	check := func(hook string) {
		t.Helper()
		list, err := o.request(follow.StatRequest{Op: "read"})
		if err != nil || !strings.Contains(rowsOf(list), hook+" calls 0 - incomplete") || !strings.Contains(list.Diagnostic, "follow_gaps=1 ") {
			t.Errorf("%s: %+v %v", hook, list, err)
		}
	}
	check("x*") // The stopped counter has no row for this load.
	f.load("a", "x2")
	check("y") // Now x2 has a skipped row, but y still missed the load.
}

func TestStatReplaceChecksEachLoad(t *testing.T) {
	for _, when := range []string{"before", "during", "new conflict"} {
		t.Run(when, func(t *testing.T) {
			f, old, _ := replaceSetup(t)
			if when == "before" {
				f.load("ingress", "rec_pols")
			}
			f.checking = func(_ *ownedCounter, l injectedLoad) error {
				if l.id != 1 {
					return errors.New("missing argument")
				}
				if f.last == 1 {
					rule := "ingress"
					if when == "new conflict" {
						rule = "egress"
					}
					f.load(rule, "rec_pols")
				}
				return nil
			}
			got := f.run("add rec_pols calls --replace")
			if !strings.HasPrefix(got, "error: nothing replaced") || !strings.Contains(got, "missing argument") ||
				f.o.find(old.counterKey) != old || old.points[0].linkID == 0 {
				t.Fatalf("old counter must keep counting: %s", got)
			}
		})
	}
}

// A program that the old counter could not count either does not stand in the
// way of a replacement.
func TestStatReplaceUncountedLoad(t *testing.T) {
	f, _, _ := replaceSetup(t)
	refuse := func(_ *ownedCounter, l injectedLoad) error {
		if l.id == 2 {
			return errors.New("missing argument")
		}
		return nil
	}
	f.attaching, f.checking = refuse, refuse
	f.load("ingress", "rec_pols")
	got := f.run("add rec_pols calls --replace")
	if strings.HasPrefix(got, "error") || !strings.Contains(got, "missing argument") {
		t.Fatalf("replace: %s", got)
	}
	if list := f.run("list"); !strings.Contains(list, "ingress rec_pols calls 1 1 incomplete") {
		t.Fatalf("list: %s", list)
	}
}

func TestStatRestoreReportsFailedAttach(t *testing.T) {
	f, _, _ := replaceSetup(t)
	f.attaching = func(*ownedCounter, injectedLoad) error { return errors.New("attach refused") }
	lost := errors.New("client gone")
	_, err := f.o.request(follow.StatRequest{Op: "add", Func: "rec_pols", Stat: "calls", Replace: true, Final: func(follow.StatReply) error {
		f.load("egress", "rec_pols")
		return lost
	}})
	if !errors.Is(err, lost) || !strings.Contains(err.Error(), "rec_pols@egress point 3: attach refused") {
		t.Fatal(err)
	}
}

func TestStatWaitingAdd(t *testing.T) {
	for _, start := range []string{"pattern", "rule", "startup"} {
		t.Run(start, func(t *testing.T) {
			var flags []string
			if start == "startup" {
				flags = []string{"--func", "rec_pols@egress", "--stat", "calls"}
			}
			o, _, err := ruleCounters(t, twoRules, flags...)
			if err != nil {
				t.Fatal(err)
			}
			f := newFakeLoads(t, o)
			if start == "pattern" {
				f.load("ingress", "rec_fib")
				f.run("add rec_* calls")
			}
			if start != "startup" {
				f.run("add rec_pols@egress calls")
			}
			rep, err := o.request(follow.StatRequest{Op: "read", Func: "rec_pols@egress"})
			if err != nil || rep.Miss || !strings.Contains(f.run("list"), "egress rec_pols calls 0 - waiting") {
				t.Errorf("waiting selector missing: %+v %v", rep, err)
			}
			if got := o.tableCount(o.origins()); got != len(o.counters)+1 {
				t.Errorf("charged %d tables for %d counters and one waiting add", got, len(o.counters))
			}
		})
	}
}

func TestStatDelAtRequestLimit(t *testing.T) {
	for _, replace := range []bool{false, true} {
		o := new(counterOwner)
		f := newFakeLoads(t, o)
		f.load("p", "h1", "h2")
		f.run("add h* calls")
		for i := range maxCounterRequests - 1 {
			o.requests = append(o.requests, &counterRequest{selector: counterKey{fmt.Sprintf("h%d", i+3), "x"}})
		}
		if got := f.run("del h3@p"); !strings.Contains(got, errTooManyRequests.Error()) {
			t.Fatalf("pure exclusion at limit: %s", got)
		}
		if replace {
			_, err := o.request(follow.StatRequest{Op: "add", Func: "h*", Stat: "bytes", Replace: true,
				Final: func(follow.StatReply) error { return errors.New("client gone") }})
			if err == nil || len(o.stopped) != 2 {
				t.Fatal(err, o.stopped)
			}
		}
		for _, name := range []string{"h1", "h2"} {
			if got := f.run("del " + name + "@p"); !strings.HasPrefix(got, "final "+name+"@p stat 1 calls 1\n") {
				t.Errorf("replace %t: %s", replace, got)
			}
		}
		if len(o.counters)+len(o.stopped) != 0 {
			t.Error("counters left after del")
		}
	}
}

func TestStatAddAfterRefusal(t *testing.T) {
	f := refusedHook(t)
	o := f.o
	f.exit("p")
	f.run("add h calls --skip-existing")
	if o.issues[counterKey{"h", "p"}] == "" {
		t.Fatal("skip-existing cleared an earlier refusal")
	}
	f.run("add h@p calls")
	if got := f.run("list"); !strings.Contains(got, "p h calls 0 - waiting") {
		t.Error(got)
	}
	f.load("p", "h")
	if got := f.run("list"); !strings.Contains(got, "p h calls 1 1 counting") {
		t.Error(got)
	}
}

func TestStatSkipExistingPattern(t *testing.T) {
	f := newFakeLoads(t, new(counterOwner))
	f.load("ingress", "rec_pols")
	f.run("add rec_* bytes")
	if got := f.run("add *@egress calls --skip-existing"); !strings.Contains(got, "stat: keeps rec_*@* (bytes)") {
		t.Error(got)
	}
}

func TestStatFallbackAfterDel(t *testing.T) {
	f := newFakeLoads(t, new(counterOwner))
	f.load("p", "h1", "h2")
	f.run("add h* calls")
	f.run("add other bytes")
	f.run("del h2@p")
	f.run("del other@p")
	f.run("add waiting@p calls")
	f.o.refused(syscallhook.Refusal{RuleProgram: "p", Program: "p", Outcome: "original_loaded", Reason: "unsupported"})
	got := f.run("list")
	if !strings.Contains(got, "* other bytes 0 - waiting") || !strings.Contains(got, "p waiting calls 0 - incomplete") {
		t.Error(got)
	}
	for name, gaps := range map[string]string{"h2@p": "0", "h1@p": "1", "waiting@p": "1", "*": "1"} {
		r, err := f.o.request(follow.StatRequest{Op: "read", Func: name})
		if err != nil || r.Miss || !strings.Contains(r.Diagnostic, "follow_gaps="+gaps+" ") {
			t.Errorf("%s: %+v %v", name, r, err)
		}
	}
}
