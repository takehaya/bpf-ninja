//go:build linux && amd64

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/takehaya/bpf-ninja/internal/follow"
	"github.com/takehaya/bpf-ninja/internal/program"
	"github.com/takehaya/bpf-ninja/pkg/inject"
	"github.com/takehaya/bpf-ninja/pkg/syscallhook"
)

func TestStatSelector(t *testing.T) {
	for _, name := range []string{"", "@", "h@", "@p", "h@x@y", "1x", "h x"} {
		if _, err := parseSelector(name); err == nil {
			t.Errorf("accepted %q", name)
		}
	}
	for _, name := range []string{"add", "del", "help", "reattach"} {
		s, err := parseSelector(name + "@*")
		if err != nil || !s.matches(counterKey{name, "p"}) {
			t.Fatal(s, err)
		}
	}
	for _, cfg := range []string{
		`[{"program":"a@b","hook":"h","auto":true}]`,
		`[{"program":"x*","hook":"h","auto":true}]`,
		`[{"program":"a","hook":"h","auto":true,"stat":[{"func":"h@a","count":"calls"}]}]`,
	} {
		if _, _, err := ruleCounters(t, cfg); err == nil {
			t.Fatal(cfg)
		}
	}
	o, _, err := ruleCounters(t, "", "--func", "h*@X*p", "--stat", "bytes")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"xdp", "Xdp"} {
		o.onInject(nil)(syscallhook.Injection{RuleProgram: name, Program: "Xdp", Func: "Xdp", Hooks: []inject.LookupHook{{Name: "h"}}})
	}
	if len(o.counters) != 1 || o.counters[0].rule != "Xdp" || len(o.counters[0].points) != 1 {
		t.Fatal(o.counters)
	}
}

func TestStatSelectionLifetime(t *testing.T) {
	var o counterOwner
	add := func(s, stat string) error {
		_, err := o.request(follow.StatRequest{Op: "add", Func: s, Stat: stat})
		if errors.Is(err, errNoneCounted) {
			return nil // these loads have no program ID
		}
		return err
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	prints := 0
	del := func(s string) error {
		return o.del(follow.StatRequest{Op: "del", Func: s, Final: func(follow.StatReply) error { prints++; return nil }})
	}
	load := func(rule string) {
		o.onInject(nil)(syscallhook.Injection{RuleProgram: rule, Hooks: []inject.LookupHook{{Name: "h"}, {Name: "h_miss"}}})
	}
	if del("h@t") == nil || len(o.requests) != 0 {
		t.Fatal("recorded a missing delete")
	}
	must(add("h*", "calls"))
	list, err := o.request(follow.StatRequest{Op: "read", JSON: true})
	if err != nil || !strings.Contains(list.Output, `"state":"waiting"`) || !strings.Contains(list.Output, `"func":"h*"`) {
		t.Fatal(list, err)
	}
	must(del("h@t"))
	load("t")
	if o.find(counterKey{"h", "t"}) != nil {
		t.Fatal("narrow delete ignored")
	}
	must(add("h@t", "bytes"))
	load("x")
	h := o.find(counterKey{"h", "t"})
	miss := o.find(counterKey{"h_miss", "t"})
	if h == nil || h.raw[0] != "bytes" || len(h.points) != 1 || miss == nil || miss.raw[0] != "calls" {
		t.Fatal(h, miss)
	}
	if add("*", "calls") == nil || len(o.counters) != 4 || len(o.requests) != 2 {
		t.Fatal("partial conflicting add")
	}
	must(del("h"))
	load("new")
	if len(o.counters) != 3 || o.find(counterKey{"h", "new"}) != nil {
		t.Fatal("new program re-enabled deleted hook")
	}
	must(add("h", "calls"))
	must(add("h@t", "calls"))
	load("t")
	current := o.find(counterKey{"h", "t"})
	if len(o.counters) != 6 || current == nil || current == h || current.id == h.id || len(current.points) != 2 || current.raw[0] != "calls" || o.find(miss.counterKey) != miss {
		t.Fatal("wrong lifetime", current)
	}
	must(del("h*"))
	must(add("*@waiting", "calls"))
	must(del("*@waiting"))
	load("waiting")
	if len(o.counters) != 0 || prints != 4 || del("*@waiting") == nil {
		t.Fatal(o.counters, prints)
	}
}

func TestStatInventoryAndRows(t *testing.T) {
	var o counterOwner
	req := follow.StatRequest{Op: "add", Func: "h@x", Stat: "calls by ipv4.dst", MoreStats: []string{"bytes by ipv4.dst max_entries 3"}, Args: []string{"site==1"}, Filter: "eth/ipv4"}
	if _, err := o.request(req); err != nil {
		t.Fatal(err)
	}
	o.registerLoad(syscallhook.Injection{RuleProgram: "x", Hooks: []inject.LookupHook{{Name: "h"}}})
	c := o.counters[0]
	for i := range 2 {
		p := o.point(c, uint32(42+i), ebpf.XDP)
		p.load = injectedLoad{rule: "x", entry: "entry_x", name: "short", kind: ebpf.XDP, loaded: 123 * time.Nanosecond}
		if i == 0 {
			p.state = statGone
		} else {
			p.linkID = 1
		}
		p.readStat = func(int) ([]program.StatSample, error) {
			samples := make([]program.StatSample, 2)
			for j := range samples {
				samples[j].Keys = map[program.StatKey]program.StatSample{
					{Value: 1}:    {Calls: []uint64{uint64(i + 2)}, Columns: [][]uint64{{128}}, Missing: [][]uint64{{0}}},
					{Other: true}: {Calls: []uint64{1}, Columns: [][]uint64{{64}}, Missing: [][]uint64{{0}}},
				}
			}
			return samples, nil
		}
	}
	o.refuse(counterKey{"h", "z_other"}, fmt.Errorf("wrong rule"))
	read := func(s string) string {
		r, err := o.request(follow.StatRequest{Op: "read", Func: s, PID: 12, Command: "./loader", JSON: true})
		if err != nil {
			t.Fatal(err)
		}
		return r.Output
	}
	list := read("")
	dec := json.NewDecoder(strings.NewReader(list))
	for i := range 2 {
		var table inventoryRow
		if err := dec.Decode(&table); err != nil {
			t.Fatal(err)
		}
		if table.Type != "table" || table.PID != 12 || table.Command != "./loader" || table.Program != "x" || table.Func != "h" || table.Counter != c.id || table.Stat != i+1 || table.State != "counting" || table.Count != c.raw[i] || table.Loaded != 1 || table.Calls.Cmp(big.NewInt(7)) != 0 || table.Filter != req.Filter || table.Args[0] != "site==1" || table.MaxEntries != []int{16384, 3}[i] {
			t.Fatal(list)
		}
	}
	rows := read("h@x")
	if strings.Contains(rows, "delta") || strings.Contains(rows, "interval_ms") || !strings.Contains(rows, `"status":"complete"`) || strings.Count(rows, `"type":"stat"`) != 12 || strings.Count(rows, `"other":true`) != 4 {
		t.Fatal(rows)
	}
	dec = json.NewDecoder(strings.NewReader(rows))
	for i := range 12 {
		var row statRowJSON
		if err := dec.Decode(&row); err != nil || row.PID != 12 || row.Program != "x" || row.Counter != c.id || row.Func != "h" || row.Point != 1+i/3%2 || row.Stat != 1+i/6 || row.LoadNS != 123 || row.KernelName != "short" || row.Entry != "entry_x" || row.ProgramType != "XDP" {
			t.Fatal(err, rows)
		}
	}
	miss, err := o.request(follow.StatRequest{Op: "read", Func: "h@entry_x"})
	if err != nil || !miss.Miss || miss.Output != "" || !strings.Contains(miss.Diagnostic, "COMMAND") {
		t.Fatal(miss, err)
	}
}

func TestStatLiveTablePreflight(t *testing.T) {
	var o counterOwner
	inj := syscallhook.Injection{RuleProgram: "x"}
	for i := range 257 {
		inj.Hooks = append(inj.Hooks, inject.LookupHook{Name: fmt.Sprintf("h%d", i)})
	}
	o.onInject(nil)(inj)
	if _, err := o.request(follow.StatRequest{Op: "add", Func: "h*", Stat: "calls"}); err == nil || len(o.requests) != 0 || len(o.counters) != 0 {
		t.Fatal("partial admission", err)
	}
	if _, err := o.request(follow.StatRequest{Op: "add", Func: "h3*", Stat: "calls"}); !errors.Is(err, errNoneCounted) {
		t.Fatal(err)
	}
	if _, err := o.request(follow.StatRequest{Op: "add", Func: "h*", Stat: "bytes"}); err == nil || len(o.counters) != 11 {
		t.Fatal("conflict", err)
	}
}

func TestStatConflictWithRule(t *testing.T) {
	o, _, err := ruleCounters(t, `[{"program":"p","auto":true,"hook":"h","stat":[{"func":"h","count":"calls"}]}]`)
	if err != nil {
		t.Fatal(err)
	}
	o.onInject(nil)(syscallhook.Injection{RuleProgram: "p", Hooks: []inject.LookupHook{{Name: "h"}, {Name: "h2"}}})
	if _, err := o.request(follow.StatRequest{Op: "add", Func: "*", Stat: "bytes"}); err == nil || len(o.requests) != 1 || len(o.counters) != 1 {
		t.Fatal("changed a subset of a conflicting request", err)
	}
}

func TestStatFallbackBeforeInjection(t *testing.T) {
	o, _, err := ruleCounters(t, "", "--func", "h@p", "--stat", "calls")
	if err != nil {
		t.Fatal(err)
	}
	o.refused(syscallhook.Refusal{RuleProgram: "p", Outcome: "original_loaded", Reason: "rewrite failed"})
	o.onInject(nil)(syscallhook.Injection{RuleProgram: "p", Hooks: []inject.LookupHook{{Name: "h"}}})
	r, err := o.request(follow.StatRequest{Op: "read", Func: "h@p", JSON: true})
	if err != nil || !strings.Contains(r.Output, "rewrite failed") || !strings.Contains(r.Output, `"follow_gaps":2`) {
		t.Fatal(r, err)
	}
}

func TestStatTopFlags(t *testing.T) {
	for _, args := range [][]string{
		{"stat", "--top", "-1", "h@*"},
		{"stat", "--json", "--top", "2", "h@*"},
		{"stat", "del", "h@*", "--top", "-2"},
		{"stat", "--top", "0", "del", "--json", "h@*"},
		{"stat", "reattach", "--top", "2"},
		{"stat", "add", "--func", "h@*", "--stat", "calls", "--top", "1"},
	} {
		_, _, err := runRoot(t, args...)
		if err == nil || !strings.Contains(err.Error(), "--top") {
			t.Errorf("%v: %v", args, err)
		}
	}
}

func TestStatWaitingOverlap(t *testing.T) {
	var o counterOwner
	add := func(selector, expr string) {
		t.Helper()
		if _, err := o.request(follow.StatRequest{Op: "add", Func: selector, Stat: expr}); err != nil {
			t.Fatal(err)
		}
	}
	del := func(selector string) {
		t.Helper()
		s, err := parseSelector(selector)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := o.remove(s); err != nil {
			t.Fatal(err)
		}
	}
	add("h*", "calls by ipv4.dst")
	del("h@x")
	add("h*", "calls by ipv4.dst")
	if n := o.tableCount(o.origins()); n != 1 {
		t.Errorf("repeated waiting add reserved %d tables", n)
	}
	add("h@x", "calls by ipv4.dst max_entries 16384")
	del("h*@x")
	add("*@x", "bytes")
	for _, rule := range []string{"x", "y"} {
		o.onInject(nil)(syscallhook.Injection{RuleProgram: rule, Hooks: []inject.LookupHook{{Name: "h"}}})
	}
	if o.tableCount(o.origins()) != 2 || o.find(counterKey{"h", "x"}).raw[0] != "bytes" || o.find(counterKey{"h", "y"}).raw[0] != "calls by ipv4.dst" {
		t.Fatal(o.requests, o.counters)
	}
}

func TestStatGlobalFlags(t *testing.T) {
	for _, tc := range []struct{ args, want string }{
		{"--arg-filter site==99 stat add --func rec --stat calls", `"stat" stat add --arg-filter ...`},
		{"--func rec --stat calls stat add", `"stat" stat add --func ...`},
		{"--stat calls stat add --func rec", `"stat" stat add --stat ...`},
		{"--json stat", `"stat" stat --json`},
		{"--json stat rec", `"stat" stat --json`},
		{"--json stat del rec", `"stat" stat del --json`},
		{"--json stat reattach", `"stat" stat reattach --json`},
		{"--top 3 stat rec", `"stat" stat --top ...`},
		{"--top -1 stat --json rec", `"stat" stat --top ...`},
		{"--top 3 stat del rec", `"stat" stat del --top ...`},
		{"--func rec inject-run -- true", `"inject-run" inject-run --func ...`},
		{"--arg-filter site==1 inject-run --func rec --stat calls -- true", `"inject-run" inject-run --arg-filter ...`},
		{"--mode exit stat", "--mode is unavailable with bpf-ninja stat"},
		{"--record-ident stat del rec", "--record-ident is unavailable with bpf-ninja stat del"},
		{"--record-ident inject-run --func rec --stat calls -- true", "--record-ident is unavailable with bpf-ninja inject-run"},
		{"--mode exit stat del rec", "--mode is unavailable with bpf-ninja stat del"},
		{"--func rec stat reattach", "--func is unavailable with bpf-ninja stat reattach"},
		{"--top 3 stat reattach", "--top is unavailable with bpf-ninja stat reattach"},
		{"--mode exit inject-run -- true", "--mode is unavailable with bpf-ninja inject-run"},
		{"stat add --func rec --stat bytes by arg:site", "stat add takes no positional arguments. Quote the whole expression, for example --stat 'bytes by arg:site'"},
		{"stat --json add --func rec --stat calls", "--json with stat add needs --replace, which prints final counts"},
		{"stat add --func rec --stat calls --replace --skip-existing", "--skip-existing cannot be combined with --replace"},
	} {
		want := tc.want
		if want[0] == '"' {
			before, spelling, _ := strings.Cut(want, " ")
			flag := strings.TrimSuffix(spelling, " ...")
			want = flag[strings.LastIndex(flag, "--"):] + " is given before " + before + " and would be ignored, write: bpf-ninja " + spelling
		}
		if _, _, err := runRoot(t, strings.Fields(tc.args)...); err == nil || err.Error() != want {
			t.Errorf("%s:\n%v\nwant:\n%s", tc.args, err, want)
		}
	}
}
