//go:build linux && amd64

package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/takehaya/bpf-ninja/internal/follow"
	"github.com/takehaya/bpf-ninja/pkg/inject"
	"github.com/takehaya/bpf-ninja/pkg/kunai/parser"
	"github.com/takehaya/bpf-ninja/pkg/syscallhook"
	"github.com/urfave/cli/v3"
)

func TestRuleStatPattern(t *testing.T) {
	for _, tc := range []struct {
		pattern, name string
		want          bool
	}{
		{"*", "x", true}, {"x", "xx", false}, {"x", "x", true}, {"x*", "x", true},
		{"x*", "yx", false}, {"*_update", "x_update_y", false}, {"*_update", "x_update", true},
		{"*x*x", "x", false}, {"x*x", "x", false}, {"x**y*z*", "xyz", true},
		{"*a*b*", "ba", false}, {"a?b", "axb", false}, {"a.b", "axb", false},
		{"[xy]*", "x", false}, {"*.*", "a.b", true},
	} {
		if matchesHook(tc.pattern, tc.name) != tc.want {
			t.Errorf("%q against %q: want %t", tc.pattern, tc.name, tc.want)
		}
	}
}

// Run the real flag and config parsers without starting a target.
func ruleCounters(t *testing.T, config string, flags ...string) (*counterOwner, []syscallhook.HookStat, error) {
	t.Helper()
	var o *counterOwner
	var entries []syscallhook.HookStat
	root := newRootCommand()
	root.Command("inject-run").Action = func(_ context.Context, cmd *cli.Command) error {
		var rules []syscallhook.Rule
		var err error
		if config != "" {
			rules, err = syscallhook.ParseConfig(strings.NewReader(config))
			if err != nil {
				return err
			}
		}
		o, entries, err = initialCounters(cmd, rules, t.Logf)
		return err
	}
	err := root.Run(context.Background(), append([]string{"bpf-ninja", "inject-run"}, flags...))
	return o, entries, err
}

func TestRuleStatValidation(t *testing.T) {
	for _, tc := range []struct{ entry, want string }{
		{`{"func":"*","count":"calls","typo":true}`, "unknown field"},
		{`{"func":"*"}`, "func and count"}, {`{"count":"bytes"}`, "func and count"},
		{`{"func":"none","count":"bogus"}`, "unknown column"},
		{`{"func":"*","count":"calls by action"}`, "verdict"},
		{`{"func":"*","count":"calls by @set"}`, "pinned set"},
		{`{"func":"*","count":"calls","arg_filter":"site==2"}`, "unmarshal"},
		{`{"func":"*","count":"calls","arg_filter":["bad"]}`, "--arg-filter"},
		{`{"func":"*","count":"calls","filter":"eth["}`, "--filter"},
		{`{"func":"*","count":"calls","filter":"eth capture headers"}`, "capture clause"},
	} {
		cfg := `[{"program":"p","hook":"h","auto":true,"stat":[` + tc.entry + `]}]`
		if _, _, err := ruleCounters(t, cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.entry, err, tc.want)
		}
	}
}

func TestRuleStatScope(t *testing.T) {
	o, _, err := ruleCounters(t, `[
		{"program":"a","auto":true,"hook":"h","stat":[
			{"func":"*","count":"calls","filter":"eth","arg_filter":["site!=0"]},
			{"func":"*_update","count":"bytes by arg:status.ret","filter":"eth","arg_filter":["site!=0"]},
			{"func":"none","count":"calls"}]},
		{"program":"b","auto":true,"hook":"h"},
		{"program":"c","auto":true,"hook":"h","stat":[{"func":"h_map","count":"calls","filter":"eth","arg_filter":["site!=0"]}]},
		{"program":"d","auto":true,"hook":"h","stat":[{"func":"h_map","count":"bytes"}]}
	]`)
	if err != nil || o == nil || len(o.counters) != 0 {
		t.Fatalf("before load: %+v %v", o, err)
	}
	var log strings.Builder
	o.logf = func(f string, args ...any) { fmt.Fprintf(&log, f+"\n", args...) }
	load := func(rule string) {
		o.onInject(nil)(syscallhook.Injection{RuleProgram: rule, Program: "kernel_name", Hooks: []inject.LookupHook{{Name: "h_map"}, {Name: "h_map_update"}}})
	}
	load("b") // no backfill, even for the same hook name
	load("a")
	load("b")
	load("a")
	load("c")
	load("d")
	if len(o.counters) != 4 || len(o.counters[0].points) != 2 || o.counters[2].rule != "c" || o.counters[3].rule != "d" || len(o.counters[3].req.columns) != 1 || len(o.counters[1].points) != 2 {
		t.Fatalf("unexpected counters: %+v, %s", o.counters, log.String())
	}
	c := o.counters[1]
	if c.name != "h_map_update" || len(c.req.tables) != 2 || len(c.req.tables[0].columns) != 0 || c.req.tables[1].by != "arg:status.ret" || c.expr != "eth" || c.args[0] != "site!=0" {
		t.Fatalf("wrong tables: %+v", c)
	}
	if strings.Count(log.String(), `func "none" matched no generated hook`) != 2 || strings.Contains(log.String(), "refusing") {
		t.Fatal(log.String())
	}
	o.refused(syscallhook.Refusal{RuleProgram: "b", Outcome: "original_loaded"})
	o.refused(syscallhook.Refusal{RuleProgram: "c", Outcome: "original_loaded"})
	if len(o.counters[0].points) != 2 || len(o.counters[2].points) != 2 || len(c.points) != 2 || strings.Count(log.String(), "matched no generated hook") != 2 || strings.Count(log.String(), "do not count this load") != 1 {
		t.Fatal(log.String())
	}
}

func TestRuleStatConflict(t *testing.T) {
	for _, other := range []string{`"filter":"eth"`, `"arg_filter":["site==1"]`} {
		o, _, err := ruleCounters(t, `[{"program":"a","auto":true,"hook":"h","stat":[
			{"func":"*","count":"calls"},{"func":"*_update","count":"bytes",`+other+`}]}]`, "--func", "h_cli", "--stat", "bytes")
		if err != nil {
			t.Fatal(err)
		}
		var log strings.Builder
		o.logf = func(f string, args ...any) { fmt.Fprintf(&log, f+"\n", args...) }
		o.registerLoad(syscallhook.Injection{RuleProgram: "a", Hooks: []inject.LookupHook{{Name: "h_cli"}, {Name: "h_update"}, {Name: "h_other"}}})
		for _, want := range []string{`stat[0] func "*"`, `stat[1] func "*_update"`, "different filters"} {
			if !strings.Contains(log.String(), want) {
				t.Errorf("missing %q in %s", want, log.String())
			}
		}
		if len(o.counters) != 2 || o.counters[0].name != "h_cli" || o.counters[0].req.columns[0].name != "bytes" || o.counters[1].name != "h_other" {
			t.Fatalf("wrong counters %+v", o.counters)
		}
		reply, err := o.request(follow.StatRequest{Op: "read", Func: "*", JSON: true})
		if err != nil || !strings.Contains(reply.Output, `"status":"incomplete"`) || !strings.Contains(reply.Diagnostic, "different filters") {
			t.Fatalf("missing refusal: %+v %v", reply, err)
		}
	}
}

func TestRuleStatLimitAndDelete(t *testing.T) {
	o, _, err := ruleCounters(t, `[{"program":"a","auto":true,"hook":"h","stat":[{"func":"*","count":"calls"},{"func":"*","count":"bytes"}]}]`)
	if err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	o.logf = func(f string, args ...any) { fmt.Fprintf(&log, f+"\n", args...) }
	inj := syscallhook.Injection{RuleProgram: "a"}
	for i := range 129 {
		inj.Hooks = append(inj.Hooks, inject.LookupHook{Name: fmt.Sprintf("h%d", i)})
	}
	o.onInject(nil)(inj)
	if len(o.counters) != 128 || !strings.Contains(log.String(), "256 counter tables") || !strings.Contains(log.String(), "h128") {
		t.Fatal(log.String())
	}
	if _, err := o.request(follow.StatRequest{Op: "del", Func: "h0", Final: func(follow.StatReply) error { return nil }}); err != nil {
		t.Fatal(err)
	}
	o.onInject(nil)(inj)
	if len(o.counters) != 128 || o.counters[127].name != "h128" || len(o.counters[127].points) != 1 || len(o.counters[0].points) != 2 {
		t.Fatalf("deleted hook returned or new hook missed: %s", log.String())
	}
}

func TestRuleStatListing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "listing.json")
	for _, flags := range [][]string{{"--stat", "bogus"}, {"--stat", "calls", "--filter", "eth"}, {"--stat", "calls", "--arg-filter", "site==2"}} {
		if _, _, err := ruleCounters(t, "", append([]string{"--lookups-json", path}, flags...)...); err == nil {
			t.Errorf("accepted %v", flags)
		}
	}
	o, stats, err := ruleCounters(t, "", "--lookups-json", path, "--stat", "calls", "--stat", "(bytes, sum(arg:site))")
	if err != nil || o != nil {
		t.Fatalf("listing: %+v %v", o, err)
	}
	var files injectRunFiles
	var opts syscallhook.Options
	if err := files.writeLookups(path, legacyKinds, stats, &opts); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"p", "q"} {
		opts.OnDiscover(syscallhook.Discovery{Func: name, Type: ebpf.XDP, Lookups: []inject.LookupSite{{MapName: "m"}}})
	}
	opts.OnDiscover(syscallhook.Discovery{Func: "empty", Type: ebpf.XDP})
	data, err := os.ReadFile(path)
	if err != nil || files.err() != nil {
		t.Fatalf("listing: %v %v", err, files.err())
	}
	var listing struct {
		Programs []struct{ Rule json.RawMessage }
	}
	if err := json.Unmarshal(data, &listing); err != nil || len(listing.Programs) != 3 || listing.Programs[2].Rule != nil {
		t.Fatalf("%s: %v", data, err)
	}
	for _, p := range listing.Programs[:2] {
		var rule syscallhook.Rule
		if err := json.Unmarshal(p.Rule, &rule); err != nil || len(rule.Stat) != 2 || rule.Stat[0].Func != "*" || rule.Stat[1].Func != "*" || rule.Stat[0].Count != "calls" || rule.Stat[1].Count != "(bytes, sum(arg:site))" {
			t.Fatalf("bad rule %s: %v", p.Rule, err)
		}
		if _, _, err := ruleCounters(t, "["+string(p.Rule)+"]", "--lookups-json", path, "--stat", "calls"); err == nil {
			t.Fatal("accepted template with rules")
		}
		if _, _, err := ruleCounters(t, "["+string(p.Rule)+"]"); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRuleStatMaxEntries(t *testing.T) {
	o, _, err := ruleCounters(t, `[{"program":"p","hook":"h","auto":true,"stat":[{"func":"*","count":"calls by arg:site max_entries 5"}]}]`)
	if err != nil {
		t.Fatal(err)
	}
	o.registerLoad(syscallhook.Injection{RuleProgram: "p", Hooks: []inject.LookupHook{{Name: "h_map"}}})
	if got := o.counters[0].req.specs()[0].MaxEntries; got != 5 {
		t.Fatal(got)
	}
	add := func(expr string) error {
		_, err := o.request(follow.StatRequest{Op: "add", Func: "h_map", Stat: expr})
		return err
	}
	if err := add("calls by arg:site max_entries 005"); err != nil {
		t.Fatal(err)
	}
	for _, expr := range []string{"calls by arg:site max_entries 6", "calls by arg:site"} {
		if err := add(expr); err == nil || !strings.Contains(err.Error(), "already counts") {
			t.Errorf("%s: %v", expr, err)
		}
	}
	if err := add("calls by arg:site max_entries 0"); err == nil {
		t.Fatal("accepted zero")
	}
}

func TestRuleFirstLoadFallback(t *testing.T) {
	o, _, err := ruleCounters(t, `[
		{"program":"xdp_main","auto":true,"hook":"h","stat":[{"func":"*","count":"calls"}]},
		{"program":"plain","auto":true,"hook":"h"}]`)
	if err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	o.logf = func(f string, args ...any) { fmt.Fprintf(&log, f+"\n", args...) }
	fall := func(rule, outcome string) {
		o.refused(syscallhook.Refusal{RuleProgram: rule, Program: "kernel_name", Outcome: outcome, Reason: "rewrite failed"})
	}
	check := func(selector string, want ...string) {
		t.Helper()
		r, err := o.request(follow.StatRequest{Op: "read", Func: selector})
		if err != nil {
			t.Fatal(err)
		}
		text := strings.Join(strings.Fields(r.Output+r.Diagnostic), " ")
		for _, w := range want {
			if !strings.Contains(text, w) {
				t.Errorf("%q: missing %q in %s", selector, w, text)
			}
		}
	}
	const row = "PID COMMAND PROGRAM FUNC COUNT LOADED CALLS STATE 0 xdp_main * calls 0 - "
	check("", row+"waiting stat", "status=complete", "follow_gaps=0")
	fall("plain", "original_loaded")
	fall("xdp_main", "load_refused")
	check("", row+"waiting stat", "status=complete", "follow_gaps=0")
	if log.Len() != 0 {
		t.Errorf("a rule without entries, or a load that ran nothing, logged %s", log.String())
	}
	for n := 1; n <= 2; n++ {
		fall("xdp_main", "original_loaded")
		gaps := fmt.Sprintf("follow_gaps=%d", n)
		check("", row+"incomplete stat", "status=incomplete", gaps, "rewrite failed")
		check("h@xdp_main", "waiting for hook *@xdp_main", "status=incomplete", gaps)
	}
	const line = `rule "xdp_main": program "kernel_name" loaded without hooks (rewrite failed), its stat entries do not count this load`
	if strings.Count(log.String(), line) != 2 || strings.Contains(log.String(), "matched no generated hook") {
		t.Error(log.String())
	}
	o.onInject(nil)(syscallhook.Injection{RuleProgram: "xdp_main", Hooks: []inject.LookupHook{{Name: "ninja_sessions"}}})
	r, err := o.request(follow.StatRequest{Op: "read"})
	if err != nil || strings.Contains(r.Output, "*") || strings.Count(r.Output, "ninja_sessions") != 1 || !strings.Contains(r.Diagnostic, "follow_gaps=3 ") {
		t.Errorf("%+v %v", r, err)
	}
	r, err = o.request(follow.StatRequest{Op: "read", Func: "*", JSON: true})
	if err != nil || strings.Count(r.Output, `"state":"skipped"`) != 3 || strings.Count(r.Output, `"prog_id":0`) != 3 || strings.Count(r.Output, "rewrite failed") != 2 || strings.Contains(r.Output, `"program_type"`) {
		t.Errorf("%+v %v", r, err)
	}
}

// Deleting an entry reports the loads it missed and ends its gaps. A request
// for several rules covers one that fell back even after another rule matched.
func TestRuleFallbackSelection(t *testing.T) {
	o, _, err := ruleCounters(t, `[
		{"program":"a","auto":true,"hook":"h","stat":[{"func":"x*","count":"calls"},{"func":"y","count":"bytes"}]},
		{"program":"b","auto":true,"hook":"h"}]`)
	if err != nil {
		t.Fatal(err)
	}
	request := func(req follow.StatRequest) (final follow.StatReply) {
		t.Helper()
		if req.Op == "del" {
			req.Final = func(r follow.StatReply) error { final = r; return nil }
		}
		r, err := o.request(req)
		if err != nil {
			t.Fatal(err)
		}
		if req.Op != "del" {
			final = r
		}
		return final
	}
	o.refused(syscallhook.Refusal{RuleProgram: "a", Program: "a", Outcome: "original_loaded"})
	if r := request(follow.StatRequest{Op: "del", Func: "x*@a"}); !strings.Contains(r.Diagnostic, "status=incomplete") || !strings.Contains(r.Diagnostic, "follow_gaps=1") {
		t.Errorf("deletion hid the gap: %+v", r)
	}
	if r := request(follow.StatRequest{Op: "read"}); strings.Contains(r.Output, "x*") || !strings.Contains(r.Output, "bytes") || !strings.Contains(r.Diagnostic, "follow_gaps=1") {
		t.Errorf("wrong rest: %+v", r)
	}
	request(follow.StatRequest{Op: "add", Func: "x1@a", Stat: "calls"})
	if r := request(follow.StatRequest{Op: "read"}); strings.Contains(r.Output, "x*") || !strings.Contains(r.Output, "x1") {
		t.Errorf("a new request revived the deleted entry: %+v", r)
	}
	request(follow.StatRequest{Op: "del", Func: "*@a"})
	if r := request(follow.StatRequest{Op: "read"}); !strings.Contains(r.Diagnostic, "status=complete") {
		t.Errorf("gap without a request: %+v", r)
	}
	request(follow.StatRequest{Op: "add", Func: "z@*", Stat: "calls"})
	o.onInject(nil)(syscallhook.Injection{RuleProgram: "a", Hooks: []inject.LookupHook{{Name: "z"}}})
	before := request(follow.StatRequest{Op: "read", Func: "z"})
	o.refused(syscallhook.Refusal{RuleProgram: "b", Program: "b", Outcome: "original_loaded", Reason: "too large"})
	if r := request(follow.StatRequest{Op: "read", Func: "z"}); !strings.Contains(before.Diagnostic, "follow_gaps=2 ") || !strings.Contains(r.Diagnostic, "follow_gaps=3 ") || !strings.Contains(r.Diagnostic, "too large") {
		t.Errorf("before %+v, after %+v", before, r)
	}
}

// Parse the guide's simple quoted arguments without running a shell or any
// command action. The examples use whole-word quotes and line continuations.
func TestStatDocumentation(t *testing.T) {
	restoreRunGlobals(t)
	for _, lang := range []string{"en", "ja"} {
		data, err := os.ReadFile(filepath.Join("..", "..", "docs", lang, "cli", "stat.md"))
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		text := strings.ReplaceAll(string(data), "\\\n", "")
		for i, block := range strings.Split(text, "```") {
			if i%2 == 0 {
				continue
			}
			for line := range strings.Lines(block) {
				line = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(line), "$ "), "sudo ")
				if !strings.HasPrefix(line, "bpf-ninja ") {
					continue
				}
				n++
				words := csv.NewReader(strings.NewReader(strings.ReplaceAll(line, "'", `"`)))
				words.Comma, words.TrimLeadingSpace = ' ', true
				args, err := words.Read()
				if err != nil {
					t.Fatalf("%s: %s: %v", lang, line, err)
				}
				root := newRootCommand()
				_ = root.Walk(func(c *cli.Command) error { c.Action = parseStatExample; return nil })
				if err := root.Run(t.Context(), args); err != nil {
					t.Errorf("%s: %s: %v", lang, line, err)
				}
			}
		}
		if n == 0 {
			t.Fatalf("no commands in %s", lang)
		}
	}
}

func parseStatExample(_ context.Context, c *cli.Command) error {
	if c == c.Root() {
		opts, err := parseRunOptions(c)
		if err == nil && len(opts.args) > 0 {
			_, err = parser.Parse(strings.Join(opts.args, " "), "", nil)
		}
		return err
	}
	if err := checkCounterFlags(c); err != nil {
		return err
	}
	switch c.Name {
	case "inject-run":
		_, _, err := initialCounters(c, nil, nil)
		return err
	case "add":
		_, err := newCounter(strings.Join(c.StringSlice("func"), " "), c.StringSlice("stat"), c.StringSlice("arg-filter"), c.String("filter"))
		return err
	default:
		_, err := parseSelector(strings.Join(c.Args().Slice(), " "))
		return err
	}
}
