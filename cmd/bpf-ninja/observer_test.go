package main

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/urfave/cli/v3"

	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/hook"
	"github.com/takehaya/bpf-ninja/internal/output"
	"github.com/takehaya/bpf-ninja/internal/program"
)

// withRootCommand parses args with the real root flags and runs fn in
// place of the root action, returning what fn wrote and its error.
func withRootCommand(t *testing.T, args []string, fn func(cmd *cli.Command) error) (stdout, stderr string, err error) {
	t.Helper()
	app := newRootCommand()
	app.Action = func(_ context.Context, cmd *cli.Command) error { return fn(cmd) }
	return captureStdio(t, func() error {
		return app.Run(context.Background(), append([]string{"bpf-ninja"}, args...))
	})
}

func TestValidateListingFlags(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string // "" = accepted
	}{
		{nil, ""},
		{[]string{"--json", "--list-progs"}, ""},
		{[]string{"--json", "--list-funcs"}, ""},
		{[]string{"--json", "--list-params"}, ""},
		{[]string{"--json", "--stat", "calls"}, ""},
		{[]string{"--json", "--lookup-stats", "sessions"}, ""},
		{[]string{"--list-progs", "--list-maps", "--lookups-json", "l.json"}, ""},
		{[]string{"--json", "--list-maps", "--lookups-json", "l.json"}, "--json only applies to --list-progs / --list-funcs / --list-params / --stat / --lookup-stats"},
		{[]string{"--list-maps", "--lookups-json", "l.json"}, "--list-maps needs --list-progs"},
		{[]string{"--list-funcs", "--list-maps"}, "--list-maps needs --list-progs"},
		{[]string{"--list-progs", "--lookups-json", "l.json"}, "--lookups-json needs --list-maps"},
	} {
		_, _, err := withRootCommand(t, tc.args, validateListingFlags)
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || err.Error() != tc.want) {
			t.Errorf("%v: got %v, want %q", tc.args, err, tc.want)
		}
	}
}

// TestCaptureStages pins how --mode and the positional filters become
// capture stages, and the filter lines --verbose logs for them.
func TestCaptureStages(t *testing.T) {
	for _, tc := range []struct {
		name    string
		args    []string
		want    []program.Stage
		verbose string
	}{
		{"single mode joins the words", []string{"--mode", "exit", "tcp", "port", "80"},
			[]program.Stage{{IsFexit: true, Expr: "tcp port 80"}}, "filter: tcp port 80\n"},
		{"single mode without a filter", nil,
			[]program.Stage{{}}, ""},
		{"two modes take one filter each", []string{"--mode", "entry", "a b", "--mode", "exit", "c"},
			[]program.Stage{{Expr: "a b"}, {IsFexit: true, Expr: "c"}}, "entry filter: a b\nexit filter: c\n"},
		{"two modes without filters", []string{"--mode", "exit", "--mode", "entry"},
			[]program.Stage{{IsFexit: true}, {}}, "exit filter: \nentry filter: \n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, verbose := range []bool{false, true} {
				args, wantLog := tc.args, ""
				if verbose {
					args, wantLog = append([]string{"-v"}, tc.args...), tc.verbose
				}
				var got []program.Stage
				_, stderr, err := withRootCommand(t, args, func(cmd *cli.Command) error {
					o, err := parseModes(cmd)
					if err != nil {
						return err
					}
					got = captureStages(cmd, o)
					return nil
				})
				if err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(got, tc.want) {
					t.Errorf("stages = %+v, want %+v", got, tc.want)
				}
				if stderr != wantLog {
					t.Errorf("verbose=%v: stderr = %q, want %q", verbose, stderr, wantLog)
				}
			}
		})
	}
}

// TestListProgsTarget pins both renderings of one --list-progs target
// without --list-funcs / --list-maps: the indented stderr tree and the
// JSON entry.
func TestListProgsTarget(t *testing.T) {
	info := &attach.ProgInfo{ProgID: 10, FuncName: "xdp_main"}
	progs := []attach.ReachableProgram{
		{ProgID: 11, ProgName: "tail_a", Via: "prog_array", Keys: []uint32{0, 1, 2}, Depth: 1, ParentID: 10},
		{ProgID: 12, ProgName: "tail_b", Via: "devmap", Keys: []uint32{5}, Depth: 2, ParentID: 11},
		{ProgID: 13, ProgName: "tail_c", Via: "prog_array", Keys: []uint32{3, 7}, Depth: 1, ParentID: 10},
	}

	stdout, stderr, _ := captureStdio(t, func() error {
		printProgsTarget(info, progs, false, nil)
		return nil
	})
	wantText := "id=10     xdp_main\n" +
		"  id=11     tail_a (prog_array[0-2])\n" +
		"    id=12     tail_b (devmap[5])\n" +
		"  id=13     tail_c (prog_array[3,7])\n"
	if stdout != "" || stderr != wantText {
		t.Errorf("stdout = %q\nstderr:\n%s\nwant:\n%s", stdout, stderr, wantText)
	}

	got, err := json.Marshal(progsTargetToJSON(info, progs, false, nil))
	if err != nil {
		t.Fatal(err)
	}
	wantJSON := `{"id":10,"func":"xdp_main","reachable":[` +
		`{"id":11,"name":"tail_a","via":"prog_array","keys":[0,1,2],"depth":1,"parent":10},` +
		`{"id":12,"name":"tail_b","via":"devmap","keys":[5],"depth":2,"parent":11},` +
		`{"id":13,"name":"tail_c","via":"prog_array","keys":[3,7],"depth":1,"parent":10}]}`
	if string(got) != wantJSON {
		t.Errorf("json = %s\nwant   %s", got, wantJSON)
	}
	if got, _ := json.Marshal(progsTargetToJSON(info, nil, false, nil)); string(got) != `{"id":10,"func":"xdp_main","reachable":[]}` {
		t.Errorf("json without reachable programs = %s", got)
	}
}

// TestListParams pins where --list-params writes: the text form on
// stderr, the --json form as one array on stdout.
func TestListParams(t *testing.T) {
	targets := []attach.Target{memberListTarget(), hookTarget("ninja_pol", 7)}
	var wantText bytes.Buffer
	var wantJSON []paramsTargetJSON
	for _, target := range targets {
		jt := paramsToJSON(target, false, attach.DefaultMembersDepth)
		printParams(&wantText, jt)
		wantJSON = append(wantJSON, jt)
	}
	list := func(cmd *cli.Command) error { return listParams(cmd, targets) }

	stdout, stderr, err := withRootCommand(t, []string{"--list-params"}, list)
	if err != nil || stdout != "" || stderr != wantText.String() {
		t.Errorf("text: err=%v stdout=%q stderr:\n%s\nwant:\n%s", err, stdout, stderr, wantText.String())
	}

	stdout, stderr, err = withRootCommand(t, []string{"--list-params", "--json"}, list)
	if err != nil || stderr != "" {
		t.Fatalf("json: err=%v stderr=%q", err, stderr)
	}
	var got []paramsTargetJSON
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("json: %v\n%s", err, stdout)
	}
	if !reflect.DeepEqual(got, wantJSON) {
		t.Errorf("json = %+v\nwant   %+v", got, wantJSON)
	}
}

// TestResolveArgFilters pins the per-target resolution of --arg-filter:
// nothing without the flag, one entry per target with it, and errors
// that name the target.
func TestResolveArgFilters(t *testing.T) {
	targets := []attach.Target{hookTarget("ninja_pol", 1), hookTarget("ninja_fwd", 2)}
	resolve := func(args ...string) (*argFilters, error) {
		var af *argFilters
		_, _, err := withRootCommand(t, args, func(cmd *cli.Command) error {
			var err error
			af, err = resolveArgFilters(cmd, targets, nil, nil)
			return err
		})
		return af, err
	}

	af, err := resolve()
	if err != nil || af.perTarget != nil || len(af.plainExprs) != 0 || len(af.setRefs) != 0 {
		t.Fatalf("no --arg-filter: %+v, %v", af, err)
	}
	if tf, err := af.resolve(targets[0]); err != nil || len(tf.Args) != 0 || len(tf.Sets) != 0 {
		t.Fatalf("resolve without --arg-filter: %+v, %v", tf, err)
	}

	af, err = resolve("--arg-filter", "site==2")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(af.plainExprs, []string{"site==2"}) || len(af.setRefs) != 0 || len(af.perTarget) != len(targets) {
		t.Fatalf("plain filter: %+v", af)
	}
	for i, tf := range af.perTarget {
		if len(tf.Args) != 1 || tf.Args[0].ParamName != "site" || tf.Args[0].Value != 2 {
			t.Errorf("target %d filters = %+v", i, tf)
		}
	}

	for _, expr := range []string{"nosuch==1", "@missing"} {
		_, err := resolve("--arg-filter", expr)
		if err == nil || !strings.HasPrefix(err.Error(), "func ninja_pol (id=1): ") {
			t.Errorf("--arg-filter %s: err = %v, want it to name the first target", expr, err)
		}
	}
}

// TestObserverOutputConfig pins the writer layout of a capture without
// records: the hook's verdict names on exit, raw return values once
// --func names the capture point, and the gated flag.
func TestObserverOutputConfig(t *testing.T) {
	h, ok := hook.ByName(hook.KindXDP)
	if !ok {
		t.Fatal("no xdp hook")
	}
	for _, tc := range []struct {
		name       string
		args       []string
		isFexit    bool
		multiPoint bool
		want       func() output.Config
	}{
		{"entry", nil, false, false, func() output.Config { return outputConfigFor(h, false) }},
		{"entry with func", []string{"--func", "f"}, false, false, func() output.Config { return outputConfigFor(h, false) }},
		{"exit", nil, true, false, func() output.Config { return outputConfigFor(h, true) }},
		{"gated", nil, true, true, func() output.Config {
			cfg := outputConfigFor(h, true)
			cfg.MultiPoint = true
			return cfg
		}},
		{"exit with func", []string{"--func", "f"}, true, false, func() output.Config {
			cfg := outputConfigFor(h, true)
			cfg.RawReturn = true
			cfg.Actions = []output.ActionName{{Value: 0, Name: "return:0x00000000"}}
			return cfg
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got output.Config
			_, stderr, err := withRootCommand(t, append([]string{"-v"}, tc.args...), func(cmd *cli.Command) error {
				r := &observerRun{cmd: cmd, opts: &runOptions{isFexit: tc.isFexit}}
				got = r.outputConfig(h, tc.multiPoint, nil, &program.Probe{})
				return nil
			})
			if err != nil || stderr != "" {
				t.Fatalf("err=%v stderr=%q", err, stderr)
			}
			if want := tc.want(); !reflect.DeepEqual(got, want) {
				t.Errorf("config = %+v\nwant     %+v", got, want)
			}
		})
	}
}
