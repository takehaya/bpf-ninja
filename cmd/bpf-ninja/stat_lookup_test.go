package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf/btf"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/hookabi"
)

func TestStatLookupHooksFile(t *testing.T) {
	const hooks = `{"hooks":[
        {"name":"custom","kind":"typed","map":"sessions","when":"hit","sites":[{"kind":"lookup"}]},
        {"name":"custom_miss_","kind":"typed","map":"sessions","when":"miss","sites":[{"kind":"lookup"}]},
        {"name":"other","kind":"typed","map":"other","when":"hit","sites":[{"kind":"lookup"}]},
        {"name":"update","kind":"typed","map":"sessions","when":"any","sites":[{"kind":"update"}]},
        {"name":"ninja_any","kind":"generic","when":"any","sites":[{"map":"outer","kind":"lookup"}]},
        {"name":"single","kind":"dispatch","sites":[{"map":"pols","kind":"lookup"}]}
    ]}`
	var prog siteHooksProg
	if err := json.Unmarshal([]byte(hooks), &prog); err != nil {
		t.Fatal(err)
	}
	if got, err := lookupHooks(prog, "sessions"); err != nil || got != (lookupNames{"custom", "custom_miss_"}) {
		t.Fatalf("%v %v", got, err)
	}
	for _, name := range []string{"outer", "pols"} {
		if _, err := lookupHooks(prog, name); err == nil || !strings.Contains(err.Error(), "value!=null") || !strings.Contains(err.Error(), "value==null") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestStatLookupNames(t *testing.T) {
	if d := defaultLookupNames("foo.bar-1"); d.hit != "ninja_foo_bar_1" || d.miss != "ninja_foo_bar_1_miss" {
		t.Fatal(d)
	}
	for _, tc := range []struct {
		hit, miss, tag bool
		want           string
	}{
		{true, true, true, "hit miss"}, {false, true, true, "miss"}, {true, false, true, "hit"}, {true, true, false, ""},
	} {
		var types []btf.Type
		add := func(name string, hit bool) {
			ptr := &btf.Pointer{Target: &btf.Void{}}
			u32 := &btf.Int{Name: "u32", Size: 4}
			proto := &btf.FuncProto{Return: u32, Params: []btf.FuncParam{{Name: "ctx", Type: ptr}, {Name: "site", Type: u32}, {Name: "key", Type: ptr}}}
			if hit {
				proto.Params = append(proto.Params, btf.FuncParam{Name: "value", Type: ptr})
			}
			fn := &btf.Func{Name: name, Type: proto, Linkage: btf.GlobalFunc}
			if tc.tag {
				fn.Tags = []string{hookabi.HookTag}
			}
			types = append(types, fn)
		}
		if tc.hit {
			add("ninja_sessions", true)
		}
		// Without a miss hook this is the hit of map sessions_miss.
		add("ninja_sessions_miss", !tc.miss)
		b, err := btf.NewBuilder(types, nil)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := b.Marshal(nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		spec, err := btf.LoadSpecFromReader(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		l := lookupStats{name: "sessions", roles: map[string]string{}}
		ts, _, err := l.programTargets(&attach.ProgInfo{Spec: spec}, "", nil, false)
		var roles []string
		for _, target := range ts {
			roles = append(roles, l.roles[target.FuncName])
		}
		if strings.Join(roles, " ") != tc.want || (err != nil) != (tc.want == "") {
			t.Errorf("%+v: %v, %v", tc, roles, err)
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

func TestStatLookupOutput(t *testing.T) {
	var out, stderr bytes.Buffer
	o := statOutput{stdout: &out, stderr: &stderr, lookup: &lookupStats{"sessions", map[string]string{"a": "hit", "b": "miss"}}}
	r := &statReading{hasPrev: true, rows: []statRowReading{
		{point: 1, progID: 42, funcName: "a", state: statFollow, calls: statNumbers(3, 1), misses: statNumbers(1, 0)},
		{point: 2, progID: 43, funcName: "b", state: statFollow, calls: statNumbers(4, 0)},
		{point: 3, progID: 42, funcName: "b", state: statNoFollow, calls: statNumbers(1, 1)},
		{point: 4, progID: 44, funcName: "a", state: statFollow, calls: statNumbers(2, 0)},
		{point: 5, progID: 45, funcName: "a", state: statFollow, calls: statNumbers(1, 0)},
		{point: 6, progID: 45, funcName: "b", state: statFollow, calls: statNumbers(0, 0), followGaps: statNumbers(1, 0)},
	}}
	pairs := o.lookups(r)
	if got := fmt.Sprint(lookupTable(pairs, false)[1:]); got != "[[1,3 42 sessions nofollow 3 1 1 1 75.00%* 50.00%*] [2 43 sessions follow - - 4 0 - -] [4 44 sessions follow 2 0 - - - -] [5,6 45 sessions follow 1 0 0 0 100.00%* -]]" {
		t.Fatal(got)
	}
	if got := lookupTable(pairs, true); len(got) != 4 || !slices.Equal(got[1][4:], []string{"4", "1", "1", "1", "80.00%*", "50.00%*"}) {
		t.Fatal(got)
	}
	for _, want := range []string{"recursion_misses", "no miss hook", "no hit hook", "follow gaps"} {
		if !strings.Contains(stderr.String(), want) {
			t.Error(stderr.String())
		}
	}
	o.json, o.sumProgs = true, true
	if err := o.reading(r); err != nil {
		t.Fatal(err)
	}
	if strings.Count(out.String(), `"type":"stat"`) != 6 || strings.Count(out.String(), `"type":"lookup"`) != 4 || !strings.Contains(out.String(), `"hit_rate":{"total":0.75,"delta":0.5}`) || !strings.Contains(out.String(), `"hit":null`) {
		t.Fatal(out.String())
	}
}
