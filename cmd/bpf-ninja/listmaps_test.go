package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/takehaya/bpf-ninja/internal/attach"
)

func TestMatchLoadCalls(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lookups.json")
	// Two loads of entry: the last one counts.
	data := `{"version":1,"programs":[{"func":"entry","calls":[]},{"func":"entry","calls":[
		{"kind":"lookup","pc":6,"map":"stats","func":"entry","file":"p.c","line":29},
		{"kind":"lookup","pc":9,"map":"flows","func":"classify","file":"p.c","line":11,"reason":"function has no context parameter"},
		{"kind":"lookup","pc":30,"map":"ids","func":"classify","file":"p.c","line":16,"reason":"sockhash has no typed hook","generic":true},
		{"kind":"update","pc":20,"map":"flows","func":"classify","file":"p.c","line":14,"reason":"context is not held in a callee-saved register or an 8-byte slot at the site"},
		{"kind":"update","pc":25,"map":"flows","func":"classify","file":"p.c","line":14,"reason":"R1 is not a direct map reference in this basic block","generic":true}]}]}`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	load, err := readLoadCalls(path)
	if err != nil {
		t.Fatal(err)
	}
	maps := attach.ProgMaps{Funcs: []attach.FuncMaps{
		{Name: "entry", Calls: []string{"classify"}, Maps: []attach.MapUse{
			{MapName: "stats", MapType: ebpf.Array, Op: attach.MapOpLookup, Inlined: true, File: "p.c", Line: 29},
			{MapID: 9, MapName: "jmp", MapType: ebpf.ProgramArray, Op: attach.MapOpTailCall, File: "p.c", Line: 35},
			{MapID: 10, MapName: "alt", MapType: ebpf.ProgramArray, Op: attach.MapOpTailCall, File: "p.c", Line: 36},
		}},
		{Name: "classify", Maps: []attach.MapUse{
			{MapName: "flows", MapType: ebpf.Hash, Op: attach.MapOpLookup, File: "p.c", Line: 11},
			{MapName: "flows", MapType: ebpf.Hash, Op: attach.MapOpUpdate, File: "p.c", Line: 14},
			{MapName: "flows", MapType: ebpf.Hash, Op: attach.MapOpUpdate, File: "p.c", Line: 14},
			{MapName: "flows", MapType: ebpf.Hash, Op: attach.MapOpUpdate, File: "p.c", Line: 14}, // dropped at load
			{MapName: "ids", MapType: ebpf.Hash, Op: attach.MapOpLookup, File: "p.c", Line: 16},
		}},
	}}
	n := nodeMaps{maps: maps, sites: matchLoadCalls(maps, load["entry"])}
	// Two maps reach next_stage: each keeps its own keys.
	children := []attach.ReachableProgram{{ProgID: 3, ProgName: "next_stage", Via: "tailcall", MapID: 9, Keys: []uint32{0, 1, 7},
		Maps: []attach.MapKeys{{MapID: 9, Keys: []uint32{0, 1}}, {MapID: 10, Keys: []uint32{7}}}}}
	tree := progNode(2, "entry", "", n, children, func(c attach.ReachableProgram, edge string) treeNode {
		return progNode(c.ProgID, c.ProgName, edge, nodeMaps{maps: attach.ProgMaps{Funcs: []attach.FuncMaps{{Name: "next_stage"}}}}, nil, nil)
	})
	var out strings.Builder
	printTree(&out, tree)
	want := `prog 2  entry
├─ func entry  (calls: classify)
│  ├─ map stats  Array         lookup     p.c:29  ✓ injectable  (inlined, pc 6)
│  ├─ map jmp    ProgramArray  tail_call  p.c:35  → prog 3
│  └─ map alt    ProgramArray  tail_call  p.c:36  → prog 3
├─ func classify
│  ├─ map flows  Hash          lookup     p.c:11  ✗ function has no context parameter  (pc 9)
│  ├─ map flows  Hash          update     p.c:14  ✗ context is not held in a callee-saved register or an 8-byte slot at the site  (pc 20)
│  ├─ map flows  Hash          update     p.c:14  ✓ injectable (generic hook)  (pc 25)
│  ├─ map flows  Hash          update     p.c:14  ? not in the lookups file
│  └─ map ids    Hash          lookup     p.c:16  ✓ injectable (generic hook)  (pc 30)
└─ prog 3  next_stage  (tail call: jmp[0-1], alt[7])
   └─ func next_stage
`
	if out.String() != want {
		t.Errorf("tree:\n%s\nwant:\n%s", out.String(), want)
	}
	if uses := mapsToJSON(n)[0].Uses; uses[0].Site == nil || *uses[0].Site != 6 || uses[1].Site != nil {
		t.Errorf("JSON uses = %+v", uses)
	}
	if err := os.WriteFile(path, []byte(`{"version":4,"programs":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readLoadCalls(path); err != nil {
		t.Errorf("version 4: %v", err)
	}
	if err := os.WriteFile(path, []byte(`{"version":5,"programs":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readLoadCalls(path); err == nil {
		t.Error("accepted version 5")
	}
}

// TestProgNodeText pins the lines TestMatchLoadCalls does not print: the
// note of an incomplete listing, a function's callbacks, a map known by id
// alone, and the columns of a program without a lookups file.
func TestProgNodeText(t *testing.T) {
	n := nodeMaps{maps: attach.ProgMaps{Note: "helper calls are not resolved: kallsyms is unreadable", Funcs: []attach.FuncMaps{
		{Name: "entry", Calls: []string{"classify", "walk"}, Callbacks: []string{"each_cb"}, Maps: []attach.MapUse{
			{MapID: 4, Op: attach.MapOpRef, PC: 3},
			{MapID: 5, MapName: "a_long_name", MapType: ebpf.CPUMap, Op: attach.MapOpRedirect, File: "src/p.c", Line: 12, Inlined: true},
			{MapID: 6, MapName: "jmp", MapType: ebpf.ProgramArray, Op: attach.MapOpTailCall},
		}},
		{Name: "each_cb", Callbacks: []string{"inner_cb", "other_cb"}, Maps: []attach.MapUse{
			{MapID: 7, MapName: "flows", MapType: ebpf.Hash, Op: attach.MapOpLookup, File: "p.c", Line: 3},
		}},
		{Name: "walk"},
	}}}
	children := []attach.ReachableProgram{
		{ProgID: 30, ProgName: "on_cpu", Via: "cpumap", Maps: []attach.MapKeys{{MapID: 5, Keys: []uint32{0, 1, 2}}, {MapID: 99, Keys: []uint32{4}}}},
		{ProgID: 31, ProgName: "ext", Via: "freplace"},
	}
	var edges []string
	tree := progNode(2, "entry", "  (edge)", n, children, func(c attach.ReachableProgram, edge string) treeNode {
		edges = append(edges, edge)
		return treeNode{text: fmt.Sprintf("prog %d  %s%s", c.ProgID, c.ProgName, edge)}
	})
	var out strings.Builder
	printTree(&out, tree)
	want := `prog 2  entry  (edge)
├─ (helper calls are not resolved: kallsyms is unreadable)
├─ func entry  (calls: classify, walk; callbacks: each_cb)
│  ├─ map id=4         unknown       ref
│  ├─ map a_long_name  CPUMap        redirect   p.c:12  → prog 30  (inlined)
│  └─ map jmp          ProgramArray  tail_call
├─ func each_cb  (callbacks: inner_cb, other_cb)
│  └─ map flows        Hash          lookup     p.c:3
├─ func walk
├─ prog 30  on_cpu  (cpumap redirect: a_long_name[0-2], map id=99[4])
└─ prog 31  ext  (freplace)
`
	if out.String() != want {
		t.Errorf("tree:\n%s\nwant:\n%s", out.String(), want)
	}
	if want := []string{"  (cpumap redirect: a_long_name[0-2], map id=99[4])", "  (freplace)"}; !slices.Equal(edges, want) {
		t.Errorf("edges = %q, want %q", edges, want)
	}
	// A program with nothing to list is its heading alone.
	if got := progNode(9, "empty", "", nodeMaps{}, nil, nil); got.text != "prog 9  empty" || got.kids != nil {
		t.Errorf("empty program: %+v", got)
	}
}
