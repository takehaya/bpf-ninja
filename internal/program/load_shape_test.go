package program

import (
	"testing"

	"github.com/cilium/ebpf"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/hook"
	"github.com/takehaya/bpf-ninja/internal/record"
	"github.com/takehaya/bpf-ninja/internal/setmap"
)

// TestLoadMultiPointShapeErrors pins the refusals loadMultiPointRecord makes
// before it creates any kernel object, and the order it makes them in: each
// case fails at the first check listed, whatever the later ones would say.
// None of the cases reaches a map or a program, so this runs unprivileged.
func TestLoadMultiPointShapeErrors(t *testing.T) {
	xdp := attach.Target{Type: ebpf.XDP, FuncName: "xdp_fn"}
	tc := attach.Target{Type: ebpf.SchedCLS, FuncName: "tc_fn"}
	kprobe := attach.Target{Type: ebpf.Kprobe, FuncName: "kprobe_fn"}
	// EXT target whose hook type no hook covers: the error names that hook type.
	extKprobe := attach.Target{Type: ebpf.Extension, HookType: ebpf.Kprobe, FuncName: "ext_fn"}
	entry, exit := Stage{}, Stage{IsFexit: true}

	const (
		recordingShape = "a recording capture takes one stage and one layout per target (1..255 targets)"
		gatedStages    = "a gated capture takes exactly one entry and one exit stage"
		gatedTargets   = "a gated (entry + exit) capture takes exactly one target function; the per-CPU hold cannot follow nested or multi-stage targets"
	)

	for _, c := range []struct {
		name    string
		targets []attach.Target
		stages  []Stage
		filters []filter.TargetFilters
		records []*record.Layout
		want    string
	}{
		{name: "records per target", targets: []attach.Target{xdp}, stages: []Stage{entry}, records: make([]*record.Layout, 2), want: recordingShape},
		{name: "records take one stage", targets: []attach.Target{xdp}, stages: []Stage{entry, exit}, records: make([]*record.Layout, 1), want: recordingShape},
		{name: "records without stages", targets: []attach.Target{xdp}, records: make([]*record.Layout, 1), want: recordingShape},
		{name: "records before targets", stages: []Stage{entry}, records: make([]*record.Layout, 1), want: recordingShape},
		{name: "records cap targets", targets: make([]attach.Target, 256), stages: []Stage{entry}, records: make([]*record.Layout, 256), want: recordingShape},
		{name: "empty records, no targets", stages: []Stage{entry}, records: []*record.Layout{}, want: "no attach targets"},
		{name: "no targets", stages: []Stage{entry}, want: "no attach targets"},
		{name: "no targets before no stages", want: "no attach targets"},
		{name: "no stages", targets: []attach.Target{xdp}, want: "no capture stages"},
		{name: "no stages before filters", targets: []attach.Target{xdp}, filters: make([]filter.TargetFilters, 2), want: "no capture stages"},
		{name: "three stages", targets: []attach.Target{xdp}, stages: []Stage{entry, exit, exit}, want: gatedStages},
		{name: "two entries", targets: []attach.Target{xdp}, stages: []Stage{entry, entry}, want: gatedStages},
		{name: "two exits", targets: []attach.Target{xdp}, stages: []Stage{exit, exit}, want: gatedStages},
		{name: "gated stages before targets", targets: []attach.Target{xdp, xdp}, stages: []Stage{exit, exit}, want: gatedStages},
		{name: "gated two targets", targets: []attach.Target{xdp, xdp}, stages: []Stage{entry, exit}, want: gatedTargets},
		{name: "gated two targets, exit first", targets: []attach.Target{xdp, xdp}, stages: []Stage{exit, entry}, want: gatedTargets},
		{name: "gated before filters", targets: []attach.Target{xdp, xdp}, stages: []Stage{entry, exit}, filters: make([]filter.TargetFilters, 3), want: gatedTargets},
		{name: "gated before hook", targets: []attach.Target{kprobe, tc}, stages: []Stage{entry, exit}, want: gatedTargets},
		{name: "filters per target", targets: []attach.Target{xdp}, stages: []Stage{entry}, filters: make([]filter.TargetFilters, 2), want: "filters length 2 does not match 1 targets"},
		{name: "empty filters", targets: []attach.Target{xdp}, stages: []Stage{exit}, filters: []filter.TargetFilters{}, want: "filters length 0 does not match 1 targets"},
		{name: "filters before hook", targets: []attach.Target{kprobe}, stages: []Stage{entry}, filters: make([]filter.TargetFilters, 2), want: "filters length 2 does not match 1 targets"},
		{name: "unsupported type", targets: []attach.Target{kprobe}, stages: []Stage{entry}, want: hook.UnsupportedTypeError(ebpf.Kprobe).Error()},
		{name: "unsupported EXT hook type", targets: []attach.Target{extKprobe}, stages: []Stage{entry}, want: hook.UnsupportedTypeError(ebpf.Kprobe).Error()},
		{name: "unsupported first before mixed", targets: []attach.Target{kprobe, xdp, tc}, stages: []Stage{entry}, want: hook.UnsupportedTypeError(ebpf.Kprobe).Error()},
		{name: "unsupported later type", targets: []attach.Target{xdp, kprobe}, stages: []Stage{entry}, want: hook.UnsupportedTypeError(ebpf.Kprobe).Error()},
		{name: "unsupported later EXT names its hook type", targets: []attach.Target{xdp, extKprobe}, stages: []Stage{entry}, want: hook.UnsupportedTypeError(ebpf.Kprobe).Error()},
		{name: "mixed hooks", targets: []attach.Target{xdp, tc}, stages: []Stage{entry}, want: "mixed target hooks (xdp and tc); attach one bpf-ninja per hook"},
		{name: "mixed hooks, first mismatch", targets: []attach.Target{tc, tc, xdp, kprobe}, stages: []Stage{exit}, want: "mixed target hooks (tc and xdp); attach one bpf-ninja per hook"},
		{name: "later targets in order", targets: []attach.Target{tc, kprobe, xdp}, stages: []Stage{exit}, want: hook.UnsupportedTypeError(ebpf.Kprobe).Error()},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, following := range []bool{false, true} {
				probe, err := loadMultiPointRecord(c.targets, c.stages, c.filters, true, nil, EmitBoth, c.records, following)
				if probe != nil {
					_ = probe.Close()
					t.Fatalf("following=%v: got a probe, want error %q", following, c.want)
				}
				if err == nil || err.Error() != c.want {
					t.Fatalf("following=%v: err = %v, want %q", following, err, c.want)
				}
			}
		})
	}
}

// TestLoadMultiPointCompileError pins that a stage's filter is compiled, and
// its error returned unchanged, before any kernel object is created, and that
// an over-budget set key is reported in place of the compile error it causes.
func TestLoadMultiPointCompileError(t *testing.T) {
	const bad = "tcp and and"
	compileErr := func(isFexit bool) string {
		t.Helper()
		_, err := compileFilterWithSlots(bad, true, isFexit, ebpf.XDP, nil)
		if err == nil {
			t.Fatalf("%q compiled; the test needs an invalid expression", bad)
		}
		return err.Error()
	}
	// Two 16-byte keys = 32 bytes > the 16-byte packet-extraction budget.
	wide := []*setmap.Set{
		setWithKey("a", 16, []setmap.KeyField{{Name: "sport", Off: 0, Size: 2}}),
		setWithKey("b", 16, []setmap.KeyField{{Name: "dport", Off: 0, Size: 2}}),
	}
	// A single target that is not gated never reaches a kernel object before
	// the compile.
	targets := []attach.Target{{Type: ebpf.XDP, FuncName: "xdp_fn"}}

	for _, c := range []struct {
		name  string
		stage Stage
		sets  []*setmap.Set
		want  string
	}{
		{"entry", Stage{Expr: bad}, nil, compileErr(false)},
		{"exit", Stage{Expr: bad, IsFexit: true}, nil, compileErr(true)},
		{"entry with sets", Stage{Expr: bad}, wide, compileErr(false)},
		{"set key over budget", Stage{Expr: "eth/ipv4/tcp[sport in @a, dport in @b]"}, wide, "set @b: combined packet-key width exceeds the 16-byte budget"},
	} {
		t.Run(c.name, func(t *testing.T) {
			probe, err := LoadMultiPoint(targets, []Stage{c.stage}, nil, true, c.sets, EmitBoth)
			if probe != nil {
				_ = probe.Close()
				t.Fatalf("got a probe, want error %q", c.want)
			}
			if err == nil || err.Error() != c.want {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
}
