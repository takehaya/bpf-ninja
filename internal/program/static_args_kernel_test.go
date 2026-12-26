package program

import (
	"fmt"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/record"
	"github.com/takehaya/bpf-ninja/internal/recordbuild"
	"github.com/takehaya/bpf-ninja/internal/setmap"
	"github.com/takehaya/bpf-ninja/internal/testutil"
)

// Clang keeps the prototype in BTF but passes value in R2 when it drops
// unused. R1 still holds ctx, so a packet-only capture works in either case.
const staticArgsSource = `
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
volatile int g = 7;
static __noinline int classify(struct xdp_md *ctx, int unused, int value) {
    asm volatile("" : : "r"(ctx));
    return value == 7 ? XDP_PASS : XDP_DROP;
}
SEC("xdp")
int arg_target(struct xdp_md *ctx) {
    return classify(ctx, g + 1, g);
}
char _license[] SEC("license") = "GPL";
`

func requireArgRefusal(t *testing.T, p *Probe, err error, name string) {
	t.Helper()
	if p != nil {
		_ = p.Close()
	}
	for _, want := range []string{"classify", name, "unused parameter", "global", "packet"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want refusal mentioning %q, got %v", want, err)
			return
		}
	}
}

func TestBpfStaticArgumentPositions(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	load := func(src string) attach.Target {
		return followerTarget(t, progID(t, loadXDPByName(t, src, "arg_target")), "classify")
	}
	dropped := load(staticArgsSource)
	live := load(strings.Replace(staticArgsSource, "value == 7", "unused == 8 && value == 7", 1))
	memberSource := strings.NewReplacer(
		"volatile int g", "struct query { int id; }; volatile int g",
		"int value", "struct query *q",
		"value == 7", "q->id == 7",
		"return classify(ctx, g + 1, g);", "struct query q = {g}; return classify(ctx, g + 1, &q);",
	).Replace(staticArgsSource)
	member := load(memberSource)
	memberArgs, err := filter.ParseAndValidateFilters([]string{"q->id==7"}, member.Params)
	if err != nil {
		t.Fatal(err)
	}
	args, err := filter.ParseAndValidateFilters([]string{"unused==8"}, dropped.Params)
	if err != nil {
		t.Fatal(err)
	}
	tf := filter.TargetFilters{Args: args}
	echo, err := attach.ResolveEchoArgs([]string{"value"}, dropped.Params)
	if err != nil {
		t.Fatal(err)
	}
	m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: 4, ValueSize: 4, MaxEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	set := &setmap.Set{SpecRef: setmap.SpecRef{Name: "a", Mapping: []setmap.MapEntry{{Field: "k", Source: "arg:unused"}}},
		Def: &setmap.Definition{Map: m, KeySize: 4, Fields: []setmap.KeyField{{Name: "k", Size: 4}}}}
	sets, err := filter.ResolveSetFilters([]*setmap.Set{set}, []string{"a"}, dropped.Params)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := recordbuild.Build(dropped, filter.TargetFilters{}, recordbuild.Options{Mode: record.ModeEntry, Explicit: true, MaxBytes: 4})
	if err != nil || rec == nil {
		t.Fatalf("entry layout: %v, %v", rec, err)
	}
	p, err := LoadMultiPoint([]attach.Target{dropped}, []Stage{{}, {IsFexit: true}}, []filter.TargetFilters{tf}, true, nil, EmitBoth)
	requireArgRefusal(t, p, err, "unused")
	for _, exit := range []bool{false, true} {
		t.Run(fmt.Sprintf("exit=%v", exit), func(t *testing.T) {
			stages := []Stage{{IsFexit: exit}}
			targets := []attach.Target{dropped}
			p, err := LoadMultiPoint(targets, stages, []filter.TargetFilters{tf}, true, nil, EmitBoth)
			requireArgRefusal(t, p, err, "unused")
			p, err = LoadMultiPoint(targets, stages, []filter.TargetFilters{{Sets: sets}}, true, nil, EmitBoth)
			requireArgRefusal(t, p, err, "unused")
			p, err = LoadMultiPoint([]attach.Target{member}, stages, []filter.TargetFilters{{Args: memberArgs}}, true, nil, EmitBoth)
			requireArgRefusal(t, p, err, "q->id")
			p, err = LoadArgEcho(dropped.Program, dropped.FuncName, nil, echo, exit, false, dropped.Availability)
			requireArgRefusal(t, p, err, "value")
			p, err = LoadMultiPointRecord(targets, stages, nil, true, nil, EmitBoth, []*record.Layout{rec})
			requireArgRefusal(t, p, err, "value")
			p, err = LoadMultiPoint([]attach.Target{live, dropped}, stages, []filter.TargetFilters{tf, tf}, true, nil, EmitBoth)
			requireArgRefusal(t, p, err, "unused")

			p, err = LoadMultiPoint(targets, stages, nil, true, nil, EmitBoth)
			if err != nil {
				t.Fatal(err)
			}
			runWithMarker(t, dropped.Program, 1)
			if got := drainMarkers(t, p, 1); got[1] != 1 {
				t.Fatalf("packet-only capture: %v", got)
			}
			_ = p.Close()

			p, err = LoadMultiPoint([]attach.Target{live}, stages, []filter.TargetFilters{tf}, true, nil, EmitBoth)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = p.Close() }()
			_, err = p.AttachFollower(0, dropped, tf, nil)
			requireArgRefusal(t, nil, err, "unused")
			runWithMarker(t, live.Program, 2)
			runWithMarker(t, dropped.Program, 3)
			if got := drainMarkers(t, p, 1); got[2] != 1 || got[3] != 0 || p.ObserverLinks(dropped.ProgID) != 0 {
				t.Fatalf("follower changed capture: %v", got)
			}
		})
	}
}
