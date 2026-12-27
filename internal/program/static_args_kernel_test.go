package program

import (
	"encoding/binary"
	"fmt"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/capture/fastrb"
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

// Each function gets 7 in its argument value, whose register is known only
// when no parameter before it was dropped or takes a second register. ignores is
// so long that the distance from to_reader to reads, which follows it, does not
// fit in 16 bits.
const echoPositionSource = `
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
struct pair { __u64 a, b; };
struct small { __u32 a, b; };
typedef int vector __attribute__((vector_size(8)));
volatile int g = 7;
volatile __u64 sink[4];
static __noinline int no_context(__u64 id, int value) { return (id ^ value) & 1; }
static __noinline int dropped_first(__u64 id, int value) { return value & 1; }
static __noinline int one_register(struct xdp_md *ctx, struct small s, int value) {
    return ctx->ingress_ifindex + s.a + s.b + value;
}
static __noinline int two_registers(struct xdp_md *ctx, struct pair p, int value) {
    return ctx->ingress_ifindex + p.a + p.b + value;
}
static __noinline int dropped_before_pair(struct xdp_md *ctx, int value, struct pair p) {
    return ctx->ingress_ifindex + p.a + p.b;
}
static __noinline int after_vector(struct xdp_md *ctx, vector p, int value) {
    return ctx->ingress_ifindex + p[0] + p[1] + value;
}
// Clang keeps local in R3, where value would be.
static __noinline int same_condition(struct xdp_md *ctx, int unused, int value) {
    __u64 local;
    if (value > 0)
        local = ctx->ingress_ifindex + 1;
    __u64 queue = ctx->rx_queue_index;
    sink[0] = queue ^ 1;
    sink[1] = queue ^ 2;
    sink[2] = queue ^ 3;
    sink[3] = queue ^ 4;
    return value > 0 ? local + value == 9 : 1;
}
static __noinline int updated_in_loop(struct xdp_md *ctx, int a, __u32 value) {
    for (int i = 0; i < 300; i++)
        value = (value ^ (a + i)) * 31;
    return ctx->ingress_ifindex + value;
}
static __noinline int after_cpu(struct xdp_md *ctx, __u32 a, int value) {
    return bpf_get_smp_processor_id() == a + ctx->ingress_ifindex + 1000 ? 0 : value == 1;
}
__noinline int wide_integer(struct xdp_md *ctx, unsigned __int128 p, int next, int value) {
    return ctx->ingress_ifindex + (int)p + (int)(p >> 64) + next;
}
__noinline int reads(struct xdp_md *ctx, int a, int b) { return ctx->ingress_ifindex + a + b; }
__noinline int ignores(struct xdp_md *ctx, int a, int b) {
    asm volatile(".rept 33000; r0 = 0; .endr" ::: "r0");
    return ctx->ingress_ifindex + a;
}
static __noinline int adds(struct xdp_md *ctx, int a, int b) { return ctx->ingress_ifindex + a + b + 1; }
static __noinline int to_adder(struct xdp_md *ctx, int a, int value) {
    return a == 1 ? 0 : adds(ctx, a, value);
}
static __noinline int to_reader(struct xdp_md *ctx, int a, int value) {
    return a == 1 ? 0 : reads(ctx, a, value);
}
// Clang passes value in R2 and leaves R3 unset at the call to ignores.
static __noinline int to_ignorer(struct xdp_md *ctx, int unused, int value) {
    return value == 1 ? 0 : ignores(ctx, value, value);
}
static __noinline int to_helper(struct xdp_md *ctx, int value) {
    return ctx->ingress_ifindex == 99 ? 0 : bpf_xdp_adjust_head(ctx, value);
}
SEC("xdp")
int arg_target(struct xdp_md *ctx) {
    struct small s = {g, g};
    struct pair p = {g + 1, g + 2};
    int r = no_context(g + 1, g) + dropped_first(g + 1, g) + one_register(ctx, s, g) +
            two_registers(ctx, p, g) + dropped_before_pair(ctx, g, p) +
            wide_integer(ctx, ((unsigned __int128)p.a << 64) | p.b, g + 3, g) + to_reader(ctx, g + 1, g);
    // The verifier checks R3 at the call to the global ignores, even
    // though neither to_ignorer nor ignores reads it.
    asm volatile("r3 = 1" ::: "r3");
    r += to_ignorer(ctx, g + 1, g);
    vector v = {g + 1, g + 2};
    r += after_vector(ctx, v, g) + to_adder(ctx, g + 1, g) + updated_in_loop(ctx, g + 1, g) + after_cpu(ctx, g + 1, g);
    asm volatile("r3 = 1" ::: "r3");
    r += same_condition(ctx, g + 1, g);
    return (r + to_helper(ctx, g)) & 1;
}
char _license[] SEC("license") = "GPL";
`

func TestBpfArgEchoPositions(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	// With v2, Clang can compare different copies of value in same_condition
	// and the verifier cannot tell that local has been initialized.
	id := progID(t, loadXDPByName(t, echoPositionSource, "arg_target", "-mcpu=v3"))
	for _, tc := range []struct{ fn, refusal string }{
		{"no_context", ""},
		{"dropped_first", "certain read of incoming R2"},
		{"one_register", ""},
		{"two_registers", `"p" takes 16 bytes`},
		{"dropped_before_pair", `"p" takes 16 bytes`},
		{"wide_integer", `"p" takes 16 bytes`},
		{"to_reader", ""},
		{"to_ignorer", "certain read of incoming R3"},
		{"to_helper", ""},
		{"to_adder", ""},
		{"after_vector", `"p" is a vector`},
		{"same_condition", "certain read of incoming R3"},
		{"updated_in_loop", "certain read of incoming R3"},
		{"after_cpu", ""},
	} {
		for _, exit := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/exit=%v", tc.fn, exit), func(t *testing.T) {
				target := followerTarget(t, id, tc.fn)
				echo, err := attach.ResolveEchoArgs([]string{"value"}, target.Params)
				if err != nil {
					t.Fatal(err)
				}
				p, err := LoadArgEcho(target.Program, tc.fn, nil, echo, exit, false, target.Availability)
				if tc.refusal != "" {
					if p != nil {
						_ = p.Close()
					}
					// Echo reads neither the context nor a packet.
					if err == nil || !strings.Contains(err.Error(), tc.refusal) || strings.Contains(err.Error(), "context") || strings.Contains(err.Error(), "packet") {
						t.Fatalf("want a refusal naming %q, got %v", tc.refusal, err)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = p.Close() }()
				rd, err := fastrb.New(p.EchoRing.FD(), EchoRingSize)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = rd.Close() }()
				runWithMarker(t, target.Program, 1)
				var got []uint64
				rd.ReadBatch(func(rec []byte) { got = append(got, binary.NativeEndian.Uint64(rec)) })
				if len(got) != 1 || got[0] != 7 {
					t.Fatalf("echoed %v, want [7]", got)
				}
			})
		}
	}
}

// A static function that gets another pointer as its context has its arguments
// in place. A capture skips it for the context alone and keeps the others.
func TestBpfStaticArgumentWithoutContext(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	load := func(src string) attach.Target {
		return followerTarget(t, progID(t, loadXDPByName(t, src, "arg_target")), "classify")
	}
	live := strings.Replace(staticArgsSource, "value == 7", "unused == 8 && value == 7", 1)
	other := strings.NewReplacer(
		`asm volatile("" : : "r"(ctx));`, "unused += ctx->data;",
		"return classify(ctx,", "struct xdp_md fake = {}; return classify(&fake,",
	).Replace(live)
	targets := []attach.Target{load(other), load(live)}
	args, err := filter.ParseAndValidateFilters([]string{"value==7"}, targets[0].Params)
	if err != nil {
		t.Fatal(err)
	}
	tf := filter.TargetFilters{Args: args}
	p, err := LoadMultiPoint(targets, []Stage{{}}, []filter.TargetFilters{tf, tf}, true, nil, EmitBoth)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	if len(p.TargetDiagnostics) != 1 || p.TargetDiagnostics[0].Reason != attach.TargetStaticCtxRefused || p.ObserverLinks(targets[1].ProgID) != 1 {
		t.Fatalf("diagnostics %+v", p.TargetDiagnostics)
	}
}
