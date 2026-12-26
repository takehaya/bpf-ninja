package program

import (
	"strings"
	"testing"

	"github.com/cilium/ebpf/btf"

	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/testutil"
)

func TestWideArgBugWindow(t *testing.T) {
	for _, tc := range []struct {
		major, minor, patch int
		ok                  bool
		static, global      bool
	}{
		{6, 1, 190, true, true, false},
		{6, 1, 191, true, false, false},
		{6, 5, 13, true, true, false},
		{6, 6, 0, true, true, true},
		{6, 6, 159, true, true, true},
		{6, 6, 160, true, false, false},
		{6, 8, 0, true, true, true},
		{6, 12, 109, true, true, true},
		{6, 12, 110, true, false, false},
		{6, 15, 8, true, true, true},
		{6, 18, 51, true, true, true},
		{6, 18, 52, true, false, false},
		{7, 0, 14, true, true, true},
		{7, 1, 13, true, true, true},
		{7, 2, 5, true, true, true},
		{7, 2, 6, true, false, false},
		{7, 3, 0, true, false, false},
		{8, 0, 0, true, false, false},
		{0, 0, 0, false, true, true}, // unparsable reads as affected
	} {
		static := wideArgBugIn(false, tc.major, tc.minor, tc.patch, tc.ok)
		global := wideArgBugIn(true, tc.major, tc.minor, tc.patch, tc.ok)
		if static != tc.static || global != tc.global {
			t.Errorf("%d.%d.%d, %v: static %v, global %v, want %v, %v", tc.major, tc.minor, tc.patch, tc.ok, static, global, tc.static, tc.global)
		}
	}
}

func TestCheckWideParams(t *testing.T) {
	i128 := &btf.Int{Name: "__int128", Size: 16, Encoding: btf.Signed}
	for _, tc := range []struct {
		name string
		typ  btf.Type
		ok   bool
	}{
		{"u64", &btf.Int{Name: "u64", Size: 8}, true},
		{"__int128", i128, false},
		{"typedef of __int128", &btf.Typedef{Name: "u128", Type: &btf.Const{Type: i128}}, false},
		{"pointer to __int128", &btf.Pointer{Target: i128}, true},
		{"16-byte struct", &btf.Struct{Name: "pair", Size: 16}, true},
	} {
		for _, linkage := range []btf.FuncLinkage{btf.StaticFunc, btf.GlobalFunc} {
			err := checkWideParams(&btf.Func{Name: "lookup", Linkage: linkage, Type: &btf.FuncProto{Params: []btf.FuncParam{
				{Name: "ctx", Type: &btf.Pointer{Target: &btf.Void{}}}, {Name: "key", Type: tc.typ},
			}}})
			if (err == nil) != tc.ok || err != nil && (!strings.Contains(err.Error(), `"lookup"`) || !strings.Contains(err.Error(), `"key"`)) {
				t.Errorf("%s, %v: %v", tc.name, linkage, err)
			}
		}
	}
}

const wideArgSource = `
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
volatile __u64 lo = 3, hi = 4;
__noinline int wide_global(struct xdp_md *ctx, __int128 key) {
    return ctx->ingress_ifindex + (int)key;
}
static __noinline int wide_static(struct xdp_md *ctx, __int128 key, int next) {
    return ctx->ingress_ifindex + (int)key + (int)(key >> 64) + next;
}
__noinline int narrow(struct xdp_md *ctx, int v) { return ctx->ingress_ifindex + v; }
SEC("xdp")
int arg_target(struct xdp_md *ctx) {
    __int128 key = (__int128)hi << 64 | lo;
    int want = 2 * ctx->ingress_ifindex + 2 * lo + hi + 5;
    return wide_global(ctx, key) + wide_static(ctx, key, 5) == want && narrow(ctx, 1) ? XDP_PASS : XDP_DROP;
}
char _license[] SEC("license") = "GPL";
`

// Attaching is harmless even on an affected kernel. Running the target then can
// panic it, so the test runs the target only where the observer is safe.
func TestBpfWideArgumentGuard(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	id := progID(t, loadXDPByName(t, wideArgSource, "arg_target"))
	narrow := followerTarget(t, id, "narrow")
	major, minor, patch, ok := kernelVersion()
	for _, fn := range []string{"wide_global", "wide_static"} {
		t.Run(fn, func(t *testing.T) {
			wide := followerTarget(t, id, fn)
			p, err := LoadMultiPoint([]attach.Target{wide}, []Stage{{}}, nil, true, nil, EmitBoth)
			if p != nil {
				defer func() { _ = p.Close() }()
			}
			if !wideArgBugIn(fn == "wide_global", major, minor, patch, ok) {
				if err != nil {
					t.Fatal(err)
				}
				runWithMarker(t, wide.Program, 1)
				if got := drainMarkers(t, p, 1); got[1] != 1 {
					t.Fatalf("captured %v", got)
				}
				if ret, _, err := wide.Program.Test(make([]byte, 64)); err != nil || ret != 2 {
					t.Fatalf("the observed program returned %d, %v, want XDP_PASS", ret, err)
				}
				return
			}
			refused := func(err error) {
				t.Helper()
				if err == nil || !strings.Contains(err.Error(), fn) || !strings.Contains(err.Error(), `parameter "key" is a 16-byte integer`) {
					t.Fatalf("want a refusal naming %s and key, got %v", fn, err)
				}
			}
			refused(err)
			both, err := LoadMultiPoint([]attach.Target{wide, narrow}, []Stage{{}}, nil, true, nil, EmitBoth)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = both.Close() }()
			if d := both.TargetDiagnostics; len(d) != 1 || !d[0].Skipped || d[0].FuncName != fn || d[0].Reason != attach.TargetObserverLoadFailed || both.ObserverLinks(id) != 1 {
				t.Fatalf("diagnostics %+v, %d links", d, both.ObserverLinks(id))
			}
			_, err = both.AttachFollower(1, wide, filter.TargetFilters{}, nil)
			refused(err)
		})
	}
}
