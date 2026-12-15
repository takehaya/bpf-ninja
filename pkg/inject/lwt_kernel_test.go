package inject

import (
	"encoding/binary"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/takehaya/bpf-ninja/internal/testutil"
	"github.com/takehaya/bpf-ninja/pkg/injectcheck"
)

// lwtFixtureSource reads a 4-byte key from the L3 payload via bpf_skb_load_bytes,
// looks it up in sessions, and returns BPF_DROP (2) on miss or the session's
// verdict on hit. Using bpf_skb_load_bytes keeps the same source valid across
// all four LWT program types (lwt_in, lwt_out, lwt_xmit, lwt_seg6local).
const lwtFixtureSource = `
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
struct session { __u64 verdict; __u64 imsi; };
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 4); __type(key, __u32); __type(value, struct session); } sessions SEC(".maps");

static __always_inline int run_lookup(struct __sk_buff *skb) {
	__u32 key = 0;
	if (bpf_skb_load_bytes(skb, 0, &key, sizeof(key)) < 0)
		return 0;
	struct session *s = bpf_map_lookup_elem(&sessions, &key);
	if (!s)
		return 2;
	return (__u32)s->verdict;
}

SEC("lwt_in")        int lwt_in_main(struct __sk_buff *skb)        { return run_lookup(skb); }
SEC("lwt_out")       int lwt_out_main(struct __sk_buff *skb)       { return run_lookup(skb); }
SEC("lwt_xmit")      int lwt_xmit_main(struct __sk_buff *skb)      { return run_lookup(skb); }
SEC("lwt_seg6local") int lwt_seg6local_main(struct __sk_buff *skb) { return run_lookup(skb); }
char _license[] SEC("license") = "GPL";
`

// TestBpfLookupHooksLWT verifies DiscoverLookups, TransformLookup, injectcheck,
// kernel load, and runtime observation across LWT program types.
func TestBpfLookupHooksLWT(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	obj := testutil.CompileBPFSource(t, lwtFixtureSource)
	elfBytes, err := os.ReadFile(obj)
	if err != nil {
		t.Fatal(err)
	}
	fixture := func() *ebpf.CollectionSpec {
		spec, err := ebpf.LoadCollectionSpec(obj)
		if err != nil {
			t.Fatal(err)
		}
		return spec
	}

	progs := []struct {
		name       string
		typ        ebpf.ProgramType
		canTestRun bool
	}{
		{"lwt_in_main", ebpf.LWTIn, true},
		{"lwt_out_main", ebpf.LWTOut, true},
		{"lwt_xmit_main", ebpf.LWTXmit, true},
		// The Linux kernel does not implement test_run for BPF_PROG_TYPE_LWT_SEG6LOCAL;
		// discovery, transform, injectcheck, kernel load, and observer attach are still verified.
		{"lwt_seg6local_main", ebpf.LWTSeg6Local, false},
	}

	for _, p := range progs {
		t.Run(p.name, func(t *testing.T) {
			discovered, err := DiscoverLookups(elfBytes, p.name)
			if err != nil {
				t.Fatalf("DiscoverLookups: %v", err)
			}
			if len(discovered) != 1 || discovered[0].MapName != "sessions" {
				t.Fatalf("DiscoverLookups = %+v, want 1 site on sessions", discovered)
			}

			work := fixture()
			injectcheck.Label(work.Programs[p.name].Instructions)
			in := append(asm.Instructions(nil), work.Programs[p.name].Instructions...)

			req := LookupRequest{
				ProgramName: p.name,
				Auto:        true,
				Entry:       true,
				HookName:    "obs",
				Stack:       StackAudit{LowestOffset: -64},
			}
			plan, err := transformLookup(work, req)
			if err != nil {
				t.Fatalf("transformLookup: %v", err)
			}
			out := work.Programs[p.name].Instructions
			hooks := make([]injectcheck.Span, 0, len(plan.hooks))
			hookSet := map[string]bool{}
			for _, h := range plan.hooks {
				hookSet[h.Name] = true
			}
			for i := 0; i < len(out); i++ {
				if !hookSet[out[i].Symbol()] {
					continue
				}
				end := i + 1
				for end < len(out) && out[end-1].OpCode.JumpOp() != asm.Exit {
					end++
				}
				hooks = append(hooks, injectcheck.Span{Start: i, End: end})
			}
			cert, err := injectcheck.FromLabels(out, len(in), hooks)
			if err != nil {
				t.Fatalf("FromLabels: %v", err)
			}
			targets, err := BuildLookupTargets(out, plan.hooks)
			if err != nil {
				t.Fatalf("BuildLookupTargets: %v", err)
			}
			premises := injectcheck.Premises{
				Frames:  []injectcheck.FrameFloor{{Start: 0, LowestOffset: -64}},
				Targets: targets,
			}
			if counts, err := injectcheck.Check(in, out, cert, premises); err != nil || counts.Sites != 1 {
				t.Fatalf("injectcheck.Check: counts=%+v err=%v", counts, err)
			}

			names := map[HookKind]string{}
			var lookupSite uint32
			for _, h := range plan.hooks {
				names[h.Kind] = h.Name
				if h.Kind == HookLookup {
					lookupSite = h.Sites[0].SitePC
				}
			}
			if names[HookLookup] == "" || names[HookEntry] == "" {
				t.Fatalf("hooks %+v", plan.hooks)
			}

			load := func(spec *ebpf.CollectionSpec) *ebpf.Collection {
				c := loadOrSkip(t, spec)
				t.Cleanup(c.Close)
				for key, verdict := range map[uint32]uint64{1: 0, 3: 2} {
					if err := c.Maps["sessions"].Put(key, [2]uint64{verdict, 10 + uint64(key)}); err != nil {
						t.Fatal(err)
					}
				}
				return c
			}
			plain, injected := load(fixture()), load(work)
			entry := attachScalarObserver(t, names[HookEntry], injected.Programs[p.name], 0)
			obs := loadOrSkip(t, lookupObserverArgs(t, names[HookLookup], injected.Programs[p.name], observerArgs{site: true}))
			t.Cleanup(obs.Close)
			l, err := link.AttachTracing(link.TracingOptions{Program: obs.Programs["observe"], AttachType: ebpf.AttachTraceFEntry})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = l.Close() })

			if !p.canTestRun {
				return
			}
			// bpf_prog_test_run_skb pulls the 14-byte Ethernet header for LWT
			// programs, so L3 starts at byte 14 and skb->len is 50 (64 - 14).
			for _, tc := range []struct {
				key, verdict uint32
			}{{1, 0}, {3, 2}, {2, 2}} {
				if err := entry.Put(uint32(0), scalarRecord{}); err != nil {
					t.Fatal(err)
				}
				if err := obs.Maps["obs"].Put(uint32(0), [32]byte{}); err != nil {
					t.Fatal(err)
				}
				packet := make([]byte, 64)
				binary.BigEndian.PutUint16(packet[12:14], 0x0800)
				binary.LittleEndian.PutUint32(packet[14:18], tc.key)
				for _, c := range []*ebpf.Collection{plain, injected} {
					ret, err := c.Programs[p.name].Run(&ebpf.RunOptions{Data: packet, Repeat: 1})
					if err != nil || ret != tc.verdict {
						t.Fatalf("key=%d: verdict=%d want=%d err=%v", tc.key, ret, tc.verdict, err)
					}
				}
				var got [32]byte
				if err := obs.Maps["obs"].Lookup(uint32(0), &got); err != nil {
					t.Fatal(err)
				}
				want := [5]uint64{1, 50, uint64(tc.key), 10 + uint64(tc.key), uint64(lookupSite)}
				if tc.key == 2 {
					want = [5]uint64{}
				}
				le := binary.LittleEndian
				if g := [5]uint64{le.Uint64(got[:]), uint64(le.Uint32(got[8:])), uint64(le.Uint32(got[12:])), le.Uint64(got[16:]), uint64(le.Uint32(got[24:]))}; g != want {
					t.Fatalf("key=%d: lookup hook saw %v, want %v", tc.key, g, want)
				}
				var gotEntry scalarRecord
				if err := entry.Lookup(uint32(0), &gotEntry); err != nil {
					t.Fatal(err)
				}
				if gotEntry.Seen != 1 || gotEntry.Len != 50 {
					t.Fatalf("key=%d: entry=%+v, want Seen=1 Len=50", tc.key, gotEntry)
				}
			}
		})
	}
}
