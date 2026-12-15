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

// flowDissectorFixtureSource reads a 4-byte key from [skb->data, skb->data_end),
// looks it up in sessions, and returns BPF_DROP (2) on miss or the session's
// verdict on hit.
const flowDissectorFixtureSource = `
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
struct session { __u64 verdict; __u64 imsi; };
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 4); __type(key, __u32); __type(value, struct session); } sessions SEC(".maps");

SEC("flow_dissector")
int fd_main(struct __sk_buff *skb) {
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	if (data + sizeof(__u32) > data_end)
		return BPF_OK;
	__u32 key = *(__u32 *)data;
	struct session *s = bpf_map_lookup_elem(&sessions, &key);
	if (!s)
		return BPF_DROP;
	return (__u32)s->verdict;
}
char _license[] SEC("license") = "GPL";
`

// TestBpfLookupHooksFlowDissector verifies DiscoverLookups, TransformLookup,
// injectcheck, kernel load (proving offset-76 __sk_buff.data ctxRead passes
// flow_dissector_is_valid_access), and runtime observation under
// BPF_PROG_TEST_RUN without veth.
func TestBpfLookupHooksFlowDissector(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	obj := testutil.CompileBPFSource(t, flowDissectorFixtureSource)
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

	const progName = "fd_main"
	discovered, err := DiscoverLookups(elfBytes, progName)
	if err != nil {
		t.Fatalf("DiscoverLookups: %v", err)
	}
	if len(discovered) != 1 || discovered[0].MapName != "sessions" {
		t.Fatalf("DiscoverLookups = %+v, want 1 site on sessions", discovered)
	}

	work := fixture()
	injectcheck.Label(work.Programs[progName].Instructions)
	in := append(asm.Instructions(nil), work.Programs[progName].Instructions...)

	req := LookupRequest{
		ProgramName: progName,
		Auto:        true,
		Entry:       true,
		HookName:    "obs",
		Stack:       StackAudit{LowestOffset: -64},
	}
	plan, err := transformLookup(work, req)
	if err != nil {
		t.Fatalf("transformLookup: %v", err)
	}
	out := work.Programs[progName].Instructions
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
	entry := attachScalarObserver(t, names[HookEntry], injected.Programs[progName], 0)
	obs := loadOrSkip(t, lookupObserverArgs(t, names[HookLookup], injected.Programs[progName], observerArgs{site: true}))
	t.Cleanup(obs.Close)
	l, err := link.AttachTracing(link.TracingOptions{Program: obs.Programs["observe"], AttachType: ebpf.AttachTraceFEntry})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })

	// bpf_prog_test_run_flow_dissector sets ctx->data to packet+0 and
	// ctx->data_end to packet+64 (length 64), with ctx->skb == NULL.
	for _, tc := range []struct {
		key uint32
	}{{1}, {3}, {2}} {
		if err := entry.Put(uint32(0), scalarRecord{}); err != nil {
			t.Fatal(err)
		}
		if err := obs.Maps["obs"].Put(uint32(0), [32]byte{}); err != nil {
			t.Fatal(err)
		}
		packet := make([]byte, 64)
		binary.LittleEndian.PutUint32(packet[0:4], tc.key)
		binary.BigEndian.PutUint16(packet[12:14], 0x0800)
		plainRet, err := plain.Programs[progName].Run(&ebpf.RunOptions{Data: packet, Repeat: 1})
		if err != nil {
			t.Fatalf("plain key=%d: %v", tc.key, err)
		}
		injRet, err := injected.Programs[progName].Run(&ebpf.RunOptions{Data: packet, Repeat: 1})
		if err != nil {
			t.Fatalf("injected key=%d: %v", tc.key, err)
		}
		if injRet != plainRet {
			t.Fatalf("key=%d: injected ret=%d != plain ret=%d", tc.key, injRet, plainRet)
		}
		var got [32]byte
		if err := obs.Maps["obs"].Lookup(uint32(0), &got); err != nil {
			t.Fatal(err)
		}
		want := [5]uint64{1, 64, uint64(tc.key), 10 + uint64(tc.key), uint64(lookupSite)}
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
		if gotEntry.Seen != 1 || gotEntry.Len != 64 {
			t.Fatalf("key=%d: entry=%+v, want Seen=1 Len=64", tc.key, gotEntry)
		}
	}
}
