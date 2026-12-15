package inject

import (
	"encoding/binary"
	"net"
	"os"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/takehaya/bpf-ninja/internal/testutil"
	"github.com/takehaya/bpf-ninja/pkg/injectcheck"
	"golang.org/x/sys/unix"
)

// skReuseportFixtureSource reads a 4-byte key from the UDP payload (past the
// 8-byte UDP header at ctx->data), looks it up in sessions, and returns
// SK_DROP (0) on miss or the session's verdict on hit.
const skReuseportFixtureSource = `
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
struct session { __u64 verdict; __u64 imsi; };
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 4); __type(key, __u32); __type(value, struct session); } sessions SEC(".maps");

SEC("sk_reuseport")
int sr_main(struct sk_reuseport_md *ctx) {
	void *data = ctx->data;
	void *data_end = ctx->data_end;
	if (data + 12 > data_end)
		return SK_PASS;
	__u32 key = *(__u32 *)(data + 8);
	struct session *s = bpf_map_lookup_elem(&sessions, &key);
	if (!s)
		return SK_DROP;
	return (__u32)s->verdict;
}
char _license[] SEC("license") = "GPL";
`

func bindReuseportUDPPair(t *testing.T, prog *ebpf.Program) (port int, closeFDs func()) {
	t.Helper()
	var fds [2]int
	for i := range fds {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatalf("socket: %v", err)
		}
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEPORT, 1); err != nil {
			_ = unix.Close(fd)
			t.Fatalf("SO_REUSEPORT: %v", err)
		}
		fds[i] = fd
	}
	cleanup := func() {
		for _, fd := range fds {
			_ = unix.Close(fd)
		}
	}
	sa := &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}, Port: 0}
	if err := unix.Bind(fds[0], sa); err != nil {
		cleanup()
		t.Fatalf("bind fd0: %v", err)
	}
	bound, err := unix.Getsockname(fds[0])
	if err != nil {
		cleanup()
		t.Fatalf("getsockname: %v", err)
	}
	port = bound.(*unix.SockaddrInet4).Port
	if err := unix.Bind(fds[1], &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}, Port: port}); err != nil {
		cleanup()
		t.Fatalf("bind fd1: %v", err)
	}
	if err := unix.SetsockoptInt(fds[0], unix.SOL_SOCKET, unix.SO_ATTACH_REUSEPORT_EBPF, prog.FD()); err != nil {
		cleanup()
		t.Fatalf("SO_ATTACH_REUSEPORT_EBPF: %v", err)
	}
	return port, cleanup
}

// TestBpfLookupHooksSkReuseport verifies DiscoverLookups, TransformLookup,
// injectcheck, kernel load (proving 8-byte offset-0 sk_reuseport_md.data
// ctxRead passes sk_reuseport_is_valid_access), and runtime observation on
// real 127.0.0.1 loopback SO_REUSEPORT UDP sockets without veth.
func TestBpfLookupHooksSkReuseport(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	obj := testutil.CompileBPFSource(t, skReuseportFixtureSource)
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

	const progName = "sr_main"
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

	injected := loadOrSkip(t, work)
	t.Cleanup(injected.Close)
	for key, verdict := range map[uint32]uint64{1: 1, 3: 0} {
		if err := injected.Maps["sessions"].Put(key, [2]uint64{verdict, 10 + uint64(key)}); err != nil {
			t.Fatal(err)
		}
	}

	entry := attachScalarObserver(t, names[HookEntry], injected.Programs[progName], 0)
	obs := loadOrSkip(t, lookupObserverArgs(t, names[HookLookup], injected.Programs[progName], observerArgs{site: true}))
	t.Cleanup(obs.Close)
	l, err := link.AttachTracing(link.TracingOptions{Program: obs.Programs["observe"], AttachType: ebpf.AttachTraceFEntry})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })

	port, closeFDs := bindReuseportUDPPair(t, injected.Programs[progName])
	t.Cleanup(closeFDs)

	sender, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	t.Cleanup(func() { _ = sender.Close() })
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}

	// 12-byte UDP payload => skb->len at L4 is 8 (UDP header) + 12 = 20 bytes.
	const wantSkbLen = 20
	for _, tc := range []struct {
		key uint32
	}{{1}, {3}, {2}} {
		if err := entry.Put(uint32(0), scalarRecord{}); err != nil {
			t.Fatal(err)
		}
		if err := obs.Maps["obs"].Put(uint32(0), [32]byte{}); err != nil {
			t.Fatal(err)
		}
		payload := make([]byte, 12)
		binary.LittleEndian.PutUint32(payload[0:4], tc.key)
		if _, err := sender.WriteToUDP(payload, dst); err != nil {
			t.Fatalf("send UDP key=%d: %v", tc.key, err)
		}

		// Wait briefly for loopback delivery into the reuseport hook.
		var gotEntry scalarRecord
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if err := entry.Lookup(uint32(0), &gotEntry); err != nil {
				t.Fatal(err)
			}
			if gotEntry.Seen >= 1 {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if gotEntry.Seen != 1 || gotEntry.Len != wantSkbLen {
			t.Fatalf("key=%d: entry=%+v, want Seen=1 Len=%d", tc.key, gotEntry, wantSkbLen)
		}

		var got [32]byte
		if err := obs.Maps["obs"].Lookup(uint32(0), &got); err != nil {
			t.Fatal(err)
		}
		want := [5]uint64{1, wantSkbLen, uint64(tc.key), 10 + uint64(tc.key), uint64(lookupSite)}
		if tc.key == 2 {
			want = [5]uint64{}
		}
		le := binary.LittleEndian
		if g := [5]uint64{le.Uint64(got[:]), uint64(le.Uint32(got[8:])), uint64(le.Uint32(got[12:])), le.Uint64(got[16:]), uint64(le.Uint32(got[24:]))}; g != want {
			t.Fatalf("key=%d: lookup hook saw %v, want %v", tc.key, g, want)
		}
	}
}
