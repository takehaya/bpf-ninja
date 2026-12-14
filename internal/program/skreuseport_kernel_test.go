package program

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/hook"
	"github.com/takehaya/bpf-ninja/internal/testutil"
	"golang.org/x/sys/unix"
)

var skReuseportTestHook = func() *hook.Hook {
	h, ok := hook.ByName(hook.KindSkReuseport)
	if !ok {
		panic("sk-reuseport hook not registered")
	}
	return h
}()

// loadDummySkReuseport loads a minimal BTF-enabled SK_REUSEPORT program
// returning verdict (SK_DROP=0 or SK_PASS=1).
func loadDummySkReuseport(t testing.TB, funcName string, verdict int32) *ebpf.Program {
	t.Helper()
	srMd := &btf.Struct{Name: "sk_reuseport_md", Size: 64}
	fnType := &btf.Func{
		Name:    funcName,
		Linkage: btf.GlobalFunc,
		Type: &btf.FuncProto{
			Return: &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed},
			Params: []btf.FuncParam{{Name: "ctx", Type: &btf.Pointer{Target: srMd}}},
		},
	}
	insns := asm.Instructions{
		btf.WithFuncMetadata(asm.Mov.Imm(asm.R0, verdict), fnType),
		asm.Return(),
	}
	p, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name:       funcName,
		Type:       ebpf.SkReuseport,
		AttachType: ebpf.AttachSkReuseportSelect,
		Instructions: insns,
		License:    "GPL",
	})
	if err != nil {
		t.Fatalf("loading dummy SkReuseport program: %+v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

// loadStaticSkReuseportTarget compiles and loads an SK_REUSEPORT program whose
// static __noinline helper takes (struct sk_reuseport_md *ctx, int *value) so
// the verifier discards its prototype and forces bpf_probe_read_kernel.
func loadStaticSkReuseportTarget(t *testing.T, verdict int32) *ebpf.Program {
	t.Helper()
	src := fmt.Sprintf(`
#include <linux/bpf.h>
static __attribute__((noinline)) int static_hook(struct sk_reuseport_md *ctx, int *value) {
	asm volatile("" : "+r"(ctx), "+r"(value));
	return *value;
}
__attribute__((section("sk_reuseport"), used))
int sr_entry(struct sk_reuseport_md *ctx) {
	int v = %d;
	return static_hook(ctx, &v);
}
char _license[] __attribute__((section("license"), used)) = "GPL";
`, verdict)
	obj := testutil.CompileBPFSource(t, src)
	spec, err := ebpf.LoadCollectionSpec(obj)
	if err != nil {
		t.Fatalf("load spec: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("load collection: %+v", err)
	}
	t.Cleanup(coll.Close)
	return coll.Programs["sr_entry"]
}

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
	if err := unix.Bind(fds[0], &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}, Port: 0}); err != nil {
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

func sendLoopbackUDP(t *testing.T, port int, payload []byte) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.WriteToUDP(payload, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}); err != nil {
		t.Fatalf("WriteToUDP: %v", err)
	}
}

func assertRawIPv4UDP(t *testing.T, data []byte, origLen uint32, wantDstPort uint16, wantPayload []byte) {
	t.Helper()
	if len(data) < 28 {
		t.Fatalf("captured packet too short for IPv4+UDP: len=%d orig_len=%d bytes=%x", len(data), origLen, data)
	}
	if data[0]>>4 != 4 {
		t.Fatalf("captured packet does not start with IPv4 header: first byte=0x%02x bytes=%x", data[0], data[:min(16, len(data))])
	}
	pkt := gopacket.NewPacket(data, layers.LayerTypeIPv4, gopacket.Default)
	ipLayer := pkt.Layer(layers.LayerTypeIPv4)
	if ipLayer == nil {
		t.Fatalf("failed to decode IPv4 layer: %x", data)
	}
	udpLayer := pkt.Layer(layers.LayerTypeUDP)
	if udpLayer == nil {
		t.Fatalf("failed to decode UDP layer: %x", data)
	}
	udp := udpLayer.(*layers.UDP)
	if uint16(udp.DstPort) != wantDstPort {
		t.Errorf("UDP dst port = %d, want %d", udp.DstPort, wantDstPort)
	}
	if !bytes.Equal(udp.Payload, wantPayload) {
		t.Errorf("UDP payload = %q, want %q", udp.Payload, wantPayload)
	}
	wantLen := uint32(20 + 8 + len(wantPayload))
	if origLen != wantLen || uint32(len(data)) != wantLen {
		t.Errorf("orig_len=%d len=%d, want %d", origLen, len(data), wantLen)
	}
}

// TestBpfSkReuseportCapture verifies fentry, fexit, gated entry+exit, and
// verdict filtering (SK_PASS, SK_DROP) on real 127.0.0.1 loopback SO_REUSEPORT
// UDP sockets, proving L3 IPv4+UDP reconstruction from skb->head + network_header,
// and verifies that socket-close migration (ctx->skb == NULL) is safely skipped.
func TestBpfSkReuseportCapture(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	payload := []byte("reuseport-l3-ok!")

	cases := []struct {
		name      string
		verdict   int32
		matchExpr string
		missExpr  string
	}{
		{"pass", 1, "ipv4/udp where action == SK_PASS", "ipv4/udp where action == SK_DROP"},
		{"drop", 0, "ipv4/udp where action == SK_DROP", "ipv4/udp where action == SK_PASS"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			const fnName = "sr_prog_test"
			target := loadDummySkReuseport(t, fnName, tc.verdict)
			port, closeFDs := bindReuseportUDPPair(t, target)
			t.Cleanup(closeFDs)

			for _, mode := range []string{"entry", "exit", "gated", "exit-miss"} {
				t.Run(mode, func(t *testing.T) {
					var stages []Stage
					switch mode {
					case "entry":
						stages = []Stage{{Expr: "ipv4/udp"}}
					case "exit":
						stages = []Stage{{Expr: tc.matchExpr, IsFexit: true}}
					case "gated":
						stages = []Stage{{Expr: "ipv4/udp"}, {Expr: tc.matchExpr, IsFexit: true}}
					case "exit-miss":
						stages = []Stage{{Expr: tc.missExpr, IsFexit: true}}
					}

					probe, err := LoadMultiPoint([]attach.Target{{Program: target, FuncName: fnName, Type: ebpf.SkReuseport}}, stages, nil, true, nil, EmitBoth)
					if err != nil {
						t.Fatalf("LoadMultiPoint: %+v", err)
					}
					defer func() { _ = probe.Close() }()

					sendLoopbackUDP(t, port, payload)
					time.Sleep(50 * time.Millisecond)
					if err := probe.Quiesce(); err != nil {
						t.Fatal(err)
					}

					got := readCapture(t, probe)
					want := [2]int{1, 0}
					switch mode {
					case "exit":
						want = [2]int{0, 1}
					case "gated":
						want = [2]int{1, 1}
					case "exit-miss":
						want = [2]int{0, 0}
					}
					if [2]int{len(got[0]), len(got[1])} != want {
						t.Fatalf("entry/exit records=%d/%d, want %v", len(got[0]), len(got[1]), want)
					}
					for m, pkts := range got {
						for _, pkt := range pkts {
							assertRawIPv4UDP(t, pkt.Data, pkt.OrigLen, uint16(port), payload)
							if m == 1 && pkt.Action != uint32(tc.verdict) {
								t.Errorf("mode 1: action=%d, want %d", pkt.Action, tc.verdict)
							}
						}
					}
				})
			}
		})
	}

	t.Run("migrate_null_skb_skip", func(t *testing.T) {
		const sysctlPath = "/proc/sys/net/ipv4/tcp_migrate_req"
		orig, err := os.ReadFile(sysctlPath)
		if err != nil {
			t.Skipf("tcp_migrate_req sysctl unavailable: %v", err)
		}
		if err := os.WriteFile(sysctlPath, []byte("1\n"), 0o644); err != nil {
			t.Skipf("cannot enable tcp_migrate_req: %v", err)
		}
		t.Cleanup(func() { _ = os.WriteFile(sysctlPath, orig, 0o644) })

		const migrateSrc = `
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

SEC("sk_reuseport/migrate")
int sr_migrate(struct sk_reuseport_md *ctx) {
	__u32 k0 = 0, k1 = 1;
	__u64 *total = bpf_map_lookup_elem(&stats, &k0);
	if (total)
		__sync_fetch_and_add(total, 1);
	if (ctx->migrating_sk) {
		__u64 *mig = bpf_map_lookup_elem(&stats, &k1);
		if (mig)
			__sync_fetch_and_add(mig, 1);
	}
	return SK_PASS;
}
char _license[] SEC("license") = "GPL";
`
		obj := testutil.CompileBPFSource(t, migrateSrc)
		spec, err := ebpf.LoadCollectionSpec(obj)
		if err != nil {
			t.Fatalf("load spec: %v", err)
		}
		coll, err := ebpf.NewCollection(spec)
		if err != nil {
			t.Fatalf("load collection: %+v", err)
		}
		t.Cleanup(coll.Close)

		prog := coll.Programs["sr_migrate"]
		var fds [2]int
		for i := range fds {
			fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				t.Fatalf("socket: %v", err)
			}
			if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEPORT, 1); err != nil {
				_ = unix.Close(fd)
				t.Fatalf("SO_REUSEPORT: %v", err)
			}
			fds[i] = fd
		}
		closed := [2]bool{}
		t.Cleanup(func() {
			for i, fd := range fds {
				if !closed[i] {
					_ = unix.Close(fd)
				}
			}
		})
		if err := unix.Bind(fds[0], &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}, Port: 0}); err != nil {
			t.Fatalf("bind fd0: %v", err)
		}
		bound, err := unix.Getsockname(fds[0])
		if err != nil {
			t.Fatalf("getsockname: %v", err)
		}
		port := bound.(*unix.SockaddrInet4).Port
		if err := unix.Bind(fds[1], &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}, Port: port}); err != nil {
			t.Fatalf("bind fd1: %v", err)
		}
		if err := unix.Listen(fds[0], 16); err != nil {
			t.Fatalf("listen fd0: %v", err)
		}
		if err := unix.Listen(fds[1], 16); err != nil {
			t.Fatalf("listen fd1: %v", err)
		}
		if err := unix.SetsockoptInt(fds[0], unix.SOL_SOCKET, unix.SO_ATTACH_REUSEPORT_EBPF, prog.FD()); err != nil {
			t.Fatalf("SO_ATTACH_REUSEPORT_EBPF: %v", err)
		}

		// Connect a client BEFORE attaching bpf-ninja so only the migration
		// invocation (ctx->skb == NULL) runs while the probe is attached.
		client, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
		if err != nil {
			t.Fatalf("Dial tcp4: %v", err)
		}
		t.Cleanup(func() { _ = client.Close() })

		// Identify which listener accepted the handshake into its accept queue.
		pfds := []unix.PollFd{
			{Fd: int32(fds[0]), Events: unix.POLLIN},
			{Fd: int32(fds[1]), Events: unix.POLLIN},
		}
		if _, err := unix.Poll(pfds, 2000); err != nil {
			t.Fatalf("poll: %v", err)
		}
		closeIdx := -1
		for i := range pfds {
			if pfds[i].Revents&unix.POLLIN != 0 {
				closeIdx = i
				break
			}
		}
		if closeIdx < 0 {
			t.Fatal("neither SO_REUSEPORT listener has a queued connection")
		}

		// Attach bpf-ninja in gated mode (entry + exit) with an empty filter
		// before closing the listener so packetless migration (NULL or
		// alloc_skb(0) placeholder skb) is rejected by the prologue itself.
		stages := []Stage{
			{Expr: ""},
			{Expr: "", IsFexit: true},
		}
		probe, err := LoadMultiPoint([]attach.Target{{Program: prog, FuncName: "sr_migrate", Type: ebpf.SkReuseport}}, stages, nil, true, nil, EmitBoth)
		if err != nil {
			t.Fatalf("LoadMultiPoint: %+v", err)
		}
		defer func() { _ = probe.Close() }()

		// Closing the listener with an unaccepted child triggers
		// reuseport_migrate_sock -> sr_migrate with ctx->skb == NULL.
		_ = unix.Close(fds[closeIdx])
		closed[closeIdx] = true

		time.Sleep(50 * time.Millisecond)
		if err := probe.Quiesce(); err != nil {
			t.Fatal(err)
		}

		var migCount uint64
		if err := coll.Maps["stats"].Lookup(uint32(1), &migCount); err != nil {
			t.Fatalf("lookup stats[1]: %v", err)
		}
		if migCount == 0 {
			t.Fatal("expected reuseport_migrate_sock to invoke sr_migrate with migrating_sk != NULL")
		}

		got := readCapture(t, probe)
		if len(got[0]) != 0 || len(got[1]) != 0 {
			t.Fatalf("expected 0 captured packets on skb==NULL migration, got entry=%d exit=%d", len(got[0]), len(got[1]))
		}

		var holdValues [][]byte
		if err := probe.holdMap.Lookup(uint32(0), &holdValues); err != nil {
			t.Fatalf("lookup holdMap[0]: %v", err)
		}
		for cpu, value := range holdValues {
			if depth := binary.NativeEndian.Uint32(value[holdDepth:]); depth != 0 {
				t.Fatalf("CPU %d leaked holdDepth=%d after skb==NULL migration", cpu, depth)
			}
			if valid := binary.NativeEndian.Uint16(value[holdValid:]); valid != 0 {
				t.Fatalf("CPU %d retained holdValid=%d after skb==NULL migration", cpu, valid)
			}
		}
		stats, err := probe.ExportStats()
		if err != nil {
			t.Fatalf("ExportStats: %v", err)
		}
		if stats.HoldOverflow != 0 || stats.HoldResync != 0 || stats.HoldUnpaired != 0 {
			t.Fatalf("unexpected gated hold stats after skb==NULL migration: %+v", stats)
		}
	})
}

// TestBpfStaticSkReuseportCapture verifies that static subprogram attachment on
// an SK_REUSEPORT program falls back to bpf_probe_read_kernel when the kernel
// leaves R6 as a scalar, and reconstructs the L3 IPv4/UDP packet across entry,
// exit, and gated modes.
func TestBpfStaticSkReuseportCapture(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	payload := make([]byte, 12)
	binary.LittleEndian.PutUint32(payload[0:4], 0xdeadbeef)
	copy(payload[4:], "static!!")

	target := loadStaticSkReuseportTarget(t, 0) // SK_DROP
	if fallback, err := staticNeedsProbeRead(skReuseportTestHook, target, "static_hook", ebpf.AttachTraceFEntry, attach.FuncAvailability{}); err != nil || !fallback {
		t.Fatalf("fixture must reject direct sk_reuseport_kern reads: probe_read=%v err=%v", fallback, err)
	}
	port, closeFDs := bindReuseportUDPPair(t, target)
	t.Cleanup(closeFDs)

	for _, mode := range []string{"entry", "exit", "gated"} {
		exprs := []string{"ipv4/udp", "ipv4/udp where action == SK_DROP", "ipv4/udp where action == SK_PASS"}
		if mode == "entry" {
			exprs = exprs[:1]
		}
		for _, expr := range exprs {
			t.Run(mode+"/"+expr, func(t *testing.T) {
				stages := []Stage{{Expr: expr, IsFexit: mode == "exit"}}
				if mode == "gated" {
					stages = []Stage{{Expr: "ipv4/udp"}, {Expr: expr, IsFexit: true}}
				}
				probe, err := LoadMultiPoint([]attach.Target{{Program: target, FuncName: "static_hook", Type: ebpf.SkReuseport}}, stages, nil, true, nil, EmitBoth)
				if err != nil {
					t.Fatalf("capture load: %+v", err)
				}
				defer func() { _ = probe.Close() }()

				sendLoopbackUDP(t, port, payload)
				time.Sleep(50 * time.Millisecond)
				if err := probe.Quiesce(); err != nil {
					t.Fatal(err)
				}
				got := readCapture(t, probe)
				want := [2]int{1, 0}
				switch mode {
				case "exit":
					want = [2]int{0, 1}
				case "gated":
					want = [2]int{1, 1}
				}
				if strings.HasSuffix(expr, "SK_PASS") {
					want = [2]int{}
				}
				if [2]int{len(got[0]), len(got[1])} != want {
					t.Fatalf("entry/exit records=%d/%d, want %v", len(got[0]), len(got[1]), want)
				}
				for m, pkts := range got {
					for _, pkt := range pkts {
						assertRawIPv4UDP(t, pkt.Data, pkt.OrigLen, uint16(port), payload)
						if m == 1 && pkt.Action != 0 {
							t.Errorf("mode 1: action=%d, want SK_DROP (0)", pkt.Action)
						}
					}
				}
			})
		}
	}
}
