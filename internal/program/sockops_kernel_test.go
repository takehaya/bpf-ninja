package program

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/hook"
	"github.com/takehaya/bpf-ninja/internal/testutil"
)

var sockOpsTestHook = func() *hook.Hook {
	h, ok := hook.ByName(hook.KindSockOps)
	if !ok {
		panic("sock-ops hook not registered")
	}
	return h
}()

// sockOpsTestSource enables both BPF_SOCK_OPS_PARSE_ALL_HDR_OPT_CB_FLAG (which
// fires packet-carrying PARSE_HDR_OPT_CB callbacks with skb != NULL) and
// BPF_SOCK_OPS_STATE_CB_FLAG (which fires packetless STATE_CB callbacks with
// skb == NULL). stats[0] counts total callbacks, stats[1] counts STATE_CB,
// stats[2] counts PARSE_HDR_OPT_CB.
const sockOpsTestSource = `
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

static __always_inline void bump(__u32 idx) {
	__u64 *v = bpf_map_lookup_elem(&stats, &idx);
	if (v)
		__sync_fetch_and_add(v, 1);
}

SEC("sockops")
int sockops_test(struct bpf_sock_ops *skops) {
	bump(0);
	switch (skops->op) {
	case BPF_SOCK_OPS_TCP_CONNECT_CB:
	case BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB:
	case BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB:
	case BPF_SOCK_OPS_TCP_LISTEN_CB:
		bpf_sock_ops_cb_flags_set(skops,
			BPF_SOCK_OPS_STATE_CB_FLAG |
			BPF_SOCK_OPS_PARSE_ALL_HDR_OPT_CB_FLAG);
		break;
	case BPF_SOCK_OPS_STATE_CB:
		bump(1);
		break;
	case BPF_SOCK_OPS_PARSE_HDR_OPT_CB:
		bump(2);
		break;
	}
	return 1;
}

char _license[] SEC("license") = "GPL";
`

const staticSockOpsSource = `
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

static __attribute__((noinline)) int static_sockops_hook(struct bpf_sock_ops *skops, int *ret) {
	asm volatile("" : "+r"(skops), "+r"(ret));
	return *ret & 1;
}

SEC("sockops")
int sockops_static_entry(struct bpf_sock_ops *skops) {
	if (skops->op == BPF_SOCK_OPS_TCP_CONNECT_CB ||
	    skops->op == BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB ||
	    skops->op == BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB ||
	    skops->op == BPF_SOCK_OPS_TCP_LISTEN_CB) {
		bpf_sock_ops_cb_flags_set(skops,
			BPF_SOCK_OPS_STATE_CB_FLAG |
			BPF_SOCK_OPS_PARSE_ALL_HDR_OPT_CB_FLAG);
	}
	int v = 1;
	return static_sockops_hook(skops, &v);
}

char _license[] SEC("license") = "GPL";
`

func createScratchCgroup(t *testing.T, prefix string) string {
	t.Helper()
	cgPath := fmt.Sprintf("/sys/fs/cgroup/%s-%d", prefix, os.Getpid())
	if err := os.Mkdir(cgPath, 0o755); err != nil {
		t.Skipf("cgroup v2 root not writable: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(cgPath) })
	return cgPath
}

func runLoopbackTCPExchange(t *testing.T) (serverPort uint16) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	serverPort = uint16(ln.Addr().(*net.TCPAddr).Port)

	done := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 64)
		n, err := conn.Read(buf)
		if err != nil && err != io.EOF {
			done <- err
			return
		}
		_, err = conn.Write(buf[:n])
		done <- err
	}()

	cli, err := net.DialTimeout("tcp4", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	if _, err := cli.Write([]byte("hello-sockops")); err != nil {
		_ = cli.Close()
		t.Fatalf("Write: %v", err)
	}
	resp := make([]byte, 64)
	if _, err := cli.Read(resp); err != nil && err != io.EOF {
		_ = cli.Close()
		t.Fatalf("Read: %v", err)
	}
	_ = cli.Close()
	if err := <-done; err != nil {
		t.Fatalf("server: %v", err)
	}
	return serverPort
}

func assertRawIPv4TCP(t *testing.T, data []byte, origLen uint32, wantPort uint16) {
	t.Helper()
	if len(data) < 40 {
		t.Fatalf("captured packet too short for IPv4+TCP: len=%d orig_len=%d bytes=%x", len(data), origLen, data)
	}
	pkt := gopacket.NewPacket(data, layers.LayerTypeIPv4, gopacket.Default)
	ipLayer := pkt.Layer(layers.LayerTypeIPv4)
	if ipLayer == nil {
		t.Fatalf("missing IPv4 layer in captured L3 bytes: %x", data)
	}
	ip4 := ipLayer.(*layers.IPv4)
	if !ip4.SrcIP.Equal(net.IPv4(127, 0, 0, 1)) || !ip4.DstIP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("IPv4 src/dst = %v->%v, want 127.0.0.1->127.0.0.1", ip4.SrcIP, ip4.DstIP)
	}
	tcpLayer := pkt.Layer(layers.LayerTypeTCP)
	if tcpLayer == nil {
		t.Fatalf("missing TCP layer in captured L3 bytes: %x", data)
	}
	tcp := tcpLayer.(*layers.TCP)
	if uint16(tcp.SrcPort) != wantPort && uint16(tcp.DstPort) != wantPort {
		t.Fatalf("TCP ports = %d->%d, want one matching server port %d", tcp.SrcPort, tcp.DstPort, wantPort)
	}
}

// TestBpfSockOpsCapture verifies BPF_PROG_TYPE_SOCK_OPS capture on real
// 127.0.0.1 loopback TCP in a scratch cgroup2:
//  1. L3 IPv4+TCP packets are captured in entry, exit, and gated modes.
//  2. Packetless STATE_CB callbacks (skb == NULL) fire and are cleanly skipped
//     without leaking holdDepth or recording hold errors.
func TestBpfSockOpsCapture(t *testing.T) {
	testutil.SkipIfNotRoot(t)

	cgPath := createScratchCgroup(t, "bpfninja-sockops")
	obj := testutil.CompileBPFSource(t, sockOpsTestSource)
	spec, err := ebpf.LoadCollectionSpec(obj)
	if err != nil {
		t.Fatalf("load spec: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("load collection: %+v", err)
	}
	t.Cleanup(coll.Close)

	prog := coll.Programs["sockops_test"]
	lnk, err := link.AttachCgroup(link.CgroupOptions{
		Path:    cgPath,
		Attach:  ebpf.AttachCGroupSockOps,
		Program: prog,
	})
	if err != nil {
		t.Fatalf("AttachCgroup(SockOps): %v", err)
	}
	t.Cleanup(func() { _ = lnk.Close() })

	restore := moveSelfToCgroup(t, cgPath)
	t.Cleanup(restore)

	for _, mode := range []string{"entry", "exit", "exit-miss", "gated"} {
		t.Run(mode, func(t *testing.T) {
			var stages []Stage
			switch mode {
			case "entry":
				stages = []Stage{{Expr: "ipv4/tcp"}}
			case "exit":
				stages = []Stage{{Expr: "ipv4/tcp where action == SOCK_OPS_PASS", IsFexit: true}}
			case "exit-miss":
				stages = []Stage{{Expr: "ipv4/tcp where action == SOCK_OPS_DROP", IsFexit: true}}
			case "gated":
				stages = []Stage{
					{Expr: "ipv4/tcp"},
					{Expr: "ipv4/tcp where action == SOCK_OPS_PASS", IsFexit: true},
				}
			}
			probe, err := LoadMultiPoint(
				[]attach.Target{{Program: prog, FuncName: "sockops_test", Type: ebpf.SockOps}},
				stages, nil, true, nil, EmitBoth,
			)
			if err != nil {
				t.Fatalf("LoadMultiPoint: %+v", err)
			}
			defer func() { _ = probe.Close() }()

			serverPort := runLoopbackTCPExchange(t)
			time.Sleep(50 * time.Millisecond)
			if err := probe.Quiesce(); err != nil {
				t.Fatal(err)
			}

			got := readCapture(t, probe)
			switch mode {
			case "entry":
				if len(got[0]) == 0 || len(got[1]) != 0 {
					t.Fatalf("entry captured = (%d, %d), want (>0, 0)", len(got[0]), len(got[1]))
				}
				assertRawIPv4TCP(t, got[0][0].Data, got[0][0].OrigLen, serverPort)
			case "exit":
				if len(got[0]) != 0 || len(got[1]) == 0 {
					t.Fatalf("exit captured = (%d, %d), want (0, >0)", len(got[0]), len(got[1]))
				}
				assertRawIPv4TCP(t, got[1][0].Data, got[1][0].OrigLen, serverPort)
			case "exit-miss":
				if len(got[1]) != 0 {
					t.Fatalf("exit-miss captured = %d, want 0", len(got[1]))
				}
			case "gated":
				if len(got[0]) == 0 || len(got[0]) != len(got[1]) {
					t.Fatalf("gated captured = (%d, %d), want equal non-zero counts", len(got[0]), len(got[1]))
				}
				assertRawIPv4TCP(t, got[0][0].Data, got[0][0].OrigLen, serverPort)
				assertRawIPv4TCP(t, got[1][0].Data, got[1][0].OrigLen, serverPort)
				for i := range got[0] {
					if got[0][i].PacketID == 0 || got[0][i].PacketID != got[1][i].PacketID {
						t.Fatalf("pair %d packet IDs mismatch: entry=%#x exit=%#x", i, got[0][i].PacketID, got[1][i].PacketID)
					}
				}
				var holdValues [][]byte
				if err := probe.holdMap.Lookup(uint32(0), &holdValues); err != nil {
					t.Fatalf("lookup holdMap[0]: %v", err)
				}
				for cpu, value := range holdValues {
					if depth := binary.NativeEndian.Uint32(value[holdDepth:]); depth != 0 {
						t.Fatalf("CPU %d leaked holdDepth=%d after sock-ops STATE_CB/PARSE_HDR_OPT_CB", cpu, depth)
					}
					if valid := binary.NativeEndian.Uint16(value[holdValid:]); valid != 0 {
						t.Fatalf("CPU %d retained holdValid=%d", cpu, valid)
					}
				}
				stats, err := probe.ExportStats()
				if err != nil {
					t.Fatalf("ExportStats: %v", err)
				}
				if stats.HoldOverflow != 0 || stats.HoldResync != 0 || stats.HoldUnpaired != 0 {
					t.Fatalf("unexpected gated hold stats: %+v", stats)
				}
			}
		})
	}

	// Confirm both packetless STATE_CB and packet-carrying PARSE_HDR_OPT_CB actually fired.
	var stateCBs, parseCBs uint64
	if err := coll.Maps["stats"].Lookup(uint32(1), &stateCBs); err != nil {
		t.Fatalf("lookup stats[1]: %v", err)
	}
	if err := coll.Maps["stats"].Lookup(uint32(2), &parseCBs); err != nil {
		t.Fatalf("lookup stats[2]: %v", err)
	}
	if stateCBs == 0 || parseCBs == 0 {
		t.Fatalf("expected both STATE_CB (%d) and PARSE_HDR_OPT_CB (%d) to fire", stateCBs, parseCBs)
	}
}

// TestBpfStaticSockOpsCapture verifies static subprogram attachment on a
// SOCK_OPS program falls back to bpf_probe_read_kernel when the verifier
// leaves R6 as a scalar, and captures L3 IPv4+TCP across entry, exit, and gated.
func TestBpfStaticSockOpsCapture(t *testing.T) {
	testutil.SkipIfNotRoot(t)

	cgPath := createScratchCgroup(t, "bpfninja-static-sockops")
	obj := testutil.CompileBPFSource(t, staticSockOpsSource)
	spec, err := ebpf.LoadCollectionSpec(obj)
	if err != nil {
		t.Fatalf("load spec: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("load collection: %+v", err)
	}
	t.Cleanup(coll.Close)

	prog := coll.Programs["sockops_static_entry"]
	if fallback, err := staticNeedsProbeRead(sockOpsTestHook, prog, "static_sockops_hook", ebpf.AttachTraceFEntry, attach.FuncAvailability{}); err != nil || !fallback {
		t.Fatalf("fixture must reject direct bpf_sock_ops_kern reads: probe_read=%v err=%v", fallback, err)
	}

	lnk, err := link.AttachCgroup(link.CgroupOptions{
		Path:    cgPath,
		Attach:  ebpf.AttachCGroupSockOps,
		Program: prog,
	})
	if err != nil {
		t.Fatalf("AttachCgroup(SockOps): %v", err)
	}
	t.Cleanup(func() { _ = lnk.Close() })

	restore := moveSelfToCgroup(t, cgPath)
	t.Cleanup(restore)

	for _, mode := range []string{"entry", "exit", "gated"} {
		t.Run(mode, func(t *testing.T) {
			var stages []Stage
			switch mode {
			case "entry":
				stages = []Stage{{Expr: "ipv4/tcp"}}
			case "exit":
				stages = []Stage{{Expr: "ipv4/tcp where action == SOCK_OPS_PASS", IsFexit: true}}
			case "gated":
				stages = []Stage{
					{Expr: "ipv4/tcp"},
					{Expr: "ipv4/tcp where action == SOCK_OPS_PASS", IsFexit: true},
				}
			}
			probe, err := LoadMultiPoint(
				[]attach.Target{{Program: prog, FuncName: "static_sockops_hook", Type: ebpf.SockOps}},
				stages, nil, true, nil, EmitBoth,
			)
			if err != nil {
				t.Fatalf("LoadMultiPoint: %+v", err)
			}
			defer func() { _ = probe.Close() }()

			serverPort := runLoopbackTCPExchange(t)
			time.Sleep(50 * time.Millisecond)
			if err := probe.Quiesce(); err != nil {
				t.Fatal(err)
			}

			got := readCapture(t, probe)
			switch mode {
			case "entry":
				if len(got[0]) == 0 {
					t.Fatalf("static entry captured 0 packets")
				}
				assertRawIPv4TCP(t, got[0][0].Data, got[0][0].OrigLen, serverPort)
			case "exit":
				if len(got[1]) == 0 {
					t.Fatalf("static exit captured 0 packets")
				}
				assertRawIPv4TCP(t, got[1][0].Data, got[1][0].OrigLen, serverPort)
			case "gated":
				if len(got[0]) == 0 || len(got[0]) != len(got[1]) {
					t.Fatalf("static gated captured = (%d, %d), want equal non-zero counts", len(got[0]), len(got[1]))
				}
				assertRawIPv4TCP(t, got[0][0].Data, got[0][0].OrigLen, serverPort)
				assertRawIPv4TCP(t, got[1][0].Data, got[1][0].OrigLen, serverPort)
			}
		})
	}
}
