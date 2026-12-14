package program

import (
	"encoding/binary"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/testutil"
	"golang.org/x/sys/unix"
)

func loadSocketFilterTarget(t *testing.T, funcName, retExpr string) *ebpf.Program {
	t.Helper()
	src := fmt.Sprintf(`
#include <linux/bpf.h>
__attribute__((section("socket"), used))
int %s(struct __sk_buff *skb) {
	return %s;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
`, funcName, retExpr)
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
	return coll.Programs[funcName]
}

// openRawLoopbackSocket opens an AF_PACKET SOCK_RAW socket bound to lo and
// attaches prog via SO_ATTACH_BPF. On AF_PACKET SOCK_RAW, SOCKET_FILTER sees
// the full L2 Ethernet frame at skb->data without needing a veth pair.
func openRawLoopbackSocket(t *testing.T, prog *ebpf.Program) int {
	t.Helper()
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatalf("InterfaceByName(lo): %v", err)
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_IP)))
	if err != nil {
		t.Fatalf("socket(AF_PACKET): %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{
		Protocol: htons(unix.ETH_P_IP),
		Ifindex:  lo.Index,
	}); err != nil {
		t.Fatalf("bind(AF_PACKET, lo): %v", err)
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ATTACH_BPF, prog.FD()); err != nil {
		t.Fatalf("SO_ATTACH_BPF: %v", err)
	}
	return fd
}

func assertEthIPv4UDP(t *testing.T, data []byte, wantDstPort uint16) {
	t.Helper()
	pkt := gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.Default)
	if pkt.Layer(layers.LayerTypeEthernet) == nil {
		t.Fatalf("missing Ethernet layer in captured bytes: %x", data)
	}
	if pkt.Layer(layers.LayerTypeIPv4) == nil {
		t.Fatalf("missing IPv4 layer in captured bytes: %x", data)
	}
	udpLayer := pkt.Layer(layers.LayerTypeUDP)
	if udpLayer == nil {
		t.Fatalf("missing UDP layer in captured bytes: %x", data)
	}
	if got := uint16(udpLayer.(*layers.UDP).DstPort); got != wantDstPort {
		t.Fatalf("UDP dst port = %d, want %d", got, wantDstPort)
	}
}

// TestBpfSocketFilterCapture verifies BPF_PROG_TYPE_SOCKET_FILTER capture on
// loopback AF_PACKET SOCK_RAW (veth-free): entry, exit, exit-miss, gated
// (entry+exit), and byte-length verdict normalization (skb->len of two
// different frame sizes both match `action == SKF_PASS`, while return 0
// matches `action == SKF_DROP`).
func TestBpfSocketFilterCapture(t *testing.T) {
	testutil.SkipIfNotRoot(t)

	passProg := loadSocketFilterTarget(t, "sf_pass_len", "skb->len")
	dropProg := loadSocketFilterTarget(t, "sf_drop_zero", "0")

	_ = openRawLoopbackSocket(t, passProg)
	_ = openRawLoopbackSocket(t, dropProg)

	// Bind an ephemeral UDP sink on 127.0.0.1 so our test frames have a unique dst port.
	sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer func() { _ = sink.Close() }()
	dstPort := uint16(sink.LocalAddr().(*net.UDPAddr).Port)

	// Two distinct payload sizes -> 60B and 128B L2 Ethernet frames (14+20+8+payload).
	payloadSmall := make([]byte, 60-42)
	copy(payloadSmall, "SF60")
	payloadLarge := make([]byte, 128-42)
	copy(payloadLarge, "SF128")

	sendTwoSizes := func(t *testing.T) {
		t.Helper()
		sendLoopbackUDP(t, int(dstPort), payloadSmall)
		sendLoopbackUDP(t, int(dstPort), payloadLarge)
		time.Sleep(50 * time.Millisecond)
	}

	portFilter := fmt.Sprintf("eth/ipv4/udp where udp.dport == %d", dstPort)
	passFilter := fmt.Sprintf("eth/ipv4/udp where udp.dport == %d and action == SKF_PASS", dstPort)
	dropFilter := fmt.Sprintf("eth/ipv4/udp where udp.dport == %d and action == SKF_DROP", dstPort)

	t.Run("entry", func(t *testing.T) {
		probe, err := LoadMultiPoint(
			[]attach.Target{{Program: passProg, FuncName: "sf_pass_len", Type: ebpf.SocketFilter}},
			[]Stage{{Expr: portFilter}},
			nil, true, nil, EmitBoth,
		)
		if err != nil {
			t.Fatalf("LoadMultiPoint: %+v", err)
		}
		defer func() { _ = probe.Close() }()

		sendTwoSizes(t)
		if err := probe.Quiesce(); err != nil {
			t.Fatal(err)
		}
		got := readCapture(t, probe)
		if len(got[0]) < 2 || len(got[1]) != 0 {
			t.Fatalf("entry captured = (%d, %d), want (>=2, 0)", len(got[0]), len(got[1]))
		}
		seenLengths := map[uint32]bool{}
		for _, pkt := range got[0] {
			assertEthIPv4UDP(t, pkt.Data, dstPort)
			seenLengths[pkt.OrigLen] = true
		}
		if !seenLengths[60] || !seenLengths[128] {
			t.Fatalf("expected OrigLen 60 and 128, got %v", seenLengths)
		}
	})

	t.Run("exit-pass-normalized", func(t *testing.T) {
		probe, err := LoadMultiPoint(
			[]attach.Target{{Program: passProg, FuncName: "sf_pass_len", Type: ebpf.SocketFilter}},
			[]Stage{{Expr: passFilter, IsFexit: true}},
			nil, true, nil, EmitBoth,
		)
		if err != nil {
			t.Fatalf("LoadMultiPoint: %+v", err)
		}
		defer func() { _ = probe.Close() }()

		sendTwoSizes(t)
		if err := probe.Quiesce(); err != nil {
			t.Fatal(err)
		}
		got := readCapture(t, probe)
		if len(got[1]) < 2 {
			t.Fatalf("exit SKF_PASS captured = %d, want >= 2 (60B and 128B)", len(got[1]))
		}
		seenActions := map[uint32]bool{}
		for _, pkt := range got[1] {
			assertEthIPv4UDP(t, pkt.Data, dstPort)
			seenActions[pkt.Action] = true
		}
		if !seenActions[60] || !seenActions[128] {
			t.Fatalf("expected raw byte-length actions 60 and 128 normalized to SKF_PASS, got %v", seenActions)
		}
	})

	t.Run("exit-miss", func(t *testing.T) {
		probe, err := LoadMultiPoint(
			[]attach.Target{{Program: passProg, FuncName: "sf_pass_len", Type: ebpf.SocketFilter}},
			[]Stage{{Expr: dropFilter, IsFexit: true}},
			nil, true, nil, EmitBoth,
		)
		if err != nil {
			t.Fatalf("LoadMultiPoint: %+v", err)
		}
		defer func() { _ = probe.Close() }()

		sendTwoSizes(t)
		if err := probe.Quiesce(); err != nil {
			t.Fatal(err)
		}
		got := readCapture(t, probe)
		if len(got[1]) != 0 {
			t.Fatalf("exit SKF_DROP on pass prog captured = %d, want 0", len(got[1]))
		}
	})

	t.Run("exit-drop", func(t *testing.T) {
		probe, err := LoadMultiPoint(
			[]attach.Target{{Program: dropProg, FuncName: "sf_drop_zero", Type: ebpf.SocketFilter}},
			[]Stage{{Expr: dropFilter, IsFexit: true}},
			nil, true, nil, EmitBoth,
		)
		if err != nil {
			t.Fatalf("LoadMultiPoint: %+v", err)
		}
		defer func() { _ = probe.Close() }()

		sendTwoSizes(t)
		if err := probe.Quiesce(); err != nil {
			t.Fatal(err)
		}
		got := readCapture(t, probe)
		if len(got[1]) < 2 {
			t.Fatalf("exit SKF_DROP on drop prog captured = %d, want >= 2", len(got[1]))
		}
		for _, pkt := range got[1] {
			if pkt.Action != 0 {
				t.Fatalf("drop action = %d, want 0", pkt.Action)
			}
		}
	})

	t.Run("gated", func(t *testing.T) {
		probe, err := LoadMultiPoint(
			[]attach.Target{{Program: passProg, FuncName: "sf_pass_len", Type: ebpf.SocketFilter}},
			[]Stage{
				{Expr: portFilter},
				{Expr: passFilter, IsFexit: true},
			},
			nil, true, nil, EmitBoth,
		)
		if err != nil {
			t.Fatalf("LoadMultiPoint: %+v", err)
		}
		defer func() { _ = probe.Close() }()

		sendTwoSizes(t)
		if err := probe.Quiesce(); err != nil {
			t.Fatal(err)
		}
		got := readCapture(t, probe)
		if len(got[0]) < 2 || len(got[0]) != len(got[1]) {
			t.Fatalf("gated captured = (%d, %d), want equal counts >= 2", len(got[0]), len(got[1]))
		}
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
				t.Fatalf("CPU %d leaked holdDepth=%d", cpu, depth)
			}
		}
	})
}
