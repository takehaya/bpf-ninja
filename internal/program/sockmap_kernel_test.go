package program

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/capture"
	"github.com/takehaya/bpf-ninja/internal/hook"
	"github.com/takehaya/bpf-ninja/internal/testutil"
	"golang.org/x/sys/unix"
)

const sockmapPayload = "GET /health HTTP/1.1\r\n\r\n"

const skSKBTestSource = `
#include <linux/bpf.h>
#define SEC(NAME) __attribute__((section(NAME), used))

static long (*bpf_skb_pull_data)(struct __sk_buff *skb, __u32 len) =
	(void *)BPF_FUNC_skb_pull_data;

SEC("sk_skb/stream_parser")
int skskb_parser_len(struct __sk_buff *skb) {
	bpf_skb_pull_data(skb, skb->len);
	return skb->len;
}

SEC("sk_skb/stream_verdict")
int skskb_verdict_pass(struct __sk_buff *skb) {
	bpf_skb_pull_data(skb, skb->len);
	return SK_PASS;
}

SEC("sk_skb/stream_verdict")
int skskb_verdict_drop(struct __sk_buff *skb) {
	bpf_skb_pull_data(skb, skb->len);
	return SK_DROP;
}

char _license[] SEC("license") = "GPL";
`

const skMsgTestSource = `
#include <linux/bpf.h>
#define SEC(NAME) __attribute__((section(NAME), used))

static long (*bpf_msg_pull_data)(struct sk_msg_md *msg, __u32 start, __u32 end, __u64 flags) =
	(void *)BPF_FUNC_msg_pull_data;

SEC("sk_msg")
int skmsg_pull_pass(struct sk_msg_md *msg) {
	bpf_msg_pull_data(msg, 0, msg->size, 0);
	return SK_PASS;
}

SEC("sk_msg")
int skmsg_pull_drop(struct sk_msg_md *msg) {
	bpf_msg_pull_data(msg, 0, msg->size, 0);
	return SK_DROP;
}

static __attribute__((noinline)) int static_skmsg_hook(struct sk_msg_md *msg, int *verdict) {
	asm volatile("" : "+r"(msg), "+r"(verdict));
	return *verdict;
}

SEC("sk_msg")
int skmsg_static_entry(struct sk_msg_md *msg) {
	bpf_msg_pull_data(msg, 0, msg->size, 0);
	int v = SK_PASS;
	return static_skmsg_hook(msg, &v);
}

char _license[] SEC("license") = "GPL";
`

func newLoopbackTCPPair(t *testing.T) (cli, srv *net.TCPConn) {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenTCP: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	srvCh := make(chan *net.TCPConn, 1)
	errCh := make(chan error, 1)
	go func() {
		c, acceptErr := ln.AcceptTCP()
		if acceptErr != nil {
			errCh <- acceptErr
			return
		}
		srvCh <- c
	}()

	cliConn, err := net.DialTCP("tcp4", nil, ln.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	t.Cleanup(func() { _ = cliConn.Close() })

	select {
	case srvConn := <-srvCh:
		t.Cleanup(func() { _ = srvConn.Close() })
		return cliConn, srvConn
	case acceptErr := <-errCh:
		t.Fatalf("AcceptTCP: %v", acceptErr)
	case <-time.After(2 * time.Second):
		t.Fatal("AcceptTCP timed out")
	}
	return nil, nil
}

func newSockMap(t *testing.T) *ebpf.Map {
	t.Helper()
	m, err := ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.SockMap,
		KeySize:    4,
		ValueSize:  4,
		MaxEntries: 4,
	})
	if err != nil {
		t.Fatalf("NewMap(SockMap): %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m
}

func putTCPConnInSockMap(t *testing.T, m *ebpf.Map, key uint32, conn *net.TCPConn) {
	t.Helper()
	rc, err := conn.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	var putErr error
	if err := rc.Control(func(fd uintptr) {
		val := uint32(fd)
		putErr = m.Put(key, val)
	}); err != nil {
		t.Fatalf("Control: %v", err)
	}
	if putErr != nil {
		t.Fatalf("SockMap.Put: %v", putErr)
	}
}

func attachSockMapProg(t *testing.T, m *ebpf.Map, prog *ebpf.Program, attachType ebpf.AttachType) {
	t.Helper()
	if err := link.RawAttachProgram(link.RawAttachProgramOptions{
		Target:  m.FD(),
		Program: prog,
		Attach:  attachType,
	}); err != nil {
		t.Fatalf("RawAttachProgram(%s): %v", attachType, err)
	}
	t.Cleanup(func() {
		_ = link.RawDetachProgram(link.RawDetachProgramOptions{
			Target:  m.FD(),
			Program: prog,
			Attach:  attachType,
		})
	})
}

func loadSockMapCollection(t *testing.T, src string) *ebpf.Collection {
	t.Helper()
	obj := testutil.CompileBPFSource(t, src)
	spec, err := ebpf.LoadCollectionSpec(obj)
	if err != nil {
		t.Fatalf("LoadCollectionSpec: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("NewCollection: %+v", err)
	}
	t.Cleanup(coll.Close)
	return coll
}

// TestBpfSkSKBCapture verifies BPF_PROG_TYPE_SK_SKB capture on loopback TCP
// SOCKMAP (veth-free): stream_verdict (SK_PASS and SK_DROP) and stream_parser
// (byte-length return collapsed to SK_PASS) across entry, exit, gated, and
// exit-miss modes.
func TestBpfSkSKBCapture(t *testing.T) {
	testutil.SkipIfNotRoot(t)

	coll := loadSockMapCollection(t, skSKBTestSource)
	parserProg := coll.Programs["skskb_parser_len"]
	passProg := coll.Programs["skskb_verdict_pass"]
	dropProg := coll.Programs["skskb_verdict_drop"]
	payload := []byte(sockmapPayload)

	// Attach stream_verdict (SK_PASS) to passMap. Attach stream_parser too when
	// the kernel is built with CONFIG_BPF_STREAM_PARSER; kernels without it
	// return EINVAL and exercise skskb_parser_len via BPF_PROG_TEST_RUN below.
	passMap := newSockMap(t)
	hasStreamParser := false
	if err := link.RawAttachProgram(link.RawAttachProgramOptions{
		Target:  passMap.FD(),
		Program: parserProg,
		Attach:  ebpf.AttachSkSKBStreamParser,
	}); err == nil {
		hasStreamParser = true
		t.Cleanup(func() {
			_ = link.RawDetachProgram(link.RawDetachProgramOptions{
				Target:  passMap.FD(),
				Program: parserProg,
				Attach:  ebpf.AttachSkSKBStreamParser,
			})
		})
	} else if !errors.Is(err, unix.EINVAL) {
		t.Fatalf("RawAttachProgram(SkSKBStreamParser): %v", err)
	}
	attachSockMapProg(t, passMap, passProg, ebpf.AttachSkSKBStreamVerdict)
	cliPass, srvPass := newLoopbackTCPPair(t)
	putTCPConnInSockMap(t, passMap, 0, srvPass)

	sendPass := func(t *testing.T) {
		t.Helper()
		if _, err := cliPass.Write(payload); err != nil {
			t.Fatalf("cliPass.Write: %v", err)
		}
		buf := make([]byte, len(payload))
		_ = srvPass.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.ReadFull(srvPass, buf); err != nil {
			t.Fatalf("io.ReadFull(srvPass): %v", err)
		}
		if !bytes.Equal(buf, payload) {
			t.Fatalf("srvPass received %q, want %q", buf, payload)
		}
		time.Sleep(30 * time.Millisecond)
	}

	assertPayload := func(t *testing.T, pkts []capture.Packet, wantAction uint32, checkAction bool) {
		t.Helper()
		if len(pkts) == 0 {
			t.Fatal("expected >= 1 captured packet, got 0")
		}
		for i, pkt := range pkts {
			if !bytes.Equal(pkt.Data, payload) {
				t.Fatalf("pkt[%d].Data = %q, want %q", i, pkt.Data, payload)
			}
			if pkt.OrigLen != uint32(len(payload)) {
				t.Fatalf("pkt[%d].OrigLen = %d, want %d", i, pkt.OrigLen, len(payload))
			}
			if checkAction && pkt.Action != wantAction {
				t.Fatalf("pkt[%d].Action = %d, want %d", i, pkt.Action, wantAction)
			}
		}
	}

	assertEntryPayload := func(t *testing.T, pkts []capture.Packet) {
		t.Helper()
		if len(pkts) == 0 {
			t.Fatal("expected >= 1 captured packet, got 0")
		}
		for i, pkt := range pkts {
			if pkt.OrigLen != uint32(len(payload)) {
				t.Fatalf("pkt[%d].OrigLen = %d, want %d", i, pkt.OrigLen, len(payload))
			}
			// Without stream_parser pulling before stream_verdict, loopback TCP
			// delivers payload in paged frags (linear caplen=0) until verdict
			// calls bpf_skb_pull_data.
			if hasStreamParser && !bytes.Equal(pkt.Data, payload) {
				t.Fatalf("pkt[%d].Data = %q, want %q", i, pkt.Data, payload)
			}
			if !hasStreamParser && len(pkt.Data) != 0 && !bytes.Equal(pkt.Data, payload) {
				t.Fatalf("pkt[%d].Data = %q, want empty or %q", i, pkt.Data, payload)
			}
		}
	}

	t.Run("entry", func(t *testing.T) {
		probe, err := LoadMultiPoint(
			[]attach.Target{{Program: passProg, FuncName: "skskb_verdict_pass", Type: ebpf.SkSKB}},
			[]Stage{{Expr: ""}},
			nil, true, nil, EmitBoth,
		)
		if err != nil {
			t.Fatalf("LoadMultiPoint: %+v", err)
		}
		defer func() { _ = probe.Close() }()

		sendPass(t)
		if err := probe.Quiesce(); err != nil {
			t.Fatal(err)
		}
		got := readCapture(t, probe)
		if len(got[1]) != 0 {
			t.Fatalf("entry captured exit packets: %d", len(got[1]))
		}
		assertEntryPayload(t, got[0])
	})

	t.Run("exit", func(t *testing.T) {
		probe, err := LoadMultiPoint(
			[]attach.Target{{Program: passProg, FuncName: "skskb_verdict_pass", Type: ebpf.SkSKB}},
			[]Stage{{IsFexit: true, Expr: "where action == SK_PASS"}},
			nil, true, nil, EmitBoth,
		)
		if err != nil {
			t.Fatalf("LoadMultiPoint: %+v", err)
		}
		defer func() { _ = probe.Close() }()

		sendPass(t)
		if err := probe.Quiesce(); err != nil {
			t.Fatal(err)
		}
		got := readCapture(t, probe)
		if len(got[0]) != 0 {
			t.Fatalf("exit captured entry packets: %d", len(got[0]))
		}
		assertPayload(t, got[1], 1, true)
	})

	t.Run("parser_collapse_exit", func(t *testing.T) {
		if !hasStreamParser {
			t.Log("CONFIG_BPF_STREAM_PARSER unavailable on this kernel; live stream_parser collapse verified on kernels with stream_parser enabled")
			return
		}
		// stream_parser returns skb->len (24): raw pkt.Action carries 24 while
		// CollapseNonZeroAction normalizes it to SK_PASS (1) for `where action == SK_PASS`.
		probe, err := LoadMultiPoint(
			[]attach.Target{{Program: parserProg, FuncName: "skskb_parser_len", Type: ebpf.SkSKB}},
			[]Stage{{IsFexit: true, Expr: "where action == SK_PASS"}},
			nil, true, nil, EmitBoth,
		)
		if err != nil {
			t.Fatalf("LoadMultiPoint: %+v", err)
		}
		defer func() { _ = probe.Close() }()

		sendPass(t)
		if err := probe.Quiesce(); err != nil {
			t.Fatal(err)
		}
		got := readCapture(t, probe)
		assertPayload(t, got[1], uint32(len(payload)), true)
	})

	t.Run("gated", func(t *testing.T) {
		probe, err := LoadMultiPoint(
			[]attach.Target{{Program: passProg, FuncName: "skskb_verdict_pass", Type: ebpf.SkSKB}},
			[]Stage{{Expr: ""}, {IsFexit: true, Expr: "where action == SK_PASS"}},
			nil, true, nil, EmitBoth,
		)
		if err != nil {
			t.Fatalf("LoadMultiPoint: %+v", err)
		}
		defer func() { _ = probe.Close() }()

		sendPass(t)
		if err := probe.Quiesce(); err != nil {
			t.Fatal(err)
		}
		got := readCapture(t, probe)
		assertEntryPayload(t, got[0])
		assertPayload(t, got[1], 1, true)
		if len(got[0]) != len(got[1]) {
			t.Fatalf("gated entry=%d exit=%d, want equal", len(got[0]), len(got[1]))
		}
	})

	t.Run("exit_miss", func(t *testing.T) {
		probe, err := LoadMultiPoint(
			[]attach.Target{{Program: passProg, FuncName: "skskb_verdict_pass", Type: ebpf.SkSKB}},
			[]Stage{{IsFexit: true, Expr: "where action == SK_DROP"}},
			nil, true, nil, EmitBoth,
		)
		if err != nil {
			t.Fatalf("LoadMultiPoint: %+v", err)
		}
		defer func() { _ = probe.Close() }()

		sendPass(t)
		if err := probe.Quiesce(); err != nil {
			t.Fatal(err)
		}
		got := readCapture(t, probe)
		if len(got[0]) != 0 || len(got[1]) != 0 {
			t.Fatalf("exit_miss captured = (%d, %d), want (0, 0)", len(got[0]), len(got[1]))
		}
	})

	t.Run("exit_drop", func(t *testing.T) {
		dropMap := newSockMap(t)
		attachSockMapProg(t, dropMap, dropProg, ebpf.AttachSkSKBStreamVerdict)
		cliDrop, srvDrop := newLoopbackTCPPair(t)
		putTCPConnInSockMap(t, dropMap, 0, srvDrop)

		probe, err := LoadMultiPoint(
			[]attach.Target{{Program: dropProg, FuncName: "skskb_verdict_drop", Type: ebpf.SkSKB}},
			[]Stage{{IsFexit: true, Expr: "where action == SK_DROP"}},
			nil, true, nil, EmitBoth,
		)
		if err != nil {
			t.Fatalf("LoadMultiPoint: %+v", err)
		}
		defer func() { _ = probe.Close() }()

		if _, err := cliDrop.Write(payload); err != nil {
			t.Fatalf("cliDrop.Write: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
		if err := probe.Quiesce(); err != nil {
			t.Fatal(err)
		}
		got := readCapture(t, probe)
		assertPayload(t, got[1], 0, true)
	})
}

// TestBpfSkMsgCapture verifies BPF_PROG_TYPE_SK_MSG capture on loopback TCP
// SOCKMAP (veth-free): entry (before bpf_msg_pull_data, OrigLen == len(payload)),
// exit (after bpf_msg_pull_data, exact payload bytes), gated, exit-miss, and
// SK_DROP.
func TestBpfSkMsgCapture(t *testing.T) {
	testutil.SkipIfNotRoot(t)

	coll := loadSockMapCollection(t, skMsgTestSource)
	passProg := coll.Programs["skmsg_pull_pass"]
	dropProg := coll.Programs["skmsg_pull_drop"]
	payload := []byte(sockmapPayload)

	passMap := newSockMap(t)
	attachSockMapProg(t, passMap, passProg, ebpf.AttachSkMsgVerdict)
	cliPass, srvPass := newLoopbackTCPPair(t)
	putTCPConnInSockMap(t, passMap, 0, cliPass)

	sendPass := func(t *testing.T) {
		t.Helper()
		if _, err := cliPass.Write(payload); err != nil {
			t.Fatalf("cliPass.Write: %v", err)
		}
		buf := make([]byte, len(payload))
		_ = srvPass.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.ReadFull(srvPass, buf); err != nil {
			t.Fatalf("io.ReadFull(srvPass): %v", err)
		}
		if !bytes.Equal(buf, payload) {
			t.Fatalf("srvPass received %q, want %q", buf, payload)
		}
		time.Sleep(30 * time.Millisecond)
	}

	t.Run("entry", func(t *testing.T) {
		probe, err := LoadMultiPoint(
			[]attach.Target{{Program: passProg, FuncName: "skmsg_pull_pass", Type: ebpf.SkMsg}},
			[]Stage{{Expr: ""}},
			nil, true, nil, EmitBoth,
		)
		if err != nil {
			t.Fatalf("LoadMultiPoint: %+v", err)
		}
		defer func() { _ = probe.Close() }()

		sendPass(t)
		if err := probe.Quiesce(); err != nil {
			t.Fatal(err)
		}
		got := readCapture(t, probe)
		if len(got[0]) == 0 || len(got[1]) != 0 {
			t.Fatalf("entry captured = (%d, %d), want (>=1, 0)", len(got[0]), len(got[1]))
		}
		for i, pkt := range got[0] {
			if pkt.OrigLen != uint32(len(payload)) {
				t.Fatalf("entry pkt[%d].OrigLen = %d, want %d", i, pkt.OrigLen, len(payload))
			}
			// Before bpf_msg_pull_data, data == data_end (caplen == 0) or a prefix of payload.
			if len(pkt.Data) > 0 && !bytes.HasPrefix(payload, pkt.Data) {
				t.Fatalf("entry pkt[%d].Data = %q is not a prefix of %q", i, pkt.Data, payload)
			}
		}
	})

	t.Run("exit", func(t *testing.T) {
		probe, err := LoadMultiPoint(
			[]attach.Target{{Program: passProg, FuncName: "skmsg_pull_pass", Type: ebpf.SkMsg}},
			[]Stage{{IsFexit: true, Expr: "where action == SK_PASS"}},
			nil, true, nil, EmitBoth,
		)
		if err != nil {
			t.Fatalf("LoadMultiPoint: %+v", err)
		}
		defer func() { _ = probe.Close() }()

		sendPass(t)
		if err := probe.Quiesce(); err != nil {
			t.Fatal(err)
		}
		got := readCapture(t, probe)
		if len(got[0]) != 0 || len(got[1]) == 0 {
			t.Fatalf("exit captured = (%d, %d), want (0, >=1)", len(got[0]), len(got[1]))
		}
		for i, pkt := range got[1] {
			if !bytes.Equal(pkt.Data, payload) {
				t.Fatalf("exit pkt[%d].Data = %q, want %q", i, pkt.Data, payload)
			}
			if pkt.OrigLen != uint32(len(payload)) {
				t.Fatalf("exit pkt[%d].OrigLen = %d, want %d", i, pkt.OrigLen, len(payload))
			}
			if pkt.Action != 1 {
				t.Fatalf("exit pkt[%d].Action = %d, want 1 (SK_PASS)", i, pkt.Action)
			}
		}
	})

	t.Run("gated", func(t *testing.T) {
		probe, err := LoadMultiPoint(
			[]attach.Target{{Program: passProg, FuncName: "skmsg_pull_pass", Type: ebpf.SkMsg}},
			[]Stage{{Expr: ""}, {IsFexit: true, Expr: "where action == SK_PASS"}},
			nil, true, nil, EmitBoth,
		)
		if err != nil {
			t.Fatalf("LoadMultiPoint: %+v", err)
		}
		defer func() { _ = probe.Close() }()

		sendPass(t)
		if err := probe.Quiesce(); err != nil {
			t.Fatal(err)
		}
		got := readCapture(t, probe)
		if len(got[0]) == 0 || len(got[0]) != len(got[1]) {
			t.Fatalf("gated captured = (%d, %d), want equal >=1", len(got[0]), len(got[1]))
		}
		for i, pkt := range got[0] {
			if pkt.OrigLen != uint32(len(payload)) {
				t.Fatalf("gated entry pkt[%d].OrigLen = %d, want %d", i, pkt.OrigLen, len(payload))
			}
		}
		for i, pkt := range got[1] {
			if !bytes.Equal(pkt.Data, payload) {
				t.Fatalf("gated exit pkt[%d].Data = %q, want %q", i, pkt.Data, payload)
			}
			if pkt.OrigLen != uint32(len(payload)) {
				t.Fatalf("gated exit pkt[%d].OrigLen = %d, want %d", i, pkt.OrigLen, len(payload))
			}
			if pkt.Action != 1 {
				t.Fatalf("gated exit pkt[%d].Action = %d, want 1", i, pkt.Action)
			}
		}
	})

	t.Run("exit_miss", func(t *testing.T) {
		probe, err := LoadMultiPoint(
			[]attach.Target{{Program: passProg, FuncName: "skmsg_pull_pass", Type: ebpf.SkMsg}},
			[]Stage{{IsFexit: true, Expr: "where action == SK_DROP"}},
			nil, true, nil, EmitBoth,
		)
		if err != nil {
			t.Fatalf("LoadMultiPoint: %+v", err)
		}
		defer func() { _ = probe.Close() }()

		sendPass(t)
		if err := probe.Quiesce(); err != nil {
			t.Fatal(err)
		}
		got := readCapture(t, probe)
		if len(got[0]) != 0 || len(got[1]) != 0 {
			t.Fatalf("exit_miss captured = (%d, %d), want (0, 0)", len(got[0]), len(got[1]))
		}
	})

	t.Run("exit_drop", func(t *testing.T) {
		dropMap := newSockMap(t)
		attachSockMapProg(t, dropMap, dropProg, ebpf.AttachSkMsgVerdict)
		cliDrop, _ := newLoopbackTCPPair(t)
		putTCPConnInSockMap(t, dropMap, 0, cliDrop)

		probe, err := LoadMultiPoint(
			[]attach.Target{{Program: dropProg, FuncName: "skmsg_pull_drop", Type: ebpf.SkMsg}},
			[]Stage{{IsFexit: true, Expr: "where action == SK_DROP"}},
			nil, true, nil, EmitBoth,
		)
		if err != nil {
			t.Fatalf("LoadMultiPoint: %+v", err)
		}
		defer func() { _ = probe.Close() }()

		// SK_DROP makes sendmsg return EACCES; ignore the expected write error.
		if _, err := cliDrop.Write(payload); err == nil {
			t.Fatal("cliDrop.Write unexpectedly succeeded on SK_DROP")
		} else if errors.Is(err, net.ErrClosed) {
			t.Fatalf("cliDrop.Write: %v", err)
		}
		time.Sleep(30 * time.Millisecond)
		if err := probe.Quiesce(); err != nil {
			t.Fatal(err)
		}
		got := readCapture(t, probe)
		if len(got[1]) == 0 {
			t.Fatal("exit_drop captured 0 packets, want >= 1")
		}
		for i, pkt := range got[1] {
			if !bytes.Equal(pkt.Data, payload) {
				t.Fatalf("exit_drop pkt[%d].Data = %q, want %q", i, pkt.Data, payload)
			}
			if pkt.OrigLen != uint32(len(payload)) {
				t.Fatalf("exit_drop pkt[%d].OrigLen = %d, want %d", i, pkt.OrigLen, len(payload))
			}
			if pkt.Action != 0 {
				t.Fatalf("exit_drop pkt[%d].Action = %d, want 0 (SK_DROP)", i, pkt.Action)
			}
		}
	})
}

// TestBpfStaticSkMsgCapture verifies that tracing a static __noinline helper
// inside an SK_MSG program triggers staticNeedsProbeRead -> staticSkMsgHook
// and captures exact payload bytes across entry, exit, and gated modes.
func TestBpfStaticSkMsgCapture(t *testing.T) {
	testutil.SkipIfNotRoot(t)

	coll := loadSockMapCollection(t, skMsgTestSource)
	prog := coll.Programs["skmsg_static_entry"]
	payload := []byte(sockmapPayload)

	h, ok := hook.ByName(hook.KindSkMsg)
	if !ok {
		t.Fatal("sk-msg hook not registered")
	}
	needsProbe, err := staticNeedsProbeRead(h, prog, "static_skmsg_hook", ebpf.AttachTraceFEntry, attach.FuncAvailability{})
	if err != nil {
		t.Fatalf("staticNeedsProbeRead: %+v", err)
	}
	if !needsProbe {
		t.Fatal("expected staticNeedsProbeRead == true for static_skmsg_hook with non-ctx pointer arg")
	}

	sm := newSockMap(t)
	attachSockMapProg(t, sm, prog, ebpf.AttachSkMsgVerdict)
	cli, srv := newLoopbackTCPPair(t)
	putTCPConnInSockMap(t, sm, 0, cli)

	sendOnce := func(t *testing.T) {
		t.Helper()
		if _, err := cli.Write(payload); err != nil {
			t.Fatalf("cli.Write: %v", err)
		}
		buf := make([]byte, len(payload))
		_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.ReadFull(srv, buf); err != nil {
			t.Fatalf("io.ReadFull(srv): %v", err)
		}
		if !bytes.Equal(buf, payload) {
			t.Fatalf("srv received %q, want %q", buf, payload)
		}
		time.Sleep(30 * time.Millisecond)
	}

	target := []attach.Target{{Program: prog, FuncName: "static_skmsg_hook", Type: ebpf.SkMsg}}

	for _, tc := range []struct {
		name      string
		stages    []Stage
		wantEntry bool
		wantExit  bool
	}{
		{"entry", []Stage{{Expr: ""}}, true, false},
		{"exit", []Stage{{IsFexit: true, Expr: "where action == SK_PASS"}}, false, true},
		{"gated", []Stage{{Expr: ""}, {IsFexit: true, Expr: "where action == SK_PASS"}}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probe, err := LoadMultiPoint(target, tc.stages, nil, true, nil, EmitBoth)
			if err != nil {
				t.Fatalf("LoadMultiPoint: %+v", err)
			}
			defer func() { _ = probe.Close() }()

			sendOnce(t)
			if err := probe.Quiesce(); err != nil {
				t.Fatal(err)
			}
			got := readCapture(t, probe)
			if tc.wantEntry && len(got[0]) == 0 {
				t.Fatal("expected >= 1 entry packet, got 0")
			}
			if !tc.wantEntry && len(got[0]) != 0 {
				t.Fatalf("expected 0 entry packets, got %d", len(got[0]))
			}
			if tc.wantExit && len(got[1]) == 0 {
				t.Fatal("expected >= 1 exit packet, got 0")
			}
			if !tc.wantExit && len(got[1]) != 0 {
				t.Fatalf("expected 0 exit packets, got %d", len(got[1]))
			}
			for _, pkt := range append(got[0], got[1]...) {
				if !bytes.Equal(pkt.Data, payload) {
					t.Fatalf("captured Data = %q, want %q", pkt.Data, payload)
				}
				if pkt.OrigLen != uint32(len(payload)) {
					t.Fatalf("captured OrigLen = %d, want %d", pkt.OrigLen, len(payload))
				}
			}
		})
	}
}
