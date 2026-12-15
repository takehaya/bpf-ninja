package inject

import (
	"bytes"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/takehaya/bpf-ninja/internal/testutil"
	"github.com/takehaya/bpf-ninja/pkg/injectcheck"
)

const skSKBInjectSource = `
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct policy { __u64 verdict; };
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, struct policy);
} policies SEC(".maps");

SEC("sk_skb/stream_verdict")
int skskb_main(struct __sk_buff *skb) {
	__u32 key = 1;
	struct policy *p = bpf_map_lookup_elem(&policies, &key);
	if (!p)
		return SK_DROP;
	return (__u32)p->verdict;
}
char _license[] SEC("license") = "GPL";
`

const skMsgInjectSource = `
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct policy { __u64 verdict; };
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, struct policy);
} policies SEC(".maps");

SEC("sk_msg")
int skmsg_main(struct sk_msg_md *msg) {
	__u32 key = 1;
	struct policy *p = bpf_map_lookup_elem(&policies, &key);
	if (!p)
		return SK_DROP;
	return (__u32)p->verdict;
}
char _license[] SEC("license") = "GPL";
`

func newInjectLoopbackTCPPair(t *testing.T) (cli, srv *net.TCPConn) {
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

func putInjectSockMap(t *testing.T, m *ebpf.Map, conn *net.TCPConn) {
	t.Helper()
	rc, err := conn.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	var putErr error
	if err := rc.Control(func(fd uintptr) {
		putErr = m.Put(uint32(0), uint32(fd))
	}); err != nil {
		t.Fatalf("Control: %v", err)
	}
	if putErr != nil {
		t.Fatalf("SockMap.Put: %v", putErr)
	}
}

// TestBpfLookupHooksSkSKB verifies DiscoverLookups, TransformLookup,
// injectcheck, kernel load, and runtime hook observation on SK_SKB via
// loopback TCP SOCKMAP (veth-free).
func TestBpfLookupHooksSkSKB(t *testing.T) {
	testutil.SkipIfNotRoot(t)

	objPath := testutil.CompileBPFSource(t, skSKBInjectSource)
	elfBytes, err := os.ReadFile(objPath)
	if err != nil {
		t.Fatalf("read compiled ELF: %v", err)
	}

	sites, err := DiscoverLookups(elfBytes, "skskb_main")
	if err != nil {
		t.Fatalf("DiscoverLookups: %v", err)
	}
	if len(sites) != 1 || sites[0].MapName != "policies" || sites[0].Reason != "" {
		t.Fatalf("unexpected discovered sites: %+v", sites)
	}

	srcSpec, err := ebpf.LoadCollectionSpec(objPath)
	if err != nil {
		t.Fatalf("LoadCollectionSpec: %v", err)
	}
	workSpec := srcSpec.Copy()
	origInsns := workSpec.Programs["skskb_main"].Instructions
	injectcheck.Label(origInsns)
	origCopy := append(origInsns[:0:0], origInsns...)

	const lowest = int16(-64)
	plan, err := transformLookup(workSpec, LookupRequest{
		ProgramName: "skskb_main",
		Auto:        true,
		HookName:    "ninja_skskb",
		Stack:       StackAudit{LowestOffset: lowest},
	})
	if err != nil {
		t.Fatalf("transformLookup: %v", err)
	}
	if len(plan.hooks) != 1 {
		t.Fatalf("expected 1 generated hook, got %+v", plan.hooks)
	}
	verifyLookupCheck(t, origCopy, workSpec.Programs["skskb_main"].Instructions, plan, lowest)

	coll, err := ebpf.NewCollection(workSpec)
	if err != nil {
		t.Fatalf("load transformed SK_SKB program: %+v", err)
	}
	defer coll.Close()

	if err := coll.Maps["policies"].Put(uint32(1), uint64(1)); err != nil {
		t.Fatalf("populate policies map: %v", err)
	}
	cntMap := attachCountObserver(t, coll.Programs["skskb_main"], plan.hooks[0].Name)

	sm, err := ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.SockMap,
		KeySize:    4,
		ValueSize:  4,
		MaxEntries: 4,
	})
	if err != nil {
		t.Fatalf("NewMap(SockMap): %v", err)
	}
	defer func() { _ = sm.Close() }()

	if err := link.RawAttachProgram(link.RawAttachProgramOptions{
		Target:  sm.FD(),
		Program: coll.Programs["skskb_main"],
		Attach:  ebpf.AttachSkSKBStreamVerdict,
	}); err != nil {
		t.Fatalf("RawAttachProgram(SK_SKB): %v", err)
	}
	defer func() {
		_ = link.RawDetachProgram(link.RawDetachProgramOptions{
			Target:  sm.FD(),
			Program: coll.Programs["skskb_main"],
			Attach:  ebpf.AttachSkSKBStreamVerdict,
		})
	}()

	cli, srv := newInjectLoopbackTCPPair(t)
	putInjectSockMap(t, sm, srv)

	payload := []byte("GET /health HTTP/1.1\r\n\r\n")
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

	var hits uint64
	if err := cntMap.Lookup(uint32(0), &hits); err != nil {
		t.Fatalf("lookup observer count: %v", err)
	}
	if hits == 0 {
		t.Fatalf("expected >= 1 injected hook hit on SK_SKB, got 0")
	}
}

// TestBpfLookupHooksSkMsg verifies DiscoverLookups, TransformLookup,
// injectcheck, kernel load (proving 8-byte offset-0 sk_msg_md.data ctxRead),
// and runtime hook observation on SK_MSG via loopback TCP SOCKMAP (veth-free).
func TestBpfLookupHooksSkMsg(t *testing.T) {
	testutil.SkipIfNotRoot(t)

	objPath := testutil.CompileBPFSource(t, skMsgInjectSource)
	elfBytes, err := os.ReadFile(objPath)
	if err != nil {
		t.Fatalf("read compiled ELF: %v", err)
	}

	sites, err := DiscoverLookups(elfBytes, "skmsg_main")
	if err != nil {
		t.Fatalf("DiscoverLookups: %v", err)
	}
	if len(sites) != 1 || sites[0].MapName != "policies" || sites[0].Reason != "" {
		t.Fatalf("unexpected discovered sites: %+v", sites)
	}

	srcSpec, err := ebpf.LoadCollectionSpec(objPath)
	if err != nil {
		t.Fatalf("LoadCollectionSpec: %v", err)
	}
	workSpec := srcSpec.Copy()
	origInsns := workSpec.Programs["skmsg_main"].Instructions
	injectcheck.Label(origInsns)
	origCopy := append(origInsns[:0:0], origInsns...)

	const lowest = int16(-64)
	plan, err := transformLookup(workSpec, LookupRequest{
		ProgramName: "skmsg_main",
		Auto:        true,
		HookName:    "ninja_skmsg",
		Stack:       StackAudit{LowestOffset: lowest},
	})
	if err != nil {
		t.Fatalf("transformLookup: %v", err)
	}
	if len(plan.hooks) != 1 {
		t.Fatalf("expected 1 generated hook, got %+v", plan.hooks)
	}
	verifyLookupCheck(t, origCopy, workSpec.Programs["skmsg_main"].Instructions, plan, lowest)

	coll, err := ebpf.NewCollection(workSpec)
	if err != nil {
		t.Fatalf("load transformed SK_MSG program: %+v", err)
	}
	defer coll.Close()

	if err := coll.Maps["policies"].Put(uint32(1), uint64(1)); err != nil {
		t.Fatalf("populate policies map: %v", err)
	}
	cntMap := attachCountObserver(t, coll.Programs["skmsg_main"], plan.hooks[0].Name)

	sm, err := ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.SockMap,
		KeySize:    4,
		ValueSize:  4,
		MaxEntries: 4,
	})
	if err != nil {
		t.Fatalf("NewMap(SockMap): %v", err)
	}
	defer func() { _ = sm.Close() }()

	if err := link.RawAttachProgram(link.RawAttachProgramOptions{
		Target:  sm.FD(),
		Program: coll.Programs["skmsg_main"],
		Attach:  ebpf.AttachSkMsgVerdict,
	}); err != nil {
		t.Fatalf("RawAttachProgram(SK_MSG): %v", err)
	}
	defer func() {
		_ = link.RawDetachProgram(link.RawDetachProgramOptions{
			Target:  sm.FD(),
			Program: coll.Programs["skmsg_main"],
			Attach:  ebpf.AttachSkMsgVerdict,
		})
	}()

	cli, srv := newInjectLoopbackTCPPair(t)
	putInjectSockMap(t, sm, cli)

	payload := []byte("GET /health HTTP/1.1\r\n\r\n")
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

	var hits uint64
	if err := cntMap.Lookup(uint32(0), &hits); err != nil {
		t.Fatalf("lookup observer count: %v", err)
	}
	if hits == 0 {
		t.Fatalf("expected >= 1 injected hook hit on SK_MSG, got 0")
	}
}
