package attach

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/takehaya/bpf-ninja/internal/testutil"
	"golang.org/x/sys/unix"
)

const netnsQueryTestSource = `
#include <linux/bpf.h>
__attribute__((section("flow_dissector"), used))
int fd_test_prog(struct __sk_buff *skb) { return BPF_OK; }
char _license[] __attribute__((section("license"), used)) = "GPL";
`

const sockmapQueryTestSource = `
#include <linux/bpf.h>
__attribute__((section("sk_skb/stream_verdict"), used))
int skskb_test_prog(struct __sk_buff *skb) { return SK_PASS; }
__attribute__((section("sk_msg"), used))
int skmsg_test_prog(struct sk_msg_md *msg) { return SK_PASS; }
char _license[] __attribute__((section("license"), used)) = "GPL";
`

// TestFindNetnsPrograms verifies FindNetnsPrograms fails on an empty netns and
// resolves a flow_dissector program attached via RawAttachProgram.
func TestFindNetnsPrograms(t *testing.T) {
	testutil.SkipIfNotRoot(t)

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	origNS, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		t.Fatalf("open orig netns: %v", err)
	}
	defer func() { _ = origNS.Close() }()

	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Fatalf("unshare(CLONE_NEWNET): %v", err)
	}
	t.Cleanup(func() {
		_ = unix.Setns(int(origNS.Fd()), unix.CLONE_NEWNET)
	})

	const threadNSPath = "/proc/thread-self/ns/net"

	// 1. Empty netns returns an error.
	if _, err := FindNetnsPrograms(threadNSPath); err == nil {
		t.Fatal("expected error for empty netns")
	}

	obj := testutil.CompileBPFSource(t, netnsQueryTestSource)
	spec, err := ebpf.LoadCollectionSpec(obj)
	if err != nil {
		t.Fatalf("load spec: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("load collection: %+v", err)
	}
	t.Cleanup(coll.Close)

	prog := coll.Programs["fd_test_prog"]
	pInfo, err := prog.Info()
	if err != nil {
		t.Fatalf("prog info: %v", err)
	}
	wantID, ok := pInfo.ID()
	if !ok {
		t.Fatal("program has no ID")
	}

	curNS, err := os.Open(threadNSPath)
	if err != nil {
		t.Fatalf("open current netns: %v", err)
	}
	defer func() { _ = curNS.Close() }()

	nsLink, err := link.AttachNetNs(int(curNS.Fd()), prog)
	if err != nil {
		t.Fatalf("AttachNetNs: %v", err)
	}
	t.Cleanup(func() { _ = nsLink.Close() })

	infos, err := FindNetnsPrograms(threadNSPath)
	if err != nil {
		t.Fatalf("FindNetnsPrograms: %v", err)
	}
	for _, info := range infos {
		_ = info.Program.Close()
	}
	if len(infos) != 1 || infos[0].ProgID != uint32(wantID) || infos[0].Type != ebpf.FlowDissector {
		t.Fatalf("got %d infos (id=%d type=%v), want 1 FlowDissector id=%d", len(infos), infos[0].ProgID, infos[0].Type, wantID)
	}
}

// TestFindSockmapPrograms verifies FindSockmapPrograms handles empty sockmaps,
// resolves sk-skb programs by numeric map ID (ignoring EINVAL on absent
// CONFIG_BPF_STREAM_PARSER), rejects mixed sk-skb + sk-msg with an error
// suggesting -p, works with SockHash, and rejects non-sockmap maps.
func TestFindSockmapPrograms(t *testing.T) {
	testutil.SkipIfNotRoot(t)

	// Non-sockmap map type must be rejected.
	arrMap, err := ebpf.NewMap(&ebpf.MapSpec{
		Name:       "non_sockmap",
		Type:       ebpf.Array,
		KeySize:    4,
		ValueSize:  4,
		MaxEntries: 1,
	})
	if err != nil {
		t.Fatalf("create array map: %v", err)
	}
	t.Cleanup(func() { _ = arrMap.Close() })
	arrInfo, err := arrMap.Info()
	if err != nil {
		t.Fatalf("array map info: %v", err)
	}
	arrID, ok := arrInfo.ID()
	if !ok {
		t.Fatal("array map has no ID")
	}
	if _, err := FindSockmapPrograms(fmt.Sprintf("%d", arrID)); err == nil {
		t.Fatal("expected error for non-sockmap map")
	} else if !strings.Contains(err.Error(), "SockMap") {
		t.Fatalf("unexpected non-sockmap error: %v", err)
	}

	sockMap, err := ebpf.NewMap(&ebpf.MapSpec{
		Name:       "test_sockmap",
		Type:       ebpf.SockMap,
		KeySize:    4,
		ValueSize:  4,
		MaxEntries: 4,
	})
	if err != nil {
		t.Fatalf("create sockmap: %v", err)
	}
	t.Cleanup(func() { _ = sockMap.Close() })

	smInfo, err := sockMap.Info()
	if err != nil {
		t.Fatalf("sockmap info: %v", err)
	}
	smID, ok := smInfo.ID()
	if !ok {
		t.Fatal("sockmap has no ID")
	}
	smRef := fmt.Sprintf("%d", smID)

	// 1. Empty sockmap returns an error.
	if _, err := FindSockmapPrograms(smRef); err == nil {
		t.Fatal("expected error for empty sockmap")
	}

	obj := testutil.CompileBPFSource(t, sockmapQueryTestSource)
	spec, err := ebpf.LoadCollectionSpec(obj)
	if err != nil {
		t.Fatalf("load spec: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("load collection: %+v", err)
	}
	t.Cleanup(coll.Close)

	// 2. Attach sk-skb stream_verdict -> resolves 1 SkSKB program.
	if err := link.RawAttachProgram(link.RawAttachProgramOptions{
		Target:  sockMap.FD(),
		Program: coll.Programs["skskb_test_prog"],
		Attach:  ebpf.AttachSkSKBStreamVerdict,
	}); err != nil {
		t.Fatalf("RawAttachProgram(AttachSkSKBStreamVerdict): %v", err)
	}
	t.Cleanup(func() {
		_ = link.RawDetachProgram(link.RawDetachProgramOptions{
			Target:  sockMap.FD(),
			Program: coll.Programs["skskb_test_prog"],
			Attach:  ebpf.AttachSkSKBStreamVerdict,
		})
	})

	infos, err := FindSockmapPrograms(smRef)
	if err != nil {
		t.Fatalf("FindSockmapPrograms(sk-skb only): %v", err)
	}
	for _, info := range infos {
		_ = info.Program.Close()
	}
	if len(infos) != 1 || infos[0].Type != ebpf.SkSKB {
		t.Fatalf("got %d infos (type=%v), want 1 SkSKB", len(infos), infos[0].Type)
	}

	// 3. Also attach sk-msg -> mixed sk-skb + sk-msg returns actionable error suggesting -p.
	if err := link.RawAttachProgram(link.RawAttachProgramOptions{
		Target:  sockMap.FD(),
		Program: coll.Programs["skmsg_test_prog"],
		Attach:  ebpf.AttachSkMsgVerdict,
	}); err != nil {
		t.Fatalf("RawAttachProgram(AttachSkMsgVerdict): %v", err)
	}
	t.Cleanup(func() {
		_ = link.RawDetachProgram(link.RawDetachProgramOptions{
			Target:  sockMap.FD(),
			Program: coll.Programs["skmsg_test_prog"],
			Attach:  ebpf.AttachSkMsgVerdict,
		})
	})

	if _, err := FindSockmapPrograms(smRef); err == nil {
		t.Fatal("expected error when both sk-skb and sk-msg are attached")
	} else if !strings.Contains(err.Error(), "-p") || !strings.Contains(err.Error(), "sk-msg") {
		t.Fatalf("unexpected mixed-sockmap error: %v", err)
	}

	// 4. SockHash with sk-msg only resolves cleanly.
	sockHash, err := ebpf.NewMap(&ebpf.MapSpec{
		Name:       "test_sockhash",
		Type:       ebpf.SockHash,
		KeySize:    4,
		ValueSize:  4,
		MaxEntries: 4,
	})
	if err != nil {
		t.Fatalf("create sockhash: %v", err)
	}
	t.Cleanup(func() { _ = sockHash.Close() })
	shInfo, err := sockHash.Info()
	if err != nil {
		t.Fatalf("sockhash info: %v", err)
	}
	shID, ok := shInfo.ID()
	if !ok {
		t.Fatal("sockhash has no ID")
	}
	if err := link.RawAttachProgram(link.RawAttachProgramOptions{
		Target:  sockHash.FD(),
		Program: coll.Programs["skmsg_test_prog"],
		Attach:  ebpf.AttachSkMsgVerdict,
	}); err != nil {
		t.Fatalf("RawAttachProgram(SockHash, AttachSkMsgVerdict): %v", err)
	}
	t.Cleanup(func() {
		_ = link.RawDetachProgram(link.RawDetachProgramOptions{
			Target:  sockHash.FD(),
			Program: coll.Programs["skmsg_test_prog"],
			Attach:  ebpf.AttachSkMsgVerdict,
		})
	})

	shInfos, err := FindSockmapPrograms(fmt.Sprintf("%d", shID))
	if err != nil {
		t.Fatalf("FindSockmapPrograms(sockhash sk-msg): %v", err)
	}
	for _, info := range shInfos {
		_ = info.Program.Close()
	}
	if len(shInfos) != 1 || shInfos[0].Type != ebpf.SkMsg {
		t.Fatalf("got %d infos (type=%v), want 1 SkMsg", len(shInfos), shInfos[0].Type)
	}
}
