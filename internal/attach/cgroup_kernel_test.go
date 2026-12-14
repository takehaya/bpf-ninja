package attach

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/takehaya/bpf-ninja/internal/testutil"
)

const cgroupQueryTestSource = `
#include <linux/bpf.h>
__attribute__((section("cgroup_skb/ingress"), used))
int cg_skb_prog(struct __sk_buff *skb) { return 1; }
__attribute__((section("sockops"), used))
int cg_sockops_prog(struct bpf_sock_ops *skops) { return 1; }
char _license[] __attribute__((section("license"), used)) = "GPL";
`

// TestFindCgroupProgramsSockOps verifies FindCgroupSKBPrograms queries
// AttachCGroupSockOps, rejects mixed cgroup-skb + sock-ops on the same cgroup
// with an actionable error suggesting -p, and reports an error when empty.
func TestFindCgroupProgramsSockOps(t *testing.T) {
	testutil.SkipIfNotRoot(t)

	cgPath := fmt.Sprintf("/sys/fs/cgroup/bpfninja-attach-cg-%d", os.Getpid())
	if err := os.Mkdir(cgPath, 0o755); err != nil {
		t.Skipf("cgroup v2 root not writable: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(cgPath) })

	// 1. Empty cgroup returns an error.
	if _, err := FindCgroupSKBPrograms(cgPath); err == nil {
		t.Fatal("expected error for empty cgroup")
	}

	obj := testutil.CompileBPFSource(t, cgroupQueryTestSource)
	spec, err := ebpf.LoadCollectionSpec(obj)
	if err != nil {
		t.Fatalf("load spec: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("load collection: %+v", err)
	}
	t.Cleanup(coll.Close)

	// 2. SockOps-only cgroup resolves cleanly.
	soLink, err := link.AttachCgroup(link.CgroupOptions{
		Path:    cgPath,
		Attach:  ebpf.AttachCGroupSockOps,
		Program: coll.Programs["cg_sockops_prog"],
	})
	if err != nil {
		t.Fatalf("AttachCgroup(SockOps): %v", err)
	}
	t.Cleanup(func() { _ = soLink.Close() })

	infos, err := FindCgroupSKBPrograms(cgPath)
	if err != nil {
		t.Fatalf("FindCgroupSKBPrograms(sockops only): %v", err)
	}
	for _, info := range infos {
		_ = info.Program.Close()
	}
	if len(infos) != 1 || infos[0].Type != ebpf.SockOps {
		t.Fatalf("got %d infos (type=%v), want 1 SockOps", len(infos), infos[0].Type)
	}

	// 3. Mixed cgroup-skb + sock-ops returns a clear error suggesting -p.
	skbLink, err := link.AttachCgroup(link.CgroupOptions{
		Path:    cgPath,
		Attach:  ebpf.AttachCGroupInetIngress,
		Program: coll.Programs["cg_skb_prog"],
	})
	if err != nil {
		t.Fatalf("AttachCgroup(CGroupInetIngress): %v", err)
	}
	t.Cleanup(func() { _ = skbLink.Close() })

	if _, err := FindCgroupSKBPrograms(cgPath); err == nil {
		t.Fatal("expected error when both cgroup-skb and sock-ops are attached")
	} else if !strings.Contains(err.Error(), "-p") || !strings.Contains(err.Error(), "sock-ops") {
		t.Fatalf("unexpected mixed-cgroup error: %v", err)
	}
}
