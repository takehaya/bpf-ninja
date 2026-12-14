package inject

import (
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/takehaya/bpf-ninja/internal/testutil"
	"github.com/takehaya/bpf-ninja/pkg/injectcheck"
)

const socketFilterInjectSource = `
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct rule { __u64 keep_len; };
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, struct rule);
} rules SEC(".maps");

SEC("socket")
int sf_main(struct __sk_buff *skb) {
	__u32 key = 1;
	struct rule *r = bpf_map_lookup_elem(&rules, &key);
	if (!r)
		return 0;
	return (__u32)r->keep_len;
}
char _license[] SEC("license") = "GPL";
`

const sockOpsInjectSource = `
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct cfg { __u64 verdict; };
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, struct cfg);
} cfgs SEC(".maps");

SEC("sockops")
int so_main(struct bpf_sock_ops *skops) {
	__u32 key = 1;
	struct cfg *c = bpf_map_lookup_elem(&cfgs, &key);
	if (!c)
		return 0;
	return (__u32)c->verdict & 1;
}
char _license[] SEC("license") = "GPL";
`

// observeSimpleHook attaches a minimal fentry observer to hookName on target
// that counts calls in a 1-element array map.
func verifyLookupCheck(t *testing.T, in, out asm.Instructions, plan lookupPlan, lowest int16) {
	t.Helper()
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
		Frames:  []injectcheck.FrameFloor{{Start: 0, LowestOffset: lowest}},
		Targets: targets,
	}
	if counts, err := injectcheck.Check(in, out, cert, premises); err != nil || counts.Sites != 1 {
		t.Fatalf("injectcheck.Check: counts=%+v err=%v", counts, err)
	}
}

func attachCountObserver(t *testing.T, target *ebpf.Program, hookName string) *ebpf.Map {
	t.Helper()
	cntMap, err := ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.Array,
		KeySize:    4,
		ValueSize:  8,
		MaxEntries: 1,
	})
	if err != nil {
		t.Fatalf("NewMap: %v", err)
	}
	t.Cleanup(func() { _ = cntMap.Close() })

	insns := asm.Instructions{
		asm.StoreImm(asm.R10, -4, 0, asm.Word),
		asm.LoadMapPtr(asm.R1, cntMap.FD()),
		asm.Mov.Reg(asm.R2, asm.R10),
		asm.Add.Imm(asm.R2, -4),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "done"),
		asm.LoadMem(asm.R1, asm.R0, 0, asm.DWord),
		asm.Add.Imm(asm.R1, 1),
		asm.StoreMem(asm.R0, 0, asm.R1, asm.DWord),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("done"),
		asm.Return(),
	}
	obs, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type:         ebpf.Tracing,
		AttachType:   ebpf.AttachTraceFEntry,
		AttachTarget: target,
		AttachTo:     hookName,
		Instructions: insns,
		License:      "GPL",
	})
	if err != nil {
		t.Fatalf("load fentry observer for %s: %+v", hookName, err)
	}
	t.Cleanup(func() { _ = obs.Close() })

	lnk, err := link.AttachTracing(link.TracingOptions{Program: obs})
	if err != nil {
		t.Fatalf("attach fentry observer for %s: %v", hookName, err)
	}
	t.Cleanup(func() { _ = lnk.Close() })
	return cntMap
}

// TestBpfLookupHooksSocketFilter verifies DiscoverLookups, TransformLookup,
// injectcheck, kernel load, and runtime hook observation on SOCKET_FILTER via
// BPF_PROG_TEST_RUN (veth-free).
func TestBpfLookupHooksSocketFilter(t *testing.T) {
	testutil.SkipIfNotRoot(t)

	obj := testutil.CompileBPFSource(t, socketFilterInjectSource)
	elfBytes, err := os.ReadFile(obj)
	if err != nil {
		t.Fatal(err)
	}

	const progName = "sf_main"
	discovered, err := DiscoverLookups(elfBytes, progName)
	if err != nil {
		t.Fatalf("DiscoverLookups: %v", err)
	}
	if len(discovered) != 1 || discovered[0].MapName != "rules" {
		t.Fatalf("DiscoverLookups = %+v, want 1 site on rules", discovered)
	}

	work, err := ebpf.LoadCollectionSpec(obj)
	if err != nil {
		t.Fatal(err)
	}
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
	verifyLookupCheck(t, in, work.Programs[progName].Instructions, plan, req.Stack.LowestOffset)

	coll, err := ebpf.NewCollection(work)
	if err != nil {
		t.Fatalf("load transformed socket-filter: %+v", err)
	}
	t.Cleanup(coll.Close)

	key := uint32(1)
	val := uint64(64)
	if err := coll.Maps["rules"].Put(key, val); err != nil {
		t.Fatalf("put rules: %v", err)
	}

	cntMap := attachCountObserver(t, coll.Programs[progName], "obs_rules")
	frame := make([]byte, 64)
	ret, _, err := coll.Programs[progName].Test(frame)
	if err != nil {
		t.Fatalf("prog.Test: %v", err)
	}
	if ret != 64 {
		t.Fatalf("prog.Test ret = %d, want 64", ret)
	}
	var calls uint64
	if err := cntMap.Lookup(uint32(0), &calls); err != nil {
		t.Fatalf("lookup calls: %v", err)
	}
	if calls != 1 {
		t.Fatalf("obs_rules calls = %d, want 1", calls)
	}
}

// TestBpfLookupHooksSockOps verifies DiscoverLookups, TransformLookup,
// injectcheck, kernel load (proving 4-byte offset-0 bpf_sock_ops.op ctxRead),
// and runtime hook observation on SOCK_OPS via a scratch cgroup2 + loopback TCP.
func TestBpfLookupHooksSockOps(t *testing.T) {
	testutil.SkipIfNotRoot(t)

	cgPath := fmt.Sprintf("/sys/fs/cgroup/bpfninja-inject-so-%d", os.Getpid())
	if err := os.Mkdir(cgPath, 0o755); err != nil {
		t.Skipf("cgroup v2 root not writable: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(cgPath) })

	obj := testutil.CompileBPFSource(t, sockOpsInjectSource)
	elfBytes, err := os.ReadFile(obj)
	if err != nil {
		t.Fatal(err)
	}

	const progName = "so_main"
	discovered, err := DiscoverLookups(elfBytes, progName)
	if err != nil {
		t.Fatalf("DiscoverLookups: %v", err)
	}
	if len(discovered) != 1 || discovered[0].MapName != "cfgs" {
		t.Fatalf("DiscoverLookups = %+v, want 1 site on cfgs", discovered)
	}

	work, err := ebpf.LoadCollectionSpec(obj)
	if err != nil {
		t.Fatal(err)
	}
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
	verifyLookupCheck(t, in, work.Programs[progName].Instructions, plan, req.Stack.LowestOffset)

	coll, err := ebpf.NewCollection(work)
	if err != nil {
		t.Fatalf("load transformed sock-ops: %+v", err)
	}
	t.Cleanup(coll.Close)

	key := uint32(1)
	val := uint64(1)
	if err := coll.Maps["cfgs"].Put(key, val); err != nil {
		t.Fatalf("put cfgs: %v", err)
	}

	cntMap := attachCountObserver(t, coll.Programs[progName], "obs_cfgs")

	lnk, err := link.AttachCgroup(link.CgroupOptions{
		Path:    cgPath,
		Attach:  ebpf.AttachCGroupSockOps,
		Program: coll.Programs[progName],
	})
	if err != nil {
		t.Fatalf("AttachCgroup(SockOps): %v", err)
	}
	t.Cleanup(func() { _ = lnk.Close() })

	raw, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatalf("read /proc/self/cgroup: %v", err)
	}
	orig := strings.TrimPrefix(strings.TrimSpace(string(raw)), "0::")
	pid := fmt.Appendf(nil, "%d", os.Getpid())
	if err := os.WriteFile(cgPath+"/cgroup.procs", pid, 0); err != nil {
		t.Fatalf("move self into %s: %v", cgPath, err)
	}
	t.Cleanup(func() {
		_ = os.WriteFile("/sys/fs/cgroup"+orig+"/cgroup.procs", pid, 0)
	})

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err == nil {
			_, _ = io.Copy(io.Discard, c)
			_ = c.Close()
		}
	}()
	cli, err := net.DialTimeout("tcp4", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	_ = cli.Close()
	<-done

	var calls uint64
	if err := cntMap.Lookup(uint32(0), &calls); err != nil {
		t.Fatalf("lookup calls: %v", err)
	}
	if calls == 0 {
		t.Fatal("obs_cfgs calls = 0, expected >= 1")
	}
}
