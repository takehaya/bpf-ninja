package program

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/features"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/capture"
	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/setmap"
	"github.com/takehaya/bpf-ninja/internal/testutil"
	"github.com/vishvananda/netlink"
)

// verifierStatsLine pulls the verifier's per-load summary (e.g.
// "processed 1234 insns (limit 1000000) max_states_per_insn 3
// total_states 42 peak_states 27 mark_read 5") out of an
// ebpf.VerifierError's log. Returns "" when the log has no such line.
//
// The cilium/ebpf VerifierError.Error() strips this line from its own
// formatted output, but the raw line is what tells you whether a
// failure was an outright reject ("...is unsafe") or a state-cascade
// blow-up ("Processed 1000001 insn"). Surfacing it before the full
// log makes CI scans faster.
func verifierStatsLine(ve *ebpf.VerifierError) string {
	for _, line := range ve.Log {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "processed ") && strings.Contains(trimmed, " insn") {
			return trimmed
		}
	}
	return ""
}

// dumpVerifierStats prepends the verifier's state-count summary line
// (when present) to the test failure context so a one-screen log scan
// can distinguish "instruction unsafe" rejects from "Processed
// 1000001 insn" state-cascade blow-ups. Setting KUNAI_DEBUG_VERIFIER=1
// additionally dumps the full verifier log via t.Logf so a local
// reproduction can iterate on the cascade structure without re-running.
func dumpVerifierStats(t *testing.T, label string, ve *ebpf.VerifierError) {
	t.Helper()
	if stats := verifierStatsLine(ve); stats != "" {
		t.Logf("verifier stats for %q: %s", label, stats)
	}
	if os.Getenv("KUNAI_DEBUG_VERIFIER") == "1" {
		t.Logf("full verifier log for %q:\n%+v", label, ve)
	}
}

const tailCallFuncName = "xdp_tail_caller_test"

// tailCallSource is an XDP program that holds a PROG_ARRAY and tail
// calls into it, i.e. the shape the gated-capture guard refuses on
// kernels that reject a second fentry/fexit attach to such a program.
const tailCallSource = `
#include <linux/bpf.h>
#define SEC(NAME) __attribute__((section(NAME), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name
static long (*bpf_tail_call)(void *ctx, void *map, __u32 index) = (void *)12;
struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} tc_jmp SEC(".maps");
SEC("xdp")
int xdp_tail_caller_test(struct xdp_md *ctx) { bpf_tail_call(ctx, &tc_jmp, 0); return 2; }
char _license[] SEC("license") = "GPL";
`

// loadTailCallXDP loads tailCallSource, returning the program and its
// prog array.
func loadTailCallXDP(t testing.TB) (*ebpf.Program, *ebpf.Map) {
	t.Helper()
	testutil.SkipIfNotRoot(t)
	spec, err := ebpf.LoadCollectionSpec(testutil.CompileBPFSource(t, tailCallSource))
	if err != nil {
		t.Fatalf("loading collection spec: %v", err)
	}
	var objs struct {
		Prog *ebpf.Program `ebpf:"xdp_tail_caller_test"`
		Jmp  *ebpf.Map     `ebpf:"tc_jmp"`
	}
	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		t.Fatalf("loading tail-call program: %v", err)
	}
	t.Cleanup(func() { _ = objs.Prog.Close(); _ = objs.Jmp.Close() })
	return objs.Prog, objs.Jmp
}

const xdpFuncName = "xdp_pass_test"

const xdpPassSource = `
#include <linux/bpf.h>
#define SEC(NAME) __attribute__((section(NAME), used))
SEC("xdp")
int xdp_pass_test(struct xdp_md *ctx) { return 2; }
char _license[] SEC("license") = "GPL";
`

const xdpSubfuncName = "process_packet"

const tcFuncName = "tc_pass_test"

const tcPassSource = `
#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#define SEC(NAME) __attribute__((section(NAME), used))
SEC("classifier")
int tc_pass_test(struct __sk_buff *skb) { return TC_ACT_OK; }
char _license[] SEC("license") = "GPL";
`

// loadDummyTC compiles and loads a minimal tc clsact program with
// BTF — peer of loadDummyXDP. The classifier returns TC_ACT_OK; the
// bpf-ninja observer attaches as fentry/fexit and the dummy never
// sees real traffic in unit tests, so the stub body suffices.
func loadDummyTC(t testing.TB) *ebpf.Program {
	t.Helper()
	testutil.SkipIfNotRoot(t)

	spec, err := ebpf.LoadCollectionSpec(testutil.CompileBPFSource(t, tcPassSource))
	if err != nil {
		t.Fatalf("loading collection spec: %v", err)
	}

	var objs struct {
		Prog *ebpf.Program `ebpf:"tc_pass_test"`
	}
	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		t.Fatalf("loading TC program: %v", err)
	}
	t.Cleanup(func() { _ = objs.Prog.Close() })
	return objs.Prog
}

const cgroupSKBFuncName = "cgroup_skb_pass_test"

const cgroupSKBPassSource = `
#include <linux/bpf.h>
#define SEC(NAME) __attribute__((section(NAME), used))
SEC("cgroup_skb/ingress")
int cgroup_skb_pass_test(struct __sk_buff *skb) { return 1; }
char _license[] SEC("license") = "GPL";
`

// loadDummyCgroupSKB compiles and loads a minimal cgroup-skb program
// with BTF — peer of loadDummyTC. Returns SK_PASS (1); the observer
// attaches as fentry/fexit, so no cgroup attachment is needed for the
// verifier-load matrix.
func loadDummyCgroupSKB(t testing.TB) *ebpf.Program {
	t.Helper()
	testutil.SkipIfNotRoot(t)

	spec, err := ebpf.LoadCollectionSpec(testutil.CompileBPFSource(t, cgroupSKBPassSource))
	if err != nil {
		t.Fatalf("loading collection spec: %v", err)
	}

	var objs struct {
		Prog *ebpf.Program `ebpf:"cgroup_skb_pass_test"`
	}
	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		t.Fatalf("loading cgroup-skb program: %v", err)
	}
	t.Cleanup(func() { _ = objs.Prog.Close() })
	return objs.Prog
}

// loadDummyXDP compiles and loads a minimal XDP_PASS program with BTF.
func loadDummyXDP(t testing.TB) *ebpf.Program {
	t.Helper()
	testutil.SkipIfNotRoot(t)

	spec, err := ebpf.LoadCollectionSpec(testutil.CompileBPFSource(t, xdpPassSource))
	if err != nil {
		t.Fatalf("loading collection spec: %v", err)
	}

	var objs struct {
		Prog *ebpf.Program `ebpf:"xdp_pass_test"`
	}
	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		t.Fatalf("loading XDP program: %v", err)
	}
	t.Cleanup(func() { _ = objs.Prog.Close() })
	return objs.Prog
}

// loadDummyXDPWithSubfunc compiles and loads an XDP program with a __noinline subfunction.
// Returns the loaded program (entry = "xdp_subfunc_test", subfunction = "process_packet").
func loadDummyXDPWithSubfunc(t testing.TB) *ebpf.Program {
	t.Helper()
	testutil.SkipIfNotRoot(t)

	spec, err := ebpf.LoadCollectionSpec(testutil.CompileBPFSource(t, testutil.XDPSubfuncSource))
	if err != nil {
		t.Fatalf("loading collection spec: %v", err)
	}

	var objs struct {
		Prog *ebpf.Program `ebpf:"xdp_subfunc_test"`
	}
	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		t.Fatalf("loading XDP program: %v", err)
	}
	t.Cleanup(func() { _ = objs.Prog.Close() })
	return objs.Prog
}

// setupVeth creates a veth pair, assigns IPs, attaches the XDP program, and registers cleanup.
func setupVeth(t *testing.T, xdpProg *ebpf.Program, veth0, veth1, ip0, ip1 string) string {
	t.Helper()

	_ = exec.Command("ip", "link", "del", veth0).Run()
	if err := netlink.LinkAdd(&netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: veth0},
		PeerName:  veth1,
	}); err != nil {
		// vimto's prebuilt kernels (CI matrix) ship without the veth
		// driver in some configurations. Skip cleanly rather than
		// flagging an environment issue as a verifier regression.
		// EOPNOTSUPP = built-in driver disabled; ENOPKG = module not
		// loaded.
		if errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.ENOPKG) {
			t.Skipf("veth not supported on this kernel: %v", err)
		}
		t.Fatalf("veth add: %v", err)
	}
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", veth0).Run() })

	nl0, err := netlink.LinkByName(veth0)
	if err != nil {
		t.Fatalf("LinkByName(%s): %v", veth0, err)
	}
	nl1, err := netlink.LinkByName(veth1)
	if err != nil {
		t.Fatalf("LinkByName(%s): %v", veth1, err)
	}
	if err := netlink.LinkSetUp(nl0); err != nil {
		t.Fatalf("LinkSetUp(%s): %v", veth0, err)
	}
	if err := netlink.LinkSetUp(nl1); err != nil {
		t.Fatalf("LinkSetUp(%s): %v", veth1, err)
	}
	if err := netlink.AddrAdd(nl0, &netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP(ip0), Mask: net.CIDRMask(24, 32)}}); err != nil {
		t.Fatalf("AddrAdd(%s): %v", veth0, err)
	}
	if err := netlink.AddrAdd(nl1, &netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP(ip1), Mask: net.CIDRMask(24, 32)}}); err != nil {
		t.Fatalf("AddrAdd(%s): %v", veth1, err)
	}

	if err := netlink.LinkSetXdpFd(nl0, xdpProg.FD()); err != nil {
		t.Fatalf("XDP attach: %v", err)
	}
	t.Cleanup(func() { _ = netlink.LinkSetXdpFd(nl0, -1) })

	return veth0
}

// countEvents attaches a probe, sends frames out the veth end named peer so
// that the other end receives them, and returns the number of events received.
//
// The frames are sent directly rather than with ping: both ends of the pair
// are in one namespace, so ARP for the far address is not answered on every
// host, and then the only traffic is what IPv6 emits once when the link comes
// up. A second probe on the same pair would see nothing.
func countEvents(t *testing.T, targetProg *ebpf.Program, funcName, peer string, isFexit bool, argFilters []filter.ArgFilter, maxEvents int) int {
	t.Helper()

	var probe *Probe
	var err error
	if isFexit {
		probe, err = LoadExit(targetProg, funcName, "", argFilters, false)
	} else {
		probe, err = LoadEntry(targetProg, funcName, "", argFilters, false)
	}
	if err != nil {
		t.Fatalf("load probe (%s): %v", funcName, err)
	}
	defer func() { _ = probe.Close() }()

	// EventsMap is now the outer ARRAY_OF_MAPS (R22 sharded-ringbuf
	// hoist); fan out to per-CPU inner ringbufs via the sharded
	// reader so this exercises the same path as `bpf-ninja --mode
	// {entry,exit}` does in production.
	sr, err := capture.NewShardedReader(probe.InnerMaps)
	if err != nil {
		t.Fatalf("sharded reader: %v", err)
	}

	// Give the probe time to attach before sending packets.
	time.Sleep(200 * time.Millisecond)

	var count atomic.Int64
	sink := func(shardIdx int, pkts []capture.Packet) error {
		count.Add(int64(len(pkts)))
		return nil
	}
	stop, err := sr.RunShards(sink)
	if err != nil {
		t.Fatalf("RunShards: %v", err)
	}
	defer stop()

	link, err := netlink.LinkByName(peer)
	if err != nil {
		t.Fatalf("LinkByName(%s): %v", peer, err)
	}
	sendFrame(t, link.Attrs().Index, experimentalFrame(link.Attrs().HardwareAddr))

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if int(count.Load()) >= maxEvents {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	return int(count.Load())
}

// experimentalFrame builds a minimum-size broadcast Ethernet frame from src
// with the IEEE local experimental EtherType, which no protocol handler
// claims: XDP sees it and the stack then drops it.
func experimentalFrame(src net.HardwareAddr) []byte {
	frame := make([]byte, 60)
	copy(frame[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(frame[6:12], src)
	frame[12], frame[13] = 0x88, 0xb5
	return frame
}

// runFilterMatrix attaches one probe per filter expression and fails
// the subtest when the verifier rejects the produced bytecode.
func runFilterMatrix(t *testing.T, xdpProg *ebpf.Program, funcName string, exprs []string, exit, useDSL bool) {
	t.Helper()
	for _, expr := range exprs {
		t.Run(expr, func(t *testing.T) {
			loadProbeOrFail(t, xdpProg, funcName, expr, exit, useDSL)
		})
	}
}

// loadProbeOrFail loads a probe and fails with verifier output on error.
func loadProbeOrFail(t *testing.T, xdpProg *ebpf.Program, funcName, filterExpr string, exit, useDSL bool) *Probe {
	t.Helper()
	if filterExpr != "" && !useDSL {
		requireCBPF(t)
	}
	var probe *Probe
	var err error
	if exit {
		probe, err = LoadExit(xdpProg, funcName, filterExpr, nil, useDSL)
	} else {
		probe, err = LoadEntry(xdpProg, funcName, filterExpr, nil, useDSL)
	}
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			dumpVerifierStats(t, filterExpr, ve)
			t.Fatalf("verifier error:\n%+v", ve)
		}
		t.Fatalf("loading probe: %v", err)
	}
	t.Cleanup(func() { _ = probe.Close() })
	return probe
}

const netfilterFuncName = "netfilter_pass_test"

// struct bpf_nf_ctx must be a REAL struct definition (not a forward
// declaration): the tracing trampoline types the observer's args[0]
// by resolving the target BTF's ctx type name against the kernel's
// ctx_convert table, and a FWD kind fails the struct check — args[0]
// then degrades to an untyped scalar and the prologue's ctx->skb read
// is rejected. Mirrors real netfilter programs, which compile against
// vmlinux.h and carry the full definition.
const netfilterPassSource = `
#include <linux/bpf.h>
#define SEC(NAME) __attribute__((section(NAME), used))
struct nf_hook_state;
struct sk_buff;
struct bpf_nf_ctx {
	const struct nf_hook_state *state;
	struct sk_buff *skb;
};
SEC("netfilter")
int netfilter_pass_test(struct bpf_nf_ctx *ctx) { return 1; }
char _license[] SEC("license") = "GPL";
`

// loadDummyNetfilter compiles and loads a minimal netfilter program
// with BTF — peer of loadDummyCgroupSKB. Returns NF_ACCEPT (1); the
// observer attaches as fentry/fexit, so no nf_hook link is needed for
// the verifier-load matrix. Skips on kernels without
// BPF_PROG_TYPE_NETFILTER (< 6.4).
func loadDummyNetfilter(t testing.TB) *ebpf.Program {
	t.Helper()
	testutil.SkipIfNotRoot(t)
	if err := features.HaveProgramType(ebpf.Netfilter); errors.Is(err, ebpf.ErrNotSupported) {
		t.Skipf("BPF_PROG_TYPE_NETFILTER not supported by this kernel (need 6.4+)")
	}

	spec, err := ebpf.LoadCollectionSpec(testutil.CompileBPFSource(t, netfilterPassSource))
	if err != nil {
		t.Fatalf("loading collection spec: %v", err)
	}

	var objs struct {
		Prog *ebpf.Program `ebpf:"netfilter_pass_test"`
	}
	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		t.Fatalf("loading netfilter program: %v", err)
	}
	t.Cleanup(func() { _ = objs.Prog.Close() })
	return objs.Prog
}

// Single-stage wrappers over LoadMultiPoint (the only production entry
// point). LoadEntry / LoadExit synthesize the attach.Target from a bare
// *ebpf.Program; LoadMultiEntry takes explicit targets.
func LoadEntry(targetProg *ebpf.Program, funcName string, filterExpr string, argFilters []filter.ArgFilter, useDSL bool) (*Probe, error) {
	return loadProbe(targetProg, funcName, filterExpr, argFilters, false, useDSL)
}

// LoadExit は fexit (後段) probe を作成してアタッチする。
// useDSL=true のとき filterExpr は bpf-ninja DSL として解釈される。
func LoadExit(targetProg *ebpf.Program, funcName string, filterExpr string, argFilters []filter.ArgFilter, useDSL bool) (*Probe, error) {
	return loadProbe(targetProg, funcName, filterExpr, argFilters, true, useDSL)
}

func loadProbe(targetProg *ebpf.Program, funcName string, filterExpr string, argFilters []filter.ArgFilter, isFexit, useDSL bool) (*Probe, error) {
	progType, err := validateTracingTarget(targetProg)
	if err != nil {
		return nil, err
	}
	targets := []attach.Target{{Program: targetProg, FuncName: funcName, Type: progType}}
	return loadMulti(targets, filterExpr, []filter.TargetFilters{{Args: argFilters}}, isFexit, useDSL, nil)
}

// LoadMultiEntry attaches one fentry per (program, func) target, all
// emitting into a single shared sharded ringbuf, so a multi-stage
// dispatcher's per-direction capture points (UL + DL v4 + DL v6) are
// captured in one run and merge into one time-ordered pcap.
//
// filters is parallel to targets (nil, or one entry per target): the
// same param name can sit at a different arg index in different funcs, so
// arg filters and set-key bindings must be resolved against each target's
// own BTF params.
func LoadMultiEntry(targets []attach.Target, filterExpr string, filters []filter.TargetFilters, useDSL bool, sets []*setmap.Set) (*Probe, error) {
	return loadMulti(targets, filterExpr, filters, false, useDSL, sets)
}

func loadMulti(targets []attach.Target, filterExpr string, filters []filter.TargetFilters, isFexit, useDSL bool, sets []*setmap.Set) (*Probe, error) {
	return LoadMultiPoint(targets, []Stage{{IsFexit: isFexit, Expr: filterExpr}}, filters, useDSL, sets, EmitBoth)
}

func requireCBPF(t testing.TB) {
	t.Helper()
	if !CBPFEnabled {
		t.Skip("requires -tags enable_libpcap")
	}
}
