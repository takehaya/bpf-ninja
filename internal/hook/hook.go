// Package hook is the registry of BPF attach-target kinds bpf-ninja can
// trace. Each supported kind (XDP, tc clsact, ...) is described once by a
// Hook value: which ebpf.ProgramType(s) it covers, how the tracing
// prologue reads the packet window out of the target's context, and which
// kunai host capabilities apply at fentry/fexit. Callers look hooks up by
// program type (auto-detection from a target program) or by name, instead
// of switching on ebpf.ProgramType at every site.
package hook

import (
	"fmt"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/google/gopacket/layers"
	"github.com/takehaya/bpf-ninja/pkg/kunai/codegen"
)

// Kind names a hook in CLI/docs-facing contexts.
type Kind string

const (
	KindXDP           Kind = "xdp"
	KindTC            Kind = "tc"
	KindCgroupSKB     Kind = "cgroup-skb"
	KindNetfilter     Kind = "netfilter"
	KindLWT           Kind = "lwt"
	KindFlowDissector Kind = "flow-dissector"
	KindSkReuseport   Kind = "sk-reuseport"
	KindSocketFilter  Kind = "socket-filter"
	KindSockOps       Kind = "sock-ops"
	KindSkSKB         Kind = "sk-skb"
	KindSkMsg         Kind = "sk-msg"
)

// Hook describes one attach-target kind.
type Hook struct {
	Kind Kind

	// ProgTypes is the set of ebpf.ProgramType values this hook covers
	// (tc clsact spans SchedCLS and SchedACT).
	ProgTypes []ebpf.ProgramType

	// PacketPrologue emits the tracing-program prelude that loads the
	// packet window from the target's context. Contract on exit:
	// R6=ctx, R7=data, R8=orig_len (the whole packet's length; R9 may
	// stop at the linear head), R9=pkt_len, stack[-48]=args ptr.
	// The filter body leaves R6..R9 untouched (kunai never writes
	// R6-R8), so R8 carries orig_len to the capture epilogue; no stack
	// slot outlives the filter. A prologue may clobber R0-R5 and jump to
	// the caller's "exit" label; the static context fallbacks in
	// internal/program also use stack -320..-145.
	PacketPrologue func() (asm.Instructions, error)

	// PrologueCanExit reports whether PacketPrologue can jump to "exit"
	// (e.g. NULL ctx->skb during socket migration or failed L3 reconstruction).
	// Gated fexit defers running such prologues until after holdDepth is
	// returned so an early exit cannot leak depth.
	PrologueCanExit bool

	// GatedEarlySkip, when set, emits a cheap pre-hold bail-out checked at
	// the very start of both gated fentry and gated fexit (before touching
	// holdDepth or any per-CPU hold map). Contract: R1 holds the tracing
	// args pointer (PTR_TO_CTX, args[0] at [R1+0]) on entry and MUST be
	// preserved; only R2 and R3 may be clobbered; no internal named labels;
	// jumps to "exit" ONLY on conditions strictly invariant between fentry
	// and fexit (e.g. packetless sock-ops callbacks or NULL/empty skb in
	// sk-reuseport) so holdDepth stays balanced.
	GatedEarlySkip func() (asm.Instructions, error)

	// OuterVlanTag, when set, emits instructions that load the outer VLAN
	// tag the kernel keeps in the ctx's metadata (R6 = ctx): R2 = the
	// tag's TPID as it sits in memory (network order, 0 when there is no
	// tag) and R3 = the TCI in host order. Clobbers only R1..R5. For a
	// filter compiled for the wire frame (codegen.Output.WireFrame, with
	// program.TCVlanReinsert), the scratch copy puts the tag back after
	// the MAC addresses (spec D-008).
	OuterVlanTag func() (asm.Instructions, error)

	// OuterVlanLenAdjust, when set, emits branch-local instructions (using
	// relative offsets, no named symbols) that add 4 to dst when the hook's
	// metadata holds an outer VLAN tag that wireFrameCopy reinserts into
	// the wire frame (R9 >= 12 and metadata tag present). Reads R6 (ctx)
	// and R9 (linear length), clobbers only dst and scratch.
	OuterVlanLenAdjust func(dst, scratch asm.Register) (asm.Instructions, error)

	// WireFrameErr, when non-nil, rejects --tc-vlan-reinsert wire-frame
	// filters at attach time without touching kernel BTF (used by static
	// hooks whose context is read via bpf_probe_read_kernel).
	WireFrameErr error

	// EntryCaps / FexitCaps are the kunai host capabilities for fentry
	// and fexit compiles respectively (action atoms, packet layout).
	EntryCaps func() codegen.Capabilities
	FexitCaps func() codegen.Capabilities

	// Identity emits instructions that load this hook's packet identity
	// into dst from the ctx in R6 (valid anywhere after PacketPrologue).
	// The identity is the address of the buffer the packet sits in: it
	// is unchanged between the entry and exit of one invocation (XDP's
	// data_hard_start is not moved by adjust_head; an sk_buff object is
	// not replaced while its program runs). The gated capture uses it
	// in-kernel to check that the hold slot written at entry belongs to
	// the current invocation; it leaves the kernel only when the user asks
	// for it with --record-ident. Must not clobber R0 or R6..R9.
	Identity func(dst asm.Register) (asm.Instructions, error)

	// Ident tells what Identity loads. IdentNone for a hook where it is not
	// the address of a packet buffer, which --record-ident then refuses.
	Ident Ident

	// Actions lists the hook's verdict values in pcap-ng interface
	// creation order, with their display names (exit mode writes one
	// interface per verdict so Wireshark shows the verdict as the
	// interface name). Signed verdicts are stored as their uint32 bit
	// pattern (TC_ACT_UNSPEC = 0xffffffff).
	Actions []ActionName

	// CollapseNonZeroAction normalizes non-zero return values to 1 (PASS)
	// in Kunai `where action == ...` filters and pcap-ng verdict interfaces
	// (unless RawReturn is set). Used by hooks whose programs return packet
	// byte lengths or option lengths (e.g. socket-filter, sock-ops) so exit
	// captures produce at most two verdict interfaces (DROP=0, PASS=1).
	CollapseNonZeroAction bool

	// LinkType is the pcap-ng link type of the packet bytes this hook
	// observes (Ethernet for xdp/tc; raw IP for L3-start hooks).
	LinkType layers.LinkType
}

// ActionName pairs a verdict value with its pcap-ng interface name.
type ActionName struct {
	Value uint32
	Name  string
}

// registry lists all supported hooks. Order defines the wording of
// SupportedLabel (and therefore user-facing error messages).
var registry = []*Hook{xdpHook, tcHook, cgroupSKBHook, netfilterHook, lwtHook, flowDissectorHook, skReuseportHook, socketFilterHook, sockOpsHook, skSKBHook, skMsgHook}

// ByProgramType finds the hook covering pt. The single lookup replaces
// the per-site `pt == XDP || pt == SchedCLS || ...` supported-type checks.
func ByProgramType(pt ebpf.ProgramType) (*Hook, bool) {
	for _, h := range registry {
		if slices.Contains(h.ProgTypes, pt) {
			return h, true
		}
	}
	return nil, false
}

// ByName finds a hook by its Kind name.
func ByName(name Kind) (*Hook, bool) {
	for _, h := range registry {
		if h.Kind == name {
			return h, true
		}
	}
	return nil, false
}

// SupportedLabel renders the supported program types for error messages,
// e.g. "XDP, SchedCLS, or SchedACT".
func SupportedLabel() string {
	var names []string
	for _, h := range registry {
		for _, t := range h.ProgTypes {
			names = append(names, t.String())
		}
	}
	if len(names) <= 1 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + ", or " + names[len(names)-1]
}

// UnsupportedTypeError is the shared error shape for a target program
// whose type no hook covers.
func UnsupportedTypeError(pt ebpf.ProgramType) error {
	return fmt.Errorf("target program type %s is not supported (need %s)", pt, SupportedLabel())
}

// tracingPrelude is the hook-independent head of every PacketPrologue:
// save the tracing args pointer at stack[-48] (fexit action lookup, arg
// filters) and load args[0] — the host-specific packet ctx — into R6.
// EXT uses the replaced program's kernel ctx too: xdp_md / __sk_buff in
// its BTF do not change the runtime xdp_buff / sk_buff pointer layout.
func tracingPrelude() asm.Instructions {
	return asm.Instructions{
		asm.StoreMem(asm.R10, -48, asm.R1, asm.DWord),
		asm.LoadMem(asm.R6, asm.R1, 0, asm.DWord),
	}
}
