package hook

import (
	"github.com/cilium/ebpf"
	"github.com/google/gopacket/layers"
	lwthost "github.com/takehaya/bpf-ninja/pkg/kunai/host/lwt"
)

var lwtHook = &Hook{
	Kind: KindLWT,
	ProgTypes: []ebpf.ProgramType{
		ebpf.LWTIn,
		ebpf.LWTOut,
		ebpf.LWTXmit,
		ebpf.LWTSeg6Local,
	},
	// fentry/fexit on an LWT program sees struct sk_buff * at args[0], so the
	// skb prologue and identity are shared with tc and cgroup-skb. The packet
	// window starts at the network (L3) header, hence LinkTypeRaw and the
	// L3-start host capabilities.
	PacketPrologue: skbPacketPrologue,
	Identity:       skbIdentity,
	Ident:          IdentSkb,
	EntryCaps:      lwthost.EntryCapabilities,
	FexitCaps:      lwthost.FexitCapabilities,
	// Mirrors lwthost.Actions; consistency is asserted by
	// TestHookActionsMatchHostVocab.
	Actions: []ActionName{
		{Value: 0, Name: "lwt:BPF_OK"},
		{Value: 2, Name: "lwt:BPF_DROP"},
		{Value: 7, Name: "lwt:BPF_REDIRECT"},
		{Value: 128, Name: "lwt:BPF_LWT_REROUTE"},
	},
	LinkType: layers.LinkTypeRaw,
}
