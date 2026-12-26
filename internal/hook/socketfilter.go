package hook

import (
	"github.com/cilium/ebpf"
	"github.com/google/gopacket/layers"
	skfhost "github.com/takehaya/bpf-ninja/pkg/kunai/host/socketfilter"
)

var socketFilterHook = &Hook{
	Kind:                  KindSocketFilter,
	ProgTypes:             []ebpf.ProgramType{ebpf.SocketFilter},
	PacketPrologue:        skbPacketPrologue,
	OuterVlanTag:          skbOuterVlanTag,
	OuterVlanLenAdjust:    skbOuterVlanLenAdjust,
	Identity:              skbIdentity,
	Ident:                 IdentSkb,
	EntryCaps:             skfhost.EntryCapabilities,
	FexitCaps:             skfhost.FexitCapabilities,
	CollapseNonZeroAction: true,
	// Mirrors skfhost.Actions; consistency is asserted by
	// TestHookActionsMatchHostVocab.
	Actions: []ActionName{
		{Value: 0, Name: "socket-filter:SKF_DROP"},
		{Value: 1, Name: "socket-filter:SKF_PASS"},
	},
	LinkType: layers.LinkTypeEthernet,
}
