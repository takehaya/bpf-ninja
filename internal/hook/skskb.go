package hook

import (
	"github.com/cilium/ebpf"
	"github.com/google/gopacket/layers"
	skskbhost "github.com/takehaya/bpf-ninja/pkg/kunai/host/skskb"
)

var skSKBHook = &Hook{
	Kind:                  KindSkSKB,
	ProgTypes:             []ebpf.ProgramType{ebpf.SkSKB},
	PacketPrologue:        skbPacketPrologue,
	Identity:              skbIdentity,
	Ident:                 IdentSkb,
	EntryCaps:             skskbhost.EntryCapabilities,
	FexitCaps:             skskbhost.FexitCapabilities,
	CollapseNonZeroAction: true,
	// Mirrors skskbhost.Actions; consistency is asserted by
	// TestHookActionsMatchHostVocab.
	Actions: []ActionName{
		{Value: 0, Name: "sk-skb:SK_DROP"},
		{Value: 1, Name: "sk-skb:SK_PASS"},
	},
	LinkType: layers.LinkType(147), // DLT_USER0 (L7 stream payload)
}
