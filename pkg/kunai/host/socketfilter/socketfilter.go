// Package socketfilter provides kunai host adapters for hosts attached as
// fentry / fexit on a SOCKET_FILTER BPF program (BPF_PROG_TYPE_SOCKET_FILTER).
// Importing this package is the canonical way to enable socket-filter-specific
// DSL atoms (`where action == SKF_PASS/SKF_DROP`) in a kunai filter; the kunai
// core itself holds no socket-filter knowledge — see pkg/kunai/codegen/caps.go
// for the Capabilities contract this package conforms to.
//
// A SOCKET_FILTER program returns 0 to drop the packet or a non-zero byte
// length to keep that many bytes; fexit normalizes any non-zero return to
// SKF_PASS (1) so filters can match `action == SKF_PASS` or `action == SKF_DROP`.
package socketfilter

import (
	"github.com/cilium/ebpf/asm"

	"github.com/takehaya/bpf-ninja/pkg/kunai/codegen"
)

// Actions defines the normalized verdicts for BPF_PROG_TYPE_SOCKET_FILTER:
// 0 drops the packet and any non-zero byte count collapses to 1 (SKF_PASS).
var Actions = map[string]int32{
	"SKF_DROP": 0,
	"SKF_PASS": 1,
}

// FexitFetcher is the default adapter for a single-context-parameter entry
// function: the wrapper saves args at fp-48 and the return sits at args+8,
// collapsing any non-zero byte-length return to 1 (SKF_PASS).
// bpf-ninja overrides this with its canonical saved-return slot fetcher.
func FexitFetcher() codegen.ActionFetcher { return fexitFetcher{} }

type fexitFetcher struct{}

func (fexitFetcher) EmitFetch(dst asm.Register) asm.Instructions {
	skip := asm.JEq.Imm(dst, 0, "")
	skip.Offset = 1
	return asm.Instructions{
		asm.LoadMem(dst, asm.R10, -48, asm.DWord),
		asm.LoadMem(dst, dst, 8, asm.Word),
		skip,
		asm.Mov.Imm(dst, 1),
	}
}

// FexitCapabilities returns the standard codegen.Capabilities for hosts
// attached as fexit on a SOCKET_FILTER program. Host uses L2 Ethernet layout
// with VlanInMetadata (the kernel strips the outer VLAN tag into skb metadata
// before the program runs, matching tc).
func FexitCapabilities() codegen.Capabilities {
	return codegen.Capabilities{
		Lang: codegen.LangCaps{
			Action:        Actions,
			ActionFetcher: FexitFetcher(),
		},
		Host: codegen.HostLayout{VlanInMetadata: true},
	}
}

// EntryCapabilities returns the codegen.Capabilities for hosts attached
// as fentry on a SOCKET_FILTER program.
func EntryCapabilities() codegen.Capabilities {
	return codegen.Capabilities{
		Host: codegen.HostLayout{VlanInMetadata: true},
	}
}
