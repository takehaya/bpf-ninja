package codegen

import (
	"fmt"

	"github.com/cilium/ebpf/asm"

	"github.com/takehaya/bpf-ninja/pkg/kunai/ir"
	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab"
)

// genNoCheckDispatch emits nothing: when a vocab declares
// KUNAI_<SELF>_<PARENT>_NO_CHECK = true the child is trusted to follow
// the parent without a boundary marker (e.g. EoMPLS payload, inner
// Ethernet of a pseudowire). The bounds check in genLayer still
// protects scratch-buffer reads.
func genNoCheckDispatch(current *ir.LayerInstance) (asm.Instructions, error) {
	return genNoCheckDispatchConst(current.Dispatch.Const)
}

func genNoCheckDispatchConst(c *vocab.DispatchConst) (asm.Instructions, error) {
	if !c.Bool {
		return nil, fmt.Errorf("codegen: NO_CHECK const %q must be true to be emitted", c.Name)
	}
	return nil, nil
}
