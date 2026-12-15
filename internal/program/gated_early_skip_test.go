package program

import (
	"testing"

	"github.com/cilium/ebpf/asm"
	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/hook"
	"github.com/takehaya/bpf-ninja/pkg/kunai/codegen"
)

func TestGatedEarlySkipRunsBeforeHoldMap(t *testing.T) {
	if _, _, _, err := hook.SkBuffPacketOffsets(); err != nil {
		t.Skipf("kernel BTF not available: %v", err)
	}
	for _, kind := range []hook.Kind{hook.KindSockOps, hook.KindSkReuseport} {
		t.Run(string(kind), func(t *testing.T) {
			h, ok := hook.ByName(kind)
			if !ok {
				t.Fatalf("hook %s not registered", kind)
			}
			if h.GatedEarlySkip == nil {
				t.Fatalf("hook %s has nil GatedEarlySkip", kind)
			}
			skip, err := h.GatedEarlySkip()
			if err != nil {
				t.Fatalf("GatedEarlySkip: %v", err)
			}
			if len(skip) == 0 {
				t.Fatalf("GatedEarlySkip returned empty instructions")
			}
			// Contract: no internal named symbols and must not clobber R1.
			for i, ins := range skip {
				if ins.Symbol() != "" {
					t.Errorf("skip[%d] defines symbol %q; GatedEarlySkip must not define named labels", i, ins.Symbol())
				}
				if ins.Dst == asm.R1 && !ins.OpCode.Class().IsJump() {
					t.Errorf("skip[%d] writes R1; GatedEarlySkip must preserve R1", i)
				}
			}

			entryInsns, err := buildGatedEntryInsns(h, codegen.Output{}, filter.TargetFilters{}, 1, 2, 3, 0, nil, nil, EmitBoth, 128, 0)
			if err != nil {
				t.Fatalf("buildGatedEntryInsns: %v", err)
			}
			exitInsns, err := buildGatedExitInsns(h, codegen.Output{}, filter.TargetFilters{}, 4, 1, 3, 0, nil, nil, EmitBoth, 128, 8, 0, true)
			if err != nil {
				t.Fatalf("buildGatedExitInsns: %v", err)
			}

			for name, insns := range map[string]asm.Instructions{"entry": entryInsns, "exit": exitInsns} {
				firstLookup := -1
				for i, ins := range insns {
					if ins.IsBuiltinCall() && asm.BuiltinFunc(ins.Constant) == asm.FnMapLookupElem {
						firstLookup = i
						break
					}
				}
				if firstLookup < len(skip) {
					t.Fatalf("%s: first FnMapLookupElem at %d, want >= %d (after GatedEarlySkip)", name, firstLookup, len(skip))
				}
				hasExitJump := false
				for i := range len(skip) {
					if insns[i].Reference() == "exit" {
						hasExitJump = true
						break
					}
				}
				if !hasExitJump {
					t.Errorf("%s: GatedEarlySkip prefix has no jump to exit", name)
				}
			}
		})
	}

	// Static subfunction wrappers must clear GatedEarlySkip (args[0] is scalar).
	so, _ := hook.ByName(hook.KindSockOps)
	if staticSockOpsHook(so).GatedEarlySkip != nil {
		t.Errorf("staticSockOpsHook must clear GatedEarlySkip")
	}
	sr, _ := hook.ByName(hook.KindSkReuseport)
	if staticSkReuseportHook(sr, false).GatedEarlySkip != nil {
		t.Errorf("staticSkReuseportHook must clear GatedEarlySkip")
	}
}
