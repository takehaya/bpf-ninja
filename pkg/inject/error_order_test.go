package inject

import (
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

// An error that could name any of several items names the same one on every
// run: each loop below once ranged over a map.
func TestErrorNamesTheSameItemEveryRun(t *testing.T) {
	for range 20 {
		_, err := generatedHookStarts(asm.Instructions{asm.Return()}, []LookupHook{{Name: "zeta"}, {Name: "alpha"}, {Name: "mid"}})
		if want := `inject: generated hook symbol "zeta" not found`; err == nil || err.Error() != want {
			t.Fatalf("generatedHookStarts: %v, want %s", err, want)
		}

		err = checkLookupStack(LookupRequest{Stack: StackAudit{Frames: map[string]int16{"zeta": 8, "alpha": 8, "mid": -600}}}, 0)
		if want := `inject: refused: StackAudit.Frames["alpha"] must be in [-512, 0]`; err == nil || err.Error() != want {
			t.Fatalf("checkLookupStack: %v, want %s", err, want)
		}

		collide := func() *ebpf.ProgramSpec {
			return &ebpf.ProgramSpec{Instructions: asm.Instructions{asm.Return().WithSymbol(testHook)}}
		}
		spec := &ebpf.CollectionSpec{Programs: map[string]*ebpf.ProgramSpec{"zeta": collide(), "alpha": collide(), "mid": collide()}}
		err = checkNoCollision(spec, testHook)
		if want := `program "alpha": `; err == nil || len(err.Error()) < len(want) || err.Error()[:len(want)] != want {
			t.Fatalf("checkNoCollision: %v, want prefix %s", err, want)
		}
	}
}
