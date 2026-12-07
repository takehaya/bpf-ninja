package inject

import (
	"testing"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// A program without BTF function info still lists its lookups, each with the
// reason no hook can read a context there.
func TestDiscoverSitesWithoutFuncInfo(t *testing.T) {
	spec := lookupFixture()
	prog := spec.Programs["p"]
	prog.Instructions[0] = btf.WithFuncMetadata(prog.Instructions[0], nil)
	sites, err := discoverSites(prog.Instructions, prog.Type, elfLookupMaps(spec), LookupRequest{})
	if err != nil || len(sites) != 1 {
		t.Fatalf("sites=%+v err=%v", sites, err)
	}
	want := LookupSite{Op: HookLookup, MapName: "sessions", KeyTypeName: "u32", ValueTypeName: "session",
		SitePC: 11, InstructionIndex: 10, Reason: "program lacks BTF function info"}
	if got := sites[0]; got.LookupSite != want || got.mapID != "sessions" || got.generic || got.typedOnly || got.readOnlyArg {
		t.Fatalf("site=%+v", got)
	}
}

// A lookup the context proof never reaches has no context state of its own;
// its function's callers pass the context down instead.
func TestDiscoverSitesUnreachedSitePassesCtx(t *testing.T) {
	spec := subprogramLookupFixture("register")
	prog := spec.Programs["p"]
	insns := append(prog.Instructions, asm.LoadMapPtr(asm.R1, 0).WithReference("sessions"),
		asm.FnMapLookupElem.Call(), asm.Mov.Imm(asm.R0, 0), asm.Return())
	sites, err := discoverSites(insns, prog.Type, elfLookupMaps(spec), LookupRequest{})
	if err != nil || len(sites) != 2 {
		t.Fatalf("sites=%+v err=%v", sites, err)
	}
	reached, unreached := sites[0], sites[1]
	if reached.SitePC != 10 || reached.Reason != "" || reached.CtxSource != "r6" || reached.ctxReg != asm.R6 || reached.pass != nil {
		t.Fatalf("reached site=%+v", reached)
	}
	if unreached.SitePC != 15 || unreached.FuncName != "sub" || unreached.Reason != "" || unreached.CtxSource != "pass:saved-r1@4" ||
		unreached.ctxReg != 0 || len(unreached.pass) != 1 || unreached.callback != nil {
		t.Fatalf("unreached site=%+v", unreached)
	}
}
