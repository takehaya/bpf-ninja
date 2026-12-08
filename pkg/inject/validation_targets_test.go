package inject

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/cilium/ebpf/asm"
)

// BuildLookupTargets gives every hook kind its argument list and context
// premise, and lists the targets by site, then condition.
func TestBuildLookupTargetsShapes(t *testing.T) {
	out := asm.Instructions{
		asm.Mov.Imm(asm.R0, 0).WithSymbol("typed"), asm.Return(),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("generic"), asm.Return(),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("entry"), asm.Return(),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("call"), asm.Return(),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("update"), asm.Return(),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("tail"), asm.Return(),
	}
	hooks := []LookupHook{
		{Name: "typed", Kind: HookLookup, When: "miss", SiteArg: true, Sites: []LookupSite{
			{InstructionIndex: 30, SitePC: 31, CtxSource: "r6"},
			{InstructionIndex: 20, SitePC: 21, CtxSource: "fp-16"},
		}},
		{Name: "typed", Kind: HookLookup, When: "hit", Sites: []LookupSite{
			{InstructionIndex: 30, SitePC: 31, CtxSource: "callback:r2:fp-24"},
			{InstructionIndex: 20, SitePC: 21, CtxSource: "pass:r1@4,saved-r5@9"},
		}},
		{Name: "generic", Kind: HookLookup, When: "any", Generic: true, SiteArg: true, Sites: []LookupSite{{InstructionIndex: 10, SitePC: 11, CtxSource: "entry"}}},
		{Name: "generic", Kind: HookLookup, When: "miss", Dispatch: true, Sites: []LookupSite{{InstructionIndex: 10, SitePC: 11}}},
		{Name: "entry", Kind: HookEntry, When: "ignored", Sites: []LookupSite{{InstructionIndex: 99}}},
		{Name: "call", Kind: HookCall, When: "ignored", SiteArg: true, ArgReg: 2, Sites: []LookupSite{{InstructionIndex: 40, SitePC: 44, CtxSource: "r9"}}},
		{Name: "call", Kind: HookCall, Sites: []LookupSite{{InstructionIndex: 41, SitePC: 45}}},
		{Name: "update", Kind: HookUpdate, When: "error", SiteArg: true, Sites: []LookupSite{{InstructionIndex: 50, SitePC: 55, CtxSource: "fp-512"}}},
		{Name: "update", Kind: HookDelete, When: "any", Sites: []LookupSite{{InstructionIndex: 50, SitePC: 55, CtxSource: "fp-8"}}},
		{Name: "tail", Kind: HookTailCall, Sites: []LookupSite{{InstructionIndex: 60, SitePC: 66}}},
	}
	const want = `[{"site":-1,"when":"any","hook":4},` +
		`{"site":10,"when":"any","hook":2,"args":["ctx","site","key","value","map"],"site_pc":11},` +
		`{"site":10,"when":"miss","hook":2,"args":["ctx","key","value","map"]},` +
		`{"site":20,"when":"hit","hook":0,"ctx":{"pass":[{"start":4,"reg":1},{"start":9,"reg":5,"saved":true}]},"args":["ctx","key","value"]},` +
		`{"site":20,"when":"miss","hook":0,"ctx":{"slot":-16},"args":["ctx","site","key"],"site_pc":21},` +
		`{"site":30,"when":"hit","hook":0,"ctx":{"param":2,"arg":-24},"args":["ctx","key","value"]},` +
		`{"site":30,"when":"miss","hook":0,"ctx":{"reg":6},"args":["ctx","site","key"],"site_pc":31},` +
		`{"site":40,"when":"any","hook":6,"ctx":{"reg":9},"args":["ctx","site","arg","ret"],"site_pc":44,"arg_reg":2},` +
		`{"site":41,"when":"any","hook":6,"args":["ctx","site","ret"]},` +
		`{"site":50,"when":"any","hook":8,"ctx":{"slot":-8}},` +
		`{"site":50,"when":"error","hook":8,"ctx":{"slot":-512}},` +
		`{"site":60,"when":"any","hook":10}]`
	targets, err := BuildLookupTargets(out, hooks)
	if err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(targets)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("targets\n got %s\nwant %s", got, want)
	}
	// No hook still gives a list, not nil.
	if targets, err := BuildLookupTargets(out, nil); err != nil || targets == nil || len(targets) != 0 {
		t.Errorf("no hooks: %#v %v", targets, err)
	}
}

// Each refusal of BuildLookupTargets names what is wrong, and an earlier
// phase wins: an indirect call before the symbols, the symbols before the
// hooks, and hooks in their order.
func TestBuildLookupTargetsErrors(t *testing.T) {
	out := asm.Instructions{
		asm.Mov.Imm(asm.R0, 0).WithSymbol("hit"), asm.Return(),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("miss"), asm.Return(),
	}
	callx := asm.Instruction{OpCode: asm.OpCode(asm.JumpClass).SetJumpOp(asm.Call).SetSource(asm.RegSource), Src: asm.R3}
	twice := append(append(asm.Instructions(nil), out...), asm.Return().WithSymbol("hit"))
	site := func(ctx string) LookupHook {
		return LookupHook{Name: "hit", Kind: HookLookup, Sites: []LookupSite{{InstructionIndex: 7, CtxSource: ctx}}}
	}
	hit := site("")
	for _, tc := range []struct {
		name  string
		out   asm.Instructions
		hooks []LookupHook
		want  string
	}{
		{"indirect callx", append(append(asm.Instructions(nil), twice...), callx), []LookupHook{{Name: "absent"}},
			"checker not applicable: cannot pair indirect callx at instruction 5"},
		{"duplicate symbol", twice, []LookupHook{hit, {Name: "absent"}},
			`inject: duplicate generated hook symbol "hit"`},
		{"missing symbol", out, []LookupHook{{Name: "absent", Kind: HookLookup, When: "error"}},
			`inject: generated hook symbol "absent" not found`},
		{"lookup condition", out, []LookupHook{hit, {Name: "miss", Kind: HookLookup, When: "error"}, hit},
			`inject: invalid target condition "error" for lookup hook "miss"`},
		{"map call condition", out, []LookupHook{{Name: "hit", Kind: HookUpdate, When: "hit"}},
			`inject: invalid target condition "hit" for update hook "hit"`},
		{"map call without a condition", out, []LookupHook{{Name: "hit", Kind: HookPop}},
			`inject: invalid target condition "" for pop hook "hit"`},
		{"duplicate target", out, []LookupHook{hit, {Name: "miss", Kind: HookLookup, When: "hit", Sites: []LookupSite{{InstructionIndex: 7}}}},
			"inject: duplicate target site=7 when=hit"},
		{"duplicate entry", out, []LookupHook{{Name: "hit", Kind: HookEntry}, {Name: "miss", Kind: HookEntry}},
			"inject: duplicate target site=-1 when=any"},
		{"context before duplicate", out, []LookupHook{hit, site("r5")},
			`inject: invalid context source "r5" at site 7`},
		{"register", out, []LookupHook{site("r10")}, `inject: invalid context source "r10" at site 7`},
		{"register text", out, []LookupHook{site("rx")}, `inject: invalid context source "rx" at site 7`},
		{"slot above the frame", out, []LookupHook{site("fp-0")}, `inject: invalid context source "fp-0" at site 7`},
		{"slot below the frame", out, []LookupHook{site("fp-520")}, `inject: invalid context source "fp-520" at site 7`},
		{"unaligned slot", out, []LookupHook{site("fp-12")}, `inject: invalid context source "fp-12" at site 7`},
		{"slot text", out, []LookupHook{site("fp-x")}, `inject: invalid context source "fp-x" at site 7`},
		{"unknown", out, []LookupHook{site("ctx")}, `inject: invalid context source "ctx" at site 7`},
		{"callback trailing text", out, []LookupHook{site("callback:r2:fp-16x")}, `inject: invalid context source "callback:r2:fp-16x" at site 7`},
		{"callback above the frame", out, []LookupHook{site("callback:r2:fp-4")}, `inject: invalid context source "callback:r2:fp-4" at site 7`},
		{"callback wraps int16", out, []LookupHook{site("callback:r2:fp-65552")}, `inject: invalid context source "callback:r2:fp-65552" at site 7`},
		{"pass register", out, []LookupHook{site("pass:r6@4")}, `inject: invalid context source "pass:r6@4" at site 7`},
		{"pass start", out, []LookupHook{site("pass:r1@0")}, `inject: invalid context source "pass:r1@0" at site 7`},
		{"pass text", out, []LookupHook{site("pass:r1@4,")}, `inject: invalid context source "pass:r1@4," at site 7`},
	} {
		targets, err := BuildLookupTargets(tc.out, tc.hooks)
		if targets != nil || err == nil || err.Error() != tc.want {
			t.Errorf("%s: %v %v, want error %q", tc.name, targets, err, tc.want)
		}
		if (tc.name == "indirect callx") != errors.Is(err, ErrCheckerNotApplicable) {
			t.Errorf("%s: checker-not-applicable classification of %v", tc.name, err)
		}
	}
}
