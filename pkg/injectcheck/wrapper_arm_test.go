package injectcheck

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf/asm"
)

func TestWrapperArmSupportedAndUnsupportedRoles(t *testing.T) {
	want := asm.Instructions{
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.Mov.Imm32(asm.R2, 17),
		asm.Mov.Reg(asm.R3, asm.R7),
		asm.Mov.Reg(asm.R4, asm.R0),
		asm.Mov.Reg(asm.R5, asm.R9),
		asm.Call.Label(""),
	}
	got, err := wrapperArm(3, &targetBinding{
		args:   []ArgRole{ArgCtx, ArgSite, ArgKey, ArgValue, ArgMap},
		sitePC: 17,
	})
	if err != nil {
		t.Fatalf("wrapperArm supported roles: %v", err)
	}
	if !equal(got, want) {
		t.Fatalf("wrapperArm supported roles:\n got %v\nwant %v", got, want)
	}

	if _, err := wrapperArm(3, &targetBinding{}); err == nil {
		t.Fatal("wrapperArm nil args: expected error, got nil")
	} else {
		var input *InputError
		if !errors.As(err, &input) || input.Kind != InputTarget || err.Error() != "wrapped site 3 target has no planned arguments" {
			t.Fatalf("wrapperArm nil args: got %T (%v)", err, err)
		}
	}

	for _, role := range []ArgRole{ArgArg, ArgRet, ArgRole("unknown")} {
		t.Run(string(role), func(t *testing.T) {
			_, err := wrapperArm(3, &targetBinding{args: []ArgRole{ArgCtx, role}})
			if err == nil {
				t.Fatalf("wrapperArm(%q): expected error, got nil", role)
			}
			var input *InputError
			if !errors.As(err, &input) || input.Kind != InputTarget {
				t.Fatalf("wrapperArm(%q): got %T (%v), want *InputError(%s)", role, err, err, InputTarget)
			}
			wantMsg := `wrapped site 3 target has unsupported wrapper argument role "` + string(role) + `"`
			if err.Error() != wantMsg {
				t.Fatalf("wrapperArm(%q): got %q, want %q", role, err.Error(), wantMsg)
			}
		})
	}
}

func TestPlannedWrapperRejectsUnsupportedRoles(t *testing.T) {
	for _, tc := range []struct {
		name    string
		targets targetBindings
		want    string
	}{
		{
			name: "hit-unsupported-role",
			targets: targetBindings{
				{3, TargetHit}:  {hook: 10, args: []ArgRole{ArgCtx, ArgRet}},
				{3, TargetMiss}: {hook: 12, args: []ArgRole{ArgCtx, ArgKey}},
			},
			want: `wrapped site 3 target has unsupported wrapper argument role "ret"`,
		},
		{
			name: "miss-unsupported-role",
			targets: targetBindings{
				{3, TargetHit}:  {hook: 10, args: []ArgRole{ArgCtx, ArgKey}},
				{3, TargetMiss}: {hook: 12, args: []ArgRole{ArgCtx, ArgArg}},
			},
			want: `wrapped site 3 target has unsupported wrapper argument role "arg"`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := plannedWrapper(3, tc.targets)
			var input *InputError
			if !errors.As(err, &input) || input.Kind != InputTarget || err.Error() != tc.want {
				t.Fatalf("plannedWrapper: got %T (%v), want InputTarget %q", err, err, tc.want)
			}
		})
	}
}

// Check rejects call-ABI targets before wrapperArm can ever see ArgArg or
// ArgRet: checkCallTarget refuses call targets on lookup helpers, and
// checkWrapper refuses wrappers on non-lookup helpers.
func TestCheckRefusesCallABITargetsAtWrappedSites(t *testing.T) {
	hookBody := asm.Instructions{asm.Mov.Imm(asm.R0, 0).WithSymbol("hook"), asm.Return()}
	wrapperBody := asm.Instructions{
		asm.Mov.Reg(asm.R6, asm.R4).WithSymbol("wrap"),
		asm.Mov.Reg(asm.R7, asm.R2),
		asm.FnMapLookupElem.Call(),
		asm.Mov.Reg(asm.R8, asm.R0),
		asm.Mov.Reg(asm.R0, asm.R8),
		asm.Return(),
	}

	build := func(siteCall asm.Instruction) (asm.Instructions, asm.Instructions, Certificate, int) {
		in := asm.Instructions{
			asm.Mov.Reg(asm.R6, asm.R1),
			asm.Mov.Imm(asm.R1, 0),
			asm.Mov.Imm(asm.R2, 0),
			siteCall,
			asm.Return(),
		}
		mainOut := asm.Instructions{
			asm.Mov.Reg(asm.R6, asm.R1),
			asm.Mov.Imm(asm.R1, 0),
			asm.Mov.Imm(asm.R2, 0),
			asm.Mov.Reg(asm.R4, asm.R6),
			asm.Call.Label("wrap"),
			asm.Return(),
		}
		wrapStart := len(mainOut)
		hookStart := wrapStart + len(wrapperBody)
		out := slices.Concat(mainOut, wrapperBody, hookBody)
		cert := Certificate{
			Original: []int{0, 1, 2, 4, 5},
			Wrappers: []Span{{Start: wrapStart, End: hookStart}},
			Hooks:    []Span{{Start: hookStart, End: len(out)}},
		}
		return in, out, cert, hookStart
	}

	t.Run("wrapped-lookup-with-call-abi-ret", func(t *testing.T) {
		in, out, cert, hookStart := build(asm.FnMapLookupElem.Call())
		premises := Premises{
			LowestOffset: -8,
			Targets: []SiteTarget{{
				Site: 3, When: TargetAny, Hook: hookStart,
				Ctx:    &CtxSource{Reg: int(asm.R6)},
				Args:   []ArgRole{ArgCtx, ArgSite, ArgRet},
				SitePC: 3,
			}},
		}
		_, err := Check(in, out, cert, premises)
		var input *InputError
		if !errors.As(err, &input) || input.Kind != InputTarget || !strings.Contains(err.Error(), "not a call of a helper outside the map helpers") {
			t.Fatalf("Check: got %T (%v), want InputTarget from checkCallTarget", err, err)
		}
	})

	t.Run("wrapped-lookup-with-call-abi-arg-ret", func(t *testing.T) {
		in, out, cert, hookStart := build(asm.FnMapLookupElem.Call())
		premises := Premises{
			LowestOffset: -8,
			Targets: []SiteTarget{{
				Site: 3, When: TargetAny, Hook: hookStart,
				Ctx:    &CtxSource{Reg: int(asm.R6)},
				Args:   []ArgRole{ArgCtx, ArgSite, ArgArg, ArgRet},
				ArgReg: int(asm.R2),
				SitePC: 3,
			}},
		}
		_, err := Check(in, out, cert, premises)
		var input *InputError
		if !errors.As(err, &input) || input.Kind != InputTarget || !strings.Contains(err.Error(), "not a call of a helper outside the map helpers") {
			t.Fatalf("Check: got %T (%v), want InputTarget from checkCallTarget", err, err)
		}
	})

	t.Run("wrapped-non-lookup-helper-with-call-abi", func(t *testing.T) {
		in, out, cert, hookStart := build(asm.FnKtimeGetNs.Call())
		premises := Premises{
			LowestOffset: -8,
			Targets: []SiteTarget{{
				Site: 3, When: TargetAny, Hook: hookStart,
				Ctx:    &CtxSource{Reg: int(asm.R6)},
				Args:   []ArgRole{ArgCtx, ArgSite, ArgRet},
				SitePC: 3,
			}},
		}
		_, err := Check(in, out, cert, premises)
		var rej *Rejection
		if !errors.As(err, &rej) || rej.Kind != WrapperShape || !strings.Contains(err.Error(), "only a lookup helper can move into a wrapper") {
			t.Fatalf("Check: got %T (%v), want WrapperShape from checkWrapper", err, err)
		}
	})
}
