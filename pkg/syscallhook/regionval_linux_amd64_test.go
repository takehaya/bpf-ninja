//go:build linux && amd64

package syscallhook

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf/asm"
	"github.com/takehaya/bpf-ninja/pkg/inject"
)

// regionvalBinary is the region validator: SYSCALLHOOK_REGIONVAL, for VMs
// without a Go toolchain, or else built from tools/regionval.
func regionvalBinary(t *testing.T) string {
	t.Helper()
	if bin := os.Getenv("SYSCALLHOOK_REGIONVAL"); bin != "" {
		abs, err := filepath.Abs(bin)
		if err != nil {
			t.Fatal(err)
		}
		return abs
	}
	bin := filepath.Join(t.TempDir(), "regionval")
	build := exec.Command("go", "build", "-o", bin, "./cmd/regionval")
	build.Dir = "../../tools/regionval"
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building regionval: %v\n%s", err, out)
	}
	return bin
}

// fakeValidator is a region validator that runs script with its arguments.
func fakeValidator(t *testing.T, script string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "regionval")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return bin
}

// wrappedRewrite is the supervisor's rewrite of wrappedSubprogram under an
// auto rule.
func wrappedRewrite(t *testing.T) *transformed {
	t.Helper()
	raw := wrappedSubprogram(t)
	stack := inject.StackReport{Source: "verifier", FrameRounding: 16, Functions: []inject.FrameFloor{
		{Name: "p", Start: 0, Floor: 0}, {Name: "sub", Start: 4, Floor: -496}}}
	s := &supervisor{options: Options{Log: io.Discard}}
	rewrite, _, err := s.rewriteLoad(raw, raw, nil, "p", Rule{Program: "p", Auto: true, Hook: "lookup_hook"}, HookForm{Form: "global"}, stack, false, nil)
	if err != nil || !rewrite.check {
		t.Fatalf("rewrite: check=%v err=%v", rewrite != nil && rewrite.check, err)
	}
	return rewrite
}

// A rewrite the checker cannot be applied to (an indirect call) loads
// unchecked without the region validator, and is rejected with it.
func TestRegionValidatorCheckerNotApplicable(t *testing.T) {
	raw := wrappedSubprogram(t)
	n := len(raw.Instructions)
	callx := asm.Instruction{OpCode: asm.OpCode(asm.JumpClass).SetJumpOp(asm.Call).SetSource(asm.RegSource), Src: asm.R3}
	raw.Instructions = append(append(append(asm.Instructions(nil), raw.Instructions[:n-2]...), callx), raw.Instructions[n-2:]...)
	stack := inject.StackReport{Source: "verifier", FrameRounding: 16, Functions: []inject.FrameFloor{
		{Name: "p", Start: 0, Floor: 0}, {Name: "sub", Start: 4, Floor: -496}}}
	for _, validator := range [][]string{nil, {"regionval"}} {
		s := &supervisor{options: Options{Log: io.Discard, RegionValidator: validator}}
		rewrite, _, err := s.rewriteLoad(raw, raw, nil, "p", Rule{Program: "p", Auto: true, Hook: "lookup_hook"}, HookForm{Form: "global"}, stack, false, nil)
		if validator == nil && (err != nil || rewrite == nil || rewrite.check) {
			t.Fatalf("without the validator: %v", err)
		}
		if validator != nil && (!errors.As(err, &checkerRejection{}) || !strings.Contains(err.Error(), "so the rewrite was not validated")) {
			t.Fatalf("with the validator: %v", err)
		}
	}
}

// The capture holds the streams the checker saw, the original's func_info,
// the rewrite's func_info and BTF, the floors the rewrite used and the
// certificate.
func TestRegionCapture(t *testing.T) {
	rewrite := wrappedRewrite(t)
	data, err := regionCapture("p", rewrite, rewrite.insns)
	if err != nil {
		t.Fatal(err)
	}
	var c regionCaptureFile
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatal(err)
	}
	original, err := hex.DecodeString(c.OriginalInsns)
	if err != nil || len(original) != 8*(len(rewrite.original)+1) { // one ld_imm64
		t.Fatalf("original stream: %d bytes for %d instructions: %v", len(original), len(rewrite.original), err)
	}
	if c.Format != 1 || c.Program != "p" || c.TransformedInsns != hex.EncodeToString(rewrite.insns) ||
		c.OriginalFuncInfo != hex.EncodeToString(rewrite.funcInfo) || c.OriginalFuncInfo == "" ||
		c.TransformedFuncInfo != hex.EncodeToString(rewrite.result.FuncInfo) || c.TransformedBTF != hex.EncodeToString(rewrite.result.BTFBytes) {
		t.Fatalf("capture fields: %+v", c)
	}
	if len(c.Floors) != 2 || c.Floors[0] != (regionFloor{"p", 0}) || c.Floors[1] != (regionFloor{"sub", -496}) {
		t.Fatalf("floors %+v", c.Floors)
	}
	if len(c.Hints.Certificate.Original) != len(rewrite.original) {
		t.Fatalf("certificate %+v", c.Hints.Certificate)
	}
}

// The real region validator validates the capture of a real rewrite.
func TestRegionCaptureValidates(t *testing.T) {
	rewrite := wrappedRewrite(t)
	capture, err := regionCapture("p", rewrite, rewrite.insns)
	if err != nil {
		t.Fatal(err)
	}
	windows, err := validateRegions([]string{regionvalBinary(t)}, capture, regionValidatorTimeout)
	if err != nil || windows == 0 {
		t.Fatalf("windows=%d err=%v", windows, err)
	}
}

func TestValidateRegions(t *testing.T) {
	seen := filepath.Join(t.TempDir(), "seen")
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	for _, tc := range []struct {
		name, script string
		windows      int
		err          string
	}{
		{"validated", `[ "$1" = regionval ] || exit 9; stat -c '%a' "$(dirname "$2")" > ` + seen + `; cat "$2" >> ` + seen + `; echo '{"validated":true,"counts":{"windows":3}}'`, 3, ""},
		{"window", `echo '{"validated":false,"structure":{"ok":true},"windows":[{"kind":"prologue","validated":true},` +
			`{"kind":"site","func":"p","start":4,"validated":false,"rule":"C2","reason":"r6 changes"}]}'`,
			0, "not validated: site window at 4 in p: rule C2: r6 changes"},
		{"stage", `echo '{"validated":false,"structure":{"failed_stage":"kappa","reason":"insn 3 moved"},"windows":null}'`,
			0, "not validated: stage kappa: insn 3 moved"},
		{"empty", `echo '{}'`, 0, "not validated"},
		{"garbage", `echo 'validated'`, 0, "reading its result"},
		{"exit", `echo 'cannot run' >&2; exit 3`, 0, "exit status 3: cannot run"},
		{"timeout", `exec sleep 10`, 0, "timed out after 200ms"},
		{"missing", "", 0, "no such file or directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin := filepath.Join(t.TempDir(), "missing")
			if tc.name != "missing" {
				bin = fakeValidator(t, tc.script)
			}
			start := time.Now()
			windows, err := validateRegions([]string{bin, "regionval"}, []byte(`{"format":1}`), 200*time.Millisecond)
			if tc.err == "" && err != nil || tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)) || windows != tc.windows {
				t.Fatalf("windows=%d err=%v, want %d and %q", windows, err, tc.windows, tc.err)
			}
			if time.Since(start) > 5*time.Second {
				t.Fatal("the timeout did not stop the validator")
			}
		})
	}
	// The capture reached the validator after its leading argument, in a
	// private directory removed afterwards.
	data, err := os.ReadFile(seen)
	if err != nil || string(data) != "700\n"+`{"format":1}` {
		t.Fatalf("validator saw %q: %v", data, err)
	}
	if left, err := os.ReadDir(tmp); err != nil || len(left) != 0 {
		t.Fatalf("capture directories left: %v %v", left, err)
	}
}

// A validator whose descendant still holds its output gives an error within
// the timeout and the wait delay when the validator is killed at the timeout,
// and within the wait delay when the validator exits.
func TestValidateRegionsDescendantHoldsOutput(t *testing.T) {
	for _, tc := range []struct {
		name, script    string
		timeout, within time.Duration
		err             string
	}{
		{"killed", `sleep 5; echo '{"validated":true}'`, 200 * time.Millisecond,
			200*time.Millisecond + regionValidatorWaitDelay, "timed out after 200ms"},
		{"exited", `sleep 5 & echo '{"validated":true}'`, 4 * time.Second,
			regionValidatorWaitDelay, exec.ErrWaitDelay.Error()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin := fakeValidator(t, tc.script)
			start := time.Now()
			_, err := validateRegions([]string{bin}, []byte(`{"format":1}`), tc.timeout)
			if elapsed := time.Since(start); elapsed > tc.within+500*time.Millisecond {
				t.Fatalf("returned after %v, want within %v: %v", elapsed, tc.within, err)
			}
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("err=%v, want %q", err, tc.err)
			}
		})
	}
}
