//go:build linux && amd64

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestMain runs bpf-ninja itself when the test binary is started as
// "inject-run ..." or "regionval ...": TestBpfValidateRegions starts it so,
// and inject-run --validate-regions then starts its own executable with
// regionval.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && (os.Args[1] == "inject-run" || os.Args[1] == "regionval") {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// inject-run --validate-regions runs bpf-ninja regionval from its own
// executable on the rewrite before it loads, and the validated rewrite loads.
func TestBpfValidateRegions(t *testing.T) {
	if out := os.Getenv("BPF_NINJA_SITES_CHILD"); out != "" {
		loadSitesProgram(t, out, false, nil)
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("requires root and BPF privileges")
	}
	dir := t.TempDir()
	config, result := filepath.Join(dir, "rules.json"), filepath.Join(dir, "sites.out")
	rule := `[{"program":"sites","auto":true,"maps":["sessions"],"ops":["lookup:any"],"hook":"ninja"}]`
	if err := os.WriteFile(config, []byte(rule), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "inject-run", "--fail-closed", "--validate-regions", "--config", config,
		"--", os.Args[0], "-test.run=^TestBpfValidateRegions$")
	cmd.Env = append(os.Environ(), "BPF_NINJA_SITES_CHILD="+result, "BPF_NINJA_INJECT_CONFIG=")
	logs, err := cmd.CombinedOutput()
	t.Logf("inject-run:\n%s", logs)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logs), `program "sites": region validator validated windows=`) {
		t.Fatal("no region validation reported")
	}
	data, err := os.ReadFile(result)
	if err != nil {
		t.Fatal(err)
	}
	var r sitesResult
	if err := json.Unmarshal(data, &r); err != nil || r.Action != 2 || !slices.Contains(r.Funcs, "ninja_sessions") {
		t.Fatalf("loader saw %s: %v", data, err)
	}
}
