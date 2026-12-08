//go:build linux && amd64

package main

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urfave/cli/v3"
)

func TestInjectRunCommand(t *testing.T) {
	for _, every := range []bool{false, true} {
		name := "default"
		if every {
			name = "every-syscall"
		}
		t.Run(name, func(t *testing.T) {
			testInjectRunCommand(t, every)
		})
	}
}

func testInjectRunCommand(t *testing.T, every bool) {
	args := func(rest ...string) []string {
		argv := []string{"bpf-ninja", "inject-run"}
		if every {
			argv = append(argv, "--stop-every-syscall")
		}
		return append(argv, rest...)
	}
	t.Setenv("BPF_NINJA_INJECT_CONFIG", `[{"program":"p","map":"sessions","hook":"lookup_hook"}]`)
	// The shell's flag and script must belong to the child, and its exit code
	// must reach main's ExitCoder path rather than being collapsed to status 1.
	app := newRootCommand()
	app.ExitErrHandler = func(context.Context, *cli.Command, error) {}
	err := app.Run(context.Background(), args("--", "/bin/sh", "-c", "exit 37"))
	var exit cli.ExitCoder
	if !errors.As(err, &exit) || exit.ExitCode() != 37 {
		t.Fatalf("exit status: %v", err)
	}
	// The hooks file exists before the target runs, empty when nothing loaded.
	hooks := filepath.Join(t.TempDir(), "hooks.json")
	if err := newRootCommand().Run(context.Background(), args("--hooks-json", hooks, "--", "/bin/true")); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(hooks); err != nil || string(data) != "{\n  \"version\": 3,\n  \"programs\": []\n}\n" {
		t.Fatalf("hooks file %q: %v", data, err)
	}
	// An unwritable path refuses before launching.
	marker := filepath.Join(t.TempDir(), "ran")
	if err := newRootCommand().Run(context.Background(), args("--hooks-json", filepath.Join(marker, "missing", "hooks.json"), "--", "/bin/touch", marker)); err == nil {
		t.Fatal("accepted unwritable --hooks-json")
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("target ran despite unwritable --hooks-json")
	}
	if err := newRootCommand().Run(context.Background(), args("--validate-regions", "--", "/bin/true")); err != nil {
		t.Fatal(err)
	}
	if err := newRootCommand().Run(context.Background(), args("--")); err == nil {
		t.Fatal("accepted missing target")
	}
	// --lookups-json makes the rules optional and writes an empty document
	// when nothing loads; without rules or it, the command refuses.
	t.Setenv("BPF_NINJA_INJECT_CONFIG", "")
	lookups := filepath.Join(t.TempDir(), "lookups.json")
	if err := newRootCommand().Run(context.Background(), args("--lookups-json", lookups, "--", "/bin/true")); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(lookups); err != nil || string(data) != "{\n  \"version\": 4,\n  \"programs\": []\n}\n" {
		t.Fatalf("lookups file %q: %v", data, err)
	}
	if err := newRootCommand().Run(context.Background(), args("--", "/bin/true")); err == nil {
		t.Fatal("accepted no rules without --lookups-json")
	}
	t.Setenv("BPF_NINJA_INJECT_CONFIG", "[]")
	if err := newRootCommand().Run(context.Background(), args("--", "/bin/true")); err == nil {
		t.Fatal("accepted empty config")
	}
}

// TestInjectRunFlagOrder pins the order of the checks before the target
// starts and what each has already done when it refuses: the rules, the
// lookups kinds, the hooks file, and then the lookups file.
func TestInjectRunFlagOrder(t *testing.T) {
	const rules = `[{"program":"p","map":"sessions","hook":"lookup_hook"}]`
	const emptyHooks = "{\n  \"version\": 3,\n  \"programs\": []\n}\n"
	dir := t.TempDir()
	rulesPath := filepath.Join(dir, "rules.json")
	if err := os.WriteFile(rulesPath, []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}
	badRulesPath := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badRulesPath, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing")
	const kindsErr = `--lookups-kinds: unknown kind "x"; kinds are lookups, map_calls, helpers, kfuncs, tail_calls, entry`
	for _, tc := range []struct {
		name string
		env  string
		args []string
		// want is the whole error, wantPrefix its start when the rest names a
		// temporary file; both empty for a run that succeeds.
		want, wantPrefix string
		notExist         bool
		ran              bool
		hooks, lookups   string // the files' content afterwards, "" for none
	}{
		{name: "no rules", args: []string{"--hooks-json", "HOOKS"},
			want: "--config or BPF_NINJA_INJECT_CONFIG is required"},
		{name: "missing config file", env: rules, args: []string{"--config", filepath.Join(missing, "rules.json"), "--hooks-json", "HOOKS", "--lookups-json", "LOOKUPS", "--lookups-kinds", "x"},
			want: "open " + filepath.Join(missing, "rules.json") + ": no such file or directory", notExist: true},
		{name: "config file read before the other flags", env: rules, args: []string{"--config", badRulesPath, "--hooks-json", "HOOKS", "--lookups-kinds", "x"},
			want: "injection config: json: cannot unmarshal object into Go value of type []syscallhook.Rule"},
		{name: "environment rules read before the other flags", env: `{}`, args: []string{"--hooks-json", filepath.Join(missing, "hooks.json"), "--lookups-kinds", "x"},
			want: "injection config: json: cannot unmarshal object into Go value of type []syscallhook.Rule"},
		{name: "config file wins over the environment", env: `{}`, args: []string{"--config", rulesPath, "--hooks-json", "HOOKS"},
			ran: true, hooks: emptyHooks},
		{name: "kinds validated before opening hooks file", env: rules, args: []string{"--hooks-json", filepath.Join(missing, "hooks.json"), "--lookups-kinds", "x"},
			want: kindsErr},
		{name: "invalid kinds writes no hooks file", env: rules, args: []string{"--hooks-json", "HOOKS", "--lookups-kinds", "x", "--lookups-json", "LOOKUPS"},
			want: kindsErr},
		{name: "unknown kind before the missing lookups file", env: rules, args: []string{"--lookups-kinds", "lookups,x"},
			want: `--lookups-kinds: unknown kind "x"; kinds are lookups, map_calls, helpers, kfuncs, tail_calls, entry`},
		{name: "kinds without a lookups file", env: rules, args: []string{"--hooks-json", "HOOKS", "--lookups-kinds", "lookups"},
			want: "--lookups-kinds needs --lookups-json"},
		{name: "unwritable hooks file before lookups file", env: rules, args: []string{"--hooks-json", filepath.Join(missing, "hooks.json"), "--lookups-json", filepath.Join(missing, "lookups.json"), "--lookups-kinds", "lookups"},
			wantPrefix: "--hooks-json: open " + filepath.Join(missing, ".hooks.json."), notExist: true},
		{name: "unwritable lookups file", args: []string{"--hooks-json", "HOOKS", "--lookups-json", filepath.Join(missing, "lookups.json")},
			wantPrefix: "--lookups-json: open " + filepath.Join(missing, ".lookups.json."), notExist: true, hooks: emptyHooks},
		{name: "both files", env: rules, args: []string{"--hooks-json", "HOOKS", "--lookups-json", "LOOKUPS", "--lookups-kinds", "lookups,entry"},
			ran: true, hooks: emptyHooks, lookups: "{\n  \"version\": 4,\n  \"programs\": []\n}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("BPF_NINJA_INJECT_CONFIG", tc.env)
			out := t.TempDir()
			hooks, lookups, marker := filepath.Join(out, "hooks.json"), filepath.Join(out, "lookups.json"), filepath.Join(out, "ran")
			argv := []string{"bpf-ninja", "inject-run"}
			for _, a := range tc.args {
				switch a {
				case "HOOKS":
					a = hooks
				case "LOOKUPS":
					a = lookups
				}
				argv = append(argv, a)
			}
			app := newRootCommand()
			app.ExitErrHandler = func(context.Context, *cli.Command, error) {}
			err := app.Run(context.Background(), append(argv, "--", "/bin/touch", marker))
			switch {
			case tc.want == "" && tc.wantPrefix == "":
				if err != nil {
					t.Fatalf("error %v", err)
				}
			case err == nil:
				t.Fatal("no error")
			case tc.want != "" && err.Error() != tc.want, !strings.HasPrefix(err.Error(), tc.wantPrefix):
				t.Fatalf("error %q, want %q", err, tc.want+tc.wantPrefix)
			}
			if tc.notExist != errors.Is(err, fs.ErrNotExist) {
				t.Errorf("errors.Is(%v, fs.ErrNotExist) = %v", err, !tc.notExist)
			}
			if _, statErr := os.Stat(marker); (statErr == nil) != tc.ran {
				t.Errorf("target ran: %v, want %v", statErr == nil, tc.ran)
			}
			for path, want := range map[string]string{hooks: tc.hooks, lookups: tc.lookups} {
				data, readErr := os.ReadFile(path)
				if want == "" && !errors.Is(readErr, fs.ErrNotExist) || string(data) != want {
					t.Errorf("%s: %q (%v), want %q", filepath.Base(path), data, readErr, want)
				}
			}
		})
	}
}
