package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/takehaya/bpf-ninja/internal/capture"
	"github.com/takehaya/bpf-ninja/internal/hook"
	"github.com/takehaya/bpf-ninja/internal/program"
	"github.com/takehaya/bpf-ninja/internal/record"
)

// noIface selects a target that does not exist, so a run that passes
// every flag check fails on the interface lookup instead of capturing.
var noIface = []string{"-i", "nonexist0"}

// runRoot runs the real root command and returns what it wrote and its
// error. The output is captured so warnings stay out of the test log.
func runRoot(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	return captureStdio(t, func() error {
		return newRootCommand().Run(context.Background(), append([]string{"bpf-ninja"}, args...))
	})
}

// restoreRunGlobals puts back the package-level options run sets from
// flags once the test ends.
func restoreRunGlobals(t *testing.T) {
	t.Helper()
	legacy, noAffinity, busy, rxCores := capture.LegacyTimestamp, capture.DisableCPUAffinity, capture.BusyPoll, capture.SplitCoreRX
	noWakeup, period, wall := capture.NoWakeup, capture.LatencySamplePeriod, capture.WallOffsetNs
	ringbuf, snaplen, prefetch, vlan := program.RingbufSize, program.SnaplenOverride, program.ObserverPrefetch, program.TCVlanReinsert
	ident, hwts := program.RecordIdent, program.HWTimestampKfuncID
	t.Cleanup(func() {
		capture.LegacyTimestamp, capture.DisableCPUAffinity, capture.BusyPoll, capture.SplitCoreRX = legacy, noAffinity, busy, rxCores
		capture.NoWakeup, capture.LatencySamplePeriod, capture.WallOffsetNs = noWakeup, period, wall
		program.RingbufSize, program.SnaplenOverride, program.ObserverPrefetch, program.TCVlanReinsert = ringbuf, snaplen, prefetch, vlan
		program.RecordIdent, program.HWTimestampKfuncID = ident, hwts
	})
}

// TestRunFlagCheckOrder pins every flag check run makes before it looks
// up a target: the exact error, and which check wins when a later one
// would fail too. Each case also breaks the rule that comes next in run,
// so swapping two checks changes the error a user sees and fails here.
func TestRunFlagCheckOrder(t *testing.T) {
	restoreRunGlobals(t)
	_, emitErr := program.ParseEmit("bogus")
	_, recordErr := record.ParseMode("bogus")
	split := []string{"--split-by-tag", "-w", "x.pcap"}
	two := []string{"--mode", "entry", "--mode", "exit"}
	join := func(parts ...[]string) []string {
		var out []string
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"busy-poll before rx-cores", []string{"--busy-poll", "--rx-cores", "2"},
			"--busy-poll requires --fast-reader (it spins the in-tree fast reader)"},
		{"rx-cores before ringbuf-size", []string{"--rx-cores", "2", "--ringbuf-size", "3"},
			"--rx-cores requires --fast-reader (split-core mode only applies to the in-tree fast reader)"},
		{"ringbuf-size before no-wakeup", []string{"--ringbuf-size", "3", "--no-wakeup"},
			"--ringbuf-size 3 MiB must be a power of two from 1 to 2048"},
		{"no-wakeup before in-memory-buffer", []string{"--no-wakeup", "--in-memory-buffer", "1"},
			"--no-wakeup requires --fast-reader"},
		{"in-memory-buffer before split-by-tag", []string{"--in-memory-buffer", "1", "--split-by-tag"},
			"--in-memory-buffer requires --raw-dump"},
		{"split-by-tag needs -w", []string{"--split-by-tag", "--raw-dump", "--max-bytes=-1"},
			"--split-by-tag requires -w <path> (stdout is a single stream and cannot be split)"},
		{"split-by-tag with raw-dump", join(split, []string{"--raw-dump", "--null-output", "--max-bytes=-1"}),
			"--split-by-tag cannot be combined with --raw-dump"},
		{"split-by-tag with null-output", join(split, []string{"--null-output", "--max-bytes=-1"}),
			"--split-by-tag cannot be combined with --null-output"},
		{"max-bytes negative before exit-when-capped", []string{"--max-bytes=-1", "--exit-when-capped"},
			"--max-bytes must be >= 0"},
		{"max-bytes with raw-dump", []string{"--max-bytes", "1", "-w", "x", "--raw-dump", "--null-output", "--exit-when-capped"},
			"--max-bytes cannot be combined with --raw-dump"},
		{"max-bytes with null-output", []string{"--max-bytes", "1", "--null-output", "--exit-when-capped"},
			"--max-bytes cannot be combined with --null-output"},
		{"exit-when-capped needs split-by-tag", []string{"--exit-when-capped", "--finalize-on-del"},
			"--exit-when-capped requires --split-by-tag (per-entry caps apply to per-tag files)"},
		{"exit-when-capped needs a set", join(split, []string{"--exit-when-capped", "--finalize-on-del"}),
			"--exit-when-capped requires at least one --set (caps come from `set add ... max-bytes=N` entries)"},
		{"finalize-on-del needs split-by-tag", []string{"--finalize-on-del", "--mode", "bogus"},
			"--finalize-on-del requires --split-by-tag (it finalizes per-tag files)"},
		{"finalize-on-del needs a set", join(split, []string{"--finalize-on-del", "--mode", "bogus"}),
			"--finalize-on-del requires at least one --set (entry removal is the finalize signal)"},
		{"invalid mode before emit", []string{"--mode", "bogus", "--emit", "bogus"},
			`invalid mode "bogus": must be entry, exit, or xdp (tc-entry / tc-exit are deprecated aliases)`},
		{"xdp with another mode before duplicates", []string{"--mode", "xdp", "--mode", "xdp"},
			"--mode xdp cannot be combined with other modes"},
		{"duplicate mode before filter count", []string{"--mode", "entry", "a", "--mode", "entry"},
			"--mode accepts entry and exit at most once each (got entry, entry)"},
		{"deprecated alias counts as its mode", []string{"--mode", "tc-exit", "--mode", "exit"},
			"--mode accepts entry and exit at most once each (got exit, exit)"},
		{"three modes", []string{"--mode", "entry", "--mode", "exit", "--mode", "entry"},
			"--mode accepts entry and exit at most once each (got entry, exit, entry)"},
		{"filter count before arg-echo", []string{"--mode", "entry", "a", "--mode", "exit", "--arg-echo"},
			"with 2 --mode flags give one quoted filter after each --mode (or none); got 1 positional arguments"},
		{"arg-echo before split-by-tag", join(two, split, []string{"--arg-echo"}),
			"--arg-echo takes a single --mode (it attaches one probe and prints its args; no gated capture)"},
		{"split-by-tag before emit", join(two, split, []string{"--emit", "bogus"}),
			"--split-by-tag takes a single --mode (per-tag files use the single-point layout)"},
		{"emit value before emit use", []string{"--emit", "bogus", "--record", "bogus"}, emitErr.Error()},
		{"emit use before record", []string{"--emit", "entry", "--record", "bogus"},
			"--emit only applies with two --mode (entry + exit); a single --mode always emits its own records"},
		{"record before rx-hwts", []string{"--record", "bogus", "--rx-hwts"}, recordErr.Error()},
		{"rx-hwts before members", []string{"--rx-hwts", "--members"},
			"--rx-hwts requires --mode xdp (kfunc only available on XDP-native)"},
		{"rx-hwts before record-ident", []string{"--rx-hwts", "--record-ident", "--raw-dump"},
			"--rx-hwts requires --mode xdp (kfunc only available on XDP-native)"},
		{"record-ident before members", []string{"--record-ident", "--raw-dump", "--members"},
			"--record-ident does not apply to --raw-dump, whose format has no field for it"},
		{"record-ident with xdp", []string{"--mode", "xdp", "--record-ident", "--members"},
			"--record-ident does not apply to --mode xdp: an XDP program cannot read the address of its packet buffer"},
		{"members before dump-asm", []string{"--members", "--dump-asm", "full", "--record", "filter"},
			"--members requires --list-params"},
		{"dump-asm record before site", []string{"--dump-asm", "full", "--record", "filter", "--site", "2"},
			"--record filter does not apply to --dump-asm; use --record none"},
		{"dump-asm site before modes", join(two, []string{"--dump-asm", "full", "--site", "2"}),
			"--dump-asm does not take --site or --hooks-json: they select a site of a running program"},
		{"dump-asm single mode", join(two, []string{"--dump-asm", "full"}),
			"--dump-asm renders one capture point; pass a single --mode"},
		{"xdp record before xdp flags", []string{"--mode", "xdp", "--record", "entry", "--func", "f"},
			"--record entry does not apply to --mode xdp; use --record none"},
		{"xdp flags", []string{"--mode", "xdp", "--func", "f"},
			"--func is only valid with --mode entry/exit (no BTF subfunction concept in xdp-native)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := runRoot(t, append(append([]string{}, noIface...), tc.args...)...)
			if err == nil || err.Error() != tc.want {
				t.Fatalf("run %v:\n got %v\nwant %s", tc.args, err, tc.want)
			}
		})
	}

	// The target lookup comes after all of the above and before the
	// --json / --list-maps / --lookups-json checks.
	const noSelector = "specify -i <interface>, -p <prog-id>, --cgroup <path>, --netns <path>, or --sockmap <id|path>"
	for _, args := range [][]string{nil, {"--json"}, {"--list-maps"}, {"--lookups-json", "l.json"}, {"--arg-echo", "--set", "s=/x"}} {
		if _, _, err := runRoot(t, args...); err == nil || err.Error() != noSelector {
			t.Errorf("run %v: got %v, want %s", args, err, noSelector)
		}
	}
}

// TestRunTargetSelectorMutualExclusion verifies -i, -p, --cgroup, --netns,
// and --sockmap are mutually exclusive, rejected on --mode xdp, and accepted
// individually up to target lookup.
func TestRunTargetSelectorMutualExclusion(t *testing.T) {
	restoreRunGlobals(t)
	const multiErr = "specify only one of -i, -p, --cgroup, --netns, or --sockmap"
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"netns with iface", []string{"-i", "eth0", "--netns", "/nonexist/netns"}, multiErr},
		{"sockmap with iface", []string{"-i", "eth0", "--sockmap", "/nonexist/sockmap"}, multiErr},
		{"netns with sockmap", []string{"--netns", "/nonexist/netns", "--sockmap", "999999"}, multiErr},
		{"netns with cgroup", []string{"--cgroup", "/nonexist/cg", "--netns", "/nonexist/netns"}, multiErr},
		{"sockmap with prog-id", []string{"-p", "1", "--sockmap", "999999"}, multiErr},
		{"xdp rejects netns", []string{"--mode", "xdp", "-i", "eth0", "--netns", "/nonexist/netns"},
			"--mode xdp does not accept --netns (it attaches to a netdev, not a netns)"},
		{"xdp rejects sockmap", []string{"--mode", "xdp", "-i", "eth0", "--sockmap", "999999"},
			"--mode xdp does not accept --sockmap (it attaches to a netdev, not a sockmap)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := runRoot(t, tc.args...)
			if err == nil || err.Error() != tc.want {
				t.Fatalf("run %v:\n got %v\nwant %s", tc.args, err, tc.want)
			}
		})
	}

	// Each new selector passes flag validation and reaches its lookup path.
	if _, _, err := runRoot(t, "--netns", "/nonexist/netns"); err == nil || !strings.Contains(err.Error(), "opening netns /nonexist/netns") {
		t.Fatalf("--netns lookup: got %v, want opening netns error", err)
	}
	if _, _, err := runRoot(t, "--sockmap", "/nonexist/sockmap"); err == nil || !strings.Contains(err.Error(), "opening pinned sockmap /nonexist/sockmap") {
		t.Fatalf("--sockmap lookup: got %v, want opening pinned sockmap error", err)
	}
}

// TestRunAppliesGlobalFlags pins the package-level options run sets from
// flags, and that a failing check leaves the options after it untouched.
func TestRunAppliesGlobalFlags(t *testing.T) {
	restoreRunGlobals(t)
	_, _, lookupErr := runRoot(t, noIface...)
	if lookupErr == nil {
		t.Fatal("capturing on a missing interface succeeded")
	}
	reset := func() {
		capture.LegacyTimestamp, capture.DisableCPUAffinity, capture.BusyPoll, capture.SplitCoreRX = false, false, false, -1
		capture.NoWakeup, capture.LatencySamplePeriod = false, -1
		program.RingbufSize, program.SnaplenOverride, program.ObserverPrefetch = 1, -1, false
	}
	type globals struct {
		legacy, noAffinity, busy, noWakeup, prefetch bool
		rxCores, snaplen                             int
		period                                       int64
		ringbuf                                      uint32
	}
	read := func() globals {
		return globals{capture.LegacyTimestamp, capture.DisableCPUAffinity, capture.BusyPoll, capture.NoWakeup, program.ObserverPrefetch,
			capture.SplitCoreRX, program.SnaplenOverride, capture.LatencySamplePeriod, program.RingbufSize}
	}
	for _, tc := range []struct {
		name    string
		args    []string
		wantErr string
		want    globals
	}{
		{"defaults", nil, lookupErr.Error(),
			globals{rxCores: 0, snaplen: -1, period: -1, ringbuf: 64 << 20}},
		{"all set", []string{"--legacy-timestamp", "--no-cpu-affinity", "--fast-reader", "--busy-poll", "--rx-cores", "2",
			"--ringbuf-size", "8", "--no-wakeup", "--snaplen", "128", "--observer-prefetch", "--latency-sample-period", "7"},
			lookupErr.Error(),
			globals{legacy: true, noAffinity: true, busy: true, noWakeup: true, prefetch: true, rxCores: 2, snaplen: 128, period: 7, ringbuf: 8 << 20}},
		{"stops at busy-poll", []string{"--legacy-timestamp", "--no-cpu-affinity", "--busy-poll", "--rx-cores", "2", "--ringbuf-size", "8"},
			"--busy-poll requires --fast-reader (it spins the in-tree fast reader)",
			globals{legacy: true, noAffinity: true, busy: true, rxCores: -1, snaplen: -1, period: -1, ringbuf: 1}},
		{"stops at rx-cores", []string{"--rx-cores", "2", "--ringbuf-size", "8"},
			"--rx-cores requires --fast-reader (split-core mode only applies to the in-tree fast reader)",
			globals{rxCores: 2, snaplen: -1, period: -1, ringbuf: 1}},
		{"stops at no-wakeup", []string{"--ringbuf-size", "8", "--no-wakeup", "--snaplen", "128"},
			"--no-wakeup requires --fast-reader",
			globals{rxCores: 0, snaplen: -1, period: -1, ringbuf: 8 << 20}},
		{"stops at the output checks", []string{"--fast-reader", "--no-wakeup", "--max-bytes=-1", "--snaplen", "128", "--observer-prefetch", "--latency-sample-period", "7"},
			"--max-bytes must be >= 0",
			globals{noWakeup: true, rxCores: 0, snaplen: -1, period: -1, ringbuf: 64 << 20}},
		{"stops at the mode check", []string{"--snaplen", "128", "--observer-prefetch", "--latency-sample-period", "7", "--mode", "bogus"},
			`invalid mode "bogus": must be entry, exit, or xdp (tc-entry / tc-exit are deprecated aliases)`,
			globals{prefetch: true, rxCores: 0, snaplen: 128, period: 7, ringbuf: 64 << 20}},
		{"rejects negative snaplen", []string{"--snaplen", "-1"},
			"--snaplen must be between 0 and 65535 (got -1)",
			globals{rxCores: 0, snaplen: -1, period: -1, ringbuf: 64 << 20}},
		{"rejects oversized snaplen", []string{"--snaplen", "65536"},
			"--snaplen must be between 0 and 65535 (got 65536)",
			globals{rxCores: 0, snaplen: -1, period: -1, ringbuf: 64 << 20}},
		{"accepts max u16 snaplen", []string{"--snaplen", "65535"},
			lookupErr.Error(),
			globals{rxCores: 0, snaplen: 65535, period: -1, ringbuf: 64 << 20}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reset()
			_, _, err := runRoot(t, append(append([]string{}, noIface...), tc.args...)...)
			if err == nil || err.Error() != tc.wantErr {
				t.Fatalf("run %v:\n got %v\nwant %s", tc.args, err, tc.wantErr)
			}
			if got := read(); got != tc.want {
				t.Fatalf("run %v: globals\n got %+v\nwant %+v", tc.args, got, tc.want)
			}
		})
	}
}

// TestRunDumpAsmModeAndHook pins how --mode and --dump-hook reach
// --dump-asm: the capture point, the hook a deprecated tc-* alias
// implies, and the alias warning ahead of the dump's own stderr.
func TestRunDumpAsmModeAndHook(t *testing.T) {
	restoreRunGlobals(t)
	const expr = "eth/ipv4/(tcp|tcp)"
	deprecated := func(old, mode string) string {
		return "warning: --mode " + old + " is deprecated; the hook is auto-detected from the target program, use --mode " + mode + "\n"
	}
	for _, tc := range []struct {
		name     string
		args     []string
		mode     string
		hook     hook.Kind
		warnings string
	}{
		{"default", nil, "entry", hook.KindXDP, ""},
		{"exit", []string{"--mode", "exit"}, "exit", hook.KindXDP, ""},
		{"xdp mode still dumps", []string{"--mode", "xdp"}, "xdp", hook.KindXDP, ""},
		{"dump-hook", []string{"--dump-hook", "tc"}, "entry", hook.KindTC, ""},
		{"tc-entry implies the tc hook", []string{"--mode", "tc-entry"}, "entry", hook.KindTC, deprecated("tc-entry", "entry")},
		{"tc-exit implies the tc hook", []string{"--mode", "tc-exit"}, "exit", hook.KindTC, deprecated("tc-exit", "exit")},
		{"dump-hook wins over the alias", []string{"--mode", "tc-exit", "--dump-hook", "xdp"}, "exit", hook.KindXDP, deprecated("tc-exit", "exit")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var wantOut, wantErr bytes.Buffer
			if err := program.DumpAsm(&wantOut, &wantErr, program.DumpScopeFull, expr, true, tc.mode, tc.hook); err != nil {
				t.Fatal(err)
			}
			stdout, stderr, err := runRoot(t, append(tc.args, "--dump-asm", "full", expr)...)
			if err != nil {
				t.Fatalf("run %v: %v", tc.args, err)
			}
			if stdout != wantOut.String() {
				t.Errorf("run %v: stdout is not the %s/%s dump", tc.args, tc.mode, tc.hook)
			}
			if want := tc.warnings + wantErr.String(); stderr != want {
				t.Errorf("run %v: stderr = %q, want %q", tc.args, stderr, want)
			}
		})
	}
}

// TestRunDSLHelp pins that --dsl-help answers before any other flag is
// looked at, with the positional argument naming a protocol.
func TestRunDSLHelp(t *testing.T) {
	var general, ipv4 bytes.Buffer
	if err := printDSLHelp(&general); err != nil {
		t.Fatal(err)
	}
	if err := printProtoHelp(&ipv4, "ipv4"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--dsl-help", "--busy-poll", "--mode", "bogus"}, general.String()},
		{[]string{"--dsl-help", "ipv4", "tcp"}, ipv4.String()},
	} {
		stdout, stderr, err := runRoot(t, tc.args...)
		if err != nil || stdout != tc.want || stderr != "" {
			t.Errorf("run %v: err=%v stderr=%q, stdout matches=%v", tc.args, err, stderr, stdout == tc.want)
		}
	}
	if _, _, err := runRoot(t, "--dsl-help", "no-such-proto"); err == nil {
		t.Error("--dsl-help no-such-proto: no error")
	}
}

// TestRunCPUProfile pins the --cpuprofile lifecycle around a run that
// fails later: the profile file is created, and the profile is stopped
// when run returns, so the next run can start one again.
func TestRunCPUProfile(t *testing.T) {
	restoreRunGlobals(t)
	dir := t.TempDir()
	_, _, err := runRoot(t, "--cpuprofile", filepath.Join(dir, "missing", "cpu.prof"), "--mode", "bogus")
	if err == nil || !strings.HasPrefix(err.Error(), "cpuprofile: open ") {
		t.Fatalf("unwritable --cpuprofile: %v", err)
	}
	for _, name := range []string{"first.prof", "second.prof"} {
		path := filepath.Join(dir, name)
		_, _, err := runRoot(t, "--cpuprofile", path, "--mode", "bogus")
		if err != nil && strings.HasPrefix(err.Error(), "cpuprofile start: ") && name == "first.prof" {
			t.Skipf("the test binary is already profiling: %v", err)
		}
		if err == nil || !strings.HasPrefix(err.Error(), "invalid mode") {
			t.Fatalf("--cpuprofile %s: got %v, want the mode check to fail with the profile running", name, err)
		}
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("--cpuprofile %s: %v", name, err)
		}
	}
}
