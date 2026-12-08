//go:build linux && amd64

package syscallhook

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// These tests pin what the wait loop and the entry stop do on the paths that
// need no BPF privilege: the kernel refuses every load of the targets, and
// the tests check what the supervisor logged, reported and returned.

func noProbe() error { return nil }

// runPath runs argv with fixed probes and returns the exit status, the log
// and the error.
func runPath(t *testing.T, opts Options, argv ...string) (int, string, error) {
	t.Helper()
	var log bytes.Buffer
	opts.Log = &log
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	code, err := run(ctx, argv, opts, noProbe, noProbe)
	return code, log.String(), err
}

// The target's exit status, or 128 plus its signal, is the result; a signal
// reaches the target, an exec of the target is followed, and a group stop
// ends with SIGCONT.
func TestRunTargetOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name, script string
		code         int
	}{
		{"exit", `exit 37`, 37},
		{"signal delivered", `trap 'exit 42' USR1; kill -USR1 $$; exit 1`, 42},
		{"killed", `kill -TERM $$`, 128 + int(unix.SIGTERM)},
		{"exec", `exec /bin/sh -c 'exit 11'`, 11},
		{"child", `(exit 3) & wait $!; exit $(($? + 20))`, 23},
		{"group stop", `(while :; do sleep 0.05; kill -CONT $$; done) & kill -STOP $$; kill $!; exit 9`, 9},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stops := 0
			code, log, err := runPath(t, Options{Rules: []Rule{testRule()}, EverySyscall: true, stops: &stops}, "/bin/sh", "-c", tc.script)
			if err != nil || code != tc.code || log != "" || stops == 0 {
				t.Fatalf("code=%d err=%v stops=%d log=%q, want code %d and no log", code, err, stops, log, tc.code)
			}
		})
	}
}

const entryPathsEnv = "SYSCALLHOOK_ENTRY_PATHS"

// entryPathsChild issues the bpf(2) calls of TestEntryPaths and prints the
// errno of each.
func entryPathsChild() {
	bpf := func(step string, command uintptr, attr []byte, size int) {
		_, _, errno := unix.Syscall(unix.SYS_BPF, command, uintptr(unsafe.Pointer(&attr[0])), uintptr(size))
		runtime.KeepAlive(attr)
		fmt.Printf("%s errno=%d\n", step, int(errno))
	}
	short := func(name string) []byte {
		attr := make([]byte, 64)
		put32(attr, 0, uint32(ebpf.XDP))
		copy(attr[48:64], name)
		return attr
	}
	named := func(name string) []byte {
		attr := validAttr()
		clear(attr[48:64])
		copy(attr[48:64], name)
		return attr
	}
	blob := make([]byte, 8)
	btfAttr := func(addr uint64) []byte {
		attr := make([]byte, 32)
		put64(attr, 0, addr)
		put32(attr, 16, uint32(len(blob)))
		return attr
	}
	bpf("other command", unix.BPF_MAP_CREATE, make([]byte, 32), 32)
	bpf("short btf", unix.BPF_BTF_LOAD, make([]byte, 8), 8)
	bpf("unreadable btf", unix.BPF_BTF_LOAD, btfAttr(1), 32)
	bpf("btf", unix.BPF_BTF_LOAD, btfAttr(uint64(uintptr(unsafe.Pointer(&blob[0])))), 32)
	runtime.KeepAlive(blob)
	bpf("long attr", unix.BPF_PROG_LOAD, make([]byte, maxAttr+8), maxAttr+8)
	bpf("matched short", unix.BPF_PROG_LOAD, short("p"), 64)
	bpf("listed", unix.BPF_PROG_LOAD, named("q"), 168)
	bpf("listed short", unix.BPF_PROG_LOAD, short("q"), 64)
	bpf("matched", unix.BPF_PROG_LOAD, named("p"), 168)
}

// entryPathsWant is what the supervisor logs and reports (OnRefuse, as a
// line "refused ...") for the calls of entryPathsChild, in order. A line
// ending in "…" is the start of one whose end the kernel words.
func entryPathsWant(failClosed bool) []string {
	shortAttr := "BPF_PROG_LOAD attr is 64 bytes; need at least 108 for BTF metadata"
	outcome := "original_refused"
	if failClosed {
		outcome = "load_refused"
	}
	return []string{
		"inject-run: bpf command 18: injection skipped: short BTF_LOAD attr",
		"inject-run: bpf command 18: injection skipped: read tracee memory: …",
		"inject-run: bpf command 5: injection skipped: attr exceeds 4096 bytes",
		"inject-run: bpf command 5: injection skipped: " + shortAttr,
		"refused program=p func= cause=transform outcome=" + outcome + " reason=" + shortAttr,
		`inject-run: program "q": stack depth unavailable: …`,
		`inject-run: program "q": lookup discovery failed: …`,
		`inject-run: program "q": lookup discovery skipped: ` + shortAttr,
		`inject-run: program "p": stack depth unavailable: …`,
		`inject-run: program "p": lookup discovery failed: …`,
		`inject-run: program "p": untrusted hook form global (probe_arg_untrusted_supported)`,
		`inject-run: program "p": injection skipped: stack depth unavailable: …`,
		"refused program=p func= cause=stack outcome=" + outcome + " reason=stack depth unavailable: …",
	}
}

// entryPathsError compares the lines of got with want.
func entryPathsError(got string, want []string) error {
	lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
	lines = withoutKernelBTFLine(lines)
	if len(lines) != len(want) {
		return fmt.Errorf("%d lines, want %d", len(lines), len(want))
	}
	for i, line := range lines {
		start, open := strings.CutSuffix(want[i], "…")
		if open && !strings.HasPrefix(line, start) || !open && line != start {
			return fmt.Errorf("line %d is %q, want %q", i, line, want[i])
		}
	}
	return nil
}

// withoutKernelBTFLine drops the line a host without kernel BTF adds.
func withoutKernelBTFLine(lines []string) []string {
	var kept []string
	for _, line := range lines {
		if !strings.HasPrefix(line, "inject-run: kernel BTF unavailable") {
			kept = append(kept, line)
		}
	}
	return kept
}

// entryPathsErrnos checks the errno the target saw for each call: EPERM
// where the supervisor refused the load, the kernel's own otherwise.
func entryPathsErrnos(out string, failClosed bool) error {
	refused := map[string]bool{"short btf": true, "unreadable btf": true, "long attr": true, "matched short": true, "matched": true}
	steps := 0
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		step, errno, ok := strings.Cut(line, " errno=")
		if !ok {
			continue
		}
		steps++
		if errno == "0" || failClosed && refused[step] && errno != fmt.Sprint(int(unix.EPERM)) {
			return fmt.Errorf("%s returned errno %s", step, errno)
		}
	}
	if steps != 9 {
		return fmt.Errorf("%d calls reported, want 9", steps)
	}
	return nil
}

// runEntryPaths runs entryPathsChild under the supervisor and returns the
// log, with the reports of OnRefuse in it, and the child's output.
func runEntryPaths(t *testing.T, failClosed, everySyscall bool) (log, out string) {
	t.Helper()
	t.Setenv(entryPathsEnv, "1")
	file, err := os.Create(filepath.Join(t.TempDir(), "child.out"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	var logs bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	code, err := run(ctx, []string{os.Args[0], "-test.run=^TestEntryPaths$"}, Options{
		Rules: []Rule{testRule()}, FailClosed: failClosed, EverySyscall: everySyscall, Stdout: file, Stderr: file, Log: &logs,
		OnDiscover: func(d Discovery) { fmt.Fprintf(&logs, "discovered %s\n", d.Program) },
		OnRefuse: func(r Refusal) {
			reason := r.Reason
			if strings.HasPrefix(reason, "stack depth unavailable: ") {
				reason = "stack depth unavailable: …"
			}
			fmt.Fprintf(&logs, "refused program=%s func=%s cause=%s outcome=%s reason=%s\n", r.Program, r.Func, r.Cause, r.Outcome, reason)
		},
	}, noProbe, noProbe)
	data, _ := os.ReadFile(file.Name())
	if err != nil || code != 0 {
		t.Fatalf("code=%d err=%v log=%s child=%s", code, err, &logs, data)
	}
	return logs.String(), string(data)
}

// The entry stop of a BTF or program load the supervisor cannot rewrite:
// what it logs and reports, in order, and what the target's call returns.
func TestEntryPaths(t *testing.T) {
	if os.Getenv(entryPathsEnv) == "1" {
		entryPathsChild()
		return
	}
	for _, failClosed := range []bool{false, true} {
		t.Run(fmt.Sprintf("fail-closed=%v", failClosed), func(t *testing.T) {
			log, out := runEntryPaths(t, failClosed, true)
			want := entryPathsWant(failClosed)
			if err := entryPathsError(log, want); err != nil {
				t.Fatalf("%v\n%s\n%s", err, log, out)
			}
			if err := entryPathsErrnos(out, failClosed); err != nil {
				t.Fatalf("%v\n%s\n%s", err, log, out)
			}
			if entryPathsError(log+"inject-run: extra\n", want) == nil || entryPathsError(strings.Replace(log, "cause=stack", "cause=retry", 1), want) == nil {
				t.Fatal("the oracle accepted a changed log")
			}
		})
	}
}

const filteredPathsEnv = "SYSCALLHOOK_FILTERED_PATHS"

var waitLogLine = regexp.MustCompile(`^inject-run: target exited with status 5; waiting for 1 child processes \(PIDs [0-9]+\); interrupt to kill them$`)

// filteredPaths runs targets on the path that stops only on bpf(), which an
// unprivileged supervisor reaches with no_new_privs set.
func filteredPaths(t *testing.T) {
	runtime.LockOSThread() // the thread keeps no_new_privs and ends with the helper
	if seccompMode(os.Getpid()) != "0" {
		fmt.Println("filter unavailable")
		return
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	const filtered = "inject-run: stopping only on bpf()\n"
	var left []int
	code, log, err := runPath(t, Options{Rules: []Rule{testRule()}, leftThreads: &left},
		"/bin/sh", "-c", `(exec /bin/sh -c 'exit 4') & wait $!; /bin/true; exit $(($? + 7))`)
	if err != nil || code != 7 || log != filtered || len(left) != 0 {
		t.Fatalf("followed child: code=%d err=%v left=%v log=%q", code, err, left, log)
	}
	// The wait line counts the children the supervisor follows when the target
	// exits, and it follows a child from the child's first stop on. The target
	// therefore exits only once the child has run (a FIFO open returns when
	// both ends are open), and the child outlives the supervisor's reaping of
	// the target ($$ is the target in the subshell too). The child's loop uses
	// builtins only, so it is the one child when the target exits.
	ready := filepath.Join(t.TempDir(), "ready")
	if err := unix.Mkfifo(ready, 0o600); err != nil {
		t.Fatal(err)
	}
	code, log, err = runPath(t, Options{Rules: []Rule{testRule()}}, "/bin/sh", "-c",
		`(: >"$0"; while kill -0 $$ 2>/dev/null; do :; done; exec sleep 0.3) & read line <"$0"; exit 5`, ready)
	if lines := strings.Split(log, "\n"); err != nil || code != 5 || len(lines) != 3 || lines[0]+"\n" != filtered || !waitLogLine.MatchString(lines[1]) {
		t.Fatalf("outliving child: code=%d err=%v log=%q", code, err, log)
	}
	for i := range 5 {
		code, log, err = runPath(t, Options{Rules: []Rule{testRule()}}, "/bin/sh", "-c", `(sleep 0.2) & exit 5`)
		if lines := strings.Split(log, "\n"); err != nil || code != 5 || len(lines) != 3 || lines[0]+"\n" != filtered || !waitLogLine.MatchString(lines[1]) {
			t.Fatalf("unsynchronized child (iter %d): code=%d err=%v log=%q", i, code, err, log)
		}
	}
	// The run is cancelled once the target has started its child and waits:
	// opening the write end of a FIFO returns when the target opens the read
	// end. Keep the write end open until run returns (and wait on the child as
	// well) so EOF on the FIFO cannot let the target exit before SIGKILL.
	gate := filepath.Join(t.TempDir(), "gate")
	if err := unix.Mkfifo(gate, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	defer close(done)
	go func() {
		f, err := os.OpenFile(gate, os.O_WRONLY, 0)
		cancel()
		if err == nil {
			<-done
			_ = f.Close()
		}
	}()
	var logs bytes.Buffer
	code, err = run(ctx, []string{"/bin/sh", "-c", `sleep 60 & read line <"$0"; wait`, gate}, Options{Rules: []Rule{testRule()}, Log: &logs}, noProbe, noProbe)
	// The log may go on to say that the child outlives the killed target.
	if !errors.Is(err, context.Canceled) || code != 128+int(unix.SIGKILL) || !strings.HasPrefix(logs.String(), filtered) {
		t.Fatalf("cancel: code=%d err=%v log=%q", code, err, &logs)
	}
	for _, failClosed := range []bool{false, true} {
		log, out := runEntryPaths(t, failClosed, false)
		rest, ok := strings.CutPrefix(log, filtered)
		if err := entryPathsError(rest, entryPathsWant(failClosed)); !ok || err != nil {
			t.Fatalf("fail-closed=%v: %v\n%s\n%s", failClosed, err, log, out)
		}
		if err := entryPathsErrnos(out, failClosed); err != nil {
			t.Fatalf("fail-closed=%v: %v\n%s\n%s", failClosed, err, log, out)
		}
	}
	fmt.Println("filtered paths passed")
}

// The same on the path that stops only on bpf(): followed child processes,
// one that outlives the target, a cancel that kills them, and the entry
// stops reached from the seccomp stop.
func TestFilteredPaths(t *testing.T) {
	if os.Getenv(filteredPathsEnv) == "1" {
		filteredPaths(t)
		return
	}
	if testEverySyscall {
		t.Skip("the package's tests run on the every-syscall path")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestFilteredPaths$", "-test.v")
	cmd.Env = append(os.Environ(), filteredPathsEnv+"=1")
	out, err := cmd.CombinedOutput()
	if bytes.Contains(out, []byte("filter unavailable")) {
		t.Skip("the test process already runs under a seccomp filter")
	}
	if err != nil || !bytes.Contains(out, []byte("filtered paths passed")) {
		t.Fatalf("helper failed: %v\n%s", err, out)
	}
}

func TestOnExitCountsPendingChildProcess(t *testing.T) {
	cmd := exec.Command("/bin/sleep", "10")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	self := os.Getpid()
	childPid := cmd.Process.Pid
	wantLine := fmt.Sprintf("inject-run: target exited with status 5; waiting for 1 child processes (PIDs %d); interrupt to kill them\n", childPid)

	for _, tc := range []struct {
		name     string
		filtered bool
		inProcs  bool
		pending  []int
		want     string
	}{
		{"pending-child-filtered", true, false, []int{childPid}, wantLine},
		{"pending-child-unfiltered", false, false, []int{childPid}, ""},
		{"pending-same-thread-group", true, false, []int{self}, ""},
		{"pending-and-tracked-dedup", true, true, []int{childPid}, wantLine},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			ps := newProcSet(func(int, int) (int, error) { return -1, nil })
			if tc.inProcs {
				if err := ps.add(childPid); err != nil {
					t.Fatal(err)
				}
			}
			pending := map[int]struct{}{}
			for _, tid := range tc.pending {
				pending[tid] = struct{}{}
			}
			tr := &tracing{
				pid:     self,
				procs:   ps,
				threads: map[int]*thread{self: {}},
				pending: pending,
				s: &supervisor{
					filtered: tc.filtered,
					options:  Options{Log: &logs},
				},
			}
			tr.onExit(self, unix.WaitStatus(5<<8))
			if tr.exitCode != 5 {
				t.Fatalf("exitCode = %d, want 5", tr.exitCode)
			}
			if got := logs.String(); got != tc.want {
				t.Fatalf("log = %q, want %q", got, tc.want)
			}
		})
	}
}
