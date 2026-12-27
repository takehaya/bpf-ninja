//go:build linux && amd64

package syscallhook

import (
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/takehaya/bpf-ninja/pkg/inject"
	"github.com/takehaya/bpf-ninja/pkg/injectcheck"
	"golang.org/x/sys/unix"
)

// Options configures the launcher. Nil streams inherit the supervisor's streams.
// Run owns wait/ptrace on its locked OS thread; do not run other child waiters on
// that thread. Only the launched process and its threads are instrumented.
type Options struct {
	Rules                 []Rule
	FailClosed            bool
	Stdin, Stdout, Stderr *os.File
	Log                   io.Writer
	FrameRounding         int
	// RegionValidator, if set, is the command of a region validator
	// (tools/regionval): a path and leading arguments, to which the capture
	// file is added. Each rewrite the load-time checker accepted is then
	// validated by it before it is loaded; a rewrite it does not validate is
	// treated as one the checker rejected.
	RegionValidator []string
	// preloadError is a test-only fault injection point. It is deliberately
	// unexported so callers cannot bypass verifier accounting.
	preloadError error
	// OnInject, if set, is called on the tracing thread for each load the
	// transformed program replaced, before the target sees the new fd. The
	// loading thread stays stopped until it returns, so the program is
	// loaded but the loader cannot run or install it yet
	// (TestIntegrationInjectHold). inject-run uses this to let captures
	// attach their observers first. Callbacks are serialized on this tracing
	// thread. Other target threads keep running until the supervisor handles
	// their next stop, then wait behind this callback. It must not wait on the target.
	OnInject func(Injection)
	// OnRefuse, if set, is called on the tracing thread for each load a rule
	// matched that ended without hooks (see Refusal), once the original program
	// was loaded in its place or, with FailClosed, the load was refused.
	OnRefuse func(Refusal)
	// OnDiscover, if set, is called on the tracing thread for every XDP, tc or
	// cgroup_skb program load whose attr carries BTF, whether or not a rule selects it,
	// before any transform. Rules may then be empty. It must not wait on the
	// target.
	OnDiscover func(Discovery)
	// EverySyscall stops the target at the entry and exit of every syscall.
	// Otherwise Run installs a seccomp filter in the target at its first
	// syscall, stops it only on program and BTF loads, and follows every child
	// process except one created with CLONE_UNTRACED. Run then returns when the
	// target and every followed process have exited, with the target's status;
	// cancelling ctx kills them all. Where the filter cannot
	// be installed, Run logs why and stops on every syscall. See
	// docs/en/inject-operations.md for what each mode changes for the target.
	EverySyscall bool
	// stops counts ptrace stops, for tests.
	stops *int
	// leftThreads records thread-map keys when wait reports ECHILD, for tests.
	leftThreads *[]int
	// pidfdOpen is a test-only fault injection point.
	pidfdOpen func(int, int) (int, error)
	// loadFault is a test-only fault injection point: a rewritten program
	// the kernel loaded is refused when it returns an error for the hooks.
	loadFault func([]inject.LookupHook) error
	// rereadFault is a test-only fault injection point: it is given the
	// instructions read again after region validation and the read's error,
	// and returns the ones load compares in their place.
	rereadFault func([]byte, error) ([]byte, error)
}

// Discovery lists the lookups of one program load (see
// inject.DiscoverLookupsRaw), all its map calls with lookups among them
// (inject.DiscoverMapCallsRaw), and the kinds of the maps it references, by
// kernel map name. Program is the kernel program name and Func the entry
// function. CallSites lists every other helper and kernel-function call, with
// labels for every site and the listing fingerprint
// (inject.DiscoverCallSitesRaw); kernel functions are named only when the
// running kernel's BTF loaded.
type Discovery struct {
	Program, Func string
	Type          ebpf.ProgramType
	Lookups       []inject.LookupSite
	Calls         []inject.LookupSite
	Maps          map[string]ebpf.MapType
	Stack         inject.StackReport
	CallSites     inject.CallDiscovery
}

// Injection describes one successful injected load. Program is the kernel
// program name and Func the entry function. ProgID is the loaded program's
// kernel ID, zero if the tracee could not query it. Hooks and Skipped are
// the transform's (see inject.LookupResult). Build is the listing
// fingerprint of the original program and Labels its site labels by pc, as
// a listing of the same load gives them (inject.CallDiscovery); both are
// empty when the listing failed.
type Injection struct {
	RuleProgram   string // Program of the rule selected at load entry
	HookForm      HookForm
	Program, Func string
	Type          ebpf.ProgramType
	ProgID        uint32
	Hooks         []inject.LookupHook
	Skipped       []inject.LookupSite
	Stack         inject.StackReport
	Build         string
	Labels        map[uint32]string
	Tag           string // the loaded program's kernel tag in hex, empty with ProgID zero
	// OutsidePremise names the denied callees the original program calls
	// (inject.PremiseCalls): the theorem is not claimed for this load.
	OutsidePremise []string
	// NotReviewed names the kernel functions the original program calls
	// that have no review record (inject.NotReviewed): the theorem is
	// claimed only for loads without them.
	NotReviewed []string
}

// Refusal is a matched load that ended without hooks; Reason is the message.
// Cause is what ended it: "sites" (the rule's sites refused the load),
// "stack" (the kernel cannot give the stack audit: errAuditUnavailable, or
// the tracee failed a request of the audit: errTracee),
// "analysis" (any other error of the stack analysis: see unanalysable),
// "verifier" (the verifier refused the trial load of the original program),
// "checker" (the load-time checker refused the rewrite), "retry" (the kernel
// refused the rewrite and the retry loaded none), "loader_log" (the rewrite
// passes with a log of its own, but not with the loader's log buffer: see
// failedLoad), "selector" (more than one rule matches the load) or
// "transform" (the load could not be rewritten). Outcome is what happened:
// "original_loaded", "original_refused" (the kernel refused the original
// program as well) or "load_refused" (the supervisor refused the load: with
// FailClosed, or for a map rule whose stack audit the kernel cannot give).
type Refusal struct {
	RuleProgram           string // empty for ambiguous selectors
	Program, Func, Reason string
	Cause, Outcome        string
}

// refusalCause is the Refusal.Cause of a matched load whose rewrite failed
// with err; stackErr is the stack audit's error and retried says whether the
// retry ran.
func refusalCause(err, stackErr error, retried bool) string {
	switch {
	case errors.As(err, &sitesRefusal{}):
		return "sites"
	case stackErr != nil && unanalysable(stackErr):
		return "analysis"
	case errors.Is(stackErr, errTrialVerifier):
		return "verifier"
	case stackErr != nil:
		return "stack"
	case errors.As(err, &checkerRejection{}) || errors.Is(err, inject.ErrCheckerNotApplicable):
		return "checker"
	case retried:
		return "retry"
	}
	return "transform"
}

// refusalOutcome is the Refusal.Outcome of a matched load that ended without
// hooks: refused says the supervisor refused it, ret is the kernel's return
// value for the original program otherwise.
func refusalOutcome(refused bool, ret int64) string {
	switch {
	case refused:
		return "load_refused"
	case ret < 0:
		return "original_refused"
	}
	return "original_loaded"
}

type rememberedBTF struct {
	blob []byte
	id   uint32
}
type thread struct {
	btf     []byte
	newborn bool
	// foreign marks a followed child process: it is only kept running.
	foreign bool
	// traceExit asks for the exit stop of the bpf call stopped at seccomp.
	traceExit bool
	// refusal is a matched load left to run unchanged at its entry stop; it
	// is reported at the exit stop, with the outcome the kernel gave.
	refusal *Refusal
}
type supervisor struct {
	probeUntrusted            func() error
	probeTailCallReachability func() error
	options                   Options
	btf                       map[uint32]rememberedBTF
	cacheBytes                int
	// filterPending waits for the first syscall-exit stop to install the filter.
	filterPending bool
	filtered      bool
	// kernel is the running kernel's BTF for rules with calls; nil without.
	kernel *btf.Spec
	// extra counts the extra verifications of the current load (see
	// trialBudget) before the retry.
	extra int
}

var errTrialVerifier = errors.New("trial load was rejected by the verifier")

// errAuditUnavailable marks a stack audit the kernel cannot give: the program
// is offloaded, the trial load failed with no verdict on the program, or the
// kernel did not return the loaded program's functions.
var errAuditUnavailable = errors.New("stack audit unavailable")

var errIndirectJump = errors.New("indirect jump")

// errTracee marks a failure on the traced process's side, in whatever step:
// its memory could not be allocated, read or written, or a query on one of
// its descriptors failed. A query the kernel answers with nothing usable is
// not one (see loadedFunctions). As for a trial that fails other than by the
// kernel's refusal in the retry, the original then loads under every rule,
// and only FailClosed refuses it (see refuseOriginal).
var errTracee = errors.New("tracee")

// traceeError marks err as a failure on the traced process's side
// (errTracee); nil stays nil.
func traceeError(err error) error {
	if err == nil || errors.Is(err, errTracee) {
		return err
	}
	return fmt.Errorf("%w: %w", errTracee, err)
}

// errAnalysisPanic marks a panic in the analysis of one load (see guard).
var errAnalysisPanic = errors.New("analysis of the load panicked")

// guard runs f, a step of the analysis of one load that issues no ptrace
// call, and turns a panic in it into an error, so that the load ends on the
// ordinary fallback path (the original loads, or --fail-closed refuses)
// instead of ending the supervisor.
func guard(what string, f func() error) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("%s: %w: %v", what, errAnalysisPanic, p)
		}
	}()
	return f()
}

// The analyses the guarded steps run; a test replaces each with a panic to
// pin its guard.
var (
	parseStackDepths    = inject.ParseStackDepths
	frameFloorsRaw      = inject.FrameFloorsRaw
	discoverMapCallsRaw = inject.DiscoverMapCallsRaw
	transformLookupRaw  = inject.TransformLookupRawGuarded
)

// errJumpLimit marks a rewritten load the verifier refused for too long a
// sequence of pending jumps.
var errJumpLimit = errors.New("verifier jump sequence limit")

func (s *supervisor) log(format string, args ...any) {
	_, _ = fmt.Fprintf(s.options.Log, "inject-run: "+format+"\n", args...)
}

// loadKernel sets s.kernel once, when there are rules or loads are listed:
// a listing, and the site labels and fingerprint of an injected load, name
// kfunc calls with it. Without kernel BTF the transform cannot name a kfunc
// call and skips every call site of a program that makes one; programs
// without kfunc calls are unaffected.
func (s *supervisor) loadKernel(load func() (*btf.Spec, error)) {
	if s.options.OnDiscover == nil && len(s.options.Rules) == 0 {
		return
	}
	spec, err := load()
	if err != nil {
		s.log("kernel BTF unavailable: kernel-function calls are not hooked: %v", err)
		return
	}
	s.kernel = spec
}

// moduleBTFs returns the module BTF, split on s.kernel, of each distinct
// nonzero offset of a kfunc call in insns, keyed by that offset: as in the
// verifier, the u32 at fdArray + 4*offset is a module BTF fd of the tracee.
// read reads tracee memory, info returns the fd's 32-byte bpf_btf_info and
// load opens a kernel BTF by id and gives its module's name, which homes
// keeps by the same offset. An offset that fails is left out and logged,
// so its calls stay unnamed and the load goes on. A BTF whose name load
// cannot read is kept with an empty home and logged: its calls are hooked
// and reported as not reviewed.
func (s *supervisor) moduleBTFs(insns asm.Instructions, fdArray uint64, read func(addr, size uint64) ([]byte, error),
	info func(fd uint32) ([]byte, error), load func(id btf.ID, base *btf.Spec) (*btf.Spec, string, error)) (modules map[int16]*btf.Spec, homes map[int16]string) {
	failed := map[int16]bool{}
	for i := range insns {
		off := insns[i].Offset
		if !insns[i].IsKfuncCall() || off == 0 || modules[off] != nil || failed[off] {
			continue
		}
		spec, home, err := func() (*btf.Spec, string, error) {
			if off < 0 || fdArray == 0 {
				return nil, "", fmt.Errorf("no fd_array entry")
			}
			fd, err := read(fdArray+4*uint64(off), 4)
			if err != nil {
				return nil, "", err
			}
			bi, err := info(u32(fd, 0))
			if err != nil {
				return nil, "", err
			}
			if u32(bi, 28) != 1 {
				return nil, "", fmt.Errorf("fd %d is not a kernel BTF", u32(fd, 0))
			}
			return load(btf.ID(u32(bi, 12)), s.kernel)
		}()
		if err != nil && spec == nil {
			failed[off] = true
			s.log("module BTF at fd_array offset %d unavailable: its kernel-function calls are not hooked: %v", off, err)
			continue
		}
		if err != nil {
			s.log("module BTF at fd_array offset %d has no name: its kernel-function calls are reported as not reviewed: %v", off, err)
		}
		if modules == nil {
			modules, homes = map[int16]*btf.Spec{}, map[int16]string{}
		}
		modules[off], homes[off] = spec, home
	}
	return modules, homes
}

// loadModuleBTF opens the kernel BTF id, split on base, and gives the name
// the kernel gives it: the module's. When only the name cannot be read it
// returns the BTF with an empty name and the error.
func loadModuleBTF(id btf.ID, base *btf.Spec) (*btf.Spec, string, error) {
	h, err := btf.NewHandleFromID(id)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = h.Close() }()
	spec, err := h.Spec(base)
	if err != nil {
		return nil, "", err
	}
	info, err := h.Info()
	if err != nil {
		return spec, "", fmt.Errorf("kernel BTF %d name: %w", id, err)
	}
	return spec, info.Name, nil
}

// loaderLog says whether the loader asked for a verifier log (log_level 1
// or 2) in attr. A real load then fails with ENOSPC when the log does not fit
// its buffer, whatever the verifier decided.
func loaderLog(attr []byte) bool {
	return len(attr) >= 28 && u32(attr, 24)&3 != 0
}

// loadStep is what happens next to a matched load whose rewrite did not load.
type loadStep int

const (
	stepOriginal loadStep = iota // the original program loads
	stepRefuse                   // the load is refused with EPERM
	stepRetry                    // the retry looks for a rewrite with fewer sites (retryLoad)
	stepLogTrial                 // the rewrite is tried once with a log of the supervisor's own
)

// loadFailure is a matched load whose rewrite did not load: err is why,
// stackErr the stack audit's error, loaderLog says that the loader asked for
// a verifier log (loaderLog) and retried that the retry ran. logTried says
// that the rewrite was tried with a log of the supervisor's own
// (stepLogTrial) and logPassed that this trial passed.
type loadFailure struct {
	err, stackErr                           error
	loaderLog, retried, logTried, logPassed bool
}

// failedLoad decides what happens to the load f describes: the retry, once,
// for a rewrite the kernel refused, else the original or, by refuseOriginal,
// a refusal. cause is the Refusal.Cause (refusalCause) of a load that ends
// without hooks. The kernel returns ENOSPC whenever the loader's log does
// not fit its buffer, also in place of the verifier's own refusal, so a
// rewrite refused with ENOSPC on the loader's log is first tried with a log
// of the supervisor's own: the retry runs on that trial's refusal, and when
// the trial passes the loader's log buffer is the problem (cause
// "loader_log"), for which no site is dropped.
func failedLoad(f loadFailure, failClosed bool, rule Rule) (step loadStep, cause string) {
	if f.stackErr == nil && !f.retried && !f.logPassed && errors.As(f.err, &refusedLoad{}) {
		if f.loaderLog && !f.logTried && errors.Is(f.err, unix.ENOSPC) {
			return stepLogTrial, ""
		}
		return stepRetry, ""
	}
	cause = refusalCause(f.err, f.stackErr, f.retried)
	if f.logPassed {
		cause = "loader_log"
	}
	if refuseOriginal(failClosed, rule, f.stackErr) {
		return stepRefuse, cause
	}
	return stepOriginal, cause
}

// refuseOriginal says whether a matched load whose rewrite did not load is
// refused instead of loading the original: always with failClosed, and when
// the kernel cannot give the stack audit (errAuditUnavailable) for a rule
// that names its one site with map, which must be hooked. A rule with calls,
// entry or tail_calls and no auto loads the original like an auto rule. A
// program the verifier refuses, or one the analysis cannot take
// (unanalysable), loads as the original under every rule.
func refuseOriginal(failClosed bool, rule Rule, stackErr error) bool {
	return failClosed || errors.Is(stackErr, errAuditUnavailable) && !rule.Auto && rule.Map != ""
}

// unanalysable says whether the stack audit failed in the analysis of the
// program rather than in the kernel: every error of preloadDepths but an
// audit the kernel cannot give (errAuditUnavailable), a trial the
// verifier refused (errTrialVerifier) and a failure of the tracee
// (errTracee). Among them are the analysis's own
// refusals (inject.ErrRefused and the plain errors of the stack-depth and
// frame-floor steps), a panic in it (errAnalysisPanic) and a trial load it
// cannot run (errIndirectJump). No rewrite of such a program is possible.
func unanalysable(stackErr error) bool {
	return stackErr != nil && !errors.Is(stackErr, errAuditUnavailable) && !errors.Is(stackErr, errTrialVerifier) && !errors.Is(stackErr, errTracee)
}

func retryOriginalOrRefuse(failClosed bool, retry func() (int64, error)) (int64, error) {
	if failClosed {
		return -int64(unix.EPERM), nil
	}
	return retry()
}

// Run starts argv under PTRACE_SEIZE (see seize) and returns the child's exit status (or
// 128+signal). A supervisor error terminates the tracee: resuming with uncertain
// registers is unsafe even in fail-open mode. No network attachments are made.
func Run(ctx context.Context, argv []string, opts Options) (int, error) {
	return run(ctx, argv, opts, probeGlobalUntrusted, probeTailCallReachability)
}

func run(ctx context.Context, argv []string, opts Options, probeUntrusted, probeTailCallReachability func() error) (int, error) {
	if len(argv) == 0 {
		return 0, fmt.Errorf("target command is required after --")
	}
	if err := applyDefaults(&opts); err != nil {
		return 0, err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = opts.Stdin, opts.Stdout, opts.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Ptrace: true}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	pid := cmd.Process.Pid
	defer func() { _ = cmd.Process.Release() }()
	// procs holds a pidfd for the target and for each followed child process,
	// which a cancel or a supervisor error kills. Unlike a pid, a pidfd never
	// reaches another process that reuses the number after a reap.
	procs := newProcSet(opts.pidfdOpen)
	defer procs.closeAll()
	if err := procs.add(pid); err != nil {
		_ = unix.Kill(pid, unix.SIGKILL)
		_, _ = cmd.Process.Wait()
		return 0, fmt.Errorf("pidfd_open (Linux >=5.3 required): %w", err)
	}
	defer killOnCancel(ctx, procs)()
	tr := tracing{ctx: ctx, pid: pid, procs: procs, threads: map[int]*thread{pid: {}}, pending: map[int]struct{}{}}
	finished := false
	defer func() {
		if !finished {
			tr.killTracees()
		}
	}()
	status, err := waitThread(pid)
	if err != nil {
		return 0, err
	}
	if !status.Stopped() {
		delete(tr.threads, pid)
		procs.drop(pid)
		return 0, fmt.Errorf("target did not stop at exec: %#x", uint32(status))
	}
	flags := unix.PTRACE_O_TRACESYSGOOD | unix.PTRACE_O_TRACECLONE | unix.PTRACE_O_TRACEEXEC | unix.PTRACE_O_EXITKILL
	if err := seize(pid, flags); err != nil {
		return 0, err
	}
	if err := unix.PtraceSyscall(pid, 0); err != nil {
		return 0, err
	}
	s := supervisor{probeUntrusted: sync.OnceValue(probeUntrusted), probeTailCallReachability: sync.OnceValue(probeTailCallReachability),
		options: opts, btf: make(map[uint32]rememberedBTF), filterPending: !opts.EverySyscall && !testEverySyscall}
	s.loadKernel(btf.LoadKernelSpec)
	tr.s = &s
	if err := tr.loop(); err != nil {
		return 0, err
	}
	finished = true
	if ctx.Err() != nil {
		return tr.exitCode, ctx.Err()
	}
	return tr.exitCode, nil
}

func tracedProcesses(tracer int) []int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	want := fmt.Appendf(nil, "TracerPid:\t%d\n", tracer)
	var pids []int
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
		if err == nil && bytes.Contains(status, want) {
			pids = append(pids, pid)
		}
	}
	return pids
}

func ptrace(request, pid int, data uintptr) error {
	if _, _, errno := unix.Syscall6(unix.SYS_PTRACE, uintptr(request), uintptr(pid), 0, data, 0, 0); errno != 0 {
		return errno
	}
	return nil
}

// seize moves the PTRACE_TRACEME attach of the target, stopped after its exec,
// to PTRACE_SEIZE, which group stops need. The target runs none of its code in
// between: it leaves the exec stop for a SIGSTOP group stop and is seized there.
// SIGCONT then ends the group stop, and seize returns at its signal-delivery
// stop, for the caller to resume without the signal. A SIGCONT blocked across
// exec is unblocked until that stop, so the target never sees the signal.
// Another signal reported before it is held back and sent again afterwards.
func seize(pid, flags int) error {
	if err := ptrace(unix.PTRACE_DETACH, pid, uintptr(unix.SIGSTOP)); err != nil {
		return err
	}
	status, err := waitGroupStop(pid)
	if err != nil {
		return err
	}
	if !status.Stopped() {
		return fmt.Errorf("target did not stop for PTRACE_SEIZE: %#x", uint32(status))
	}
	if err := ptrace(unix.PTRACE_SEIZE, pid, uintptr(flags)); err != nil {
		return err
	}
	if err := unix.Kill(pid, unix.SIGCONT); err != nil {
		return err
	}
	return (&seizing{pid: pid}).resumeToCont()
}

// waitGroupStop waits for the target, which seize has detached with a
// SIGSTOP, to change state as an untraced child: the group stop it is seized
// in.
func waitGroupStop(pid int) (unix.WaitStatus, error) {
	var status unix.WaitStatus
	for {
		_, err := unix.Wait4(pid, &status, unix.WUNTRACED|unix.WCONTINUED, nil)
		if err == unix.EINTR {
			continue
		}
		return status, err
	}
}

// seizing is what seize keeps while the seized target goes from its group
// stop to the signal-delivery stop of the SIGCONT: the signal mask to put
// back at that stop, if SIGCONT was unblocked in it, and the signals
// reported before it, to send again.
type seizing struct {
	pid    int
	mask   uint64
	masked bool
	held   []unix.Signal
}

// resumeToCont resumes the target stop by stop until the signal-delivery
// stop of the SIGCONT, where it leaves it.
func (sz *seizing) resumeToCont() error {
	for {
		status, err := waitThread(sz.pid)
		if err != nil {
			return err
		}
		switch {
		case status.Stopped() && status.StopSignal() == unix.SIGCONT && uint32(status)>>16 == 0:
			return sz.restore()
		case status.Stopped() && uint32(status)>>16 == unix.PTRACE_EVENT_STOP:
			if err := sz.unblock(); err != nil {
				return err
			}
		case status.Stopped() && uint32(status)>>16 == 0 && status.StopSignal() != unix.SIGTRAP|0x80:
			sz.held = append(sz.held, status.StopSignal())
		default:
			return fmt.Errorf("unexpected stop while seizing the target: %#x", uint32(status))
		}
		if err := unix.PtraceSyscall(sz.pid, 0); err != nil {
			return err
		}
	}
}

// unblock removes SIGCONT from the target's signal mask, once, and keeps the
// mask the target had.
func (sz *seizing) unblock() error {
	if sz.masked {
		return nil
	}
	if err := signalMask(sz.pid, unix.PTRACE_GETSIGMASK, &sz.mask); err != nil {
		return err
	}
	unblocked := sz.mask &^ (1 << (unix.SIGCONT - 1))
	if err := signalMask(sz.pid, unix.PTRACE_SETSIGMASK, &unblocked); err != nil {
		return err
	}
	sz.masked = true
	return nil
}

// restore puts back the signal mask unblock changed and sends the held
// signals to the target again.
func (sz *seizing) restore() error {
	if sz.masked {
		if err := signalMask(sz.pid, unix.PTRACE_SETSIGMASK, &sz.mask); err != nil {
			return err
		}
	}
	for _, sig := range sz.held {
		if err := unix.Tgkill(sz.pid, sz.pid, sig); err != nil {
			return err
		}
	}
	return nil
}

// seccompMode returns the Seccomp field of the thread's status.
func seccompMode(tid int) string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", tid))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if mode, ok := strings.CutPrefix(line, "Seccomp:\t"); ok {
			return mode
		}
	}
	return ""
}

// The action data tells our stop apart from a target filter's own.
const seccompDataBPF = 0x4250

// bpfCommonAttrs is the bpf(2) command flag of Linux 7.3 that adds a common
// attr in the 4th and 5th arguments; __sys_bpf clears it before dispatching.
const bpfCommonAttrs = 1 << 16

// testEverySyscall lets the test suite run on the every-syscall path.
var testEverySyscall = false

// bpfStopFilter traces native bpf(2) BPF_PROG_LOAD and BPF_BTF_LOAD, the only
// commands entry and exit act on, with or without bpfCommonAttrs. The kernel
// reads the command as an int, so only the low 32 bits of args[0] count. Every
// other command runs without a stop: the map types, BTF and program info the
// supervisor needs come from its own calls in the stopped target. Compat and
// x32 calls stay allowed: inject-run passes them through without injection anyway.
var bpfStopFilter = []unix.SockFilter{
	{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 4},
	{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 6, K: unix.AUDIT_ARCH_X86_64},
	{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0},
	{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 4, K: unix.SYS_BPF},
	{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 16},
	{Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: ^uint32(bpfCommonAttrs)},
	{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 2, K: unix.BPF_PROG_LOAD},
	{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 1, K: unix.BPF_BTF_LOAD},
	{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
	{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_TRACE | seccompDataBPF},
}

// installFilter runs at the exit stop of the target's first syscall, which went
// through the every-syscall path, so no bpf(2) comes before the filter. Where
// the filter cannot be used, the target stays on that path and the log says
// why. It never sets no_new_privs: without CAP_SYS_ADMIN the kernel returns
// EACCES. SPEC_ALLOW keeps
// spec_store_bypass_disable=seccomp from slowing the target.
func (s *supervisor) installFilter(tid, threads int, arch uint32, regs unix.PtraceRegs) error {
	switch regs.Orig_rax {
	case unix.SYS_EXECVE, unix.SYS_EXECVEAT, unix.SYS_RT_SIGRETURN:
		return nil // these return somewhere other than a SYSCALL instruction
	}
	s.filterPending = false
	if reason := filterUnusable(seccompMode(tid), arch, threads); reason != "" {
		s.log("stopping on every syscall: %s", reason)
		return nil
	}
	r, err := beginRemote(tid, regs, false)
	if err != nil {
		return err
	}
	prog := make([]byte, 0, 8*len(bpfStopFilter))
	for _, f := range bpfStopFilter {
		prog = append(prog, unsafe.Slice((*byte)(unsafe.Pointer(&f)), 8)...)
	}
	progAddr, err := r.alloc(prog)
	if err == nil {
		fprog := make([]byte, 16)
		put32(fprog, 0, uint32(len(bpfStopFilter)))
		put64(fprog, 8, progAddr)
		var addr uint64
		if addr, err = r.alloc(fprog); err == nil {
			var ret int64
			ret, err = r.call(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_SPEC_ALLOW, addr)
			err = syscallError(ret, err)
		}
	}
	if r.broken != nil {
		return r.broken
	}
	if err != nil {
		s.log("stopping on every syscall: %s", seccompRefusal(err))
		return r.finish(int64(regs.Rax))
	}
	s.filtered = true
	flags := unix.PTRACE_O_TRACESYSGOOD | unix.PTRACE_O_TRACECLONE | unix.PTRACE_O_TRACEEXEC | unix.PTRACE_O_EXITKILL |
		unix.PTRACE_O_TRACESECCOMP | unix.PTRACE_O_TRACEFORK | unix.PTRACE_O_TRACEVFORK
	if err := unix.PtraceSetOptions(tid, flags); err != nil {
		return err
	}
	s.log("stopping only on bpf()")
	return r.finish(int64(regs.Rax))
}

// filterUnusable says why the target cannot take the filter at its first
// syscall, or returns "". mode is the Seccomp field of its status. An inherited
// filter may kill or trap the seccomp call that would add ours, so any filter
// already present means the every-syscall path.
func filterUnusable(mode string, arch uint32, threads int) string {
	switch {
	case mode == "":
		return "cannot read the target's seccomp mode from /proc"
	case mode != "0":
		return "the target already runs under a seccomp filter (Seccomp " + mode + ")"
	case arch != unix.AUDIT_ARCH_X86_64:
		return fmt.Sprintf("the target is not a native x86-64 process (arch %#x)", arch)
	case threads != 1:
		return fmt.Sprintf("the target has %d threads at its first syscall", threads)
	}
	return ""
}

// seccompRefusal explains an error of the seccomp call that installs the filter.
func seccompRefusal(err error) string {
	switch err {
	case unix.EACCES:
		return "seccomp(2) refused the filter: the target lacks CAP_SYS_ADMIN and no_new_privs is not set"
	case unix.ENOSYS, unix.EINVAL:
		return fmt.Sprintf("seccomp(2) failed: %v; the kernel may lack seccomp filter support", err)
	}
	return fmt.Sprintf("cannot install the seccomp filter: %v", err)
}

// seccompStop handles a PTRACE_EVENT_SECCOMP stop. ok is false if the thread
// died in the stop.
func (s *supervisor) seccompStop(tid int, t *thread) (regs unix.PtraceRegs, ok bool, err error) {
	data, err := unix.PtraceGetEventMsg(tid)
	if err == nil {
		err = unix.PtraceGetRegs(tid, &regs)
	}
	if err == unix.ESRCH {
		return regs, false, nil
	}
	if err != nil {
		return regs, false, err
	}
	switch {
	case data != seccompDataBPF:
		// A target filter's own SECCOMP_RET_TRACE: without PTRACE_O_TRACESECCOMP
		// the kernel would fail the call with ENOSYS, so keep that.
		regs.Orig_rax = ^uint64(0)
		regs.Rax = ^uint64(unix.ENOSYS) + 1
		err = unix.PtraceSetRegs(tid, &regs)
	case !t.foreign:
		err = s.entry(tid, t, regs)
	}
	if err == unix.ESRCH {
		return regs, false, nil
	}
	return regs, err == nil, err
}

func threadGroup(tid int) (int, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", tid))
	if err != nil {
		return 0, err
	}
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		var group int
		if _, err := fmt.Sscanf(string(line), "Tgid:\t%d", &group); err == nil {
			return group, nil
		}
	}
	return 0, fmt.Errorf("tgid is missing from /proc/%d/status", tid)
}

func (s *supervisor) entry(pid int, t *thread, regs unix.PtraceRegs) error {
	command := uint32(regs.Rdi) &^ bpfCommonAttrs
	if command != unix.BPF_BTF_LOAD && command != unix.BPF_PROG_LOAD {
		return nil
	}
	t.btf, t.refusal = nil, nil
	if regs.Rdx > maxAttr {
		return s.skipEntry(pid, regs, fmt.Errorf("attr exceeds %d bytes", maxAttr))
	}
	attr, err := readMemory(pid, regs.Rsi, regs.Rdx)
	if err != nil {
		return s.skipEntry(pid, regs, err)
	}
	if command == unix.BPF_BTF_LOAD {
		return s.btfLoadEntry(pid, t, regs, attr)
	}
	return s.progLoadEntry(pid, t, regs, attr)
}

// btfLoadEntry handles the entry stop of a BPF_BTF_LOAD with attr: the
// thread keeps the BTF the tracee loads, for exit to remember by its fd.
func (s *supervisor) btfLoadEntry(pid int, t *thread, regs unix.PtraceRegs, attr []byte) error {
	if len(attr) < 20 {
		return s.skipEntry(pid, regs, fmt.Errorf("short BTF_LOAD attr"))
	}
	var err error
	t.btf, err = readMemory(pid, u64(attr, 0), uint64(u32(attr, 16)))
	if err != nil {
		return s.skipEntry(pid, regs, err)
	}
	return nil
}

// loadNames returns the names a rule can select the load attr by: the
// kernel program name and, when the load's BTF fd is a remembered one, the
// entry function's.
func (s *supervisor) loadNames(pid int, attr []byte) (name, entryName string) {
	// The kernel name is available even on old, BTF-less loads. Full function
	// names additionally use the remembered BTF; live fd identity is checked below.
	if len(attr) >= 64 {
		name = cstring(attr[48:64])
	}
	// shortcut: full-name preselection needs the original remembered BTF fd;
	// resolve a live BTF ID here before supporting duped or inherited BTF fds.
	if len(attr) < 92 {
		return name, ""
	}
	remembered, ok := s.btf[u32(attr, 72)]
	if !ok {
		return name, ""
	}
	if spec, err := btf.LoadSpecFromReader(bytes.NewReader(remembered.blob)); err == nil {
		entryName, _ = readEntryName(pid, attr, spec)
	}
	return name, entryName
}

// loadAttrError is why the load attr cannot be listed or rewritten: an attr
// parseProgAttr refuses, or instructions that index maps by fd_array
// (fdArrayMapIndex).
func loadAttrError(pid int, attr []byte) error {
	err := parseProgAttr(attr)
	if err == nil && fdArray(attr) != 0 {
		var insns []byte
		if insns, err = readMemory(pid, u64(attr, 8), uint64(u32(attr, 4))*8); err == nil {
			err = fdArrayMapIndex(insns)
		}
	}
	return err
}

// progLoadEntry handles the entry stop of a BPF_PROG_LOAD with attr: a load
// a rule selects is rewritten (injectLoad), and one that is only listed
// (OnDiscover) loads unchanged.
func (s *supervisor) progLoadEntry(pid int, t *thread, regs unix.PtraceRegs, attr []byte) error {
	name, entryName := s.loadNames(pid, attr)
	rule, err := s.selectRule(name, entryName)
	if err != nil {
		return s.skipMatched(pid, t, regs, Refusal{Program: name, Func: entryName, Reason: err.Error(), Cause: "selector"})
	}
	discover := s.options.OnDiscover != nil && len(attr) >= 4 && inject.ContextType(ebpf.ProgramType(u32(attr, 0))) != ""
	if rule == nil && !discover {
		return nil
	}
	if err := loadAttrError(pid, attr); err != nil {
		if rule == nil {
			s.log("program %q: lookup discovery skipped: %v", name, err)
			return nil
		}
		return s.skipMatched(pid, t, regs, Refusal{RuleProgram: rule.Program, Program: name, Func: entryName, Reason: err.Error(), Cause: "transform"})
	}
	r, err := beginRemote(pid, regs, true)
	if err != nil {
		return err
	}
	stack, stackErr := s.stackAudit(r, attr, name)
	if discover {
		if err := s.discover(r, attr, name, stack); err != nil {
			s.log("program %q: lookup discovery failed: %v", name, err)
		}
		if r.broken != nil {
			return r.broken
		}
	}
	if rule == nil {
		return loadUnchanged(r, regs)
	}
	return s.injectLoad(&matchedLoad{r: r, regs: regs, attr: attr, name: name, entryName: entryName, rule: rule, stack: stack, stackErr: stackErr})
}

// loadUnchanged ends the entry stop of a load no rule selects: the call the
// tracee made, with the registers regs, runs as it is.
func loadUnchanged(r *remote, regs unix.PtraceRegs) error {
	// Load the original program unchanged.
	ret, err := r.call(unix.SYS_BPF, regs.Rdi, regs.Rsi, regs.Rdx, regs.R10, regs.R8)
	if err != nil {
		return err
	}
	return r.finish(ret)
}

// stackAudit is the stack audit of the load attr of program name
// (preloadDepths), which it logs. With an error the report says only that
// the audit is unavailable.
func (s *supervisor) stackAudit(r *remote, attr []byte, name string) (inject.StackReport, error) {
	rounding := s.options.FrameRounding
	stack, stackErr := s.preloadDepths(r, attr, rounding)
	if s.options.preloadError != nil {
		stackErr = s.options.preloadError
	}
	if stackErr != nil {
		stack = inject.StackReport{Source: "unavailable", FrameRounding: rounding, Error: stackErr.Error()}
		s.log("program %q: stack depth unavailable: %v", name, stackErr)
		return stack, stackErr
	}
	s.log("program %q: stack floor from the verifier: %s", name, stackFloors(stack))
	return stack, nil
}

// stackFloors lists the functions of stack for the log: each with its floor
// and depths, or as dead or skipped.
func stackFloors(stack inject.StackReport) string {
	parts := make([]string, 0, len(stack.Functions))
	for _, frame := range stack.Functions {
		switch {
		case frame.Dead:
			parts = append(parts, fmt.Sprintf("%s dead", frame.Name))
		case frame.SkipReason != "":
			parts = append(parts, fmt.Sprintf("%s skipped (%s)", frame.Name, frame.SkipReason))
		default:
			parts = append(parts, fmt.Sprintf("%s %d (verified %d, text %d)", frame.Name, frame.Floor, frame.VerifiedDepth, frame.TextDepth))
		}
	}
	return strings.Join(parts, ", ")
}

// matchedLoad is a program load the rule selects, at its entry stop. r, regs
// and attr are the stopped call, name the kernel program name and entryName
// the entry function's as loadNames gave it, stack and stackErr the stack
// audit. The rest is how the rewrite went so far: ret is the tracee's
// PROG_LOAD result, rewrite the last rewrite and entry the entry function
// name the transform read, err why no rewrite loaded (nil once one did),
// branches what the log adds for a rewrite with lookup misses first, and
// step and cause what failedLoad decided for a rewrite that did not load.
type matchedLoad struct {
	r               *remote
	regs            unix.PtraceRegs
	attr            []byte
	name, entryName string
	rule            *Rule
	form            HookForm
	stack           inject.StackReport
	stackErr        error

	ret      int64
	rewrite  *transformed
	entry    string
	err      error
	branches string
	step     loadStep
	cause    string
}

// injectLoad ends the entry stop of the matched load m: the rewrite loads in
// place of the original program and is reported (OnInject), or the original
// loads or the load is refused, and that is reported (OnRefuse).
func (s *supervisor) injectLoad(m *matchedLoad) error {
	m.form = chooseHookForm(m.rule.StaticUntrusted, s.probeUntrusted)
	if m.form.Reason == "probe_inconclusive" {
		s.log("global arg:untrusted probe inconclusive: %v", s.probeUntrusted())
	}
	s.log("program %q: untrusted hook form %s (%s)", m.name, m.form.Form, m.form.Reason)
	s.rewriteMatched(m)
	s.afterFailedRewrite(m)
	if m.r.broken != nil {
		return m.r.broken
	}
	var result *inject.LookupResultRaw
	summary := ""
	if m.rewrite != nil {
		result = m.rewrite.result
		summary = hookSummary(result)
	}
	var err error
	if m.err != nil {
		err = s.loadWithoutHooks(m, summary)
	} else {
		err = s.reportInjection(m, result, summary)
	}
	if err != nil {
		return err
	}
	return m.r.finish(m.ret)
}

// rewriteMatched rewrites the load m and loads the rewrite (transformLoad),
// a second time with lookup misses first when the verifier's jump limit
// refused the first. Without a stack audit nothing is rewritten.
func (s *supervisor) rewriteMatched(m *matchedLoad) {
	s.extra = 0
	if m.stackErr != nil {
		m.err = fmt.Errorf("stack depth unavailable: %w", m.stackErr)
		return
	}
	m.ret, m.rewrite, m.entry, m.err = s.transformLoad(m.r, m.attr, *m.rule, m.form, m.stack, false)
	if errors.Is(m.err, errJumpLimit) && m.r.broken == nil {
		s.log("program %q: %v; retrying with lookup misses first", m.name, m.err)
		m.branches = ", lookup branches miss-first"
		m.ret, m.rewrite, m.entry, m.err = s.transformLoad(m.r, m.attr, *m.rule, m.form, m.stack, true)
	}
}

// afterFailedRewrite decides what happens to the load m when its rewrite
// did not load (failedLoad), and runs what the decision asks for first: the
// trial with a log of the supervisor's own, then the retry with fewer sites.
func (s *supervisor) afterFailedRewrite(m *matchedLoad) {
	m.step, m.cause = stepOriginal, ""
	if m.err == nil || m.r.broken != nil {
		return
	}
	failure := loadFailure{err: m.err, stackErr: m.stackErr, loaderLog: loaderLog(m.attr)}
	if m.step, m.cause = failedLoad(failure, s.options.FailClosed, *m.rule); m.step == stepLogTrial {
		s.log("program %q: %v with the loader's verifier log; trying the rewrite with a log of its own", m.name, m.err)
		s.extra++
		trialErr := s.logTrial(m.r, m.attr, m.rule.Program, m.form, m.rewrite)
		failure.logTried = true
		if trialErr == nil {
			failure.logPassed = true
			m.err = fmt.Errorf("%w; the rewrite passes with a log of its own: the loader's verifier log buffer is too small", m.err)
		} else {
			m.err = trialErr
		}
		failure.err = m.err
		m.step, m.cause = failedLoad(failure, s.options.FailClosed, *m.rule)
	}
	if m.step == stepRetry && m.r.broken == nil {
		s.log("program %q: %v; retrying with fewer sites", m.name, m.err)
		m.ret, m.rewrite, m.err = s.retryLoad(m.r, m.attr, *m.rule, m.form, m.stack, m.rewrite, m.err)
		if failure.err, failure.retried = m.err, true; m.err != nil {
			m.step, m.cause = failedLoad(failure, s.options.FailClosed, *m.rule)
		}
	}
}

// loadWithoutHooks ends the load m, whose rewrite did not load: it logs
// why, with summary (the hooks attempted), loads the original program or
// refuses the load, and reports that (OnRefuse).
func (s *supervisor) loadWithoutHooks(m *matchedLoad, summary string) error {
	if !errors.Is(m.err, inject.ErrCheckerNotApplicable) {
		if summary != "" {
			s.log("program %q: injection skipped: %v; attempted %s", m.name, m.err, summary)
		} else {
			s.log("program %q: injection skipped: %v", m.name, m.err)
		}
	}
	// --fail-closed refuses every load that ends without hooks, whatever
	// step the last decision gave.
	refuse := s.options.FailClosed || m.step == stepRefuse
	ret, err := retryOriginalOrRefuse(refuse, func() (int64, error) {
		// Substituted attrs and buffers live in scratch memory, so the original
		// registers, attr and input buffers still describe the unchanged load.
		// A verifier attempt may have written the caller-owned log buffer.
		return m.r.call(unix.SYS_BPF, m.regs.Rdi, m.regs.Rsi, m.regs.Rdx, m.regs.R10, m.regs.R8)
	})
	if err != nil {
		return err
	}
	m.ret = ret
	if s.options.OnRefuse != nil {
		s.options.OnRefuse(Refusal{RuleProgram: m.rule.Program, Program: m.name, Func: cmp.Or(m.entry, m.entryName), Reason: m.err.Error(),
			Cause: m.cause, Outcome: refusalOutcome(refuse, ret)})
	}
	return nil
}

// reportInjection logs the rewrite of the load m that loaded, with result
// and summary its hooks, and reports it (OnInject) with the loaded
// program's ID and tag.
func (s *supervisor) reportInjection(m *matchedLoad, result *inject.LookupResultRaw, summary string) error {
	s.log("program %q: injected %s, tracee fd %d%s", m.name, summary, m.ret, m.branches)
	for _, hook := range result.Hooks {
		if hook.ArgReason != "" {
			s.log("program %q: hook %q observes only the result of %s: %s", m.name, hook.Name, hook.Call, hook.ArgReason)
		}
	}
	inj := s.injection(m.name, m.entry, ebpf.ProgramType(u32(m.attr, 0)), m.form, m.stack, m.rewrite)
	if s.options.OnInject == nil {
		return nil
	}
	// bpf_prog_info starts with type, id and the 8-byte tag.
	if info, err := m.r.info(uint32(m.ret), 16); err != nil {
		s.log("program %q: cannot query program ID: %v", m.name, err)
	} else {
		inj.ProgID, inj.Tag = u32(info, 4), hex.EncodeToString(info[8:16])
	}
	if m.r.broken != nil {
		return m.r.broken
	}
	inj.RuleProgram = m.rule.Program
	s.options.OnInject(inj)
	return nil
}

// injection is the report of the rewrite that loaded for program name, with
// the marks of the original program (outside the premise, not reviewed),
// which it also logs.
func (s *supervisor) injection(name, entry string, typ ebpf.ProgramType, form HookForm, stack inject.StackReport, rewrite *transformed) Injection {
	if len(rewrite.premise) != 0 {
		s.log("program %q: outside the theorem's premise: calls %s", name, strings.Join(rewrite.premise, ", "))
	}
	if len(rewrite.unread) != 0 {
		s.log("program %q: kernel functions without a review record: calls %s", name, strings.Join(rewrite.unread, ", "))
	}
	return Injection{HookForm: form, Program: name, Func: entry, Type: typ, Hooks: rewrite.result.Hooks, Skipped: rewrite.result.Skipped, Stack: stack,
		Build: rewrite.build, Labels: rewrite.labels, OutsidePremise: rewrite.premise, NotReviewed: rewrite.unread}
}

// skipMatched ends a matched load that is not rewritten (skipEntry) and
// reports it (OnRefuse): refused at once with FailClosed, else at its exit
// stop, with the outcome of the unchanged load.
func (s *supervisor) skipMatched(pid int, t *thread, regs unix.PtraceRegs, refusal Refusal) error {
	if err := s.skipEntry(pid, regs, errors.New(refusal.Reason)); err != nil || s.options.OnRefuse == nil {
		return err
	}
	if s.options.FailClosed {
		refusal.Outcome = refusalOutcome(true, 0)
		s.options.OnRefuse(refusal)
		return nil
	}
	t.refusal = &refusal
	return nil
}

func (s *supervisor) skipEntry(pid int, regs unix.PtraceRegs, cause error) error {
	s.log("bpf command %d: injection skipped: %v", uint32(regs.Rdi), cause)
	if !s.options.FailClosed {
		return nil
	}
	r, err := beginRemote(pid, regs, true)
	if err != nil {
		return err
	}
	return r.finish(-int64(unix.EPERM))
}
func (s *supervisor) selectRule(name, entry string) (*Rule, error) {
	var selected *Rule
	for i := range s.options.Rules {
		rule := &s.options.Rules[i]
		if rule.Program != name && rule.Program != entry {
			continue
		}
		if selected != nil {
			return nil, fmt.Errorf("ambiguous program selectors for %q / %q", name, entry)
		}
		selected = rule
	}
	return selected, nil
}
func readEntryName(pid int, attr []byte, spec *btf.Spec) (string, error) {
	if len(attr) < 92 || u32(attr, 88) == 0 || u32(attr, 76) != 8 {
		return "", fmt.Errorf("entry func_info missing")
	}
	fi, err := readMemory(pid, u64(attr, 80), 8)
	if err != nil {
		return "", err
	}
	if u32(fi, 0) != 0 {
		return "", fmt.Errorf("entry func_info offset is not zero")
	}
	typ, err := spec.TypeByID(btf.TypeID(u32(fi, 4)))
	if err != nil {
		return "", err
	}
	fn, ok := typ.(*btf.Func)
	if !ok {
		return "", fmt.Errorf("entry BTF is not FUNC")
	}
	return fn.Name, nil
}

func (s *supervisor) exit(pid int, t *thread, regs unix.PtraceRegs) error {
	if t.refusal != nil {
		refusal := *t.refusal
		t.refusal = nil
		refusal.Outcome = refusalOutcome(false, int64(regs.Rax))
		s.options.OnRefuse(refusal)
	}
	blob := t.btf
	t.btf = nil
	if uint32(regs.Rdi)&^bpfCommonAttrs != unix.BPF_BTF_LOAD || int64(regs.Rax) < 0 || len(blob) == 0 {
		return nil
	}
	r, err := beginRemote(pid, regs, false)
	if err != nil {
		return err
	}
	info, queryErr := r.info(uint32(regs.Rax), 32)
	if queryErr != nil {
		s.log("BTF fd %d: cannot remember identity: %v", regs.Rax, queryErr)
	} else {
		if s.cacheBytes+len(blob) > scratchSize {
			clear(s.btf)
			s.cacheBytes = 0
		}
		fd := uint32(regs.Rax)
		s.cacheBytes -= len(s.btf[fd].blob)
		s.btf[fd] = rememberedBTF{blob: blob, id: u32(info, 12)}
		s.cacheBytes += len(blob)
	}
	return r.finish(int64(regs.Rax))
}

func kernelBTF(id uint32) (*btf.Spec, error) {
	if id == 0 {
		return nil, fmt.Errorf("object has no BTF")
	}
	h, err := btf.NewHandleFromID(btf.ID(id))
	if err != nil {
		return nil, err
	}
	defer func() { _ = h.Close() }()
	return h.Spec(nil)
}

// transformLoad returns the tracee's PROG_LOAD result, the entry function name
// and, once the transformed PROG_LOAD ran, the transform's result: also when
// that load fails, so the caller can name the hooks it attempted.
// programBTF is the BTF behind the load's prog_btf_fd: the blob the target
// loaded, while the fd still names it, else the kernel's copy.
func (s *supervisor) programBTF(r *remote, attr []byte) (*btf.Spec, error) {
	info, err := r.info(u32(attr, 72), 32)
	if err != nil {
		return nil, err
	}
	if remembered, ok := s.btf[u32(attr, 72)]; ok && remembered.id == u32(info, 12) {
		return btf.LoadSpecFromReader(bytes.NewReader(remembered.blob))
	}
	return kernelBTF(u32(info, 12))
}

func runningKernelInfo() inject.KernelInfo {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return inject.KernelInfo{}
	}
	release := unix.ByteSliceToString(u.Release[:])
	info := inject.KernelInfo{Release: release}
	_, _ = fmt.Sscanf(release, "%d.%d", &info.Major, &info.Minor)
	return info
}

// loadedFunctions names the functions of the loaded program fd from the
// func_info query returns. A failure to reach the tracee's memory or
// descriptor stays the tracee's (errTracee); any other failure is the
// kernel's answer, as no func_info for a loader without CAP_BPF, so the
// audit is unavailable (errAuditUnavailable).
func loadedFunctions(query func(fd uint32) ([]byte, error), fd uint32, spec *btf.Spec) ([]string, error) {
	records, err := query(fd)
	if errors.Is(err, errTracee) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errAuditUnavailable, err)
	}
	return loadedFunctionNames(records, spec)
}

func loadedFunctionNames(records []byte, spec *btf.Spec) ([]string, error) {
	if len(records)%8 != 0 {
		return nil, fmt.Errorf("loaded func_info has %d bytes, not 8-byte records", len(records))
	}
	names := make([]string, 0, len(records)/8)
	for off := 0; off < len(records); off += 8 {
		typ, err := spec.TypeByID(btf.TypeID(u32(records, off+4)))
		if err != nil {
			return nil, fmt.Errorf("loaded func_info type: %w", err)
		}
		fn, ok := typ.(*btf.Func)
		if !ok {
			return nil, fmt.Errorf("loaded func_info type is %T, not FUNC", typ)
		}
		names = append(names, fn.Name)
	}
	return names, nil
}

func withTrialProgram(fd int64, closeFD func(int64) error, work func() error) (err error) {
	defer func() {
		if closeErr := closeFD(fd); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("closing trial program fd: %w", closeErr))
		}
	}()
	return work()
}

// frameFloors is inject.FrameFloorsRaw with a panic as an error (see guard).
func frameFloors(depths []int, names []string, raw inject.RawProgram, kernel inject.KernelInfo) (report inject.StackReport, err error) {
	err = guard("matching stack depths to functions", func() (err error) {
		report, err = frameFloorsRaw(depths, names, raw, kernel)
		return err
	})
	return report, err
}

// stackDepths parses the stack depths of a verifier stats log
// (inject.ParseStackDepths); a panic in it is an error (see guard).
func stackDepths(log string) (depths []int, err error) {
	err = guard("parsing verifier stats", func() (err error) {
		depths, err = parseStackDepths(log)
		return err
	})
	return depths, err
}

// statsLog points attr's verifier log at a BPF_LOG_STATS buffer of size
// bytes at addr and returns attr. Every other field stays, so a trial is
// bound to the loader's device (prog_flags at 44, prog_ifindex at 64).
func statsLog(attr []byte, size uint32, addr uint64) []byte {
	put32(attr, 24, 4) // BPF_LOG_STATS
	put32(attr, 28, size)
	put64(attr, 32, addr)
	return attr
}

// offloadAudit is the error of a load whose stack the kernel does not
// account locally: an offload request, or an attr too short to tell.
func offloadAudit(attr []byte) error {
	if len(attr) < 68 || offloaded(attr) {
		return fmt.Errorf("%w: offloaded programs do not expose local verifier stack accounting", errAuditUnavailable)
	}
	return nil
}

// trialLoadError is the error of a stack trial the kernel refused with
// loadErr and log. It is errTrialVerifier, and the original then gets the
// kernel's own error and log, when the log has a line other than the
// statistics the kernel prints after every check, refused or not (the
// verifier's reason), whatever the errno (E2BIG for the complexity and frame
// limits, EPERM for a capability the program needs), or for EACCES or EINVAL
// when the log has no line at all (the kernel refused the program before the
// verifier ran, as for a device that is gone). It is errAuditUnavailable when
// the kernel gave no verdict on the program: an errno that carries none
// (noVerdict), whatever the log, a statistics-only log, or an empty log with
// an errno other than EACCES or EINVAL. Its message says so and names the
// errno, because a rule that names a map then refuses the load.
func trialLoadError(loadErr error, log string) error {
	if errors.Is(loadErr, errTracee) {
		return loadErr
	}
	verdict := !noVerdict(loadErr) && !statsOnly(log)
	if strings.TrimSpace(log) == "" {
		verdict = errors.Is(loadErr, unix.EACCES) || errors.Is(loadErr, unix.EINVAL)
	}
	if verdict {
		return fmt.Errorf("%w: %v: %s", errTrialVerifier, loadErr, strings.TrimSpace(log))
	}
	ended := "trial PROG_LOAD ended without a verdict on the program"
	if errno := unix.Errno(0); errors.As(loadErr, &errno) {
		ended += " with " + unix.ErrnoName(errno)
	}
	if log != "" {
		return fmt.Errorf("%w: %s: %w: %s", errAuditUnavailable, ended, loadErr, strings.TrimSpace(log))
	}
	return fmt.Errorf("%w: %s: %w", errAuditUnavailable, ended, loadErr)
}

// noVerdict says whether a trial's errno says nothing of the program: ENOSPC
// and EFAULT, which the log's finalisation returns in place of the verifier's
// verdict, passed or not (bpf_check, bpf_vlog_finalize), and ENOMEM, EAGAIN
// and EBUSY, which a later load need not meet. The errno decides over the
// log: an EFAULT or EBUSY the verifier returns with a reason of its own is
// taken as no verdict as well.
func noVerdict(err error) bool {
	for _, errno := range []unix.Errno{unix.ENOSPC, unix.EFAULT, unix.ENOMEM, unix.EAGAIN, unix.EBUSY} {
		if errors.Is(err, errno) {
			return true
		}
	}
	return false
}

// statsOnly says whether every line of a verifier log is one of the
// statistics lines print_verification_stats writes with BPF_LOG_STATS.
func statsOnly(log string) bool {
	for line := range strings.Lines(log) {
		line = strings.TrimSpace(line)
		if line != "" && !isVerifierStatsLine(line) {
			return false
		}
	}
	return true
}

// readStatsLog reads a trial's verifier log of size bytes at addr in the
// tracee pid; a failed read is the tracee's (traceeError).
func readStatsLog(pid int, addr, size uint64) (string, error) {
	logBytes, err := readMemory(pid, addr, size)
	if err != nil {
		return "", traceeError(fmt.Errorf("reading verifier stats: %w", err))
	}
	return cstring(logBytes), nil
}

func (s *supervisor) preloadDepths(r *remote, attr []byte, rounding int) (report inject.StackReport, err error) {
	if err := offloadAudit(attr); err != nil {
		return report, err
	}
	spec, err := s.programBTF(r, attr)
	if err != nil {
		return report, err
	}
	raw, err := extractRaw(r, attr, spec)
	if err != nil {
		return report, err
	}
	// A successful load binds an instruction array for good, even after the
	// program is closed, so a trial load would make the original load fail.
	if pc, ok := inject.IndirectJump(raw.Instructions); ok {
		return report, fmt.Errorf("%w at instruction %d is unsupported", errIndirectJump, pc)
	}
	const logSize = 64 << 10
	logAddr, err := r.alloc(make([]byte, logSize))
	if err != nil {
		return report, err
	}
	trial := statsLog(bytes.Clone(attr), logSize, logAddr)
	fd, loadErr := r.bpf(unix.BPF_PROG_LOAD, trial)
	readLog := func() (string, error) { return readStatsLog(r.pid, logAddr, logSize) }
	if loadErr != nil {
		log, readErr := readLog()
		if readErr != nil {
			return report, readErr
		}
		return report, trialLoadError(loadErr, log)
	}
	err = withTrialProgram(fd, func(fd int64) error {
		closed, closeErr := r.call(unix.SYS_CLOSE, uint64(fd))
		return syscallError(closed, closeErr)
	}, func() error {
		log, readErr := readLog()
		if readErr != nil {
			return readErr
		}
		depths, parseErr := stackDepths(log)
		if parseErr != nil {
			return parseErr
		}
		names, namesErr := loadedFunctions(r.progFuncInfo, uint32(fd), spec)
		if namesErr != nil {
			return namesErr
		}
		report, parseErr = frameFloors(depths, names, raw, runningKernelInfo())
		report.FrameRounding = rounding
		return parseErr
	})
	return report, err
}

func (s *supervisor) discover(r *remote, attr []byte, name string, stack inject.StackReport) error {
	spec, err := s.programBTF(r, attr)
	if err != nil {
		return err
	}
	entry, err := readEntryName(r.pid, attr, spec)
	if err != nil {
		return err
	}
	raw, err := extractRaw(r, attr, spec)
	if err != nil {
		return err
	}
	raw.Kernel = s.kernel
	raw.Modules, _ = s.programModules(r, attr, raw.Instructions)
	calls, callSites, err := listing(raw)
	if err != nil {
		return err
	}
	d := Discovery{Program: name, Func: entry, Type: raw.Type, Calls: calls, Maps: map[string]ebpf.MapType{}, Stack: stack, CallSites: callSites}
	for _, site := range calls {
		if site.Op == inject.HookLookup {
			d.Lookups = append(d.Lookups, site)
		}
	}
	for _, m := range raw.Maps {
		d.Maps[m.Name] = m.Type
	}
	s.options.OnDiscover(d)
	return nil
}

// transformed is one rewrite of a program load as the load-time check saw
// it. The retry keeps the last one a trial load accepted and loads exactly
// that.
type transformed struct {
	result    *inject.LookupResultRaw
	request   inject.LookupRequestRaw
	original  asm.Instructions
	funcInfo  []byte // the original's func_info, for the region validator
	insns     []byte
	cert      injectcheck.Certificate
	premises  injectcheck.Premises
	check     bool
	missFirst bool
	retry     bool              // a trial of the retry, with its own drop list
	build     string            // the listing fingerprint of the original
	labels    map[uint32]string // the listing's site labels by pc
	premise   []string          // inject.PremiseCalls of the original, named with the load's kernel and module BTF
	unread    []string          // inject.NotReviewed of the original, named the same way
}

// sitesRefusal is a load a rule's sites refused (Sites.drop).
type sitesRefusal struct{ error }

func (e sitesRefusal) Unwrap() error { return e.error }

// programModules returns the module BTFs of insns' kfunc calls when kernel
// BTF loaded (see moduleBTFs).
func (s *supervisor) programModules(r *remote, attr []byte, insns asm.Instructions) (map[int16]*btf.Spec, map[int16]string) {
	if s.kernel == nil {
		return nil, nil
	}
	return s.moduleBTFs(insns, fdArray(attr),
		func(addr, size uint64) ([]byte, error) { return readMemory(r.pid, addr, size) },
		func(fd uint32) ([]byte, error) { return r.info(fd, 32) }, loadModuleBTF)
}

// refusedLoad marks the kernel's refusal of a rewritten program; why is the
// verifier's last log line when a load with a log of its own read it.
type refusedLoad struct {
	error
	why string
}

func (e refusedLoad) Unwrap() error { return e.error }

// transformLoad rewrites the load and loads the rewrite in place of the
// original. It returns the rewrite also when the kernel refused it
// (refusedLoad), for the retry.
func (s *supervisor) transformLoad(r *remote, attr []byte, rule Rule, form HookForm, stack inject.StackReport, missFirst bool) (ret int64, t *transformed, entry string, err error) {
	t, entry, err = s.transform(r, attr, rule, form, stack, missFirst, nil)
	if err != nil {
		return 0, t, entry, err
	}
	ret, _, err = s.load(r, attr, rule.Program, form, t, false)
	return ret, t, entry, err
}

// transform rewrites the load without the sites of drop (see
// inject.LookupRequest.Drop) and without those the rule's sites leave out.
// It lists the load as a listing would, for the hooks file and the sites
// check; a sites rule whose listing differs gets a sitesRefusal.
func (s *supervisor) transform(r *remote, attr []byte, rule Rule, form HookForm, stack inject.StackReport, missFirst bool, drop map[uint32]string) (t *transformed, entry string, err error) {
	spec, err := s.programBTF(r, attr)
	if err != nil {
		return nil, "", err
	}
	entry, err = readEntryName(r.pid, attr, spec)
	if err != nil {
		return nil, "", err
	}
	liveRule, err := s.selectRule(cstring(attr[48:64]), entry)
	if err != nil {
		return nil, "", err
	}
	if liveRule == nil || liveRule.Program != rule.Program {
		return nil, "", fmt.Errorf("BTF fd identity changed; selector no longer matches")
	}
	raw, err := extractRaw(r, attr, spec)
	if err != nil {
		return nil, "", err
	}
	listed := raw
	var homes map[int16]string
	listed.Kernel = s.kernel
	listed.Modules, homes = s.programModules(r, attr, raw.Instructions)
	if len(rule.Calls) > 0 {
		raw.Kernel, raw.Modules = listed.Kernel, listed.Modules // only a rule with calls names kfunc calls and types their arguments
	}
	return s.rewrite(raw, listed, homes, entry, rule, form, stack, missFirst, drop)
}

// rewrite is the part of transform that issues no ptrace call: raw is the
// load as the transform sees it and listed as a listing sees it, homes the
// module names of listed.Modules (moduleBTFs). A panic in it is an error
// (see guard).
func (s *supervisor) rewrite(raw, listed inject.RawProgram, homes map[int16]string, entry string, rule Rule, form HookForm, stack inject.StackReport, missFirst bool, drop map[uint32]string) (t *transformed, _ string, err error) {
	err = guard("rewriting the load", func() (err error) {
		t, entry, err = s.rewriteLoad(raw, listed, homes, entry, rule, form, stack, missFirst, drop)
		return err
	})
	return t, entry, err
}

func (s *supervisor) rewriteLoad(raw, listed inject.RawProgram, homes map[int16]string, entry string, rule Rule, form HookForm, stack inject.StackReport, missFirst bool, drop map[uint32]string) (t *transformed, _ string, err error) {
	mapCalls, list, listErr := listing(listed)
	if listErr != nil && rule.Sites != nil {
		return nil, entry, sitesRefusal{fmt.Errorf("listing the load for the rule's sites: %w", listErr)}
	}
	if listErr != nil && drop == nil {
		s.log("program %q: no site labels: %v", rule.Program, listErr)
	}
	request := rule.request()
	request.Drop = drop
	if rule.Sites != nil {
		selected, err := rule.Sites.drop(list.Fingerprint, slices.Concat(mapCalls, list.Sites, list.TailCalls), list.Labels)
		if err != nil {
			return nil, entry, sitesRefusal{err}
		}
		maps.Copy(selected, drop) // the retry drops only sites the selection kept
		request.Drop = selected
	}
	if err := supplyMapTypes(&raw, rule); err != nil {
		return nil, "", err
	}
	if rule.MapBTF != nil && drop == nil {
		for _, m := range raw.Maps {
			if m.Name == rule.Map && m.Key != nil && m.Value != nil {
				s.log("program %q: map %q types from ELF sha256 %.12s: key %q, value %q", rule.Program, rule.Map, strings.ToLower(rule.MapBTF.SHA256), m.Key.TypeName(), m.Value.TypeName())
			}
		}
	}
	request.StaticUntrusted = form.Form == "static"
	request.MissFirst = missFirst
	request.Stack = inject.StackAudit{Frames: stack.Frames(), Source: stack.Source, FrameRounding: stack.FrameRounding}
	injectcheck.Label(raw.Instructions)
	result, err := transformLookupRaw(raw, request, s.probeTailCallReachability)
	if err != nil {
		return nil, "", err
	}
	t = &transformed{result: result, request: request, original: raw.Instructions, funcInfo: raw.FuncInfo, missFirst: missFirst, retry: drop != nil,
		build: list.Fingerprint, labels: list.Labels, premise: inject.PremiseCalls(raw.Instructions, listed.Kernel, listed.Modules),
		unread: inject.NotReviewed(raw.Instructions, listed.Kernel, listed.Modules, homes)}
	t.cert, t.premises, err = loadCheckInputs(raw.Instructions, result, request.Stack, stack)
	if errors.Is(err, inject.ErrCheckerNotApplicable) && drop == nil {
		s.log("program %q: %v; load not validated", rule.Program, err)
	}
	t.check, err = loadCheckPolicy(err, s.options.FailClosed, len(s.options.RegionValidator) != 0)
	if err != nil {
		return t, entry, err
	}
	var instructions bytes.Buffer
	if err := result.Instructions.Marshal(&instructions, wire); err != nil {
		return nil, "", err
	}
	t.insns = instructions.Bytes()
	return t, entry, nil
}

// load loads t in the tracee in place of the original program. A trial
// load (see retry) carries a log of its own and closes the program it
// loaded; when the kernel refuses it, why is the verifier's last log line.
// The caller's attr and log are untouched. Otherwise the load is the one the
// tracee asked for, and a refusal of a rewrite without dropped sites is
// repeated once to see whether the jump limit caused it (hitJumpLimit). A
// refusal is a refusedLoad.
func (s *supervisor) load(r *remote, attr []byte, name string, form HookForm, t *transformed, trial bool) (ret int64, why string, err error) {
	result := t.result
	// Load BTF inside the tracee. A supervisor-owned fd is not a valid substitute
	// for prog_btf_fd, even when its numeric value happens to match a target fd.
	fd, err := loadRewriteBTF(r, result.BTFBytes)
	if err != nil {
		return 0, "", err
	}
	defer func() {
		closed, closeErr := r.call(unix.SYS_CLOSE, uint64(fd))
		if closeErr = syscallError(closed, closeErr); closeErr != nil {
			r.broken = fmt.Errorf("close injected BTF fd: %w", closeErr)
			err = r.broken
		}
	}()
	patched, addr, logAddr, err := substituteLoad(r, attr, t, fd, trial)
	if err != nil {
		return 0, "", err
	}
	// This checks the bytes read from attr.insns immediately before the traced
	// thread resumes. It neither freezes sibling threads nor proves kernel
	// acceptance, BTF meaning, fd bindings, verifier behavior, or JIT behavior.
	var checked loadChecked
	if t.check {
		if checked, err = s.checkSubstituted(r, name, t, patched, trial); err != nil {
			return 0, "", err
		}
	}
	if trial {
		ret, err = r.call(unix.SYS_BPF, unix.BPF_PROG_LOAD, addr, uint64(len(patched)))
	} else {
		// The original command and common attr keep a 7.3 caller's log request.
		ret, err = r.call(unix.SYS_BPF, r.saved.Rdi, addr, uint64(len(patched)), r.saved.R10, r.saved.R8)
	}
	if err != nil {
		return 0, "", err
	}
	if t.check && !trial {
		s.logChecked(name, checked)
	}
	if len(patched) >= 144 && !trial {
		if err := copyOutputFields(r, addr); err != nil {
			return 0, "", err
		}
	}
	if ret, why, err = s.loadFaulted(r, result.Hooks, ret); err != nil {
		return 0, "", err
	}
	if trial && ret >= 0 {
		return 0, "", s.closeProgram(r, ret)
	}
	if err := syscallError(ret, nil); err != nil {
		if trial {
			why, err = trialRefusal(r, logAddr, why, err)
		} else {
			why, err = s.rewriteRefusal(r, patched, form, t, why, err)
		}
		return 0, why, err
	}
	return ret, "", nil
}

// trialLogSize is the size of the verifier log a trial load (load) carries.
const trialLogSize = 64 << 10

// loadRewriteBTF loads blob, the BTF of a rewrite, in the tracee and
// returns its fd there.
func loadRewriteBTF(r *remote, blob []byte) (int64, error) {
	btfAddr, err := r.alloc(blob)
	if err != nil {
		return 0, err
	}
	btfAttr := make([]byte, 32)
	put64(btfAttr, 0, btfAddr)
	put32(btfAttr, 16, uint32(len(blob)))
	fd, err := r.bpf(unix.BPF_BTF_LOAD, btfAttr)
	if err != nil {
		return 0, fmt.Errorf("tracee extended BTF load: %w", err)
	}
	return fd, nil
}

// substituteLoad returns the attr of the load of t, patched: the loader's
// attr with the rewrite's BTF fd (btfFD), instructions, func_info and
// line_info, which it copies into the tracee's scratch memory, and for a
// trial with a log of its own at logAddr. attrAddr is where patched is in
// the tracee.
func substituteLoad(r *remote, attr []byte, t *transformed, btfFD int64, trial bool) (patched []byte, attrAddr, logAddr uint64, err error) {
	patched = bytes.Clone(attr)
	put32(patched, 72, uint32(btfFD))
	for _, buffer := range []struct {
		data                            []byte
		ptr, count, sizeOff, recordSize int
	}{
		{t.insns, 8, 4, -1, 8}, {t.result.FuncInfo, 80, 88, 76, 8}, {t.result.LineInfo, 96, 104, 92, 16},
	} {
		addr, err := r.alloc(buffer.data)
		if err != nil {
			return nil, 0, 0, err
		}
		put64(patched, buffer.ptr, addr)
		put32(patched, buffer.count, uint32(len(buffer.data)/buffer.recordSize))
		if buffer.sizeOff >= 0 {
			put32(patched, buffer.sizeOff, uint32(buffer.recordSize))
		}
	}
	if trial {
		if logAddr, err = r.alloc(make([]byte, trialLogSize)); err != nil {
			return nil, 0, 0, err
		}
		statsLog(patched, trialLogSize, logAddr) // verifier errors print at any level
	}
	// Preserve kernel output fields (currently log_true_size) in the caller's attr.
	attrAddr, err = r.alloc(patched)
	if err != nil {
		return nil, 0, 0, err
	}
	return patched, attrAddr, logAddr, nil
}

// loadChecked is what the load-time check of a rewrite gave, for the log:
// the checker's verdict and, with the region validator, the windows it
// validated and the time it took.
type loadChecked struct {
	verdict   injectcheck.Verdict
	windows   int
	validated time.Duration
}

// checkSubstituted runs the load-time checker on the instructions of t as
// the tracee holds them for the load with the attr patched, and then, for a
// load that is not a trial, the region validator. A rewrite either refuses
// is a checkerRejection.
func (s *supervisor) checkSubstituted(r *remote, name string, t *transformed, patched []byte, trial bool) (checked loadChecked, err error) {
	encoded, err := readMemory(r.pid, u64(patched, 8), uint64(u32(patched, 4))*8)
	if err != nil {
		return checked, checkerRejection{fmt.Errorf("checker rejected the transform: read substituted load stream: %w; probe was not installed", err)}
	}
	checked.verdict, err = checkLoad(t.original, encoded, t.cert, t.premises)
	if err != nil {
		return checked, checkerRejection{fmt.Errorf("checker rejected the transform: %w; probe was not installed", err)}
	}
	// Only a rewrite that is sent is validated, the one a retry keeps included; trials are not.
	if len(s.options.RegionValidator) == 0 || trial {
		return checked, nil
	}
	start := time.Now()
	checked.windows, err = s.validateSubstituted(r, name, t, patched, encoded)
	if err != nil {
		return checked, checkerRejection{fmt.Errorf("region validator rejected the transform: %w; probe was not installed", err)}
	}
	checked.validated = time.Since(start)
	return checked, nil
}

// validateSubstituted runs the region validator on the rewrite t of program
// name, whose instructions the checker read as encoded, and returns the
// number of windows it validated.
func (s *supervisor) validateSubstituted(r *remote, name string, t *transformed, patched, encoded []byte) (windows int, err error) {
	capture, err := regionCapture(name, t, encoded)
	if err != nil {
		return 0, err
	}
	windows, err = validateRegions(s.options.RegionValidator, capture, regionValidatorTimeout)
	if err != nil {
		return 0, err
	}
	// The kernel copies the instructions from the tracee, whose other threads run
	// while the validator does: read them again and reject the rewrite if they
	// changed while it ran. A change after this read is not detected.
	again, err := readMemory(r.pid, u64(patched, 8), uint64(len(encoded)))
	if s.options.rereadFault != nil {
		again, err = s.options.rereadFault(again, err)
	}
	if err == nil && !bytes.Equal(again, encoded) {
		err = errors.New("the instructions in the tracee changed while they were validated")
	}
	return windows, err
}

// logChecked logs what the checker and the region validator accepted of the
// load of program name that was sent.
func (s *supervisor) logChecked(name string, checked loadChecked) {
	s.log("program %q: checker accepted sites=%d hooks=%d floor=%d", name, checked.verdict.Counts.Sites, checked.verdict.Counts.Hooks, checked.verdict.Premises.LowestOffset)
	if len(s.options.RegionValidator) != 0 {
		s.log("program %q: region validator validated windows=%d time=%dus", name, checked.windows, checked.validated.Microseconds())
	}
}

// copyOutputFields copies the kernel's output field of the attr a load was
// sent with, at addr in the tracee, to the caller's attr. An error breaks r.
func copyOutputFields(r *remote, addr uint64) error {
	out, e := readMemory(r.pid, addr+140, 4)
	if e == nil {
		e = writeMemory(r.pid, r.saved.Rsi+140, out)
	}
	if e != nil {
		r.broken = e
	}
	return e
}

// loadFaulted applies the loadFault test hook to a load of hooks that
// returned ret. A program the hook refuses is closed, and the load counts as
// refused with EACCES, with the fault as why.
func (s *supervisor) loadFaulted(r *remote, hooks []inject.LookupHook, ret int64) (int64, string, error) {
	if ret < 0 || s.options.loadFault == nil {
		return ret, "", nil
	}
	fault := s.options.loadFault(hooks)
	if fault == nil {
		return ret, "", nil
	}
	if err := s.closeProgram(r, ret); err != nil {
		return 0, "", err
	}
	return -int64(unix.EACCES), fault.Error(), nil
}

// trialRefusal is the refusedLoad of a trial load the kernel refused with
// err. Its why is the one given, else the last line of the trial's log at
// logAddr, else err's message.
func trialRefusal(r *remote, logAddr uint64, why string, err error) (string, error) {
	if why == "" {
		log, readErr := readMemory(r.pid, logAddr, trialLogSize)
		if readErr != nil {
			return "", fmt.Errorf("reading the trial load's log: %w", readErr)
		}
		why = lastLogLine(cstring(log))
	}
	why = cmp.Or(why, err.Error())
	return why, refusedLoad{fmt.Errorf("trial PROG_LOAD: %w", err), why}
}

// rewriteRefusal is the refusedLoad of the load of t, sent with the attr
// patched in place of the tracee's own, that the kernel refused with err. A
// refusal the jump limit may have caused is diagnosed (hitJumpLimit): it is
// then an errJumpLimit, and without a why given the diagnosis is the why.
func (s *supervisor) rewriteRefusal(r *remote, patched []byte, form HookForm, t *transformed, why string, err error) (string, error) {
	// Not after the retry: its rewrite is final, and the load would go
	// past the budget.
	if !t.missFirst && !t.retry && missFirstDiffers(t.request, t.result) {
		s.extra++
		hit, diagnosed := s.hitJumpLimit(r, patched)
		if hit {
			err = fmt.Errorf("%w: %w", errJumpLimit, err)
		}
		why = cmp.Or(why, diagnosed)
	}
	// Carry the summary so the caller can name the attempted hooks, and a
	// hint when an untrusted-pointer ABI mismatch may be the cause.
	return why, refusedLoad{fmt.Errorf("transformed PROG_LOAD: %w%s", err, untrustedHint(form, t.result, err)), why}
}

// closeProgram closes the program fd a trial or refused load got.
func (s *supervisor) closeProgram(r *remote, fd int64) error {
	closed, err := r.call(unix.SYS_CLOSE, uint64(fd))
	if err = syscallError(closed, err); err != nil {
		r.broken = fmt.Errorf("close trial program fd: %w", err)
		return r.broken
	}
	return nil
}

// retryLoad looks for a rewrite the kernel accepts after it refused failed
// with cause, dropping sites by trial loads (see degrade), and loads exactly
// the one it keeps. The rewrite it returns lists the dropped sites as
// skipped with their reasons.
func (s *supervisor) retryLoad(r *remote, attr []byte, rule Rule, form HookForm, stack inject.StackReport, failed *transformed, cause error) (int64, *transformed, error) {
	sites := retrySites(failed.result.Hooks, failed.request.Auto)
	trial := func(drop map[uint32]string) (*transformed, bool, string, error) {
		defer func(used uint64) { r.used = used }(r.used) // the scratch a trial used is free again
		t, _, err := s.transform(r, attr, rule, form, stack, failed.missFirst, drop)
		if err != nil {
			if r.broken != nil || !errors.Is(err, inject.ErrRefused) {
				return nil, false, "", err
			}
			return nil, false, err.Error(), nil // nothing to load, as without hooks
		}
		_, why, err := s.load(r, attr, rule.Program, form, t, true)
		if errors.As(err, &refusedLoad{}) {
			return t, false, why, nil
		}
		return t, err == nil, "", err
	}
	why := cause.Error()
	if refused := (refusedLoad{}); errors.As(cause, &refused) && refused.why != "" {
		why = refused.why
	}
	bare := baseHooksNothing(failed.result.Hooks, sites, failed.request.Entry)
	out, ret, err := degrade(sites, why, trialBudget-s.extra, bare, trial, func(t *transformed) (int64, error) {
		ret, _, err := s.load(r, attr, rule.Program, form, t, false)
		return ret, err
	})
	if !out.loaded || err != nil {
		// Neither a trial nor the final load of the kept rewrite passed:
		// the caller loads the original program or refuses the load.
		fallback := "the original program loads"
		if s.options.FailClosed {
			fallback = "the load is refused (--fail-closed)"
		}
		s.log("program %q: %d sites requested, no rewrite loaded after %d trial loads (budget %d, %d used before); %s",
			rule.Program, len(sites), out.trials, trialBudget, s.extra, fallback)
	} else {
		s.log("program %q: %d sites requested, %d kept after %d trial loads (budget %d, %d used before); dropped %s",
			rule.Program, len(sites), len(out.kept), out.trials, trialBudget, s.extra, cmp.Or(droppedSummary(out.dropped), "none"))
	}
	if !out.loaded {
		return 0, failed, fmt.Errorf("%w; %w", cause, err)
	}
	if err != nil {
		return 0, out.art, err
	}
	for i, site := range out.art.result.Skipped {
		if reason, ok := out.dropped[site.SitePC]; ok && !unmatchedMapsName(site) && !inject.UnknownCallsName(site) && !site.KernelAdded {
			out.art.result.Skipped[i].Reason = reason
		}
	}
	return ret, out.art, nil
}

// logTrial loads t once as a trial (load), with a log of the supervisor's
// own; the scratch memory it used is free again.
func (s *supervisor) logTrial(r *remote, attr []byte, name string, form HookForm, t *transformed) error {
	defer func(used uint64) { r.used = used }(r.used)
	_, _, err := s.load(r, attr, name, form, t, true)
	return err
}

// missFirstDiffers reports whether MissFirst would change the rewrite: some
// lookup hook observes hits. A miss-only site is already laid out miss-first.
func missFirstDiffers(request inject.LookupRequestRaw, result *inject.LookupResultRaw) bool {
	if request.Lookups == inject.LookupMiss || request.Lookups == inject.LookupNone {
		return false
	}
	return slices.ContainsFunc(result.Hooks, func(h inject.LookupHook) bool { return h.Kind == inject.HookLookup })
}

// hitJumpLimit repeats a refused load with a log of its own to read why. The
// errno cannot say: it differs across kernels and E2BIG also means the
// instruction limit, and the loader's log may be off or end before the message.
// A refused load binds no map, and this one does not touch the loader's log.
// why is the log's last line (lastLogLine), when the repeated load was
// refused too.
func (s *supervisor) hitJumpLimit(r *remote, attr []byte) (hit bool, why string) {
	const logSize = 64 << 10
	logAddr, err := r.alloc(make([]byte, logSize))
	if err != nil {
		return false, ""
	}
	trial := statsLog(bytes.Clone(attr), logSize, logAddr)
	fd, err := r.bpf(unix.BPF_PROG_LOAD, trial)
	if err == nil {
		closed, closeErr := r.call(unix.SYS_CLOSE, uint64(fd))
		if closeErr = syscallError(closed, closeErr); closeErr != nil {
			r.broken = fmt.Errorf("close repeated load fd: %w", closeErr)
		}
		return false, ""
	}
	log, err := readMemory(r.pid, logAddr, logSize)
	if err != nil {
		return false, ""
	}
	return strings.Contains(cstring(log), "jumps is too complex"), lastLogLine(cstring(log))
}

// untrustedHint explains how to load a program whose hooks take arg:untrusted
// pointers on a kernel without that tag. It is empty unless some hook is
// untrusted and the load failed the way those kernels fail it: EINVAL on 6.1
// and 6.6, EOPNOTSUPP on 6.12 and 6.15, or EACCES. It is also empty unless the
// probe was inconclusive: otherwise it already showed whether the kernel
// accepts the tag.
func untrustedHint(form HookForm, result *inject.LookupResultRaw, err error) string {
	if form.Reason != "probe_inconclusive" {
		return ""
	}
	if !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.EOPNOTSUPP) && !errors.Is(err, unix.EACCES) {
		return ""
	}
	untrusted, copyHelps := false, false
	for _, hook := range result.Hooks {
		untrusted = untrusted || hook.Untrusted
		copyHelps = copyHelps || copyReadOnlyHelps(hook)
	}
	if !untrusted {
		return ""
	}
	fix := `"static_untrusted": true`
	if copyHelps {
		fix += ` or, for read-only maps, "copy_read_only": true`
	}
	return ` (hooks use arg:untrusted pointers, which kernels 6.15 and older in our CI matrix reject; set ` + fix + ` to load on those kernels)`
}

// copyReadOnlyHelps reports whether copy_read_only would give hook a typed
// hook: an untrusted lookup hook on a read-only map (never the generic hook).
// A hook whose rule cannot also set copy_read_only must be excluded here: a
// dispatch hook, since Validate rejects dispatch with copy_read_only.
func copyReadOnlyHelps(hook inject.LookupHook) bool {
	return hook.Kind == inject.HookLookup && hook.Untrusted && hook.ReadOnly && !hook.Generic && !hook.Dispatch
}

// hookSummary lists each hook as
//
//	hook "NAME" (KIND[ map "MAP"][ generic[ map "MAP"...][ runtime map]][, untrusted pointers][, value copied to stack][, static][, dispatch][, site pc N, N])
//
// separated by ", ", then "; skipped pc N (reason)" for each skipped lookup,
// or "; skipped map "MAP" (reason)" for a Maps name that matches no site,
// "; skipped call "NAME" (reason)" for an unknown Calls name, and
// "; call "NAME" (reason)" for one the kernel may call from code it adds at load.
// A generic hook names each map its sites reference directly, such as a
// sockhash, and says "runtime map" when a site's map is known only at run
// time.
// The launcher log and the integration test look for the leading "hook".
func hookSummary(result *inject.LookupResultRaw) string {
	var b strings.Builder
	for i, hook := range result.Hooks {
		if i > 0 {
			b.WriteString(", ")
		}
		writeHookSummary(&b, hook)
	}
	for _, site := range result.Skipped {
		writeSkippedSummary(&b, site)
	}
	return b.String()
}

// writeHookSummary writes the hookSummary entry of one hook.
func writeHookSummary(b *strings.Builder, hook inject.LookupHook) {
	fmt.Fprintf(b, "hook %q (%s", hook.Name, hook.Kind)
	if hook.MapName != "" {
		fmt.Fprintf(b, " map %q", hook.MapName)
	}
	if hook.Generic {
		b.WriteString(" generic")
		writeGenericMaps(b, hook.Sites)
	}
	if hook.Untrusted {
		b.WriteString(", untrusted pointers")
	}
	if hook.Copied {
		b.WriteString(", value copied to stack")
	}
	if hook.Static {
		b.WriteString(", static")
	}
	if hook.Dispatch {
		b.WriteString(", dispatch")
	}
	for j, site := range hook.Sites {
		if j == 0 {
			b.WriteString(", site pc")
		} else {
			b.WriteByte(',')
		}
		fmt.Fprintf(b, " %d", site.SitePC)
	}
	b.WriteByte(')')
}

// writeGenericMaps writes the maps of a generic hook's sites: each map a
// site references directly, once, then "runtime map" when a site's map is
// known only at run time.
func writeGenericMaps(b *strings.Builder, sites []inject.LookupSite) {
	var named []string
	atRuntime := false
	for _, site := range sites {
		if site.MapName == "" {
			atRuntime = true
		} else if !slices.Contains(named, site.MapName) {
			named = append(named, site.MapName)
		}
	}
	for _, name := range named {
		fmt.Fprintf(b, " map %q", name)
	}
	if atRuntime {
		b.WriteString(" runtime map")
	}
}

// writeSkippedSummary writes the hookSummary entry of one skipped site or
// name.
func writeSkippedSummary(b *strings.Builder, site inject.LookupSite) {
	switch {
	case unmatchedMapsName(site):
		fmt.Fprintf(b, "; skipped map %q (%s)", site.MapName, site.Reason)
	case inject.UnknownCallsName(site):
		fmt.Fprintf(b, "; skipped call %q (%s)", site.Call, site.Reason)
	case site.KernelAdded:
		fmt.Fprintf(b, "; call %q (%s)", site.Call, site.Reason)
	default:
		fmt.Fprintf(b, "; skipped pc %d (%s)", site.SitePC, site.Reason)
	}
}

// unmatchedMapsName reports a skipped entry for a Maps name that matches no
// site (inject.LookupRequest.SkipUnmatchedMaps): it has no op and no pc.
func unmatchedMapsName(site inject.LookupSite) bool {
	return site.Op == "" && site.SitePC == 0 && site.MapName != ""
}

func extractRaw(r *remote, attr []byte, spec *btf.Spec) (inject.RawProgram, error) {
	// TODO: a SEIZE/INTERRUPT launcher must stop all siblings before this snapshot
	// to support concurrent mutation of load buffers or shared fd tables.
	p := inject.RawProgram{Type: ebpf.ProgramType(u32(attr, 0)), BTF: spec, Maps: make(map[int32]inject.RawMap)}
	insns, err := readMemory(r.pid, u64(attr, 8), uint64(u32(attr, 4))*8)
	if err != nil {
		return p, traceeError(err)
	}
	if fdArray(attr) != 0 {
		if err := fdArrayMapIndex(insns); err != nil {
			return p, err
		}
	}
	p.Instructions, err = asm.AppendInstructions(nil, bytes.NewReader(insns), wire, "linux")
	if err != nil {
		return p, err
	}
	p.FuncInfo, err = readMemory(r.pid, u64(attr, 80), uint64(u32(attr, 88))*8)
	if err != nil {
		return p, traceeError(err)
	}
	p.LineInfo, err = readMemory(r.pid, u64(attr, 96), uint64(u32(attr, 104))*16)
	if err != nil {
		return p, traceeError(err)
	}
	for _, ins := range p.Instructions {
		if !ins.IsLoadFromMap() {
			continue
		}
		fd := int32(ins.Constant)
		if _, ok := p.Maps[fd]; ok {
			continue
		}
		info, err := r.info(uint32(fd), 88)
		if err != nil {
			return p, err
		}
		m, err := rawMapFromInfo(fd, info)
		if err != nil {
			return p, err
		}
		p.Maps[fd] = m
	}
	return p, nil
}

// rawMapFromInfo is the map behind the tracee's descriptor fd as its
// bpf_map_info describes it, with the key and value types of its BTF.
func rawMapFromInfo(fd int32, info []byte) (inject.RawMap, error) {
	key, value, err := mapInfoTypes(fd, info)
	if err != nil {
		return inject.RawMap{}, err
	}
	m := inject.RawMap{Name: cstring(info[24:40]), Type: ebpf.MapType(u32(info, 0)), KeySize: u32(info, 8), ValueSize: u32(info, 12), Flags: u32(info, 20), BTFID: btf.ID(u32(info, 64)), Key: key, Value: value}
	if m.Type == ebpf.ArrayOfMaps || m.Type == ebpf.HashOfMaps {
		// The kernel does not report the inner-map template's flags.
		m.InnerFlags = unix.BPF_F_RDONLY_PROG
	}
	return m, nil
}

// mapInfoTypes returns the key and value types that the bpf_map_info of the
// tracee's descriptor fd names in the map's kernel BTF.
func mapInfoTypes(fd int32, info []byte) (key, value btf.Type, err error) {
	// A map without BTF (often a program array) keeps its identity; the
	// transform skips or refuses lookups that need its types.
	id := u32(info, 64)
	if id == 0 {
		return nil, nil, nil
	}
	types, err := kernelBTF(id)
	if err != nil {
		return nil, nil, fmt.Errorf("map fd %d BTF: %w", fd, err)
	}
	// A zero type id is a side declared only by size; it stays nil.
	if kid := u32(info, 68); kid != 0 {
		if key, err = types.TypeByID(btf.TypeID(kid)); err != nil {
			return nil, nil, err
		}
	}
	if vid := u32(info, 72); vid != 0 {
		if value, err = types.TypeByID(btf.TypeID(vid)); err != nil {
			return nil, nil, err
		}
	}
	return key, value, nil
}
