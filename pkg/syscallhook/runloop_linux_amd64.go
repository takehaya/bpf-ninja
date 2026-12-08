//go:build linux && amd64

package syscallhook

import (
	"context"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// applyDefaults fills the options run leaves to their defaults and validates
// the rules, of which it keeps the distinct ones.
func applyDefaults(opts *Options) error {
	if opts.FrameRounding == 0 {
		opts.FrameRounding = 32
	}
	if len(opts.Rules) != 0 || opts.OnDiscover == nil {
		if err := Validate(opts.Rules); err != nil {
			return err
		}
		opts.Rules = uniqueRules(opts.Rules)
	}
	if opts.Stdin == nil {
		opts.Stdin = os.Stdin
	}
	if opts.Stdout == nil {
		opts.Stdout = os.Stdout
	}
	if opts.Stderr == nil {
		opts.Stderr = os.Stderr
	}
	if opts.Log == nil {
		opts.Log = opts.Stderr
	}
	return nil
}

// procSet is the pidfds run keeps, by pid (see procs in run). Its methods
// are safe to call from the goroutine that kills on a cancel.
type procSet struct {
	mu   sync.Mutex
	fds  map[int]int
	open func(int, int) (int, error)
}

// newProcSet returns an empty set that opens pidfds with open, or with
// pidfd_open(2) when open is nil.
func newProcSet(open func(int, int) (int, error)) *procSet {
	if open == nil {
		open = unix.PidfdOpen
	}
	return &procSet{fds: map[int]int{}, open: open}
}

// add opens a pidfd for the process p unless the set holds one.
func (ps *procSet) add(p int) error {
	ps.mu.Lock()
	_, exists := ps.fds[p]
	ps.mu.Unlock()
	if exists {
		return nil
	}
	fd, err := ps.open(p, 0)
	if err != nil {
		return err
	}
	ps.mu.Lock()
	ps.fds[p] = fd
	ps.mu.Unlock()
	return nil
}

// drop closes the pidfd of the process p and forgets it, if the set holds one.
func (ps *procSet) drop(p int) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if fd, ok := ps.fds[p]; ok {
		_ = unix.Close(fd)
		delete(ps.fds, p)
	}
}

// killAll sends SIGKILL to every process of the set.
func (ps *procSet) killAll() {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for _, fd := range ps.fds {
		_ = unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0)
	}
}

// closeAll closes every pidfd of the set, at the end of run.
func (ps *procSet) closeAll() {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for _, fd := range ps.fds {
		_ = unix.Close(fd)
	}
}

// empty says whether the set holds no process.
func (ps *procSet) empty() bool {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return len(ps.fds) == 0
}

// pids lists the processes of the set in ascending order.
func (ps *procSet) pids() []int {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return slices.Sorted(maps.Keys(ps.fds))
}

// killOnCancel kills the processes of procs when ctx is cancelled. The
// function it returns ends that watch and waits for its goroutine.
func killOnCancel(ctx context.Context, procs *procSet) (stop func()) {
	done := make(chan struct{})
	cancelDone := make(chan struct{})
	go func() {
		defer close(cancelDone)
		select {
		case <-ctx.Done():
			procs.killAll()
		case <-done:
		}
	}()
	return func() {
		close(done)
		<-cancelDone
	}
}

// tracing is what run keeps between the waits of its loop: the target pid,
// the pidfds of the processes it follows (procs), an entry for each thread it
// knows, and the children of clone, fork and vfork events that have not
// reported yet (pending). s is set once the target is seized, before the
// loop; exitCode is the target's exit status, or 128+signal, once it ended.
type tracing struct {
	ctx      context.Context
	pid      int
	procs    *procSet
	threads  map[int]*thread
	pending  map[int]struct{}
	s        *supervisor
	exitCode int
}

// killTracees kills the followed processes and every tracee of this thread
// and reaps them, for a return of run before its loop ended.
func (tr *tracing) killTracees() {
	tr.procs.killAll()
	for _, tracee := range tracedProcesses(unix.Gettid()) {
		tr.threads[tracee] = &thread{}
		_ = unix.Kill(tracee, unix.SIGKILL)
	}
	// Reap any thread first: waiting for the leader before its dying siblings
	// can deadlock because Linux delays the leader's final wait notification.
	for len(tr.threads) != 0 {
		var status unix.WaitStatus
		tid, err := unix.Wait4(-1, &status, unix.WALL|unix.WNOTHREAD, nil)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			break
		}
		if status.Exited() || status.Signaled() {
			delete(tr.threads, tid)
			tr.procs.drop(tid)
			continue
		}
		if status.Stopped() {
			tr.killStopped(tid, status)
		}
	}
}

// killStopped kills the tracee tid that killTracees found stopped, and
// notes the child of a clone, fork or vfork event to reap as well.
func (tr *tracing) killStopped(tid int, status unix.WaitStatus) {
	tr.threads[tid] = &thread{}
	switch status.TrapCause() {
	case unix.PTRACE_EVENT_CLONE, unix.PTRACE_EVENT_FORK, unix.PTRACE_EVENT_VFORK:
		if child, err := unix.PtraceGetEventMsg(tid); err == nil {
			tr.threads[int(child)] = &thread{}
		}
	}
	// A signal supplied to PTRACE_CONT is not delivered at an event stop.
	_ = unix.Kill(tid, unix.SIGKILL)
	_ = unix.PtraceCont(tid, 0)
}

// loop handles what the tracees report until none is left.
func (tr *tracing) loop() error {
	for {
		tid, status, ok, err := tr.wait()
		if err != nil || !ok {
			return err
		}
		if err := tr.handle(tid, status); err != nil {
			return err
		}
	}
}

// waitTarget is what the next wait is for: any tracee (-1) while a followed
// process is left, else one of the pending children. ok is false when
// neither is left.
func (tr *tracing) waitTarget() (waitFor int, ok bool) {
	if !tr.procs.empty() {
		return -1, true
	}
	for waitFor = range tr.pending {
		return waitFor, true
	}
	return -1, false
}

// wait returns the next report of a tracee. ok is false when no tracee is
// left.
func (tr *tracing) wait() (tid int, status unix.WaitStatus, ok bool, err error) {
	for {
		waitFor, more := tr.waitTarget()
		if !more {
			tr.recordLeftThreads()
			return 0, 0, false, nil
		}
		tid, err = unix.Wait4(waitFor, &status, unix.WALL|unix.WNOTHREAD, nil)
		if err == unix.EINTR {
			continue
		}
		if err == unix.ECHILD && waitFor != -1 {
			delete(tr.pending, waitFor)
			continue
		}
		// No tracee is left. threads cannot tell: an entry can stay behind for a
		// thread reaped before its creator's clone event was handled, which adds
		// the tid again, and a tracee can be missing from it, such as the child
		// of a fork event that ended in ESRCH.
		if err == unix.ECHILD {
			tr.recordLeftThreads()
			return 0, 0, false, nil
		}
		if err != nil {
			return 0, 0, false, err
		}
		return tid, status, true, nil
	}
}

// recordLeftThreads gives a test the thread-map keys left when the loop ends
// (Options.leftThreads).
func (tr *tracing) recordLeftThreads() {
	if tr.s.options.leftThreads != nil {
		*tr.s.options.leftThreads = slices.Sorted(maps.Keys(tr.threads))
	}
}

// handle acts on the report status of the tracee tid: its exit, or a stop,
// after which it is resumed.
func (tr *tracing) handle(tid int, status unix.WaitStatus) error {
	delete(tr.pending, tid)
	if tr.s.options.stops != nil {
		*tr.s.options.stops++
	}
	t := tr.threads[tid]
	if t == nil {
		t = &thread{newborn: true}
		tr.threads[tid] = t
	}
	if status.Exited() || status.Signaled() {
		tr.onExit(tid, status)
		return nil
	}
	if !status.Stopped() {
		return nil
	}
	return tr.onStop(tid, t, status)
}

// onExit forgets the tracee tid, which exited or was killed, and keeps the
// target's exit status.
func (tr *tracing) onExit(tid int, status unix.WaitStatus) {
	delete(tr.threads, tid)
	// Only leaders have an entry in procs. Linux reports their exit only
	// after every other thread of the group has exited.
	tr.procs.drop(tid)
	if tid != tr.pid {
		return
	}
	if status.Exited() {
		tr.exitCode = status.ExitStatus()
	} else {
		tr.exitCode = 128 + int(status.Signal())
	}
	// Followed child processes run on, traced, until they exit too.
	left := tr.leftProcs()
	if len(left) != 0 {
		tr.s.log("target exited with status %d; waiting for %d child processes (PIDs %s); interrupt to kill them",
			tr.exitCode, len(left), strings.Trim(fmt.Sprint(left), "[]"))
	}
}

// leftProcs lists the followed child processes in ascending PID order,
// including newborn processes from clone, fork or vfork events whose first
// stop has not run yet.
func (tr *tracing) leftProcs() []int {
	left := tr.procs.pids()
	if !tr.s.filtered {
		return left
	}
	for tid := range tr.pending {
		group, err := threadGroup(tid)
		if err == nil && group != tr.pid && !slices.Contains(left, group) {
			left = append(left, group)
		}
	}
	slices.Sort(left)
	return left
}

// onStop handles a ptrace stop of the thread t with tid by its kind and
// resumes it; only a signal-delivery stop passes its signal on. A handler
// that reports no resume leaves the thread as it is: it died in the stop or
// was detached.
func (tr *tracing) onStop(tid int, t *thread, status unix.WaitStatus) error {
	sig := int(status.StopSignal())
	event := status.TrapCause()
	// PTRACE_EVENT_STOP comes with SIGTRAP for a newborn or an interrupt and
	// with the stop signal for a group stop, which only PTRACE_LISTEN keeps.
	stopEvent := uint32(status)>>16 == unix.PTRACE_EVENT_STOP
	listen := stopEvent && status.StopSignal() != unix.SIGTRAP
	resume, err := true, error(nil)
	switch {
	case event == unix.PTRACE_EVENT_CLONE || event == unix.PTRACE_EVENT_FORK || event == unix.PTRACE_EVENT_VFORK:
		sig = 0
		resume, err = tr.onClone(tid)
	case event == unix.PTRACE_EVENT_EXEC:
		sig = 0
		resume, err = tr.onExec(tid, t)
	case event == unix.PTRACE_EVENT_SECCOMP:
		sig = 0
		resume, err = tr.onSeccomp(tid, t)
	case t.newborn && stopEvent:
		sig = 0
		resume, err = tr.onNewborn(tid, t)
	case stopEvent:
		sig = 0
	case status.StopSignal() == unix.SIGTRAP|0x80:
		sig = 0
		resume, err = tr.onSyscall(tid, t)
	}
	if err != nil || !resume {
		return err
	}
	return tr.resume(tid, t, sig, listen)
}

// resume lets the thread t with tid run on with the signal sig: to its next
// syscall stop, or past the syscalls when the filter stops it on bpf() and
// no exit stop is asked for, or, with listen, staying in its group stop.
func (tr *tracing) resume(tid int, t *thread, sig int, listen bool) error {
	resume := unix.PtraceSyscall
	if tr.s.filtered && !t.traceExit {
		resume = unix.PtraceCont
	}
	if listen {
		resume = func(tid, _ int) error { return ptrace(unix.PTRACE_LISTEN, tid, 0) }
	}
	if err := resume(tid, sig); err != nil && err != unix.ESRCH {
		return err
	}
	return nil
}

// onClone handles a clone, fork or vfork event of tid: its child is a
// newborn to wait for. resume is false if tid died in the stop.
func (tr *tracing) onClone(tid int) (resume bool, err error) {
	child, err := unix.PtraceGetEventMsg(tid)
	if err == unix.ESRCH {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if tr.threads[int(child)] == nil {
		tr.threads[int(child)] = &thread{newborn: true}
		tr.pending[int(child)] = struct{}{}
	}
	return true, nil
}

// onExec handles an exec event of the thread t with tid: an exec of the
// target starts over with one thread and no remembered BTF. resume is false
// if tid died in the stop.
func (tr *tracing) onExec(tid int, t *thread) (resume bool, err error) {
	if t.foreign {
		// exec from a nonleader gives it the leader's tid; the old tid has
		// no exit to report.
		former, err := unix.PtraceGetEventMsg(tid)
		if err == unix.ESRCH {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if int(former) != tid {
			delete(tr.threads, int(former))
		}
		return true, nil
	}
	// exec from a nonleader changes its tid to pid and destroys other threads.
	maps.DeleteFunc(tr.threads, func(_ int, t *thread) bool { return !t.foreign })
	tr.threads[tr.pid] = &thread{}
	tr.s.btf = make(map[uint32]rememberedBTF)
	tr.s.cacheBytes = 0
	return true, nil
}

// onSeccomp handles a PTRACE_EVENT_SECCOMP stop of the thread t with tid
// (seccompStop) and asks for the exit stop of a bpf call that needs one.
// resume is false if tid died in the stop.
func (tr *tracing) onSeccomp(tid int, t *thread) (resume bool, err error) {
	regs, ok, err := tr.s.seccompStop(tid, t)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, nil
	}
	t.traceExit = (t.btf != nil || t.refusal != nil) && !t.foreign && regs.Orig_rax == unix.SYS_BPF
	return true, nil
}

// onNewborn handles the first stop of the new thread t with tid. resume is
// false for a new process that was detached.
func (tr *tracing) onNewborn(tid int, t *thread) (resume bool, err error) {
	t.newborn = false
	// A new process: on the every-syscall path, only a clone without
	// CLONE_THREAD comes here (fork and vfork are not traced); it is detached
	// without changes. With the filter, every new process is followed.
	group, err := threadGroup(tid)
	if err != nil {
		_ = unix.PtraceCont(tid, int(unix.SIGKILL))
		return false, fmt.Errorf("thread group of %d: %w", tid, err)
	}
	if group == tr.pid {
		return true, nil
	}
	if !tr.s.filtered {
		if err := unix.PtraceDetach(tid); err != nil {
			return false, err
		}
		delete(tr.threads, tid)
		return false, nil
	}
	t.foreign = true
	if err := tr.procs.add(group); err != nil {
		_ = unix.Kill(group, unix.SIGKILL)
		return false, fmt.Errorf("child process %d: pidfd_open: %w", group, err)
	}
	if tr.ctx.Err() != nil {
		tr.procs.killAll()
	}
	return true, nil
}

// onSyscall handles a syscall entry or exit stop of the thread t with tid: a
// native bpf(2) call goes to the supervisor (bpfStop), and the exit of the
// target's first syscall installs the filter. resume is false if tid died in
// the stop.
func (tr *tracing) onSyscall(tid int, t *thread) (resume bool, err error) {
	op, arch, err := syscallStop(tid)
	// exit_group in another thread can destroy a reported syscall stop.
	// Keep the tid until its final wait notification is reaped.
	if err == unix.ESRCH {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("PTRACE_GET_SYSCALL_INFO (Linux >=5.3 required): %w", err)
	}
	var regs unix.PtraceRegs
	if err := unix.PtraceGetRegs(tid, &regs); err != nil {
		if err == unix.ESRCH {
			return false, nil
		}
		return false, err
	}
	if arch == 0xc000003e && regs.Orig_rax == unix.SYS_BPF {
		if err := tr.s.bpfStop(op, tid, t, regs); err != nil {
			return false, err
		}
	}
	t.traceExit = false
	if tr.s.filterPending && op == 2 {
		if err := tr.s.installFilter(tid, len(tr.threads), arch, regs); err != nil {
			return false, err
		}
	}
	return true, nil
}

// bpfStop handles the syscall stop of a bpf(2) call of the thread t with
// pid: its entry (op 1) or its exit (op 2).
func (s *supervisor) bpfStop(op byte, pid int, t *thread, regs unix.PtraceRegs) error {
	switch op {
	case 1:
		return s.entry(pid, t, regs)
	case 2:
		return s.exit(pid, t, regs)
	}
	return nil
}
