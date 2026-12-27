package program

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// FollowerLockPath serializes follower admission and attach across captures.
	FollowerLockPath = "/run/bpf-ninja/follow.lock"
	followerLockWait = time.Second

	// tailCallLockPath serializes the link check, loads and attaches of one
	// target at a time across bpf-ninja processes (tailcall_guard.go). It is
	// not FollowerLockPath: a follower's attach runs with that one held, and a
	// second flock of the same file would wait for itself.
	tailCallLockPath = "/run/bpf-ninja/tailcall.lock"
	tailCallLockWait = 5 * time.Second
)

// ErrFollowerLockTimeout is returned when another capture holds the lock for
// the full wait bound.
var ErrFollowerLockTimeout = errors.New("timed out waiting for another bpf-ninja to attach")

// LockFollowers takes the process-shared lock used around one program's
// follower admission and attaches.
func LockFollowers() (func(), error) {
	return lockFile(FollowerLockPath, followerLockWait)
}

// lockTailCallTarget takes the lock that attachTarget and LoadArgEcho hold
// for a function that checkTracedTailCallTarget has to check.
func lockTailCallTarget() (func(), error) {
	return lockFile(tailCallLockPath, tailCallLockWait)
}

func lockFile(path string, wait time.Duration) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create lock directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock %s: %w", path, err)
	}
	deadline := time.Now().Add(wait)
	for {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			var once sync.Once
			return func() {
				once.Do(func() {
					_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
					_ = f.Close()
				})
			}, nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) {
			_ = f.Close()
			return nil, fmt.Errorf("lock %s: %w", path, err)
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			_ = f.Close()
			return nil, fmt.Errorf("%w: %s", ErrFollowerLockTimeout, path)
		}
		if remaining > 10*time.Millisecond {
			remaining = 10 * time.Millisecond
		}
		time.Sleep(remaining)
	}
}
