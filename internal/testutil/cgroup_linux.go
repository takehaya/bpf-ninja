package testutil

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"
)

var cgroupSeq atomic.Uint64

// ScratchCgroup2 creates a temporary cgroup v2 directory for kernel tests.
// If /sys/fs/cgroup is not a mounted cgroup2 filesystem (such as in minimal
// QEMU VMs), it mounts a private cgroup2 instance under t.TempDir() and
// unmounts it on cleanup.
//
// Callers that need the current test process inside the scratch cgroup should
// call the returned enterSelf function; it moves the process into cgPath and
// registers a cleanup to move it back before cgPath is removed and unmounted.
func ScratchCgroup2(t testing.TB, prefix string) (cgPath string, enterSelf func()) {
	t.Helper()

	cgRoot := "/sys/fs/cgroup"
	if _, err := os.Stat(filepath.Join(cgRoot, "cgroup.controllers")); err != nil {
		cgRoot = t.TempDir()
		if err := unix.Mount("none", cgRoot, "cgroup2", 0, ""); err != nil {
			t.Fatalf("mount cgroup2 at %s: %v", cgRoot, err)
		}
		t.Cleanup(func() { _ = unix.Unmount(cgRoot, 0) })
	}

	cgPath = filepath.Join(cgRoot, fmt.Sprintf("%s-%d-%d", prefix, os.Getpid(), cgroupSeq.Add(1)))
	if err := os.Mkdir(cgPath, 0o755); err != nil {
		t.Fatalf("mkdir scratch cgroup %s: %v", cgPath, err)
	}
	t.Cleanup(func() { _ = os.Remove(cgPath) })

	enterSelf = func() {
		t.Helper()
		origRel := "/"
		if raw, err := os.ReadFile("/proc/self/cgroup"); err == nil {
			for line := range strings.SplitSeq(string(raw), "\n") {
				if rel, ok := strings.CutPrefix(strings.TrimSpace(line), "0::"); ok {
					if rel != "" {
						origRel = rel
					}
					break
				}
			}
		}

		pid := fmt.Appendf(nil, "%d", os.Getpid())
		if err := os.WriteFile(filepath.Join(cgPath, "cgroup.procs"), pid, 0); err != nil {
			t.Fatalf("move self into %s: %v", cgPath, err)
		}
		t.Cleanup(func() {
			if err := os.WriteFile(filepath.Join(cgRoot, origRel, "cgroup.procs"), pid, 0); err != nil {
				_ = os.WriteFile(filepath.Join(cgRoot, "cgroup.procs"), pid, 0)
			}
		})
	}

	return cgPath, enterSelf
}
