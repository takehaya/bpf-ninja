package program

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// Use the tightest visible cgroup v2 limit as well as physical RAM.
// MemAvailable includes reclaimable cache. Sysinfo.FreeRAM does not.
func statMemory() (total, available uint64, err error) {
	var info unix.Sysinfo_t
	if err := unix.Sysinfo(&info); err != nil {
		return 0, 0, fmt.Errorf("checking counter memory: %w", err)
	}
	total = uint64(info.Totalram) * uint64(info.Unit)
	available = uint64(info.Freeram) * uint64(info.Unit)
	mem, _ := os.ReadFile("/proc/meminfo")
	for line := range strings.Lines(string(mem)) {
		if strings.HasPrefix(line, "MemAvailable:") {
			var kb uint64
			if _, err := fmt.Sscanf(line, "MemAvailable: %d kB", &kb); err == nil {
				available = kb * 1024
			}
		}
	}
	cg, _ := os.ReadFile("/proc/self/cgroup")
	for line := range strings.Lines(string(cg)) {
		if path, ok := strings.CutPrefix(strings.TrimSpace(line), "0::/"); ok {
			for dir := filepath.Clean("/" + path); ; dir = filepath.Dir(dir) {
				base := filepath.Join("/sys/fs/cgroup", dir)
				if limit, ok := memoryBytes(base, "memory.max"); ok {
					total = min(total, limit)
					if used, ok := memoryBytes(base, "memory.current"); ok {
						available = min(available, limit-min(used, limit))
					}
				}
				if dir == "/" {
					break
				}
			}
		}
	}
	return total, available, nil
}

func memoryBytes(dir, name string) (uint64, bool) {
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return 0, false
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return n, err == nil
}

func (p *Probe) checkStatMemory(spec *ebpf.MapSpec) (string, error) {
	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		return "", err
	}
	total, available, err := statMemory()
	if err != nil {
		return "", err
	}
	size, bytes, err := p.plan.stat.tableSize(spec, cpus, total, available)
	if err != nil {
		return "", err
	}
	if bytes >= 64<<20 || spec.Type == ebpf.PerCPUHash && bytes+uint64(spec.MaxEntries)*128 >= 64<<20 {
		p.Warnings = append(p.Warnings, "stat: "+size)
	}
	return size, nil
}

func (run *statRun) tableSize(spec *ebpf.MapSpec, cpus int, total, available uint64) (string, uint64, error) {
	row := (uint64(spec.ValueSize) + 7) &^ 7
	rows := uint64(spec.MaxEntries)
	bytes := rows * uint64(cpus) * row
	size := fmt.Sprintf("%s: %d rows x %d possible CPUs x %d bytes = %d bytes of counter values", spec.Name, rows, cpus, row, bytes)
	if row > 32<<10 {
		return "", 0, fmt.Errorf("%s exceeds 32768 bytes per CPU per row", size)
	}
	cost := bytes
	if spec.Type == ebpf.PerCPUHash {
		// Allow for keys, bucket heads, links and per-CPU allocation metadata.
		cost += rows * 128
	}
	if run.mapBytes+cost > total/4 {
		return "", 0, fmt.Errorf("%s, estimated map storage across tables including overhead (%d bytes) exceeds a quarter of memory (%d bytes). Use fewer rows or columns", size, run.mapBytes+cost, total/4)
	}
	if cost > available/2 {
		return "", 0, fmt.Errorf("%s, estimated map storage including overhead (%d bytes) exceeds half of available memory (%d bytes). Use fewer rows or columns", size, cost, available/2)
	}
	// The CLI also holds per-key history, two per-CPU samples and
	// arbitrary precision totals. Budget for the full table, including
	// each histogram bucket. This is an estimate, not an allocator limit.
	reading := rows*(2048+384*(row/8-1)) + 2*bytes
	if run.readBytes+reading+run.mapBytes+cost > available-available/4 {
		return "", 0, fmt.Errorf("%s, estimated %d bytes to read the tables plus %d bytes of map storage exceeds three quarters of available memory (%d bytes). Use fewer rows or columns", size, run.readBytes+reading, run.mapBytes+cost, available-available/4)
	}
	run.readBytes += reading
	run.mapBytes += cost
	return size, bytes, nil
}
