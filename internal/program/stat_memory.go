package program

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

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
			total, available = cgroupMemory("/sys/fs/cgroup", path, total, available)
		}
	}
	return total, available, nil
}

// Apply the limit of every cgroup from path up to the root. The kernel can
// drop the file cache charged to a cgroup, so subtract it from the usage.
func cgroupMemory(root, path string, total, available uint64) (uint64, uint64) {
	for dir := filepath.Clean("/" + path); ; dir = filepath.Dir(dir) {
		base := filepath.Join(root, dir)
		if limit, ok := memoryBytes(base, "memory.max"); ok {
			total, available = min(total, limit), min(available, limit)
			if used, ok := memoryBytes(base, "memory.current"); ok {
				used -= min(used, fileCache(base))
				available = min(available, limit-min(used, limit))
			}
		}
		if dir == "/" {
			return total, available
		}
	}
}

// Count only pages on the file LRU lists. The larger "file" value includes
// tmpfs, which cannot be dropped. An unreadable value counts as no cache.
func fileCache(dir string) uint64 {
	var cache uint64
	stat, _ := os.ReadFile(filepath.Join(dir, "memory.stat"))
	for line := range strings.Lines(string(stat)) {
		name, value, _ := strings.Cut(strings.TrimSpace(line), " ")
		if name == "inactive_file" || name == "active_file" {
			n, err := strconv.ParseUint(value, 10, 64)
			if err != nil {
				return 0
			}
			cache += n
		}
	}
	return cache
}

func memoryBytes(dir, name string) (uint64, bool) {
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return 0, false
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return n, err == nil
}

// StatBudget bounds both map storage and the cost of reading every
// table in a supervisor, including probes awaiting a deletion acknowledgement.
type StatBudget struct {
	mu                  sync.Mutex
	mapBytes, readBytes uint64
}

// Without returns a copy of the budget as if the probes were closed already.
func (b *StatBudget) Without(probes []*Probe) *StatBudget {
	b.mu.Lock()
	defer b.mu.Unlock()
	left := &StatBudget{mapBytes: b.mapBytes, readBytes: b.readBytes}
	for _, p := range probes {
		if p.plan != nil && p.plan.stat != nil {
			left.mapBytes -= p.plan.stat.mapBytes
			left.readBytes -= p.plan.stat.readBytes
		}
	}
	return left
}

// keepBudget gives back what run reserved beyond the given bytes.
func (run *statRun) keepBudget(maps, reads uint64) {
	if b := run.budget; b != nil {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.mapBytes -= run.mapBytes - maps
		b.readBytes -= run.readBytes - reads
	}
	run.mapBytes, run.readBytes = maps, reads
}

func (run *statRun) reserve(spec *ebpf.MapSpec) (string, uint64, error) {
	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		return "", 0, err
	}
	total, available, err := statMemory()
	if err != nil {
		return "", 0, err
	}
	return run.tableSize(spec, cpus, total, available)
}

func (p *Probe) checkStatMemory(spec *ebpf.MapSpec) (string, error) {
	size, bytes, err := p.plan.stat.reserve(spec)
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
	maps, reads := run.mapBytes, run.readBytes
	b := run.budget
	if b != nil {
		b.mu.Lock()
		defer b.mu.Unlock()
		maps, reads = b.mapBytes, b.readBytes
	}
	if maps+cost > total/4 {
		return "", 0, fmt.Errorf("%s, estimated map storage across tables including overhead (%d bytes) exceeds a quarter of memory (%d bytes). Use fewer rows or columns", size, maps+cost, total/4)
	}
	if cost > available/2 {
		return "", 0, fmt.Errorf("%s, estimated map storage including overhead (%d bytes) exceeds half of available memory (%d bytes). Use fewer rows or columns", size, cost, available/2)
	}
	// The CLI also holds per-key history, two per-CPU samples and
	// arbitrary precision totals. Budget for the full table, including
	// each histogram bucket. This is an estimate, not an allocator limit.
	reading := rows*(2048+384*(row/8-1)) + 2*bytes
	if reads+reading+maps+cost > available-available/4 {
		return "", 0, fmt.Errorf("%s, estimated %d bytes to read the tables plus %d bytes of map storage exceeds three quarters of available memory (%d bytes). Use fewer rows or columns", size, reads+reading, maps+cost, available-available/4)
	}
	if b != nil {
		b.mapBytes += cost
		b.readBytes += reading
	}
	run.readBytes += reading
	run.mapBytes += cost
	return size, bytes, nil
}
