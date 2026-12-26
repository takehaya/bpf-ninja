package program

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStatCgroupMemory(t *testing.T) {
	const mib = 1 << 20
	for _, tc := range []struct {
		name                string
		files               map[string]string // relative to the cgroup root
		wantTotal, wantFree uint64
	}{
		{"no limit", map[string]string{"a/b/memory.max": "max\n", "a/b/memory.current": "9\n"}, 1024, 900},
		{"file cache is free", map[string]string{
			"a/b/memory.max": "536870912\n", "a/b/memory.current": "497025024\n",
			"a/b/memory.stat": "anon 1048576\nfile 471859200\ninactive_file 314572800\nactive_file 157286400\n",
		}, 512, 488},
		{"no memory.stat", map[string]string{"a/b/memory.max": "536870912\n", "a/b/memory.current": "497025024\n"}, 512, 38},
		{"unreadable field", map[string]string{
			"a/b/memory.max": "536870912\n", "a/b/memory.current": "497025024\n",
			"a/b/memory.stat": "inactive_file 314572800\nactive_file many\n",
		}, 512, 38},
		{"tighter parent", map[string]string{
			"a/b/memory.max": "536870912\n", "a/b/memory.current": "0\n",
			"a/memory.max": "268435456\n", "a/memory.current": "209715200\n",
			"a/memory.stat": "inactive_file 104857600\nactive_file 0\n",
		}, 256, 156},
		{"cache above usage", map[string]string{
			"a/b/memory.max": "536870912\n", "a/b/memory.current": "1048576\n",
			"a/b/memory.stat": "inactive_file 2097152\nactive_file 2097152\n",
		}, 512, 512},
		{"tmpfs stays used", map[string]string{
			"a/b/memory.max": "536870912\n", "a/b/memory.current": "497025024\n",
			"a/b/memory.stat": "file 471859200\nshmem 470810624\ninactive_file 1048576\nactive_file 0\n",
		}, 512, 39},
		{"unreadable usage", map[string]string{"a/b/memory.max": "536870912\n"}, 512, 512},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for name, text := range tc.files {
				path := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			total, available := cgroupMemory(root, "a/b", 1024*mib, 900*mib)
			if total != tc.wantTotal*mib || available != tc.wantFree*mib {
				t.Errorf("total %d available %d, want %d and %d MiB", total, available, tc.wantTotal, tc.wantFree)
			}
		})
	}
}
