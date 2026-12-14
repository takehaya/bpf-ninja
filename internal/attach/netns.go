package attach

import (
	"fmt"
	"os"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// FindNetnsPrograms enumerates the flow-dissector program(s) attached to the
// given network namespace path (e.g. /proc/self/ns/net or /var/run/netns/foo)
// via BPF_PROG_QUERY and opens each as a probe target.
func FindNetnsPrograms(netnsPath string) ([]*ProgInfo, error) {
	f, err := os.Open(netnsPath)
	if err != nil {
		return nil, fmt.Errorf("opening netns %s: %w", netnsPath, err)
	}
	defer func() { _ = f.Close() }()

	res, err := link.QueryPrograms(link.QueryOptions{
		Target: int(f.Fd()),
		Attach: ebpf.AttachFlowDissector,
	})
	if err != nil {
		return nil, fmt.Errorf("querying flow-dissector programs on %s: %w", netnsPath, err)
	}

	seen := map[ebpf.ProgramID]bool{}
	var ids []ebpf.ProgramID
	for _, p := range res.Programs {
		if !seen[p.ID] {
			seen[p.ID] = true
			ids = append(ids, p.ID)
		}
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("no flow-dissector programs attached to %s (BPF_PROG_QUERY found none)", netnsPath)
	}

	var infos []*ProgInfo
	for _, id := range ids {
		info, err := FindBPFProgramByID(uint32(id))
		if err != nil {
			for _, prev := range infos {
				_ = prev.Program.Close()
			}
			return nil, err
		}
		infos = append(infos, info)
	}
	return infos, nil
}
