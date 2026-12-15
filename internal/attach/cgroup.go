package attach

import (
	"fmt"
	"os"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// cgroupAttachTypes are the cgroup attach points the --cgroup selector
// enumerates: cgroup-skb (ingress + egress) and sock-ops.
var cgroupAttachTypes = []ebpf.AttachType{
	ebpf.AttachCGroupInetIngress,
	ebpf.AttachCGroupInetEgress,
	ebpf.AttachCGroupSockOps,
}

// FindCgroupSKBPrograms enumerates the cgroup-skb or sock-ops programs attached
// (directly, not inherited) to the given cgroup v2 path via BPF_PROG_QUERY,
// and opens each as a probe target. Peer of FindXDPProgram for the cgroup
// world: `--cgroup /sys/fs/cgroup/foo` is to cgroup-skb/sock-ops what `-i eth0`
// is to XDP.
func FindCgroupSKBPrograms(cgroupPath string) ([]*ProgInfo, error) {
	dir, err := os.Open(cgroupPath)
	if err != nil {
		return nil, fmt.Errorf("opening cgroup %s: %w", cgroupPath, err)
	}
	defer func() { _ = dir.Close() }()

	seen := map[ebpf.ProgramID]bool{}
	var ids []ebpf.ProgramID
	var hasCgroupSKB, hasSockOps bool
	for _, at := range cgroupAttachTypes {
		res, err := link.QueryPrograms(link.QueryOptions{Target: int(dir.Fd()), Attach: at})
		if err != nil {
			return nil, fmt.Errorf("querying %s programs on %s: %w", at, cgroupPath, err)
		}
		if len(res.Programs) > 0 {
			if at == ebpf.AttachCGroupSockOps {
				hasSockOps = true
			} else {
				hasCgroupSKB = true
			}
		}
		for _, p := range res.Programs {
			if !seen[p.ID] {
				seen[p.ID] = true
				ids = append(ids, p.ID)
			}
		}
	}
	if hasCgroupSKB && hasSockOps {
		return nil, fmt.Errorf("cgroup %s has both cgroup-skb and sock-ops programs attached; select one explicitly with -p <id>", cgroupPath)
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("no cgroup-skb or sock-ops programs attached to %s (BPF_PROG_QUERY over ingress+egress+sock-ops found none)", cgroupPath)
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
