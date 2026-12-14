package attach

import (
	"errors"
	"fmt"
	"strconv"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// sockmapAttachTypes are the sockmap/sockhash attach points the --sockmap
// selector enumerates: sk-skb (stream parser, stream verdict, skb verdict)
// and sk-msg (msg verdict).
var sockmapAttachTypes = []ebpf.AttachType{
	ebpf.AttachSkSKBStreamParser,
	ebpf.AttachSkSKBStreamVerdict,
	ebpf.AttachSkSKBVerdict,
	ebpf.AttachSkMsgVerdict,
}

func openSockmap(ref string) (*ebpf.Map, error) {
	var (
		m   *ebpf.Map
		err error
	)
	if id, parseErr := strconv.ParseUint(ref, 10, 32); parseErr == nil && id > 0 {
		m, err = ebpf.NewMapFromID(ebpf.MapID(id))
		if err != nil {
			return nil, fmt.Errorf("opening sockmap ID %d: %w", id, err)
		}
	} else {
		m, err = ebpf.LoadPinnedMap(ref, nil)
		if err != nil {
			return nil, fmt.Errorf("opening pinned sockmap %s: %w", ref, err)
		}
	}
	if mt := m.Type(); mt != ebpf.SockMap && mt != ebpf.SockHash {
		_ = m.Close()
		return nil, fmt.Errorf("map %s has type %s; expected SockMap or SockHash", ref, mt)
	}
	return m, nil
}

func openProgInfos(ids []ebpf.ProgramID) ([]*ProgInfo, error) {
	infos := make([]*ProgInfo, 0, len(ids))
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

// FindSockmapPrograms enumerates the sk-skb or sk-msg programs attached to a
// BPF_MAP_TYPE_SOCKMAP or BPF_MAP_TYPE_SOCKHASH identified by numeric map ID
// or pinned bpffs path, and opens each as a probe target.
func FindSockmapPrograms(ref string) ([]*ProgInfo, error) {
	m, err := openSockmap(ref)
	if err != nil {
		return nil, err
	}
	defer func() { _ = m.Close() }()

	seen := map[ebpf.ProgramID]bool{}
	var ids []ebpf.ProgramID
	var hasSkSKB, hasSkMsg bool
	for _, at := range sockmapAttachTypes {
		res, err := link.QueryPrograms(link.QueryOptions{
			Target: m.FD(),
			Attach: at,
		})
		if err != nil {
			// Kernels built without CONFIG_BPF_STREAM_PARSER return EINVAL
			// when querying AttachSkSKBStreamParser; sockmaps also return
			// EBUSY when querying AttachSkSKBVerdict while
			// AttachSkSKBStreamVerdict is attached (or vice versa). Skip
			// those and continue checking the remaining attach types.
			if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EBUSY) {
				continue
			}
			return nil, fmt.Errorf("querying %s programs on sockmap %s: %w", at, ref, err)
		}
		if len(res.Programs) > 0 {
			if at == ebpf.AttachSkMsgVerdict {
				hasSkMsg = true
			} else {
				hasSkSKB = true
			}
		}
		for _, p := range res.Programs {
			if !seen[p.ID] {
				seen[p.ID] = true
				ids = append(ids, p.ID)
			}
		}
	}
	if hasSkSKB && hasSkMsg {
		return nil, fmt.Errorf("sockmap %s has both sk-skb and sk-msg programs attached; select one explicitly with -p <id>", ref)
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("no sk-skb or sk-msg programs attached to sockmap %s (BPF_PROG_QUERY found none)", ref)
	}
	return openProgInfos(ids)
}
