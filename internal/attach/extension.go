package attach

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// LinkHeaderInfo holds the common header fields read directly via
// BPF_OBJ_GET_INFO_BY_FD without invoking type-specific Link.Info() queries.
type LinkHeaderInfo struct {
	Type    link.Type
	ID      uint32
	Program uint32
}

// LinkHeader reads only the 12-byte common link header (type, id, prog_id)
// via BPF_OBJ_GET_INFO_BY_FD. Reading just the prefix avoids triggering
// type-specific Info() queries (e.g. perf_event strings) on unrelated links.
func LinkHeader(l link.Link) (LinkHeaderInfo, error) {
	fdLink, ok := l.(interface{ FD() int })
	if !ok {
		return LinkHeaderInfo{}, fmt.Errorf("link %T does not expose an FD", l)
	}
	var header struct{ Type, ID, Program uint32 }
	// The BPF ABI stores this pointer as a u64; keep its address stable
	// while the syscall wrapper runs, including Go GC compaction/relocation.
	var pinned runtime.Pinner
	pinned.Pin(&header)
	attr := struct {
		FD, Len uint32
		Info    uint64
	}{uint32(fdLink.FD()), uint32(unsafe.Sizeof(header)), uint64(uintptr(unsafe.Pointer(&header)))}
	_, _, errno := unix.Syscall(unix.SYS_BPF, unix.BPF_OBJ_GET_INFO_BY_FD, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr))
	pinned.Unpin()
	if errno != 0 {
		return LinkHeaderInfo{}, fmt.Errorf("reading link header: %w", errno)
	}
	return LinkHeaderInfo{
		Type:    link.Type(header.Type),
		ID:      header.ID,
		Program: header.Program,
	}, nil
}

// extensionLink describes a live freplace edge, with BTF IDs local to the target.
type extensionLink struct {
	ProgramID uint32
	TargetID  uint32
	FuncID    btf.TypeID
}

func extensionLinks() ([]extensionLink, error) {
	var edges []extensionLink
	err := forEachLink(nextLink, func(id link.ID, l link.Link) error {
		header, err := LinkHeader(l)
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("freplace checks for link %d: %w", id, err)
		}
		if header.Type != link.TracingType {
			return nil
		}
		p, err := ebpf.NewProgramFromID(ebpf.ProgramID(header.Program))
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		typ := p.Type()
		_ = p.Close()
		if typ != ebpf.Extension {
			return nil
		}
		info, err := l.Info()
		if err != nil {
			return fmt.Errorf("reading link info: %w", err)
		}
		tr := info.Tracing()
		if tr == nil || tr.TargetObjectId == 0 {
			return nil
		}
		edges = append(edges, extensionLink{uint32(info.Program), tr.TargetObjectId, btf.TypeID(tr.TargetBtfId)})
		return nil
	})
	return edges, err
}

type nextLinkFunc func(link.ID) (link.ID, link.Link, error)

func nextLink(after link.ID) (link.ID, link.Link, error) {
	attr := struct{ ID, NextID uint32 }{ID: uint32(after)}
	_, _, errno := unix.Syscall(unix.SYS_BPF, unix.BPF_LINK_GET_NEXT_ID, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr))
	if errno == unix.ENOENT {
		return 0, nil, nil
	}
	if errno != 0 {
		return 0, nil, fmt.Errorf("get next link ID: %w", errno)
	}
	id := link.ID(attr.NextID)
	l, err := link.NewFromID(id)
	return id, l, err
}

func forEachLink(next nextLinkFunc, visit func(link.ID, link.Link) error) error {
	var id link.ID
	for {
		var l link.Link
		var err error
		id, l, err = next(id)
		// next gives ID 0 both at the end of the list and with an error of
		// the next-ID step.
		if id == 0 {
			return err
		}
		// ENOENT: the link went away. EAGAIN: bpf_link_by_id finds the link
		// before bpf_link_settle gives it its ID, when its attach may already
		// be in place; a retry would not cover a link that a later attach
		// creates just after the walk, and in either case the kernel refuses
		// an fentry or fexit attach to a function an extension replaces
		// (EBUSY).
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.EAGAIN) {
			continue
		}
		if err != nil {
			return fmt.Errorf("get link for ID %d: %w", id, err)
		}
		err = visit(id, l)
		_ = l.Close()
		if err != nil {
			return err
		}
	}
}

func selectHookType(id uint32, actual ebpf.ProgramType, edges []extensionLink, resolve func(uint32) (ebpf.ProgramType, error)) (ebpf.ProgramType, error) {
	if actual != ebpf.Extension {
		return actual, nil
	}
	var selected ebpf.ProgramType
	for _, edge := range edges {
		if edge.ProgramID != id {
			continue
		}
		typ, err := resolve(edge.TargetID)
		if err != nil {
			return 0, fmt.Errorf("resolving EXT target %d: %w", edge.TargetID, err)
		}
		// The kernel enforces saved_dst_prog_type on subsequent attaches.
		if selected != 0 && selected != typ {
			return 0, fmt.Errorf("EXT program (id=%d) has conflicting target hook types: %s and %s", id, selected, typ)
		}
		selected = typ
	}
	if selected == 0 {
		return 0, fmt.Errorf("EXT program (id=%d) is unattached: no freplace link found", id)
	}
	return selected, nil
}

// ProgramHookType resolves the packet adapter independently of the actual type.
func ProgramHookType(id uint32, actual ebpf.ProgramType) (ebpf.ProgramType, error) {
	if actual != ebpf.Extension {
		return actual, nil
	}
	edges, err := extensionLinks()
	if err != nil {
		return 0, fmt.Errorf("listing EXT links: %w", err)
	}
	return programHookType(id, actual, edges)
}

func programHookType(id uint32, actual ebpf.ProgramType, edges []extensionLink) (ebpf.ProgramType, error) {
	// saved_dst_prog_type is set at load time, but only live links expose
	// the replaced program to userspace; do not guess from ctx BTF.
	return selectHookType(id, actual, edges, func(id uint32) (ebpf.ProgramType, error) {
		p, err := ebpf.NewProgramFromID(ebpf.ProgramID(id))
		if err != nil {
			return 0, err
		}
		defer func() { _ = p.Close() }()
		info, err := p.Info()
		if err != nil {
			return 0, err
		}
		return info.Type, nil
	})
}

func checkReplacement(edges []extensionLink, id uint32, fid btf.TypeID, name string) error {
	for _, edge := range edges {
		if edge.TargetID == id && edge.FuncID == fid {
			return fmt.Errorf("program (id=%d) function %s is replaced by EXT program (id=%d); target -p %d instead", id, name, edge.ProgramID, edge.ProgramID)
		}
	}
	return nil
}

// ExtensionGuard shares a live-link snapshot and parsed BTF across one load.
// A new operation must create a new guard to avoid retaining stale link state.
type ExtensionGuard struct {
	edges    []extensionLink
	programs map[*ebpf.Program]*extensionProgram
}
type extensionProgram struct {
	id    uint32
	entry string
	spec  *btf.Spec
}

func NewExtensionGuard() (*ExtensionGuard, error) {
	edges, err := extensionLinks()
	if err != nil {
		return nil, fmt.Errorf("cannot check freplace safety: enumerating links: %w", err)
	}
	return &ExtensionGuard{edges: edges, programs: make(map[*ebpf.Program]*extensionProgram)}, nil
}

func (g *ExtensionGuard) Spec(prog *ebpf.Program) (*btf.Spec, error) {
	if p := g.programs[prog]; p != nil {
		return p.spec, nil
	}
	info, err := prog.Info()
	if err != nil {
		return nil, err
	}
	id, _ := info.ID()
	spec, err := BTFSpec(prog)
	if err != nil {
		return nil, err
	}
	g.programs[prog] = &extensionProgram{id: uint32(id), spec: spec}
	return spec, nil
}

func (g *ExtensionGuard) Check(prog *ebpf.Program, name string, allowSlot bool) error {
	if _, err := g.Spec(prog); err != nil {
		return err
	}
	p := g.programs[prog]
	return g.check(p, name, allowSlot, func() (string, error) {
		if p.entry == "" {
			entry, _, err := resolveEntryFunc(prog, p.id)
			if err != nil {
				return "", err
			}
			p.entry = entry
		}
		return p.entry, nil
	})
}

func (g *ExtensionGuard) check(p *extensionProgram, name string, allowSlot bool, resolveEntry func() (string, error)) error {
	// Only incoming freplace links require replacement or dispatcher checks.
	isTarget := false
	for _, edge := range g.edges {
		if edge.TargetID == p.id {
			isTarget = true
			break
		}
	}
	if !isTarget {
		return nil
	}
	var fn *btf.Func
	if err := p.spec.TypeByName(name, &fn); err != nil {
		return err
	}
	fid, err := p.spec.TypeID(fn)
	if err != nil {
		return err
	}
	if err := checkReplacement(g.edges, p.id, fid, name); err != nil {
		return err
	}
	if !allowSlot && fn.Linkage == btf.GlobalFunc {
		entry, err := resolveEntry()
		if err != nil {
			return err
		}
		if name != entry {
			return fmt.Errorf("program (id=%d) function %s may be a freplace slot; attaching would make a later freplace fail with EBUSY; use --allow-dispatcher-slot to override", p.id, name)
		}
	}
	return nil
}

// CheckReplacedFunc checks replacement and dispatcher slot safety.
func CheckReplacedFunc(prog *ebpf.Program, name string) error {
	g, err := NewExtensionGuard()
	if err != nil {
		return err
	}
	return g.Check(prog, name, false)
}

// ProgramHookType resolves an EXT adapter using this operation's link snapshot.
func (g *ExtensionGuard) ProgramHookType(prog *ebpf.Program) (ebpf.ProgramType, error) {
	info, err := prog.Info()
	if err != nil {
		return 0, err
	}
	id, _ := info.ID()
	return programHookType(uint32(id), info.Type, g.edges)
}
