// Package attach finds existing XDP programs on network interfaces.
package attach

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/takehaya/bpf-ninja/internal/hook"
	"github.com/takehaya/bpf-ninja/internal/hookabi"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
)

// ProgInfo holds information about an existing BPF program targeted
// by a probe. Type is the actual type; HookType selects the host adapter.
type ProgInfo struct {
	ProgID    uint32
	Program   *ebpf.Program
	FuncName  string // BTF-resolved entry function name
	IfaceName string
	Type      ebpf.ProgramType
	HookType  ebpf.ProgramType

	// Spec is the program's parsed BTF, cached by the Find* constructors
	// (parsing is the expensive part of BTFSpec) so downstream lookups —
	// target resolution, param extraction — don't re-parse per call.
	// May be nil for hand-built ProgInfos; use BTFSpecCached.
	Spec        *btf.Spec
	loadedFuncs *loadedFuncInfo
}

// BTFSpecCached returns the cached BTF spec, opening and caching it on
// first use for ProgInfos constructed without one.
func (p *ProgInfo) BTFSpecCached() (*btf.Spec, error) {
	if p.Spec != nil {
		return p.Spec, nil
	}
	spec, err := BTFSpec(p.Program)
	if err != nil {
		return nil, err
	}
	p.Spec = spec
	return spec, nil
}

// FindXDPProgramByID gets an XDP program or an EXT replacing an XDP function.
// Targets with other hook types are rejected.
func FindXDPProgramByID(progID uint32) (*ProgInfo, error) {
	info, err := FindBPFProgramByID(progID)
	if err != nil {
		return nil, err
	}
	if info.HookType != ebpf.XDP {
		_ = info.Program.Close()
		return nil, fmt.Errorf("program (id=%d) is %s, expected XDP", progID, info.Type)
	}
	return info, nil
}

type programLookupError struct {
	id  uint32
	err error
}

func (e *programLookupError) Error() string {
	if errors.Is(e.err, os.ErrNotExist) {
		return fmt.Sprintf("no loaded BPF program has ID %d", e.id)
	}
	return fmt.Sprintf("getting program (id=%d): %v", e.id, e.err)
}

func (e *programLookupError) Unwrap() error { return e.err }

// FindBPFProgramByID gets a supported packet program, including an attached
// EXT. The entry function and BTF always belong to the actual program.
func FindBPFProgramByID(progID uint32) (*ProgInfo, error) {
	prog, err := ebpf.NewProgramFromID(ebpf.ProgramID(progID))
	if err != nil {
		return nil, &programLookupError{progID, err}
	}

	progInfo, err := prog.Info()
	if err != nil {
		_ = prog.Close()
		return nil, fmt.Errorf("reading program info (id=%d): %w", progID, err)
	}
	progType := progInfo.Type
	hookType, err := ProgramHookType(progID, progType)
	if err != nil {
		_ = prog.Close()
		return nil, err
	}
	if _, ok := hook.ByProgramType(hookType); !ok {
		_ = prog.Close()
		return nil, fmt.Errorf("program (id=%d): %w", progID, hook.UnsupportedTypeError(hookType))
	}

	funcName, spec, err := resolveEntryFunc(prog, progID)
	if err != nil {
		_ = prog.Close()
		return nil, err
	}

	return &ProgInfo{
		ProgID:   progID,
		Program:  prog,
		FuncName: funcName,
		Type:     progType,
		HookType: hookType,
		Spec:     spec,
	}, nil
}

// ExistingXDP describes an XDP program already attached to an interface.
type ExistingXDP struct {
	ProgID uint32
	Mode   string // "skb", "driver", "offload", or "unknown"
}

// InterfaceState is what the --mode xdp startup path reads from a
// single netlink lookup: the kernel ifindex and any existing XDP
// attachment.
type InterfaceState struct {
	IfIndex  int
	Existing *ExistingXDP
}

// InspectInterface looks up the interface once and returns ifindex +
// any attached XDP, in a single LinkByName.
func InspectInterface(ifaceName string) (*InterfaceState, error) {
	link, err := netlink.LinkByName(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("interface %s not found: %w", ifaceName, err)
	}

	state := &InterfaceState{
		IfIndex: link.Attrs().Index,
	}
	if xdp := link.Attrs().Xdp; xdp != nil && xdp.Attached && xdp.ProgId != 0 {
		state.Existing = &ExistingXDP{
			ProgID: xdp.ProgId,
			Mode:   xdpAttachModeName(xdp.AttachMode),
		}
	}
	return state, nil
}

// xdpAttachModeName maps the IFLA_XDP_ATTACHED enum to a label.
// LinkXdp.Flags is the *request* flags (UPDATE_IF_NOEXIST/SKB_MODE/
// DRV_MODE bitfield) — not what mode is actually attached.
func xdpAttachModeName(mode uint32) string {
	switch mode {
	case nl.XDP_ATTACHED_DRV:
		return "driver"
	case nl.XDP_ATTACHED_SKB:
		return "skb"
	case nl.XDP_ATTACHED_HW:
		return "offload"
	default:
		return "unknown"
	}
}

// FindXDPProgram finds the existing XDP program on the given interface.
func FindXDPProgram(ifaceName string) (*ProgInfo, error) {
	nl, err := netlink.LinkByName(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("interface %s not found: %w", ifaceName, err)
	}

	xdp := nl.Attrs().Xdp
	if xdp == nil || xdp.ProgId == 0 {
		return nil, fmt.Errorf("no XDP program attached to %s", ifaceName)
	}

	prog, err := ebpf.NewProgramFromID(ebpf.ProgramID(xdp.ProgId))
	if err != nil {
		return nil, fmt.Errorf("getting XDP program (id=%d): %w", xdp.ProgId, err)
	}

	funcName, spec, err := resolveEntryFunc(prog, xdp.ProgId)
	if err != nil {
		_ = prog.Close()
		return nil, err
	}

	return &ProgInfo{
		ProgID:    xdp.ProgId,
		Program:   prog,
		FuncName:  funcName,
		IfaceName: ifaceName,
		Type:      ebpf.XDP,
		HookType:  ebpf.XDP,
		Spec:      spec,
	}, nil
}

// ProgTarget describes a program reachable from another program: a
// tail-call target in a PROG_ARRAY, or an XDP program attached to a
// CPUMAP / DEVMAP entry the program can bpf_redirect_map() into, or an EXT.
type ProgTarget struct {
	Via      string // "tailcall", "cpumap", "devmap", "devmap_hash", or "freplace"
	Key      uint32 // map key, or target BTF function ID for freplace
	MapID    uint32 // the map holding the entry; zero for freplace
	ProgID   uint32
	ProgName string
}

// ListReachablePrograms scans the maps referenced by prog for downstream
// programs: tail-call targets in PROG_ARRAY maps, plus XDP programs
// attached to CPUMAP / DEVMAP / DEVMAP_HASH entries (the redirect_map
// datapath), and live freplace links. Entries without an attached program
// are skipped.
func ListReachablePrograms(prog *ebpf.Program) ([]ProgTarget, error) {
	edges, err := extensionLinks()
	if err != nil {
		return nil, fmt.Errorf("listing freplace links: %w", err)
	}
	return listReachablePrograms(prog, edges)
}

func listReachablePrograms(prog *ebpf.Program, edges []extensionLink) ([]ProgTarget, error) {
	info, err := prog.Info()
	if err != nil {
		return nil, fmt.Errorf("getting program info: %w", err)
	}

	mapIDs, _ := info.MapIDs()

	var targets []ProgTarget
	cache := progNameCache{}
	for _, mapID := range mapIDs {
		m, err := ebpf.NewMapFromID(mapID)
		if err != nil {
			return nil, fmt.Errorf("opening map %d: %w", mapID, err)
		}

		found, err := scanMapForPrograms(m, mapID, cache)
		_ = m.Close()
		if err != nil {
			return nil, fmt.Errorf("scanning map %d: %w", mapID, err)
		}
		targets = append(targets, found...)
	}

	id, _ := info.ID()
	for _, edge := range edges {
		if edge.TargetID != uint32(id) {
			continue
		}
		target, err := resolveProgTarget("freplace", uint32(edge.FuncID), edge.ProgramID, cache)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		targets = append(targets, *target)
	}
	return targets, nil
}

// ReachableProgram is a program reachable from a root program, deduped so
// each program id appears once. Via/Keys/ParentID describe the first edge
// that reached it; Depth is its distance from the root (root children are
// depth 1). Keys collects every parent map key that reaches it (e.g. all
// per-CPU CPUMAP slots), sorted ascending.
type ReachableProgram struct {
	ProgID   uint32
	ProgName string
	Via      string
	MapID    uint32 // the map of the first edge; zero for freplace
	Keys     []uint32
	Maps     []MapKeys // the keys per map, in the order the maps were scanned
	Depth    int
	ParentID uint32
}

// MapKeys are the keys of one parent map that reach a program.
type MapKeys struct {
	MapID uint32
	Keys  []uint32
}

// WalkReachablePrograms transitively follows tail-call, freplace, and redirect-map
// edges from root, returning every reachable program deduped by id in
// breadth-first order. This descends through multi-stage dispatchers (e.g.
// cpu_dispatch -> CPUMAP -> entry_jump -> PROG_ARRAY -> handler), unlike
// ListReachablePrograms which only reports the direct (one-hop) targets.
// The root program is not closed; programs opened while descending are.
func WalkReachablePrograms(root *ebpf.Program, rootID uint32) ([]ReachableProgram, error) {
	edges, err := extensionLinks()
	if err != nil {
		return nil, fmt.Errorf("listing freplace links: %w", err)
	}
	type item struct {
		id    uint32
		prog  *ebpf.Program
		depth int
		owns  bool // close after scanning (children we opened by id)
	}

	visited := map[uint32]bool{rootID: true}
	var out []ReachableProgram
	queue := []item{{id: rootID, prog: root, depth: 0}}
	defer func() {
		for _, it := range queue {
			if it.owns && it.prog != nil {
				_ = it.prog.Close()
			}
		}
	}()

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]

		targets, err := listReachablePrograms(cur.prog, edges)
		if cur.owns {
			_ = cur.prog.Close()
		}
		if err != nil {
			return nil, fmt.Errorf("walking program id=%d: %w", cur.id, err)
		}

		for _, g := range groupTargets(targets) {
			if visited[g.ProgID] {
				continue
			}
			visited[g.ProgID] = true

			g.Depth = cur.depth + 1
			g.ParentID = cur.id
			out = append(out, g)

			child, err := ebpf.NewProgramFromID(ebpf.ProgramID(g.ProgID))
			if err != nil {
				continue // recorded, but can't descend into it
			}
			queue = append(queue, item{id: g.ProgID, prog: child, depth: cur.depth + 1, owns: true})
		}
	}

	return out, nil
}

// MatchProgramsByName resolves human-readable program names to program IDs
// against the reachable set of a root program, so a target can be picked by
// name instead of a numeric ID. The candidate pool is the root plus every
// reachable node; rootName/reachable names come from the kernel, which
// truncates program names to 15 chars (BPF_OBJ_NAME_LEN-1). A requested
// name matches a candidate when they are equal, or when the candidate is at
// the truncation length (>=15) and is a prefix of the requested name (so a
// full name like "upf_capture_point_dl" matches the truncated
// "upf_capture_poi"). A shorter candidate must match exactly, so an
// untruncated short name cannot falsely prefix a different program's name.
//
// Each requested name must resolve to exactly one program. An ambiguous
// name (several candidates) or an unknown one returns an error naming the
// candidates / the available names, so the caller can disambiguate.
func MatchProgramsByName(rootID uint32, rootName string, reachable []ReachableProgram, names []string) ([]uint32, error) {
	cands := []progCand{{rootID, rootName}}
	for _, r := range reachable {
		cands = append(cands, progCand{r.ProgID, r.ProgName})
	}

	var out []uint32
	seen := map[uint32]bool{}
	for _, want := range names {
		var hits []progCand
		for _, c := range cands {
			if c.name == "" {
				continue
			}
			// Exact match, or a prefix match only when the candidate is at
			// the kernel truncation limit (>=15). Gating the prefix branch on
			// length mirrors the BTF-func matcher below and avoids a genuinely
			// short name (e.g. "xdp_pass") falsely matching a longer requested
			// name for a different program.
			if c.name == want || (len(c.name) >= 15 && strings.HasPrefix(want, c.name)) {
				hits = append(hits, c)
			}
		}
		switch len(hits) {
		case 0:
			return nil, fmt.Errorf("no reachable program matches name %q; available: %s", want, availableNames(cands))
		case 1:
			if !seen[hits[0].id] {
				seen[hits[0].id] = true
				out = append(out, hits[0].id)
			}
		default:
			var ids []string
			for _, h := range hits {
				ids = append(ids, fmt.Sprintf("%q(id=%d)", h.name, h.id))
			}
			return nil, fmt.Errorf("program name %q is ambiguous, matches: %s (select by -p <id>)", want, strings.Join(ids, ", "))
		}
	}
	return out, nil
}

// ResolveXDPTargetsByName resolves --prog-name values into attach targets:
// it finds the interface's root XDP program, walks its reachable tree, maps
// the names to program IDs, and opens each matched program. It owns the
// whole transaction so callers never juggle program handles on a partial
// failure — on any error every handle opened here (including the root) is
// closed. The returned ProgInfos are the caller's to close on success.
func ResolveXDPTargetsByName(ifaceName string, names []string) ([]*ProgInfo, error) {
	root, err := FindXDPProgram(ifaceName)
	if err != nil {
		return nil, err
	}
	pi, err := root.Program.Info()
	if err != nil {
		_ = root.Program.Close()
		return nil, fmt.Errorf("getting root program info: %w", err)
	}
	reachable, err := WalkReachablePrograms(root.Program, root.ProgID)
	if err != nil {
		_ = root.Program.Close()
		return nil, err
	}
	ids, err := MatchProgramsByName(root.ProgID, pi.Name, reachable, names)
	if err != nil {
		_ = root.Program.Close()
		return nil, err
	}

	var infos []*ProgInfo
	rootUsed := false
	for _, id := range ids {
		if id == root.ProgID {
			infos = append(infos, root)
			rootUsed = true
			continue
		}
		info, err := FindXDPProgramByID(id)
		if err != nil {
			for _, prev := range infos {
				if prev != root {
					_ = prev.Program.Close()
				}
			}
			_ = root.Program.Close()
			return nil, err
		}
		infos = append(infos, info)
	}
	if !rootUsed {
		_ = root.Program.Close()
	}
	return infos, nil
}

// progCand is one (id, name) candidate for name-based program matching.
type progCand struct {
	id   uint32
	name string
}

// availableNames lists the distinct non-empty candidate names for an error.
func availableNames(cands []progCand) string {
	seen := map[string]bool{}
	var names []string
	for _, c := range cands {
		if c.name != "" && !seen[c.name] {
			seen[c.name] = true
			names = append(names, c.name)
		}
	}
	return strings.Join(names, ", ")
}

// groupTargets collapses one program's direct targets by (via, program id),
// merging the map keys so a program reached through many slots (e.g. a
// per-CPU CPUMAP) becomes a single entry with all keys. Maps keeps which
// map each key belongs to.
func groupTargets(targets []ProgTarget) []ReachableProgram {
	type gk struct {
		via string
		id  uint32
	}
	var order []gk
	byKey := map[gk]*ReachableProgram{}
	for _, t := range targets {
		k := gk{t.Via, t.ProgID}
		g, ok := byKey[k]
		if !ok {
			g = &ReachableProgram{ProgID: t.ProgID, ProgName: t.ProgName, Via: t.Via, MapID: t.MapID}
			byKey[k] = g
			order = append(order, k)
		}
		g.Keys = append(g.Keys, t.Key)
		i := slices.IndexFunc(g.Maps, func(m MapKeys) bool { return m.MapID == t.MapID })
		if i < 0 {
			i = len(g.Maps)
			g.Maps = append(g.Maps, MapKeys{MapID: t.MapID})
		}
		g.Maps[i].Keys = append(g.Maps[i].Keys, t.Key)
	}
	out := make([]ReachableProgram, 0, len(order))
	for _, k := range order {
		g := byKey[k]
		slices.Sort(g.Keys)
		for i := range g.Maps {
			slices.Sort(g.Maps[i].Keys)
		}
		out = append(out, *g)
	}
	return out
}

// scanMapForPrograms extracts program targets from a single map, routing
// on its type. Non-dispatch maps yield nothing.
func scanMapForPrograms(m *ebpf.Map, mapID ebpf.MapID, cache progNameCache) ([]ProgTarget, error) {
	mapInfo, err := m.Info()
	if err != nil {
		return nil, fmt.Errorf("getting map %d info: %w", mapID, err)
	}

	switch mapInfo.Type {
	case ebpf.ProgramArray:
		return scanProgArray(m, mapID, cache)
	case ebpf.CPUMap:
		return scanRedirectMap(m, mapID, "cpumap", mapInfo.KeySize, mapInfo.ValueSize, cache)
	case ebpf.DevMap:
		return scanRedirectMap(m, mapID, "devmap", mapInfo.KeySize, mapInfo.ValueSize, cache)
	case ebpf.DevMapHash:
		return scanRedirectMap(m, mapID, "devmap_hash", mapInfo.KeySize, mapInfo.ValueSize, cache)
	default:
		return nil, nil
	}
}

// scanProgArray reads tail-call targets from a PROG_ARRAY. Values are the
// target program IDs. Array-backed maps enumerate every slot, so unset
// entries surface as id 0 and are skipped.
func scanProgArray(m *ebpf.Map, mapID ebpf.MapID, cache progNameCache) ([]ProgTarget, error) {
	var targets []ProgTarget
	var key, val uint32
	iter := m.Iterate()
	for iter.Next(&key, &val) {
		if val == 0 {
			continue // empty tail-call slot
		}
		t, err := resolveProgTarget("tailcall", key, val, cache)
		if err != nil {
			return nil, err
		}
		t.MapID = uint32(mapID)
		targets = append(targets, *t)
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("iterating program array map %d: %w", mapID, err)
	}
	return targets, nil
}

// scanRedirectMap reads the downstream XDP program attached to each
// CPUMAP / DEVMAP entry. Both bpf_cpumap_val and bpf_devmap_val lay out
// the attached program id as the u32 at offset 4 (a union bpf_prog after
// a leading u32 qsize / ifindex). Maps created before that field existed
// have a 4-byte value and carry no program.
//
// CPUMAP, DEVMAP and DEVMAP_HASH all use 4-byte u32 keys (the kernel
// enforces key_size == 4); any other key width is an unexpected layout we
// don't decode. The value is read as a byte buffer sized from map info so
// a shorter (pre-attached-program) layout carries no program.
func scanRedirectMap(m *ebpf.Map, mapID ebpf.MapID, via string, keySize, valueSize uint32, cache progNameCache) ([]ProgTarget, error) {
	const progIDOffset = 4
	if keySize != 4 || valueSize < progIDOffset+4 {
		return nil, nil
	}

	var targets []ProgTarget
	var key uint32
	val := make([]byte, int(valueSize))
	iter := m.Iterate()
	for iter.Next(&key, &val) {
		progID := binary.NativeEndian.Uint32(val[progIDOffset : progIDOffset+4])
		if progID == 0 {
			continue // entry has no attached program
		}
		t, err := resolveProgTarget(via, key, progID, cache)
		if err != nil {
			return nil, err
		}
		t.MapID = uint32(mapID)
		targets = append(targets, *t)
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("iterating %s map %d: %w", via, mapID, err)
	}
	return targets, nil
}

// progNameCache memoizes program id -> name so a single scan doesn't
// re-open the same program once per map entry. Maps that point many keys
// at one program (per-CPU CPUMAPs, repeated tail-call slots) otherwise
// cost one bpf_prog_get_fd_by_id + BPF_OBJ_GET_INFO syscall pair each.
type progNameCache map[uint32]string

func (c progNameCache) name(progID uint32) (string, error) {
	if n, ok := c[progID]; ok {
		return n, nil
	}
	prog, err := ebpf.NewProgramFromID(ebpf.ProgramID(progID))
	if err != nil {
		return "", err
	}
	defer func() { _ = prog.Close() }()

	info, err := prog.Info()
	if err != nil {
		return "", err
	}
	c[progID] = info.Name
	return info.Name, nil
}

// resolveProgTarget resolves the target program's name (via the cache).
func resolveProgTarget(via string, key, progID uint32, cache progNameCache) (*ProgTarget, error) {
	name, err := cache.name(progID)
	if err != nil {
		return nil, fmt.Errorf("resolving %s target (id=%d): %w", via, progID, err)
	}
	return &ProgTarget{
		Via:      via,
		Key:      key,
		ProgID:   progID,
		ProgName: name,
	}, nil
}

// FuncInfo holds metadata about a BTF function in a BPF program.
type FuncInfo struct {
	Name         string
	Linkage      string // "static", "global", "extern"
	Availability FuncAvailability
}

// FuncParamInfo holds metadata about a function parameter from BTF.
type FuncParamInfo struct {
	Name     string   // Parameter name from BTF
	Index    int      // 0-based index in the parameter list
	Size     uint32   // Size in bytes
	Signed   bool     // true if signed integer
	Bool     bool     // has BTF boolean encoding
	Kind     string   // Pointer kind (ptr-struct/ptr-union/ptr); empty for integers
	TypeName string   // Pointee name
	Type     btf.Type // Original parameter type, from the target BTF
	Deref    bool     // Resolved member expression
	Offset   uint32   // Byte offset from pointer for a resolved member; within the argument, without Deref, for status.flags
	// ThroughOpaque is set on a resolved member whose path crosses a
	// hookabi.Opaque (bpf_*) struct, named or anonymous. It can be filtered
	// on but is never recorded.
	ThroughOpaque bool
	// VoidSize is the byte size of an untyped const void * key or value,
	// taken from a generated hook's key_size / value_size decl tag (see
	// internal/hookabi). Zero when the pointee has a BTF type, no tag is
	// present, or the function is not a generated hook.
	VoidSize uint32
	// RetSize is the width in bytes of a generated call hook's u64 ret when
	// the callee's integer result is narrower (the ret_size decl tag); its
	// upper bytes are not part of the result, so Size and Signed already
	// describe the result (RetSize and RetSigned). Zero otherwise.
	RetSize uint32
	// RetSigned marks a generated call result as signed (hookabi.RetSignedTag).
	RetSigned bool
	// StatusWord marks a generated hook's u64 status argument, which is
	// (u32)ret | flags << 32 and so has the fields status.ret and status.flags.
	StatusWord bool
}

// IsGeneratedHook reports whether funcName in spec carries the hook tag
// inject-run writes on every hook it generates (hookabi.HookTag).
func IsGeneratedHook(spec *btf.Spec, funcName string) bool {
	var fn *btf.Func
	if err := spec.TypeByName(funcName, &fn); err != nil {
		return false
	}
	return slices.Contains(fn.Tags, hookabi.HookTag)
}

// GetFuncParams returns the function parameters for the given function from BTF.
// Named integers and pointers after the first context argument
// are returned. Pointer members are resolved against these same BTF types.
func GetFuncParams(prog *ebpf.Program, funcName string) ([]FuncParamInfo, error) {
	spec, err := BTFSpec(prog)
	if err != nil {
		return nil, err
	}
	return GetFuncParamsFromSpec(spec, funcName)
}

// GetFuncParamsFromSpec extracts function parameters from a BTF spec.
func GetFuncParamsFromSpec(spec *btf.Spec, funcName string) ([]FuncParamInfo, error) {
	params, _, err := funcParamsFromSpec(spec, funcName)
	return params, err
}

// Keep enum parameters separate so only argument sums can select them.
func funcParamsFromSpec(spec *btf.Spec, funcName string) (params, enums []FuncParamInfo, err error) {
	var fn *btf.Func
	if err := spec.TypeByName(funcName, &fn); err != nil {
		return nil, nil, fmt.Errorf("function %q not found in BTF: %w", funcName, err)
	}

	proto, ok := fn.Type.(*btf.FuncProto)
	if !ok {
		return nil, nil, fmt.Errorf("function %q has unexpected type %T (expected FuncProto)", funcName, fn.Type)
	}

	src := paramSource{fn: fn}
	// Size tags are trusted only on hooks inject-run generated.
	if slices.Contains(fn.Tags, hookabi.HookTag) {
		src.voidSize = hookabi.SizeTags(fn.Tags)
	}
	for i, p := range proto.Params {
		// Skip first parameter (xdp_md/xdp_buff pointer)
		if i == 0 {
			continue
		}

		// Unwrap qualifiers and typedefs to get the underlying type
		underlying := btf.UnderlyingType(p.Type)

		// Only named parameters can be selected.
		// Unnamed parameters can't be targeted by --arg-filter.
		if p.Name == "" {
			continue
		}
		if ptr, ok := underlying.(*btf.Pointer); ok {
			params = append(params, src.pointerParam(i, p, ptr))
			continue
		}
		if e, ok := underlying.(*btf.Enum); ok && validScalarWidth(e.Size) {
			enums = append(enums, FuncParamInfo{Name: p.Name, Index: i, Size: e.Size, Signed: e.Signed})
			continue
		}
		intType, ok := underlying.(*btf.Int)
		if !ok || !validScalarWidth(intType.Size) {
			continue
		}
		params = append(params, src.intParam(i, p, intType))
	}

	return params, enums, nil
}

// paramSource is the function GetFuncParamsFromSpec describes the parameters
// of. voidSize holds the sizes its decl tags give (hookabi.SizeTags), nil
// unless the function is a generated hook.
type paramSource struct {
	fn       *btf.Func
	voidSize map[string]uint32
}

// pointerParam describes parameter p at index i, a pointer. On a generated
// hook an untyped pointer takes its size, and ret its type, from the tags.
func (s paramSource) pointerParam(i int, p btf.FuncParam, ptr *btf.Pointer) FuncParamInfo {
	kind := "ptr"
	target := btf.UnderlyingType(ptr.Target)
	switch target.(type) {
	case *btf.Struct:
		kind = "ptr-struct"
	case *btf.Union:
		kind = "ptr-union"
	}
	typeName := target.TypeName()
	if kind == "ptr" {
		typeName = ArgTypeName(ptr.Target)
	}
	info := FuncParamInfo{Name: p.Name, Index: i, Size: 8, Kind: kind, TypeName: typeName, Type: p.Type}
	if _, isVoid := target.(*btf.Void); isVoid {
		info.VoidSize = s.voidSize[p.Name]
		if p.Name == "ret" && s.voidSize != nil {
			typeRet(&info, hookabi.RetType(s.fn.Tags))
		}
	}
	return info
}

// intParam describes parameter p at index i, an integer. On a generated hook
// status is the status word and a u64 ret narrows to the tagged result width.
func (s paramSource) intParam(i int, p btf.FuncParam, intType *btf.Int) FuncParamInfo {
	info := FuncParamInfo{
		Name:       p.Name,
		Index:      i,
		Size:       intType.Size,
		Signed:     intType.Encoding&btf.Signed != 0,
		Bool:       intType.Encoding&btf.Bool != 0,
		StatusWord: p.Name == "status" && intType.Size == 8 && slices.Contains(s.fn.Tags, hookabi.HookTag),
	}
	if p.Name == "ret" && intType.Size == 8 && s.voidSize != nil {
		// Helper results use the full register. Only narrow kernel
		// function results also need a width tag.
		if n := s.voidSize["ret"]; n == 1 || n == 2 || n == 4 {
			info.RetSize, info.Size = n, n
		}
		info.RetSigned = slices.Contains(s.fn.Tags, hookabi.RetSignedTag)
		if info.RetSize != 0 || info.RetSigned {
			info.Signed = info.RetSigned
		}
	}
	return info
}

func validScalarWidth(size uint32) bool {
	return size == 1 || size == 2 || size == 4 || size == 8
}

// typeRet gives a generated call hook's const void *ret the kernel type
// its ret_type decl tag names (RetPointee), so that its members resolve as
// an argument's do. Without the tag, or when the kernel BTF lacks the type,
// ret stays untyped: a null test only.
func typeRet(info *FuncParamInfo, name string) {
	if name == "" {
		return
	}
	typ := RetPointee(name)
	if typ == nil {
		return
	}
	info.Type, info.TypeName, info.Kind = &btf.Pointer{Target: typ}, name, "ptr-struct"
	if _, ok := typ.(*btf.Union); ok {
		info.Kind = "ptr-union"
	}
}

// BTFSpec opens the BTF handle for a loaded program and returns its spec.
func BTFSpec(prog *ebpf.Program) (*btf.Spec, error) {
	if prog == nil {
		return nil, errors.New("no loaded program handle")
	}
	handle, err := prog.Handle()
	if err != nil {
		return nil, fmt.Errorf("BTF unavailable: %w", err)
	}
	defer func() { _ = handle.Close() }()

	spec, err := handle.Spec(nil)
	if err != nil {
		return nil, fmt.Errorf("reading BTF: %w", err)
	}
	return spec, nil
}

// ListFuncs returns all BTF FUNCs with availability from a fresh func_info read.
// Use ProgInfo.ListFuncs to cache BTF and func_info across calls.
func ListFuncs(prog *ebpf.Program) ([]FuncInfo, error) {
	return (&ProgInfo{Program: prog}).ListFuncs()
}

// ValidateSubfunc checks that the given function name exists in the program's BTF.
// If the function is not found, the error message includes a list of available functions.
func ValidateSubfunc(prog *ebpf.Program, progID uint32, funcName string) error {
	spec, err := BTFSpec(prog)
	if err != nil {
		return fmt.Errorf("program (id=%d): %w", progID, err)
	}
	return ValidateSubfuncFromSpec(spec, progID, funcName)
}

// ValidateSubfuncFromSpec validates a subfunction name against a BTF spec.
func ValidateSubfuncFromSpec(spec *btf.Spec, progID uint32, funcName string) error {
	var fn *btf.Func
	if err := spec.TypeByName(funcName, &fn); err == nil {
		return nil
	}

	funcs, ferr := ListFuncsFromSpec(spec)
	if ferr != nil {
		return fmt.Errorf("function %q not found in program (id=%d) BTF (also failed to list functions: %v)", funcName, progID, ferr)
	}
	var names []string
	for _, f := range funcs {
		names = append(names, f.Name)
	}
	return fmt.Errorf(
		"function %q not found in program (id=%d) BTF; available functions: %v",
		funcName, progID, names,
	)
}

// ListFuncsFromSpec collects function entries from a BTF spec.
func ListFuncsFromSpec(spec *btf.Spec) ([]FuncInfo, error) {
	var funcs []FuncInfo
	for typ, err := range spec.All() {
		if err != nil {
			return funcs, err
		}
		if f, ok := typ.(*btf.Func); ok {
			funcs = append(funcs, FuncInfo{
				Name:    f.Name,
				Linkage: f.Linkage.String(),
			})
		}
	}
	return funcs, nil
}

// resolveEntryFunc resolves the entry function name from the program's BTF.
//
// fentry/fexit requires BTF, so this function errors if BTF is unavailable
// or the function name cannot be unambiguously resolved.
//
// Resolution order:
//  1. Exact match: prog.Info().Name matches a btf.Func
//  2. Prefix match: prog name is truncated (>=15 chars, BPF_OBJ_NAME_LEN limit)
//     and a btf.Func starts with that prefix — but only if exactly one matches
//  3. Single Func: BTF has exactly one Func entry
//  4. Error: ambiguous or no match
func resolveEntryFunc(prog *ebpf.Program, progID uint32) (string, *btf.Spec, error) {
	info, err := prog.Info()
	if err != nil {
		return "", nil, fmt.Errorf("program id=%d: getting info: %w", progID, err)
	}
	progName := info.Name

	spec, err := BTFSpec(prog)
	if err != nil {
		return "", nil, fmt.Errorf("program %q (id=%d): %w", progName, progID, err)
	}

	// 1. Exact match
	var fn *btf.Func
	if err := spec.TypeByName(progName, &fn); err == nil {
		return fn.Name, spec, nil
	}

	// Collect all Func entries
	var funcs []string
	for typ, err := range spec.All() {
		if err != nil {
			break
		}
		if f, ok := typ.(*btf.Func); ok && f.Linkage != btf.ExternFunc {
			funcs = append(funcs, f.Name)
		}
	}

	if len(funcs) == 0 {
		return "", nil, fmt.Errorf("program %q (id=%d): no btf.Func found in BTF", progName, progID)
	}

	// 2. Prefix match (prog name may be truncated to 15 chars by kernel)
	if len(progName) >= 15 {
		var matches []string
		for _, name := range funcs {
			if strings.HasPrefix(name, progName) {
				matches = append(matches, name)
			}
		}
		if len(matches) == 1 {
			return matches[0], spec, nil
		}
		if len(matches) > 1 {
			return "", nil, fmt.Errorf(
				"program %q (id=%d): ambiguous BTF function name (truncated prog name matches %d funcs: %v)",
				progName, progID, len(matches), matches,
			)
		}
	}

	// 3. Single Func
	if len(funcs) == 1 {
		return funcs[0], spec, nil
	}

	// 4. Ambiguous
	return "", nil, fmt.Errorf(
		"program %q (id=%d): cannot resolve entry function from BTF (%d candidates: %v)",
		progName, progID, len(funcs), funcs,
	)
}
