package program

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/setmap"
	"github.com/takehaya/bpf-ninja/pkg/kunai/ast"
	"github.com/takehaya/bpf-ninja/pkg/kunai/codegen"
	"golang.org/x/sys/unix"
)

// StatKeyLimit bounds distinct keys per point and table, excluding other.
const StatKeyLimit = 1024
const statRunKeyLimit = 16384 // across all grouped tables, excluding other

// ErrStatKeyUnresolved means a later program lacks the requested argument.
var ErrStatKeyUnresolved = fmt.Errorf("cannot resolve counter key")

// StatKeyLimitReached marks a follower diagnostic for the whole run.
const StatKeyLimitReached = "stat key row limit reached"

// StatKey identifies one breakdown row within a point. Zero is a real key.
type StatKey struct {
	Value          int64  `json:"value"`
	Name           string `json:"name,omitempty"`
	Other          bool   `json:"-"`
	High           uint64 `json:"value_hi,omitempty"`
	Wide, Unsigned bool   `json:"-"`
	Address        string `json:"address,omitempty"`
}

// The three words match the BTF key and the stores in emitLookup.
func (k StatKey) words(slot int) [3]uint32 {
	if k.Other {
		return [3]uint32{uint32(slot), 1, 0}
	}
	return [3]uint32{uint32(slot), 0, uint32(k.Value)}
}

type statGrouping struct {
	runtime  *runtimeKeys
	limited  []bool
	packet   codegen.ValueSlots
	limit    int
	keyIndex int
	by       string
	highTag  bool
	member   string
	signed   bool
	keys     []map[StatKey]bool
	args     []attach.FuncParamInfo
	tags     *setmap.Definition
	warned   map[uint32]bool
}

func (plan *attachPlan) statGrouping(spec StatSpec, keyIndex int, targets []attach.Target, filters []filter.TargetFilters) (*statGrouping, error) {
	stage := plan.stages[0]
	if spec.By == "" {
		return nil, nil
	}
	limit := StatKeyLimit
	if slices.Contains(spec.Forms, "hist") {
		limit = 128
	}
	g := &statGrouping{limit: limit, by: spec.By, keyIndex: keyIndex, keys: make([]map[StatKey]bool, len(targets))}
	for i := range targets {
		g.keys[i] = map[StatKey]bool{{Other: true}: true}
	}
	switch {
	case spec.By == "action":
		if !stage.IsFexit || stage.RawReturn {
			return nil, fmt.Errorf("by action needs --mode exit without --func")
		}
		g.member, g.signed = "action", true
		actions := plan.hook.FexitCaps().Lang.Action
		if len(actions) == 0 {
			return nil, fmt.Errorf("by action: no named actions for %s", plan.hook.Kind)
		}
		g.addActions(actions)
	case spec.By == "arg:site":
		return g, g.addSites(stage, targets)
	case spec.By == "arg:status.ret":
		return g, g.addStatus(targets)
	case strings.HasPrefix(spec.By, "arg:"):
		g.runtime = &runtimeKeys{}
		g.member = "argument"
		for _, t := range targets {
			if err := g.bindArg(t, spec.By[4:]); err != nil {
				return nil, err
			}
		}
	case spec.Field != nil:
		return g, g.addField(spec, plan.comp[0].out.Values)
	case strings.HasPrefix(spec.By, "@"):
		name := spec.By[1:]
		if err := plan.comp[0].selectStatTag(name, filters); err != nil {
			return nil, err
		}
		g.highTag = plan.comp[0].slots.tagSets[1] == name
		g.member, g.tags, g.warned = "tag_"+name, plan.comp[0].slots.sets[name].def, map[uint32]bool{}
	default:
		return nil, fmt.Errorf("by %s is not supported yet", spec.By)
	}
	return g, nil
}

func (g *statGrouping) addFixed(key StatKey) {
	for _, keys := range g.keys {
		if len(keys) <= g.limit {
			keys[key] = true
		}
	}
}

func (g *statGrouping) bindArg(t attach.Target, name string) error {
	p, err := g.resolveArg(t, name)
	if err == nil {
		g.args = append(g.args, p)
	}
	return err
}

func (g *statGrouping) resolveArg(t attach.Target, name string) (attach.FuncParamInfo, error) {
	p, err := t.ResolveStatArg(name)
	if err != nil {
		return p, fmt.Errorf("by arg:%s: prog %d func %s: %w", name, t.ProgID, t.FuncName, err)
	}
	if g.runtime != nil {
		if p.Bool || p.Size != 1 && p.Size != 2 && p.Size != 4 && p.Size != 8 {
			return p, fmt.Errorf("by arg:%s requires an integer or enum of 1, 2, 4 or 8 bytes", name)
		}
		return p, nil
	}
	if !t.Generated || p.Deref || p.Bool || p.Size != 4 || p.Signed != g.signed {
		return p, fmt.Errorf("by arg:%s requires a generated hook with that argument (prog %d func %s)", name, t.ProgID, t.FuncName)
	}
	return p, nil
}

// A plain capture exports the last lookup's tag. Reserve its low word
// before assigning table tags, including when the same set serves both.
func (c compiledStage) keepCaptureTag(filters []filter.TargetFilters) error {
	if c.slots == nil {
		return nil
	}
	if n := len(c.pktRefs); n != 0 {
		return c.slots.keepTag(c.pktRefs[n-1])
	}
	var last string
	for i, tf := range filters {
		name := ""
		if n := len(tf.Sets); n != 0 {
			name = tf.Sets[n-1].SetName
		}
		if i > 0 && name != last {
			return fmt.Errorf("capture with counters needs the same last set for every target")
		}
		last = name
	}
	if last != "" {
		return c.slots.keepTag(last)
	}
	return nil
}

// Both kinds of set lookups share tagSlot. Exactly one must supply the tag.
func (c compiledStage) selectStatTag(name string, filters []filter.TargetFilters) error {
	if c.slots == nil || c.slots.sets[name] == nil {
		return fmt.Errorf("by @%s needs --set %s=PATH", name, name)
	}
	switch c.slots.sets[name].def.TagWidth() {
	case 1, 2, 4, 8:
	default:
		return fmt.Errorf("by @%s requires a 1, 2, 4 or 8 byte tag", name)
	}
	packet := slices.Contains(c.pktRefs, name)
	if len(filters) == 0 {
		filters = []filter.TargetFilters{{}}
	}
	for _, tf := range filters {
		n := 0
		if packet {
			n++
		}
		for _, s := range tf.Sets {
			if s.SetName == name {
				n++
			}
		}
		if n == 0 {
			return fmt.Errorf("by @%s: use the set in the filter (field in @%s) or --arg-filter @%s", name, name, name)
		}
		if n > 1 {
			return fmt.Errorf("by @%s: the set is looked up more than once, so its tag is ambiguous", name)
		}
	}
	return c.slots.keepTag(name)
}

// Reserve space for other independently of the key budget. Only materialize
// the rows for observers we actually attach. Failed slots are never reused.
func (run *statRun) prepareGroup(g *statGrouping, spec *ebpf.MapSpec) error {
	g.configure(spec)
	for _, keys := range g.keys {
		*run.keyRows -= int64(len(keys) - 1)
	}
	if *run.keyRows < 0 {
		return fmt.Errorf("startup keys exceed the run limit of %d rows", statRunKeyLimit)
	}
	g.limited = make([]bool, run.limit)
	// With a fixed set of points preallocate even for dynamic keys.
	// A burst of new keys can exhaust the memory available for atomic allocations.
	if run.limit > len(g.keys) {
		spec.Flags |= unix.BPF_F_NO_PREALLOC
	}
	if run.limit > len(g.keys) || g.runtime != nil {
		spec.MaxEntries = uint32(run.limit + min(statRunKeyLimit, run.limit*g.limit))
	}
	if n := run.limit - len(g.keys); n > 0 {
		g.keys = append(g.keys, make([]map[StatKey]bool, n)...)
		if g.args != nil {
			g.args = append(g.args, make([]attach.FuncParamInfo, n)...)
		}
	}
	return nil
}

// Copy the keys known at the last reading. In particular, do not walk a
// potentially large set while the loader is waiting for the observer.
func (run *statRun) initFollower(slot, source int, t attach.Target, sites []uint32) (bool, error) {
	for _, st := range run.tables {
		g := st.group
		if g == nil || g.args == nil {
			continue
		}
		p, err := g.resolveArg(t, strings.TrimPrefix(g.by, "arg:"))
		if err != nil {
			return false, fmt.Errorf("%w: %w", ErrStatKeyUnresolved, err)
		}
		if g.by == "arg:site" && len(sites) == 0 {
			return false, fmt.Errorf("%w: by arg:site: no sites for prog %d func %s", ErrStatKeyUnresolved, t.ProgID, t.FuncName)
		}
		g.args[slot] = p
	}
	need := 0
	for _, st := range run.tables {
		g := st.group
		if g == nil || g.runtime != nil {
			continue
		}
		if g.by == "arg:site" {
			// A reload can move, add or remove calls to the same hook.
			g.keys[slot] = g.siteKeys(sites)
			need += len(g.keys[slot]) - 1
		} else {
			need += len(g.keys[source]) - 1
		}
	}
	return run.seedFollower(slot, source, need)
}

func (run *statRun) seedFollower(slot, source, need int) (bool, error) {
	limited := !run.reserveKeys(int64(need))
	unused := need
	for _, st := range run.tables {
		var err error
		if g := st.group; g != nil {
			g.limited[slot] = limited
			if limited || g.runtime != nil {
				g.keys[slot] = map[StatKey]bool{{Other: true}: true}
			} else if g.by != "arg:site" {
				g.keys[slot] = maps.Clone(g.keys[source])
			}
			var inserted int
			inserted, err = st.seedSlot(slot)
			unused -= inserted
		} else {
			err = st.initSlot(slot)
		}
		if err != nil {
			// The slot and all inserted rows are permanent, even on failure.
			if !limited && unused > 0 {
				atomic.AddInt64(run.keyRows, int64(unused))
			}
			return false, err
		}
	}
	return limited, nil
}

// Userspace seeds and BPF insertions draw from the same remaining count.
func (run *statRun) reserveKeys(n int64) bool {
	for {
		left := atomic.LoadInt64(run.keyRows)
		if left <= 0 || n > left {
			return false
		}
		if atomic.CompareAndSwapInt64(run.keyRows, left, left-n) {
			return true
		}
	}
}

func (g *statGrouping) configure(spec *ebpf.MapSpec) {
	spec.Type, spec.KeySize, spec.MaxEntries = ebpf.PerCPUHash, 12, 0
	for _, keys := range g.keys {
		n := len(keys)
		if g.tags != nil {
			n = g.limit + 1
		}
		spec.MaxEntries += uint32(n)
	}
	u32 := spec.Key
	value := u32
	if g.signed {
		value = &btf.Int{Name: "__s32", Size: 4, Encoding: btf.Signed}
	}
	if g.runtime != nil {
		spec.KeySize = 24
		value = &btf.Array{Type: &btf.Int{Name: "__u64", Size: 8}, Index: u32, Nelems: 2}
	}
	spec.Key = &btf.Struct{Name: "ninja_stat_key", Size: spec.KeySize, Members: []btf.Member{
		{Name: "target", Type: u32}, {Name: "other", Type: u32, Offset: 32}, {Name: g.member, Type: value, Offset: 64},
	}}
}

func (st *statTable) insert(slot int, k StatKey) error {
	// cilium/ebpf pads a short per-CPU slice with zeros. Never reset a live row.
	key := st.group.mapKey(slot, k)
	err := st.table.Update(key, st.initial, ebpf.UpdateNoExist)
	// A burst of inserts into a non-preallocated per-CPU hash can
	// temporarily exhaust the kernel's allocator. Give it time to refill
	// before failing the attach. Never wait in the observer itself.
	for retry := 0; retry < 3 && errors.Is(err, unix.ENOMEM); retry++ {
		time.Sleep(time.Millisecond)
		err = st.table.Update(key, st.initial, ebpf.UpdateNoExist)
	}
	if err != nil {
		return fmt.Errorf("adding counter key %v in slot %d: %w", k, slot, err)
	}
	return nil
}

func (st *statTable) seed() error {
	for slot := range st.group.keys {
		if _, err := st.seedSlot(slot); err != nil {
			return err
		}
	}
	return nil
}

// Return the number of budgeted rows inserted, including on partial failure.
func (st *statTable) seedSlot(slot int) (int, error) {
	inserted := 0
	for k := range st.group.keys[slot] {
		if err := st.insert(slot, k); err != nil {
			return inserted, err
		}
		if !k.Other {
			inserted++
		}
	}
	return inserted, nil
}

// RefreshStatTags rescans the named set once per reading. Keep old keys even
// after deletion so totals never decrease. Calls before insertion stay in other.
func (p *Probe) RefreshStatTags() ([]string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.plan.stat.refreshTags(false)
}

func (run *statRun) refreshTags(startup bool) ([]string, error) {
	var warnings []string
	for _, st := range run.tables {
		w, err := st.refreshTags(run, startup)
		warnings = append(warnings, w...)
		if err != nil {
			return warnings, err
		}
	}
	return warnings, nil
}

func (st *statTable) refreshTags(run *statRun, startup bool) ([]string, error) {
	g := st.group
	if g == nil || g.tags == nil {
		return nil, nil
	}
	infos, err := g.tags.TagInfos()
	if err != nil {
		return nil, fmt.Errorf("reading %s tags: %w", g.by, err)
	}
	tags := map[uint32]bool{}
	var warnings []string
	for _, info := range infos {
		tags[info.Tag] = true
		if info.State != setmap.StateActive && !g.warned[info.Tag] {
			warnings = append(warnings, fmt.Sprintf("stat: %s tag %d has an inactive entry (capped or finalized), calls for that entry are excluded", g.by, info.Tag))
			g.warned[info.Tag] = true
		}
	}
	ordered := slices.Sorted(maps.Keys(tags))
	for i, keys := range g.keys[:run.next] {
		if slot := run.slots[i]; !startup && (slot == nil || slot.observer == nil) {
			continue
		}
		for _, tag := range ordered {
			if keys == nil || g.limited[i] || len(keys) > g.limit {
				break
			}
			k := StatKey{Value: int64(tag)}
			if keys[k] {
				continue
			}
			if !run.reserveKeys(1) {
				return warnings, nil
			}
			if err := st.insert(i, k); err != nil {
				atomic.AddInt64(run.keyRows, 1)
				return warnings, err
			}
			keys[k] = true
		}
	}
	return warnings, nil
}

// Reuse the packet set key buffer after all membership checks. A miss retries
// with (slot, 1, 0), which was inserted before attachment and is never removed.
func (g *statGrouping) emitLookup(fd, slot int, collapse bool, suffix string) asm.Instructions {
	if g.runtime != nil {
		return g.emitRuntimeLookup(fd, slot, suffix)
	}
	const base = pktSetKeyFloor
	var ins asm.Instructions
	switch {
	case g.packet.Present != 0:
		// The key follows all packet sums. Force an absent value outside
		// the unsigned field range, so it misses even when zero is a key.
		i := g.keyIndex
		ins = asm.Instructions{
			asm.LoadMem(asm.R3, asm.R10, g.packet.Offsets[i], asm.DWord),
			asm.LoadMem(asm.R2, asm.R10, g.packet.Present, asm.DWord),
			asm.JSet.Imm(asm.R2, 1<<i, "stat_key"+suffix),
			asm.Mov.Imm(asm.R3, -1),
		}
	case g.tags != nil:
		ins = asm.Instructions{asm.LoadMem(asm.R3, asm.R10, tagSlot, asm.DWord)}
		if g.highTag {
			ins = append(ins, asm.RSh.Imm(asm.R3, 32))
		}
	case g.args != nil:
		a := g.args[slot]
		ins = asm.Instructions{asm.LoadMem(asm.R2, asm.R10, -48, asm.DWord)}
		ins = append(ins, emitIntArgLoad(asm.R2, a.Index, a.Offset, a.Size, a.Signed)...)
	default:
		ins = savedReturnFetcher{collapseNonZero: collapse}.EmitFetch(asm.R3)
	}
	lookup := asm.Instructions{asm.LoadMapPtr(asm.R1, fd), asm.Mov.Reg(asm.R2, asm.R10), asm.Add.Imm(asm.R2, int32(base)), asm.FnMapLookupElem.Call()}
	ins = append(ins, asm.StoreImm(asm.R10, base, int64(slot), asm.Word).WithSymbol("stat_key"+suffix), asm.StoreImm(asm.R10, base+4, 0, asm.Word), asm.StoreMem(asm.R10, base+8, asm.R3, asm.Word))
	ins = append(ins, lookup...)
	ins = append(ins, asm.JNE.Imm(asm.R0, 0, "stat_found"+suffix), asm.StoreImm(asm.R10, base+4, 1, asm.Word), asm.StoreImm(asm.R10, base+8, 0, asm.Word))
	ins = append(ins, lookup...)
	return append(ins, asm.JEq.Imm(asm.R0, 0, "exit"), asm.Mov.Imm(asm.R1, 1).WithSymbol("stat_found"+suffix), asm.StoreXAdd(asm.R0, asm.R1, asm.DWord))
}

func (g *statGrouping) addActions(actions map[string]int32) {
	// If two names alias a verdict, pick the first spelling deterministically.
	names := map[int32]string{}
	for name, v := range actions {
		if old, ok := names[v]; !ok || name < old {
			names[v] = name
		}
	}
	for v, name := range names {
		g.addFixed(StatKey{Value: int64(v), Name: name})
	}
}

func (g *statGrouping) addSites(stage Stage, targets []attach.Target) error {
	g.member = "arg_site"
	for i, t := range targets {
		if len(stage.StatSites) != len(targets) || len(stage.StatSites[i]) == 0 {
			return fmt.Errorf("by arg:site: no sites for prog %d func %s", t.ProgID, t.FuncName)
		}
		if err := g.bindArg(t, "site"); err != nil {
			return err
		}
		g.keys[i] = g.siteKeys(stage.StatSites[i])
	}
	return nil
}

func (g *statGrouping) siteKeys(sites []uint32) map[StatKey]bool {
	keys := map[StatKey]bool{{Other: true}: true}
	for _, pc := range sites {
		if len(keys) > g.limit {
			break
		}
		keys[StatKey{Value: int64(pc)}] = true
	}
	return keys
}

// statErrnoName uses the same names for status.ret and signed call results.
func statErrnoName(v int64) string {
	switch {
	case v == -524:
		return "ENOTSUPP" // kernel-only, absent from the userspace table
	case v >= -133 && v < 0:
		return unix.ErrnoName(unix.Errno(-v))
	}
	return ""
}

func (g *statGrouping) addStatus(targets []attach.Target) error {
	g.member, g.signed = "arg_status_ret", true
	for _, t := range targets {
		if err := g.bindArg(t, "status.ret"); err != nil {
			return err
		}
	}
	g.addFixed(StatKey{Value: 0})
	for n := int64(1); n <= 133; n++ {
		g.addFixed(StatKey{Value: -n, Name: statErrnoName(-n)})
	}
	g.addFixed(StatKey{Value: -524, Name: statErrnoName(-524)})
	return nil
}

func (g *statGrouping) addField(spec StatSpec, values codegen.ValueSlots) error {
	width := values.MaxFieldBits[g.keyIndex]
	if spec.Field.Kind != ast.ArithField {
		return fmt.Errorf("by %s requires a packet field", spec.By)
	}
	g.packet = values
	g.member = "packet_" + strings.Join(spec.Field.Field.Parts, "_")
	if width > 8 {
		g.runtime = &runtimeKeys{width: width, protocol: values.Protocols[g.keyIndex]}
		return nil
	}
	// A layer quantified {0,0} has no resolved value. Only other can match.
	if width > 0 {
		for i := 0; i < 1<<width; i++ {
			g.addFixed(StatKey{Value: int64(i)})
		}
	}
	return nil
}
