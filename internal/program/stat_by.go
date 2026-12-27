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

// MaxStatEntries caps the requested number of key rows per map.
// Each slot has an additional permanent fallback row.
const MaxStatEntries = 1_000_000

const (
	defaultStatEntries = 16_384
	defaultHistEntries = 1_024
)

// ErrStatKeyUnresolved means a later program lacks the requested argument.
var ErrStatKeyUnresolved = fmt.Errorf("cannot resolve counter key")

// StatKeyLimitReached marks a follower diagnostic for one or more full tables.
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
	runtime   *runtimeKeys
	limited   []bool
	packet    codegen.ValueSlots
	limit     int
	truncated bool   // fixed startup keys exceeded the budget
	remaining *int64 // points into the shared array for dynamic keys
	keyIndex  int
	by        string
	highTag   bool
	member    string
	signed    bool
	keys      []map[StatKey]bool
	args      []attach.FuncParamInfo
	tags      *setmap.Definition
	warned    map[uint32]bool
}

// KeyLimit returns the effective key limit, excluding per-point fallback rows.
func (spec StatSpec) KeyLimit() int {
	if spec.By == "" || spec.MaxEntries != 0 {
		return spec.MaxEntries
	}
	if slices.Contains(spec.Forms, "hist") {
		return defaultHistEntries
	}
	return defaultStatEntries
}

func (plan *attachPlan) statGrouping(spec StatSpec, keyIndex int, targets []attach.Target, filters []filter.TargetFilters) (*statGrouping, error) {
	stage := plan.stages[0]
	if spec.MaxEntries < 0 || spec.MaxEntries > MaxStatEntries || spec.MaxEntries != 0 && spec.By == "" {
		return nil, fmt.Errorf("max_entries requires by KEY and a value from 1 to %d", MaxStatEntries)
	}
	if spec.By == "" {
		return nil, nil
	}
	limit := spec.KeyLimit()
	g := &statGrouping{limit: limit, remaining: new(int64(limit)), by: spec.By, keyIndex: keyIndex, keys: make([]map[StatKey]bool, len(targets))}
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
		if *g.remaining == 0 {
			g.truncated = true
			break
		}
		keys[key] = true
		*g.remaining--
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
func (run *statRun) prepareGroup(g *statGrouping, spec *ebpf.MapSpec) {
	g.configure(spec)
	g.limited = make([]bool, run.limit)
	following := run.limit > len(g.keys)
	// Bursts of atomic allocations can fail. Preallocate for fixed targets.
	if following {
		spec.Flags |= unix.BPF_F_NO_PREALLOC
	}
	if following || g.runtime != nil || g.tags != nil {
		capacity := g.limit
		if g.runtime == nil && g.tags == nil && g.by != "arg:site" {
			capacity = min(capacity, run.limit*(len(g.keys[0])-1))
		}
		spec.MaxEntries = uint32(run.limit + capacity)
	}
	if n := run.limit - len(g.keys); n > 0 {
		g.keys = append(g.keys, make([]map[StatKey]bool, n)...)
		if g.args != nil {
			g.args = append(g.args, make([]attach.FuncParamInfo, n)...)
		}
	}
}

// abandon removes the rows of a slot whose attach failed and gives back what
// was reserved for them. A failed slot is neither read nor used again.
func (run *statRun) abandon(slot int, maps, reads uint64) {
	for _, st := range run.tables {
		if st.sparse != nil {
			_ = st.table.Delete(uint32(slot))
		}
		if st.group == nil {
			continue
		}
		for k := range st.group.keys[slot] {
			if st.table.Delete(st.group.mapKey(slot, k)) == nil && !k.Other {
				atomic.AddInt64(st.group.remaining, 1)
			}
		}
		st.group.keys[slot] = nil
	}
	run.keepBudget(maps, reads)
}

// Resolve the keys and charge each new sparse row before touching any maps.
func (run *statRun) prepareFollower(slot int, t attach.Target, sites []uint32) error {
	for _, st := range run.tables {
		if st.sparse != nil {
			if _, _, err := run.reserve(st.sparse); err != nil {
				return err
			}
		}
		g := st.group
		if g == nil || g.args == nil {
			continue
		}
		p, err := g.resolveArg(t, strings.TrimPrefix(g.by, "arg:"))
		if err != nil {
			return fmt.Errorf("%w: %w", ErrStatKeyUnresolved, err)
		}
		if g.by == "arg:site" && len(sites) == 0 {
			return fmt.Errorf("%w: by arg:site: no sites for prog %d func %s", ErrStatKeyUnresolved, t.ProgID, t.FuncName)
		}
		g.args[slot] = p
	}
	return nil
}

// Copy the keys known at the last reading. In particular, do not walk a
// potentially large set while the loader is waiting for the observer.
func (run *statRun) initFollower(slot, source int, t attach.Target, sites []uint32) ([]int, error) {
	if err := run.prepareFollower(slot, t, sites); err != nil {
		return nil, err
	}
	var limited []int
	for i, st := range run.tables {
		if st.group == nil {
			if err := st.initSlot(slot); err != nil {
				return nil, err
			}
			continue
		}
		if err := st.seedFollower(slot, source, sites); err != nil {
			return nil, err
		}
		if st.group.limited[slot] {
			limited = append(limited, i+1)
		}
	}
	return limited, nil
}

// Known rows are reserved as a set. Dynamic rows are claimed individually
// by observers, so an empty budget here needs only the fallback.
func (st *statTable) seedFollower(slot, source int, sites []uint32) error {
	g := st.group
	keys := g.keys[source]
	if g.by == "arg:site" {
		// Stop as soon as we know the set would not fit.
		var full bool
		keys, full = siteKeys(sites, int(*g.remaining))
		if full {
			g.limited[slot] = true
		}
	}
	need := int64(len(keys) - 1)
	if g.runtime != nil {
		// A transient reservation can still be refunded. Only committed
		// rows can permanently limit a later observer.
		g.limited[slot] = atomic.LoadInt64(g.runtime.inserted) == int64(g.limit)
	} else {
		g.limited[slot] = g.limited[slot] || !g.reserveKeys(need)
	}
	switch {
	case g.limited[slot]:
		g.keys[slot] = map[StatKey]bool{{Other: true}: true}
		need = 0
	case g.by == "arg:site":
		g.keys[slot] = keys
	default:
		// Dynamic tables keep only other here. Their actual keys live in BPF.
		g.keys[slot] = maps.Clone(keys)
	}
	inserted, err := st.seedSlot(slot)
	// abandon gives back the rows actually inserted.
	if unused := need - int64(inserted); unused > 0 {
		atomic.AddInt64(g.remaining, unused)
	}
	return err
}

func (g *statGrouping) reserveKeys(n int64) bool {
	left := atomic.LoadInt64(g.remaining)
	if left <= 0 || n > left {
		return false
	}
	// Only fixed keys and tags reserve here, serialized by the probe.
	// The reader samples the balance without holding the follower lock.
	atomic.AddInt64(g.remaining, -n)
	return true
}

func (g *statGrouping) configure(spec *ebpf.MapSpec) {
	spec.Type, spec.KeySize, spec.MaxEntries = ebpf.PerCPUHash, 12, 0
	for _, keys := range g.keys {
		spec.MaxEntries += uint32(len(keys))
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
	p.statReadMu.Lock()
	defer p.statReadMu.Unlock()
	return p.refreshTags(false)
}

func (p *Probe) refreshTags(startup bool) ([]string, error) {
	run := p.plan.stat
	var warnings []string
	for _, st := range run.tables {
		w, err := st.refreshTags(p, startup)
		warnings = append(warnings, w...)
		if err != nil {
			return warnings, err
		}
	}
	return warnings, nil
}

func (st *statTable) refreshTags(p *Probe, startup bool) ([]string, error) {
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
	// Keep the set scan and sort outside the follower lock. An attach can
	// copy the last known keys between individual tag insertions.
	p.mu.Lock()
	next := p.plan.stat.next
	p.mu.Unlock()
	for i, keys := range g.keys[:next] {
		if keys == nil || g.limited[i] {
			continue
		}
		for _, tag := range ordered {
			k := StatKey{Value: int64(tag)}
			if keys[k] {
				continue
			}
			more, err := st.refreshTag(p, startup, i, k)
			if err != nil {
				return warnings, err
			}
			if !more {
				break
			}
		}
	}
	return warnings, nil
}

func (st *statTable) refreshTag(p *Probe, startup bool, i int, k StatKey) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if slot := p.plan.stat.slots[i]; !startup && (slot == nil || slot.observer == nil) {
		return false, nil
	}
	g := st.group
	if !g.reserveKeys(1) {
		return false, nil
	}
	if err := st.insert(i, k); err != nil {
		atomic.AddInt64(g.remaining, 1)
		return false, err
	}
	g.keys[i][k] = true
	return true, nil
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
	for _, v := range slices.Sorted(maps.Keys(names)) {
		g.addFixed(StatKey{Value: int64(v), Name: names[v]})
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
		var full bool
		g.keys[i], full = siteKeys(stage.StatSites[i], int(*g.remaining))
		g.truncated = g.truncated || full
		*g.remaining -= int64(len(g.keys[i]) - 1)
	}
	return nil
}

func siteKeys(sites []uint32, limit int) (map[StatKey]bool, bool) {
	keys := map[StatKey]bool{{Other: true}: true}
	for _, pc := range sites {
		key := StatKey{Value: int64(pc)}
		if len(keys) > limit && !keys[key] {
			return keys, true
		}
		keys[key] = true
	}
	return keys, false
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
