package main

import (
	"fmt"
	"os"
	"sync"
	"sync/atomic"

	"github.com/takehaya/bpf-ninja/internal/setmap"
)

// tagCounter accumulates one tag's output bytes across every shard.
// Shards cache the pointer next to their writer, so the write path only
// touches the atomics — never the byteCaps map.
type tagCounter struct {
	bytes  atomic.Uint64
	limit  atomic.Uint64 // per-entry cap from the set value (0 = uncapped); refreshed each poll cycle
	capped atomic.Bool
}

// byteCaps is the shared state behind per-entry byte caps (`set add ...
// max-bytes=N`) and the aggregate --max-bytes. The aggregate limit is
// fixed at startup; per-tag limits come from the set entries and are
// refreshed from the live maps each poll cycle (~1s), so caps added or
// raised at runtime take effect. capped is one-way: raising a limit
// after a tag capped does not resume it.
//
// The record only carries a u32 tag, so a cap is effectively per TAG:
// entries sharing a tag share one budget, reduced deterministically by
// effectiveLimits (an uncapped entry dominates, else the largest cap).
//
// Accounting is deliberately approximate: bytes are added per same-tag
// run after a successful WriteBatch, so a tag can overshoot its cap by
// at most one ringbuf batch per shard (issue #86 tolerates this).
type byteCaps struct {
	perTag     bool // split-by-tag with sets: per-entry caps may apply
	totalLimit uint64
	total      atomic.Uint64

	mu   sync.Mutex // guards all tags map access (insert, lookup, iteration)
	tags map[uint32]*tagCounter
}

// newByteCaps returns nil when nothing can cap so callers can nil-guard
// the hot path exactly like the count > 0 pattern.
func newByteCaps(perTag bool, total uint64) *byteCaps {
	if !perTag && total == 0 {
		return nil
	}
	return &byteCaps{
		perTag:     perTag,
		totalLimit: total,
		tags:       map[uint32]*tagCounter{},
	}
}

// counterFor returns the shared counter for tag, creating it on first
// sight. Called once per (shard, tag) — the shard caches the result.
func (c *byteCaps) counterFor(tag uint32) *tagCounter {
	c.mu.Lock()
	defer c.mu.Unlock()
	ctr := c.tags[tag]
	if ctr == nil {
		ctr = &tagCounter{}
		c.tags[tag] = ctr
	}
	return ctr
}

// effectiveLimits reduces a snapshot to one deterministic limit per
// tag. Map iteration order is unstable, so entries sharing a tag must
// not race on "last seen wins": an uncapped entry (0) makes the whole
// tag uncapped (0 = no limit, the most permissive), otherwise the
// largest cap wins. Tag 0 is excluded.
func effectiveLimits(infos []setmap.TagInfo) map[uint32]uint64 {
	limits := map[uint32]uint64{}
	for _, in := range infos {
		if in.Tag == 0 {
			continue
		}
		cur, seen := limits[in.Tag]
		switch {
		case !seen:
			limits[in.Tag] = in.MaxBytes
		case cur == 0 || in.MaxBytes == 0:
			limits[in.Tag] = 0
		case in.MaxBytes > cur:
			limits[in.Tag] = in.MaxBytes
		}
	}
	return limits
}

// refreshLimits pulls the snapshot's effective per-tag caps into the
// tag counters (0 = uncapped, including legacy layouts).
func (c *byteCaps) refreshLimits(infos []setmap.TagInfo) {
	for tag, lim := range effectiveLimits(infos) {
		c.counterFor(tag).limit.Store(lim)
	}
}

// addTag adds n output bytes to ctr and returns true exactly once, on
// the transition to capped (so the caller can log it once).
func (c *byteCaps) addTag(ctr *tagCounter, n uint64) bool {
	total := ctr.bytes.Add(n)
	if lim := ctr.limit.Load(); lim > 0 && total >= lim {
		return ctr.capped.CompareAndSwap(false, true)
	}
	return false
}

// addTotal adds n bytes to the aggregate counter and reports whether the
// --max-bytes limit has been reached (always false when that limit is
// off).
func (c *byteCaps) addTotal(n uint64) bool {
	return c.total.Add(n) >= c.totalLimit && c.totalLimit > 0
}

func (c *byteCaps) totalReached() bool {
	return c.totalLimit > 0 && c.total.Load() >= c.totalLimit
}

// cappedTags returns every tag whose cap has been reached, for the
// lifecycle tick's parking pass.
func (c *byteCaps) cappedTags() []uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	var tags []uint32
	for tag, ctr := range c.tags {
		if ctr.capped.Load() {
			tags = append(tags, tag)
		}
	}
	return tags
}

// isCapped reports whether the tag's counter reached its cap.
func (c *byteCaps) isCapped(tag uint32) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	ctr := c.tags[tag]
	return ctr != nil && ctr.capped.Load()
}

// unionTagInfos collects the value of every entry currently present in
// the given sets — the poll loop's single ~1s snapshot feeding limit
// refresh, the exit decision, and the finalizer's active-tag union.
func unionTagInfos(sets []*setmap.Set) ([]setmap.TagInfo, error) {
	var infos []setmap.TagInfo
	for _, s := range sets {
		in, err := s.Def.TagInfos()
		if err != nil {
			return nil, fmt.Errorf("set @%s: %w", s.Name, err)
		}
		infos = append(infos, in...)
	}
	return infos, nil
}

// seedCapLimits takes the startup snapshot of the set entries: it seeds
// the per-entry cap limits from it and warns on stderr about caps this
// run cannot enforce.
func seedCapLimits(sets []*setmap.Set, caps *byteCaps, exitWhenCapped bool) {
	infos, err := unionTagInfos(sets)
	if err != nil {
		if caps != nil && caps.perTag {
			fmt.Fprintf(os.Stderr, "warning: reading set map entries: %v (per-entry caps start unenforced)\n", err)
		}
		return
	}
	perTagOn := caps != nil && caps.perTag
	if perTagOn {
		caps.refreshLimits(infos)
	}
	hasCapEntry := anyCapEntry(infos)
	if hasCapEntry && !perTagOn {
		fmt.Fprintf(os.Stderr, "warning: set entries carry max-bytes caps, but per-entry caps are only enforced with --split-by-tag on a cap-capable map layout — they will be ignored in this run\n")
	}
	if exitWhenCapped && !hasCapEntry {
		if perTagOn {
			fmt.Fprintf(os.Stderr, "warning: no set entry currently carries max-bytes; --exit-when-capped will not trigger until one is added\n")
		} else {
			fmt.Fprintf(os.Stderr, "warning: no attached set layout can carry max-bytes (plain tag value); --exit-when-capped can never trigger in this run — recreate the map with the default --value layout to use per-entry caps\n")
		}
	}
}

// anyCapEntry reports whether a tagged entry of the snapshot carries a
// max-bytes cap.
func anyCapEntry(infos []setmap.TagInfo) bool {
	for _, in := range infos {
		if in.Tag != 0 && in.MaxBytes > 0 {
			return true
		}
	}
	return false
}

// activeTags reduces a TagInfo snapshot to the distinct non-zero tags
// with at least one ACTIVE entry — the union the finalizer's quiesce
// logic runs against (a parked entry is equivalent to a deleted one).
func activeTags(infos []setmap.TagInfo) []uint32 {
	seen := map[uint32]bool{}
	var tags []uint32
	for _, in := range infos {
		if in.Tag != 0 && in.State == setmap.StateActive && !seen[in.Tag] {
			seen[in.Tag] = true
			tags = append(tags, in.Tag)
		}
	}
	return tags
}
