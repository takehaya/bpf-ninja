package main

import (
	"cmp"
	"math/big"
	"slices"
	"strconv"
	"strings"
)

// Keep the point readings intact for JSON and the final status. A nil
// count stays absent until at least one row contributes a measurement.
func addStatCounts(a, b *statCount) *statCount {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	if a.extreme != "" {
		total := a.Total
		if total == nil || b.Total != nil && (a.extreme == "min" && b.Total.Cmp(total) < 0 || a.extreme == "max" && b.Total.Cmp(total) > 0) {
			total = b.Total
		}
		return &statCount{extreme: a.extreme, Total: total, LostUpdates: addStatCounts(a.LostUpdates, b.LostUpdates), Negative: addStatCounts(a.Negative, b.Negative)}
	}
	if a.Buckets != nil {
		c := &statCount{Buckets: make([]*statCount, len(a.Buckets))}
		for i, bucket := range a.Buckets {
			c.Buckets[i] = addStatCounts(bucket, b.Buckets[i])
		}
		return c
	}
	c := &statCount{Total: new(big.Int).Add(a.Total, b.Total)}
	if a.Delta != nil && b.Delta != nil {
		c.Delta = new(big.Int).Add(a.Delta, b.Delta)
	}
	return c
}

func worseState(a, b string) string {
	order := []string{statFollow, statNoFollow, statReplaced, statGone, statSkipped}
	if slices.Index(order, b) > slices.Index(order, a) {
		return b
	}
	return a
}

type statGroup struct {
	points []int
	progs  []uint32
	statRowReading
}

func statIDs[T int | uint32](ids []T) string {
	labels := make([]string, len(ids))
	for i, id := range ids {
		labels[i] = strconv.FormatUint(uint64(id), 10)
	}
	return strings.Join(labels, ",")
}

func (g *statGroup) add(r statRowReading) {
	g.points = append(g.points, r.point)
	g.progs = append(g.progs, r.progID)
	g.funcName = r.funcName
	g.state = worseState(g.state, r.state)
	g.key, g.dynamic = r.key, r.dynamic
	g.addValues(r)
	g.misses = addStatCounts(g.misses, r.misses)
	g.noPacket = addStatCounts(g.noPacket, r.noPacket)
	g.followGaps = addStatCounts(g.followGaps, r.followGaps)
	g.followGapMs = addStatCounts(g.followGapMs, r.followGapMs)
}

func (g *statRowReading) addValues(r statRowReading) {
	g.calls = addStatCounts(g.calls, r.calls)
	if g.columns == nil && len(r.columns) > 0 {
		g.columns = make([]*statCount, len(r.columns))
		g.missing = make([]*statCount, len(r.columns))
	}
	for i, c := range r.columns {
		g.columns[i] = addStatCounts(g.columns[i], c)
		g.missing[i] = addStatCounts(g.missing[i], r.missing[i])
	}
}

func compareStatKeys(a, b statRowReading) int {
	switch {
	case a.key == nil && b.key == nil:
		return 0
	case a.key == nil:
		return -1
	case b.key == nil:
		return 1
	case a.key.Other != b.key.Other:
		if a.key.Other {
			return 1
		}
		return -1
	case a.dynamic && b.dynamic:
		if n := b.calls.Total.Cmp(a.calls.Total); n != 0 {
			return n
		}
		if n := cmp.Compare(a.key.High, b.key.High); n != 0 {
			return n
		}
		if a.key.Unsigned != b.key.Unsigned {
			if a.key.Unsigned {
				return 1
			}
			return -1
		}
		return cmp.Compare(a.key.Value, b.key.Value)
	default:
		return cmp.Compare(a.key.Value, b.key.Value)
	}
}

func tableGroups(rows []statRowReading, sum bool) []statGroup {
	var groups []statGroup
	// Labels may collide. Group on the numeric value, keeping zero, other
	// and the point total distinct.
	type id struct {
		fn           string
		keyed, other bool
		value        int64
		high         uint64
		unsigned     bool
	}
	index := map[id]int{}
	order := map[string]int{}
	for _, row := range rows {
		k := id{fn: row.funcName}
		if row.key != nil {
			k.keyed, k.other, k.value = true, row.key.Other, row.key.Value
			k.high, k.unsigned = row.key.High, row.key.Unsigned
		}
		i, ok := index[k]
		if !sum || !ok {
			i = len(groups)
			index[k] = i
			if row.key == nil {
				if _, seen := order[row.funcName]; !seen {
					order[row.funcName] = i
				}
			}
			groups = append(groups, statGroup{})
		}
		groups[i].add(row)
	}
	if sum {
		slices.SortStableFunc(groups, func(a, b statGroup) int {
			if n := cmp.Compare(order[a.funcName], order[b.funcName]); n != 0 {
				return n
			}
			return compareStatKeys(a.statRowReading, b.statRowReading)
		})
	}
	return groups
}
