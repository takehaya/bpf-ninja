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
	moreKeys int
	points   []int
	progs    []uint32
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

func tableGroups(rows []statRowReading) []statGroup {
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
		if !ok {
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
	slices.SortStableFunc(groups, func(a, b statGroup) int {
		if n := cmp.Compare(order[a.funcName], order[b.funcName]); n != 0 {
			return n
		}
		return compareStatKeys(a.statRowReading, b.statRowReading)
	})
	return groups
}

func (g statGroup) label(by string) string {
	if g.moreKeys > 0 {
		return "(" + strconv.Itoa(g.moreKeys) + " more)"
	}
	return statKeyLabel(by, g.key)
}

// Within each point (or summed function) the total comes first and
// other comes last. Neither competes for a place among the top keys.
func (o *statOutput) textGroups(rows []statRowReading) []statGroup {
	size := len(rows)
	group := func(i int) statGroup {
		r := rows[i]
		return statGroup{statRowReading: r}
	}
	if o.sumProgs {
		groups := tableGroups(rows)
		size = len(groups)
		group = func(i int) statGroup { return groups[i] }
	}
	var shown []statGroup
	for start := 0; start < size; {
		total := group(start)
		if !o.sumProgs {
			total.points, total.progs = []int{total.point}, []uint32{total.progID}
		}
		shown = append(shown, total)
		end := start + 1
		for end < size && group(end).key != nil {
			end++
		}
		if end > start+1 {
			shown = appendKeys(shown, end-start-1, o.top, func(i int) statGroup {
				g := group(start + 1 + i)
				if !o.sumProgs {
					g.points, g.progs = total.points, total.progs
				}
				return g
			})
		}
		start = end
	}
	return shown
}

func appendKeys(shown []statGroup, size, top int, group func(int) statGroup) []statGroup {
	total := shown[len(shown)-1]
	n := size
	if group(n - 1).key.Other {
		n--
	}
	// Dynamic keys already have this order. Keep numeric ties stable for
	// fixed keys as well, without changing the original JSON reading.
	var order []int
	if n > 1 && !group(0).dynamic {
		order = make([]int, n)
		for i := range order {
			order[i] = i
		}
		slices.SortStableFunc(order, func(a, b int) int { return group(b).calls.Total.Cmp(group(a).calls.Total) })
	}
	limit := n
	if top > 0 && top < n-1 {
		limit = top
	}
	rest := statGroup{points: total.points, progs: total.progs, moreKeys: n - limit}
	rest.funcName, rest.state = total.funcName, total.state
	for i := range n {
		k := i
		if order != nil {
			k = order[i]
		}
		if i < limit {
			shown = append(shown, group(k))
		} else {
			rest.addValues(group(k).statRowReading)
		}
	}
	if rest.moreKeys > 0 {
		shown = append(shown, rest)
	}
	if n < size {
		shown = append(shown, group(n))
	}
	return shown
}
