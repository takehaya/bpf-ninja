package main

import (
	"cmp"
	"fmt"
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
	order := []string{statFollow, statNoFollow, statReplaced, statSkipped}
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

// lookupSummary pairs the two points of one program before any table
// aggregation. A missing side has no count, even if the other side is zero.
type lookupSummary struct {
	Type       string     `json:"type"`
	Map        string     `json:"map"`
	ProgID     uint32     `json:"prog_id"`
	Points     []int      `json:"points"`
	State      string     `json:"state"`
	Hit        *statCount `json:"hit"`
	Miss       *statCount `json:"miss"`
	Rate       lookupRate `json:"hit_rate"`
	Incomplete bool       `json:"incomplete"`
	progs      []uint32
	names      lookupNames
}

type lookupRate struct {
	Total *float64 `json:"total"`
	Delta *float64 `json:"delta,omitempty"`
}

func hitRate(hit, miss *big.Int) *float64 {
	if hit == nil || miss == nil {
		return nil
	}
	n := new(big.Int).Add(hit, miss)
	if n.Sign() == 0 {
		return nil
	}
	rate, _ := new(big.Rat).SetFrac(hit, n).Float64()
	return &rate
}

func (s *lookupSummary) rates() {
	if s.State != statSkipped && s.Hit != nil && s.Miss != nil {
		s.Rate = lookupRate{hitRate(s.Hit.Total, s.Miss.Total), hitRate(s.Hit.Delta, s.Miss.Delta)}
	}
}

func (o *statOutput) lookups(r *statReading) []lookupSummary {
	if o.lookup == nil {
		return nil
	}
	var pairs []lookupSummary
	byProg := map[uint32]int{}
	for _, row := range r.rows {
		i, ok := byProg[row.progID]
		if !ok {
			i = len(pairs)
			byProg[row.progID] = i
			pairs = append(pairs, lookupSummary{Type: "lookup", Map: o.lookup.name, ProgID: row.progID, progs: []uint32{row.progID}})
		}
		p := &pairs[i]
		p.Points = append(p.Points, row.point)
		p.State = worseState(p.State, row.state)
		if o.lookup.roles[row.funcName] == "hit" {
			p.Hit, p.names.hit = addStatCounts(p.Hit, row.calls), p.names.hit+","+row.funcName
		} else {
			p.Miss, p.names.miss = addStatCounts(p.Miss, row.calls), p.names.miss+","+row.funcName
		}
		if row.state == statReplaced || row.misses != nil && row.misses.Total.Sign() > 0 || row.followGaps != nil && row.followGaps.Total.Sign() > 0 {
			p.Incomplete = true
		}
	}
	for i := range pairs {
		p := &pairs[i]
		p.rates()
		o.lookupNotice(p)
	}
	return pairs
}

func (o *statOutput) lookupNotice(p *lookupSummary) {
	if o.warned == nil {
		o.warned = map[uint32]string{}
	}
	reason := ""
	switch {
	case p.State == statSkipped:
		reason = "a lookup hook was skipped; hit rate is not available"
	case p.Hit == nil:
		reason = `no hit hook (add "lookup:any" to the rule's ops); hit rate is not available`
	case p.Miss == nil:
		reason = `no miss hook (add "lookup:any" to the rule's ops); hit rate is not available`
	case p.State == statReplaced:
		reason = "* hit rate excludes calls on the replacement program"
	case p.Incomplete:
		reason = "* hit rate may be inaccurate because of recursion_misses or follow gaps"
	}
	if reason != "" && o.warned[p.ProgID] != reason {
		_, _ = fmt.Fprintf(o.stderr, "stat: map %s in prog %d: %s\n", p.Map, p.ProgID, reason)
		o.warned[p.ProgID] = reason
	}
}

func sumLookups(pairs []lookupSummary) []lookupSummary {
	var out []lookupSummary
	byNames := map[lookupNames]int{}
	for _, p := range pairs {
		i, ok := byNames[p.names]
		if !ok {
			byNames[p.names] = len(out)
			out = append(out, p)
			continue
		}
		q := &out[i]
		q.Points = append(q.Points, p.Points...)
		q.progs = append(q.progs, p.ProgID)
		q.State = worseState(q.State, p.State)
		q.Incomplete = q.Incomplete || p.Incomplete
		q.Hit = addStatCounts(q.Hit, p.Hit)
		q.Miss = addStatCounts(q.Miss, p.Miss)
		if q.State == statSkipped {
			q.Rate = lookupRate{}
		} else {
			q.rates()
		}
	}
	return out
}

func rateCell(rate *float64, incomplete bool) string {
	if rate == nil {
		return "-"
	}
	s := fmt.Sprintf("%.2f%%", (*rate)*100)
	if incomplete {
		s += "*"
	}
	return s
}

func lookupTable(pairs []lookupSummary, sum bool) [][]string {
	if sum {
		pairs = sumLookups(pairs)
	}
	rows := [][]string{{"POINT", "PROG", "MAP", "STATE", "HIT", "DELTA", "MISS", "DELTA", "HIT%", "DELTA"}}
	for _, p := range pairs {
		state := p.State
		if sum && state == statSkipped {
			state += "*"
		}
		cells := []string{statIDs(p.Points), statIDs(p.progs), p.Map, state}
		cells = append(cells, p.Hit.cells()...)
		cells = append(cells, p.Miss.cells()...)
		rows = append(rows, append(cells, rateCell(p.Rate.Total, p.Incomplete), rateCell(p.Rate.Delta, p.Incomplete)))
	}
	return rows
}
