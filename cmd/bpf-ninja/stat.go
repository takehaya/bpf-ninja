package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/hook"
	"github.com/takehaya/bpf-ninja/internal/program"
	"github.com/takehaya/bpf-ninja/internal/record"
)

// A --stat run counts matching calls, optionally capturing them with -w. Every
// (program, function) pair is an observation point with a row of its own,
// including the pairs of programs loaded later and the pairs that could not
// be attached: a missing row could be read as a count of 0.

// Row states.
const (
	statFollow   = "follow"   // attached; the same hook of later programs is attached too
	statNoFollow = "nofollow" // attached; a reload of the program stops the count
	statReplaced = "replaced" // the interface now runs another XDP program
	statGone     = "gone"     // released by stat reattach, final counts retained
	statSkipped  = "skipped"  // attach failed, possibly after counting
)

// statProbe is the part of program.Probe a counting run uses; tests replace
// it.
type statProbe interface {
	AttachStatFollower(site int, t attach.Target, tf filter.TargetFilters, rec *record.Layout) (int, []attach.TargetDiagnostic, error)
	DetachFollowers(progID uint32)
	ObserverLinks(progID uint32) int
	ReadStat(slot int) ([]program.StatSample, error)
	Quiesce() error
	Close() error
}

// statRow is one observation point. point, slot, progID and funcName do not
// change. The follow manager changes the rest of the first group from its own
// goroutine, under statRows.mu; the counters belong to the reader.
type statRow struct {
	point, slot int
	progID      uint32
	funcName    string
	state       string
	skipReason  string
	hook        bool // the function is a hook inject-run generated
	limited     bool // at least one grouped table has only other
	follower    bool // the program was loaded after the start
	replaced    bool // the interface switched to an uncovered program
	pending     bool // the program's attach results or gaps are still pending
	gaps, gapMs uint64

	additional []statRow
	keys       map[program.StatKey]*statValues
	statValues
	noPacket, misses        statCounter
	followGaps, followGapMs statCounter
}

// A key has no observer metadata or follow counters of its own.
type statValues struct {
	calls            statCounter
	columns, missing []statCounter
}

// followed reports whether the row is of a function the run follows, which has
// follow gaps to show.
func (r *statRow) followed() bool { return r.follower || r.state == statFollow }

// Copy the follow state without copying any live counters.
func (r *statRow) visible() statRow {
	return statRow{state: r.state, replaced: r.replaced, skipReason: r.skipReason, gaps: r.gaps, gapMs: r.gapMs, follower: r.follower}
}

// statCounter accumulates a value that is counted per CPU and never reset. The
// change of each CPU is taken modulo 2^64 and added up without a limit, so the
// total stays right when one CPU's count wraps.
type statCounter struct {
	buckets        []statCounter
	negative, lost *statCounter
	signed         bool
	last           []uint64
	total, delta   big.Int
}

// update takes the next reading, one value per CPU.
func (c *statCounter) update(values []uint64) {
	if c.last == nil {
		c.last = make([]uint64, len(values))
	}
	c.delta.SetUint64(0)
	for i, v := range values {
		// Subtract modulo 2^64 first. A negative change on one CPU
		// must be sign-extended before adding the other CPUs.
		d := v - c.last[i]
		if c.signed {
			c.delta.Add(&c.delta, big.NewInt(int64(d)))
		} else {
			c.delta.Add(&c.delta, new(big.Int).SetUint64(d))
		}
	}
	c.last = values
	c.total.Add(&c.total, &c.delta)
}

// statRows is the table of a run. Rows are only added, so a point is its row's
// index plus one.
type statRows struct {
	columns []statColumn
	more    []statTableRequest
	stderr  io.Writer

	mu   sync.Mutex
	rows []*statRow
	// overLimit counts the functions of later programs that found no free
	// slot. They have no row.
	overLimit   int
	lostUpdates bool
	injected    bool
	warned      map[int]bool
	failures    map[int]int64
}

func (s *statRows) addLocked(r *statRow) *statRow {
	r.point = len(s.rows) + 1
	s.initColumns(r)
	s.rows = append(s.rows, r)
	return r
}

func (s *statRows) initColumns(r *statRow) {
	r.columns = make([]statCounter, len(s.columns))
	r.missing = make([]statCounter, len(s.columns))
	for _, t := range s.more {
		r.additional = append(r.additional, statRow{point: r.point, slot: r.slot, progID: r.progID, funcName: r.funcName, statValues: statValues{columns: make([]statCounter, len(t.columns)), missing: make([]statCounter, len(t.columns))}})
	}
}

// addInitial adds the rows of the targets selected at the start: first the
// functions the resolver skipped, then each target, attached in the slot of
// its index or refused.
func (s *statRows) addInitial(resolved []attach.TargetDiagnostic, targets []attach.Target, refused []attach.TargetDiagnostic, attached []int, follow bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range resolved {
		if d.Skipped {
			s.addLocked(&statRow{progID: d.ProgID, funcName: d.FuncName, state: statSkipped, skipReason: d.String()})
		}
	}
	isAttached := map[int]bool{}
	for _, i := range attached {
		isAttached[i] = true
	}
	for i, t := range targets {
		r := &statRow{slot: i, progID: t.ProgID, funcName: t.FuncName, state: statNoFollow, hook: t.Generated}
		if follow && t.Generated {
			r.state = statFollow
		}
		if !isAttached[i] {
			r.state = statSkipped
			for _, d := range refused {
				if d.Skipped && d.ProgID == t.ProgID && d.FuncName == t.FuncName {
					r.skipReason = d.String()
				}
			}
		}
		s.addLocked(r)
	}
}

// printStartNotices says on stderr what is easy to misread in the rows of the
// start.
func (s *statRows) printStartNotices() {
	for _, r := range s.rows {
		at := fmt.Sprintf("stat: point %d: prog %d func %s", r.point, r.progID, r.funcName)
		if r.state == statNoFollow {
			_, _ = fmt.Fprintf(s.stderr, "%s: not following reloads; if the program is replaced, counting stops\n", at)
		}
		if r.state != statSkipped && r.hook {
			_, _ = fmt.Fprintf(s.stderr, "%s is a hook: CALLS counts calls, and one packet can call a hook several times\n", at)
		}
	}
}

func (s *statRows) followerRowLocked(progID uint32, funcName string) *statRow {
	for _, r := range s.rows {
		if r.follower && r.progID == progID && r.funcName == funcName {
			return r
		}
	}
	return nil
}

// followerAttached adds the row of a function of a later program. It is not
// shown until programObserved.
func (s *statRows) followerAttached(t attach.Target, slot int, limited bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.addLocked(&statRow{slot: slot, limited: limited, progID: t.ProgID, funcName: t.FuncName, state: statFollow, hook: true, follower: true, pending: true})
}

// programObserved shows the rows of a later program once every one of its
// functions was attached or refused and its gaps are known.
func (s *statRows) programObserved(progID uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	warned := false
	for _, r := range s.rows {
		if r.progID != progID || !r.pending {
			continue
		}
		r.pending = false
		if r.limited && r.state != statSkipped {
			if !warned {
				_, _ = fmt.Fprintf(s.stderr, "stat: prog %d: %s, affected tables count only other. Increase max_entries after the key\n", progID, program.StatKeyLimitReached)
				warned = true
			}
		} else if r.state != statSkipped {
			_, _ = fmt.Fprintf(s.stderr, "stat: func %s: now also counting prog %d; rows of earlier programs stay and may stop increasing\n", r.funcName, progID)
		}
	}
}

// followGap adds a gap of the follow manager to the row of its function. Any
// gap but a late attach leaves the function unobserved, so its row becomes
// skipped, also when a rollback detached it again.
func (s *statRows) followGap(progID uint32, funcName, reason string, ms uint64, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if errors.Is(err, program.ErrStatSlotsUsed) {
		s.overLimit++
		return
	}
	if funcName == followUnknownFunc {
		_, _ = fmt.Fprintf(s.stderr, "stat: the follow gap of prog %d belongs to no row; it is only in the status\n", progID)
		return
	}
	r := s.followerRowLocked(progID, funcName)
	if r == nil {
		r = s.addLocked(&statRow{progID: progID, funcName: funcName, hook: true, follower: true, pending: true, state: statSkipped})
	}
	r.gaps++
	r.gapMs += ms
	if reason != gapLate {
		r.state, r.skipReason = statSkipped, fmt.Sprintf("%s: %v", reason, err)
	}
}

// A preloaded replacement is outside the poller's range. For newer IDs
// wait until following has stopped before deciding a hook is uncovered.
func (rd *statReader) checkReplacement(final bool) {
	if rd.replacement == nil {
		return
	}
	id := rd.replacement()
	if id == 0 {
		return
	}
	s := rd.rows
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.rows {
		switch {
		case r.state == statNoFollow:
			r.replaced = true
		case !r.follower && r.state == statFollow && (final || id <= rd.boundaryID):
			f := s.followerRowLocked(id, r.funcName)
			if f == nil || f.state != statFollow {
				r.replaced = true
			}
		}
	}
}

// statProbeFollower lets the follow manager attach a later program to a slot
// and a row of its own, where a capture shares the first target's site.
type statProbeFollower struct {
	statProbe
	rows *statRows
}

func (p statProbeFollower) AttachFollower(site int, t attach.Target, tf filter.TargetFilters, rec *record.Layout) ([]attach.TargetDiagnostic, error) {
	slot, notes, err := p.AttachStatFollower(site, t, tf, rec)
	if err == nil {
		n := len(notes)
		notes = slices.DeleteFunc(notes, func(d attach.TargetDiagnostic) bool { return d.Reason == program.StatKeyLimitReached })
		p.rows.followerAttached(t, slot, len(notes) != n)
	}
	return notes, err
}

// statReading is a copy of the rows as one reading left them.
type statReading struct {
	at time.Time
	// interval is the time since the reading before this one; there is no
	// change to show without one.
	interval time.Duration
	hasPrev  bool
	rows     []statRowReading
	more     [][]statRowReading
}

// statRowReading is one row of a reading. The counters are nil in a row that never
// counted, noPacket where a call cannot end without a packet, and the follow gaps
// where the function is not followed.
type statRowReading struct {
	point, slot       int
	progID            uint32
	funcName          string
	state, skipReason string

	dynamic                 bool
	key                     *program.StatKey
	calls, noPacket, misses *statCount
	columns, missing        []*statCount
	followGaps, followGapMs *statCount
}

// statCount is a total and its change since the reading before, nil without
// one. Totals can exceed 64 bits.
type statCount struct {
	Total       *big.Int     `json:"total,omitempty"`
	Buckets     []*statCount `json:"buckets,omitempty"`
	extreme     string
	Negative    *statCount `json:"negative,omitempty"`
	LostUpdates *statCount `json:"lost_updates,omitempty"`
	Delta       *big.Int   `json:"delta,omitempty"`
}

// statReader reads the rows' counters from the probe.
type statReader struct {
	probe       statProbe
	rows        *statRows
	readBatch   func([]int) (map[int][]program.StatSample, error)
	refreshTags func() ([]string, error)
	// replacement returns the new program ID, or zero for no replacement.
	replacement func() uint32
	boundaryID  uint32
	now         func() time.Time
	lastAt      time.Time
}

// read reads every row that can be shown. An error leaves the counters as the
// last good reading did, so the next one covers the longer time.
func (rd *statReader) read() (*statReading, error) {
	if rd.refreshTags != nil {
		warnings, err := rd.refreshTags()
		program.WriteWarnings(rd.rows.stderr, warnings)
		if err != nil {
			return nil, err
		}
	}
	// The follow manager can add a row or a gap at any time; what it adds
	// after this copy is in the next reading.
	rd.rows.mu.Lock()
	var rows []*statRow
	var shown []statRow
	for _, r := range rd.rows.rows {
		if !r.pending {
			rows = append(rows, r)
			shown = append(shown, r.visible())
		}
	}
	rd.rows.mu.Unlock()

	samples, err := rd.readSamples(rows, shown)
	if err != nil {
		return nil, err
	}
	out := &statReading{at: rd.now(), hasPrev: !rd.lastAt.IsZero()}
	if out.hasPrev {
		out.interval = out.at.Sub(rd.lastAt)
	}
	rd.lastAt = out.at
	rd.rows.collect(out, rows, shown, samples)
	return out, nil
}

func (rd *statReader) readSamples(rows []*statRow, shown []statRow) ([][]program.StatSample, error) {
	var slots []int
	for i, r := range rows {
		if shown[i].state != statSkipped {
			slots = append(slots, r.slot)
		}
	}
	samples := make([][]program.StatSample, len(rows))
	if len(slots) == 0 {
		return samples, nil
	}
	var batch map[int][]program.StatSample
	if rd.readBatch != nil && len(slots) > 1 {
		var err error
		batch, err = rd.readBatch(slots)
		if err != nil {
			return nil, err
		}
	}
	for i, r := range rows {
		if shown[i].state == statSkipped {
			continue
		}
		if batch != nil {
			samples[i] = batch[r.slot]
			continue
		}
		var err error
		if samples[i], err = rd.probe.ReadStat(r.slot); err != nil {
			return nil, fmt.Errorf("point %d: prog %d func %s: %w", r.point, r.progID, r.funcName, err)
		}
	}
	return samples, nil
}

func (s *statRows) reportKeys(table int, r *statRow, sample program.StatSample) {
	if s.stderr == nil {
		return
	}
	if sample.OnlyOther && s.injected {
		_, _ = fmt.Fprintf(s.stderr, "stat: prog %d func %s table %d: %s, counting only other. Increase max_entries after the key\n", r.progID, r.funcName, table+1, program.StatKeyLimitReached)
	} else if sample.KeyLimit != 0 && !sample.OnlyOther && !s.warned[table] {
		if s.warned == nil {
			s.warned = make(map[int]bool)
		}
		s.warned[table] = true
		_, _ = fmt.Fprintf(s.stderr, "stat: prog %d func %s table %d: %s (%d). Extra keys count in other. Increase max_entries after the key\n", r.progID, r.funcName, table+1, program.StatKeyLimitReached, sample.KeyLimit)
	}
	if n := sample.InsertFailures; n > s.failures[table] {
		if s.failures == nil {
			s.failures = make(map[int]int64)
		}
		s.failures[table] = n
		_, _ = fmt.Fprintf(s.stderr, "stat: func %s table %d: %d key insertions failed. Unallocated keys count in other\n", r.funcName, table+1, n)
	}
}

// Commit a complete reading only after every table and point was read.
func (s *statRows) collect(out *statReading, rows []*statRow, shown []statRow, samples [][]program.StatSample) {
	for table := 0; table <= len(s.more); table++ {
		n := len(rows)
		for _, sample := range samples {
			if sample != nil {
				n += len(sample[table].Keys)
			}
		}
		readings := make([]statRowReading, 0, n)
		for i, r := range rows {
			if table > 0 {
				r = &r.additional[table-1]
			}
			var sample program.StatSample
			if samples[i] != nil {
				sample = samples[i][table]
				s.reportKeys(table, r, sample)
			}
			point := r.take(shown[i], sample, out.hasPrev)
			var keys []statRowReading
			if sample.Keys != nil {
				keys = r.breakdown(&point, sample.Keys, out.hasPrev)
			}
			if slices.ContainsFunc(point.columns, func(c *statCount) bool { return c.LostUpdates != nil && c.LostUpdates.Total.Sign() > 0 }) {
				s.lostUpdates = true
			}
			readings = append(readings, point)
			readings = append(readings, keys...)
		}
		if table == 0 {
			out.rows = readings
		} else {
			out.more = append(out.more, readings)
		}
	}
}

// take adds a sample to the row's counters and returns what to show. seen
// holds the fields the follow manager may since have changed.
func (r *statRow) take(seen statRow, sample program.StatSample, hasPrev bool) statRowReading {
	out := statRowReading{dynamic: sample.Dynamic, point: r.point, slot: r.slot, progID: r.progID, funcName: r.funcName, state: seen.state, skipReason: seen.skipReason}
	if seen.replaced {
		out.state = statReplaced
	}
	if seen.followed() {
		out.followGaps = r.followGaps.count([]uint64{seen.gaps}, hasPrev)
		out.followGapMs = r.followGapMs.count([]uint64{seen.gapMs}, hasPrev)
	}
	if seen.state == statSkipped && sample.Keys == nil && sample.Calls == nil {
		return out
	}
	if sample.Keys == nil {
		r.takeValues(&out, sample, hasPrev)
	}
	if sample.NoPacket != nil {
		out.noPacket = r.noPacket.count(sample.NoPacket, hasPrev)
	}
	out.misses = r.misses.count([]uint64{sample.RecursionMisses}, hasPrev)
	return out
}

func (c *statCounter) count(values []uint64, hasPrev bool) *statCount {
	c.update(values)
	out := &statCount{Total: new(big.Int).Set(&c.total)}
	if hasPrev {
		out.Delta = new(big.Int).Set(&c.delta)
	}
	return out
}

func (c *statCounter) histogram(buckets [][]uint64, prev bool) *statCount {
	if c.buckets == nil {
		c.buckets = make([]statCounter, len(buckets))
	}
	result := &statCount{}
	for i, b := range buckets {
		result.Buckets = append(result.Buckets, c.buckets[i].count(b, prev))
	}
	return result
}

func (c *statCounter) extreme(e *program.StatExtreme, prev bool) *statCount {
	if c.lost == nil {
		c.lost, c.negative = &statCounter{}, &statCounter{}
	}
	out := &statCount{extreme: e.Form, Negative: c.negative.count(e.Negative, prev), LostUpdates: c.lost.count(e.Lost, prev)}
	if e.Valid {
		out.Total = new(big.Int).SetUint64(e.Value)
	}
	return out
}

func (r *statValues) takeValues(out *statRowReading, sample program.StatSample, hasPrev bool) {
	out.calls = r.calls.count(sample.Calls, hasPrev)
	for i := range r.columns {
		r.columns[i].signed = sample.Signed != nil && sample.Signed[i]
		var col *statCount
		if e := sample.Extremes[i]; e != nil {
			col = r.columns[i].extreme(e, hasPrev)
		} else if sample.Buckets != nil && sample.Buckets[i] != nil {
			col = r.columns[i].histogram(sample.Buckets[i], hasPrev)
		} else {
			col = r.columns[i].count(sample.Columns[i], hasPrev)
		}
		out.columns = append(out.columns, col)
		var missing []uint64
		if sample.Missing != nil {
			missing = sample.Missing[i]
		}
		out.missing = append(out.missing, r.missing[i].count(missing, hasPrev))
	}
}

// Subtract per CPU and key before adding rows. Adding raw CPU snapshots
// first could wrap even when each individual change fits in 64 bits.
func (r *statRow) breakdown(point *statRowReading, samples map[program.StatKey]program.StatSample, hasPrev bool) []statRowReading {
	if r.keys == nil {
		r.keys = make(map[program.StatKey]*statValues, len(samples))
	}
	rows := make([]statRowReading, 0, len(samples))
	for key, sample := range samples {
		child := r.keys[key]
		if child == nil {
			// Do not advance a sum before the first visible call. A live
			// snapshot may see the sum change just after reading calls.
			if !key.Other && !slices.ContainsFunc(sample.Calls, func(n uint64) bool { return n != 0 }) {
				continue
			}
			child = &statValues{columns: make([]statCounter, len(r.columns)), missing: make([]statCounter, len(r.columns))}
			r.keys[key] = child
		}
		row := statRowReading{dynamic: point.dynamic, point: r.point, slot: r.slot, progID: r.progID, funcName: r.funcName, state: point.state, skipReason: point.skipReason, key: &key}
		child.takeValues(&row, sample, hasPrev)
		point.addValues(row)
		rows = append(rows, row)
	}
	slices.SortFunc(rows, compareStatKeys)
	return rows
}

// statOutput prints readings and the final status of a run: a table on stdout
// and the status on stderr, or both as JSON Lines on stdout.
type statOutput struct {
	pid     int
	program string
	counter int
	loads   map[int]statLoadJSON

	stdout, stderr io.Writer
	by             string
	json           bool
	mode           string
	columns        []statColumn
	// following is set when the run follows a hook: the table then has the
	// follow gaps.
	following bool
	tables    int
	more      []statTableRequest
	number    int
	sumProgs  bool
}

func (o *statOutput) reading(r *statReading) error {
	buf := bufio.NewWriterSize(o.stdout, 32<<10)
	if o.tables++; o.tables > 1 && !o.json {
		_ = buf.WriteByte('\n')
	}
	for i := 0; i <= len(o.more); i++ {
		table, reading := o, r
		if i > 0 {
			if !o.json {
				_ = buf.WriteByte('\n')
			}
			t, rr := *o, *r
			t.columns, t.by = o.more[i-1].columns, o.more[i-1].by
			rr.rows = r.more[i-1]
			table, reading = &t, &rr
		}
		table.number = i + 1
		if !o.json && len(o.more) > 0 {
			_, _ = fmt.Fprintf(buf, "STAT %d\n", i+1)
		}
		if err := table.writeReading(buf, reading); err != nil {
			return err
		}
	}
	return buf.Flush()
}

func (o *statOutput) writeReading(buf *bufio.Writer, r *statReading) error {
	if o.json {
		enc := json.NewEncoder(buf)
		enc.SetEscapeHTML(false)
		for _, row := range r.rows {
			if err := enc.Encode(o.jsonRow(r, row)); err != nil {
				return err
			}
		}
	} else {
		o.writeText(buf, r)
	}
	return nil
}

// Measure column widths across the whole table but retain at most one
// block of formatted cells. Cross-program sums need all points together.
func (o *statOutput) writeText(buf *bufio.Writer, r *statReading) {
	const block = 4096
	if o.sumProgs || len(r.rows) <= block {
		writeStatTable(buf, o.tableRows(r))
		o.writeHistograms(buf, r)
		return
	}
	noPacket := slices.ContainsFunc(r.rows, func(row statRowReading) bool { return row.noPacket != nil })
	var widths []int
	for chunk := range slices.Chunk(r.rows, block) {
		widths = statWidths(widths, o.textRows(chunk, noPacket))
	}
	start := 0
	for chunk := range slices.Chunk(r.rows, block) {
		writeStatRows(buf, o.textRows(chunk, noPacket)[start:], widths)
		start = 1
	}
	for chunk := range slices.Chunk(r.rows, block) {
		o.writeHistograms(buf, &statReading{rows: chunk})
	}
}

// statTextColumns is the number of left-aligned columns: POINT, PROG, FUNC and
// STATE.
const statTextColumns = 4

// tableRows lays a reading out as text cells, the headings first.
func (o *statOutput) tableRows(r *statReading) [][]string {
	noPacket := false
	for _, row := range r.rows {
		noPacket = noPacket || row.noPacket != nil
	}
	return o.textRows(r.rows, noPacket)
}

func (o *statOutput) textRows(rows []statRowReading, noPacket bool) [][]string {
	head := []string{"POINT", "PROG", "FUNC", "STATE"}
	if o.by != "" {
		head = append(head, o.by)
	}
	head = append(head, "CALLS", "DELTA")
	for _, c := range o.columns {
		if c.extreme() {
			head = append(head, c.name, c.name+"_negative", "DELTA", c.name+"_lost", "DELTA")
		} else if c.form != "hist" {
			head = append(head, c.name, "DELTA")
		}
		if c.canMiss() {
			head = append(head, c.name+"_missing", "DELTA")
		}
	}
	head = append(head, "RMISS", "DELTA")
	if o.following {
		head = append(head, "GAPS", "DELTA", "GAP_MS")
	}
	if noPacket {
		head = append(head, "NOPKT", "DELTA")
	}
	out := [][]string{head}
	for _, row := range tableGroups(rows, o.sumProgs) {
		state := row.state
		if o.sumProgs && state == statSkipped {
			state += "*"
		}
		cells := []string{statIDs(row.points), statIDs(row.progs), row.funcName, state}
		if o.by != "" {
			cells = append(cells, statKeyLabel(o.by, row.key))
		}
		cells = append(cells, row.calls.cells()...)
		cells = o.appendValues(cells, row)
		cells = append(cells, row.misses.cells()...)
		if o.following {
			cells = append(append(cells, row.followGaps.cells()...), row.followGapMs.cells()[0])
		}
		if noPacket {
			cells = append(cells, row.noPacket.cells()...)
		}
		out = append(out, cells)
	}
	return out
}

func (o *statOutput) appendValues(cells []string, row statGroup) []string {
	for i, col := range o.columns {
		var c, miss *statCount
		if len(row.columns) > 0 {
			c = row.columns[i]
			if col.canMiss() {
				miss = row.missing[i]
			}
		}
		if col.extreme() {
			var neg, lost *statCount
			if c != nil {
				neg, lost = c.Negative, c.LostUpdates
			}
			cells = append(cells, c.cells()[0])
			cells = append(cells, neg.cells()...)
			cells = append(cells, lost.cells()...)
		} else if col.form != "hist" {
			cells = append(cells, c.cells()...)
		}
		if col.canMiss() {
			cells = append(cells, miss.cells()...)
		}
	}
	return cells
}

func statBucketName(i int) string {
	switch i {
	case 0:
		return "0"
	case 1:
		return "1"
	case program.HistBuckets - 1:
		return "negative"
	default:
		return fmt.Sprintf("%d..%d", uint64(1)<<(i-1), uint64(1)<<i-1)
	}
}

func (o *statOutput) writeHistograms(buf *bufio.Writer, r *statReading) {
	for i, col := range o.columns {
		if col.form != "hist" {
			continue
		}
		for _, row := range tableGroups(r.rows, o.sumProgs) {
			if len(row.columns) == 0 {
				continue
			}
			_, _ = fmt.Fprintf(buf, "%s  POINT %s", col.name, statIDs(row.points))
			if o.by != "" {
				_, _ = fmt.Fprintf(buf, "  %s %s", o.by, statKeyLabel(o.by, row.key))
			}
			_ = buf.WriteByte('\n')
			cells := [][]string{{"RANGE", "TOTAL", "DELTA"}}
			for j, b := range row.columns[i].Buckets {
				if b.Total.Sign() != 0 {
					cells = append(cells, append([]string{statBucketName(j)}, b.cells()...))
				}
			}
			if len(cells) == 1 {
				_, _ = buf.WriteString("  (empty)\n")
			} else {
				writeStatTable(buf, cells)
			}
		}
	}
}

func statKeyLabel(by string, k *program.StatKey) string {
	switch {
	case k == nil:
		return "(all)"
	case k.Other:
		return "other"
	case k.Address != "":
		return k.Address
	case k.Wide:
		v := new(big.Int).SetUint64(k.High)
		return v.Lsh(v, 64).Add(v, new(big.Int).SetUint64(uint64(k.Value))).String()
	case k.Unsigned:
		return fmt.Sprint(uint64(k.Value))
	case k.Name != "" && (by == "arg:status.ret" || by == "arg:ret"):
		return fmt.Sprintf("%d (%s)", k.Value, k.Name)
	case k.Name != "":
		return fmt.Sprintf("%s (%d)", k.Name, k.Value)
	default:
		return fmt.Sprint(k.Value)
	}
}

// cells returns the total and the change as table cells, "-" for what there is
// not.
func (c *statCount) cells() []string {
	out := []string{"-", "-"}
	if c != nil && c.Total != nil {
		out[0] = c.Total.String()
		if c.Delta != nil {
			out[1] = c.Delta.String()
		}
	}
	return out
}

// writeStatTable writes rows in columns two spaces apart, the text columns
// aligned left and the numbers right.
func writeStatTable(w *bufio.Writer, rows [][]string) {
	writeStatRows(w, rows, statWidths(nil, rows))
}

func statWidths(widths []int, rows [][]string) []int {
	if widths == nil {
		widths = make([]int, len(rows[0]))
	}
	for _, row := range rows {
		for i, cell := range row {
			widths[i] = max(widths[i], len(cell))
		}
	}
	return widths
}
func writeStatRows(w *bufio.Writer, rows [][]string, widths []int) {
	for _, row := range rows {
		for i, cell := range row {
			if i > 0 {
				_, _ = w.WriteString("  ")
			}
			pad := strings.Repeat(" ", widths[i]-len(cell))
			if i < statTextColumns {
				_, _ = w.WriteString(cell + pad)
			} else {
				_, _ = w.WriteString(pad + cell)
			}
		}
		_ = w.WriteByte('\n')
	}
}

type statLoadJSON struct {
	KernelName  string `json:"kernel_name,omitempty"`
	Entry       string `json:"entry,omitempty"`
	ProgramType string `json:"program_type,omitempty"`
	LoadNS      int64  `json:"load_ns,omitempty"`
}

// statRowJSON is one row of a reading as a JSON line. The field names and
// meanings are documented in docs/en/cli/stat.md; new fields may be added, and
// none is renamed.
type statRowJSON struct {
	PID     int    `json:"pid,omitempty"`
	Program string `json:"program,omitempty"`
	Counter int    `json:"counter,omitempty"`
	statLoadJSON

	Type            string           `json:"type"`
	Stat            int              `json:"stat"`
	Time            string           `json:"time"`
	IntervalMs      *int64           `json:"interval_ms,omitempty"`
	Point           int              `json:"point"`
	Slot            *int             `json:"slot,omitempty"`
	ProgID          uint32           `json:"prog_id"`
	Func            string           `json:"func"`
	Mode            string           `json:"mode"`
	State           string           `json:"state"`
	SkipReason      string           `json:"skip_reason,omitempty"`
	By              string           `json:"by,omitempty"`
	Key             *program.StatKey `json:"key,omitempty"`
	Other           bool             `json:"other,omitempty"`
	Calls           *statCount       `json:"calls,omitempty"`
	Values          *[]statValueJSON `json:"values,omitempty"`
	NoPacket        *statCount       `json:"no_packet,omitempty"`
	RecursionMisses *statCount       `json:"recursion_misses,omitempty"`
	FollowGaps      *statCount       `json:"follow_gaps,omitempty"`
	FollowGapMs     *statCount       `json:"follow_gap_ms,omitempty"`
}

// statValueJSON is one value column of a row.
type statValueJSON struct {
	Name string `json:"name"`
	Form string `json:"form"`
	Expr string `json:"expr"`
	statCount
	// Missing counts the matching calls whose value could not be read and is
	// not in the sum. The packet length can always be read.
	Missing statCount `json:"missing"`
}

func (o *statOutput) jsonRow(r *statReading, row statRowReading) statRowJSON {
	out := statRowJSON{PID: o.pid, Program: o.program, Counter: o.counter, statLoadJSON: o.loads[row.point],
		By: o.by, Type: "stat", Stat: o.number, Time: r.at.UTC().Format(time.RFC3339), Point: row.point, ProgID: row.progID, Func: row.funcName,
		Mode: o.mode, State: row.state, SkipReason: row.skipReason,
		Calls: row.calls, NoPacket: row.noPacket, RecursionMisses: row.misses,
		FollowGaps: row.followGaps, FollowGapMs: row.followGapMs,
	}
	if r.hasPrev {
		ms := r.interval.Milliseconds()
		out.IntervalMs = &ms
	}
	if row.state == statSkipped && row.calls == nil {
		return out
	}
	if row.key != nil && row.key.Other {
		out.Other = true
	} else {
		out.Key = row.key
	}
	out.Slot = &row.slot
	values := []statValueJSON{}
	for i, c := range o.columns {
		missing := *row.missing[i]
		values = append(values, statValueJSON{Name: c.name, Form: c.operation(), Expr: c.expr, statCount: *row.columns[i], Missing: missing})
	}
	out.Values = &values
	return out
}

// statStatus says whether the counts of a run can be taken as they are.
type statStatus struct {
	complete        bool
	recursionMisses *big.Int
	follow          *followStats // nil when the run did not follow a hook
	overLimit       int
	retained        *int // inject-run only
}

// finalStatus sums the run up. finalErr includes failures to stop, read or print.
func (s *statRows) finalStatus(follow *followStats, finalErr error) statStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := statStatus{recursionMisses: new(big.Int), follow: follow, overLimit: s.overLimit}
	replaced := false
	for _, r := range s.rows {
		st.recursionMisses.Add(st.recursionMisses, &r.misses.total)
		replaced = replaced || r.replaced
	}
	st.complete = finalErr == nil && !s.lostUpdates && !replaced && s.overLimit == 0 && st.recursionMisses.Sign() == 0 &&
		(follow == nil || follow.gaps.Load() == 0)
	return st
}

func (st statStatus) String() string {
	if st.complete {
		return "complete"
	}
	return "incomplete"
}

// statStatusJSON is the last line of --json output.
type statStatusJSON struct {
	PID             int      `json:"pid,omitempty"`
	Type            string   `json:"type"`
	Status          string   `json:"status"`
	RecursionMisses *big.Int `json:"recursion_misses"`
	FollowAttached  *uint64  `json:"follow_attached,omitempty"`
	FollowHeld      *uint64  `json:"follow_held,omitempty"`
	FollowGaps      *uint64  `json:"follow_gaps,omitempty"`
	FollowGapMs     *uint64  `json:"follow_gap_ms,omitempty"`
	FollowOverLimit int      `json:"follow_over_limit,omitempty"`
	Retained        *int     `json:"retained_programs,omitempty"`
}

func (o *statOutput) status(st statStatus) error {
	if !o.json {
		line := fmt.Sprintf("stat status=%s recursion_misses=%s", st, st.recursionMisses)
		if o.pid != 0 {
			line += fmt.Sprintf(" pid=%d", o.pid)
		}
		if st.follow != nil {
			line += " " + st.follow.String()
		}
		if st.retained != nil {
			line += fmt.Sprintf(" retained_programs=%d", *st.retained)
		}
		if st.overLimit > 0 {
			line += fmt.Sprintf(" follow_over_limit=%d", st.overLimit)
		}
		_, err := fmt.Fprintln(o.stderr, line)
		return err
	}
	out := statStatusJSON{PID: o.pid, Retained: st.retained, Type: "status", Status: st.String(), RecursionMisses: st.recursionMisses, FollowOverLimit: st.overLimit}
	if f := st.follow; f != nil {
		attached, held, gaps, gapMs := f.attached.Load(), f.held.Load(), f.gaps.Load(), f.gapMs.Load()
		out.FollowAttached, out.FollowHeld, out.FollowGaps, out.FollowGapMs = &attached, &held, &gaps, &gapMs
	}
	line, err := json.Marshal(out)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(o.stdout, "%s\n", line)
	return err
}

func (req *statRequest) specs() []program.StatSpec {
	specs := make([]program.StatSpec, 0, len(req.tables))
	for _, t := range req.tables {
		spec := program.StatSpec{MaxEntries: t.maxEntries, Columns: t.columnNames(), By: t.by, Field: t.field}
		for i, c := range t.columns {
			spec.Forms = append(spec.Forms, c.operation())
			if c.packet != nil {
				spec.Values = append(spec.Values, program.StatValue{Column: i, Expr: c.packet})
			}
		}
		specs = append(specs, spec)
	}
	return specs
}

// Let stdout writes return EPIPE so the caller can drain the capture or
// close the supervisor connection before returning the error.
func catchStatPipe() func() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGPIPE)
	return func() { signal.Stop(ch) }
}

// stat attaches the counting observers to the resolved targets and prints
// their counts until the run is stopped.
func (r *observerRun) stat() error {
	defer catchStatPipe()()
	cmd, req := r.cmd, r.opts.stat
	filters := r.filters.perTarget
	follow := !cmd.Bool("no-follow")
	stage := captureStages(cmd, r.opts)[0]
	if req.hasKey("arg:site") {
		follow = false
		sites, err := statSites(cmd.String("hooks-json"), r.targets)
		if err != nil {
			return fmt.Errorf("by arg:site: %w", err)
		}
		stage.StatSites = sites
	}
	stage.Stats = req.specs()
	var probe *program.Probe
	var layouts []*record.Layout
	var err error
	if cmd.IsSet("write") {
		layouts, err = r.opts.rec.layouts(r.targets, filters)
		if err != nil {
			return err
		}
		probe, err = captureLoadProbe(follow)(r.targets, []program.Stage{stage}, filters, resolveFilterSyntax(cmd), r.sets, r.opts.emit, layouts)
	} else {
		probe, err = program.LoadStat(r.targets, stage, filters, resolveFilterSyntax(cmd), r.sets, follow)
	}
	if err != nil {
		return err
	}
	if cmd.IsSet("write") {
		if err := checkStatCapturePaths(cmd.String("write"), len(probe.InnerMaps)); err != nil {
			return errors.Join(err, probe.Close())
		}
	}
	printTargetDiagnostics(os.Stderr, probe.TargetDiagnostics)
	printPartialCoverage(os.Stderr, len(r.targets), probe.AttachedTargetIndices)
	printProbeWarnings(probe)
	if !probe.StatTableHasBTF() {
		logVerbose(cmd, "stat: the kernel took the counter map without its types; bpftool shows it without column names")
	}
	first, more := req.tables[0], req.tables[1:]
	rows := &statRows{columns: first.columns, more: more, stderr: os.Stderr}
	rows.addInitial(r.diagnostics, r.targets, probe.TargetDiagnostics, probe.AttachedTargetIndices, follow)
	if req.hasKey("arg:site") {
		fmt.Fprintln(os.Stderr, "stat: by arg:site counts only programs selected at startup")
	}
	rows.printStartNotices()

	var following *followManager
	h, _ := hook.ByProgramType(r.targets[0].EffectiveHookType())
	if follow {
		following = r.follower(h, layouts, statProbeFollower{probe, rows}, probe.AttachedTargetIndices, rows)
	}
	reader := &statReader{probe: probe, rows: rows, now: time.Now}
	if slices.ContainsFunc(req.tables, func(t statTableRequest) bool { return t.by != "" }) {
		reader.readBatch = probe.ReadStats
	}
	if slices.ContainsFunc(req.tables, func(t statTableRequest) bool { return strings.HasPrefix(t.by, "@") }) {
		reader.refreshTags = probe.RefreshStatTags
	}
	if info := r.infos[0]; info.IfaceName != "" {
		reader.boundaryID = r.boundaryID
		reader.replacement = interfaceReplacement(info.IfaceName, info.ProgID, os.Stderr)
	}
	out := &statOutput{by: first.by, more: more, stdout: os.Stdout, stderr: os.Stderr, json: cmd.Bool("json"), mode: r.opts.mode, columns: first.columns, following: following != nil, sumProgs: cmd.Bool("sum-progs")}
	if cmd.IsSet("write") {
		cfg := r.outputConfig(h, false, layouts, probe)
		label := captureTargetLabel(attachedTargets(r.targets, probe.AttachedTargetIndices), "")
		return runCaptureLoop(cmd, probe, cfg, fmt.Sprintf("%s, mode=%s", label, r.opts.mode), r.sets, following, &statPrinter{reader: reader, out: out, interval: req.interval})
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(stop)
	return runStatLoop(reader, out, following, req.interval, stop)
}

// interfaceReplacement checks which program replaced progID on iface.
// No program means no uncounted calls. Report a failed check once.
func interfaceReplacement(iface string, progID uint32, stderr io.Writer) func() uint32 {
	reported := false
	return func() uint32 {
		state, err := attach.InspectInterface(iface)
		if err != nil {
			if !reported {
				reported = true
				_, _ = fmt.Fprintf(stderr, "warning: stat: cannot check whether %s still runs prog %d: %v\n", iface, progID, err)
			}
			return 0
		}
		if state.Existing != nil && state.Existing.ProgID != progID {
			return state.Existing.ProgID
		}
		return 0
	}
}

// runStatLoop prints a reading at each interval until stop, then detaches the
// observers, prints the last reading and the status, and closes the probe. The
// last reading has every counted call; failing to take it is an error.
func runStatLoop(rd *statReader, out *statOutput, following *followManager, interval time.Duration, stop <-chan os.Signal) error {
	var follow *followStats
	if following != nil {
		follow = &following.stats
		following.start()
	}
	printer := statPrinter{reader: rd, out: out, interval: interval}
	printer.wait(captureWait{sig: stop, failure: newOutputFailure()})

	following.stop()
	return errors.Join(printer.finish(follow, rd.probe.Quiesce()), rd.probe.Close())
}

type statPrinter struct {
	reader   *statReader
	out      *statOutput
	interval time.Duration
	writeErr error
}

func (p *statPrinter) finish(follow *followStats, quiesceErr error) error {
	rd, out := p.reader, p.out
	rd.checkReplacement(true)
	last, readErr := rd.read()
	if readErr != nil {
		readErr = fmt.Errorf("reading the final counts: %w", readErr)
	} else if p.writeErr == nil {
		p.writeErr = out.reading(last)
	}
	if p.writeErr != nil {
		p.writeErr = fmt.Errorf("writing the counts: %w", p.writeErr)
	}
	finalErr := errors.Join(quiesceErr, readErr, p.writeErr)
	return errors.Join(finalErr, out.status(rd.rows.finalStatus(follow, finalErr)))
}

// Use the capture's signal and error channels when counting with -w.
func (p *statPrinter) wait(w captureWait) {
	if p.interval == 0 {
		w.block()
		return
	}
	tick := time.NewTicker(p.interval)
	defer tick.Stop()
	rd, out := p.reader, p.out
	for {
		select {
		case <-w.sig:
			return
		case <-w.reader.failures:
			w.failure.record(w.reader.err())
			return
		case <-w.failure.done:
			return
		case <-tick.C:
		}
		rd.checkReplacement(false)
		r, err := rd.read()
		if err != nil {
			_, _ = fmt.Fprintf(rd.rows.stderr, "warning: stat: this reading is left out: %v\n", err)
			continue
		}
		if p.writeErr = out.reading(r); p.writeErr != nil {
			return
		}
	}
}

// resolveArgs runs both at startup and on each later program. The same
// member can have a different offset or signedness after a reload.
func (req *statRequest) resolveArgs(t attach.Target) (map[int]filter.StatArg, error) {
	args := map[int]filter.StatArg{}
	for i, c := range req.columns {
		if c.arg == "" {
			continue
		}
		p, err := t.ResolveStatArg(c.arg)
		switch {
		case p.Bool:
			err = fmt.Errorf("cannot sum a boolean")
		case err == nil && c.be != 0 && p.Size != c.be:
			err = fmt.Errorf("be%d needs %d bytes, got %d", c.be*8, c.be, p.Size)
		}
		if err != nil {
			return nil, fmt.Errorf("func %s (id=%d): --stat %s(%s): %w", t.FuncName, t.ProgID, c.operation(), c.expr, err)
		}
		if p.Size == 8 && c.operation() == "sum" {
			fmt.Fprintf(os.Stderr, "warning: stat: prog %d func %s: sum(%s) adds 64-bit values; overflow between readings cannot be detected\n", t.ProgID, t.FuncName, c.expr)
		}
		args[i] = filter.StatArg{Param: p, BigEndian: c.be != 0}
	}
	return args, nil
}
