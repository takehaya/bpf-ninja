//go:build linux && amd64

package main

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/takehaya/bpf-ninja/internal/follow"
	"github.com/takehaya/bpf-ninja/internal/program"
)

type inventoryRow struct {
	Type       string   `json:"type"`
	PID        int      `json:"pid"`
	Command    string   `json:"command"`
	Program    string   `json:"program"`
	Func       string   `json:"func"`
	State      string   `json:"state"`
	Counter    int      `json:"counter,omitempty"`
	Stat       int      `json:"stat,omitempty"`
	Count      string   `json:"count,omitempty"`
	MaxEntries int      `json:"max_entries,omitempty"`
	Args       []string `json:"arg_filter,omitempty"`
	Filter     string   `json:"filter,omitempty"`
	Loaded     int      `json:"loaded"`
	Calls      *big.Int `json:"calls,omitempty"`
}

func safeText(s string) string {
	q := strconv.Quote(s)
	return q[1 : len(q)-1]
}

// Diagnostics already quote names with %q. Escape only nonprinting characters.
func diagnosticLine(s string) string {
	var b strings.Builder
	for _, r := range s {
		if strconv.IsPrint(r) {
			b.WriteRune(r)
		} else {
			b.WriteString(safeText(string(r)))
		}
	}
	return b.String()
}

func compareKeys(a, b counterKey) int {
	return cmp.Or(cmp.Compare(a.rule, b.rule), cmp.Compare(a.name, b.name))
}

type counterView struct {
	counters []*ownedCounter
	history  []injectedLoad
	issues   map[counterKey]string
	overflow bool
	requests requestList

	fallbacks   map[string]int // loads per rule that ran without hooks
	notes, last string         // printed before and after everything else on stderr
}

// Commands keep the selected probes alive. No map walks, opening of old
// programs, or output under the loader lock.
func (o *counterOwner) view(s counterKey) counterView {
	o.mu.Lock()
	defer o.mu.Unlock()
	v := counterView{issues: map[counterKey]string{}, overflow: o.remembered > maxRememberedHooks, requests: o.requests}
	for k, msg := range o.issues {
		if k.name == "" || s.matches(k) {
			v.issues[k] = msg
		}
	}
	for _, c := range slices.Concat(o.counters, o.stopped) {
		if s.matches(c.counterKey) {
			copy := *c
			copy.probes = maps.Clone(c.probes)
			v.counters = append(v.counters, &copy)
		}
	}
	from := o.origins()
	for _, r := range o.requests.inPlay(s) {
		if r.def != nil && !from[r] && v.issues[r.selector] == "" {
			copy := *r.def
			copy.counterKey = r.selector
			v.counters = append(v.counters, &copy)
		}
	}
	o.fallbacks(s, &v)
	for _, l := range o.unknown {
		if matchesHook(s.rule, l.rule) && l.fallback == "" {
			v.history = append(v.history, l)
		}
	}
	for _, l := range o.loads {
		if matchesHook(s.rule, l.rule) {
			v.history = append(v.history, l)
		}
	}
	return v
}

// A load that fell back to the original program names no hook. Each counter of
// its rule has a skipped row for it. Without one, count a gap if a request
// counts hooks like the selected ones in that rule.
func (o *counterOwner) fallbacks(s counterKey, v *counterView) {
	v.fallbacks = map[string]int{}
	last := map[string]string{}
	for _, l := range o.unknown {
		if matchesHook(s.rule, l.rule) && l.fallback != "" {
			v.fallbacks[l.rule]++
			last[l.rule] = l.fallback
		}
	}
	for rule, reason := range last {
		if !o.requests.counts(s.name, rule) {
			delete(v.fallbacks, rule)
			continue
		}
		// A live counter already reports these gaps on skipped rows.
		// Keep the history for other requests still waiting in this rule.
		if slices.ContainsFunc(v.counters, func(c *ownedCounter) bool {
			return !c.stopped && c.rule == rule && len(c.points) > 0
		}) {
			continue
		}
		v.issues[counterKey{rule: rule}] = reason
	}
}

func (v counterView) inventory(c *ownedCounter, r *statReading) []inventoryRow {
	items := c.inventory(r)
	if _, bad := v.issues[c.counterKey]; !c.stopped && (bad || v.fellBack(c)) {
		for i := range items {
			items[i].State = "incomplete"
		}
	}
	return items
}

// Whether c has no row for loads of its rule that fell back.
func (v counterView) fellBack(c *ownedCounter) bool {
	for rule := range v.fallbacks {
		if len(c.points) == 0 && matchesHook(c.rule, rule) && v.requests.counts(c.name, rule) {
			return true
		}
	}
	return false
}

// A remembered ID alone cannot prove that a hook is still available.
func (v counterView) available(s counterKey) map[counterKey]string {
	counted := map[counterKey]bool{}
	for _, c := range v.counters {
		counted[c.counterKey] = true
	}
	hooks := map[counterKey]string{}
	for _, l := range v.history {
		var names []string
		for name := range l.hooks {
			k := counterKey{name, l.rule}
			if !counted[k] && s.matches(k) {
				names = append(names, name)
			}
		}
		if len(names) == 0 {
			continue
		}
		prog, err := openLoad(&l)
		if errors.Is(err, errLoadGone) {
			continue
		}
		for _, name := range names {
			k := counterKey{name, l.rule}
			state := "unknown"
			if v.requests.deleted(k) {
				state = "deleted"
			} else if err == nil {
				if _, e := findHook(l, prog, name); e == nil {
					state = "uncounted"
				} else {
					state = "unavailable"
				}
			}
			if hooks[k] == "" || state == "uncounted" || state == "unknown" && hooks[k] == "unavailable" {
				hooks[k] = state
			}
		}
		if prog != nil {
			_ = prog.Close()
		}
	}
	return hooks
}

func (o *counterOwner) snapshot(req follow.StatRequest) (follow.StatReply, error) {
	s := counterKey{"*", "*"}
	if req.Func != "" {
		var err error
		s, err = parseSelector(req.Func)
		if err != nil {
			return follow.StatReply{}, err
		}
	}
	v := o.view(s)
	hooks := v.available(s)
	// Gaps of a whole rule or run do not make a hook of the name exist.
	refused := slices.ContainsFunc(slices.Collect(maps.Keys(v.issues)), func(k counterKey) bool { return k.name != "" })
	if req.Func != "" && len(v.counters) == 0 && len(hooks) == 0 && !refused {
		list, err := o.snapshot(follow.StatRequest{Op: "read", PID: req.PID, Command: req.Command})
		return follow.StatReply{Miss: true, Diagnostic: list.Output + list.Diagnostic}, err
	}
	if v.overflow && req.Func == "" {
		v.issues[counterKey{}] = "load history exceeded 65536 hooks, inventory incomplete"
	}
	return v.write(req, hooks)
}

func (c *ownedCounter) inventory(r *statReading) []inventoryRow {
	state := "waiting"
	loaded := 0
	for _, p := range c.points {
		if p.linkID != 0 {
			loaded++
		}
	}
	if loaded > 0 {
		state = "counting"
	} else if len(c.points) > 0 {
		state = "gone"
	}
	for _, p := range c.points {
		if p.state == statSkipped || p.gaps > 0 || p.misses.total.Sign() > 0 || c.overLimit != 0 {
			state = "incomplete"
		}
	}
	if c.stopped {
		state = statStopped
	}
	var list []inventoryRow
	for i, spec := range c.req.specs() {
		var total *big.Int
		tableState := state
		rows := r.rows
		if i > 0 {
			rows = r.more[i-1]
		}
		for _, row := range rows {
			if row.key == nil && row.calls != nil {
				if total == nil {
					total = new(big.Int)
				}
				total.Add(total, row.calls.Total)
			}
			if !c.stopped && row.lostUpdates() {
				tableState = "incomplete"
			}
		}
		list = append(list, inventoryRow{Type: "table", Program: c.rule, Func: c.name, Counter: c.id, Stat: i + 1, Count: c.raw[i], MaxEntries: spec.KeyLimit(), Args: c.args, Filter: c.expr, State: tableState, Loaded: loaded, Calls: total})
	}
	return list
}

// Wrap long fields without splitting UTF-8 or widening every other row.
func appendInventoryRows(rows [][]string, cells []string) [][]string {
	for {
		var rest []string
		for i, cell := range cells {
			if len(cell) <= 40 {
				continue
			}
			end := 0
			for n := 0; n < 40 && end < len(cell); n++ {
				_, size := utf8.DecodeRuneInString(cell[end:])
				end += size
			}
			if end == len(cell) {
				continue
			}
			if rest == nil {
				rest = make([]string, len(cells))
			}
			cells[i], rest[i] = cell[:end], cell[end:]
		}
		rows = append(rows, cells)
		if rest == nil {
			return rows
		}
		cells = rest
	}
}

func printInventory(w io.Writer, req follow.StatRequest, list []inventoryRow) error {
	slices.SortStableFunc(list, func(a, b inventoryRow) int {
		return cmp.Or(cmp.Compare(a.Program, b.Program), cmp.Compare(a.Func, b.Func), cmp.Compare(a.Stat, b.Stat))
	})
	buf := bufio.NewWriter(w)
	enc := json.NewEncoder(buf)
	rows := [][]string{{"PID", "COMMAND", "PROGRAM", "FUNC", "COUNT", "LOADED", "CALLS", "STATE"}}
	for _, row := range list {
		row.PID, row.Command = req.PID, req.Command
		if req.JSON {
			if err := enc.Encode(row); err != nil {
				return err
			}
			continue
		}
		calls, count := "-", row.Count
		if row.Calls != nil {
			calls = row.Calls.String()
		}
		if count == "" {
			count = "-"
		}
		cells := []string{strconv.Itoa(row.PID), safeText(row.Command), safeText(row.Program), row.Func, safeText(count), strconv.Itoa(row.Loaded), calls, row.State}
		rows = appendInventoryRows(rows, cells)
	}
	if !req.JSON {
		writeStatTable(buf, rows)
	}
	return buf.Flush()
}

func (out *statOutput) counterRows(c *ownedCounter, r *statReading) error {
	out.program, out.counter = c.rule, c.id
	out.loads = map[int]statLoadJSON{}
	out.columns, out.by, out.more = c.req.tables[0].columns, c.req.tables[0].by, c.req.tables[1:]
	if !out.json {
		if _, err := fmt.Fprintf(out.stdout, "PID %d  %s\n", out.pid, safeText(c.String())); err != nil {
			return err
		}
	}
	for _, p := range c.points {
		l := p.load
		load := statLoadJSON{KernelName: l.name, Entry: l.entry, LoadNS: int64(l.loaded)}
		if l.kind != 0 {
			load.ProgramType = l.kind.String()
		}
		out.loads[p.point] = load
		if !out.json && l.rule != "" && (l.name != l.rule || l.entry != l.rule) {
			if _, err := fmt.Fprintf(out.stdout, "POINT %d  kernel=%s entry=%s type=%s load_ns=%d\n", p.point, safeText(l.name), safeText(l.entry), l.kind, l.loaded.Nanoseconds()); err != nil {
				return err
			}
		}
	}
	return out.reading(r)
}

func (v counterView) hookRows(hooks map[counterKey]string, inventory bool, st *statStatus, stderr *bytes.Buffer) []inventoryRow {
	var list []inventoryRow
	for _, k := range slices.SortedFunc(maps.Keys(v.issues), compareKeys) {
		gaps := 1
		if k.name == "" {
			gaps = max(1, v.fallbacks[k.rule])
		}
		st.follow.gaps.Add(uint64(gaps))
		fmt.Fprintf(stderr, "stat: %s: %s\n", k.label(), diagnosticLine(v.issues[k]))
		if k.name != "" && !slices.ContainsFunc(v.counters, func(c *ownedCounter) bool { return c.counterKey == k }) {
			hooks[k] = "refused"
		}
	}
	for _, k := range slices.SortedFunc(maps.Keys(hooks), compareKeys) {
		list = append(list, inventoryRow{Type: "hook", Func: k.name, Program: k.rule, State: hooks[k]})
		if !inventory && (hooks[k] == "uncounted" || hooks[k] == "deleted") {
			fmt.Fprintf(stderr, "stat: %s %s, use stat add --func '%s' --stat calls for available hooks\n", safeText(k.String()), hooks[k], safeText(k.String()))
		} else if !inventory {
			fmt.Fprintf(stderr, "stat: %s %s\n", safeText(k.String()), hooks[k])
		}
	}
	return list
}
func (v counterView) write(req follow.StatRequest, hooks map[counterKey]string) (follow.StatReply, error) {
	var stdout, stderr bytes.Buffer
	stderr.WriteString(v.notes)
	var w io.Writer = &stdout
	if req.Output != nil {
		w = req.Output
	}
	top := defaultTop
	if req.EndsCounters() {
		top = 0 // The client cannot ask for the remaining keys later.
	}
	if req.Top != nil {
		top = *req.Top
	}
	out := statOutput{top: top, stdout: w, stderr: &stderr, json: req.JSON, mode: "entry", following: true, pid: req.PID}
	st := statStatus{complete: true, recursionMisses: new(big.Int), follow: new(followStats)}
	retained := map[uint32]bool{}
	inventory := req.Op == "read" && req.Func == ""
	list := v.hookRows(hooks, inventory, &st, &stderr)
	slices.SortStableFunc(v.counters, func(a, b *ownedCounter) int { return compareKeys(a.counterKey, b.counterKey) })
	for _, c := range v.counters {
		if len(c.points) == 0 {
			fmt.Fprintf(&stderr, "stat: waiting for hook %s\n", safeText(c.String()))
		}
		if c.stopped && req.Op == "read" {
			name := safeText(c.String())
			fmt.Fprintf(&stderr, "stat: %s is stopped with its final counts, run stat del '%s' to print and free them\n", name, name)
		}
		for _, probe := range c.probes {
			program.WriteWarnings(&stderr, probe.Warnings)
		}
		r, err := c.snapshot(&st, retained, &stderr)
		if err != nil {
			return follow.StatReply{}, err
		}
		if inventory {
			list = append(list, v.inventory(c, r)...)
		} else if len(c.points) > 0 {
			if err := out.counterRows(c, r); err != nil {
				return follow.StatReply{}, err
			}
		}
	}
	if inventory {
		if err := printInventory(w, req, list); err != nil {
			return follow.StatReply{}, err
		}
	}
	n := len(retained)
	st.retained = &n
	st.complete = st.complete && st.follow.gaps.Load() == 0 && st.recursionMisses.Sign() == 0
	if err := out.status(st); err != nil {
		return follow.StatReply{}, err
	}
	stderr.WriteString(v.last)
	return follow.StatReply{Output: stdout.String(), Diagnostic: stderr.String()}, nil
}
