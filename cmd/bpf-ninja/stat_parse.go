package main

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/urfave/cli/v3"

	"github.com/takehaya/bpf-ninja/pkg/kunai/parser"
)

// statColumn is one sum of a --stat table. The call count is always there and
// is not one of them.
type statColumn struct {
	name string
	expr string // the summed value as the user wrote it
}

// statRequest is what --stat and --interval ask for.
type statRequest struct {
	columns []statColumn
	lookup  *lookupStats
	// interval is the time between two readings; 0 reads only at the end.
	interval time.Duration
}

func (r *statRequest) columnNames() []string {
	names := make([]string, len(r.columns))
	for i, c := range r.columns {
		names[i] = c.name
	}
	return names
}

// statPktLen is the only value this version sums, and what bytes stands for.
const statPktLen = "pkt_len()"

// statRefusedFlags are the flags that say how packets are captured, printed or
// limited, which a counting run does not do.
var statRefusedFlags = []string{"write", "count", "emit", "record", "snaplen", "raw-dump", "split-by-tag", "max-bytes", "null-output", "arg-echo", "dump-asm"}

// parseStatFlags reads --stat and --interval and refuses what cannot be
// combined with them. It returns nil without --stat.
func parseStatFlags(cmd *cli.Command, o *runOptions) (*statRequest, error) {
	stats := cmd.StringSlice("stat")
	var lookup *lookupStats
	if cmd.IsSet("lookup-stats") {
		name := cmd.String("lookup-stats")
		if strings.TrimSpace(name) == "" {
			return nil, fmt.Errorf("--lookup-stats needs a map name")
		}
		for _, flag := range []string{"func", "site", "stat", "write"} {
			if cmd.IsSet(flag) {
				return nil, fmt.Errorf("--lookup-stats cannot be combined with --%s", flag)
			}
		}
		lookup = &lookupStats{name: name, roles: map[string]string{}}
		stats = []string{"calls"}
	}
	if len(stats) == 0 {
		if cmd.Bool("sum-progs") {
			return nil, fmt.Errorf("--sum-progs needs --stat or --lookup-stats")
		}
		if cmd.IsSet("interval") {
			return nil, fmt.Errorf("--interval needs --stat or --lookup-stats")
		}
		return nil, nil
	}
	if len(stats) > 1 {
		return nil, fmt.Errorf("--stat is given %d times; several tables in one run are not supported yet, so put the columns in one: --stat '(calls, bytes)'", len(stats))
	}
	for _, name := range statRefusedFlags {
		if cmd.IsSet(name) {
			return nil, fmt.Errorf("--stat counts instead of capturing packets and cannot be combined with --%s", name)
		}
	}
	if o.isXDPNative {
		return nil, fmt.Errorf("--stat counts with an observer on a running program; --mode xdp attaches a program of its own, use --mode entry or exit")
	}
	if len(o.modes) != 1 {
		return nil, fmt.Errorf("--stat takes a single --mode; counting calls that match at both entry and exit is not supported yet")
	}
	if !cmd.Bool("cbpf") && hasCaptureClause(strings.Join(o.args, " ")) {
		return nil, fmt.Errorf("--stat does not take a filter with a capture clause: no packet is captured; move a condition in it to the filter's where")
	}
	interval := cmd.Int("interval")
	if interval < 0 || interval > math.MaxInt32 {
		return nil, fmt.Errorf("--interval must be between 0 and %d seconds (got %d)", math.MaxInt32, interval)
	}
	columns, err := parseStat(stats[0])
	if err != nil {
		return nil, fmt.Errorf("--stat %q: %w", stats[0], err)
	}
	return &statRequest{lookup: lookup, columns: columns, interval: time.Duration(interval) * time.Second}, nil
}

// hasCaptureClause reports whether a DSL filter has a capture clause. A filter
// that does not parse has none: compiling it reports the error.
func hasCaptureClause(expr string) bool {
	f, err := parser.Parse(expr, "", nil)
	return err == nil && len(f.Captures) > 0
}

// parseStat reads a --stat value:
//
//	STAT   := COLUMN | "(" COLUMN { "," COLUMN } ")"
//	COLUMN := "calls" | "bytes" | [ NAME "=" ] "sum(pkt_len())"
//
// and returns the columns after calls, which is counted whether written or
// not. The rest of the planned syntax is recognised by its words and refused
// as not supported yet, apart from what is simply wrong.
func parseStat(s string) ([]statColumn, error) {
	values, grouped, err := cutStatBy(s)
	if err != nil {
		return nil, err
	}
	if grouped {
		return nil, fmt.Errorf(`"by", which splits the table by a key, is not supported yet`)
	}
	items, err := splitStatColumns(strings.TrimSpace(values))
	if err != nil {
		return nil, err
	}
	columns := []statColumn{}
	seen := map[string]bool{}
	for _, item := range items {
		c, err := parseStatColumn(item)
		if err != nil {
			return nil, err
		}
		if seen[c.name] {
			return nil, fmt.Errorf("two columns are named %s; name one of them with NAME=sum(...)", c.name)
		}
		seen[c.name] = true
		if c.name != "calls" {
			columns = append(columns, c)
		}
	}
	return columns, nil
}

// cutStatBy returns the part of s before the word "by" outside parentheses and
// whether there is one. Unbalanced parentheses are an error.
func cutStatBy(s string) (values string, found bool, err error) {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '(':
			depth++
		case s[i] == ')':
			if depth--; depth < 0 {
				return "", false, fmt.Errorf(`")" without "("`)
			}
		case isIdentByte(s[i]):
			word := leadingIdent(s[i:])
			if depth == 0 && word == "by" {
				return s[:i], true, nil
			}
			i += len(word) - 1
		}
	}
	if depth != 0 {
		return "", false, fmt.Errorf(`"(" without ")"`)
	}
	return s, false, nil
}

// splitStatColumns splits VALUES, whose parentheses are balanced, into its
// columns.
func splitStatColumns(values string) ([]string, error) {
	if values == "" {
		return nil, fmt.Errorf("empty; give calls, bytes or sum(pkt_len())")
	}
	list := values
	inParens := values[0] == '('
	if inParens {
		list = values[1 : len(values)-1]
		if _, _, err := cutStatBy(list); err != nil || values[len(values)-1] != ')' {
			return nil, fmt.Errorf("one pair of parentheses goes around all the columns: '(calls, bytes)'")
		}
		if strings.TrimSpace(list) == "" {
			return nil, fmt.Errorf("empty parentheses; give calls, bytes or sum(pkt_len())")
		}
	}
	var items []string
	depth, start := 0, 0
	for i := 0; i < len(list); i++ {
		switch list[i] {
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				items = append(items, strings.TrimSpace(list[start:i]))
				start = i + 1
			}
		}
	}
	items = append(items, strings.TrimSpace(list[start:]))
	if slices.Contains(items, "") {
		return nil, fmt.Errorf("a column is missing beside a comma")
	}
	if !inParens && len(items) > 1 {
		return nil, fmt.Errorf("several columns need parentheses: '(%s)'", strings.Join(items, ", "))
	}
	return items, nil
}

// parseStatColumn reads one COLUMN. The result for calls has no expression.
func parseStatColumn(item string) (statColumn, error) {
	name, form := "", item
	if i := strings.IndexAny(item, "=("); i >= 0 && item[i] == '=' {
		name, form = strings.TrimSpace(item[:i]), strings.TrimSpace(item[i+1:])
		if err := checkStatName(name); err != nil {
			return statColumn{}, err
		}
		if form == "calls" || form == "bytes" {
			return statColumn{}, fmt.Errorf("%s keeps its own name; NAME= goes before sum(...)", form)
		}
	}
	word := leadingIdent(form)
	arg, called := strings.CutPrefix(strings.TrimSpace(form[len(word):]), "(")
	switch {
	case form == "calls":
		return statColumn{name: "calls"}, nil
	case form == "bytes":
		return statColumn{name: "bytes", expr: statPktLen}, nil
	case word == "hist" || word == "min" || word == "max":
		return statColumn{}, fmt.Errorf("%s(...) is not supported yet; use calls, bytes or sum(pkt_len())", word)
	case strings.HasPrefix(form, "arg:"):
		return statColumn{}, fmt.Errorf("counting with arg: is not supported yet; use calls, bytes or sum(pkt_len())")
	case word != "sum" || !called || !strings.HasSuffix(arg, ")"):
		return statColumn{}, fmt.Errorf("unknown column %q; use calls, bytes or sum(pkt_len())", item)
	}
	expr := strings.TrimSpace(strings.TrimSuffix(arg, ")"))
	switch {
	case expr == "":
		return statColumn{}, fmt.Errorf("sum() has no value; use sum(pkt_len())")
	case strings.Contains(expr, "arg:"):
		return statColumn{}, fmt.Errorf("sum(%s): summing arg: values is not supported yet; use sum(pkt_len())", expr)
	case strings.Join(strings.Fields(expr), "") != statPktLen:
		return statColumn{}, fmt.Errorf("sum(%s): summing other values than pkt_len() is not supported yet", expr)
	}
	if name == "" {
		name = statAutoName(form)
	}
	return statColumn{name: name, expr: expr}, nil
}

// checkStatName checks a NAME= name. The name becomes a member of the table's
// BTF struct, so it has to be a C identifier.
func checkStatName(name string) error {
	switch {
	case name == "" || leadingIdent(name) != name || name[0] >= '0' && name[0] <= '9':
		return fmt.Errorf("%q cannot name a column: use letters, digits and _, not starting with a digit", name)
	case name == "calls" || name == "bytes" || strings.HasSuffix(name, "_missing") || strings.HasSuffix(name, "_lost"):
		return fmt.Errorf("%q cannot name a column: calls, bytes and names ending in _missing or _lost are reserved", name)
	}
	return nil
}

// statAutoName makes a column name from its form: each run of characters an
// identifier cannot have becomes one _, and a trailing _ is dropped.
func statAutoName(form string) string {
	words := strings.FieldsFunc(form, func(r rune) bool { return r > 0x7f || !isIdentByte(byte(r)) })
	return strings.Join(words, "_")
}

func isIdentByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// leadingIdent returns the identifier characters s starts with.
func leadingIdent(s string) string {
	i := 0
	for i < len(s) && isIdentByte(s[i]) {
		i++
	}
	return s[:i]
}
