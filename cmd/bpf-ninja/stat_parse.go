package main

import (
	"fmt"
	"math"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/urfave/cli/v3"

	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/program"
	"github.com/takehaya/bpf-ninja/pkg/kunai/ast"
	"github.com/takehaya/bpf-ninja/pkg/kunai/codegen"
	"github.com/takehaya/bpf-ninja/pkg/kunai/parser"
)

// statColumn is one value column of a --stat table. The call count is always there and
// is not one of them.
type statColumn struct {
	name   string
	form   string         // empty for sum
	expr   string         // the value as the user wrote it
	arg    string         // argument expression without arg:, empty for packet expressions
	packet *ast.ArithExpr // nil for the length shorthand and arguments
	be     uint32         // required width in bytes, zero for native order
}

type statTableRequest struct {
	maxEntries int
	field      *ast.ArithExpr
	by         string
	columns    []statColumn
}

// statRequest is what --stat and --interval ask for.
type statRequest struct {
	tables  []statTableRequest
	columns []statColumn // all operands in command order, for argument resolution
	// interval is the time between two readings; 0 reads only at the end.
	interval time.Duration
}

func (r *statTableRequest) columnNames() []string {
	names := make([]string, len(r.columns))
	for i, c := range r.columns {
		names[i] = c.name
	}
	return names
}

// statPktLen is what bytes stands for.
const statPktLen = "pkt_len()"

// Flags unavailable even when saving packets with -w. validateOutputFlags
// checks --split-by-tag and --emit earlier.
var statRefusedFlags = []string{"count", "snaplen", "raw-dump", "max-bytes", "null-output", "arg-echo", "dump-asm"}

const defaultTop = 20

func topFlag() cli.Flag {
	return &cli.IntFlag{Name: "top", Value: defaultTop, DefaultText: "20 for reads, all for stat del and stat add --replace", Config: cli.IntegerConfig{Base: 10}, Usage: "show the N keys with the most calls per group in text tables (0 shows all). Summarize remaining keys before other"}
}

func checkTop(cmd *cli.Command, allowed bool) error {
	if !cmd.IsSet("top") {
		return nil
	}
	switch {
	case !allowed:
		return fmt.Errorf("--top needs --stat, stat, stat del or stat add --replace")
	case cmd.Bool("json"):
		return fmt.Errorf("--top cannot be combined with --json")
	case cmd.Int("top") < 0:
		return fmt.Errorf("--top must be nonnegative")
	}
	return nil
}

// parseStatFlags reads --stat and --interval and refuses what cannot be
// combined with them. It returns nil without --stat.
func parseStatFlags(cmd *cli.Command, o *runOptions) (*statRequest, error) {
	stats := cmd.StringSlice("stat")
	if err := checkTop(cmd, len(stats) > 0); err != nil {
		return nil, err
	}
	if len(stats) == 0 {
		if cmd.Bool("sum-progs") {
			return nil, fmt.Errorf("--sum-progs needs --stat")
		}
		if cmd.IsSet("interval") {
			return nil, fmt.Errorf("--interval needs --stat")
		}
		return nil, nil
	}
	if cmd.IsSet("write") && statWritesStdout(cmd.String("write")) {
		return nil, fmt.Errorf("--stat uses stdout for counts or --json; write pcap to a separate file instead of %q", cmd.String("write"))
	}
	for _, name := range []string{"record", "record-ident"} {
		if cmd.IsSet(name) && !cmd.IsSet("write") {
			return nil, fmt.Errorf("--%s with --stat requires -w PATH", name)
		}
	}
	for _, name := range statRefusedFlags {
		if cmd.IsSet(name) {
			return nil, fmt.Errorf("--stat cannot be combined with --%s", name)
		}
	}
	if o.isXDPNative {
		return nil, fmt.Errorf("--stat counts with an observer on a running program; --mode xdp attaches a program of its own, use --mode entry or exit")
	}
	if len(o.modes) != 1 {
		return nil, fmt.Errorf("--stat takes a single --mode; counting calls that match at both entry and exit is not supported yet")
	}
	if !cmd.Bool("cbpf") && hasCaptureClause(strings.Join(o.args, " ")) {
		return nil, fmt.Errorf("--stat does not take a filter with a capture clause: move a condition in it to the filter's where")
	}
	interval := cmd.Int("interval")
	if interval < 0 || interval > math.MaxInt32 {
		return nil, fmt.Errorf("--interval must be between 0 and %d seconds (got %d)", math.MaxInt32, interval)
	}
	req := &statRequest{interval: time.Duration(interval) * time.Second}
	if err := req.parseTables(stats, cmd.Bool("cbpf")); err != nil {
		return nil, err
	}
	for _, t := range req.tables {
		if err := t.checkBy(cmd, o); err != nil {
			return nil, err
		}
	}
	return req, nil
}

// The actual shard count is known only once the probe is loaded. Check
// every path before the first writer can truncate a file.
func checkStatCapturePaths(base string, shards int) error {
	if path := base + ".merging"; statWritesStdout(path) {
		return fmt.Errorf("--stat uses stdout, which also points to the merge file %q", path)
	}
	for i := range shards {
		if path := fmt.Sprintf("%s.cpu%d", base, i); statWritesStdout(path) {
			return fmt.Errorf("--stat uses stdout, which also points to the capture shard %q", path)
		}
	}
	return nil
}

func statWritesStdout(path string) bool {
	switch path {
	case "", "-", "/dev/stdout", "/dev/fd/1", "/proc/self/fd/1":
		return true
	}
	dst, err := os.Stat(path)
	if err != nil {
		return false
	}
	out, err := os.Stdout.Stat()
	return err == nil && os.SameFile(dst, out)
}

func (req *statRequest) parseTables(stats []string, cbpf bool) error {
	n := 0
	tags := map[string]bool{}
	for _, text := range stats {
		t, err := parseStat(text)
		if err != nil {
			return fmt.Errorf("--stat %q: %w", text, err)
		}
		if strings.HasPrefix(t.by, "@") {
			tags[t.by] = true
		}
		if t.field != nil {
			n++
		}
		for _, c := range t.columns {
			if c.packet != nil {
				n++
			}
		}
		req.tables = append(req.tables, *t)
		req.columns = append(req.columns, t.columns...)
	}
	if len(tags) > 2 {
		return fmt.Errorf("--stat can use at most two different set tags")
	}
	if n > codegen.MaxValues {
		return fmt.Errorf("--stat uses %d packet expressions including keys, at most %d across all tables", n, codegen.MaxValues)
	}
	if cbpf && n > 0 {
		return fmt.Errorf("--stat packet expressions require the DSL, remove --cbpf")
	}
	return nil
}

func (req *statRequest) hasKey(by string) bool {
	return slices.ContainsFunc(req.tables, func(t statTableRequest) bool { return t.by == by })
}

// hasCaptureClause reports whether a DSL filter has a capture clause. A filter
// that does not parse has none: compiling it reports the error.
func hasCaptureClause(expr string) bool {
	f, err := parser.Parse(expr, "", nil)
	return err == nil && len(f.Captures) > 0
}

func (r *statTableRequest) checkBy(cmd *cli.Command, o *runOptions) error {
	switch {
	case r.by == "action" && !o.isFexit:
		return fmt.Errorf("by action requires --mode exit")
	case r.by == "action" && (cmd.IsSet("func") || cmd.IsSet("site")):
		return fmt.Errorf("by action cannot use --func or --site: a function return is not a program verdict")
	case r.by == "arg:site" && cmd.String("hooks-json") == "":
		return fmt.Errorf("by arg:site requires --hooks-json from this load")
	}
	return nil
}

// parseStat splits off the single trailing key before parsing the columns.
func parseStat(s string) (*statTableRequest, error) {
	values, grouped, err := cutStatBy(s)
	if err != nil {
		return nil, err
	}
	r := &statTableRequest{}
	if grouped {
		key := strings.Fields(s[len(values)+2:])
		if len(key) >= 2 && key[1] == "max_entries" {
			if len(key) != 3 {
				return nil, fmt.Errorf("expected by KEY max_entries N")
			}
			n, err := strconv.ParseUint(key[2], 10, 32)
			if err != nil || n == 0 || n > program.MaxStatEntries {
				return nil, fmt.Errorf("max_entries must be a decimal integer from 1 to %d", program.MaxStatEntries)
			}
			r.maxEntries = int(n)
			key = key[:1]
		}
		r.by = strings.Join(key, " ")
		if err := r.parseKey(); err != nil {
			return nil, err
		}
		if strings.TrimSpace(values) == "" {
			return nil, errStatBy
		}
	}
	r.columns, err = parseStatColumns(values)
	if err != nil {
		return nil, err
	}
	if r.field != nil && len(r.columns) == codegen.MaxValues && !slices.ContainsFunc(r.columns, func(c statColumn) bool { return c.packet == nil }) {
		return nil, fmt.Errorf("by %s needs space in the %d packet value slots already used by the columns", r.by, codegen.MaxValues)
	}
	return r, nil
}

var errStatBy = fmt.Errorf("write by once at the end, followed by one key")

func (r *statTableRequest) parseKey() error {
	key := r.by
	switch key {
	case "":
		return errStatBy
	case "action", "arg:site", "arg:status.ret":
		return nil
	case "tag":
		return fmt.Errorf("use by @NAME for the tag of a set")
	case "verdict":
		return fmt.Errorf("use by action for the program verdict")
	}
	if strings.Contains(key, ",") {
		return fmt.Errorf("multiple keys are not supported yet")
	}
	if len(strings.Fields(key)) != 1 {
		return errStatBy
	}
	if name, ok := strings.CutPrefix(key, "@"); ok {
		if name == "" || leadingIdent(name) != name || name[0] >= '0' && name[0] <= '9' {
			return fmt.Errorf("by %s needs a set name that is an identifier", key)
		}
		return nil
	}
	if strings.HasPrefix(key, "arg:") {
		if !statArgExpr.MatchString(key) {
			return fmt.Errorf("by %s: expected one arg: expression", key)
		}
		return nil
	}
	field, err := parser.ParseValue(key)
	if err != nil || field.Kind != ast.ArithField || len(field.Field.Parts) < 2 {
		return fmt.Errorf("by %s is not supported yet", key)
	}
	r.field = field
	return nil
}

// parseStatColumns returns the value columns. Calls is always counted.
func parseStatColumns(values string) ([]statColumn, error) {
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
		names := []string{c.name}
		if c.canMiss() {
			names = append(names, c.name+"_missing")
		}
		if c.extreme() {
			names = append(names, c.name+"_lost", c.name+"_negative")
		}
		for _, name := range names {
			if seen[name] {
				return nil, fmt.Errorf("two columns are named %s; name one of them with NAME=", name)
			}
			seen[name] = true
		}
		if c.name != "calls" {
			columns = append(columns, c)
		}
	}
	if len(columns) > 8 {
		return nil, fmt.Errorf("at most 8 value columns per table, got %d", len(columns))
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
			if depth == 0 && word == "max_entries" && strings.TrimSpace(s[:i]) != "" && !strings.HasPrefix(strings.TrimSpace(s[i+len(word):]), "=") {
				return "", false, fmt.Errorf("max_entries requires by KEY before it")
			}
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
		return nil, fmt.Errorf("empty; give calls, bytes or sum(...)")
	}
	list := values
	inParens := values[0] == '('
	if inParens {
		list = values[1 : len(values)-1]
		if _, inside, err := cutStatBy(list); inside {
			return nil, errStatBy
		} else if err != nil || values[len(values)-1] != ')' {
			return nil, fmt.Errorf("one pair of parentheses goes around all the columns: '(calls, bytes)'")
		}
		if strings.TrimSpace(list) == "" {
			return nil, fmt.Errorf("empty parentheses; give calls, bytes or sum(...)")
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
	case strings.HasPrefix(form, "arg:"):
		return statColumn{}, fmt.Errorf("put arg: inside a sum, as in sum(arg:site)")
	case word != "sum" && word != "hist" && word != "min" && word != "max" || !called || !strings.HasSuffix(arg, ")"):
		return statColumn{}, fmt.Errorf("unknown column %q; use calls, bytes, sum, hist, min or max", item)
	}
	expr := strings.TrimSpace(strings.TrimSuffix(arg, ")"))
	if name == "" {
		name = statAutoName(form)
	}
	c := statColumn{name: name, expr: expr}
	if word != "sum" {
		c.form = word
	}
	switch {
	case expr == "":
		return statColumn{}, fmt.Errorf("%s() has no value; use sum(pkt_len()) or sum(arg:site)", word)
	case strings.Join(strings.Fields(expr), "") == statPktLen:
		return c, nil
	case !strings.Contains(expr, "arg:"):
		v, err := parser.ParseValue(expr)
		if err != nil {
			return statColumn{}, fmt.Errorf("%s(%s): %w", word, expr, err)
		}
		c.packet = v
		return c, nil
	}
	value := expr
	word = leadingIdent(expr)
	if size := map[string]uint32{"be16": 2, "be32": 4, "be64": 8}[word]; size != 0 {
		inner, ok := strings.CutPrefix(strings.TrimSpace(expr[len(word):]), "(")
		if !ok || !strings.HasSuffix(inner, ")") {
			return statColumn{}, fmt.Errorf("expected %s(arg:...)", word)
		}
		value = strings.TrimSpace(strings.TrimSuffix(inner, ")"))
		c.be = size
	}
	parts := statArgExpr.FindStringSubmatch(value)
	if parts == nil {
		return statColumn{}, fmt.Errorf("%s(%s): expected one arg: expression, optionally inside be16, be32 or be64", c.operation(), expr)
	}
	c.arg = parts[1]
	return c, nil
}

var statArgExpr = regexp.MustCompile(`^arg:\s*(` + attach.ArgExpressionPattern + `)$`)

func (c statColumn) operation() string {
	if c.form == "" {
		return "sum"
	}
	return c.form
}

func (c statColumn) extreme() bool { return c.form == "min" || c.form == "max" }

func (c statColumn) canMiss() bool { return c.packet != nil || strings.ContainsAny(c.arg, "[>") }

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
