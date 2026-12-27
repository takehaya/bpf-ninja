package main

import (
	"context"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urfave/cli/v3"
)

func TestParseStat(t *testing.T) {
	const length = "pkt_len()"
	for in, want := range map[string][]statColumn{
		"calls":               {},
		"sum(arg:status.ret)": {{name: "sum_arg_status_ret", expr: "arg:status.ret", arg: "status.ret"}},
		"(bytes, a=sum(be16( arg:key->p[2] )), sum(arg:by))": {{name: "bytes", expr: length}, {name: "a", expr: "be16( arg:key->p[2] )", arg: "key->p[2]", be: 2}, {name: "sum_arg_by", expr: "arg:by", arg: "by"}},
		"sum(be32(arg:x[0]))":                                {{name: "sum_be32_arg_x_0", expr: "be32(arg:x[0])", arg: "x[0]", be: 4}},
		"sum(be64(arg:value->ts))":                           {{name: "sum_be64_arg_value_ts", expr: "be64(arg:value->ts)", arg: "value->ts", be: 8}},
		"(calls)":                                            {},
		"bytes":                                              {{name: "bytes", expr: length}},
		" ( calls , bytes ) ":                                {{name: "bytes", expr: length}},
		"(bytes, calls)":                                     {{name: "bytes", expr: length}},
		"sum(pkt_len())":                                     {{name: "sum_pkt_len", expr: length}},
		"sum( pkt_len( ) )":                                  {{name: "sum_pkt_len", expr: "pkt_len( )"}},
		"len=sum(pkt_len())":                                 {{name: "len", expr: length}},
		"(calls, l1 = sum(pkt_len()))":                       {{name: "l1", expr: length}},
		"(bytes, sum(pkt_len()))":                            {{name: "bytes", expr: length}, {name: "sum_pkt_len", expr: length}},
		"(a=sum(pkt_len()), by_=sum(pkt_len()))":             {{name: "a", expr: length}, {name: "by_", expr: length}},
	} {
		if got, err := parseStatColumns(in); err != nil || !slices.Equal(got, want) {
			t.Errorf("%q: %+v, %v; want %+v", in, got, err, want)
		}
	}
}

func TestParseStatRefuses(t *testing.T) {
	const later = "not supported yet"
	for _, tc := range []struct{ in, want string }{
		// Planned forms are told apart from mistakes.
		{"calls by (action,@t)", later},
		{"by action", "once at the end"},
		{"calls by", "once at the end"},
		{"calls by @a by action", "once at the end"},
		{"(calls by @a, bytes)", "once at the end"},
		{"calls by tag", "by @NAME"},
		{"calls by verdict", "by action"},
		{"calls by @bad-name", "identifier"},
		{"calls by @1", "identifier"},
		{"calls by arg:", "expected one arg:"},
		{"calls by pkt_len()", later},
		{"calls by ipv4.ttl+1", later},
		{"(a=sum(1),b=sum(2),c=sum(3),d=sum(4),e=sum(5),f=sum(6),g=sum(7),h=sum(8)) by ipv4.protocol", "packet value slots"},
		{"hist()", "hist() has no value"},
		{"hist(arg:a + 1)", "expected one arg:"},
		{"(a=min(pkt_len()),a_negative=sum(1))", "two columns are named"},
		{"max()", "max() has no value"},
		{"sum(arg:)", "expected one arg:"},
		{"sum(arg:value->port + ipv4.ttl)", "expected one arg:"},
		{"sum(be32(be16(arg:key[0])))", "expected one arg:"},
		{"sum(be8(arg:foo))", "expected one arg:"},
		{"(sum(arg:value->port),sum(arg:value->port_missing))", "two columns are named"},
		{"(a=sum(arg:a),b=sum(arg:a),c=sum(arg:a),d=sum(arg:a),e=sum(arg:a),f=sum(arg:a),g=sum(arg:a),h=sum(arg:a),bytes)", "at most 8 value columns"},
		{"arg:value->port", "inside a sum"},
		{"sum(ipv4.ttl == 5)", "integer"},
		{"(sum(ipv4.ttl + ipv4.diffserv),sum(ipv4.ttl - ipv4.diffserv))", "two columns are named"},
		{"(bytes,sum(arg:site),a=sum(1),b=sum(2),c=sum(3),d=sum(4),e=sum(5),f=sum(6),g=sum(7))", "at most 8 value columns"},

		{"", "empty"},
		{"()", "empty parentheses"},
		{"packets", `unknown column "packets"`},
		{"avg(pkt_len())", `unknown column "avg(pkt_len())"`},
		{"sum", `unknown column "sum"`},
		{"sum()", "sum() has no value"},
		{"calls, bytes", "several columns need parentheses: '(calls, bytes)'"},
		{"(calls), (bytes)", "one pair of parentheses"},
		{"((calls), bytes)", `unknown column "(calls)"`},
		{"(calls,)", "missing beside a comma"},
		{"(calls,,bytes)", "missing beside a comma"},
		{"(calls", `"(" without ")"`},
		{"calls)", `")" without "("`},
		{"(bytes, bytes)", "two columns are named bytes"},
		{"(sum(pkt_len()), sum(pkt_len()))", "two columns are named sum_pkt_len"},
		{"(calls, calls)", "two columns are named calls"},
		{"n=calls", "calls keeps its own name"},
		{"n=bytes", "bytes keeps its own name"},
		{"calls=sum(pkt_len())", "reserved"},
		{"x_missing=sum(pkt_len())", "reserved"},
		{"x_lost=sum(pkt_len())", "reserved"},
		{"1x=sum(pkt_len())", "cannot name a column"},
		{"a-b=sum(pkt_len())", "cannot name a column"},
		{"=sum(pkt_len())", "cannot name a column"},
	} {
		got, err := parseStat(tc.in)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: %+v, %v; want an error with %q", tc.in, got, err, tc.want)
		} else if tc.want != later && strings.Contains(err.Error(), later) {
			t.Errorf("%q: a mistake is reported as %s: %v", tc.in, later, err)
		}
	}
}

// TestStatFlagChecks pins what --stat and --interval are refused with, before
// a target is looked up.
func TestStatFlagChecks(t *testing.T) {
	restoreRunGlobals(t)
	const noTarget = "nonexist0"
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--stat", "calls"}, noTarget},
		{[]string{"--func", "h", "--func", "h_miss", "--stat", "calls", "--json", "--sum-progs", "--interval", "2"}, noTarget},
		{[]string{"--sum-progs"}, "--sum-progs needs"},
		{[]string{"--top", "1"}, "--top needs --stat"},
		{[]string{"--stat", "calls", "--top", "-1"}, "nonnegative"},
		{[]string{"--stat", "calls", "--top", "0", "--json"}, "--top cannot"},
		{[]string{"--stat", "calls", "--func", "h@p"}, "requires inject-run"},
		{[]string{"--stat", "calls", "--top", "0"}, noTarget},
		{[]string{"--stat", "(calls, bytes)", "--interval", "0", "--json"}, noTarget},
		{[]string{"--stat", "bytes", "--mode", "exit", "eth/ipv4/tcp where action == XDP_DROP"}, noTarget},
		{[]string{"--interval", "2"}, "--interval needs --stat"},
		{[]string{"--stat", "calls", "--interval", "-1"}, "--interval must be between 0 and"},
		{[]string{"--stat", "calls", "--stat", "bytes"}, noTarget},
		{[]string{"--stat", "calls", "--stat", "calls by action"}, "--mode exit"},
		{[]string{"--stat", "calls by @a", "--stat", "calls by @b", "--stat", "calls by @c"}, "at most two"},
		{[]string{"--stat", "(sum(1),sum(2),sum(3),sum(4))", "--stat", "(sum(1),sum(2),sum(3),sum(4)) by ipv4.ttl"}, "across all tables"},
		{[]string{"--stat", "calls by action"}, "--mode exit"},
		{[]string{"--stat", "calls by action", "--mode", "exit", "--func", "x"}, "cannot use --func"},
		{[]string{"--stat", "calls by arg:site"}, "requires --hooks-json"},
		{[]string{"--stat", "calls by action", "--mode", "exit"}, noTarget},
		{[]string{"--stat", "calls", "--mode", "entry", "--mode", "exit"}, "both entry and exit is not supported yet"},
		{[]string{"--stat", "calls", "--mode", "xdp"}, "--stat counts with an observer"},
		{[]string{"--stat", "calls", "-w", "x.pcap"}, noTarget},
		{[]string{"--stat", "calls", "-w", "x.pcapng", "--record", "none"}, noTarget},
		{[]string{"--stat", "calls", "-w", "x.pcapng", "--record", "entry", "--record-max", "8"}, noTarget},
		{[]string{"--stat", "calls", "--record", "filter"}, "--record with --stat requires -w PATH"},
		{[]string{"--stat", "calls", "--record-ident"}, "--record-ident with --stat requires -w PATH"},
		{[]string{"--stat", "calls", "--record-ident", "-w", "x.pcapng"}, noTarget},
		{[]string{"--stat", "calls", "--json", "-w", "x.pcap"}, noTarget},
		{[]string{"--stat", "calls", "--json", "-w", "-"}, "stdout"},
		{[]string{"--stat", "calls", "--json", "--write="}, "stdout"},
		{[]string{"--stat", "calls", "--json", "-w", "/dev/stdout"}, "stdout"},
		{[]string{"--stat", "calls", "-w", "/proc/self/fd/1"}, "stdout"},
		{[]string{"--stat", "calls", "--split-by-tag"}, "--stat cannot be combined with --split-by-tag"},
		{[]string{"--stat", "calls", "--emit", "entry"}, "--stat cannot be combined with --emit"},
		{[]string{"--stat", "calls", "-c", "5"}, "cannot be combined with --count"},
		{[]string{"--stat", "calls", "--snaplen", "128"}, "cannot be combined with --snaplen"},
		{[]string{"--stat", "calls", "--null-output"}, "cannot be combined with --null-output"},
		{[]string{"--stat", "calls", "--arg-echo"}, "cannot be combined with --arg-echo"},
		{[]string{"--stat", "calls", "--dump-asm", "full"}, "cannot be combined with --dump-asm"},
		{[]string{"--stat", "calls", "eth/ipv4/tcp capture headers"}, "does not take a filter with a capture clause"},
	} {
		_, _, err := runRoot(t, append(slices.Clone(noIface), tc.args...)...)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: %v, want an error with %q", tc.args, err, tc.want)
		}
	}
}

func TestStatPacketColumns(t *testing.T) {
	cols, err := parseStatColumns("(bytes, sum(ipv4.ttl + ipv4.diffserv), payload=sum(ipv4.total_length - ipv4.ihl * 4), sum(pkt_len() - 14), sum(arg:site))")
	if err != nil {
		t.Fatal(err)
	}
	if len(cols) != 5 || cols[1].name != "sum_ipv4_ttl_ipv4_diffserv" || cols[2].expr != "ipv4.total_length - ipv4.ihl * 4" || cols[2].name != "payload" {
		t.Fatalf("columns %+v", cols)
	}
	for i, c := range cols {
		if want := i >= 1 && i <= 3; c.canMiss() != want || (c.packet != nil) != want {
			t.Errorf("column %d %+v packet=%v", i, c, want)
		}
	}
}

func TestParseStatBy(t *testing.T) {
	for _, by := range []string{"action", "@by", "arg:site", "arg:status.ret", "ipv4.protocol", "ip.ttl", "tcp.dport[0:8]", "arg:key[0]", "arg:value->port", "tcp.dport", "ipv4.dst", "ipv6.src", "eth.dst"} {
		req, err := parseStat("(bytes,sum(arg:by)) by " + by)
		if err != nil {
			t.Fatal(err)
		}
		wantField := strings.Contains(by, ".") && by != "arg:status.ret"
		if req.by != by || len(req.columns) != 2 || (req.field != nil) != wantField {
			t.Errorf("by %s: %+v", by, req)
		}
	}
	req, err := parseStat("(bytes,a=sum(1),b=sum(2),c=sum(3),d=sum(4),e=sum(5),f=sum(6),g=sum(7)) by ipv4.protocol")
	if err != nil || req.field == nil {
		t.Fatalf("8 sums with 7 packet expressions and a key: %v", err)
	}
}

func TestStatDecimalInterval(t *testing.T) {
	restoreRunGlobals(t)
	for text, want := range map[string]time.Duration{"010": 10 * time.Second, "08": 8 * time.Second} {
		app := newRootCommand()
		app.Writer, app.ErrWriter = io.Discard, io.Discard
		app.Action = func(_ context.Context, c *cli.Command) error {
			o, err := parseRunOptions(c)
			if err == nil && o.stat.interval != want {
				t.Errorf("--interval %s: got %s, want %s", text, o.stat.interval, want)
			}
			return err
		}
		if err := app.Run(t.Context(), []string{"bpf-ninja", "--stat", "calls", "--interval", text}); err != nil {
			t.Error(err)
		}
	}
}

func TestStatMaxEntries(t *testing.T) {
	var req statRequest
	if err := req.parseTables([]string{"calls by ipv4.dst max_entries 50000", "hist(pkt_len()) by arg:site max_entries 010", "calls by @tags max_entries 1", "bytes by action max_entries 1000000", "calls by action"}, false); err != nil {
		t.Fatal(err)
	}
	for i, spec := range req.specs() {
		if spec.MaxEntries != []int{50000, 10, 1, 1000000, 0}[i] || spec.By != []string{"ipv4.dst", "arg:site", "@tags", "action", "action"}[i] {
			t.Errorf("table %d: %+v", i, spec)
		}
	}
	for _, bad := range []string{"calls max_entries 5", "calls max_entries 5 by ipv4.dst", "calls by max_entries 9", "calls by action max_entries", "bytes by action max_entries 1 max_entries 2", "calls by action max_entries 1 extra"} {
		if _, err := parseStat(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, n := range []string{"0", "-1", "+3", "1.5", "1_000", "0x10", "1000001", "18446744073709551616"} {
		if _, err := parseStat("bytes by action max_entries " + n); err == nil || !strings.Contains(err.Error(), "max_entries") {
			t.Errorf("%q: %v", n, err)
		}
	}
}
