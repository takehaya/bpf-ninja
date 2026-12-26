package main

import (
	"slices"
	"strings"
	"testing"
)

func TestParseStat(t *testing.T) {
	const length = "pkt_len()"
	for in, want := range map[string][]statColumn{
		"calls":                                  {},
		"(calls)":                                {},
		"bytes":                                  {{"bytes", length}},
		" ( calls , bytes ) ":                    {{"bytes", length}},
		"(bytes, calls)":                         {{"bytes", length}},
		"sum(pkt_len())":                         {{"sum_pkt_len", length}},
		"sum( pkt_len( ) )":                      {{"sum_pkt_len", "pkt_len( )"}},
		"len=sum(pkt_len())":                     {{"len", length}},
		"(calls, l1 = sum(pkt_len()))":           {{"l1", length}},
		"(bytes, sum(pkt_len()))":                {{"bytes", length}, {"sum_pkt_len", length}},
		"(a=sum(pkt_len()), by_=sum(pkt_len()))": {{"a", length}, {"by_", length}},
	} {
		if got, err := parseStat(in); err != nil || !slices.Equal(got, want) {
			t.Errorf("%q: %+v, %v; want %+v", in, got, err, want)
		}
	}
}

func TestParseStatRefuses(t *testing.T) {
	const later = "not supported yet"
	for _, tc := range []struct{ in, want string }{
		// Planned forms are told apart from mistakes.
		{"calls by action", later},
		{"(calls, bytes) by @teid", later},
		{"bytes by arg:status.ret", later},
		{"hist(pkt_len())", later},
		{"(calls, h=hist(pkt_len()))", later},
		{"min(pkt_len())", later},
		{"max(arg:value->port)", later},
		{"sum(arg:value->port)", later},
		{"arg:value->port", later},
		{"sum(pkt_len() - 14)", later},
		{"sum(ipv4.ttl + ipv4.diffserv)", later},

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
		{[]string{"--lookup-stats", "pols", "--json", "--sum-progs", "--interval", "2"}, noTarget},
		{[]string{"--lookup-stats", "pols", "--func", "a"}, "cannot be combined with --func"},
		{[]string{"--lookup-stats", "pols", "--site", "a"}, "cannot be combined with --site"},
		{[]string{"--lookup-stats", "pols", "--stat", "calls"}, "cannot be combined with --stat"},
		{[]string{"--lookup-stats", "pols", "-w", "x"}, "cannot be combined with --write"},
		{[]string{"--sum-progs"}, "--sum-progs needs"},
		{[]string{"--stat", "(calls, bytes)", "--interval", "0", "--json"}, noTarget},
		{[]string{"--stat", "bytes", "--mode", "exit", "eth/ipv4/tcp where action == XDP_DROP"}, noTarget},
		{[]string{"--interval", "2"}, "--interval needs --stat"},
		{[]string{"--stat", "calls", "--interval", "-1"}, "--interval must be between 0 and"},
		{[]string{"--stat", "calls", "--stat", "bytes"}, "several tables in one run are not supported yet"},
		{[]string{"--stat", "calls by action"}, "not supported yet"},
		{[]string{"--stat", "calls", "--mode", "entry", "--mode", "exit"}, "both entry and exit is not supported yet"},
		{[]string{"--stat", "calls", "--mode", "xdp"}, "--stat counts with an observer"},
		{[]string{"--stat", "calls", "-w", "x.pcap"}, "cannot be combined with --write"},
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
