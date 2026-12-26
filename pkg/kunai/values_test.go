package kunai

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf/asm"
	"github.com/takehaya/bpf-ninja/pkg/kunai/ast"
	"github.com/takehaya/bpf-ninja/pkg/kunai/codegen"
	"github.com/takehaya/bpf-ninja/pkg/kunai/parser"
)

func TestParseValue(t *testing.T) {
	for _, tc := range []struct {
		src string
		col int
	}{
		{"", 1}, {"ipv4.ttl +", 11}, {"1 2", 3}, {"1,2", 2}, {"1)", 2},
		{"  true", 3}, {"action == XDP_DROP", 1}, {"action", 7},
		{"ipv4.ttl == 1", 1}, {"tcp.options.valid", 1}, {"192.0.2.1", 1},
	} {
		_, err := parser.ParseValue(tc.src)
		var syn *parser.SyntaxError
		if !errors.As(err, &syn) || syn.Pos != (ast.Position{Line: 1, Col: tc.col}) {
			t.Errorf("ParseValue(%q) = %v, want syntax error at 1:%d", tc.src, err, tc.col)
		}
	}
	const src = "(ipv4.ttl + 1) * 2 | pkt_len() >> 4"
	got, err := parser.ParseValue(src)
	if err != nil {
		t.Fatal(err)
	}
	if got.Op != ast.ArithOr || got.Left.Op != ast.ArithMul || got.Left.Left.Op != ast.ArithAdd || got.Right.Op != ast.ArithShr {
		t.Fatalf("wrong precedence for %q: %+v", src, got)
	}
}

func compileValues(t *testing.T, filter string, values ...string) (codegen.Output, error) {
	t.Helper()
	var args []*ast.ArithExpr
	for _, src := range values {
		e, err := parser.ParseValue(src)
		if err != nil {
			t.Fatalf("parse %q: %v", src, err)
		}
		args = append(args, e)
	}
	return CompileWithValues(filter, args, codegen.Capabilities{})
}

func TestValueTypes(t *testing.T) {
	for _, tc := range []struct{ filter, value, want string }{
		{"eth", "ipv4.ttl", "ipv4"},
		{"eth/ipv4", "ipv4.ttl + 256", "bit<8>"},
		{"eth/ipv4", "ipv4.ttl / 0", "division by zero"},
		{"eth/ipv4", "1 + (ipv4.ttl % 0)", "modulo by zero"},
		{"eth/ipv6", "ipv6.src", "slice"},
		{"eth/ipv6", "ipv6.src[0:65] + 1", "slice"},
		{"eth/ipv6", "1 + int<128>(1)", "64 bits"},
		{"eth/ipv6", "ipv6.exts.next_header", "outside any/all"},
		{"eth/ipv6", "ipv6.src[64:128]", ""},
		{"eth/ipv4/tcp", "tcp.flags & SYN", ""},
		{"eth/ipv4/(tcp|udp) where tcp.options.MSS.value == 1460 and tcp.options.WS.shift == 7", "tcp.sport", ""},
		{"eth/ipv4/tcp[mss.value == 1460, ws.shift == 7]", "tcp.options.MSS.value", "value 2 reads"},
	} {
		_, err := compileValues(t, tc.filter, "0", tc.value)
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%q value %q: got %v, want %q", tc.filter, tc.value, err, tc.want)
		}
	}
}

func TestValueSlots(t *testing.T) {
	const filter = "eth/ipv4/tcp where tcp.sport != 1"
	for _, n := range []int{1, 8} {
		args := slices.Repeat([]string{"0"}, n)
		args[n-1] = plusChain(15 - n)
		out, err := compileValues(t, filter, args...)
		if err != nil {
			t.Fatal(err)
		}
		if out.Values.Present != -56 || !slices.Equal(out.Values.Offsets, []int16{-64, -72, -80, -88, -96, -104, -112, -120}[:n]) {
			t.Errorf("unexpected layout %+v", out.Values)
		}
		args[n-1] = plusChain(16 - n)
		if _, err := compileValues(t, filter, args...); !errors.Is(err, codegen.ErrNotImplemented) {
			t.Errorf("accepted excessive nesting with %d values: %v", n, err)
		}
	}
	if _, err := compileValues(t, "where false", slices.Repeat([]string{"1"}, 9)...); err == nil {
		t.Fatal("accepted 9 values")
	}
}

func TestValueJumps(t *testing.T) {
	for _, tc := range []struct {
		filter string
		values []string
	}{
		{"eth/vlan?/ipv4/tcp where tcp.sport == 1", []string{"vlan.tci", "tcp.dport + ipv4.ttl", "tcp.options.MSS.value"}},
		{"eth/ipv6/srv6", []string{"ipv6.exts[0].next_header", "srv6.segments[srv6.last_entry].addr[1:65]"}},
		{"eth/ipv4/(tcp|udp)", []string{"tcp.data_offset", "udp.dport"}},
	} {
		out, err := compileValues(t, tc.filter, tc.values...)
		if err != nil {
			t.Fatal(err)
		}
		start := slices.IndexFunc(out.Main, func(ins asm.Instruction) bool { return ins.Symbol() == "dsl_values" })
		if start < 0 {
			t.Fatal("no value section")
		}
		for i := range 9 {
			ins := out.Main[start+1+i]
			if ins.OpCode != asm.StoreMemOp(asm.DWord) || ins.Dst != asm.R10 || ins.Offset != int16(-56-8*i) || ins.Src != asm.R4 || out.Main[start].Constant != 0 {
				t.Errorf("slot %d not zeroed: %v", i, ins)
			}
		}
		for _, ins := range out.Main[start:] {
			if ins.Reference() == "dsl_reject" {
				t.Errorf("%q: value can reject: %v", tc.filter, ins)
			}
		}
	}
}

func TestValuePacketLenFetcher(t *testing.T) {
	e, err := parser.ParseValue("pkt_len() + 1")
	if err != nil {
		t.Fatal(err)
	}
	caps := codegen.Capabilities{Lang: codegen.LangCaps{PacketLenFetcher: testPktLenFetcher{}}}
	out, err := CompileWithValues("where true", []*ast.ArithExpr{e}, caps)
	if err != nil {
		t.Fatal(err)
	}
	if !out.Capture.NoPacketRead || !slices.Contains(out.Main, asm.Mov.Reg32(asm.R3, asm.R8)) {
		t.Fatalf("expected the host length without a packet copy:\n%v", out.Main)
	}
}

func TestCompileWithoutValues(t *testing.T) {
	for _, filter := range []string{"eth", "where true", "eth/ipv4/tcp where false"} {
		plain, err := Compile(filter, codegen.Capabilities{})
		if err != nil {
			t.Fatal(err)
		}
		empty, err := CompileWithValues(filter, []*ast.ArithExpr{}, codegen.Capabilities{})
		if err != nil || !reflect.DeepEqual(plain, empty) || plain.Values.Present != 0 || plain.Values.Offsets != nil {
			t.Errorf("%q: empty values changed output: %v", filter, err)
		}
	}
}

func TestWideValueSlots(t *testing.T) {
	e, err := parser.ParseValue("ip.dst")
	if err != nil {
		t.Fatal(err)
	}
	caps := codegen.Capabilities{Host: codegen.HostLayout{WideValues: true}}
	args := slices.Repeat([]*ast.ArithExpr{e}, 4)
	out, err := CompileWithValues("eth/ipv6@ip", args, caps)
	if err != nil {
		t.Fatal(err)
	}
	s := out.Values
	if !slices.Equal(s.HighOffsets, []int16{-96, -104, -112, -120}) || !slices.Equal(s.Offsets, []int16{-64, -72, -80, -88}) || s.Protocols[0] != "ipv6" || s.MaxFieldBits[0] != 128 {
		t.Fatalf("slots %+v", s)
	}
	if _, err := CompileWithValues("eth/ipv6@ip", append(args, e), caps); err == nil || !strings.Contains(err.Error(), "10 words") {
		t.Fatalf("word limit: %v", err)
	}
	expr, err := parser.ParseValue("ip.dst + 1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CompileWithValues("eth/ipv6@ip", []*ast.ArithExpr{expr}, caps); err == nil {
		t.Fatal("accepted wide arithmetic")
	}
}
