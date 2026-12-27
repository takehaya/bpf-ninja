package dsltest

import (
	"encoding/binary"
	"slices"
	"testing"

	"github.com/takehaya/bpf-ninja/pkg/kunai"
	"github.com/takehaya/bpf-ninja/pkg/kunai/ast"
	"github.com/takehaya/bpf-ninja/pkg/kunai/codegen"
	"github.com/takehaya/bpf-ninja/pkg/kunai/parser"
	"github.com/takehaya/bpf-ninja/pkg/kunai/resolve"
	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab"
)

func parseValues(t *testing.T, values ...string) []*ast.ArithExpr {
	t.Helper()
	var args []*ast.ArithExpr
	for _, s := range values {
		e, err := parser.ParseValue(s)
		if err != nil {
			t.Fatalf("parse %q: %v", s, err)
		}
		args = append(args, e)
	}
	return args
}

func valueRunner(t *testing.T, filter string, values ...string) *Runner {
	t.Helper()
	out, err := kunai.CompileWithValues(filter, parseValues(t, values...), codegen.Capabilities{})
	if err != nil {
		t.Fatalf("compile %q with %v: %v", filter, values, err)
	}
	return NewFromOutput(t, filter, out, 0)
}

// compileValues compiles filter with host values against the vocabulary v.
func compileValues(t *testing.T, filter string, v map[string]*vocab.ProtocolSpec, values ...string) (codegen.Output, error) {
	t.Helper()
	f, err := parser.Parse(filter, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := resolve.ResolveWithOptions(f, v, nil, resolve.Options{Values: parseValues(t, values...)})
	if err != nil {
		return codegen.Output{}, err
	}
	return codegen.Gen(p, codegen.Capabilities{})
}

// checkValues checks the mask separately from the results so a missing
// field cannot pass for a zero. Return the words for aggregate checks.
func (r *Runner) checkValues(t *testing.T, pkt []byte, mask uint64, want ...uint64) []uint64 {
	t.Helper()
	matched, data := r.matchOutput(t, pkt)
	if !matched {
		t.Fatalf("%q: requesting values must preserve the match", r.expr)
	}
	data = data[keyValueSize:]
	if len(data) != 8*(len(want)+1) {
		t.Fatalf("got %d result bytes, want a mask and %d values", len(data), len(want))
	}
	got := make([]uint64, len(want))
	for i := range got {
		got[i] = binary.NativeEndian.Uint64(data[8*(i+1):])
	}
	if bits := binary.NativeEndian.Uint64(data); bits != mask || !slices.Equal(got, want) {
		t.Fatalf("%q, %d bytes: got mask %#x %v, want %#x %v", r.expr, len(pkt), bits, got, mask, want)
	}
	return got
}

func TestBpfValuePayload(t *testing.T) {
	// The filter only needs the IPv4 TTL. TCP's start depends on IHL,
	// and only the values ask for TCP fields and the MSS option.
	const filter = "eth/ipv4@ip/tcp where ip.ttl == 255"
	r := valueRunner(t, filter,
		"ip.total_length - ip.ihl * 4 - tcp.data_offset * 4",
		"tcp.options.MSS.value", "tcp.sport", "ip.ttl + 1", "pkt_len()",
		"ip.src[16:32]", "ip.diffserv", "tcp.dport + (ip.ttl * 2)")
	var got, want uint64
	for i := range 256 {
		payload := (i * 37) % 1201
		ihl, doff := 20+4*(i%11), 20+4*((i/11)%11)
		length := ihl + doff + payload
		frame := make([]byte, max(60, 14+length)) // Ethernet padding is not payload.
		frame[12] = 8
		ip := frame[14:]
		ip[0], ip[8], ip[9] = 0x40|byte(ihl/4), 255, 6
		binary.BigEndian.PutUint16(ip[2:], uint16(length))
		ip[14], ip[15] = 0x12, 0x34
		tcp := ip[ihl:]
		binary.BigEndian.PutUint16(tcp, uint16(1024+i))
		binary.BigEndian.PutUint16(tcp[2:], 443)
		tcp[12] = byte(doff/4) << 4
		mask, mss := uint64(0xfd), uint64(0)
		if doff > 20 {
			copy(tcp[20:], []byte{2, 4, 5, 180})
			mask, mss = 0xff, 1460
		}
		words := r.checkValues(t, frame, mask, uint64(payload), mss, uint64(1024+i), 256, uint64(len(frame)), 0x1234, 0, 953)
		got += words[0]
		want += uint64(payload)
		ip[8] = 254
		r.MustReject(t, frame, "where still rejects the other TTL")
	}
	if got != want {
		t.Fatalf("payload sum %d, want %d", got, want)
	}
}

func TestBpfValuePresence(t *testing.T) {
	r := valueRunner(t, "eth/vlan@tag?/ipv4/(tcp|udp)",
		"ipv4.ttl", "tag.tci", "tag.tci + 1", "udp.dport", "tcp.dport", "ipv4.ttl - 65")
	tcp := v4tcpFrame(t, nil)
	r.checkValues(t, tcp, 0x31, 64, 0, 0, 0, 80, ^uint64(0))
	udp := BuildEthIPv4UDP(t, 1234, 53, nil)
	tagged := slices.Insert(udp, 12, 0x81, 0, 0, 5)
	r.checkValues(t, tagged, 0x2f, 64, 5, 6, 53, 0, ^uint64(0))
	r.checkValues(t, tcp, 0x31, 64, 0, 0, 0, 80, ^uint64(0))

	// The alternation alone needs a guard even with no optional layers.
	alt := valueRunner(t, "eth/ipv4/(tcp|udp)", "tcp.dport", "udp.dport")
	alt.checkValues(t, tcp, 1, 80, 0)
	alt.checkValues(t, udp, 2, 0, 53)

	empty := valueRunner(t, "eth/vlan@v{0,0}/ipv4", "v.tci", "ipv4.ttl")
	empty.checkValues(t, tcp, 2, 0, 64)
}

func TestBpfValueWithSetKey(t *testing.T) {
	const filter = "eth/ipv4/tcp[dport in @ports]"
	caps := codegen.Capabilities{Lang: codegen.LangCaps{SetSlots: newSpecSetSlots([]specSet{{Name: "ports", Width: 16}})}}
	out, err := kunai.CompileWithValues(filter, parseValues(t, "tcp.sport + 1"), caps)
	if err != nil {
		t.Fatal(err)
	}
	r := NewFromOutput(t, filter, out, 0)
	frame := BuildEthIPv4TCP(t, 1234, 443)
	matched, region := r.MatchKey(t, frame)
	if !matched || !slices.Equal(r.SetKey(t, region, "ports"), binary.NativeEndian.AppendUint16(nil, 443)) {
		t.Fatalf("match %t, key region %x, want port 443", matched, region)
	}
	r.checkValues(t, frame, 1, 1235)
}

func TestBpfValueIPv6(t *testing.T) {
	r := valueRunner(t, "eth/ipv6/tcp", "ipv6.src[0:64]", "ipv6.exts[1].next_header", "ipv6.next_header", "tcp.dport")
	opts := IPv6WithExtsOpts{FinalNextHeader: 6, DstPort: 443, Exts: []IPv6Ext{{HdrExtLen: 3}, {HdrExtLen: 1}}}
	r.checkValues(t, BuildIPv6WithExts(t, opts), 15, 0xfe80000000000000, 6, 6, 443)
	opts.Exts = opts.Exts[:1]
	r.checkValues(t, BuildIPv6WithExts(t, opts), 13, 0xfe80000000000000, 0, 6, 443)
}

func TestBpfValueOptions(t *testing.T) {
	const filter = "eth/ipv4/tcp"
	r := valueRunner(t, filter, "tcp.options.MSS.value", "tcp.dport")
	plain := New(t, filter)
	for _, opt := range [][]byte{{2, 4, 5, 180}, {2, 1, 0, 0}, {1, 1, 1, 1}} {
		frame := v4tcpFrame(t, nil)
		frame = slices.Insert(frame, 54, opt...)
		frame[46] = 6 << 4
		frame[17] += 4
		plain.MustMatch(t, frame, "TCP with an option region")
		if opt[1] == 4 {
			r.checkValues(t, frame, 3, 1460, 80)
		} else {
			r.checkValues(t, frame, 2, 0, 80)
		}
	}
}

// A 17-bit primary field at the end of a header, starting at bit 7 of
// its third-last byte, uses a four-byte load. The filter can match the
// whole header even when the load needs one more byte than is readable.
func valueWindow(t *testing.T, size int) (codegen.Output, map[string]*vocab.ProtocolSpec) {
	t.Helper()
	v := map[string]*vocab.ProtocolSpec{"eth": {Name: "eth", Fields: []vocab.Field{
		{Name: "pad", Bits: (size - 3) * 8}, {Name: "hi", Bits: 7}, {Name: "lo", Bits: 17},
	}}}
	f, err := parser.Parse("eth", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := resolve.ResolveWithOptions(f, v, nil, resolve.Options{Values: parseValues(t, "eth.hi", "eth.lo + 1", "pkt_len()")})
	if err != nil {
		t.Fatal(err)
	}
	out, err := codegen.Gen(p, codegen.Capabilities{})
	if err != nil {
		t.Fatal(err)
	}
	if got := out.Capture.FilterMinPrefix; got != size+1 {
		t.Fatalf("%d-byte header: value needs %d bytes, got prefix %d", size, size+1, got)
	}
	return out, v
}

func TestBpfValueWindow(t *testing.T) {
	for _, size := range []int{64, 511, 512} {
		out, v := valueWindow(t, size)
		r := NewFromOutput(t, "eth", out, 0)
		plain := NewWithVocab(t, "eth", v)
		pkt := make([]byte, size+1)
		copy(pkt[size-3:], []byte{0x55, 0x12, 0x34, 0x56})
		plain.MustMatch(t, pkt[:size], "complete header")
		r.checkValues(t, pkt[:size], 5, 0x2a, 0, uint64(size))
		if size == 512 {
			r.checkValues(t, pkt, 5, 0x2a, 0, 513)
		} else {
			r.checkValues(t, pkt, 7, 0x2a, 0x11235, uint64(size+1))
		}
		r.MustReject(t, pkt[:size-1], "header itself truncated")
	}
}
