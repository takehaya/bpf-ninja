package dsltest

import (
	"encoding/binary"
	"encoding/hex"
	"net"
	"testing"

	"github.com/google/gopacket/layers"
)

const gtpChain = "eth/ipv4/udp/gtp/ipv4/tcp"

// TestEthIPv4TCPMatch is the canonical "filter compiles, runs, and
// classifies traffic correctly" smoke test. It compiles the
// `eth/ipv4/tcp` chain and feeds in two frames: a plain IPv4/TCP
// frame (must match) and an IPv4/UDP frame (must not match). When
// this passes we know the per-CPU scratch + bpf_xdp_load_bytes
// wrapper, the kunai filter, and the BPF_PROG_TEST_RUN plumbing
// all line up — every later case in this file builds on this
// foundation.
func TestEthIPv4TCPMatch(t *testing.T) {
	r := New(t, "eth/ipv4/tcp")
	r.MustMatch(t, BuildEthIPv4TCP(t, 12345, 80), "eth/ipv4/tcp frame")
	r.MustReject(t, BuildEthIPv4UDP(t, 12345, 53, []byte("query")), "UDP against eth/ipv4/tcp filter")
}

// TestNestedBoolEq covers bool-eq `(cmp) == (cmp)` (XNOR) and its nesting
// on either operand. genBoolEq parks each level's LHS in a distinct arith
// slot (top-down by nesting depth); a single fixed slot let a nested
// bool-eq clobber an enclosing one — the right/both-nested cases pin that.
func TestNestedBoolEq(t *testing.T) {
	pkt := func(dp, sp uint16) []byte {
		o := Defaults()
		o.DstPort, o.SrcPort = dp, sp
		return Build(t, o)
	}

	flat := New(t, "eth/ipv4/tcp where (tcp.dport == 443) == (tcp.sport == 443)")
	flat.MustMatch(t, pkt(443, 443), "T == T")
	flat.MustMatch(t, pkt(80, 12345), "F == F")
	flat.MustReject(t, pkt(443, 12345), "T == F")
	flat.MustReject(t, pkt(80, 443), "F == T")

	left := New(t, "eth/ipv4/tcp where ((tcp.dport == 443) == (tcp.sport == 443)) == (tcp.dport == 80)")
	left.MustMatch(t, pkt(80, 12345), "(F==F=T) == (T) -> T")
	left.MustReject(t, pkt(443, 443), "(T==T=T) == (F) -> F")

	right := New(t, "eth/ipv4/tcp where (tcp.dport == 80) == ((tcp.dport == 443) == (tcp.sport == 443))")
	right.MustMatch(t, pkt(80, 12345), "(T) == (F==F=T) -> T")
	right.MustReject(t, pkt(443, 443), "(F) == (T==T=T) -> F")

	both := New(t, "eth/ipv4/tcp where ((tcp.dport == 443) == (tcp.sport == 443)) == ((tcp.dport == 80) == (tcp.sport == 80))")
	both.MustReject(t, pkt(80, 12345), "(F==F=T) == (T==F=F) -> F")
	both.MustMatch(t, pkt(443, 80), "(T==F=F) == (F==F=T)... -> T")
	both.MustMatch(t, pkt(80, 80), "(F==F=T) == (T==T=T) -> T")
}

// TestMplsChainBoundaries pins the bounded mpls{n,m} quantifier's count
// boundaries. MPLS has no self-dispatch ethertype (NO_CHECK), so the
// label-stack length is defined by the bottom-of-stack s-bit alone: the
// chain must reject a stack shorter than n (under-run) and longer than m
// (over-run) on the s-bit itself, not lean on the next layer's
// self-validation to mop up the mis-parse. Covers both the static unroll
// (m <= staticChainCap) and the bpf_loop path (m = 10), the latter for the
// single-label under-run that bypassed its RangeMin floor.
func TestMplsChainBoundaries(t *testing.T) {
	mpls := func(labels ...uint32) []byte {
		o := Defaults()
		o.MPLS = labels
		return Build(t, o)
	}

	r14 := New(t, "eth/mpls{1,4}/ipv4/tcp")
	r14.MustMatch(t, mpls(16), "{1,4} 1 label")
	r14.MustMatch(t, mpls(16, 17, 18, 19), "{1,4} 4 labels")
	r14.MustReject(t, mpls(), "{1,4} 0 labels (under-run)")
	r14.MustReject(t, mpls(16, 17, 18, 19, 20), "{1,4} 5 labels (over-run)")
	// 5th label whose top nibble is 0x4 would mimic an ipv4 version if the
	// over-run leaked to the next layer; the s-bit guard rejects it first.
	r14.MustReject(t, mpls(16, 17, 18, 19, 0x40000), "{1,4} 5 labels (crafted over-run)")

	r22 := New(t, "eth/mpls{2,2}/ipv4/tcp")
	r22.MustMatch(t, mpls(16, 17), "{2,2} 2 labels")
	r22.MustReject(t, mpls(16), "{2,2} 1 label (under-run)")
	r22.MustReject(t, mpls(16, 17, 18), "{2,2} 3 labels (over-run)")

	r23 := New(t, "eth/mpls{2,3}/ipv4/tcp")
	r23.MustMatch(t, mpls(16, 17), "{2,3} 2 labels")
	r23.MustMatch(t, mpls(16, 17, 18), "{2,3} 3 labels")
	r23.MustReject(t, mpls(16), "{2,3} 1 label (under-run)")
	r23.MustReject(t, mpls(16, 17, 18, 19), "{2,3} 4 labels (over-run)")

	// {2,10} exceeds staticChainCap so it takes the bpf_loop path. Its
	// pre-loop chain-end check must reject a single-label under-run instead
	// of jumping past the post-loop RangeMin floor (which would wrongly
	// accept it, since the 1-label stack lands the next layer correctly).
	r210 := New(t, "eth/mpls{2,10}/ipv4/tcp")
	r210.MustMatch(t, mpls(16, 17), "{2,10} 2 labels")
	r210.MustMatch(t, mpls(16, 17, 18, 19, 20, 21), "{2,10} 6 labels")
	r210.MustReject(t, mpls(16), "{2,10} 1 label (bpf_loop under-run)")
}

// TestEthIPv4TCPDportPredicate exercises a primary-header predicate
// (`tcp[dport==443]`). Confirms the predicate path runs in the
// scratch-buffer wrapper and that byte-swap-at-codegen handles the
// 16-bit dport correctly.
func TestEthIPv4TCPDportPredicate(t *testing.T) {
	r := New(t, "eth/ipv4/tcp[dport==443]")
	r.MustMatch(t, BuildEthIPv4TCP(t, 12345, 443), "tcp dport=443")
	r.MustReject(t, BuildEthIPv4TCP(t, 12345, 80), "tcp dport=80 vs filter dport=443")
}

// TestEthIPv6TCPMatch verifies the v6 path: IPv6 next_header dispatch
// + bit<128> field handling for the source/destination addresses.
func TestEthIPv6TCPMatch(t *testing.T) {
	r := New(t, "eth/ipv6/tcp")
	src := net.ParseIP("fe80::1")
	dst := net.ParseIP("fe80::2")
	r.MustMatch(t, BuildEthIPv6TCP(t, src, dst, 1234, 80), "eth/ipv6/tcp frame")
}

// TestEthIPv4SrcCIDR exercises the IPv4 CIDR predicate codegen.
func TestEthIPv4SrcCIDR(t *testing.T) {
	r := New(t, "eth/ipv4[src==10.0.0.0/8]/tcp")
	r.MustMatch(t, BuildEthIPv4TCP(t, 12345, 80), "10.0.0.1 in 10.0.0.0/8")
	o := Defaults()
	o.SrcIP = net.ParseIP("172.16.0.1")
	r.MustReject(t, Build(t, o), "172.16.0.1 not in 10.0.0.0/8")
}

// TestParserMachineGTPNoFlags is the simplest GTP shape: version 1,
// pt=1, no E/S/PN — the start state's transition select takes the
// (0,0,0) -> accept branch and offsetBase advances by 8 only. The
// inner IPv4 must satisfy the NIBBLE sanity check.
func TestParserMachineGTPNoFlags(t *testing.T) {
	r := New(t, gtpChain)
	pkt := BuildGTPU(t, GTPUOpts{
		TEID:    0xdeadbeef,
		Flags:   0x30, // version=1, pt=1, all of e/s/pn=0
		MsgType: 0xff,
	})
	r.MustMatch(t, pkt, "plain GTP-U (no opt, no ext)")
}

// TestParserMachineGTPOpt covers the parse_opt state: any of E/S/PN
// set forces the optional 4-byte block. The opt's next_ext == 0
// terminates parsing without entering the ext chain.
func TestParserMachineGTPOpt(t *testing.T) {
	r := New(t, gtpChain)
	pkt := BuildGTPU(t, GTPUOpts{
		TEID:    0xdeadbeef,
		Flags:   0x32, // version=1, pt=1, s=1
		MsgType: 0xff,
		Opt:     &GTPOpt{Seq: 0x1234},
	})
	r.MustMatch(t, pkt, "GTP-U with opt block (next_ext=0)")
}

// TestAuxPredicateGtpOptNextExt exercises the single-aux predicate
// codegen: gating reads (gtp[0] & 0x07) and rejects when zero (= opt
// not present), then reads byte 11 (= gtp+8+3 = opt.next_ext) and
// compares with the literal. A frame with E/S/PN clear should be
// rejected because the gate fails (no opt extracted) — even though
// numerically that same byte happens to be zero in the wire.
func TestAuxPredicateGtpOptNextExt(t *testing.T) {
	r := New(t, "eth/ipv4/udp/gtp[opt.next_ext==0]/ipv4/tcp")
	matchPkt := BuildGTPU(t, GTPUOpts{
		TEID:    0xdeadbeef,
		Flags:   0x32, // version=1, pt=1, s=1 → opt extracted
		MsgType: 0xff,
		Opt:     &GTPOpt{Seq: 0x1234, NextExt: 0},
	})
	r.MustMatch(t, matchPkt, "gtp.opt.next_ext == 0 with opt present")

	mismatchExt := BuildGTPU(t, GTPUOpts{
		TEID:    0xdeadbeef,
		Flags:   0x34, // E=1 → opt with non-zero next_ext (chain follows)
		MsgType: 0xff,
		Opt:     &GTPOpt{NextExt: 0xc0},
		Exts: []GTPExt{
			{ExtLength: 1, ExtType: 0x0001, NextExt: 0},
		},
	})
	r.MustReject(t, mismatchExt, "gtp.opt.next_ext != 0 (= 0xc0)")

	noOpt := BuildGTPU(t, GTPUOpts{
		TEID:    0xdeadbeef,
		Flags:   0x30, // E=S=PN=0 → opt absent, gate fails
		MsgType: 0xff,
	})
	r.MustReject(t, noOpt, "opt absent (E|S|PN clear) — gate fails, predicate fails")
}

// TestAuxPredicateGtpOptInWhere covers the same predicate written in
// the where clause form: `where gtp.opt.next_ext == 0`. Same gating
// + read shape, just exercised through the where path instead of
// the bracket path.
func TestAuxPredicateGtpOptInWhere(t *testing.T) {
	r := New(t, "eth/ipv4/udp/gtp/ipv4/tcp where gtp.opt.next_ext == 0")
	matchPkt := BuildGTPU(t, GTPUOpts{
		TEID:    0xdeadbeef,
		Flags:   0x32,
		MsgType: 0xff,
		Opt:     &GTPOpt{Seq: 0x1234, NextExt: 0},
	})
	r.MustMatch(t, matchPkt, "where gtp.opt.next_ext == 0 with opt present")

	noOpt := BuildGTPU(t, GTPUOpts{
		TEID:    0xdeadbeef,
		Flags:   0x30,
		MsgType: 0xff,
	})
	r.MustReject(t, noOpt, "where gtp.opt.next_ext == 0 with opt absent — gate fails")
}

// TestParserMachineGTPExt exercises the parse_ext self-loop: opt's
// next_ext is non-zero, then exts run until next_ext == 0. Two ext
// headers here so the bpf_loop callback runs at least once.
func TestParserMachineGTPExt(t *testing.T) {
	r := New(t, gtpChain)
	pkt := BuildGTPU(t, GTPUOpts{
		TEID:    0xdeadbeef,
		Flags:   0x34, // version=1, pt=1, e=1
		MsgType: 0xff,
		Opt:     &GTPOpt{NextExt: 0xc0},
		Exts: []GTPExt{
			{ExtLength: 1, ExtType: 0x0001, NextExt: 0xc1},
			{ExtLength: 1, ExtType: 0x0002, NextExt: 0},
		},
	})
	r.MustMatch(t, pkt, "GTP-U with 2 ext headers")
}

// TestAuxStackGtpExtsAfterLongExt pins that ext_length is honoured: the
// first extension is 8 bytes (ext_length = 2), so the second starts at
// +8, not +4; a zero ext_length is malformed and rejects the layer.
func TestAuxStackGtpExtsAfterLongExt(t *testing.T) {
	r := New(t, "eth/ipv4/udp/gtp/ipv4/tcp where gtp.exts[1].ext_type == 2")
	pkt := BuildGTPU(t, GTPUOpts{
		TEID:    0xdeadbeef,
		Flags:   0x34, // E=1 → opt + ext
		MsgType: 0xff,
		Opt:     &GTPOpt{NextExt: 0xc0},
		Exts: []GTPExt{
			{ExtLength: 2, ExtType: 1, NextExt: 0xc1},
			{ExtLength: 1, ExtType: 2, NextExt: 0},
		},
	})
	r.MustMatch(t, pkt, "gtp.exts[1].ext_type == 2 behind an 8-byte first ext")

	plain := New(t, gtpChain)
	zero := BuildGTPU(t, GTPUOpts{
		TEID:    0xdeadbeef,
		Flags:   0x34,
		MsgType: 0xff,
		Opt:     &GTPOpt{NextExt: 0xc0},
		Exts: []GTPExt{
			{ExtLength: 0, ExtType: 1, NextExt: 0},
		},
	})
	plain.MustReject(t, zero, "ext_length == 0 is malformed")
}

// TestAuxStackGtpExtsIndex0 reads the first GTP extension's
// ext_type via static aux header stack index `gtp.exts[0]`. The
// ext stack starts at offset 12 (gtp_h 8 + gtp_opt_h 4); ext_type
// is at +1 (after the 1-byte ext_length), so the read lands at
// scratch byte gtp_layer_offset + 13.
func TestAuxStackGtpExtsIndex0(t *testing.T) {
	r := New(t, "eth/ipv4/udp/gtp/ipv4/tcp where gtp.exts[0].ext_type == 1")
	matchPkt := BuildGTPU(t, GTPUOpts{
		TEID:    0xdeadbeef,
		Flags:   0x34, // E=1 → opt + ext
		MsgType: 0xff,
		Opt:     &GTPOpt{NextExt: 0xc0},
		Exts: []GTPExt{
			{ExtLength: 1, ExtType: 1, NextExt: 0},
		},
	})
	r.MustMatch(t, matchPkt, "gtp.exts[0].ext_type == 1")

	mismatch := BuildGTPU(t, GTPUOpts{
		TEID:    0xdeadbeef,
		Flags:   0x34,
		MsgType: 0xff,
		Opt:     &GTPOpt{NextExt: 0xc0},
		Exts: []GTPExt{
			{ExtLength: 1, ExtType: 0x0099, NextExt: 0},
		},
	})
	r.MustReject(t, mismatch, "gtp.exts[0].ext_type != 1 (= 0x99)")
}

// TestAuxStackSrv6SegmentsStaticIndex reads the first SRv6 segment
// (= final destination, segment[0] in wire order) via static index
// access. SRH segments live in the variable trail of srv6_h: the
// resolver places the stack base at offset 8 (= sizeof(srv6_h)) and
// segment[0] starts there.
func TestAuxStackSrv6SegmentsStaticIndex(t *testing.T) {
	r := New(t, "eth/ipv6/srv6/tcp where srv6.segments[0].addr == fc00::1")
	matchPkt := BuildSRv6(t, SRv6Opts{
		Segments:        []net.IP{net.ParseIP("fc00::1")},
		InnerNextHeader: 6,
	})
	r.MustMatch(t, matchPkt, "first segment == fc00::1")

	mismatch := BuildSRv6(t, SRv6Opts{
		Segments:        []net.IP{net.ParseIP("fc00::beef")},
		InnerNextHeader: 6,
	})
	r.MustReject(t, mismatch, "first segment != fc00::1 (= fc00::beef)")
}

// TestAuxStackSrv6SegmentsStaticIndexBracket pins the same static-index
// segment access written as a bracket predicate,
// `srv6[segments[0].addr == fc00::1]`, which now resolves the same way the
// where form does. Proves the bracket path lands on the right packet
// bytes at the packet level (the offset fold is correct).
func TestAuxStackSrv6SegmentsStaticIndexBracket(t *testing.T) {
	r := New(t, "eth/ipv6/srv6[segments[0].addr == fc00::1]/tcp")
	matchPkt := BuildSRv6(t, SRv6Opts{
		Segments:        []net.IP{net.ParseIP("fc00::1")},
		InnerNextHeader: 6,
	})
	r.MustMatch(t, matchPkt, "first segment == fc00::1 (bracket form)")

	mismatch := BuildSRv6(t, SRv6Opts{
		Segments:        []net.IP{net.ParseIP("fc00::beef")},
		InnerNextHeader: 6,
	})
	r.MustReject(t, mismatch, "first segment != fc00::1 (= fc00::beef)")
}

// TestAuxStackSrv6SegmentsStaticCIDRMatch pins the static-stack +
// IPv6 CIDR aux combination — `srv6.segments[0].addr == fc00::/16`
// emits the same R5 = layer_anchor + OffsetInLayer + Static*ElemSize
// shape as the host case, then AND-masks the half words before the
// per-half compare. Mirrors TestAuxStackSrv6SegmentsStaticIndex with
// a prefix match.
func TestAuxStackSrv6SegmentsStaticCIDRMatch(t *testing.T) {
	r := New(t, "eth/ipv6/srv6/tcp where srv6.segments[0].addr == fc00::/16")
	matchPkt := BuildSRv6(t, SRv6Opts{
		Segments:        []net.IP{net.ParseIP("fc00:abcd::1")},
		InnerNextHeader: 6,
	})
	r.MustMatch(t, matchPkt, "first segment in fc00::/16")

	mismatch := BuildSRv6(t, SRv6Opts{
		Segments:        []net.IP{net.ParseIP("fd00::1")},
		InnerNextHeader: 6,
	})
	r.MustReject(t, mismatch, "first segment in fd00::/16, not fc00::/16")
}

// TestAuxStackSrv6SegmentsAnyCIDRMatch combines the `any(...)`
// quantifier with an IPv6 CIDR literal — the rebind path turns the
// iterator into a static index per iter, and the per-iter body
// emits the same masked half compare shape as the static-index case.
func TestAuxStackSrv6SegmentsAnyCIDRMatch(t *testing.T) {
	r := New(t, "eth/ipv6/srv6/tcp where any(srv6.segments.addr == 2001:db8::/32)")
	matchPkt := BuildSRv6(t, SRv6Opts{
		Segments: []net.IP{
			net.ParseIP("fc00::1"),
			net.ParseIP("2001:db8:abcd::42"),
			net.ParseIP("fc00::3"),
		},
		InnerNextHeader: 6,
	})
	r.MustMatch(t, matchPkt, "any(segments.addr in 2001:db8::/32) — middle segment matches")

	missPkt := BuildSRv6(t, SRv6Opts{
		Segments: []net.IP{
			net.ParseIP("fc00::1"),
			net.ParseIP("fd00::1"),
		},
		InnerNextHeader: 6,
	})
	r.MustReject(t, missPkt, "any(segments.addr in 2001:db8::/32) — no segment matches")
}

// TestAuxStackSrv6SegmentsAnyMatch covers the `any(...)` quantifier:
// the iter target is srv6.segments and the predicate fires when at
// least one segment equals the literal. Static unrolls 8 iterations
// (= stack capacity), each guarded by `iter < srv6.last_entry+1` so
// out-of-range reads can't accidentally match in the bytes past the
// real segment list.
func TestAuxStackSrv6SegmentsAnyMatch(t *testing.T) {
	r := New(t, "eth/ipv6/srv6/tcp where any(srv6.segments.addr == fc00::2)")
	matchPkt := BuildSRv6(t, SRv6Opts{
		Segments: []net.IP{
			net.ParseIP("fc00::1"),
			net.ParseIP("fc00::2"),
			net.ParseIP("fc00::3"),
		},
		InnerNextHeader: 6,
	})
	r.MustMatch(t, matchPkt, "any(segments.addr == fc00::2) — middle segment matches")

	missPkt := BuildSRv6(t, SRv6Opts{
		Segments: []net.IP{
			net.ParseIP("fc00::1"),
			net.ParseIP("fc00::3"),
		},
		InnerNextHeader: 6,
	})
	r.MustReject(t, missPkt, "any(segments.addr == fc00::2) — no segment matches")
}

// TestAuxStackSrv6SegmentsAllMatch covers `all(...)`: every segment
// must satisfy the predicate. With the count guard, iterations
// beyond the actual segment count are skipped from the all() vote.
func TestAuxStackSrv6SegmentsAllMatch(t *testing.T) {
	r := New(t, "eth/ipv6/srv6/tcp where all(srv6.segments.addr == fc00::1)")
	matchPkt := BuildSRv6(t, SRv6Opts{
		Segments: []net.IP{
			net.ParseIP("fc00::1"),
			net.ParseIP("fc00::1"),
			net.ParseIP("fc00::1"),
		},
		InnerNextHeader: 6,
	})
	r.MustMatch(t, matchPkt, "all(segments.addr == fc00::1) — all three match")

	mixedPkt := BuildSRv6(t, SRv6Opts{
		Segments: []net.IP{
			net.ParseIP("fc00::1"),
			net.ParseIP("fc00::2"),
			net.ParseIP("fc00::1"),
		},
		InnerNextHeader: 6,
	})
	r.MustReject(t, mixedPkt, "all(segments.addr == fc00::1) — middle segment differs")
}

// TestAuxStackSrv6SegmentsDynamicIndex reads the segment at the
// runtime index `srv6.last_entry`. With 3 segments wire-order
// [fc00::1, fc00::2, fc00::3], last_entry == 2 so the read picks
// fc00::3 (= the next hop). The codegen path: load byte at
// srv6_h[4], JGE-bound-check vs capacity 8, multiply by 16, add to
// stack base, LDX two 8-byte halves.
func TestAuxStackSrv6SegmentsDynamicIndex(t *testing.T) {
	r := New(t, "eth/ipv6/srv6/tcp where srv6.segments[srv6.last_entry].addr == fc00::3")
	matchPkt := BuildSRv6(t, SRv6Opts{
		Segments: []net.IP{
			net.ParseIP("fc00::1"),
			net.ParseIP("fc00::2"),
			net.ParseIP("fc00::3"),
		},
		InnerNextHeader: 6,
	})
	r.MustMatch(t, matchPkt, "segments[last_entry] == fc00::3")

	mismatch := BuildSRv6(t, SRv6Opts{
		Segments: []net.IP{
			net.ParseIP("fc00::1"),
			net.ParseIP("fc00::2"),
			net.ParseIP("fc00::99"),
		},
		InnerNextHeader: 6,
	})
	r.MustReject(t, mismatch, "segments[last_entry] != fc00::3 (= fc00::99)")
}

// TestAuxStackIpv6ExtsIndex0 reads the first IPv6 extension's
// next_header via `ipv6.exts[0].next_header`. The ext stack starts
// at offset 40 (ipv6_h size); next_header is byte 0 of an ext.
func TestAuxStackIpv6ExtsIndex0(t *testing.T) {
	r := New(t, "eth/ipv6/tcp where ipv6.exts[0].next_header == 6")
	pkt := BuildIPv6WithExts(t, IPv6WithExtsOpts{
		FirstNextHeader: 0, // HBH
		Exts:            []IPv6Ext{{NextHeader: 6, HdrExtLen: 0, Options: bytes16("hbh-payload")}},
		FinalNextHeader: 6, // TCP
	})
	r.MustMatch(t, pkt, "first ipv6 ext.next_header == 6 (= TCP)")
}

// TestParserMachineGTPRejectsNonGTPDport confirms the parent-layer
// dispatch (UDP dport == 2152) still gates the GTP machine: a UDP
// frame to a different port must not enter the GTP parser at all.
func TestParserMachineGTPRejectsNonGTPDport(t *testing.T) {
	r := New(t, gtpChain)
	r.MustReject(t, BuildEthIPv4UDP(t, 12345, 53, []byte("not-gtp")), "UDP dport=53 vs GTP chain")
}

// TestParserMachineGTPRejectsTruncated covers the bounds check
// inside the GTP machine: a frame whose UDP payload is too short to
// hold gtp_h must drop, not match, and definitely must not panic
// the verifier.
func TestParserMachineGTPRejectsTruncated(t *testing.T) {
	r := New(t, gtpChain)
	// UDP dport=2152 but only 3 payload bytes — gtp_h needs 8.
	r.MustReject(t, BuildEthIPv4UDP(t, 12345, 2152, []byte{0x30, 0xff, 0x00}), "truncated GTP frame")
}

// TestVlanChainOneTag covers the fixed-count VLAN chain.
func TestVlanChainOneTag(t *testing.T) {
	r := New(t, "eth/vlan{1,1}/ipv4/tcp")
	o := Defaults()
	o.VLAN = []uint16{100}
	r.MustMatch(t, Build(t, o), "eth+1xVLAN+ipv4+tcp")
}

// TestVlanChainTwoTags covers the two-tag double-VLAN shape (both
// outer and inner have ethertype 0x8100 — the self-stack pattern
// VLAN_VLAN_ETHERTYPE encodes; QinQ uses 0x88a8 and is a separate
// protocol).
func TestVlanChainTwoTags(t *testing.T) {
	r := New(t, "eth/vlan{2,2}/ipv4/tcp")
	o := Defaults()
	o.VLAN = []uint16{100, 200}
	r.MustMatch(t, Build(t, o), "eth+2xVLAN+ipv4+tcp")
}

// TestVlanQuestionMarkOptional covers the `?` quantifier: filter
// must accept frames with or without a VLAN tag, and reject frames
// whose ethertype is neither IPv4 nor 0x8100 (= no VLAN, no plain
// IPv4 either — must not silently skip past the optional tag and
// "succeed" on garbage).
func TestVlanQuestionMarkOptional(t *testing.T) {
	r := New(t, "eth/vlan?/ipv4/tcp")
	r.MustMatch(t, BuildEthIPv4TCP(t, 1, 80), "no VLAN tag")
	o := Defaults()
	o.VLAN = []uint16{100}
	r.MustMatch(t, Build(t, o), "one VLAN tag")
	// Reject: IPv6 ethertype (0x86DD) — neither plain IPv4 nor VLAN.
	o6 := Defaults()
	o6.SrcIP = net.ParseIP("fe80::1")
	o6.DstIP = net.ParseIP("fe80::2")
	r.MustReject(t, Build(t, o6), "ipv6 ethertype must reject vlan? filter")
}

// TestMplsPlusChain covers the `+` (1+) MPLS chain via bpf_loop.
// Reject case pins that a non-MPLS ethertype frame fails the chain
// dispatch rather than spinning the bpf_loop on garbage.
func TestMplsPlusChain(t *testing.T) {
	r := New(t, "eth/mpls+/ipv4/tcp")
	o := Defaults()
	o.MPLS = []uint32{16, 17}
	r.MustMatch(t, Build(t, o), "eth+2xMPLS+ipv4+tcp")
	// Reject: plain IPv4 frame — no MPLS labels, dispatch must fail.
	r.MustReject(t, BuildEthIPv4TCP(t, 1, 80), "no-MPLS frame must reject mpls+ filter")
}

// TestIPIPLayered exercises the layered ipv4-in-ipv4 chain
// `eth/ipv4/ipv4/tcp`. Backed by IPV4_IPV4_PROTOCOL = 4 in ipv4.p4,
// each ipv4 layer runs its own parser machine — so the inner ipv4
// can carry options (IHL>5) and the IHL-driven trailer skip still
// advances R4 to the right TCP byte. The IHL>5 case is the use case
// the chain quantifier `ipv4+` cannot handle (chain emit advances by
// fixed hs).
func TestIPIPLayered(t *testing.T) {
	r := New(t, "eth/ipv4/ipv4/tcp")

	// Inner IHL=5 (no options): fixed 20-byte inner.
	r.MustMatch(t, BuildEthIPIPTCP(t, IPIPOpts{}), "outer+inner(IHL=5)+tcp")

	// Inner IHL=6 (Router Alert option, 4 bytes): inner header is 24
	// bytes. Layered chain handles this because the inner parser
	// machine reads IHL and advances accordingly.
	withOpts := BuildEthIPIPTCP(t, IPIPOpts{
		InnerOptions: []layers.IPv4Option{
			{OptionType: 148, OptionLength: 4, OptionData: []byte{0, 0}},
		},
	})
	r.MustMatch(t, withOpts, "outer+inner(IHL=6, Router Alert)+tcp")

	// Negative: plain UDP frame must reject.
	r.MustReject(t, BuildEthIPv4UDP(t, 53, 53, []byte("dns")), "single-ipv4 UDP vs ipv4/ipv4/tcp filter")
}

// TestIPv6inIPv6Layered mirrors TestIPIPLayered for the v6-in-v6
// layered chain. Backed by IPV6_IPV6_NEXT_HEADER = 41.
func TestIPv6inIPv6Layered(t *testing.T) {
	r := New(t, "eth/ipv6/ipv6/tcp")
	r.MustMatch(t, BuildEthIPv6inIPv6TCP(t), "eth+ipv6(outer)+ipv6(inner)+tcp")
}

// TestIPv4OptionsWalkBoundary exercises the parser-counter-driven
// IPv4 options walk at IHL boundaries: IHL=5 (no options, fast path
// via demand-driven bulk-advance) and IHL=6/7 (Router Alert option,
// single/double walk iter). The `where ipv4.options.RR.kind` predicate
// is used to force the demand walker into emitting the actual walk
// (not the bulk-advance short-circuit) so the per-iter offset accounting
// is exercised — IHL=5 must land at TCP after a 0-byte advance,
// IHL=6 after consuming the 4-byte Router Alert.
func TestIPv4OptionsWalkBoundary(t *testing.T) {
	r := New(t, "eth/ipv4/tcp")

	// IHL=5: no options.
	r.MustMatch(t, BuildEthIPv4TCP(t, 12345, 80), "IHL=5 (no options)")

	// IHL=6: 4 bytes of Router Alert (kind=148, length=4).
	o := Defaults()
	o.IPv4Options = []layers.IPv4Option{
		{OptionType: 148, OptionLength: 4, OptionData: []byte{0, 0}},
	}
	r.MustMatch(t, Build(t, o), "IHL=6 with Router Alert")

	// IHL=7: 2 Router Alert options (8 bytes total).
	o2 := Defaults()
	o2.IPv4Options = []layers.IPv4Option{
		{OptionType: 148, OptionLength: 4, OptionData: []byte{0, 0}},
		{OptionType: 148, OptionLength: 4, OptionData: []byte{0, 1}},
	}
	r.MustMatch(t, Build(t, o2), "IHL=7 with 2 Router Alerts")
}

// TestIPv6ExtMidChain pins the IPv6 ext-header walk's accounting
// when Fragment (fixed 8-byte) is sandwiched between variable-trail
// neighbours. This shape has different bpf_loop offset accounting
// than the trailing-Fragment case covered by TestIPv6FragmentExt.
func TestIPv6ExtMidChain(t *testing.T) {
	r := New(t, "eth/ipv6/tcp")
	pkt := BuildIPv6WithExts(t, IPv6WithExtsOpts{
		FirstNextHeader: 0, // HBH
		Exts: []IPv6Ext{
			{HdrExtLen: 1, NextHeader: 44, Options: bytes16("HBH option pad")},
			{HdrExtLen: 0, NextHeader: 60}, // Fragment in the middle
			{HdrExtLen: 1, NextHeader: 6, Options: bytes16("DestOpt pad")},
		},
		FinalNextHeader: 6,
	})
	r.MustMatch(t, pkt, "eth/ipv6/HBH/Fragment/DestOpt/tcp (mid-chain Fragment)")
}

// TestQinQLeaf exercises QinQ as the leaf-most before IPv4 (= no
// inner VLAN), i.e. ethernet → QinQ tag → IPv4 (vs the more common
// QinQ + inner VLAN form).
func TestQinQLeaf(t *testing.T) {
	r := New(t, "eth/qinq/ipv4/tcp")
	o := Defaults()
	o.QinQ = true
	o.VLAN = []uint16{200}
	r.MustMatch(t, Build(t, o), "eth+QinQ+ipv4+tcp")
}

// TestVXLANDispatch exercises the vxlan vocab: UDP dport 4789
// dispatch + 8-byte VXLAN extract. Reject case pins that mismatched
// UDP dport (e.g. dport=53 for DNS) refuses to dispatch into vxlan.
// (24-bit VNI predicate is not yet supported by codegen — field size
// 3 bytes is staged.)
func TestVXLANDispatch(t *testing.T) {
	r := New(t, "eth/ipv4/udp/vxlan")
	r.MustMatch(t, BuildEthIPv4UDPVXLAN(t, 0x010203), "vxlan dispatch + extract")
	r.MustMatch(t, BuildEthIPv4UDPVXLANPort(t, 0x010203, 8472), "vxlan over the Linux legacy port 8472 (AltValues dispatch) must also match")
	r.MustReject(t, BuildEthIPv4UDP(t, 12345, 53, []byte("dns")), "non-vxlan UDP (dport=53) must reject vxlan filter")
	r.MustReject(t, BuildEthIPv4UDPVXLANPort(t, 0x010203, 4790), "off-by-one port 4790 must reject both dispatch values")
}

// TestGeneveDispatch exercises the geneve vocab: UDP dport 6081 +
// 8-byte fixed Geneve extract. Same shape as VXLAN with a richer
// vocab (version, opt_len, flags, protocol_type, vni, reserved).
func TestGeneveDispatch(t *testing.T) {
	r := New(t, "eth/ipv4/udp/geneve")
	r.MustMatch(t, BuildEthIPv4UDPGeneve(t, 0x040506), "geneve dispatch + extract")
	r.MustReject(t, BuildEthIPv4UDP(t, 12345, 53, []byte("dns")), "non-geneve UDP (dport=53) must reject geneve filter")
}

// TestGeneveInnerIPv4Dispatch covers the F9-style chain where the
// filter walks past the Geneve fixed header into the inner Ethernet
// frame and matches on inner IPv4 destination. eth.p4 declares
// KUNAI_ETH_GENEVE_PROTOCOL_TYPE = 0x6558 to check Transparent Ethernet
// Bridging before the inner Ethernet header.
func TestGeneveInnerIPv4Dispatch(t *testing.T) {
	r := New(t, "eth/ipv4@outer/udp/geneve/eth/ipv4@inner/tcp where inner.dst == 192.168.1.2")
	r.MustMatch(t, BuildGeneveInnerIPv4TCP(t, GeneveInnerIPv4TCPOpts{}),
		"geneve-encapsulated inner ipv4 dst matches the where-clause")
	r.MustMatch(t, BuildGeneveInnerIPv4TCP(t, GeneveInnerIPv4TCPOpts{OptLenWords: 2}),
		"geneve with 8-byte options: parser skips opt_len*4 bytes, inner ipv4 dst still matches")
	r.MustReject(t, BuildGeneveInnerIPv4TCP(t, GeneveInnerIPv4TCPOpts{
		InnerDstIP: net.ParseIP("192.168.1.99"),
	}), "geneve frame whose inner ipv4 dst does not match must reject")
	r.MustReject(t, BuildGeneveInnerIPv4TCP(t, GeneveInnerIPv4TCPOpts{
		OptLenWords: 3, InnerDstIP: net.ParseIP("192.168.1.99"),
	}), "geneve with options + non-matching inner dst must still reject (offset resolved past options)")
	r.MustReject(t, BuildEthIPv4TCP(t, 12345, 80),
		"non-tunneled TCP frame must not match the geneve-inner filter")
}

// TestEthIPv4UDPDirect ensures the simple UDP path still works
// alongside the GTP-over-UDP path. Important regression check
// because both filters share the udp.p4 vocab.
func TestEthIPv4UDPDirect(t *testing.T) {
	r := New(t, "eth/ipv4/udp")
	r.MustMatch(t, BuildEthIPv4UDP(t, 53, 53, []byte("dns")), "eth/ipv4/udp DNS frame")
	r.MustReject(t, BuildEthIPv4TCP(t, 12345, 80), "TCP frame vs eth/ipv4/udp filter")
}

// TestIPv6FragmentExt covers the fixed-size case of the ipv6 ext
// chain: Fragment (44) is always 8 bytes (HdrExtLen=0) so the
// variable trailing skip resolves to zero extra bytes. Filter
// `eth/ipv6/tcp` still matches because the parser machine walks
// past the Fragment header before the inner TCP dispatch.
func TestIPv6FragmentExt(t *testing.T) {
	r := New(t, "eth/ipv6/tcp")
	pkt := BuildIPv6WithExts(t, IPv6WithExtsOpts{
		FirstNextHeader: 44, // Fragment
		Exts:            []IPv6Ext{{HdrExtLen: 0}},
		FinalNextHeader: 6, // TCP
	})
	r.MustMatch(t, pkt, "eth/ipv6/Fragment/tcp")
}

// TestIPv6HopByHopExt exercises the variable trailing skip: HBH
// with HdrExtLen=1 means a 16-byte HBH ext header. The codegen
// must read hdr_ext_len, shift left 3, and advance by that many
// extra bytes after the fixed 8-byte prefix.
func TestIPv6HopByHopExt(t *testing.T) {
	r := New(t, "eth/ipv6/tcp")
	pkt := BuildIPv6WithExts(t, IPv6WithExtsOpts{
		FirstNextHeader: 0, // HBH
		Exts:            []IPv6Ext{{HdrExtLen: 1, Options: bytes16("HBH option pad")}},
		FinalNextHeader: 6,
	})
	r.MustMatch(t, pkt, "eth/ipv6/HBH(16B)/tcp")
}

// TestIPv6MultipleExts walks two ext headers (HBH then DestOpt) so
// the parse_ext self-loop runs at least one bpf_loop iteration
// past the initial inline pass.
func TestIPv6MultipleExts(t *testing.T) {
	r := New(t, "eth/ipv6/tcp")
	pkt := BuildIPv6WithExts(t, IPv6WithExtsOpts{
		FirstNextHeader: 0, // HBH
		Exts: []IPv6Ext{
			{HdrExtLen: 0}, // HBH 8B
			{HdrExtLen: 0}, // DestOpt 8B
		},
		FinalNextHeader: 6,
	})
	r.MustMatch(t, pkt, "eth/ipv6/HBH/DestOpt/tcp")
}

// TestIPv6NoExts is the negative-control case: a frame with no ext
// headers must still match `eth/ipv6/tcp`. Confirms the start
// state's `default: accept` branch is reached without entering the
// ext chain at all.
func TestIPv6NoExts(t *testing.T) {
	r := New(t, "eth/ipv6/tcp")
	pkt := BuildIPv6WithExts(t, IPv6WithExtsOpts{
		FirstNextHeader: 6, // TCP — no ext headers
		FinalNextHeader: 6,
	})
	r.MustMatch(t, pkt, "eth/ipv6/tcp (no ext headers)")
}

// TestSRv6OneSegment exercises the SRv6 chain with a single segment
// (= SRH total size 24 bytes: 8 fixed + 16 segment). Confirms the
// variable trail shifts R4 past the segment list and the inner TCP
// dispatch reads SRH.next_header.
func TestSRv6OneSegment(t *testing.T) {
	r := New(t, "eth/ipv6/srv6/tcp")
	pkt := BuildSRv6(t, SRv6Opts{
		Segments:        []net.IP{net.ParseIP("fe80::dead")},
		InnerNextHeader: 6,
	})
	r.MustMatch(t, pkt, "eth/ipv6/srv6 (1 segment)/tcp")
}

// TestSRv6ThreeSegments stresses the variable advance: 3 segments =
// 48 bytes after the SRH fixed prefix (= hdr_ext_len 6, near the
// LenMask=0x07 ceiling). Confirms the codegen propagates the
// segments_left/last_entry triple correctly even at chain depth.
func TestSRv6ThreeSegments(t *testing.T) {
	r := New(t, "eth/ipv6/srv6/tcp")
	pkt := BuildSRv6(t, SRv6Opts{
		Segments: []net.IP{
			net.ParseIP("fe80::1111"),
			net.ParseIP("fe80::2222"),
			net.ParseIP("fe80::3333"),
		},
		InnerNextHeader: 6,
	})
	r.MustMatch(t, pkt, "eth/ipv6/srv6 (3 segments)/tcp")
}

// TestSRv6ChainPastSegmentsFieldRead reads a field PAST the SRH — the
// inner TCP destination port — over a 3-segment SRH. This is the
// regression guard for the explicit segment walk reaching the next
// header at exactly SRH+8 + hdr_ext_len*8: if the walk under- or
// over-advanced R4, the inner tcp.dport read would land on the wrong
// bytes and the verdict would flip.
func TestSRv6ChainPastSegmentsFieldRead(t *testing.T) {
	r := New(t, "eth/ipv6/srv6/tcp where tcp.dport == 8080")
	match := BuildSRv6(t, SRv6Opts{
		Segments: []net.IP{
			net.ParseIP("fe80::1"),
			net.ParseIP("fe80::2"),
			net.ParseIP("fe80::3"),
		},
		InnerNextHeader: 6,
		InnerDstPort:    8080,
	})
	r.MustMatch(t, match, "tcp.dport==8080 past a 3-segment SRH")

	miss := BuildSRv6(t, SRv6Opts{
		Segments: []net.IP{
			net.ParseIP("fe80::1"),
			net.ParseIP("fe80::2"),
			net.ParseIP("fe80::3"),
		},
		InnerNextHeader: 6,
		InnerDstPort:    443,
	})
	r.MustReject(t, miss, "tcp.dport==443 must not match the 8080 filter")
}

// TestSRv6ChainPastTLVBearingSRHUnsupported documents the one SRv6
// limitation of deriving the next header from the segment count: when the
// SRH carries trailing TLVs after the segment list, the count-based
// re-anchor lands R4 at the segment-list end (SRH+8+(last_entry+1)*16),
// short of the TLVs, so a chain-past filter does not reach the inner TCP.
// TLV support is optional per RFC 8754 Section 2, so this is an accepted
// limitation rather than a bug. Segment queries (any()/all(),
// srv6.segments[N]) stay correct regardless of the trailing TLV: they
// read the count-bounded segment list, which the TLV does not perturb.
func TestSRv6ChainPastTLVBearingSRHUnsupported(t *testing.T) {
	// 16-byte TLV trailer (e.g. a padding/HMAC-shaped TLV).
	tlv := make([]byte, 16)
	tlv[0] = 0x06 // arbitrary TLV type
	tlv[1] = 0x0e // arbitrary TLV length
	pkt := BuildSRv6(t, SRv6Opts{
		Segments: []net.IP{
			net.ParseIP("fe80::1"),
			net.ParseIP("fe80::2"),
		},
		InnerNextHeader:  6,
		InnerDstPort:     8080,
		TrailingTLVBytes: tlv,
	})
	// Chain-past: R4 stops at the segment-list end, before the 16-byte
	// TLV, so the inner tcp.dport is not reached and the filter rejects.
	rChain := New(t, "eth/ipv6/srv6/tcp where tcp.dport == 8080")
	rChain.MustReject(t, pkt, "chain past a TLV-bearing SRH is unsupported (R4 stops at segment-list end)")
	// Segment queries are unaffected by the trailing TLV.
	rSeg := New(t, "eth/ipv6/srv6 where any(srv6.segments.addr == fe80::2)")
	rSeg.MustMatch(t, pkt, "any() over segments still matches with a trailing TLV present")
}

// TestIPv4OptionsAdvance exercises IPv4 HDRLEN: an IPv4 frame
// with one Record-Route option (option type 7, length 11) lifts IHL
// to 8 (32-byte header). Codegen must read IHL, multiply by 4,
// subtract 20, and advance R4 by 12 so the TCP layer's dispatch
// sees the right bytes.
func TestIPv4OptionsAdvance(t *testing.T) {
	r := New(t, "eth/ipv4/tcp")
	o := Defaults()
	o.IPv4Options = []layers.IPv4Option{{
		OptionType:   7, // Record Route
		OptionLength: 11,
		OptionData:   make([]byte, 9), // 11-byte option = type+len+9 data
	}}
	r.MustMatch(t, Build(t, o), "ipv4 with options + tcp")
}

// TestIPv4OptionsRRKind pins the dispatched-but-extracted aux path
// for the RR option (kind=7). The slot prelude records R3-at-entry
// as the rr base before parse_record_route fires, so DSL queries
// reach kind / length / pointer at slot+0/+1/+2.
func TestIPv4OptionsRRKind(t *testing.T) {
	r := New(t, "eth/ipv4/tcp where ipv4.options.RR.kind == 7")
	o := Defaults()
	o.IPv4Options = []layers.IPv4Option{{
		OptionType:   7,
		OptionLength: 11,
		OptionData:   make([]byte, 9), // 1 IPv4 addr + pointer + 4 unused
	}}
	r.MustMatch(t, Build(t, o), "RR option present, kind byte at slot reads 7")

	noRR := Defaults()
	noRR.IPv4Options = []layers.IPv4Option{{
		OptionType:   148, // Router Alert
		OptionLength: 4,
		OptionData:   []byte{0x00, 0x00},
	}}
	r.MustReject(t, Build(t, noRR), "no RR option — slot stays at sentinel")
}

// TestIPv4OptionsRRAddrStaticIndex exercises owner-bound stack +
// IPv4 literal compare on `ipv4.options.RR.addrs[0].addr ==
// 10.0.0.1`. Address compute is slot[rr] + OffsetAfterOwner +
// 0*ElemSize + FieldByteOff = slot+3+0+0 = slot+3.
func TestIPv4OptionsRRAddrStaticIndex(t *testing.T) {
	r := New(t, "eth/ipv4/tcp where ipv4.options.RR.addrs[0].addr == 10.0.0.1")
	o := Defaults()
	o.IPv4Options = []layers.IPv4Option{{
		OptionType:   7,
		OptionLength: 11,
		// pointer (1 byte) + addrs[0] (4 bytes) + addrs[1] (4 bytes; unused).
		OptionData: append([]byte{4}, append([]byte{10, 0, 0, 1}, 0, 0, 0, 0)...),
	}}
	r.MustMatch(t, Build(t, o), "addrs[0].addr == 10.0.0.1 matches")

	mismatch := Defaults()
	mismatch.IPv4Options = []layers.IPv4Option{{
		OptionType:   7,
		OptionLength: 11,
		OptionData:   append([]byte{4}, append([]byte{10, 0, 0, 2}, 0, 0, 0, 0)...),
	}}
	r.MustReject(t, Build(t, mismatch), "addrs[0].addr != 10.0.0.1")

	// A full-width slice of the owner-bound field is the field; the
	// literal is typed against the slice width (32 here).
	for _, c := range []struct {
		expr          string
		match, reject bool
	}{
		{"eth/ipv4/tcp where ipv4.options.RR.addrs[0].addr[0:32] == 10.0.0.1", true, false},
		{"eth/ipv4/tcp where ipv4.options.RR.addrs[0].addr[0:32] != 10.0.0.1", false, true},
		{"eth/ipv4/tcp where ipv4.options.RR.addrs[0].addr[0:32] == 10.0.0.0/8", true, true},
		{"eth/ipv4/tcp where ipv4.options.RR.addrs[0].addr[0:32] == 11.0.0.0/8", false, false},
	} {
		s := New(t, c.expr)
		if c.match {
			s.MustMatch(t, Build(t, o), c.expr+" on 10.0.0.1")
		} else {
			s.MustReject(t, Build(t, o), c.expr+" on 10.0.0.1")
		}
		if c.reject {
			s.MustMatch(t, Build(t, mismatch), c.expr+" on 10.0.0.2")
		} else {
			s.MustReject(t, Build(t, mismatch), c.expr+" on 10.0.0.2")
		}
	}
}

// TestIPv4OptionsRRAddrAnyQuantifier exercises any() over the RR
// addrs stack. Capacity is 9 (max addresses in a 39-byte option);
// runtime count comes from (rr.length - 3) / 4.
func TestIPv4OptionsRRAddrAnyQuantifier(t *testing.T) {
	r := New(t, "eth/ipv4/tcp where any(ipv4.options.RR.addrs.addr == 192.168.1.1)")
	// Two-address RR: pointer + addr0 + addr1, length = 3 + 8 = 11.
	o := Defaults()
	o.IPv4Options = []layers.IPv4Option{{
		OptionType:   7,
		OptionLength: 11,
		OptionData:   append([]byte{4}, append([]byte{10, 0, 0, 1}, 192, 168, 1, 1)...),
	}}
	r.MustMatch(t, Build(t, o), "any: addrs[1] = 192.168.1.1 matches")

	noMatch := Defaults()
	noMatch.IPv4Options = []layers.IPv4Option{{
		OptionType:   7,
		OptionLength: 11,
		OptionData:   append([]byte{4}, append([]byte{10, 0, 0, 1}, 10, 0, 0, 2)...),
	}}
	r.MustReject(t, Build(t, noMatch), "no addr matches 192.168.1.1")
}

// A malformed TLV must reject a demanded option walk, even after an earlier
// option has matched. A loop iteration cap is not a substitute for rejection.
func TestTCPMalformedUnknownOptShortLength(t *testing.T) {
	r := New(t, "eth/ipv4/tcp where tcp.options.MSS.value == 1460")
	for _, n := range []byte{0, 1} {
		r.MustReject(t, tcpWithRawOptions(t, 7, []byte{2, 4, 5, 180, 99, n, 0, 0}, nil), "malformed TLV after matching MSS")
	}
}

// TestIPv4OptionsRejectsTooShort confirms the IHL underflow guard:
// a hand-crafted frame with IHL=4 (< 5) must be rejected by the
// HDRLEN MinimumTotal check.
func TestIPv4OptionsRejectsTooShort(t *testing.T) {
	r := New(t, "eth/ipv4/tcp")
	pkt := BuildEthIPv4TCP(t, 12345, 80)
	// Patch the version+IHL byte at offset 14 (eth header is 14B).
	// Original is 0x45 (v=4, ihl=5); set to 0x44 (ihl=4 — invalid).
	pkt[ethHeaderSize] = 0x44
	r.MustReject(t, pkt, "ipv4 with IHL=4 should be rejected")
}

// TestTCPOptionsAdvance exercises TCP HDRLEN. A TCP frame with
// one MSS option (kind 2, length 4) plus EOL padding lifts
// data_offset to 6 (24-byte header). Codegen reads byte 12, masks
// upper nibble, shifts right 4, multiplies by 4, subtracts 20.
func TestTCPOptionsAdvance(t *testing.T) {
	r := New(t, "eth/ipv4/tcp")
	o := Defaults()
	o.TCPOptions = []layers.TCPOption{{
		OptionType:   layers.TCPOptionKindMSS,
		OptionLength: 4,
		OptionData:   []byte{0x05, 0xb4}, // MSS = 1460
	}}
	r.MustMatch(t, Build(t, o), "ipv4 + tcp with MSS option")
}

// TestIPv4OptionsMaxIHL drives IHL=15 (the maximum legal value),
// which lifts the IPv4 header to 60 B = 40 B of options. Stresses
// the HDRLEN advance ((IHL & 0x0F) * 4 - 20 = 40) to confirm
// codegen narrows the advance correctly under the 512 B scratch.
func TestIPv4OptionsMaxIHL(t *testing.T) {
	r := New(t, "eth/ipv4/tcp")
	o := Defaults()
	// Two Record-Route options of 19 B each + 2 NOPs = 40 B options.
	// Sum must be a multiple of 4; FixLengths in gopacket adjusts IHL.
	o.IPv4Options = []layers.IPv4Option{
		{OptionType: 7, OptionLength: 19, OptionData: make([]byte, 17)},
		{OptionType: 7, OptionLength: 19, OptionData: make([]byte, 17)},
		{OptionType: 1}, // NOP (no length, no data)
		{OptionType: 1}, // NOP
	}
	r.MustMatch(t, Build(t, o), "ipv4 IHL=15 (40B options) + tcp")
}

// TestTCPOptionLookupMSSValue exercises the option-walk codegen:
// `tcp.options.MSS.value == 1460` scans the TCP options area until
// it finds kind=2 (MSS) and reads its 16-bit value field.
func TestTCPOptionLookupMSSValue(t *testing.T) {
	r := New(t, "eth/ipv4/tcp where tcp.options.MSS.value == 1460")
	matchOpts := Defaults()
	matchOpts.TCPOptions = []layers.TCPOption{{
		OptionType:   layers.TCPOptionKindMSS,
		OptionLength: 4,
		OptionData:   []byte{0x05, 0xb4}, // 1460
	}}
	r.MustMatch(t, Build(t, matchOpts), "MSS.value == 1460")

	mismatchOpts := Defaults()
	mismatchOpts.TCPOptions = []layers.TCPOption{{
		OptionType:   layers.TCPOptionKindMSS,
		OptionLength: 4,
		OptionData:   []byte{0x05, 0xa0}, // 1440
	}}
	r.MustReject(t, Build(t, mismatchOpts), "MSS.value == 1440 vs filter 1460")

	// MSS absent → walk reaches end-of-options without match → reject.
	noMSSOpts := Defaults()
	noMSSOpts.TCPOptions = []layers.TCPOption{{
		OptionType:   layers.TCPOptionKindWindowScale,
		OptionLength: 3,
		OptionData:   []byte{7},
	}}
	r.MustReject(t, Build(t, noMSSOpts), "MSS option absent — walk fails to find")
}

// TestTCPOptionLookupSkipUnknown exercises the unknown-kind branch:
// MSS lives behind a Window Scale option, so the walk must read WS's
// length byte and advance correctly to find MSS at the next position.
func TestTCPOptionLookupSkipUnknown(t *testing.T) {
	r := New(t, "eth/ipv4/tcp where tcp.options.MSS.value == 1460")
	o := Defaults()
	o.TCPOptions = []layers.TCPOption{
		{OptionType: layers.TCPOptionKindWindowScale, OptionLength: 3, OptionData: []byte{7}},
		{OptionType: layers.TCPOptionKindMSS, OptionLength: 4, OptionData: []byte{0x05, 0xb4}},
	}
	r.MustMatch(t, Build(t, o), "WS first, MSS second — walk skips unknown")
}

// TestTCPOptionLookupNopPadding exercises the padding (NOP) branch:
// NOP options advance R3 by 1 byte without a length field. MSS lives
// after several NOPs so the walk must advance past them correctly.
func TestTCPOptionLookupNopPadding(t *testing.T) {
	r := New(t, "eth/ipv4/tcp where tcp.options.MSS.value == 1460")
	o := Defaults()
	o.TCPOptions = []layers.TCPOption{
		{OptionType: layers.TCPOptionKindNop},
		{OptionType: layers.TCPOptionKindNop},
		{OptionType: layers.TCPOptionKindMSS, OptionLength: 4, OptionData: []byte{0x05, 0xb4}},
	}
	r.MustMatch(t, Build(t, o), "MSS after 2 NOPs — walk advances past padding")
}

// TestTCPOptionLookupSACKKind pins the dispatched-but-not-extracted
// aux path: tcp_opt_sack_h is declared as an `out` param but never
// extracted; the slot prelude records SACK's per-packet base when
// the dispatch case kind=5 fires, and predicate codegen reads the
// kind / length bytes from slot+0 / slot+1. A packet with a SACK
// option (1 block = 10 bytes) following NOP padding must route
// through parse_sack's lookahead-driven advance to land on the next
// option's kind without state explosion in the bpf_loop callback.
func TestTCPOptionLookupSACKKind(t *testing.T) {
	r := New(t, "eth/ipv4/tcp where tcp.options.SACK.kind == 5")
	o := Defaults()
	o.TCPOptions = []layers.TCPOption{
		{OptionType: layers.TCPOptionKindNop},
		sackOption([2]uint32{1, 5}),
	}
	r.MustMatch(t, Build(t, o), "SACK option present — kind byte at slot reads 5")

	// Same chain but no SACK option → the dispatch never targets
	// parse_sack so the slot prelude leaves the SACK slot at its
	// sentinel; predicate access must reject.
	noSack := Defaults()
	noSack.TCPOptions = []layers.TCPOption{
		{OptionType: layers.TCPOptionKindMSS, OptionLength: 4, OptionData: []byte{0x05, 0xb4}},
	}
	r.MustReject(t, Build(t, noSack), "SACK absent — slot stays at sentinel, predicate rejects")
}

// sackOption packs N {left, right} edge pairs into a TCPOption with
// kind=5 and the matching `2 + 8*N` length byte. Each pair is written
// big-endian (network order) so the byte literal in tests reads as
// the field value the DSL predicate compares against.
func sackOption(blocks ...[2]uint32) layers.TCPOption {
	data := make([]byte, 8*len(blocks))
	for i, b := range blocks {
		binary.BigEndian.PutUint32(data[i*8:], b[0])
		binary.BigEndian.PutUint32(data[i*8+4:], b[1])
	}
	return layers.TCPOption{
		OptionType:   layers.TCPOptionKindSACK,
		OptionLength: uint8(2 + 8*len(blocks)),
		OptionData:   data,
	}
}

// TestTCPOptionLookupSACKBlockStaticIndex pins the static index path
// for option-internal arrays — `tcp.options.SACK.blocks[0].left ==
// 0x12345678` reads the first 4-byte block edge at slot+2+0*8 = +2
// (the kind+length pair sits at slot+0..1, blocks start at +2).
func TestTCPOptionLookupSACKBlockStaticIndex(t *testing.T) {
	r := New(t, "eth/ipv4/tcp where tcp.options.SACK.blocks[0].left == 0x12345678")
	o := Defaults()
	o.TCPOptions = []layers.TCPOption{sackOption([2]uint32{0x12345678, 0x99})}
	r.MustMatch(t, Build(t, o), "SACK blocks[0].left = 0x12345678 matches predicate")

	mismatch := Defaults()
	mismatch.TCPOptions = []layers.TCPOption{sackOption([2]uint32{0xabcdef01, 0x99})}
	r.MustReject(t, Build(t, mismatch), "different left edge — predicate rejects")
}

// TestTCPOptionLookupSACKBlockSecondIndex exercises blocks[1] — same
// shape but offset += 8 in the address compute. Two-block SACK
// option.
func TestTCPOptionLookupSACKBlockSecondIndex(t *testing.T) {
	r := New(t, "eth/ipv4/tcp where tcp.options.SACK.blocks[1].right == 0x42")
	o := Defaults()
	o.TCPOptions = []layers.TCPOption{
		sackOption([2]uint32{1, 5}, [2]uint32{0x10, 0x42}),
	}
	r.MustMatch(t, Build(t, o), "SACK blocks[1].right = 0x42 matches at slot+2+8+4")
}

// TestTCPOptionLookupSACKBlockAnyQuantifier exercises the any() form
// over an option-internal array. The runtime count guard reads the
// SACK option's length byte, subtracts 2 for the kind+length pair,
// and right-shifts by 3 to get the live block count; iters past
// that count fall through to the per-iter skip without bound errors.
func TestTCPOptionLookupSACKBlockAnyQuantifier(t *testing.T) {
	r := New(t, "eth/ipv4/tcp where any(tcp.options.SACK.blocks.left == 0x100)")
	o := Defaults()
	o.TCPOptions = []layers.TCPOption{
		sackOption([2]uint32{1, 5}, [2]uint32{0x100, 0x200}),
	}
	r.MustMatch(t, Build(t, o), "any(blocks.left == 0x100): block 1 matches")

	noMatch := Defaults()
	noMatch.TCPOptions = []layers.TCPOption{sackOption([2]uint32{0x200, 0x300})}
	r.MustReject(t, Build(t, noMatch), "single block, neither edge matches")
}

// TestTCPOptionLookupSACKBlockAllQuantifier exercises the all() form
// — every live block must satisfy the inner predicate. Vacuous truth
// when no SACK option is present (count guard rejects all iters).
func TestTCPOptionLookupSACKBlockAllQuantifier(t *testing.T) {
	r := New(t, "eth/ipv4/tcp where all(tcp.options.SACK.blocks.right > 0)")
	o := Defaults()
	o.TCPOptions = []layers.TCPOption{
		sackOption([2]uint32{1, 5}, [2]uint32{0x10, 0x20}),
	}
	r.MustMatch(t, Build(t, o), "all blocks have right > 0")

	zero := Defaults()
	zero.TCPOptions = []layers.TCPOption{sackOption([2]uint32{1, 0})}
	r.MustReject(t, Build(t, zero), "block 0.right = 0 fails the all() predicate")
}

// TestTCPOptionLookupSACKBlockAnyConjunction pins the same-element
// semantics of a boolean body inside any(): any(P and Q) holds only
// when a single block satisfies both predicates. The discriminating
// packet has one block satisfying only P and another satisfying only
// Q; it must reject under any(P and Q) and match under the
// two-quantifier form any(P) and any(Q), which reads across blocks.
func TestTCPOptionLookupSACKBlockAnyConjunction(t *testing.T) {
	same := New(t, "eth/ipv4/tcp where any(tcp.options.SACK.blocks.left == 0x100 and tcp.options.SACK.blocks.right == 0x200)")

	split := Defaults()
	split.TCPOptions = []layers.TCPOption{
		sackOption([2]uint32{0x100, 0x999}, [2]uint32{0x888, 0x200}),
	}
	same.MustReject(t, Build(t, split), "P and Q hold only on different blocks: any(P and Q) must not match")

	joint := Defaults()
	joint.TCPOptions = []layers.TCPOption{
		sackOption([2]uint32{0x100, 0x200}),
	}
	same.MustMatch(t, Build(t, joint), "one block satisfies both predicates")

	two := New(t, "eth/ipv4/tcp where any(tcp.options.SACK.blocks.left == 0x100) and any(tcp.options.SACK.blocks.right == 0x200)")
	two.MustMatch(t, Build(t, split), "separate quantifiers may be satisfied by different blocks")
	two.MustMatch(t, Build(t, joint), "a single block satisfying both also satisfies both quantifiers")
}

// TestTCPOptionsMaxDataOffset drives data_offset=15 (maximum),
// lifting the TCP header to 60 B = 40 B of options. Mirror of the
// IPv4 max-IHL stress test for the TCP HDRLEN path.
func TestTCPOptionsMaxDataOffset(t *testing.T) {
	r := New(t, "eth/ipv4/tcp")
	o := Defaults()
	// 40 B of TCP options: a Timestamp (10 B) + MSS (4 B) + Window
	// Scale (3 B) + several NOPs to reach 40 — gopacket recomputes
	// data_offset to fit. We pad to 40 explicitly with NOPs.
	o.TCPOptions = []layers.TCPOption{
		{OptionType: layers.TCPOptionKindTimestamps, OptionLength: 10, OptionData: make([]byte, 8)},
		{OptionType: layers.TCPOptionKindMSS, OptionLength: 4, OptionData: []byte{0x05, 0xb4}},
		{OptionType: layers.TCPOptionKindWindowScale, OptionLength: 3, OptionData: []byte{7}},
	}
	for range 23 {
		o.TCPOptions = append(o.TCPOptions, layers.TCPOption{OptionType: layers.TCPOptionKindNop})
	}
	r.MustMatch(t, Build(t, o), "tcp data_offset=15 (40B options)")
}

// TestParserMachineGTPOptNoExt exercises an edge case in the GTP
// parser machine: E flag set so the optional 4 B block is present,
// but opt.next_ext = 0 so the ext loop terminates without iterating.
// Verifies the state-machine transition select takes (1,0,0)→opt
// then opt.next_ext==0→done without calling bpf_loop.
func TestParserMachineGTPOptNoExt(t *testing.T) {
	r := New(t, gtpChain)
	pkt := BuildGTPU(t, GTPUOpts{
		TEID:  0xdeadbeef,
		Flags: 0x34, // version=1, pt=1, e=1
		Opt:   &GTPOpt{Seq: 0x1234, NPDU: 0, NextExt: 0},
	})
	r.MustMatch(t, pkt, "gtp E=1 opt.next_ext=0 (chain immediate term)")
}

// TestIPv6ExtTruncatedHdrExtLen patches an IPv6 HBH ext header to
// claim hdr_ext_len that would advance past the packet end. The
// per-iteration bounds JGT must reject the frame before the read.
func TestIPv6ExtTruncatedHdrExtLen(t *testing.T) {
	r := New(t, "eth/ipv6/tcp")
	pkt := BuildIPv6WithExts(t, IPv6WithExtsOpts{
		FirstNextHeader: 0, // HBH
		FinalNextHeader: 6, // TCP
		Exts:            []IPv6Ext{{NextHeader: 6, HdrExtLen: 1, Options: bytes16("hbh1")}},
	})
	// First ext sits at eth(14)+ipv6(40)=54. Byte 1 is hdr_ext_len.
	// Claim 2048 bytes, far beyond the actual packet. The complete
	// eight-bit length must be checked without wrapping its offset.
	pkt[ethIPv6PrefixSize+1] = 0xFF
	r.MustReject(t, pkt, "ipv6 ext with oversized hdr_ext_len")
}

// TestSRv6MalformedSegmentsMismatch inverts the routing-type guard
// case: routing_type=4 stays valid, but the SRH advertises
// last_entry / segments_left that disagree with the byte-actual
// segment list. Codegen reads only last_entry so the malformed
// segments_left shouldn't prevent a match — pin the current
// behaviour so future SRH-aware predicates know what they are
// observing.
// TestSRv6LastEntryIsAuthoritative documents that last_entry drives both
// the any()/all() count and the next-header re-anchor at
// SRH+8+(last_entry+1)*16. segments_left stays advisory (codegen never
// reads it), so a wrong value there does not affect chaining; but a
// last_entry that overstates the real segment list overshoots the
// re-anchor, so the chain-past read fails the bounds check and the packet
// does not match.
func TestSRv6LastEntryIsAuthoritative(t *testing.T) {
	// segments_left (SRH byte 3) is advisory: a wrong value is ignored.
	advisory := BuildSRv6(t, SRv6Opts{
		Segments:        []net.IP{net.ParseIP("fe80::dead")},
		InnerNextHeader: 6,
	})
	advisory[ethIPv6PrefixSize+3] = 7 // segments_left, never read by codegen
	New(t, "eth/ipv6/srv6/tcp").MustMatch(t, advisory,
		"a wrong segments_left does not affect chaining")

	// last_entry (SRH byte 4) is authoritative: claim 8 segments when one
	// is present, and the re-anchor targets SRH+8+8*16 past the packet.
	overshoot := BuildSRv6(t, SRv6Opts{
		Segments:        []net.IP{net.ParseIP("fe80::dead")},
		InnerNextHeader: 6,
	})
	overshoot[ethIPv6PrefixSize+4] = 7 // last_entry overstates the count
	New(t, "eth/ipv6/srv6/tcp").MustReject(t, overshoot,
		"an SRH whose last_entry overstates the segment count does not chain")
}

// TestSRv6ChainPastOverCapSRH pins a chain past an SRH whose last_entry
// exceeds the static segment capacity (a 9-segment SRH, last_entry=8, one
// past the cap of 8). The stack keeps the first 8 segments and the region
// still ends at (last_entry+1) × 16, so the inner tcp is found at its real
// offset (spec D-029, truncated stacks). The count is never masked, which
// would wrap 8 to 0 and read segment bytes as the inner layer: the dport
// check proves the re-anchor lands on the real tcp header. all() over the
// truncated list is false.
func TestSRv6ChainPastOverCapSRH(t *testing.T) {
	segs := make([]net.IP, 9)
	for i := range segs {
		segs[i] = net.ParseIP("fe80::1")
	}
	overCap := BuildSRv6(t, SRv6Opts{Segments: segs, InnerNextHeader: 6, InnerDstPort: 8080})
	New(t, "eth/ipv6/srv6/tcp where tcp.dport == 8080").MustMatch(t, overCap,
		"a 9-segment SRH chains to the tcp header after all 9 segments")
	New(t, "eth/ipv6/srv6/tcp where all(srv6.segments.addr == fe80::1)").MustReject(t, overCap,
		"all() over a truncated segment list is false")
	New(t, "eth/ipv6/srv6/tcp where any(srv6.segments.addr == fe80::1)").MustMatch(t, overCap,
		"any() sees the kept segments")
}

// TestIPv4AndTCPOptionsAdvance verifies both HDRLEN advances stack
// correctly: IPv4 options + TCP options together.
func TestIPv4AndTCPOptionsAdvance(t *testing.T) {
	r := New(t, "eth/ipv4/tcp[dport==443]")
	o := Defaults()
	o.DstPort = 443
	o.IPv4Options = []layers.IPv4Option{{
		OptionType:   7, // Record Route
		OptionLength: 11,
		OptionData:   make([]byte, 9),
	}}
	o.TCPOptions = []layers.TCPOption{{
		OptionType:   layers.TCPOptionKindMSS,
		OptionLength: 4,
		OptionData:   []byte{0x05, 0xb4},
	}}
	r.MustMatch(t, Build(t, o), "ipv4(opts) + tcp(opts) dport=443")
}

// TestGREFlags drives every C/K/S combination of the GRE optional
// sub-headers through one filter (= one compile + load). Each
// subtest reuses the runner so the verifier-load cost is paid once;
// per-case packet construction confirms codegen advances R4 by the
// right cumulative amount in declaration order (C → K → S).
func TestGREFlags(t *testing.T) {
	r := New(t, "eth/ipv4/gre/ipv4/tcp")
	cases := []struct {
		name string
		opts GREOpts
	}{
		{"NoOptionals", GREOpts{}},
		{"Checksum", GREOpts{HasChecksum: true}},
		{"KeyAndSequence", GREOpts{HasKey: true, HasSequence: true, Key: 0xdeadbeef, Sequence: 1}},
		{"All", GREOpts{HasChecksum: true, HasKey: true, HasSequence: true, Key: 0xcafebabe, Sequence: 42}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r.MustMatch(t, BuildGRE(t, c.opts), "gre/"+c.name)
		})
	}
}

// TestGREFlagsTruncatedWords puts gre last so only its own per-trigger
// bounds checks can reject a flag word that is claimed but missing; with
// an inner layer behind gre that layer's bounds check masks them. eth 14
// + ipv4 20 + gre 4 = 38: C at 38, K at 42, S at 46, inner at 50.
func TestGREFlagsTruncatedWords(t *testing.T) {
	r := New(t, "eth/ipv4/gre")
	all := BuildGRE(t, GREOpts{HasChecksum: true, HasKey: true, HasSequence: true, Key: 1, Sequence: 2})
	key := BuildGRE(t, GREOpts{HasKey: true, Key: 1})
	r.MustMatch(t, all[:50], "C, K and S present, nothing after them")
	r.MustReject(t, key[:38], "K claimed, the key word missing")
	r.MustReject(t, all[:42], "C, K and S claimed, only C present")
	r.MustReject(t, all[:46], "C, K and S claimed, S missing")
	r.MustReject(t, all[:49], "C, K and S claimed, S one byte short")
}

// TestCaptureToLayerLoads compiles a chain that captures up to a
// labeled inner layer. Capture is host-side (the compiled BPF only
// emits the kunai filter; the host wrapper consumes Output.Capture
// .MaxCapLen separately), so this test focuses on the BPF program
// loading verifier-clean — packet match correctness is covered by
// the codegen unit tests.
func TestCaptureToLayerLoads(t *testing.T) {
	r := New(t, "eth/ipv4@outer/udp/gtp/ipv4@inner/tcp capture inner+8")
	r.MustMatch(t, BuildGTPU(t, GTPUOpts{TEID: 0xdeadbeef}), "filter still matches GTP frames")
}

// TestCaptureAbsoluteLoads pins the absolute-byte-count form
// through the same load path.
func TestCaptureAbsoluteLoads(t *testing.T) {
	r := New(t, "eth/ipv4/tcp capture absolute 64")
	r.MustMatch(t, BuildEthIPv4TCP(t, 12345, 80), "filter unaffected by absolute capture sizing")
}

// TestWhereIPv4Literal exercises `where field == ipv4_literal`.
// Previously this required hex (`== 0x0a000002`); the parser now
// accepts dotted-quad in value mode so the user-facing form is
// readable.
func TestWhereIPv4Literal(t *testing.T) {
	r := New(t, "eth/ipv4/tcp where ipv4.dst == 10.0.0.2")
	r.MustMatch(t, BuildEthIPv4TCP(t, 12345, 80), "ipv4.dst == 10.0.0.2 should match Defaults() frame")

	o := Defaults()
	o.DstIP = net.ParseIP("10.0.0.99")
	r.MustReject(t, Build(t, o), "ipv4.dst != 10.0.0.2 should be rejected")
}

// TestWhereIPv4CIDR exercises `where field == 10.0.0.0/8` — same
// prefix-match semantic as the predicate-form `[dst == 10.0.0.0/8]`,
// expressed in a where clause so it can compose with `and`/`or`.
func TestWhereIPv4CIDR(t *testing.T) {
	r := New(t, "eth/ipv4/tcp where ipv4.dst == 10.0.0.0/8")
	r.MustMatch(t, BuildEthIPv4TCP(t, 12345, 80), "10.0.0.2 in 10.0.0.0/8")

	o := Defaults()
	o.DstIP = net.ParseIP("172.16.0.1")
	r.MustReject(t, Build(t, o), "172.16.0.1 outside 10.0.0.0/8")
}

// TestWhereIPv6Literal pins where-form IPv6 host comparisons through
// the multi-word route (== / != only).
func TestWhereIPv6Literal(t *testing.T) {
	r := New(t, "eth/ipv6/tcp where ipv6.dst == fe80::2")
	src := net.ParseIP("fe80::1")
	dst := net.ParseIP("fe80::2")
	r.MustMatch(t, BuildEthIPv6TCP(t, src, dst, 1234, 80), "ipv6.dst == fe80::2")

	wrong := net.ParseIP("fe80::99")
	r.MustReject(t, BuildEthIPv6TCP(t, src, wrong, 1234, 80), "ipv6.dst != fe80::2")
}

// TestWhereMACLiteral pins where-form MAC literal compares.
func TestWhereMACLiteral(t *testing.T) {
	r := New(t, "eth/ipv4/tcp where eth.dst == aa:bb:cc:dd:ee:02")
	r.MustMatch(t, BuildEthIPv4TCP(t, 12345, 80), "Defaults() eth.dst is aa:bb:cc:dd:ee:02")
}

// TestWhereCombinedWithIntPredicate ensures the where-side IP literal
// path coexists with integer arithmetic comparisons in the same
// clause (and/or composition).
func TestWhereCombinedWithIntPredicate(t *testing.T) {
	r := New(t, "eth/ipv4/tcp where ipv4.dst == 10.0.0.2 and tcp.dport == 443")
	o := Defaults()
	o.DstPort = 443
	r.MustMatch(t, Build(t, o), "ipv4.dst==10.0.0.2 and tcp.dport==443")
	r.MustReject(t, BuildEthIPv4TCP(t, 12345, 80), "tcp.dport=80 fails AND")
}

// TestEthIPv4ESPMatch verifies ESP terminal-layer dispatch works
// over IPv4. Inner ESP payload is "encrypted" (opaque bytes) — the
// chain match must succeed off the 8-byte SPI/seq prefix alone.
func TestEthIPv4ESPMatch(t *testing.T) {
	r := New(t, "eth/ipv4/esp")
	r.MustMatch(t, BuildEthIPv4ESP(t, 0xdeadbeef, 1), "eth/ipv4/esp frame")
	r.MustReject(t, BuildEthIPv4TCP(t, 12345, 80), "tcp must not match esp filter")
}

// TestEthIPv6ESPMatch is the IPv6 counterpart.
func TestEthIPv6ESPMatch(t *testing.T) {
	r := New(t, "eth/ipv6/esp")
	src := net.ParseIP("fe80::1")
	dst := net.ParseIP("fe80::2")
	r.MustMatch(t, BuildEthIPv6ESP(t, src, dst, 0xcafebabe, 99), "eth/ipv6/esp frame")
	r.MustReject(t, BuildEthIPv6TCP(t, src, dst, 1234, 80), "tcp must not match esp filter")
}

// TestSRv6RejectsNonSRHRouting confirms the routing_type guard:
// SRH demands routing_type==4, so a plain Routing header (type 0
// or 3) must not be classified as SRv6.
func TestSRv6RejectsNonSRHRouting(t *testing.T) {
	r := New(t, "eth/ipv6/srv6/tcp")
	pkt := BuildSRv6(t, SRv6Opts{
		Segments:        []net.IP{net.ParseIP("fe80::dead")},
		InnerNextHeader: 6,
	})
	// SRH starts right after eth+ipv6 (= ethIPv6PrefixSize). Patch
	// routing_type (byte 2 of SRH) to 0 — a deprecated source-routing
	// variant that the parser must reject.
	pkt[ethIPv6PrefixSize+2] = 0
	r.MustReject(t, pkt, "non-SRH routing_type=0 should not match")
}

// TestAuxStackSrv6SegmentsArith128 pins 128-bit arithmetic on an SRH
// segment, the aux-field case of the Int<128> pipeline. A segment loads
// like ipv6.dst (two swapped DWord halves) from its static offset, from a
// runtime entry address, or on either side of ±. int<128>(…) carries the
// value of fc00::2 (= 0xfc00 << 112 + 2).
func TestAuxStackSrv6SegmentsArith128(t *testing.T) {
	two := BuildSRv6(t, SRv6Opts{
		Segments:        []net.IP{net.ParseIP("fc00::1"), net.ParseIP("fc00::2")},
		InnerNextHeader: 6,
	})
	other := BuildSRv6(t, SRv6Opts{
		Segments:        []net.IP{net.ParseIP("fc00::1"), net.ParseIP("fc00::3")},
		InnerNextHeader: 6,
	})
	one := BuildSRv6(t, SRv6Opts{
		Segments:        []net.IP{net.ParseIP("fc00::2")},
		InnerNextHeader: 6,
	})

	wide := New(t, "eth/ipv6/srv6/tcp where srv6.segments[1].addr == int<128>(334965454937798799971759379190646833154)")
	wide.MustMatch(t, two, "segments[1] == fc00::2 as int<128>")
	wide.MustReject(t, other, "segments[1] == fc00::3")
	wide.MustReject(t, one, "one segment: segments[1] is past the count, the atom is false (D-031)")
	// `!=` is false there too: the guard, not a byte mismatch, decides.
	wideNE := New(t, "eth/ipv6/srv6/tcp where srv6.segments[1].addr != int<128>(334965454937798799971759379190646833154)")
	wideNE.MustReject(t, one, "one segment: segments[1] is past the count, != is false as well (D-031)")
	wideNE.MustMatch(t, other, "segments[1] == fc00::3 differs")

	adjacent := New(t, "eth/ipv6/srv6/tcp where srv6.segments[0].addr + 1 == srv6.segments[1].addr")
	adjacent.MustMatch(t, two, "fc00::1 + 1 == fc00::2")
	adjacent.MustReject(t, other, "fc00::1 + 1 != fc00::3")

	diff := New(t, "eth/ipv6/srv6/tcp where srv6.segments[1].addr - srv6.segments[0].addr == 2")
	diff.MustMatch(t, other, "fc00::3 - fc00::1 == 2")
	diff.MustReject(t, two, "fc00::2 - fc00::1 == 1")

	// A runtime index: last_entry is 1 on the two-segment packets.
	dyn := New(t, "eth/ipv6/srv6/tcp where srv6.segments[srv6.last_entry].addr - 1 == int<128>(334965454937798799971759379190646833153)")
	dyn.MustMatch(t, two, "segments[last_entry] - 1 == fc00::1")
	dyn.MustReject(t, other, "fc00::3 - 1 != fc00::1")

	// A borrow across the 64-bit halves: fc00::2 - 3 is
	// fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff, written as int<128>(…).
	borrow := New(t, "eth/ipv6/srv6/tcp where srv6.segments[1].addr - 3 == int<128>(334965454937798799971759379190646833151)")
	borrow.MustMatch(t, two, "fc00::2 - 3 borrows into the high half")
	borrow.MustReject(t, other, "fc00::3 - 3 == fc00::0")
}

// TestAuxStackSrv6IndexAtOrPastCount pins D-031 for the two index forms
// that used to escape the count guard on a stack whose count is a header
// field (srv6.segments: last_entry + 1). A dynamic index at or past the
// count read the bytes after the segment list (the inner TCP header) and
// compared them; a static index in a bracket predicate did the same. Both
// are absent now: the atom is false, for `!=` too, and a bracket predicate
// rejects. The count byte, not the packet end, decides: the two-segment
// packet has 20 bytes of TCP after the list, so index 2 is readable.
func TestAuxStackSrv6IndexAtOrPastCount(t *testing.T) {
	two := func() []byte {
		return BuildSRv6(t, SRv6Opts{
			Segments:        []net.IP{net.ParseIP("fc00::1"), net.ParseIP("fc00::2")},
			InnerNextHeader: 6,
		})
	}
	// segments_left (SRH byte 3) is the index source; the builder sets it
	// to last_entry, so patch it.
	const segmentsLeft = ethIPv6PrefixSize + 3
	atCount := two()
	atCount[segmentsLeft] = 2 // == count
	lastSeg := two()
	lastSeg[segmentsLeft] = 1 // the last extracted entry
	// Past the count but inside the packet: 32 bytes of TLVs follow the
	// two segments, so index 3 is readable and only the count can reject.
	// The chain stops at srv6 (a TLV-bearing SRH does not chain, D-029).
	tlv := BuildSRv6(t, SRv6Opts{
		Segments:         []net.IP{net.ParseIP("fc00::1"), net.ParseIP("fc00::2")},
		InnerNextHeader:  6,
		TrailingTLVBytes: make([]byte, 32),
	})
	tlv[segmentsLeft] = 3

	ne := New(t, "eth/ipv6/srv6/tcp where srv6.segments[srv6.segments_left].addr != fc00::1")
	ne.MustReject(t, atCount, "index == count: the entry is absent, != is false (D-031)")
	ne.MustMatch(t, lastSeg, "index == last_entry: fc00::2 != fc00::1")
	neTLV := New(t, "eth/ipv6/srv6 where srv6.segments[srv6.segments_left].addr != fc00::1")
	neTLV.MustReject(t, tlv, "index past the count, bytes present: still absent")

	// The 16 bytes at segment position 2 are the start of the TCP header
	// the builder writes: the old code compared them and matched. Pin the
	// bytes so the literal cannot drift away from the builder.
	const tcpAt2 = "04d2005000000001000000005002ffff"
	if got := hex.EncodeToString(atCount[ethIPv6PrefixSize+8+2*16:][:16]); got != tcpAt2 {
		t.Fatalf("TCP bytes at segment position 2 are %s, the literal below assumes %s", got, tcpAt2)
	}
	tcpBytes := New(t, "eth/ipv6/srv6/tcp where srv6.segments[srv6.segments_left].addr == int<128>(6407300661684978453200384028825550847)")
	tcpBytes.MustReject(t, atCount, "index == count must not compare the TCP header bytes")

	// Optional srv6: the absent-layer guard runs before the count guard.
	opt := New(t, "eth/ipv6/srv6?/tcp where srv6.segments[srv6.segments_left].addr != fc00::1")
	opt.MustReject(t, atCount, "srv6? present, index == count: absent (D-031)")
	opt.MustMatch(t, lastSeg, "srv6? present, index == last_entry")
	opt.MustReject(t, BuildEthIPv6TCP(t, net.ParseIP("fe80::1"), net.ParseIP("fe80::2"), 1234, 80), "srv6? absent: the reference is false (D-003)")
	New(t, "eth/ipv6/srv6?/tcp").MustMatch(t, BuildEthIPv6TCP(t, net.ParseIP("fe80::1"), net.ParseIP("fe80::2"), 1234, 80), "srv6? absent: the chain itself still matches")

	eq := New(t, "eth/ipv6/srv6/tcp where srv6.segments[srv6.segments_left].addr == fc00::2")
	eq.MustMatch(t, lastSeg, "index == last_entry reads fc00::2")
	eq.MustReject(t, atCount, "index == count is absent")

	// The 128-bit arithmetic path shares the entry address.
	arith := New(t, "eth/ipv6/srv6/tcp where srv6.segments[srv6.segments_left].addr + 1 == int<128>(334965454937798799971759379190646833155)")
	arith.MustMatch(t, lastSeg, "fc00::2 + 1 == fc00::3")
	arith.MustReject(t, atCount, "index == count: absent operand, atom false")

	// Bracket form, static index: one segment, index 1 is absent.
	one := BuildSRv6(t, SRv6Opts{Segments: []net.IP{net.ParseIP("fc00::1")}, InnerNextHeader: 6})
	brNE := New(t, "eth/ipv6/srv6[segments[1].addr != fc00::1]/tcp")
	brNE.MustReject(t, one, "bracket: segments[1] not extracted, predicate false even for != (D-031)")
	brNE.MustMatch(t, two(), "bracket: segments[1] == fc00::2 differs")
	brEQ := New(t, "eth/ipv6/srv6[segments[1].addr == fc00::2]/tcp")
	brEQ.MustMatch(t, two(), "bracket: segments[1] == fc00::2")
	brEQ.MustReject(t, one, "bracket: segments[1] absent")
}

// TestAuxStackSrv6StaticIndexSlice pins 64-bit slices of a segment behind
// a static index, in a where clause and in a bracket predicate: the low
// half of fc00::2 is 2, the high half of fc00::1 is 0xfc00 << 48, and an
// entry past the count is absent for the sliced read too (D-031).
func TestAuxStackSrv6StaticIndexSlice(t *testing.T) {
	two := BuildSRv6(t, SRv6Opts{Segments: []net.IP{net.ParseIP("fc00::1"), net.ParseIP("fc00::2")}, InnerNextHeader: 6})
	one := BuildSRv6(t, SRv6Opts{Segments: []net.IP{net.ParseIP("fc00::1")}, InnerNextHeader: 6})

	low := New(t, "eth/ipv6/srv6/tcp where srv6.segments[1].addr[64:128] == 2")
	low.MustMatch(t, two, "low half of segments[1] (fc00::2) is 2")
	New(t, "eth/ipv6/srv6/tcp where srv6.segments[1].addr[64:128] == 3").MustReject(t, two, "low half is not 3")
	New(t, "eth/ipv6/srv6/tcp where srv6.segments[0].addr[0:64] == 0xfc00000000000000").MustMatch(t, two, "high half of segments[0]")
	New(t, "eth/ipv6/srv6/tcp where srv6.segments[1].addr[64:128] == srv6.segments[0].addr[64:128] + 1").MustMatch(t, two, "sliced halves as arithmetic operands")
	New(t, "eth/ipv6/srv6/tcp where srv6.segments[1].addr[64:128] != 2").MustReject(t, one, "one segment: segments[1] is absent, != is false (D-031)")
	br := New(t, "eth/ipv6/srv6[segments[1].addr[64:128] == 2]/tcp")
	br.MustMatch(t, two, "bracket: low half of segments[1]")
	br.MustReject(t, one, "bracket: segments[1] absent")

	// Ordered compares swap to host order before comparing: 2 is 2, not
	// 0x0200000000000000.
	New(t, "eth/ipv6/srv6/tcp where srv6.segments[1].addr[64:128] > 1").MustMatch(t, two, "ordered: 2 > 1")
	New(t, "eth/ipv6/srv6/tcp where srv6.segments[1].addr[64:128] < 0x100").MustMatch(t, two, "ordered: 2 < 0x100 only in host order")
	New(t, "eth/ipv6/srv6/tcp where srv6.segments[1].addr[64:128] > 2").MustReject(t, two, "ordered: 2 > 2 is false")
	New(t, "eth/ipv6/srv6/tcp where srv6.segments[1].addr[64:128] > 1").MustReject(t, one, "ordered on an absent entry is false (D-031)")
	New(t, "eth/ipv6/srv6[segments[1].addr[64:128] < 0x100]/tcp").MustMatch(t, two, "bracket ordered in host order")

	// Narrow slices take the covering load plus a shift and mask; the
	// last byte of fc00::12 is 0x12 = 0001 0010.
	narrow := BuildSRv6(t, SRv6Opts{Segments: []net.IP{net.ParseIP("fc00::1"), net.ParseIP("fc00::12")}, InnerNextHeader: 6})
	New(t, "eth/ipv6/srv6/tcp where srv6.segments[1].addr[96:128] == 0x12").MustMatch(t, narrow, "32-bit slice: the last word")
	New(t, "eth/ipv6/srv6/tcp where srv6.segments[1].addr[96:128] == 0x13").MustReject(t, narrow, "32-bit slice mismatch")
	New(t, "eth/ipv6/srv6/tcp where srv6.segments[1].addr[124:128] == 2").MustMatch(t, narrow, "low nibble of the last byte (mask)")
	New(t, "eth/ipv6/srv6/tcp where srv6.segments[1].addr[120:124] == 1").MustMatch(t, narrow, "high nibble of the last byte (shift and mask)")
	New(t, "eth/ipv6/srv6/tcp where srv6.segments[1].addr[120:124] == 2").MustReject(t, narrow, "high nibble mismatch")
	New(t, "eth/ipv6/srv6/tcp where srv6.segments[1].addr[116:124] == 1").MustMatch(t, narrow, "a byte straddling two wire bytes")
	brNarrow := New(t, "eth/ipv6/srv6[segments[1].addr[124:128] == 2]/tcp")
	brNarrow.MustMatch(t, narrow, "bracket: low nibble")
	brNarrow.MustReject(t, one, "bracket: low nibble of an absent entry")
}

// TestNetworkLiteralOnSlice: a network literal compared with a bit-slice
// reads exactly the sliced bytes. The low 32 bits of fc00::a00:1 are
// 10.0.0.1; the low 48 bits are 00:00:0a:00:00:01.
func TestNetworkLiteralOnSlice(t *testing.T) {
	pkt := BuildEthIPv6TCP(t, net.ParseIP("fc00::1"), net.ParseIP("fc00::a00:1"), 1234, 80)

	New(t, "eth/ipv6/tcp where ipv6.dst[96:128] == 10.0.0.1").MustMatch(t, pkt, "low 32 bits as an IPv4 literal")
	New(t, "eth/ipv6/tcp where 10.0.0.1 == ipv6.dst[96:128]").MustMatch(t, pkt, "literal on the left")
	New(t, "eth/ipv6/tcp where ipv6.dst[96:128] == 10.0.0.2").MustReject(t, pkt, "low 32 bits mismatch")
	New(t, "eth/ipv6/tcp where ipv6.dst[96:128] != 10.0.0.2").MustMatch(t, pkt, "!= on the sliced word")
	New(t, "eth/ipv6/tcp where ipv6.dst[0:32] == 10.0.0.1").MustReject(t, pkt, "the high word is fc00:0000, not the literal")
	New(t, "eth/ipv6/tcp where ipv6.dst[96:128] == 10.0.0.0/8").MustMatch(t, pkt, "CIDR on the sliced word")
	New(t, "eth/ipv6/tcp where ipv6.dst[96:128] == 11.0.0.0/8").MustReject(t, pkt, "CIDR mismatch on the sliced word")
	New(t, "eth/ipv6/tcp where ipv6.dst[80:128] == 00:00:0a:00:00:01").MustMatch(t, pkt, "low 48 bits as a MAC literal")
	New(t, "eth/ipv6/tcp where ipv6.dst[80:128] == 00:00:0a:00:00:02").MustReject(t, pkt, "MAC literal mismatch")
	New(t, "eth/ipv6/tcp where ipv6.dst[0:128] == fc00::a00:1").MustMatch(t, pkt, "a full-width slice is the field")
	New(t, "eth/ipv6/tcp where ipv6.dst[0:128] == ipv6.dst").MustMatch(t, pkt, "full-width slice against its field")
	New(t, "eth/ipv6/tcp where ipv6.dst[0:128] + 1 == ipv6.dst + 1").MustMatch(t, pkt, "full-width slice in 128-bit arith")
	New(t, "eth/ipv6/tcp where ipv6.dst[0:128] < ipv6.src").MustReject(t, pkt, "fc00::a00:1 is not below fc00::1")

	br := New(t, "eth/ipv6[dst[96:128] == 10.0.0.1]/tcp")
	br.MustMatch(t, pkt, "bracket: low 32 bits")
	New(t, "eth/ipv6[dst[96:128] == 10.0.0.2]/tcp").MustReject(t, pkt, "bracket mismatch")
	New(t, "eth/ipv6[dst[96:128] == 10.0.0.0/8]/tcp").MustMatch(t, pkt, "bracket CIDR on the sliced word")
	New(t, "eth/ipv6[dst[96:128] == 11.0.0.0/8]/tcp").MustReject(t, pkt, "bracket CIDR mismatch")
	New(t, "eth/ipv6[dst[80:128] == 00:00:0a:00:00:01]/tcp").MustMatch(t, pkt, "bracket MAC on the sliced bytes")
	New(t, "eth/ipv6[dst[80:128] == 00:00:0a:00:00:02]/tcp").MustReject(t, pkt, "bracket MAC mismatch")
	New(t, "eth/ipv6[dst[0:128] == fc00::/16]/tcp").MustMatch(t, pkt, "bracket CIDR6 on a full-width slice")
	New(t, "eth/ipv6/tcp where ipv6.dst[0:128] == fc00::/16").MustMatch(t, pkt, "CIDR6 on a full-width slice")

	// Aux fields: the last word of segments[1] (fc00::2) is 0.0.0.2.
	two := BuildSRv6(t, SRv6Opts{Segments: []net.IP{net.ParseIP("fc00::1"), net.ParseIP("fc00::2")}, InnerNextHeader: 6})
	one := BuildSRv6(t, SRv6Opts{Segments: []net.IP{net.ParseIP("fc00::1")}, InnerNextHeader: 6})
	New(t, "eth/ipv6/srv6/tcp where srv6.segments[1].addr[96:128] == 0.0.0.2").MustMatch(t, two, "static index: low word")
	New(t, "eth/ipv6/srv6/tcp where srv6.segments[0].addr[96:128] == 0.0.0.2").MustReject(t, two, "static index: segments[0] ends in 1")
	New(t, "eth/ipv6/srv6/tcp where srv6.segments[1].addr[96:128] != 0.0.0.2").MustReject(t, one, "absent entry is false for != (D-031)")
	New(t, "eth/ipv6/srv6/tcp where srv6.segments[1].addr[0:128] == fc00::2").MustMatch(t, two, "full-width aux slice is the field")
	auxArith := New(t, "eth/ipv6/srv6/tcp where srv6.segments[1].addr[0:128] + 1 == srv6.segments[1].addr + 1")
	auxArith.MustMatch(t, two, "full-width aux slice in 128-bit arith")
	auxArith.MustReject(t, one, "absent entry rejects (D-031)")
	New(t, "eth/ipv6/srv6/tcp where srv6.segments[srv6.last_entry].addr[0:128] + 1 == srv6.segments[1].addr + 1").MustMatch(t, two, "full-width dynamic-index aux slice in 128-bit arith")
	New(t, "eth/ipv6/srv6/tcp where srv6.segments[srv6.last_entry].addr[0:128] == srv6.segments[0].addr").MustReject(t, two, "last_entry is segments[1], not segments[0]")
	New(t, "eth/ipv6/srv6/tcp where srv6.segments[srv6.last_entry].addr[96:128] == 0.0.0.2").MustMatch(t, two, "dynamic index: low word")
	// `!=` on the dynamic IPv4 arm used to come out inverted (the op was
	// folded into the jump and routed again by whereDynamicMultiByte).
	New(t, "eth/ipv6/srv6/tcp where srv6.segments[srv6.last_entry].addr[96:128] != 0.0.0.2").MustReject(t, two, "dynamic index: != on the matching word")
	New(t, "eth/ipv6/srv6/tcp where srv6.segments[srv6.last_entry].addr[96:128] != 0.0.0.1").MustMatch(t, two, "dynamic index: != on another word")
	New(t, "eth/ipv6/srv6/tcp where srv6.segments[srv6.last_entry].addr[96:128] == 0.0.0.0/8").MustMatch(t, two, "dynamic index: CIDR on the low word")
	// The dynamic CIDR arms: the /32 arm used to invert `!=` the same way,
	// and `== /0` used to hold for an entry that is not there.
	for _, tc := range []struct {
		cond string
		want bool
	}{
		{"addr[96:128] == 0.0.0.2/32", true},
		{"addr[96:128] == 0.0.0.1/32", false},
		{"addr[96:128] != 0.0.0.2/32", false},
		{"addr[96:128] != 0.0.0.1/32", true},
		{"addr[96:128] != 0.0.0.0/24", false},
		{"addr[96:128] != 0.0.1.0/24", true},
		{"addr[96:128] == 0.0.0.0/0", true},
		{"addr[96:128] != 0.0.0.0/0", false},
		{"addr == fc00::2/128", true},
		{"addr != fc00::2/128", false},
		{"addr != fc00::1/128", true},
		{"addr != fc00::/16", false},
		{"addr != fd00::/16", true},
		{"addr == ::/0", true},
		{"addr != ::/0", false},
	} {
		r := New(t, "eth/ipv6/srv6/tcp where srv6.segments[srv6.last_entry]."+tc.cond)
		if got := r.Match(t, two); got != tc.want {
			t.Errorf("dynamic index: %s: match=%v, want %v", tc.cond, got, tc.want)
		}
		// hdr_ext_len (2) names an entry past the one-segment list (D-031).
		absent := New(t, "eth/ipv6/srv6/tcp where srv6.segments[srv6.hdr_ext_len]."+tc.cond)
		if absent.Match(t, one) {
			t.Errorf("dynamic index: %s matched an absent entry", tc.cond)
		}
	}
	New(t, "eth/ipv6/srv6/tcp where srv6.segments[srv6.last_entry].addr[80:128] == 00:00:00:00:00:02").MustMatch(t, two, "dynamic index: low 48 bits as a MAC literal")
	New(t, "eth/ipv6/srv6/tcp where srv6.segments[srv6.last_entry].addr[80:128] == 00:00:00:00:00:03").MustReject(t, two, "dynamic index: MAC literal mismatch")
	New(t, "eth/ipv6/srv6/tcp where srv6.segments[srv6.last_entry].addr[0:128] == fc00::2").MustMatch(t, two, "dynamic index: a full-width slice is the field")
	New(t, "eth/ipv6/srv6/tcp where srv6.segments[1].addr[80:128] == 00:00:00:00:00:02").MustMatch(t, two, "static index: low 48 bits as a MAC literal")
	brSeg := New(t, "eth/ipv6/srv6[segments[1].addr[96:128] == 0.0.0.2]/tcp")
	brSeg.MustMatch(t, two, "bracket: low word of segments[1]")
	brSeg.MustReject(t, one, "bracket: segments[1] absent")
	New(t, "eth/ipv6/srv6[segments[1].addr[80:128] == 00:00:00:00:00:02]/tcp").MustMatch(t, two, "bracket: low 48 bits of segments[1] as a MAC literal")
	New(t, "eth/ipv6/srv6[segments[1].addr[0:128] == fc00::2]/tcp").MustMatch(t, two, "bracket: a full-width slice of segments[1]")
	New(t, "eth/ipv6/srv6[segments[1].addr[0:128] == fc00::/16]/tcp").MustMatch(t, two, "bracket: CIDR6 on a full-width slice of segments[1]")
	New(t, "eth/ipv6/srv6[segments[1].addr[0:128] == fd00::/16]/tcp").MustReject(t, two, "bracket: CIDR6 mismatch on segments[1]")
}
