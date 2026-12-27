package dsltest

import (
	"net"
	"slices"
	"testing"

	"github.com/google/gopacket/layers"
)

// loopFrames are the frames TestLoopIterations refers to by name.
func loopFrames(t *testing.T) map[string][]byte {
	ra := layers.IPv4Option{OptionType: 148, OptionLength: 4, OptionData: []byte{0, 5}}
	rr := layers.IPv4Option{OptionType: 7, OptionLength: 7, OptionData: []byte{4, 1, 2, 3, 4}}
	nop, end := layers.IPv4Option{OptionType: 1}, layers.IPv4Option{OptionType: 0}
	v4 := func(opts ...layers.IPv4Option) []byte {
		o := Defaults()
		o.IPv4Options = opts
		return Build(t, o)
	}
	ipip := func(outer, inner []layers.IPv4Option) []byte {
		return BuildEthIPIPTCP(t, IPIPOpts{OuterOptions: outer, InnerOptions: inner})
	}

	ovn := GeneveOptionTLV(t, 0x0102, 0x80, ovnPortsValue(7, 42))
	gwlb := GeneveOptionTLV(t, 0x0108, 3, gwlbCookieValue(0x01020304))
	geneve := func(opts ...[]byte) []byte { return BuildEthIPv4UDPGeneveOpts(t, 1, opts...) }

	// n destination option headers: next_header 60 in all but the last,
	// which names TCP.
	v6 := func(n int) []byte {
		if n == 0 {
			return BuildIPv6WithExts(t, IPv6WithExtsOpts{FirstNextHeader: 6})
		}
		exts := make([]IPv6Ext, n)
		for i := range exts {
			exts[i] = IPv6Ext{NextHeader: 60, HdrExtLen: uint8(i % 2)}
		}
		return BuildIPv6WithExts(t, IPv6WithExtsOpts{FirstNextHeader: 60, Exts: exts})
	}

	// n GTP extension headers with ext_type 1..n.
	gtpOpts := func(n int) GTPUOpts {
		o := GTPUOpts{TEID: 1, Flags: 0x34, Opt: &GTPOpt{}}
		for i := range n {
			o.Opt.NextExt = 0xc0
			o.Exts = append(o.Exts, GTPExt{ExtLength: uint8(1 + i%2), ExtType: uint16(i + 1), NextExt: 0xc0})
		}
		if n > 0 {
			o.Exts[n-1].NextExt = 0
		}
		return o
	}
	// The same GTP frame behind router alert and record route.
	gtpV4Options := func(n int) []byte {
		pkt := BuildGTPU(t, gtpOpts(n))
		pkt[14] = 0x48 // ihl 8
		pkt[17] += 12
		return slices.Insert(pkt, 34, 148, 4, 0, 5, 7, 7, 4, 1, 2, 3, 4, 0)
	}

	sackPerm := layers.TCPOption{OptionType: layers.TCPOptionKindSACKPermitted, OptionLength: 2}
	sack := sackOption([2]uint32{100, 200}, [2]uint32{300, 400}, [2]uint32{500, 600})
	seg := func(last ...byte) []byte {
		o := SRv6Opts{}
		for _, b := range last {
			ip := net.ParseIP("fc00::")
			ip[15] = b
			o.Segments = append(o.Segments, ip)
		}
		return BuildSRv6(t, o)
	}
	mpls := func(labels ...uint32) []byte {
		o := Defaults()
		o.MPLS = labels
		return Build(t, o)
	}
	vlan := func(ids ...uint16) []byte {
		o := Defaults()
		o.VLAN = ids
		return Build(t, o)
	}
	return map[string][]byte{
		"v4":         v4(),
		"v4-ra":      v4(ra),
		"v4-rr":      v4(rr, end),
		"v4-ra-rr":   v4(ra, rr, end),
		"v4-rr-ra":   v4(rr, ra, end),
		"v4-nops":    v4(nop, nop, ra, nop, rr, nop, nop, nop, nop, nop, nop),
		"ipip-both":  ipip([]layers.IPv4Option{ra, rr, end}, []layers.IPv4Option{rr, ra, end}),
		"ipip-outer": ipip([]layers.IPv4Option{ra, rr, end}, []layers.IPv4Option{ra}),

		"geneve":          geneve(),
		"geneve-ovn":      geneve(ovn),
		"geneve-gwlb":     geneve(gwlb),
		"geneve-ovn-gwlb": geneve(ovn, gwlb),
		"geneve-gwlb-ovn": geneve(gwlb, ovn),
		"geneve-last":     geneve(gwlb, gwlb, gwlb, ovn),

		"v6-0": v6(0), "v6-1": v6(1), "v6-2": v6(2), "v6-3": v6(3), "v6-4": v6(4), "v6-5": v6(5),
		"v6-v6-3": ipv6InIPv6(t, v6(3)),

		"gtp-0": BuildGTPU(t, gtpOpts(0)), "gtp-1": BuildGTPU(t, gtpOpts(1)), "gtp-2": BuildGTPU(t, gtpOpts(2)),
		"gtp-3": BuildGTPU(t, gtpOpts(3)), "gtp-5": BuildGTPU(t, gtpOpts(5)),
		"gtp-v4opts-0": gtpV4Options(0), "gtp-v4opts-2": gtpV4Options(2), "gtp-v4opts-3": gtpV4Options(3),

		"tcp-3":         buildTCPWithOptions(t, mssOption(1460), wsOption, sackPerm),
		"tcp-4":         buildTCPWithOptions(t, mssOption(1460), wsOption, sackPerm, tsOption(9)),
		"tcp-4-swapped": buildTCPWithOptions(t, tsOption(9), sackPerm, wsOption, mssOption(1460)),
		"tcp-sack":      buildTCPWithOptions(t, layers.TCPOption{OptionType: 1}, layers.TCPOption{OptionType: 1}, sack),

		"srv6-1": seg(1), "srv6-4": seg(1, 2, 3, 4),

		"mpls-1": mpls(1), "mpls-2": mpls(1, 2), "mpls-4": mpls(1, 2, 3, 4), "mpls-6": mpls(1, 2, 3, 4, 5, 6),
		"vlan-1": vlan(1), "vlan-3": vlan(1, 2, 3), "vlan-5": vlan(1, 2, 3, 4, 5),
	}
}

type loopIterationCase struct {
	expr          string
	match, reject []string
}

// loopIterationCases are filters whose verdict depends on what several
// iterations of a bpf_loop walk did together: two options located by the
// same walk, a stack count past the first few pushes, a chain depth. Each
// names the frames (loopFrames) it accepts and rejects.
func loopIterationCases() []loopIterationCase {
	const (
		bothV4     = "ipv4.options.ROUTER_ALERT.value == 5 and ipv4.options.RR.length == 7"
		bothGeneve = "geneve.options.OVN.egress_port == 42 and geneve.options.GWLB.flow_cookie == 0x01020304"
		threeTCP   = "tcp.options.MSS.value == 1460 and tcp.options.WS.shift == 7 and tcp.options.SACK_PERM.kind == 4"
	)
	type frames = []string
	return []loopIterationCase{
		// Two options of one walk.
		{"eth/ipv4 where ipv4.options.ROUTER_ALERT.value == 5",
			frames{"v4-ra", "v4-ra-rr", "v4-rr-ra", "v4-nops"}, frames{"v4", "v4-rr"}},
		{"eth/ipv4 where ipv4.options.valid", frames{"v4", "v4-ra-rr", "v4-nops"}, nil},
		{"eth/ipv4 where " + bothV4,
			frames{"v4-ra-rr", "v4-rr-ra", "v4-nops"}, frames{"v4", "v4-ra", "v4-rr"}},
		{"eth/ipv4 where not (" + bothV4 + ")",
			frames{"v4", "v4-ra", "v4-rr"}, frames{"v4-ra-rr", "v4-rr-ra", "v4-nops"}},
		{"eth/ipv4 where ipv4.options.ROUTER_ALERT.value > 4 and ipv4.options.RR.length > 6",
			frames{"v4-ra-rr", "v4-rr-ra", "v4-nops"}, frames{"v4", "v4-ra", "v4-rr"}},
		{"eth/ipv4 where ipv4.options.ROUTER_ALERT.value < ipv4.options.RR.length",
			frames{"v4-ra-rr", "v4-rr-ra", "v4-nops"}, frames{"v4", "v4-ra", "v4-rr"}},
		{"eth/ipv4 where ipv4.options.ROUTER_ALERT.exists and ipv4.options.RR.exists",
			frames{"v4-ra-rr", "v4-rr-ra", "v4-nops"}, frames{"v4", "v4-ra", "v4-rr"}},
		{"eth/ipv4 where ipv4.options.ROUTER_ALERT.value == 5 and ipv4.options.RR.addrs[0].addr == 1.2.3.4",
			frames{"v4-ra-rr", "v4-rr-ra", "v4-nops"}, frames{"v4", "v4-ra", "v4-rr"}},
		{"eth/ipv4 where ipv4.options.ROUTER_ALERT.value == 5 or ipv4.options.RR.length == 7",
			frames{"v4-ra", "v4-rr", "v4-ra-rr", "v4-rr-ra", "v4-nops"}, frames{"v4"}},
		{"eth/ipv4[router_alert.value == 5, rr.length == 7]/tcp",
			frames{"v4-ra-rr", "v4-rr-ra", "v4-nops"}, frames{"v4", "v4-ra", "v4-rr"}},
		{"eth/ipv4/tcp capture headers+16 where " + bothV4,
			frames{"v4-ra-rr", "v4-rr-ra", "v4-nops"}, frames{"v4", "v4-ra", "v4-rr"}},
		{"eth/(ipv4[router_alert.value == 5, rr.length == 7]|ipv6)/tcp",
			frames{"v4-ra-rr", "v4-rr-ra", "v6-0", "v6-3"}, frames{"v4", "v4-ra", "v4-rr"}},
		// The same layer twice, as two layers and as one repeated layer.
		{"eth/ipv4@o/ipv4@i where o.options.ROUTER_ALERT.exists and o.options.RR.exists and i.options.ROUTER_ALERT.exists and i.options.RR.exists",
			frames{"ipip-both"}, frames{"ipip-outer"}},
		{"eth/ipv4@o+/tcp where o.options.ROUTER_ALERT.value == 5 and o.options.RR.length == 7",
			frames{"ipip-both", "v4-ra-rr"}, frames{"ipip-outer", "v4-ra"}},

		{"eth/ipv4/udp/geneve where " + bothGeneve,
			frames{"geneve-ovn-gwlb", "geneve-gwlb-ovn", "geneve-last"}, frames{"geneve", "geneve-ovn", "geneve-gwlb"}},
		{"eth/ipv4/udp/geneve where not (" + bothGeneve + ")",
			frames{"geneve", "geneve-ovn", "geneve-gwlb"}, frames{"geneve-ovn-gwlb", "geneve-gwlb-ovn", "geneve-last"}},
		{"eth/ipv4/udp/geneve[ovn.egress_port > 41, gwlb.flow_cookie > 1]",
			frames{"geneve-ovn-gwlb", "geneve-gwlb-ovn", "geneve-last"}, frames{"geneve", "geneve-ovn", "geneve-gwlb"}},

		// Stack counts.
		{"eth/ipv6 where ipv6.exts[1].next_header == 60", frames{"v6-3", "v6-5"}, frames{"v6-0", "v6-1", "v6-2"}},
		{"eth/ipv6 where ipv6.exts[2].next_header == 60", frames{"v6-4", "v6-5"}, frames{"v6-0", "v6-1", "v6-2", "v6-3"}},
		{"eth/ipv6 where ipv6.exts[4].next_header == 6", frames{"v6-5"}, frames{"v6-0", "v6-1", "v6-4"}},
		{"eth/ipv6 where not ipv6.exts[4].next_header == 6", frames{"v6-0", "v6-1", "v6-4"}, frames{"v6-5"}},
		{"eth/ipv6 where ipv6.exts[3].next_header > 0", frames{"v6-4", "v6-5"}, frames{"v6-0", "v6-2", "v6-3"}},
		{"eth/ipv6 where any(ipv6.exts.next_header == 6)", frames{"v6-1", "v6-2", "v6-3", "v6-5"}, frames{"v6-0"}},
		{"eth/ipv6 where all(ipv6.exts.next_header == 60)", frames{"v6-0"}, frames{"v6-1", "v6-3", "v6-5"}},
		{"eth/ipv6[exts[2].next_header == 60]", frames{"v6-4", "v6-5"}, frames{"v6-0", "v6-1", "v6-3"}},
		{"eth/(ipv4|ipv6[exts[2].next_header == 6])/tcp", frames{"v6-3", "v4"}, frames{"v6-0", "v6-2", "v6-4"}},
		{"eth/ipv6/tcp capture headers+16 where ipv6.exts[2].next_header == 6", frames{"v6-3"}, frames{"v6-0", "v6-2", "v6-4"}},
		{"eth/ipv6/tcp where tcp.dport == 80 and ipv6.next_header == 6", frames{"v6-0", "v6-1", "v6-3", "v6-5"}, nil},
		{"eth/ipv6@o/ipv6@i where i.exts[2].next_header == 6 and not o.exts[0].next_header == 60", frames{"v6-v6-3"}, nil},
		{"eth/ipv6@o+/tcp where o.exts[2].next_header == 6", frames{"v6-3", "v6-v6-3"}, frames{"v6-0", "v6-2", "v6-4"}},

		{"eth/ipv4/udp/gtp where gtp.exts[1].ext_type == 2", frames{"gtp-2", "gtp-5"}, frames{"gtp-0", "gtp-1"}},
		{"eth/ipv4/udp/gtp where gtp.exts[2].ext_type == 3", frames{"gtp-3", "gtp-5"}, frames{"gtp-0", "gtp-2"}},
		{"eth/ipv4/udp/gtp where gtp.exts[4].ext_type == 5", frames{"gtp-5"}, frames{"gtp-0", "gtp-3"}},
		{"eth/ipv4/udp/gtp where any(gtp.exts.ext_type == 5)", frames{"gtp-5"}, frames{"gtp-0", "gtp-3"}},
		{"eth/ipv4/udp/gtp where all(gtp.exts.ext_type < 5)", frames{"gtp-0", "gtp-3"}, frames{"gtp-5"}},
		{"eth/ipv4/udp/gtp[exts[2].ext_type == 3]", frames{"gtp-3", "gtp-5"}, frames{"gtp-0", "gtp-2"}},

		// Two options of one walk next to the count of another.
		{"eth/ipv4/udp/gtp where " + bothV4 + " and gtp.exts[2].ext_type == 3",
			frames{"gtp-v4opts-3"}, frames{"gtp-v4opts-0", "gtp-v4opts-2", "gtp-3"}},

		// The TCP accumulator.
		{"eth/ipv4/tcp where " + threeTCP,
			frames{"tcp-3", "tcp-4", "tcp-4-swapped"}, frames{"v4", "tcp-sack"}},
		{"eth/ipv4/tcp where " + threeTCP + " and tcp.options.TS.tsval == 9",
			frames{"tcp-4", "tcp-4-swapped"}, frames{"v4", "tcp-3"}},
		{"eth/ipv4/tcp[mss.value == 1460, ws.shift == 7, ts.tsval == 9]",
			frames{"tcp-4", "tcp-4-swapped"}, frames{"v4", "tcp-3"}},
		{"eth/ipv4/tcp where any(tcp.options.SACK.blocks.right == 600)", frames{"tcp-sack"}, frames{"v4", "tcp-4"}},

		// any() / all() in a loop of their own, and an index that needs none.
		{"eth/ipv6/srv6 where any(srv6.segments.addr == fc00::4)", frames{"srv6-4"}, frames{"srv6-1"}},
		{"eth/ipv6/srv6 where all(srv6.segments.addr == fc00::1)", frames{"srv6-1"}, frames{"srv6-4"}},
		{"eth/ipv6/srv6 where srv6.segments[3].addr == fc00::4", frames{"srv6-4"}, frames{"srv6-1"}},
		{"eth/ipv6/srv6/tcp where srv6.segments[3].addr == fc00::4 and tcp.dport == 80", frames{"srv6-4"}, frames{"srv6-1"}},

		// Chain depth.
		{"eth/mpls+/ipv4/tcp", frames{"mpls-1", "mpls-2", "mpls-4", "mpls-6"}, frames{"v4"}},
		{"eth/mpls{4,8}/ipv4/tcp", frames{"mpls-4", "mpls-6"}, frames{"mpls-1", "mpls-2"}},
		{"eth/mpls@m+/ipv4/tcp where m.label == 6", frames{"mpls-6"}, frames{"mpls-1", "mpls-2", "mpls-4"}},
		{"eth/vlan{3,8}/ipv4/tcp", frames{"vlan-3", "vlan-5"}, frames{"vlan-1", "v4"}},
		{"eth/vlan@v*/ipv4/tcp where v.tci == 5", frames{"vlan-5"}, frames{"v4", "vlan-1", "vlan-3"}},
	}
}

// TestLoopIterations checks those verdicts. Linux 6.1 verifies the callback
// for one iteration, so a value that starts as a constant the verifier
// knows makes it drop the code that runs after two changes, and the filter
// loads with a wrong verdict (emitLoopCall in the codegen package).
func TestLoopIterations(t *testing.T) {
	for _, tc := range loopIterationCases() {
		t.Run(tc.expr, func(t *testing.T) {
			r, pkts := New(t, tc.expr), loopFrames(t)
			for want, names := range map[bool][]string{true: tc.match, false: tc.reject} {
				for _, name := range names {
					if pkts[name] == nil {
						t.Fatalf("no frame %q", name)
					}
					if got := r.Match(t, pkts[name]); got != want {
						t.Errorf("frame %s: match = %v, want %v", name, got, want)
					}
				}
			}
		})
	}
}
