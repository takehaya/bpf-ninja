package vocab

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/takehaya/bpf-ninja/pkg/kunai/protocols"
	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab/p4lite"
)

// loadBundled loads the baked-in vocabulary exactly as production code will.
func loadBundled(t *testing.T) map[string]*ProtocolSpec {
	t.Helper()
	specs, err := Load(protocols.FS, ".")
	if err != nil {
		t.Fatalf("Load bundled vocab: %v", err)
	}
	return specs
}

func TestLoadBundledCount(t *testing.T) {
	specs := loadBundled(t)
	want := []string{
		"eth", "ipv4", "ipv6", "tcp", "udp", "gtp", "srv6",
		"vlan", "qinq", "cw",
		"mpls", "gre", "vxlan", "geneve",
		"icmp", "icmp6",
		"esp", "pfcp", "sctp", "arp", "nsh", "erspan", "igmp",
		"ah", "pim", "vrrp", "rarp", "pppoed", "pppoes",
		"llc", "snap", "stp", "isis",
		"lldp", "lacp", "bfd",
		"dns", "wireguard", "ospf", "dhcp", "bgp", "quic",
	}
	for _, name := range want {
		if _, ok := specs[name]; !ok {
			t.Errorf("missing protocol %q in bundled vocab (loaded: %v)", name, specNames(specs))
		}
	}
	if len(specs) != len(want) {
		t.Errorf("bundled vocab has %d protocols, want %d (loaded: %v)", len(specs), len(want), specNames(specs))
	}
}

func TestLoadMplsDispatch(t *testing.T) {
	mpls := loadBundled(t)["mpls"]
	dc := indexByName(mpls.Consts)
	eth, ok := dc["KUNAI_MPLS_ETH_ETHERTYPE"]
	if !ok || eth.Type != DispatchField || eth.Parent != "eth" || eth.Value != 0x8847 {
		t.Errorf("KUNAI_MPLS_ETH_ETHERTYPE = %+v", eth)
	}
	stack, ok := dc["KUNAI_MPLS_MPLS_NO_CHECK"]
	if !ok || stack.Type != DispatchNoCheck || !stack.Bool {
		t.Errorf("KUNAI_MPLS_MPLS_NO_CHECK = %+v", stack)
	}
	if mpls.MaxDepth != 8 {
		t.Errorf("MPLS_MAX_DEPTH: spec.MaxDepth = %d, want 8", mpls.MaxDepth)
	}
}

// TestLoadBundledNoPhantomParserDispatch guards against re-introducing
// the `<SELF>_PARSER_MAX_DEPTH = N` drift that TCP and IPv4 used to
// carry. The loader's MAX_DEPTH path matches the exact name
// `<SELF>_MAX_DEPTH` only; a `_PARSER_` infix slips past that check
// and is silently classified as a `<SELF>_<PARENT>_<FIELD>` dispatch
// const with Parent="parser" — which dispatches to nothing because
// no real layer is named "parser", so the intended iteration cap is
// never applied. Loud-fail here so source/impl drift can't recur.
func TestLoadBundledNoPhantomParserDispatch(t *testing.T) {
	specs := loadBundled(t)
	for name, spec := range specs {
		for _, c := range spec.Consts {
			if c.Type == DispatchField && c.Parent == "parser" {
				t.Errorf("%s: const %q has phantom Parent=%q FieldName=%q Value=%d — declare `<SELF>_MAX_DEPTH = N` (no `_PARSER_` infix) instead",
					name, c.Name, c.Parent, c.FieldName, c.Value)
			}
		}
	}
}

func TestLoadGreDispatch(t *testing.T) {
	gre := loadBundled(t)["gre"]
	dc := indexByName(gre.Consts)
	v4, ok := dc["KUNAI_GRE_IPV4_PROTOCOL"]
	if !ok || v4.Parent != "ipv4" || v4.Value != 47 {
		t.Errorf("KUNAI_GRE_IPV4_PROTOCOL = %+v", v4)
	}
}

func TestLoadErspanAuxGating(t *testing.T) {
	ers := loadBundled(t)["erspan"]
	for name, want := range map[string]uint64{"v2": 0x10, "v3": 0x20} {
		g := ers.ParseStateMachine.AuxLayouts[name].Gating
		if g == nil || g.Mask != 0xf0 || g.Value != want {
			t.Errorf("%s gating = %+v; want mask 0xf0, value %#x", name, g, want)
		}
	}
	dispatch := indexByName(ers.Consts)["KUNAI_ERSPAN_GRE"]
	if dispatch.Type != DispatchField || dispatch.Parent != "gre" || len(dispatch.Clauses) != 2 {
		t.Fatalf("ERSPAN GRE dispatch = %+v; want 2 DNF clauses under gre", dispatch)
	}
	wantClauses := []DispatchClause{
		{Preds: []DispatchFieldPred{
			{FieldName: "flags", Op: DispatchPredMaskEq, Lo: 0x1000, Mask: 0x1000},
			{FieldName: "protocol_type", Op: DispatchPredRange, Lo: 0x88BE, Hi: 0x88BE},
		}},
		{Preds: []DispatchFieldPred{
			{FieldName: "flags", Op: DispatchPredMaskEq, Lo: 0x1000, Mask: 0x1000},
			{FieldName: "protocol_type", Op: DispatchPredRange, Lo: 0x22EB, Hi: 0x22EB},
		}},
	}
	for i, w := range wantClauses {
		if len(dispatch.Clauses[i].Preds) != len(w.Preds) {
			t.Fatalf("clause[%d] = %+v; want %+v", i, dispatch.Clauses[i], w)
		}
		for j := range w.Preds {
			if dispatch.Clauses[i].Preds[j] != w.Preds[j] {
				t.Errorf("clause[%d].Preds[%d] = %+v; want %+v", i, j, dispatch.Clauses[i].Preds[j], w.Preds[j])
			}
		}
	}
}

func TestLoadBundledLlcSnapStpIsis(t *testing.T) {
	specs := loadBundled(t)

	llc := specs["llc"]
	if llc.IsSelfValidating() {
		t.Error("llc must not be self-validating (default: accept)")
	}
	if llc.ParseStateMachine == nil {
		t.Fatal("llc must carry a ParseStateMachine for raw-802.3 (0xFF, 0xFF) rejection")
	}
	if d := indexByName(llc.Consts)["KUNAI_LLC_ETH"]; d.Type != DispatchField || len(d.Clauses) != 1 || len(d.Clauses[0].Preds) != 1 || d.Clauses[0].Preds[0] != (DispatchFieldPred{FieldName: "ethertype", Op: DispatchPredRange, Lo: 0, Hi: 0x05DC}) {
		t.Errorf("KUNAI_LLC_ETH = %+v", d)
	}

	snap := specs["snap"]
	if snap.IsSelfValidating() || snap.ParseStateMachine != nil {
		t.Errorf("snap should be trivial and non-self-validating, got selfVal=%v machine=%v", snap.IsSelfValidating(), snap.ParseStateMachine)
	}
	if d := indexByName(snap.Consts)["KUNAI_SNAP_LLC"]; d.Type != DispatchField || len(d.Clauses) != 1 || len(d.Clauses[0].Preds) != 3 {
		t.Errorf("KUNAI_SNAP_LLC = %+v; want 1 clause with 3 preds", d)
	}

	stp := specs["stp"]
	if stp.IsSelfValidating() {
		t.Error("stp must not be self-validating (default: accept)")
	}
	if d := indexByName(stp.Consts)["KUNAI_STP_LLC"]; d.Type != DispatchField || len(d.Clauses) != 1 || len(d.Clauses[0].Preds) != 3 {
		t.Errorf("KUNAI_STP_LLC = %+v; want 1 clause with 3 preds", d)
	}
	for name, want := range map[string]uint64{"cfg": 0x00, "rst": 0x02} {
		g := stp.ParseStateMachine.AuxLayouts[name].Gating
		if g == nil || g.ByteOff != 3 || g.Mask != 0xff || g.Op != GatingEq || g.Value != want {
			t.Errorf("stp.%s gating = %+v; want byte 3 mask 0xff == %#x", name, g, want)
		}
	}

	isis := specs["isis"]
	if !isis.IsSelfValidating() {
		t.Error("isis must be self-validating on nlpid == 0x83")
	}
	reqs := isis.Requires()
	if len(reqs) != 1 || reqs[0].Field != "nlpid" || len(reqs[0].Values) != 1 || reqs[0].Values[0] != 0x83 {
		t.Errorf("isis Requires() = %+v; want nlpid in [0x83]", reqs)
	}
	if d := indexByName(isis.Consts)["KUNAI_ISIS_LLC"]; d.Type != DispatchField || len(d.Clauses) != 1 || len(d.Clauses[0].Preds) != 3 {
		t.Errorf("KUNAI_ISIS_LLC = %+v; want 1 clause with 3 preds", d)
	}

	ipv4Snap := indexByName(specs["ipv4"].Consts)["KUNAI_IPV4_SNAP"]
	if ipv4Snap.Type != DispatchField || ipv4Snap.Parent != "snap" || len(ipv4Snap.Clauses) != 1 || len(ipv4Snap.Clauses[0].Preds) != 2 {
		t.Errorf("KUNAI_IPV4_SNAP = %+v; want 1 clause with 2 preds (oui + pid)", ipv4Snap)
	}
}

func TestLoadBundledLldpLacpBfdAndEdges(t *testing.T) {
	specs := loadBundled(t)

	// 5 new SRv6 & GRE inter-layer dispatch edges.
	for _, tc := range []struct {
		proto, constName, parent string
		wantVal                  uint64
	}{
		{"icmp6", "KUNAI_ICMP6_SRV6_NEXT_HEADER", "srv6", 58},
		{"esp", "KUNAI_ESP_SRV6_NEXT_HEADER", "srv6", 50},
		{"gre", "KUNAI_GRE_SRV6_NEXT_HEADER", "srv6", 47},
		{"eth", "KUNAI_ETH_GRE_PROTOCOL_TYPE", "gre", 0x6558},
		{"mpls", "KUNAI_MPLS_GRE_PROTOCOL_TYPE", "gre", 0x8847},
	} {
		d, ok := indexByName(specs[tc.proto].Consts)[tc.constName]
		if !ok || d.Type != DispatchField || d.Parent != tc.parent || d.Value != tc.wantVal {
			t.Errorf("%s.%s = %+v (ok=%v); want parent=%s val=%#x", tc.proto, tc.constName, d, ok, tc.parent, tc.wantVal)
		}
	}

	lldp := specs["lldp"]
	if lldp.IsSelfValidating() || lldp.ParseStateMachine != nil {
		t.Errorf("lldp should be trivial and non-self-validating, got selfVal=%v machine=%v", lldp.IsSelfValidating(), lldp.ParseStateMachine)
	}
	if d := indexByName(lldp.Consts)["KUNAI_LLDP_ETH_ETHERTYPE"]; d.Type != DispatchField || d.Value != 0x88CC {
		t.Errorf("KUNAI_LLDP_ETH_ETHERTYPE = %+v", d)
	}
	if d := indexByName(lldp.Consts)["KUNAI_LLDP_SNAP"]; d.Type != DispatchField || d.Parent != "snap" || len(d.Clauses) != 1 || len(d.Clauses[0].Preds) != 2 {
		t.Errorf("KUNAI_LLDP_SNAP = %+v", d)
	}

	lacp := specs["lacp"]
	if !lacp.IsSelfValidating() {
		t.Error("lacp must be self-validating on subtype == 0x01")
	}
	reqs := lacp.Requires()
	if len(reqs) != 1 || reqs[0].Field != "subtype" || len(reqs[0].Values) != 1 || reqs[0].Values[0] != 0x01 {
		t.Errorf("lacp Requires() = %+v; want subtype in [0x01]", reqs)
	}
	if d := indexByName(lacp.Consts)["KUNAI_LACP_ETH_ETHERTYPE"]; d.Type != DispatchField || d.Value != 0x8809 {
		t.Errorf("KUNAI_LACP_ETH_ETHERTYPE = %+v", d)
	}

	bfd := specs["bfd"]
	if bfd.IsSelfValidating() || bfd.ParseStateMachine != nil {
		t.Errorf("bfd should be trivial and non-self-validating, got selfVal=%v machine=%v", bfd.IsSelfValidating(), bfd.ParseStateMachine)
	}
	if d := indexByName(bfd.Consts)["KUNAI_BFD_UDP"]; d.Type != DispatchField || d.Parent != "udp" || len(d.Clauses) != 2 {
		t.Errorf("KUNAI_BFD_UDP = %+v; want 2 DNF clauses (3784 || 4784)", d)
	}
}

func TestLoadBundledIcmpAuxAndEspNatT(t *testing.T) {
	specs := loadBundled(t)

	icmp := specs["icmp"]
	if icmp.IsSelfValidating() {
		t.Error("icmp must remain non-self-validating (unknown types accept at 4B)")
	}
	for _, aux := range []string{"echo_req", "echo_rep", "unreach", "redirect", "param"} {
		if _, ok := icmp.ParseStateMachine.AuxLayouts[aux]; !ok {
			t.Errorf("icmp missing aux layout %q", aux)
		}
	}

	icmp6 := specs["icmp6"]
	if icmp6.IsSelfValidating() {
		t.Error("icmp6 must remain non-self-validating (unknown types accept at 4B)")
	}
	for _, aux := range []string{"echo_req", "echo_rep", "ptb", "param", "ns", "na", "ra"} {
		if _, ok := icmp6.ParseStateMachine.AuxLayouts[aux]; !ok {
			t.Errorf("icmp6 missing aux layout %q", aux)
		}
	}

	esp := specs["esp"]
	d, ok := indexByName(esp.Consts)["KUNAI_ESP_UDP"]
	if !ok || d.Type != DispatchField || d.Parent != "udp" || len(d.Clauses) != 2 {
		t.Errorf("KUNAI_ESP_UDP = %+v (ok=%v); want 2 DNF clauses (dport==4500 || sport==4500)", d, ok)
	}
}

// TestLoadBundledQuic pins where a filter finds quic's aux headers: long at
// a constant offset behind one compare on the form bit, scid where the
// walk extracts it, since a connection ID of any length lies in between.
func TestLoadBundledQuic(t *testing.T) {
	quic := loadBundled(t)["quic"]
	if quic.IsSelfValidating() {
		t.Error("quic must not be self-validating: it accepts every first byte")
	}
	if d := indexByName(quic.Consts)["KUNAI_QUIC_UDP"]; d.Type != DispatchField || d.Parent != "udp" || len(d.Clauses) != 2 {
		t.Errorf("KUNAI_QUIC_UDP = %+v; want 2 DNF clauses (dport==443 || sport==443)", d)
	}
	auxes := quic.ParseStateMachine.AuxLayouts
	if long := auxes["long"]; long.Recorded || long.OffsetInLayer != 1 || long.Gating == nil || long.Gating.Mask != 0x80 {
		t.Errorf("long = %+v; want offset 1, gated on the form bit", long)
	}
	if scid := auxes["scid"]; !scid.Recorded || scid.OffsetInLayer != UnknownDist {
		t.Errorf("scid = %+v; want a recorded position", scid)
	}
}

func TestLoadBundledOpsProtocolsPack(t *testing.T) {
	specs := loadBundled(t)

	dns := specs["dns"]
	if dns.IsSelfValidating() || dns.ParseStateMachine != nil {
		t.Errorf("dns should be trivial and non-self-validating, got selfVal=%v machine=%v", dns.IsSelfValidating(), dns.ParseStateMachine)
	}
	if d := indexByName(dns.Consts)["KUNAI_DNS_UDP"]; d.Type != DispatchField || d.Parent != "udp" || len(d.Clauses) != 2 {
		t.Errorf("KUNAI_DNS_UDP = %+v; want 2 DNF clauses (dport==53 || sport==53)", d)
	}

	wg := specs["wireguard"]
	if !wg.IsSelfValidating() {
		t.Error("wireguard must be self-validating on type in 1..4")
	}
	if d := indexByName(wg.Consts)["KUNAI_WIREGUARD_UDP"]; d.Type != DispatchField || d.Parent != "udp" || len(d.Clauses) != 2 {
		t.Errorf("KUNAI_WIREGUARD_UDP = %+v; want 2 DNF clauses (dport==51820 || sport==51820)", d)
	}
	for _, aux := range []string{"init", "resp", "cookie", "data"} {
		if _, ok := wg.ParseStateMachine.AuxLayouts[aux]; !ok {
			t.Errorf("wireguard missing aux layout %q", aux)
		}
	}

	ospf := specs["ospf"]
	if !ospf.IsSelfValidating() {
		t.Error("ospf must be self-validating on version in {2, 3}")
	}
	for _, parent := range []string{"ipv4", "ipv6", "ah", "srv6"} {
		found := false
		for _, c := range ospf.Consts {
			if c.Parent == parent && c.Value == 89 {
				found = true
			}
		}
		if !found {
			t.Errorf("ospf missing protocol 89 dispatch under %s", parent)
		}
	}

	dhcp := specs["dhcp"]
	if dhcp.IsSelfValidating() || dhcp.ParseStateMachine != nil {
		t.Errorf("dhcp should be trivial and non-self-validating, got selfVal=%v machine=%v", dhcp.IsSelfValidating(), dhcp.ParseStateMachine)
	}
	if d := indexByName(dhcp.Consts)["KUNAI_DHCP_UDP"]; d.Type != DispatchField || d.Parent != "udp" || len(d.Clauses) != 2 {
		t.Errorf("KUNAI_DHCP_UDP = %+v; want 2 DNF clauses (dport==67 || dport==68)", d)
	}

	bgp := specs["bgp"]
	if !bgp.IsSelfValidating() {
		t.Error("bgp must be self-validating on type in 1..5")
	}
	if d := indexByName(bgp.Consts)["KUNAI_BGP_TCP"]; d.Type != DispatchField || d.Parent != "tcp" || len(d.Clauses) != 2 {
		t.Errorf("KUNAI_BGP_TCP = %+v; want 2 DNF clauses (dport==179 || sport==179)", d)
	}
	for _, aux := range []string{"open", "notif"} {
		if _, ok := bgp.ParseStateMachine.AuxLayouts[aux]; !ok {
			t.Errorf("bgp missing aux layout %q", aux)
		}
	}
}

func TestLoadVxlanGenevePorts(t *testing.T) {
	vxlan := loadBundled(t)["vxlan"]
	if dc, ok := indexByName(vxlan.Consts)["KUNAI_VXLAN_UDP_DPORT"]; !ok || dc.Value != 4789 {
		t.Errorf("KUNAI_VXLAN_UDP_DPORT = %+v", dc)
	}
	geneve := loadBundled(t)["geneve"]
	if dc, ok := indexByName(geneve.Consts)["KUNAI_GENEVE_UDP_DPORT"]; !ok || dc.Value != 6081 {
		t.Errorf("KUNAI_GENEVE_UDP_DPORT = %+v", dc)
	}
}

func TestLoadVlanDispatchConstants(t *testing.T) {
	vlan := loadBundled(t)["vlan"]
	dc, ok := indexByName(vlan.Consts)["KUNAI_VLAN_ETH_ETHERTYPE"]
	if !ok {
		t.Fatal("KUNAI_VLAN_ETH_ETHERTYPE not found")
	}
	if dc.Type != DispatchField || dc.Parent != "eth" || dc.Value != 0x8100 {
		t.Errorf("KUNAI_VLAN_ETH_ETHERTYPE = %+v", dc)
	}
}

func TestLoadCwIsNoCheck(t *testing.T) {
	cw := loadBundled(t)["cw"]
	dc, ok := indexByName(cw.Consts)["KUNAI_CW_MPLS_NO_CHECK"]
	if !ok {
		t.Fatal("KUNAI_CW_MPLS_NO_CHECK not found")
	}
	if dc.Type != DispatchNoCheck || dc.Parent != "mpls" || !dc.Bool {
		t.Errorf("KUNAI_CW_MPLS_NO_CHECK = %+v", dc)
	}
}

func TestLoadGtpChainSelfReference(t *testing.T) {
	specs := loadBundled(t)
	gtp, ok := specs["gtp"]
	if !ok {
		t.Fatal("gtp not loaded")
	}
	if len(gtp.File.Parsers) == 0 {
		t.Fatal("gtp parser missing")
	}
	var extState *p4lite.State
	for _, s := range gtp.File.Parsers[0].States {
		if s.Name == "parse_ext" {
			extState = s
			break
		}
	}
	if extState == nil {
		t.Fatal("parse_ext state missing")
	}
	if extState.Transition.Select == nil {
		t.Fatal("parse_ext should transition via select")
	}
	var foundSelf bool
	for _, c := range extState.Transition.Select.Cases {
		if c.Target == "parse_ext" {
			foundSelf = true
		}
	}
	if !foundSelf {
		t.Error("parse_ext does not self-reference (chain not representable)")
	}
}

func TestLoadGtpMultipleHeaders(t *testing.T) {
	gtp := loadBundled(t)["gtp"]
	if gtp.HeaderName != "gtp_h" {
		t.Errorf("primary header = %q", gtp.HeaderName)
	}
	wantHeaders := []string{"gtp_h", "gtp_opt_h", "gtp_ext_h"}
	got := make([]string, 0, len(gtp.File.Headers))
	for _, h := range gtp.File.Headers {
		got = append(got, h.Name)
	}
	if len(got) != len(wantHeaders) {
		t.Fatalf("got %d headers, want %d: %v", len(got), len(wantHeaders), got)
	}
	for i, want := range wantHeaders {
		if got[i] != want {
			t.Errorf("header[%d] = %q, want %q", i, got[i], want)
		}
	}
}

func TestLoadSrv6Header(t *testing.T) {
	srv6 := loadBundled(t)["srv6"]
	if srv6.HeaderName != "srv6_h" {
		t.Errorf("primary header = %q", srv6.HeaderName)
	}
	wantHeaders := []string{"srv6_h", "srv6_seg_h"}
	got := make([]string, 0, len(srv6.File.Headers))
	for _, h := range srv6.File.Headers {
		got = append(got, h.Name)
	}
	if len(got) != len(wantHeaders) {
		t.Fatalf("got %d headers, want %d: %v", len(got), len(wantHeaders), got)
	}
	for i, want := range wantHeaders {
		if got[i] != want {
			t.Errorf("header[%d] = %q, want %q", i, got[i], want)
		}
	}
	// segments aux is declared as a stack so resolver can route
	// `srv6.segments[N].addr` to it. The parser block pushes one entry
	// per walk iteration via `pkt.extract(segments.next)`; the stack
	// base is the push state's layer-entry offset (= 8).
	if srv6.ParseStateMachine == nil {
		t.Fatal("expected non-trivial ParseStateMachine after segments declaration")
	}
	stack, ok := srv6.ParseStateMachine.StackRefs["segments"]
	if !ok {
		t.Fatalf("StackRefs[segments] missing; got %+v", srv6.ParseStateMachine.StackRefs)
	}
	if stack.Capacity != 8 || stack.ElemSize != 16 || stack.HeaderName != "srv6_seg_h" {
		t.Errorf("segments stack = %+v", stack)
	}
}

func TestLoadIpv4DispatchClassification(t *testing.T) {
	ipv4 := loadBundled(t)["ipv4"]
	eth := ipv4.SelectDispatchConst("eth")
	if eth == nil || eth.Type != DispatchField {
		t.Errorf("SelectDispatchConst(\"eth\") = %+v, want Field dispatch", eth)
	}
	for _, parent := range []string{"gtp", "mpls", "udp"} {
		if got := ipv4.SelectDispatchConst(parent); got == nil || got.Type != DispatchNoCheck {
			t.Errorf("SelectDispatchConst(%q) = %+v, want NO_CHECK", parent, got)
		}
		if got := ipv4.SelectDispatch(parent); got == nil || got.Type != DispatchSelfValidating {
			t.Errorf("SelectDispatch(%q) = %+v, want self-validation", parent, got)
		}
	}
	if !ipv4.IsSelfValidating() {
		t.Error("ipv4 must be self-validating")
	}
}

func TestLoadGtpUdpDport(t *testing.T) {
	gtp := loadBundled(t)["gtp"]
	dc, ok := indexByName(gtp.Consts)["KUNAI_GTP_UDP_DPORT"]
	if !ok {
		t.Fatal("KUNAI_GTP_UDP_DPORT not found")
	}
	if dc.Type != DispatchField || dc.Parent != "udp" || dc.FieldName != "dport" || dc.Value != 2152 {
		t.Errorf("const = %+v", dc)
	}
}

func TestLoadTcpDispatchClassification(t *testing.T) {
	specs := loadBundled(t)
	tcp, ok := specs["tcp"]
	if !ok {
		t.Fatal("tcp not loaded")
	}
	byName := indexByName(tcp.Consts)
	cases := []struct {
		constName string
		wantType  DispatchType
		parent    string
		field     string
		value     uint64
	}{
		{"KUNAI_TCP_IPV4_PROTOCOL", DispatchField, "ipv4", "protocol", 6},
		{"KUNAI_TCP_IPV6_NEXT_HEADER", DispatchField, "ipv6", "next_header", 6},
	}
	for _, tc := range cases {
		dc, ok := byName[tc.constName]
		if !ok {
			t.Errorf("const %q not found", tc.constName)
			continue
		}
		if dc.Type != tc.wantType {
			t.Errorf("%s: type %v, want %v", tc.constName, dc.Type, tc.wantType)
		}
		if dc.Parent != tc.parent {
			t.Errorf("%s: parent %q, want %q", tc.constName, dc.Parent, tc.parent)
		}
		if dc.FieldName != tc.field {
			t.Errorf("%s: field %q, want %q", tc.constName, dc.FieldName, tc.field)
		}
		if dc.Value != tc.value {
			t.Errorf("%s: value %d, want %d", tc.constName, dc.Value, tc.value)
		}
	}
}

func TestLoadEthMplsNoCheck(t *testing.T) {
	specs := loadBundled(t)
	eth := specs["eth"]
	if eth == nil {
		t.Fatal("eth not loaded")
	}
	dc, ok := indexByName(eth.Consts)["KUNAI_ETH_MPLS_NO_CHECK"]
	if !ok {
		t.Fatal("KUNAI_ETH_MPLS_NO_CHECK not found")
	}
	if dc.Type != DispatchNoCheck || dc.Parent != "mpls" || !dc.Bool {
		t.Errorf("no-check const = %+v", dc)
	}
}

// TestComputeAuxLayoutsTcpKindBytes pins the TLV-walk siblings TCP
// declares — each one's aux header should land in AuxLayouts with
// IsDynamicEligible = true and the kind byte recovered from the
// parser block's `transition select` case label (= MSS_KIND = 2,
// WS_KIND = 3, SACK_PERM_KIND = 4, SACK_KIND = 5, TS_KIND = 8).
func TestComputeAuxLayoutsTcpKindBytes(t *testing.T) {
	specs := loadBundled(t)
	tcp := specs["tcp"]
	if tcp == nil || tcp.ParseStateMachine == nil {
		t.Fatal("tcp.ParseStateMachine missing")
	}
	want := map[string][]uint64{"mss": {2}, "ws": {3}, "sack_perm": {4}, "sack": {5}, "ts": {8}}
	got := map[string][]uint64{}
	for outName, layout := range tcp.ParseStateMachine.AuxLayouts {
		if !layout.IsDynamicEligible {
			t.Errorf("aux %q has IsDynamicEligible = false; TLV-walk siblings should always be eligible", outName)
		}
		got[outName] = layout.Kinds
	}
	if len(got) != len(want) {
		t.Fatalf("got %d eligible auxes, want %d (got: %v)", len(got), len(want), got)
	}
	for name, kind := range want {
		gotKind, ok := got[name]
		if !ok {
			t.Errorf("missing aux %q", name)
			continue
		}
		if !slices.Equal(gotKind, kind) {
			t.Errorf("aux %q Kinds = %d, want %d", name, gotKind, kind)
		}
	}
}

func TestLoadIpv4FieldLayout(t *testing.T) {
	specs := loadBundled(t)
	ipv4 := specs["ipv4"]
	if ipv4 == nil {
		t.Fatal("ipv4 not loaded")
	}
	if ipv4.HeaderName != "ipv4_h" {
		t.Errorf("HeaderName = %q", ipv4.HeaderName)
	}
	// Sum of bits must equal 160 (20 bytes) for the standard IPv4 base header.
	var total int
	for _, f := range ipv4.Fields {
		total += f.Bits
	}
	if total != 160 {
		t.Errorf("ipv4 total bits = %d, want 160", total)
	}
	if ipv4.Fields[0].Name != "version" || ipv4.Fields[0].Bits != 4 {
		t.Errorf("first field = %+v, want {version, 4}", ipv4.Fields[0])
	}
}

func TestLoadRejectsMismatchedSelfPrefix(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8> x; }
const bit<8> BAR_ETH_PROTOCOL = 1;
parser F(packet_in pkt, out foo_h h) { state start { pkt.extract(h); transition accept; } }
`)},
	}
	if _, err := Load(fsys, "vocab"); err == nil {
		t.Fatal("expected error for mismatched self-prefix")
	}
}

func TestLoadRejectsConstOutsideNamingConvention(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8> x; }
const bit<8> FOO_ONLY = 1;
parser F(packet_in pkt, out foo_h h) { state start { pkt.extract(h); transition accept; } }
`)},
	}
	if _, err := Load(fsys, "vocab"); err == nil {
		t.Fatal("expected error for const not matching any pattern")
	}
}

// TestLoadMatchValueConstNotDispatch verifies a bare (non-KUNAI_)
// value-only const with a phantom parent (here OPT, not a protocol)
// loads cleanly and is NOT promoted into spec.Consts (the dispatch-const
// list). If it leaked in as a DispatchField, it would inject a phantom
// Parent="opt" edge into SelectDispatchConst and the help dispatch
// graph. The OPT_<KIND> name also exercises the loader's OPT_ narrowing:
// only OPT_FLAGS_BYTE_OFFSET / OPT_TRIGGER_ / OPT_LEN_ are structural;
// OPT_SPECIAL falls through to the value-only path.
func TestLoadMatchValueConstNotDispatch(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8> kind; }
const bit<8> FOO_OPT_SPECIAL = 7;
parser F(packet_in pkt, out foo_h h) {
    state start {
        pkt.extract(h);
        transition select(h.kind) {
            FOO_OPT_SPECIAL: accept;
            default:         reject;
        }
    }
}
`)},
	}
	specs, err := Load(fsys, "vocab")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	foo := specs["foo"]
	for _, c := range foo.Consts {
		if c.Name == "FOO_OPT_SPECIAL" {
			t.Errorf("value-only const leaked into spec.Consts as dispatch const: %+v", c)
		}
		if c.Parent == "opt" {
			t.Errorf("value-only const misclassified with phantom Parent=opt: %+v", c)
		}
	}
	// The match value must have folded into the select arm.
	m := foo.File.Parsers[0].States[0].Transition.Select.Cases[0].Values[0]
	if m.Value != 7 {
		t.Errorf("select arm value = %d, want 7 (folded from FOO_OPT_SPECIAL)", m.Value)
	}
}

// TestLoadRejectsKunaiOnValueOnly pins that the KUNAI_ marker is
// reserved for inter-layer dispatch edges: a KUNAI_-prefixed const whose
// parent token is a phantom (here OPT, not a protocol) is rejected with
// a diagnostic pointing the author at the bare name.
func TestLoadRejectsKunaiOnValueOnly(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8> kind; }
const bit<8> KUNAI_FOO_OPT_SPECIAL = 7;
parser F(packet_in pkt, out foo_h h) { state start { pkt.extract(h); transition accept; } }
`)},
	}
	_, err := Load(fsys, "vocab")
	if err == nil {
		t.Fatal("expected error for KUNAI_ on a value-only (phantom-parent) const")
	}
	if !strings.Contains(err.Error(), "drop the KUNAI_ prefix") {
		t.Errorf("error should advise dropping the KUNAI_ prefix: %v", err)
	}
}

// TestLoadRejectsMatchConstAsBool pins that a KUNAI_ field-dispatch
// const demands an integer; a bool slips into is_zero() arms as
// true/false literals, never as a named const.
func TestLoadRejectsMatchConstAsBool(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8> kind; }
header bar_h { bit<8> x; }
const bool KUNAI_FOO_BAR_FLAG = true;
parser F(packet_in pkt, out foo_h h) { state start { pkt.extract(h); transition accept; } }
`)},
		"vocab/bar.p4": &fstest.MapFile{Data: []byte(`
header bar_h { bit<8> x; }
parser B(packet_in pkt, out bar_h h) { state start { pkt.extract(h); transition accept; } }
`)},
	}
	_, err := Load(fsys, "vocab")
	if err == nil {
		t.Fatal("expected error for bool KUNAI_ field-dispatch const")
	}
	if !strings.Contains(err.Error(), "must be bit<N>") {
		t.Errorf("error should mention bit<N>: %v", err)
	}
}

func TestLoadRejectsNoCheckFalse(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8> x; }
header bar_h { bit<8> x; }
const bool KUNAI_FOO_BAR_NO_CHECK = false;
parser F(packet_in pkt, out foo_h h) { state start { pkt.extract(h); transition accept; } }
`)},
		"vocab/bar.p4": &fstest.MapFile{Data: []byte(`
header bar_h { bit<8> x; }
parser B(packet_in pkt, out bar_h h) { state start { pkt.extract(h); transition accept; } }
`)},
	}
	_, err := Load(fsys, "vocab")
	if err == nil {
		t.Fatal("expected error for NO_CHECK=false")
	}
	if !strings.Contains(err.Error(), "true") {
		t.Errorf("error should mention 'true': %v", err)
	}
}

// TestLoadRejectsBareNoCheck pins the enforcement: a NO_CHECK const
// without the KUNAI_ marker is an inter-layer dispatch edge missing its
// prefix, and the loader points the author at KUNAI_.
func TestLoadRejectsBareNoCheck(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8> x; }
const bool FOO_BAR_NO_CHECK = true;
parser F(packet_in pkt, out foo_h h) { state start { pkt.extract(h); transition accept; } }
`)},
	}
	_, err := Load(fsys, "vocab")
	if err == nil {
		t.Fatal("expected error for bare (non-KUNAI_) NO_CHECK")
	}
	if !strings.Contains(err.Error(), "KUNAI_") {
		t.Errorf("error should point at the KUNAI_ prefix: %v", err)
	}
}

// TestLoadRejectsBareFieldDispatch pins the enforcement: a bare
// <SELF>_<PARENT>_<FIELD> with a real parent is an inter-layer dispatch
// edge that must carry the KUNAI_ marker.
func TestLoadRejectsBareFieldDispatch(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8> x; }
header bar_h { bit<8> x; }
const bit<16> FOO_BAR_ETHERTYPE = 0x0800;
parser F(packet_in pkt, out foo_h h) { state start { pkt.extract(h); transition accept; } }
`)},
		"vocab/bar.p4": &fstest.MapFile{Data: []byte(`
header bar_h { bit<8> x; }
parser B(packet_in pkt, out bar_h h) { state start { pkt.extract(h); transition accept; } }
`)},
	}
	_, err := Load(fsys, "vocab")
	if err == nil {
		t.Fatal("expected error for bare (non-KUNAI_) field dispatch")
	}
	if !strings.Contains(err.Error(), "KUNAI_") {
		t.Errorf("error should point at the KUNAI_ prefix: %v", err)
	}
}

func TestLoadRejectsFieldConstAsBool(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8> x; }
const bool FOO_BAR_FIELD = true;
parser F(packet_in pkt, out foo_h h) { state start { pkt.extract(h); transition accept; } }
`)},
	}
	if _, err := Load(fsys, "vocab"); err == nil {
		t.Fatal("expected error for bool used in field dispatch")
	}
}

func TestLoadAcceptsAuxiliaryHeaders(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8> x; }
header foo_opt_h { bit<8> y; }
parser F(packet_in pkt, out foo_h h, out foo_opt_h opt) {
  state start { pkt.extract(h); transition accept; }
}
`)},
	}
	specs, err := Load(fsys, "vocab")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if specs["foo"].HeaderName != "foo_h" {
		t.Errorf("primary header = %q, want foo_h", specs["foo"].HeaderName)
	}
	if len(specs["foo"].File.Headers) != 2 {
		t.Errorf("expected 2 headers in AST, got %d", len(specs["foo"].File.Headers))
	}
}

func TestLoadRejectsMissingPrimaryHeader(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header wrong_h { bit<8> x; }
parser F(packet_in pkt, out wrong_h h) { state start { pkt.extract(h); transition accept; } }
`)},
	}
	_, err := Load(fsys, "vocab")
	if err == nil {
		t.Fatal("expected error for missing primary header foo_h")
	}
	if !strings.Contains(err.Error(), "foo_h") {
		t.Errorf("error should mention foo_h: %v", err)
	}
}

func TestLoadMaxDepthParses(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8> x; }
const bit<8> FOO_MAX_DEPTH = 12;
parser F(packet_in pkt, out foo_h h) { state start { pkt.extract(h); transition accept; } }
`)},
	}
	specs, err := Load(fsys, "vocab")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := specs["foo"].MaxDepth; got != 12 {
		t.Errorf("MaxDepth = %d, want 12", got)
	}
	// MAX_DEPTH must not leak into the dispatch const list.
	for _, c := range specs["foo"].Consts {
		if strings.Contains(c.Name, "MAX_DEPTH") {
			t.Errorf("MAX_DEPTH leaked into Consts: %+v", c)
		}
	}
}

func TestLoadRejectsMaxDepthOutOfRange(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"zero", `const bit<8> FOO_MAX_DEPTH = 0;`, ">= 1"},
		{"overflow", `const bit<8> FOO_MAX_DEPTH = 200;`, "exceeds cap"},
		{"bool", `const bool FOO_MAX_DEPTH = true;`, "must be bit<N>"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fsys := fstest.MapFS{
				"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8> x; }
` + tc.body + `
parser F(packet_in pkt, out foo_h h) { state start { pkt.extract(h); transition accept; } }
`)},
			}
			_, err := Load(fsys, "vocab")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v; want containing %q", err, tc.want)
			}
		})
	}
}

func TestLoadChainEndParses(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/mpls.p4": &fstest.MapFile{Data: []byte(`
header mpls_h { bit<20> label; bit<3> tc; bit<1> s; bit<8> ttl; }
const bit<1> MPLS_CHAIN_END_S = 1;
parser F(packet_in pkt, out mpls_h h) { state start { pkt.extract(h); transition accept; } }
`)},
	}
	specs, err := Load(fsys, "vocab")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	ce := specs["mpls"].ChainEnd
	if ce == nil {
		t.Fatal("CHAIN_END const not parsed into ProtocolSpec.ChainEnd")
	}
	if ce.FieldName != "s" || ce.Value != 1 || ce.Bits != 1 {
		t.Errorf("ChainEnd = %+v; want field=s value=1 bits=1", ce)
	}
}

func TestLoadRejectsChainEndUnknownField(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8> x; }
const bit<8> FOO_CHAIN_END_BOGUS = 1;
parser F(packet_in pkt, out foo_h h) { state start { pkt.extract(h); transition accept; } }
`)},
	}
	_, err := Load(fsys, "vocab")
	if err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("err = %v; want 'unknown field' diagnostic", err)
	}
}

func TestLoadRejectsDuplicateChainEnd(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8> a; bit<8> b; }
const bit<8> FOO_CHAIN_END_A = 1;
const bit<8> FOO_CHAIN_END_B = 2;
parser F(packet_in pkt, out foo_h h) { state start { pkt.extract(h); transition accept; } }
`)},
	}
	_, err := Load(fsys, "vocab")
	if err == nil || !strings.Contains(err.Error(), "duplicate CHAIN_END") {
		t.Fatalf("err = %v; want duplicate CHAIN_END diagnostic", err)
	}
}

func TestLoadRejectsBoolChainEnd(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<1> x; }
const bool FOO_CHAIN_END_X = true;
parser F(packet_in pkt, out foo_h h) { state start { pkt.extract(h); transition accept; } }
`)},
	}
	_, err := Load(fsys, "vocab")
	if err == nil || !strings.Contains(err.Error(), "must be bit<N>") {
		t.Fatalf("err = %v; want bit<N> diagnostic", err)
	}
}

func TestLoadMplsBundledChainEnd(t *testing.T) {
	mpls := loadBundled(t)["mpls"]
	if mpls.ChainEnd == nil {
		t.Fatal("bundled MPLS_CHAIN_END_S should populate ProtocolSpec.ChainEnd")
	}
	if mpls.ChainEnd.FieldName != "s" || mpls.ChainEnd.Value != 1 || mpls.ChainEnd.Bits != 1 {
		t.Errorf("MPLS ChainEnd = %+v", mpls.ChainEnd)
	}
}

func TestLoadRejectsDuplicateMaxDepth(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8> x; }
const bit<8> FOO_MAX_DEPTH = 4;
const bit<8> FOO_MAX_DEPTH = 8;
parser F(packet_in pkt, out foo_h h) { state start { pkt.extract(h); transition accept; } }
`)},
	}
	_, err := Load(fsys, "vocab")
	// Same const name twice — the generic dup-by-name check in
	// classifyConsts catches it before the MAX_DEPTH-specific path.
	if err == nil || !strings.Contains(err.Error(), "duplicate const") {
		t.Fatalf("err = %v; want duplicate-const error", err)
	}
}

func TestLoadRejectsDuplicateProtocolName(t *testing.T) {
	// fstest.MapFS is case-sensitive but our filenames are normalized to
	// lowercase. Simulate by creating two paths that normalize identically
	// after case-folding.
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8> x; }
parser F(packet_in pkt, out foo_h h) { state start { pkt.extract(h); transition accept; } }
`)},
		"vocab/FOO.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8> x; }
parser F(packet_in pkt, out foo_h h) { state start { pkt.extract(h); transition accept; } }
`)},
	}
	if _, err := Load(fsys, "vocab"); err == nil {
		t.Fatal("expected duplicate-name error")
	}
}

// --- ParseStateMachine ---

func TestParseStateMachineTrivialIsNil(t *testing.T) {
	// Protocols whose .p4 declares only `state start { extract(primary); transition accept; }`
	// must yield ProtocolSpec.ParseStateMachine == nil so codegen routes
	// them through the legacy fixed-size path. ipv4 / ipv6 self-validate
	// their version field and therefore carry a non-trivial parser
	// machine — they are exercised by TestIsSelfValidating instead.
	specs := loadBundled(t)
	// tcp's parser block has skip/option-walk states, and icmp/icmp6 dispatch
	// type-gated aux headers, so all three are non-trivial.
	trivial := []string{"eth", "udp", "qinq", "pim", "vrrp", "pppoed", "pppoes", "snap"}
	for _, name := range trivial {
		sp, ok := specs[name]
		if !ok {
			t.Errorf("missing protocol %q in bundled vocab", name)
			continue
		}
		if sp.ParseStateMachine != nil {
			t.Errorf("protocol %q: expected ParseStateMachine == nil (trivial extract+accept), got %d states", name, len(sp.ParseStateMachine.States))
		}
	}
}

func TestParseStateMachineGtp(t *testing.T) {
	specs := loadBundled(t)
	gtp := specs["gtp"]
	if gtp == nil {
		t.Fatal("missing gtp spec")
	}
	if gtp.ParseStateMachine == nil {
		t.Fatal("expected gtp to have a non-trivial ParseStateMachine (it has optional + ext-chain states)")
	}
	machine := gtp.ParseStateMachine

	if got, want := len(machine.States), 3; got != want {
		t.Fatalf("state count = %d, want %d", got, want)
	}
	if machine.States[0].Name != "start" {
		t.Errorf("state[0] = %q, want start", machine.States[0].Name)
	}
	idx := machine.StateIdx
	if idx["start"] != 0 || idx["parse_opt"] < 1 || idx["parse_ext"] < 1 {
		t.Errorf("state index map missing expected entries: %+v", idx)
	}

	// start must be a tuple-select on (e,s,pn).
	start := machine.States[0]
	if start.Trans.Kind != TransSelect {
		t.Fatalf("start.Trans.Kind = %v, want TransSelect", start.Trans.Kind)
	}
	if got, want := len(start.Trans.Select.Keys), 3; got != want {
		t.Errorf("start select key count = %d, want %d (e,s,pn)", got, want)
	}
	for i, want := range []string{"e", "s", "pn"} {
		key := start.Trans.Select.Keys[i]
		if key.Kind != SelectKeyField {
			t.Errorf("start select key[%d] kind = %d, want SelectKeyField", i, key.Kind)
			continue
		}
		if key.Field.FieldName != want {
			t.Errorf("start select key[%d] = %q, want %q", i, key.Field.FieldName, want)
		}
	}

	// parse_ext must self-loop on next_ext != 0.
	pext := machine.States[idx["parse_ext"]]
	if pext.Trans.Kind != TransSelect {
		t.Fatalf("parse_ext.Trans.Kind = %v, want TransSelect", pext.Trans.Kind)
	}
	selfLoopFound := false
	for _, c := range pext.Trans.Select.Cases {
		if c.Target == idx["parse_ext"] {
			selfLoopFound = true
		}
	}
	// `default: parse_ext` may live in Default rather than a Case.
	if !selfLoopFound && pext.Trans.Select.Default != idx["parse_ext"] {
		t.Errorf("parse_ext has no self-loop edge; cases=%+v default=%d", pext.Trans.Select.Cases, pext.Trans.Select.Default)
	}

	// parse_ext extracts a stack push.
	if len(pext.Extracts) != 1 || !pext.Extracts[0].IsStackPush {
		t.Errorf("parse_ext extract = %+v, want one stack push", pext.Extracts)
	}

	// OffsetAtEntry: start arrives with R4 == layer entry (=0); parse_opt
	// runs after gtp_h (8 B); parse_ext runs after gtp_h + gtp_opt_h (12 B)
	// on the first iteration. Subsequent iterations of the parse_ext
	// self-loop have a dynamic per-iteration offset that the static model
	// does not capture: the first arrival counts.
	if got := machine.States[idx["start"]].OffsetAtEntry; got != 0 {
		t.Errorf("start.OffsetAtEntry = %d, want 0", got)
	}
	if got := machine.States[idx["parse_opt"]].OffsetAtEntry; got != 8 {
		t.Errorf("parse_opt.OffsetAtEntry = %d, want 8", got)
	}
	if got := pext.OffsetAtEntry; got != 12 {
		t.Errorf("parse_ext.OffsetAtEntry = %d, want 12", got)
	}

	// AuxLayouts: opt sits at offset 8, gated by E|S|PN bits (0x07
	// mask on byte 0 of gtp_h, NotEqual zero). exts is a stack so it
	// must be absent from AuxLayouts (PR-B handles header stacks).
	auxOpt, ok := machine.AuxLayouts["opt"]
	if !ok {
		t.Fatalf("AuxLayouts[opt] missing; got keys %v", auxLayoutNames(machine.AuxLayouts))
	}
	if auxOpt.HeaderName != "gtp_opt_h" {
		t.Errorf("aux opt: HeaderName = %q, want gtp_opt_h", auxOpt.HeaderName)
	}
	if auxOpt.OffsetInLayer != 8 {
		t.Errorf("aux opt: OffsetInLayer = %d, want 8", auxOpt.OffsetInLayer)
	}
	if auxOpt.HeaderSize != 4 {
		t.Errorf("aux opt: HeaderSize = %d, want 4", auxOpt.HeaderSize)
	}
	if auxOpt.Gating == nil {
		t.Fatal("aux opt: Gating is nil; want (byte 0 & 0x07) != 0")
	}
	if auxOpt.Gating.ByteOff != 0 || auxOpt.Gating.Mask != 0x07 || auxOpt.Gating.Op != GatingNe || auxOpt.Gating.Value != 0 {
		t.Errorf("aux opt Gating = %+v, want {ByteOff:0 Mask:0x07 Op:Ne Value:0}", auxOpt.Gating)
	}
	if _, ok := machine.AuxLayouts["exts"]; ok {
		t.Errorf("AuxLayouts[exts] should be absent (stack handled by StackRefs); got %+v", machine.AuxLayouts["exts"])
	}
}

func auxLayoutNames(m map[string]*AuxLayout) []string {
	if len(m) == 0 {
		return nil
	}
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	return names
}

func TestParseStateMachineSrv6(t *testing.T) {
	// 3 states model the element-driven segment walk:
	//   `start`       extracts the SRH primary, seeds the counter with
	//                 the segment count (= last_entry + 1), and
	//                 transitions on routing_type==4 (reject else);
	//   `walk`        tests pc.is_zero() — accept when drained, else
	//                 route to consume_seg;
	//   `consume_seg` extracts one 16-byte segment into the segments
	//                 stack, decrements the counter by 1 (= one segment
	//                 per element), and loops back to walk.
	specs := loadBundled(t)
	srv6 := specs["srv6"]
	if srv6 == nil || srv6.ParseStateMachine == nil {
		t.Fatal("expected srv6 to have a non-trivial ParseStateMachine")
	}
	machine := srv6.ParseStateMachine
	if len(machine.States) != 3 {
		t.Fatalf("srv6 state count = %d, want 3 (start + walk + consume_seg)", len(machine.States))
	}

	start := machine.States[0]
	if start.Name != "start" {
		t.Errorf("states[0].Name = %q, want %q", start.Name, "start")
	}
	if start.Trans.Kind != TransSelect {
		t.Errorf("start transition kind = %v, want TransSelect (routing_type guard)", start.Trans.Kind)
	}
	// start seeds pc with the segment COUNT = last_entry + 1 via the
	// bare-cast add form `pc.set((bit<8>)(hdr.last_entry + 1))`: load
	// last_entry (byte 4), scale=1 (no shift, element granularity), and
	// add 1 (Addend). This element-driven seed is what the loader reads
	// to derive the any()/all() count; the region BYTE length is then
	// synthesised from that count by AuxWalkSegmentTail ((last_entry+1)*16),
	// not carried on a @kunai_variable_tail annotation.
	if len(start.Counters) != 1 {
		t.Fatalf("start counter op count = %d, want 1 (pc.set)", len(start.Counters))
	}
	setOp := start.Counters[0]
	if setOp.Kind != CounterOpSet || setOp.Counter != "pc" {
		t.Errorf("start counter = %+v, want CounterOpSet on pc", setOp)
	}
	wantSkip := HeaderLength{LenByteOff: 4, LenMask: 0xFF, LenShift: 0, Scale: 1, Base: 0, Addend: 1}
	if setOp.Skip == nil || *setOp.Skip != wantSkip {
		t.Errorf("pc.set skip = %+v, want %+v (last_entry + 1, element count)", setOp.Skip, wantSkip)
	}

	walk := machine.States[1]
	if walk.Name != "walk" {
		t.Errorf("states[1].Name = %q, want %q", walk.Name, "walk")
	}
	if walk.Trans.Kind != TransSelect {
		t.Errorf("walk transition kind = %v, want TransSelect (pc.is_zero guard)", walk.Trans.Kind)
	}
	if len(walk.Extracts) != 0 || len(walk.Advances) != 0 {
		t.Errorf("walk should carry no extracts/advances; got extracts=%d advances=%d", len(walk.Extracts), len(walk.Advances))
	}

	consume := machine.States[2]
	if consume.Name != "consume_seg" {
		t.Errorf("states[2].Name = %q, want %q", consume.Name, "consume_seg")
	}
	if len(consume.Extracts) != 1 {
		t.Fatalf("consume_seg extract count = %d, want 1 (segments.next push)", len(consume.Extracts))
	}
	ex := consume.Extracts[0]
	if !ex.IsStackPush || ex.StackName != "segments" || ex.HeaderName != "srv6_seg_h" {
		t.Errorf("consume_seg extract = %+v, want stack-push of segments/srv6_seg_h", ex)
	}
	// The stack base falls out of the push state's layer-entry offset:
	// start extracts the 8-byte SRH, so consume_seg sits at byte 8.
	if consume.OffsetAtEntry != 8 {
		t.Errorf("consume_seg OffsetAtEntry = %d, want 8 (= sizeof(srv6_h); the segments stack base)", consume.OffsetAtEntry)
	}
	if len(consume.Counters) != 1 {
		t.Fatalf("consume_seg counter op count = %d, want 1 (pc.decrement)", len(consume.Counters))
	}
	dec := consume.Counters[0]
	if dec.Kind != CounterOpDecrement || dec.Counter != "pc" || dec.LiteralBytes != 1 {
		t.Errorf("consume_seg counter = %+v, want CounterOpDecrement pc by 1 (one segment per element)", dec)
	}
}

// TestSRv6SegmentsStackCount pins that the SRv6 segments aux stack
// resolves its runtime iteration count by DERIVING it from the
// element-driven ParserCounter walk (no @kunai_stack_count annotation):
// the loader reads the set seed field (= byte 4 of srv6_h, last_entry)
// and addend (+1 per the SRv6 spec) off the walk.
func TestSRv6SegmentsStackCount(t *testing.T) {
	specs := loadBundled(t)
	srv6 := specs["srv6"]
	if srv6 == nil {
		t.Fatal("missing srv6 spec")
	}
	cnt, ok := srv6.StackCounts["segments"]
	if !ok || cnt == nil {
		t.Fatal("srv6.StackCounts[segments] missing — counter-derived stack count not synthesised")
	}
	// srv6_h layout: next_header(8) + hdr_ext_len(8) + routing_type(8)
	// + segments_left(8) + last_entry(8) ...  → last_entry at byte 4.
	if cnt.ByteOff != 4 {
		t.Errorf("ByteOff = %d, want 4 (= byte position of srv6_h.last_entry)", cnt.ByteOff)
	}
	if cnt.Addend != 1 {
		t.Errorf("Addend = %d, want 1 (= last_entry + 1 SRv6 spec formula)", cnt.Addend)
	}
}

// TestStackCountUnknownField pins that @kunai_stack_count[field=X]
// errors at load time when X is not a primary-header field name.
func TestStackCountUnknownField(t *testing.T) {
	src := `header foo_h { bit<8> a; bit<8> b; }
header seg_h { bit<128> addr; }
parser P(packet_in pkt,
         out foo_h hdr,
         @kunai_layout[after=primary]
         @kunai_stack_count[field=does_not_exist, offset=0]
         out seg_h[8] segments) {
	state start {
		pkt.extract(hdr);
		transition accept;
	}
}`
	fsys := fstest.MapFS{"vocab/foo.p4": &fstest.MapFile{Data: []byte(src)}}
	_, err := Load(fsys, "vocab")
	if err == nil {
		t.Fatal("expected unknown-field error, got nil")
	}
	if !strings.Contains(err.Error(), "unknown field") {
		t.Errorf("error %q should mention unknown field", err.Error())
	}
}

// TestStackCountNonByteAlignedField pins that @kunai_stack_count rejects
// a field that isn't a byte-aligned 8-bit slot, since the codegen
// emits a single-byte LDX for the count load.
func TestStackCountNonByteAlignedField(t *testing.T) {
	src := `header foo_h { bit<4> high; bit<4> low; }
header seg_h { bit<128> addr; }
parser P(packet_in pkt,
         out foo_h hdr,
         @kunai_layout[after=primary]
         @kunai_stack_count[field=high]
         out seg_h[8] segments) {
	state start {
		pkt.extract(hdr);
		transition accept;
	}
}`
	fsys := fstest.MapFS{"vocab/foo.p4": &fstest.MapFile{Data: []byte(src)}}
	_, err := Load(fsys, "vocab")
	if err == nil {
		t.Fatal("expected byte-alignment error, got nil")
	}
	if !strings.Contains(err.Error(), "byte-aligned") {
		t.Errorf("error %q should mention byte-aligned", err.Error())
	}
}

// TestStackCountOnNonArrayParam pins that @kunai_stack_count rejects
// non-array parameters — the count semantic only makes sense for
// `out X[N] name`, not for a single header `out X name`.
func TestStackCountOnNonArrayParam(t *testing.T) {
	src := `header foo_h { bit<8> a; bit<8> b; }
parser P(packet_in pkt,
         out foo_h hdr,
         @kunai_stack_count[field=b]
         out foo_h other) {
	state start {
		pkt.extract(hdr);
		transition accept;
	}
}`
	fsys := fstest.MapFS{"vocab/foo.p4": &fstest.MapFile{Data: []byte(src)}}
	_, err := Load(fsys, "vocab")
	if err == nil {
		t.Fatal("expected non-array-param error, got nil")
	}
	if !strings.Contains(err.Error(), "out X[N] name") {
		t.Errorf("error %q should mention `out X[N] name`", err.Error())
	}
}

// TestSRv6SegmentsPushedNotLayoutAnnotated pins that the SRv6 segments
// aux stack is now a *pushed* stack (extracted via
// `pkt.extract(segments.next)` in the explicit walk) rather than a
// declare-only stack anchored by @kunai_layout. The base byte offset is
// therefore recovered from the push state's layer-entry offset
// (= sizeof(srv6_h) = 8) by the resolver, not from a StackLayouts entry.
// Removing @kunai_layout is what keeps the segment base unambiguous now
// that a parser state physically extracts each entry.
func TestSRv6SegmentsPushedNotLayoutAnnotated(t *testing.T) {
	specs := loadBundled(t)
	srv6 := specs["srv6"]
	if srv6 == nil {
		t.Fatal("missing srv6 spec")
	}
	if _, ok := srv6.StackLayouts["segments"]; ok {
		t.Error("srv6.StackLayouts[segments] present — @kunai_layout should be gone once the parser pushes the stack")
	}
	// The stack must be pushed by exactly one state, at byte offset 8.
	pushOffsets := map[int]bool{}
	for _, st := range srv6.ParseStateMachine.States {
		for _, ex := range st.Extracts {
			if ex.IsStackPush && ex.StackName == "segments" {
				pushOffsets[st.OffsetAtEntry] = true
			}
		}
	}
	if len(pushOffsets) != 1 || !pushOffsets[8] {
		t.Errorf("segments push offsets = %v, want a single push at byte 8 (= sizeof(srv6_h))", pushOffsets)
	}
}

// TestDeclareOnlyStackRequiresLayoutAnnotation pins that a top-level
// declare-only aux stack without @kunai_layout fails at load time,
// preventing the historical alias bug where multiple un-annotated
// stacks would collapse onto the same byte offset.
func TestDeclareOnlyStackRequiresLayoutAnnotation(t *testing.T) {
	src := `header foo_h { bit<8> a; bit<8> b; }
header seg_h { bit<128> addr; }
parser P(packet_in pkt,
         out foo_h hdr,
         out seg_h[8] segments) {
	state start {
		pkt.extract(hdr);
		transition accept;
	}
}`
	fsys := fstest.MapFS{"vocab/foo.p4": &fstest.MapFile{Data: []byte(src)}}
	_, err := Load(fsys, "vocab")
	if err == nil {
		t.Fatal("expected error for un-annotated declare-only stack, got nil")
	}
	if !strings.Contains(err.Error(), "@kunai_layout") {
		t.Errorf("error %q should mention @kunai_layout", err.Error())
	}
}

// TestStackLayoutChainResolves pins that chained @kunai_layout
// (`after=<other_stack>`) resolves each stack's base offset against
// the upstream stack's end, walking the dependency chain iteratively
// regardless of declaration order in the .p4 file.
func TestStackLayoutChainResolves(t *testing.T) {
	src := `header foo_h { bit<8> a; bit<8> b; }
header seg_h { bit<128> addr; }
header tlv_h { bit<32> value; }
parser P(packet_in pkt,
         out foo_h hdr,
         @kunai_layout[after=segments]
         out tlv_h[2] tlvs,
         @kunai_layout[after=primary]
         out seg_h[4] segments) {
	state start {
		pkt.extract(hdr);
		transition accept;
	}
}`
	fsys := fstest.MapFS{"vocab/foo.p4": &fstest.MapFile{Data: []byte(src)}}
	specs, err := Load(fsys, "vocab")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	layouts := specs["foo"].StackLayouts
	// primary = (8+8)/8 = 2 bytes
	// segments base = 2; span = 4 * (128/8) = 64
	// tlvs base = segments base + segments span = 2 + 64 = 66
	if got := layouts["segments"].BaseByteOff; got != 2 {
		t.Errorf("segments base = %d, want 2", got)
	}
	if got := layouts["tlvs"].BaseByteOff; got != 66 {
		t.Errorf("tlvs base = %d, want 66 (= 2 + 4*16)", got)
	}
}

// TestStackLayoutChainCycle pins that a cyclic @kunai_layout chain
// (foo→bar→foo) errors at load time rather than spinning the
// fixed-point resolver indefinitely.
func TestStackLayoutChainCycle(t *testing.T) {
	src := `header foo_h { bit<8> a; }
header seg_h { bit<128> addr; }
parser P(packet_in pkt,
         out foo_h hdr,
         @kunai_layout[after=bar]
         out seg_h[4] foo,
         @kunai_layout[after=foo]
         out seg_h[4] bar) {
	state start {
		pkt.extract(hdr);
		transition accept;
	}
}`
	fsys := fstest.MapFS{"vocab/foo.p4": &fstest.MapFile{Data: []byte(src)}}
	_, err := Load(fsys, "vocab")
	if err == nil {
		t.Fatal("expected cycle error, got nil")
	}
	if !strings.Contains(err.Error(), "cycle or forward reference") {
		t.Errorf("error %q should mention cycle", err.Error())
	}
}

// TestStackLayoutChainUnknown pins that @kunai_layout[after=X] where
// X is neither "primary" nor a declared parameter stack errors with a
// clear "unknown anchor" diagnostic.
func TestStackLayoutChainUnknown(t *testing.T) {
	src := `header foo_h { bit<8> a; }
header seg_h { bit<128> addr; }
parser P(packet_in pkt,
         out foo_h hdr,
         @kunai_layout[after=does_not_exist]
         out seg_h[4] segments) {
	state start {
		pkt.extract(hdr);
		transition accept;
	}
}`
	fsys := fstest.MapFS{"vocab/foo.p4": &fstest.MapFile{Data: []byte(src)}}
	_, err := Load(fsys, "vocab")
	if err == nil {
		t.Fatal("expected unknown-anchor error, got nil")
	}
	if !strings.Contains(err.Error(), "unknown anchor") {
		t.Errorf("error %q should mention unknown anchor", err.Error())
	}
}

// TestGTPExtHeaderAnnotations pins that gtp_ext_h is variable-length:
// ext_length counts the whole header in 4-byte units, so the tail is
// ext_length × 4 − 4 and ext_length 0 is malformed (min_total).
func TestGTPExtHeaderAnnotations(t *testing.T) {
	specs := loadBundled(t)
	gtp := specs["gtp"]
	if gtp == nil {
		t.Fatal("missing gtp spec")
	}
	ann, ok := gtp.HeaderAnnotations["gtp_ext_h"]
	if !ok || ann == nil || ann.VariableTail == nil {
		t.Fatal("gtp_ext_h has no @kunai_variable_tail")
	}
	want := &VariableTailSpec{LenFieldByteOff: 0, LenMask: 0xFF, LenShift: 0, Scale: 4, Base: 0, MinTotal: 4}
	if *ann.VariableTail != *want {
		t.Errorf("VariableTail = %+v, want %+v", ann.VariableTail, want)
	}
}

// TestIPv6ExtHeaderAnnotations pins the kunai-specific annotations
// on ipv6_ext_h: the variable-trail params and the writeback resolve
// ipv6.next_header to byte offset 6 so the chain tail's next_header
// propagates to the parent layer.
func TestIPv6ExtHeaderAnnotations(t *testing.T) {
	specs := loadBundled(t)
	ipv6 := specs["ipv6"]
	if ipv6 == nil {
		t.Fatal("missing ipv6 spec")
	}
	ann, ok := ipv6.HeaderAnnotations["ipv6_ext_h"]
	if !ok || ann == nil {
		t.Fatal("ipv6_ext_h has no HeaderAnnotations")
	}
	wantVT := &VariableTailSpec{LenFieldByteOff: 1, LenMask: 0xFF, LenShift: 0, Scale: 8, Base: 0}
	if ann.VariableTail == nil || *ann.VariableTail != *wantVT {
		t.Errorf("VariableTail = %+v, want %+v", ann.VariableTail, wantVT)
	}
	wantWB := &WriteBackSpec{
		SourceField:   "next_header",
		ParentProto:   "ipv6",
		ParentField:   "next_header",
		SourceByteOff: 0, // first field of ipv6_ext_h
		ParentByteOff: 6, // ipv6_h: version(4) + traffic_class(8) + flow_label(20) + payload_length(16) = 48 bits, then next_header
		Resolved:      true,
	}
	if ann.WriteBack == nil || *ann.WriteBack != *wantWB {
		t.Errorf("WriteBack = %+v, want %+v", ann.WriteBack, wantWB)
	}
}

// TestOptionSegmentDefault pins the default routing name for 4-/5-part
// field paths. Every bundled protocol must yield OptionSegment="options"
// when no @kunai_option_segment overrides it so the legacy
// `<proto>.options.<NAME>.<field>` shape keeps resolving.
func TestOptionSegmentDefault(t *testing.T) {
	specs := loadBundled(t)
	for name, spec := range specs {
		if spec.OptionSegment != "options" {
			t.Errorf("protocol %q: OptionSegment=%q, want %q", name, spec.OptionSegment, "options")
		}
	}
}

// TestOptionSegmentOverride pins @kunai_option_segment[name=IDENT] as
// the channel a protocol uses to expose its option walk under a name
// other than "options" — e.g. a TLV-style protocol that reads as
// "<proto>.tlvs.<NAME>.<field>".
func TestOptionSegmentOverride(t *testing.T) {
	src := `header foo_h { bit<8> a; }
@kunai_option_segment[name=tlvs]
parser P(packet_in pkt, out foo_h hdr) {
	state start {
		pkt.extract(hdr);
		transition accept;
	}
}`
	fsys := fstest.MapFS{"vocab/foo.p4": &fstest.MapFile{Data: []byte(src)}}
	specs, err := Load(fsys, "vocab")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if specs["foo"].OptionSegment != "tlvs" {
		t.Errorf("OptionSegment=%q, want %q", specs["foo"].OptionSegment, "tlvs")
	}
}

func TestParseStateMachineRejectsMultiStateCycle(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8> x; }
parser F(packet_in pkt, out foo_h h) {
  state start  { pkt.extract(h); transition s2; }
  state s2     { transition s3; }
  state s3     { transition s2; }
}
`)},
	}
	_, err := Load(fsys, "vocab")
	if err == nil {
		t.Fatal("expected error for multi-state cycle s2 → s3 → s2")
	}
	if !strings.Contains(err.Error(), "cycle") {
		t.Errorf("error should mention cycle: %v", err)
	}
}

func TestParseStateMachineAllowsSelfLoop(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h     { bit<8> next; }
header foo_ext_h { bit<8> next_ext; bit<24> _pad; }
parser F(packet_in pkt, out foo_h h, out foo_ext_h[9] exts) {
  state start { pkt.extract(h); transition parse_ext; }
  state parse_ext {
    pkt.extract(exts.next);
    transition select(exts.last.next_ext) { 0: accept; _: parse_ext; }
  }
}
`)},
	}
	specs, err := Load(fsys, "vocab")
	if err != nil {
		t.Fatalf("self-loop should be allowed: %v", err)
	}
	machine := specs["foo"].ParseStateMachine
	if machine == nil {
		t.Fatal("expected ParseStateMachine != nil for self-loop case")
	}
}

func TestParseStateMachineRejectsTooManyKeys(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8> a; bit<8> b; bit<8> c; bit<8> d; }
parser F(packet_in pkt, out foo_h h) {
  state start {
    pkt.extract(h);
    transition select(h.a, h.b, h.c, h.d) { (0, 0, 0, 0): accept; default: reject; }
  }
}
`)},
	}
	_, err := Load(fsys, "vocab")
	if err == nil {
		t.Fatal("expected error for select with 4 keys")
	}
	if !strings.Contains(err.Error(), "MVP cap") && !strings.Contains(err.Error(), "keys") {
		t.Errorf("error should mention key cap: %v", err)
	}
}

func TestParseStateMachineRejectsMissingStart(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8> x; }
parser F(packet_in pkt, out foo_h h) {
  state begin { pkt.extract(h); transition accept; }
}
`)},
	}
	_, err := Load(fsys, "vocab")
	if err == nil {
		t.Fatal("expected error for parser without `start` state")
	}
	if !strings.Contains(err.Error(), "start") {
		t.Errorf("error should mention start: %v", err)
	}
}

func TestParseStateMachineRejectsUnknownExtract(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8> x; }
parser F(packet_in pkt, out foo_h h) {
  state start { pkt.extract(undeclared); transition accept; }
}
`)},
	}
	_, err := Load(fsys, "vocab")
	if err == nil {
		t.Fatal("expected error for extract of undeclared variable")
	}
}

func TestParseStateMachineRejectsTupleArityMismatch(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8> a; bit<8> b; }
parser F(packet_in pkt, out foo_h h) {
  state start {
    pkt.extract(h);
    transition select(h.a, h.b) { 0: accept; default: reject; }
  }
}
`)},
	}
	_, err := Load(fsys, "vocab")
	if err == nil {
		t.Fatal("expected error for case with fewer values than keys")
	}
}

func indexByName(cs []DispatchConst) map[string]DispatchConst {
	m := make(map[string]DispatchConst, len(cs))
	for _, c := range cs {
		m[c.Name] = c
	}
	return m
}

func specNames(s map[string]*ProtocolSpec) []string {
	out := make([]string, 0, len(s))
	for k := range s {
		out = append(out, k)
	}
	return out
}

// TestVariableTrailAbsentForFixedProtocols pins which protocols
// declare no Mechanism-1 (PrimaryAdvanceSkip) variable trailer.
// Adding such a trailer to a previously-fixed protocol changes
// codegen behaviour, so the test forces a deliberate update here
// when that happens.
//
// IPv4 used to declare a Mechanism-1 trailer
// (`pkt.advance(((bit<32>)(hdr.ihl - 5)) << 5)`) but moved to
// Mechanism 8 (ParserCounter byte-bounded walk) when option-aware
// extraction landed. TCP is the lone remaining Mechanism-1 user
// for its data_offset-driven trailer skip. SRv6 declares its
// variable trail through a ParserCounter element walk (Mechanism 8,
// the counter-driven segment extraction that replaced the old
// skip_segments state), and Geneve skips its opt_len*4 options section
// via pkt.advance in geneve.p4's skip_options state, so both are
// omitted here too.
func TestVariableTrailAbsentForFixedProtocols(t *testing.T) {
	specs := loadBundled(t)
	for _, name := range []string{"eth", "ipv4", "ipv6", "udp", "gtp", "vlan", "qinq", "mpls", "gre", "vxlan", "icmp", "icmp6", "cw", "quic"} {
		if vs := specs[name].PrimaryAdvanceSkip(); vs != nil {
			t.Errorf("%s should not declare a variable trailer (got %+v)", name, *vs)
		}
	}
}

// TestFlagTriggersGRE confirms the bundled GRE vocab declares the
// C/K/S optional-field triggers in declaration order so codegen
// advances R4 in the correct sequence (Checksum → Key → Sequence).
func TestFlagTriggersGRE(t *testing.T) {
	specs := loadBundled(t)
	gre := specs["gre"]
	if gre.FlagsByteOffset != 0 {
		t.Errorf("gre.FlagsByteOffset = %d, want 0", gre.FlagsByteOffset)
	}
	want := []FlagTrigger{
		{Name: "C", BitMask: 0x80, LenBytes: 4},
		{Name: "K", BitMask: 0x20, LenBytes: 4},
		{Name: "S", BitMask: 0x10, LenBytes: 4},
	}
	if len(gre.FlagTriggers) != len(want) {
		t.Fatalf("gre triggers: got %d, want %d (%+v)", len(gre.FlagTriggers), len(want), gre.FlagTriggers)
	}
	for i, w := range want {
		if gre.FlagTriggers[i] != w {
			t.Errorf("gre trigger[%d] = %+v, want %+v", i, gre.FlagTriggers[i], w)
		}
	}
}

// TestFlagTriggersAbsent guards against accidentally adding OPT_*
// constants to other protocols — codegen would silently advance R4
// past phantom optional fields.
func TestFlagTriggersAbsent(t *testing.T) {
	specs := loadBundled(t)
	for name, spec := range specs {
		if name == "gre" {
			continue
		}
		if len(spec.FlagTriggers) != 0 {
			t.Errorf("%s should declare no FlagTriggers (got %+v)", name, spec.FlagTriggers)
		}
	}
}

// TestFlagTriggerWithoutFlagsByteOffsetFails: declaring a TRIGGER/LEN
// pair without the FLAGS_BYTE_OFFSET anchor is meaningless because
// codegen has nowhere to read the bit.
func TestFlagTriggerWithoutFlagsByteOffsetFails(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8> a; bit<8> b; bit<16> c; }
const bit<8> FOO_OPT_TRIGGER_X = 0x80;
const bit<8> FOO_OPT_LEN_X = 4;
parser F(packet_in pkt, out foo_h h) {
  state start { pkt.extract(h); transition accept; }
}
`)},
	}
	_, err := Load(fsys, "vocab")
	if err == nil || !strings.Contains(err.Error(), "OPT_FLAGS_BYTE_OFFSET") {
		t.Fatalf("expected missing-FLAGS_BYTE_OFFSET error, got %v", err)
	}
}

// TestFlagTriggerLenWithoutTrigger pins the trigger ↔ length
// pairing — a dangling LEN_X is a configuration bug.
func TestFlagTriggerLenWithoutTrigger(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8> a; bit<8> b; bit<16> c; }
const bit<8> FOO_OPT_FLAGS_BYTE_OFFSET = 0;
const bit<8> FOO_OPT_LEN_X = 4;
parser F(packet_in pkt, out foo_h h) {
  state start { pkt.extract(h); transition accept; }
}
`)},
	}
	_, err := Load(fsys, "vocab")
	if err == nil || !strings.Contains(err.Error(), "OPT_TRIGGER_X") {
		t.Fatalf("expected missing-trigger error, got %v", err)
	}
}

// TestRejectsLegacyHDRLEN pins the loud rejection of any `HDRLEN_*`
// const family — the parser-block `pkt.advance` form is the single
// source of truth for variable trailers, and a silent fallthrough
// would let a stale vocab file compile to no trailer at all.
func TestRejectsLegacyHDRLEN(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<4> ver; bit<4> hdrlen; bit<8> b; bit<16> c; }
const bit<8> FOO_HDRLEN_BYTE_OFFSET = 0;
const bit<8> FOO_HDRLEN_MASK = 0x0F;
const bit<8> FOO_HDRLEN_SHIFT = 0;
const bit<8> FOO_HDRLEN_SCALE = 4;
const bit<8> FOO_HDRLEN_BASE = 4;
parser F(packet_in pkt, out foo_h h) {
  state start { pkt.extract(h); transition accept; }
}
`)},
	}
	_, err := Load(fsys, "vocab")
	if err == nil || !strings.Contains(err.Error(), "HDRLEN_* const family is no longer supported") {
		t.Fatalf("expected HDRLEN retirement error, got %v", err)
	}
}

// TestParserBlockAdvanceLowersToHeaderLength pins the loader-side
// translation of `pkt.advance(((bit<32>)(hdr.<F> - K)) << S)` into
// the five-tuple HeaderLength shape codegen consumes — the
// load-bearing invariant connecting parser-block syntax to the
// variable-trail emit path.
func TestParserBlockAdvanceLowersToHeaderLength(t *testing.T) {
	cases := []struct {
		name string
		body string
		want HeaderLength
	}{
		{
			// TCP shape: data_offset (bit<4>) at byte 12 upper nibble,
			// 4-byte word scale, 5-word minimum (= 20-byte primary).
			"tcp_data_offset",
			`header foo_h {
				bit<16> sport;
				bit<16> dport;
				bit<32> seq;
				bit<32> ack;
				bit<4>  data_offset;
				bit<3>  reserved;
				bit<9>  flags;
				bit<16> window;
				bit<16> checksum;
				bit<16> urgent_ptr;
			}
			parser P(packet_in pkt, out foo_h hdr) {
				state start {
					pkt.extract(hdr);
					transition skip;
				}
				state skip {
					pkt.advance(((bit<32>)(hdr.data_offset - 5)) << 5);
					transition accept;
				}
			}`,
			HeaderLength{LenByteOff: 12, LenMask: 0xF0, LenShift: 4, Scale: 4, Base: 20},
		},
		{
			// IPv4 shape: ihl (bit<4>) at byte 0 lower nibble.
			"ipv4_ihl",
			`header foo_h { bit<4> version; bit<4> ihl; bit<8> tos; bit<16> total; }
			parser P(packet_in pkt, out foo_h hdr) {
				state start {
					pkt.extract(hdr);
					transition skip;
				}
				state skip {
					pkt.advance(((bit<32>)(hdr.ihl - 5)) << 5);
					transition accept;
				}
			}`,
			HeaderLength{LenByteOff: 0, LenMask: 0x0F, LenShift: 0, Scale: 4, Base: 20},
		},
		{
			// SRv6 shape: hdr_ext_len (bit<8>) at byte 1, masked with
			// 0x0F (= LenMask cap so verifier sees a static upper bound),
			// scale 8 bytes/unit (= S=6 in bits: << 6 means << 3 in bytes
			// after the scaleBytes = 1 << (S-3) normalisation), base 0.
			"srv6_hdr_ext_len_mask",
			`header foo_h { bit<8> next_header; bit<8> hdr_ext_len; bit<48> tail; }
			parser P(packet_in pkt, out foo_h hdr) {
				state start {
					pkt.extract(hdr);
					transition skip;
				}
				state skip {
					pkt.advance(((bit<32>)(hdr.hdr_ext_len & 0x0F)) << 6);
					transition accept;
				}
			}`,
			HeaderLength{LenByteOff: 1, LenMask: 0x0F, LenShift: 0, Scale: 8, Base: 0},
		},
		{
			// IPv6 ext header shape: hdr_ext_len (bit<8>) at byte 1,
			// masked with 0x03 (tighter cap than SRv6 — IPv6 ext headers
			// are typically ≤ 32 bytes in well-formed traffic), scale 8.
			"ipv6_ext_hdr_ext_len_mask",
			`header foo_h { bit<8> next_header; bit<8> hdr_ext_len; bit<48> tail; }
			parser P(packet_in pkt, out foo_h hdr) {
				state start {
					pkt.extract(hdr);
					transition skip;
				}
				state skip {
					pkt.advance(((bit<32>)(hdr.hdr_ext_len & 0x03)) << 6);
					transition accept;
				}
			}`,
			HeaderLength{LenByteOff: 1, LenMask: 0x03, LenShift: 0, Scale: 8, Base: 0},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fsys := fstest.MapFS{
				"vocab/foo.p4": &fstest.MapFile{Data: []byte(tc.body)},
			}
			specs, err := Load(fsys, "vocab")
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			var spec *ProtocolSpec
			for _, s := range specs {
				spec = s
				break
			}
			if spec == nil || spec.ParseStateMachine == nil {
				t.Fatalf("no ParseStateMachine produced")
			}
			var advances []AdvanceOp
			for _, st := range spec.ParseStateMachine.States {
				advances = append(advances, st.Advances...)
			}
			if len(advances) != 1 {
				t.Fatalf("Advances=%d, want 1", len(advances))
			}
			got := *advances[0].Skip
			if got != tc.want {
				t.Errorf("Skip = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// TestParserBlockAdvanceRejects pins the load-time guards on
// pkt.advance: target must be the primary header, field must exist
// inside one byte, and the shift must give a whole-byte scale.
func TestParserBlockAdvanceRejects(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{
			"unknown_field",
			`header foo_h { bit<8> a; }
parser P(packet_in pkt, out foo_h hdr) {
	state start { pkt.extract(hdr); transition skip; }
	state skip { pkt.advance(((bit<32>)(hdr.bogus - 5)) << 5); transition accept; }
}`,
			"unknown field",
		},
		{
			"sub_byte_shift",
			`header foo_h { bit<4> ver; bit<4> hdrlen; }
parser P(packet_in pkt, out foo_h hdr) {
	state start { pkt.extract(hdr); transition skip; }
	state skip { pkt.advance(((bit<32>)(hdr.hdrlen - 5)) << 2); transition accept; }
}`,
			"sub-byte",
		},
		{
			"extract_advance_mix",
			`header foo_h { bit<4> ver; bit<4> hdrlen; }
parser P(packet_in pkt, out foo_h hdr) {
	state start {
		pkt.extract(hdr);
		pkt.advance(((bit<32>)(hdr.hdrlen - 5)) << 5);
		transition accept;
	}
}`,
			"mixes pkt.extract with primary-targeted pkt.advance",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fsys := fstest.MapFS{
				"vocab/foo.p4": &fstest.MapFile{Data: []byte(tc.body)},
			}
			_, err := Load(fsys, "vocab")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v; want containing %q", err, tc.want)
			}
		})
	}
}

// TestParserBlockAdvanceLookaheadLowering pins the loader-side
// translation of `pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3)`
// — the unknown-option length-skip form — into a HeaderLength with
// LenByteOff=1 (the length byte sits at R4+1 once the kind byte is
// the current cursor). Scale=1 byte, no minimum to subtract.
func TestParserBlockAdvanceLookaheadLowering(t *testing.T) {
	src := `header foo_h { bit<8> a; }
parser P(packet_in pkt, out foo_h hdr) {
	state start { pkt.extract(hdr); transition skip; }
	state skip {
		pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3);
		transition accept;
	}
}`
	fsys := fstest.MapFS{"vocab/foo.p4": &fstest.MapFile{Data: []byte(src)}}
	specs, err := Load(fsys, "vocab")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	skip := specs["foo"].ParseStateMachine.States[1]
	if len(skip.Advances) != 1 {
		t.Fatalf("Advances=%d, want 1", len(skip.Advances))
	}
	adv := skip.Advances[0]
	if adv.Kind != AdvanceOpLookahead {
		t.Fatalf("Kind=%d, want AdvanceOpLookahead", adv.Kind)
	}
	want := HeaderLength{LenByteOff: 1, LenMask: 0xFF, LenShift: 0, Scale: 1, Base: 0}
	if *adv.Skip != want {
		t.Errorf("Skip = %+v, want %+v", *adv.Skip, want)
	}
}

// TestParserBlockAdvanceLiteralLowering pins the literal-form
// `pkt.advance(8);` (NOP padding skip) into LiteralBytes=1.
func TestParserBlockAdvanceLiteralLowering(t *testing.T) {
	src := `header foo_h { bit<8> a; }
parser P(packet_in pkt, out foo_h hdr) {
	state start { pkt.extract(hdr); transition skip; }
	state skip { pkt.advance(8); transition accept; }
}`
	fsys := fstest.MapFS{"vocab/foo.p4": &fstest.MapFile{Data: []byte(src)}}
	specs, err := Load(fsys, "vocab")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	adv := specs["foo"].ParseStateMachine.States[1].Advances[0]
	if adv.Kind != AdvanceOpLiteral || adv.LiteralBytes != 1 {
		t.Errorf("adv = %+v, want Kind=AdvanceOpLiteral LiteralBytes=1", adv)
	}
}

// TestOwnedStackResolution pins the `out H[N] x` auto-binding rule
// the loader applies to declared-but-not-extracted stacks. A kind+
// length aux header `opt_h` followed by fixed-element `block_h`
// records is the canonical SACK-blocks layout: the parser-state
// shape `extract(opt); advance(opt.length...);` is the unique
// candidate sibling, so the loader binds `blocks` to owner `opt`
// with OffsetAfterOwner = 2 (= opt's HeaderSize in bytes).
func TestOwnedStackResolution(t *testing.T) {
	src := `header foo_h { bit<16> ethertype; }
header opt_h { bit<8> kind; bit<8> length; }
header block_h { bit<32> left; bit<32> right; }

const bit<16> FOO_ETH_ETHERTYPE = 0x88aa;

parser P(packet_in pkt, out foo_h hdr, out opt_h opt, out block_h[2] blocks) {
	state start {
		pkt.extract(hdr);
		transition parse_opt;
	}
	state parse_opt {
		pkt.extract(opt);
		pkt.advance(((bit<32>)(opt.length - 2)) << 3);
		transition accept;
	}
}`
	fsys := fstest.MapFS{"vocab/foo.p4": &fstest.MapFile{Data: []byte(src)}}
	specs, err := Load(fsys, "vocab")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	stack, ok := specs["foo"].ParseStateMachine.StackRefs["blocks"]
	if !ok {
		t.Fatalf("StackRefs[blocks] missing; got %+v", specs["foo"].ParseStateMachine.StackRefs)
	}
	if stack.OwnerOption != "opt" {
		t.Errorf("stack.OwnerOption = %q, want %q", stack.OwnerOption, "opt")
	}
	if stack.OffsetAfterOwner != 2 {
		t.Errorf("stack.OffsetAfterOwner = %d, want 2 (= opt header size)", stack.OffsetAfterOwner)
	}
}

// TestOwnedStackTopLevelUnchanged pins that stacks with no owner-
// candidate sibling stay top-level (OwnerOption empty). srv6.segments
// is the canonical case — declared but not extracted, anchored to
// the layer's variable trail rather than an option. Uses a select-
// based start (mirroring srv6's self-validating dispatch) so the
// loader keeps the ParseStateMachine non-nil instead of collapsing
// to the trivial single-state shape.
func TestOwnedStackTopLevelUnchanged(t *testing.T) {
	src := `header foo_h { bit<8> nh; bit<8> hdr_ext_len; bit<8> rt_type; bit<8> seg_left; bit<32> rsvd; }
header seg_h { bit<128> addr; }

const bit<8> FOO_IPV6_NEXT_HEADER = 43;

parser P(packet_in pkt,
         out foo_h hdr,
         @kunai_layout[after=primary]
         out seg_h[8] segments) {
	state start {
		pkt.extract(hdr);
		transition select(hdr.rt_type) {
			4:       accept;
			default: reject;
		}
	}
}`
	fsys := fstest.MapFS{"vocab/foo.p4": &fstest.MapFile{Data: []byte(src)}}
	specs, err := Load(fsys, "vocab")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	stack, ok := specs["foo"].ParseStateMachine.StackRefs["segments"]
	if !ok {
		t.Fatalf("StackRefs[segments] missing")
	}
	if stack.OwnerOption != "" {
		t.Errorf("stack.OwnerOption = %q, want empty (top-level stack should not auto-bind)", stack.OwnerOption)
	}
	if stack.OffsetAfterOwner != 0 {
		t.Errorf("stack.OffsetAfterOwner = %d, want 0", stack.OffsetAfterOwner)
	}
}

// TestOwnedStackAmbiguousErrors pins that two sibling states matching
// the option-with-trailing-array shape force a loader error rather
// than a silent first-wins binding — at most one candidate per
// parser block.
func TestOwnedStackAmbiguousErrors(t *testing.T) {
	src := `header foo_h { bit<8> tag; }
header opt_a_h { bit<8> kind; bit<8> length; }
header opt_b_h { bit<8> kind; bit<8> length; }
header block_h { bit<32> left; bit<32> right; }

const bit<16> FOO_ETH_ETHERTYPE = 0x88ab;

parser P(packet_in pkt, out foo_h hdr, out opt_a_h opt_a, out opt_b_h opt_b, out block_h[2] blocks) {
	state start {
		pkt.extract(hdr);
		transition select(hdr.tag) {
			0:       parse_a;
			default: parse_b;
		}
	}
	state parse_a {
		pkt.extract(opt_a);
		pkt.advance(((bit<32>)(opt_a.length - 2)) << 3);
		transition accept;
	}
	state parse_b {
		pkt.extract(opt_b);
		pkt.advance(((bit<32>)(opt_b.length - 2)) << 3);
		transition accept;
	}
}`
	fsys := fstest.MapFS{"vocab/foo.p4": &fstest.MapFile{Data: []byte(src)}}
	_, err := Load(fsys, "vocab")
	if err == nil {
		t.Fatal("Load: expected ambiguous-owner error, got nil")
	}
	if !strings.Contains(err.Error(), "owner-bound ambiguous") {
		t.Errorf("err = %v; want containing %q", err, "owner-bound ambiguous")
	}
}

// TestParserBlockAdvanceLiteralRejects pins the load-time guards on
// the literal form: whole-byte advance and ≥ 1-byte minimum.
func TestParserBlockAdvanceLiteralRejects(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"sub_byte_literal", `pkt.advance(7);`, "sub-byte"},
		{"zero_literal", `pkt.advance(0);`, "at least 1 byte"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := `header foo_h { bit<8> a; }
parser P(packet_in pkt, out foo_h hdr) {
	state start { pkt.extract(hdr); transition skip; }
	state skip { ` + tc.body + ` transition accept; }
}`
			fsys := fstest.MapFS{"vocab/foo.p4": &fstest.MapFile{Data: []byte(src)}}
			_, err := Load(fsys, "vocab")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v; want containing %q", err, tc.want)
			}
		})
	}
}

// TestParserBlockAdvanceLookaheadRejects pins the load-time guards
// on the lookahead form: byte-aligned slice required, whole-byte
// peek width required, whole-byte shift required.
func TestParserBlockAdvanceLookaheadRejects(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{
			"non_byte_aligned_slice",
			`pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[3:0]) << 3);`,
			"select exactly 8 bits",
		},
		{
			"non_byte_boundary_lo",
			`pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[10:3]) << 3);`,
			"start at a byte boundary",
		},
		{
			"sub_byte_shift",
			`pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 2);`,
			"sub-byte",
		},
		{
			"non_byte_lookahead_width",
			`pkt.advance(((bit<32>)pkt.lookahead<bit<12>>()[7:0]) << 3);`,
			"whole-byte width",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := `header foo_h { bit<8> a; }
parser P(packet_in pkt, out foo_h hdr) {
	state start { pkt.extract(hdr); transition skip; }
	state skip { ` + tc.body + ` transition accept; }
}`
			fsys := fstest.MapFS{"vocab/foo.p4": &fstest.MapFile{Data: []byte(src)}}
			_, err := Load(fsys, "vocab")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v; want containing %q", err, tc.want)
			}
		})
	}
}

// TestSelectKeyLookaheadAccepted pins the load-time happy path for
// the new lookahead select key — the kind-byte dispatch shape TLV
// walks need. The vocab loader resolves it into a SelectKey with
// Kind=SelectKeyLookahead and Bits=8 so codegen can emit a
// no-advance peek-and-compare.
func TestSelectKeyLookaheadAccepted(t *testing.T) {
	src := `header foo_h { bit<8> a; }
parser P(packet_in pkt, out foo_h hdr) {
	state start {
		pkt.extract(hdr);
		transition select(pkt.lookahead<bit<8>>()) {
			0: accept;
			default: reject;
		}
	}
}`
	fsys := fstest.MapFS{"vocab/foo.p4": &fstest.MapFile{Data: []byte(src)}}
	specs, err := Load(fsys, "vocab")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	keys := specs["foo"].ParseStateMachine.States[0].Trans.Select.Keys
	if len(keys) != 1 {
		t.Fatalf("keys=%d, want 1", len(keys))
	}
	if keys[0].Kind != SelectKeyLookahead || keys[0].Bits != 8 {
		t.Errorf("key = %+v, want {Kind:SelectKeyLookahead Bits:8}", keys[0])
	}
}

// TestSelectKeyLookaheadRejectsUnsupportedWidth pins the lookahead
// width gate: codegen lowers byte-multiple widths up to 24 bits
// (8/16/24), so a non-byte-multiple width like bit<12> is rejected
// with a hint. The accepted widths (incl. the 24-bit Geneve
// class+type dispatch) are exercised end to end in dsltest.
func TestSelectKeyLookaheadRejectsUnsupportedWidth(t *testing.T) {
	src := `header foo_h { bit<8> a; }
parser P(packet_in pkt, out foo_h hdr) {
	state start {
		pkt.extract(hdr);
		transition select(pkt.lookahead<bit<12>>()) {
			0: accept;
			default: reject;
		}
	}
}`
	fsys := fstest.MapFS{"vocab/foo.p4": &fstest.MapFile{Data: []byte(src)}}
	_, err := Load(fsys, "vocab")
	if err == nil || !strings.Contains(err.Error(), "must be 8, 16, or 24 bits") {
		t.Fatalf("err = %v; want bit-width hint", err)
	}
}

// TestIsSelfValidating pins the parser-block self-check detection.
// True: ipv4 (transition select(hdr.version)), ipv6 (tuple-select
// over version + next_header), srv6 (routing_type). False: protocols
// with no parser machine (eth, tcp, udp) — they rely on Field/NoCheck
// dispatch from their parents.
func TestIsSelfValidating(t *testing.T) {
	specs := loadBundled(t)

	for _, name := range []string{"ipv4", "ipv6", "srv6", "rarp"} {
		if !specs[name].IsSelfValidating() {
			t.Errorf("%s must report self-validating", name)
		}
	}
	for _, name := range []string{"eth", "tcp", "udp", "ah", "pim", "vrrp", "pppoed", "pppoes"} {
		s := specs[name]
		if s == nil {
			t.Fatalf("%s spec not loaded", name)
		}
		if s.IsSelfValidating() {
			t.Errorf("%s should not report self-validating (no non-trivial parser block)", name)
		}
	}
}

// TestRejectsParserMachinePlusOPT pins the same exclusivity for the
// OPT_TRIGGER family.
func TestRejectsParserMachinePlusOPT(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8> a; bit<8> b; bit<16> c; }
const bit<8> FOO_OPT_FLAGS_BYTE_OFFSET = 0;
const bit<8> FOO_OPT_TRIGGER_X = 0x80;
const bit<8> FOO_OPT_LEN_X = 4;
parser F(packet_in pkt, out foo_h h) {
  state start {
    pkt.extract(h);
    transition select(h.a) { 1: accept; default: reject; }
  }
}
`)},
	}
	_, err := Load(fsys, "vocab")
	if err == nil || !strings.Contains(err.Error(), "OPT_TRIGGER_") {
		t.Fatalf("expected layout exclusivity error, got %v", err)
	}
}

// TestRejectsSanityConstName pins that the SANITY family is gone:
// any const matching `<SELF>_[<PARENT>_]SANITY_<TYPE>` must fail at
// load with a pointer to parser-block self-validation. Without an
// explicit reject path the name would silently fall through to
// reField (parent="sanity", field="nibble") and become a Field
// dispatch — silent miss territory.
func TestRejectsSanityConstName(t *testing.T) {
	cases := []struct {
		name   string
		source string
	}{
		{
			name: "parent_specific",
			source: `
header foo_h { bit<8> a; bit<8> b; bit<16> c; }
const bit<4> FOO_BAR_SANITY_NIBBLE = 4;
parser F(packet_in pkt, out foo_h h) {
  state start { pkt.extract(h); transition accept; }
}
`,
		},
		{
			name: "parent_less",
			source: `
header foo_h { bit<8> a; bit<8> b; bit<16> c; }
const bit<4> FOO_SANITY_NIBBLE = 4;
parser F(packet_in pkt, out foo_h h) {
  state start { pkt.extract(h); transition accept; }
}
`,
		},
		{
			// `FOO_BAR_BAZ` looks like a multi-token parent name. The
			// previous regex (parent group `[A-Z0-9]+`) failed to match
			// these and let them slip through reField as silent Field
			// dispatches; the widened pattern catches them.
			name: "multi_token_parent",
			source: `
header foo_h { bit<8> a; bit<8> b; bit<16> c; }
const bit<4> FOO_BAR_BAZ_SANITY_NIBBLE = 4;
parser F(packet_in pkt, out foo_h h) {
  state start { pkt.extract(h); transition accept; }
}
`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fsys := fstest.MapFS{
				"vocab/foo.p4": &fstest.MapFile{Data: []byte(tc.source)},
			}
			_, err := Load(fsys, "vocab")
			if err == nil || !strings.Contains(err.Error(), "SANITY family") {
				t.Fatalf("expected SANITY-removal error, got %v", err)
			}
		})
	}
}

// TestRejectsDuplicateConstName pins that two consts with the same
// name on a vocab file fail at load — `SelectDispatchConst` would
// otherwise pick whichever copy came first and silently mask the
// typo. p4c-check normally catches this in valid P4-16, but kunai
// needs to fail loud even when consumed standalone.
func TestRejectsDuplicateConstName(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8> a; bit<8> b; bit<16> c; }
const bit<16> FOO_ETH_ETHERTYPE = 0x0800;
const bit<16> FOO_ETH_ETHERTYPE = 0x86DD;
parser F(packet_in pkt, out foo_h h) {
  state start { pkt.extract(h); transition accept; }
}
`)},
	}
	_, err := Load(fsys, "vocab")
	if err == nil || !strings.Contains(err.Error(), "duplicate const") {
		t.Fatalf("expected duplicate-const error, got %v", err)
	}
}

// TestRejectsDuplicateHeaderName pins that two headers with the
// same name fail at load. p4lite/parser.go appends to file.Headers
// without checking, so without this loop the second declaration
// would silently never load-bear anything.
func TestRejectsDuplicateHeaderName(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8>  a; bit<8> b; bit<16> c; }
header foo_h { bit<32> different; }
parser F(packet_in pkt, out foo_h h) {
  state start { pkt.extract(h); transition accept; }
}
`)},
	}
	_, err := Load(fsys, "vocab")
	if err == nil || !strings.Contains(err.Error(), "duplicate header") {
		t.Fatalf("expected duplicate-header error, got %v", err)
	}
}

// --- ParserCounter integration ---

func TestLoadParserCounterRoundTrip(t *testing.T) {
	// Exercises every counter op: extern decl, instance, set +
	// decrement, and a counter-driven select. Foo→Bar dispatch
	// satisfies the cross-vocab namespace check.
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8> ihl; }
const bit<16> KUNAI_FOO_BAR_ETHERTYPE = 0x0800;

extern ParserCounter {
    ParserCounter();
    void set(in bit<8> value);
    void decrement(in bit<8> value);
    bool is_zero();
}

@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h) {
    ParserCounter() pc;
    state start {
        pkt.extract(h);
        pc.set(((bit<8>)(h.ihl - 5)) << 3);
        transition wait;
    }
    state wait {
        transition select(pc.is_zero()) {
            true:  accept;
            false: consume;
        }
    }
    state consume {
        pkt.advance(8);
        pc.decrement(1);
        transition wait;
    }
}
`)},
		"vocab/bar.p4": &fstest.MapFile{Data: []byte(`
header bar_h { bit<48> dst; bit<48> src; bit<16> et; }
parser B(packet_in pkt, out bar_h h) { state start { pkt.extract(h); transition accept; } }
`)},
	}
	specs, err := Load(fsys, "vocab")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	foo, ok := specs["foo"]
	if !ok {
		t.Fatal("foo not loaded")
	}
	psm := foo.ParseStateMachine
	if psm == nil {
		t.Fatal("expected non-trivial ParseStateMachine for ParserCounter walk")
	}
	if len(psm.Counters) != 1 || psm.Counters[0].Name != "pc" {
		t.Fatalf("Counters = %+v, want one entry named pc", psm.Counters)
	}
	startCt := psm.States[psm.EntryIdx].Counters
	if len(startCt) != 1 || startCt[0].Kind != CounterOpSet || startCt[0].Counter != "pc" {
		t.Fatalf("start state Counters = %+v, want one CounterOpSet(pc)", startCt)
	}
	waitIdx, ok := psm.StateIdx["wait"]
	if !ok {
		t.Fatal("wait state missing")
	}
	wait := psm.States[waitIdx]
	if wait.Trans.Kind != TransSelect ||
		wait.Trans.Select == nil ||
		len(wait.Trans.Select.Keys) != 1 ||
		wait.Trans.Select.Keys[0].Kind != SelectKeyCounterIsZero ||
		wait.Trans.Select.Keys[0].Counter != "pc" {
		t.Errorf("wait transition = %+v, want CounterIsZero(pc) select", wait.Trans)
	}
	if !IsMultiStateLoopEntry(psm.States, waitIdx) {
		t.Errorf("wait should register as a multi-state loop entry (counter dispatch shape)")
	}
	consumeIdx := psm.StateIdx["consume"]
	consume := psm.States[consumeIdx]
	if len(consume.Counters) != 1 || consume.Counters[0].Kind != CounterOpDecrement ||
		consume.Counters[0].LiteralBytes != 1 {
		t.Errorf("consume Counters = %+v, want one CounterOpDecrement(pc, 1)", consume.Counters)
	}
}

// TestLoadParserCounterRejectsSubByteShift pins that a shifted
// counter.set with a sub-byte shift (S=1 or S=2) is a loud load-time
// reject rather than a silent collapse to scale=1. Only the shift-free
// bare-cast element-count form carries scale=1; a whole-byte shifted
// form needs S >= 3. Regression guard for the allowSubByteScale gate in
// lowerCastShiftSkip, which must admit ScaleLog2 == 0 only.
func TestLoadParserCounterRejectsSubByteShift(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8> ihl; }
const bit<16> KUNAI_FOO_BAR_ETHERTYPE = 0x0800;

extern ParserCounter {
    ParserCounter();
    void set(in bit<8> value);
    void decrement(in bit<8> value);
    bool is_zero();
}

parser F(packet_in pkt, out foo_h h) {
    ParserCounter() pc;
    state start {
        pkt.extract(h);
        pc.set(((bit<8>)(h.ihl - 5)) << 2);
        transition wait;
    }
    state wait {
        transition select(pc.is_zero()) {
            true:  accept;
            false: consume;
        }
    }
    state consume {
        pkt.advance(8);
        pc.decrement(1);
        transition wait;
    }
}
`)},
		"vocab/bar.p4": &fstest.MapFile{Data: []byte(`
header bar_h { bit<48> dst; bit<48> src; bit<16> et; }
parser B(packet_in pkt, out bar_h h) { state start { pkt.extract(h); transition accept; } }
`)},
	}
	_, err := Load(fsys, "vocab")
	if err == nil || !strings.Contains(err.Error(), "sub-byte") {
		t.Fatalf("err = %v; want a sub-byte rejection for the `<< 2` counter.set shift", err)
	}
}

// TestLoadParserCounterRejectsShiftedScaleOneSeed pins that a shifted
// counter.set carrying a mask or subtract collapses to a loud reject at
// S=0 too, not just S=1/S=2. `<< 0` is arithmetically scale=1, but the
// scale=1 element-count seed must come only from the shift-free bare-cast
// form `(bit<N>)(hdr.<F> + K)`; a shifted byte-length form must not be
// able to express it. Regression guard for the userMask/baseWords arm of
// the allowSubByteScale gate in lowerCastShiftSkip.
func TestLoadParserCounterRejectsShiftedScaleOneSeed(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8> ihl; }
const bit<16> KUNAI_FOO_BAR_ETHERTYPE = 0x0800;

extern ParserCounter {
    ParserCounter();
    void set(in bit<8> value);
    void decrement(in bit<8> value);
    bool is_zero();
}

parser F(packet_in pkt, out foo_h h) {
    ParserCounter() pc;
    state start {
        pkt.extract(h);
        pc.set(((bit<8>)(h.ihl - 5)) << 0);
        transition wait;
    }
    state wait {
        transition select(pc.is_zero()) {
            true:  accept;
            false: consume;
        }
    }
    state consume {
        pkt.advance(8);
        pc.decrement(1);
        transition wait;
    }
}
`)},
		"vocab/bar.p4": &fstest.MapFile{Data: []byte(`
header bar_h { bit<48> dst; bit<48> src; bit<16> et; }
parser B(packet_in pkt, out bar_h h) { state start { pkt.extract(h); transition accept; } }
`)},
	}
	_, err := Load(fsys, "vocab")
	if err == nil || !strings.Contains(err.Error(), "sub-byte") {
		t.Fatalf("err = %v; want a sub-byte rejection for the `<< 0` subtracting counter.set shift", err)
	}
}

// TestLoadParserCounterRejectsSubByteCountSeed pins that an element-driven
// stack walk (push + decrement(1)) whose counter is seeded from a SUB-BYTE
// field is a loud load-time reject. resolvePushedStackCounts reads the
// seed byte whole (keeps only ByteOff+Addend), so a nibble-wide count would
// be silently mis-derived (the whole byte read instead of the nibble) and
// produce a wrong element count + next-header re-anchor. The bare-cast seed
// is otherwise valid (scale=1), so the guard lives in the count derivation,
// not in lowerCastShiftSkip. SRv6's last_entry is a whole byte and stays
// accepted (covered by the bundled-load tests).
func TestLoadParserCounterRejectsSubByteCountSeed(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<4> count_nib; bit<4> reserved; }
header foo_seg_h { bit<32> val; }
const bit<16> KUNAI_FOO_BAR_ETHERTYPE = 0x0800;

extern ParserCounter {
    ParserCounter();
    void set(in bit<8> value);
    void decrement(in bit<8> value);
    bool is_zero();
}

parser F(packet_in pkt, out foo_h hdr, out foo_seg_h[8] segs) {
    ParserCounter() pc;
    state start {
        pkt.extract(hdr);
        pc.set((bit<8>)(hdr.count_nib + 1));
        transition walk;
    }
    state walk {
        transition select(pc.is_zero()) {
            true:  accept;
            false: consume;
        }
    }
    state consume {
        pkt.extract(segs.next);
        pc.decrement(1);
        transition walk;
    }
}
`)},
		"vocab/bar.p4": &fstest.MapFile{Data: []byte(`
header bar_h { bit<48> dst; bit<48> src; bit<16> et; }
parser B(packet_in pkt, out bar_h h) { state start { pkt.extract(h); transition accept; } }
`)},
	}
	_, err := Load(fsys, "vocab")
	if err == nil || !strings.Contains(err.Error(), "whole-byte") {
		t.Fatalf("err = %v; want a whole-byte rejection for the sub-byte counter seed", err)
	}
}

func TestLoadParserCounterRejectsUndeclaredName(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8> ihl; }
const bit<16> KUNAI_FOO_BAR_ETHERTYPE = 0x0800;

parser F(packet_in pkt, out foo_h h) {
    state start {
        pkt.extract(h);
        ghost.decrement(1);
        transition accept;
    }
}
`)},
		"vocab/bar.p4": &fstest.MapFile{Data: []byte(`
header bar_h { bit<48> a; bit<48> b; bit<16> c; }
parser B(packet_in pkt, out bar_h h) { state start { pkt.extract(h); transition accept; } }
`)},
	}
	_, err := Load(fsys, "vocab")
	if err == nil || !strings.Contains(err.Error(), "not declared as a `ParserCounter()` instance") {
		t.Fatalf("expected undeclared-counter error, got %v", err)
	}
}

// TestLoadParserCounterTupleSelect pins the 2-key
// (counter.is_zero, lookahead<bit<8>>()) tuple shape that drives the
// canonical TNA byte-bounded TLV walk. The loader must recognise the
// entry as a multi-state self-loop entry, and dispatchKindsForSibling
// must read the kind value from the tuple's second slot.
func TestLoadParserCounterTupleSelect(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h    { bit<8> ihl; }
header foo_ra_h { bit<8> kind; bit<8> length; bit<16> value; }
const bit<16> KUNAI_FOO_BAR_ETHERTYPE = 0x0800;
const bit<8>  FOO_MAX_DEPTH = 11;

extern ParserCounter {
    ParserCounter();
    void set(in bit<8> value);
    void decrement(in bit<8> value);
    bool is_zero();
}

parser F(packet_in pkt, out foo_h h, out foo_ra_h ra) {
    ParserCounter() pc;
    state start {
        pkt.extract(h);
        pc.set(((bit<8>)(h.ihl - 5)) << 5);
        transition select(h.ihl) {
            5:       accept;
            default: walk;
        }
    }
    state walk {
        transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) {
            (true,  _):    accept;
            (false, 0):    accept;
            (false, 1):    parse_nop;
            (false, 148):  parse_router_alert;
            (false, _):    reject;
        }
    }
    state parse_nop          { pkt.advance(8); pc.decrement(1); transition walk; }
    state parse_router_alert { pkt.extract(ra); pc.decrement(4); transition walk; }
}
`)},
		"vocab/bar.p4": &fstest.MapFile{Data: []byte(`
header bar_h { bit<48> a; bit<48> b; bit<16> c; }
parser B(packet_in pkt, out bar_h h) { state start { pkt.extract(h); transition accept; } }
`)},
	}
	specs, err := Load(fsys, "vocab")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	psm := specs["foo"].ParseStateMachine
	if psm == nil {
		t.Fatal("expected non-trivial ParseStateMachine for tuple-select walk")
	}
	walkIdx, ok := psm.StateIdx["walk"]
	if !ok {
		t.Fatal("walk state missing")
	}
	if !IsMultiStateLoopEntry(psm.States, walkIdx) {
		t.Errorf("walk should register as a multi-state loop entry (2-key counter+lookahead shape)")
	}
	// Router Alert sibling must be reachable via kind=148. Confirms
	// dispatchKindsForSibling reads the kind from the tuple's second
	// slot, not the counter slot.
	layout, ok := psm.AuxLayouts["ra"]
	if !ok || layout == nil {
		t.Fatal("ra AuxLayout missing")
	}
	if !layout.IsDynamicEligible {
		t.Errorf("ra should be IsDynamicEligible (extracted by sibling of multi-state loop)")
	}
	if !slices.Equal(layout.Kinds, []uint64{148}) {
		t.Errorf("ra Kinds = %d, want [148]", layout.Kinds)
	}
}

// TestLoadParserCounterDecrementFieldExpr pins the field-expr form of
// `<counter>.decrement(<aux>.<field>)`: the loader resolves the aux
// header out-param + field name to a byte offset within the aux
// header, populating CounterOp.DecrementByteOff. LiteralBytes stays
// zero. Synthetic shape mirrors the IPv4 RR layout (kind+length+
// pointer header + variable trailer) without depending on the
// production ipv4.p4.
func TestLoadParserCounterDecrementFieldExpr(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h    { bit<8> ihl; }
header foo_rr_h { bit<8> kind; bit<8> length; bit<8> pointer; }
const bit<16> KUNAI_FOO_BAR_ETHERTYPE = 0x0800;
const bit<8>  FOO_MAX_DEPTH = 11;

extern ParserCounter {
    ParserCounter();
    void set(in bit<8> value);
    void decrement(in bit<8> value);
    bool is_zero();
}

@kunai_option_region[on_fault=fail]
parser F(packet_in pkt, out foo_h h, out foo_rr_h rr) {
    ParserCounter() pc;
    state start {
        pkt.extract(h);
        pc.set(((bit<8>)(h.ihl - 5)) << 5);
        transition select(h.ihl) {
            5:       accept;
            default: walk;
        }
    }
    state walk {
        transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) {
            (true,  _): accept;
            (false, 7): parse_record_route;
            (false, _): reject;
        }
    }
    state parse_record_route {
        pkt.extract(rr);
        pc.decrement(rr.length);
        transition walk;
    }
}
`)},
		"vocab/bar.p4": &fstest.MapFile{Data: []byte(`
header bar_h { bit<48> a; bit<48> b; bit<16> c; }
parser B(packet_in pkt, out bar_h h) { state start { pkt.extract(h); transition accept; } }
`)},
	}
	specs, err := Load(fsys, "vocab")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	psm := specs["foo"].ParseStateMachine
	stIdx := psm.StateIdx["parse_record_route"]
	st := psm.States[stIdx]
	if len(st.Counters) != 1 {
		t.Fatalf("parse_record_route Counters = %d, want 1", len(st.Counters))
	}
	op := st.Counters[0]
	if op.Kind != CounterOpDecrement {
		t.Errorf("op.Kind = %v, want CounterOpDecrement", op.Kind)
	}
	if op.LiteralBytes != 0 {
		t.Errorf("LiteralBytes = %d, want 0 (field-expr form)", op.LiteralBytes)
	}
	if op.DecrementTarget != "rr" || op.DecrementFieldName != "length" {
		t.Errorf("decrement = (%q, %q), want (rr, length)", op.DecrementTarget, op.DecrementFieldName)
	}
	if op.DecrementByteOff != 1 {
		t.Errorf("DecrementByteOff = %d, want 1 (length is byte 1 of foo_rr_h)", op.DecrementByteOff)
	}
}

// TestLoadParserCounterDecrementFieldExprRejectsPrimary guards the
// "aux only" rule for counter.decrement field-expr — primary-target
// decrements would need a different anchoring path (the counter is
// set from primary; decrement reads primary too is a redundant
// no-op). Reject loudly.
func TestLoadParserCounterDecrementFieldExprRejectsPrimary(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8> ihl; }
const bit<16> KUNAI_FOO_BAR_ETHERTYPE = 0x0800;
const bit<8>  FOO_MAX_DEPTH = 11;

extern ParserCounter {
    ParserCounter();
    void set(in bit<8> value);
    void decrement(in bit<8> value);
    bool is_zero();
}

parser F(packet_in pkt, out foo_h h) {
    ParserCounter() pc;
    state start {
        pkt.extract(h);
        pc.set(((bit<8>)(h.ihl - 5)) << 5);
        pc.decrement(h.ihl);
        transition accept;
    }
}
`)},
		"vocab/bar.p4": &fstest.MapFile{Data: []byte(`
header bar_h { bit<48> a; bit<48> b; bit<16> c; }
parser B(packet_in pkt, out bar_h h) { state start { pkt.extract(h); transition accept; } }
`)},
	}
	_, err := Load(fsys, "vocab")
	if err == nil {
		t.Fatal("expected error for primary-target counter.decrement field-expr")
	}
	if !strings.Contains(err.Error(), "primary header") {
		t.Errorf("err = %v; want 'primary header' hint", err)
	}
}

// TestLoadParserCounterRejectsReversedTuple guards the strict tuple
// order: (counter, lookahead) is accepted, the reversed
// (lookahead, counter) shape must reject so codegen invariants
// (probe counter first, branch on kind second) stay narrow.
// IsMultiStateLoopEntry returning false on the reversed shape leaves
// validateStateGraph with an unsupported cycle, so the loader's
// "no lowering for" error covers the symptom.
func TestLoadParserCounterRejectsReversedTuple(t *testing.T) {
	fsys := fstest.MapFS{
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8> ihl; }
const bit<16> KUNAI_FOO_BAR_ETHERTYPE = 0x0800;
const bit<8>  FOO_MAX_DEPTH = 4;

extern ParserCounter {
    ParserCounter();
    void set(in bit<8> value);
    void decrement(in bit<8> value);
    bool is_zero();
}

parser F(packet_in pkt, out foo_h h) {
    ParserCounter() pc;
    state start {
        pkt.extract(h);
        pc.set(((bit<8>)(h.ihl - 5)) << 5);
        transition walk;
    }
    state walk {
        transition select(pkt.lookahead<bit<8>>(), pc.is_zero()) {
            (_,    true):  accept;
            (1,    false): parse_nop;
            (_,    _):     reject;
        }
    }
    state parse_nop { pkt.advance(8); pc.decrement(1); transition walk; }
}
`)},
		"vocab/bar.p4": &fstest.MapFile{Data: []byte(`
header bar_h { bit<48> a; bit<48> b; bit<16> c; }
parser B(packet_in pkt, out bar_h h) { state start { pkt.extract(h); transition accept; } }
`)},
	}
	_, err := Load(fsys, "vocab")
	if err == nil {
		t.Fatal("expected Load to reject reversed (lookahead, counter) tuple")
	}
	if !strings.Contains(err.Error(), "no lowering for") {
		t.Errorf("expected 'no lowering for' diagnostic, got %v", err)
	}
}

// TestLoadVxlanAltPort pins the bundled vxlan vocab's dual-port
// dispatch: the Linux legacy port 8472 (Cilium / flannel default)
// folds into KUNAI_VXLAN_UDP_DPORT's AltValues and the _ALT const
// itself does not survive as a separate dispatch edge.
func TestLoadVxlanAltPort(t *testing.T) {
	vxlan := loadBundled(t)["vxlan"]
	dc, ok := indexByName(vxlan.Consts)["KUNAI_VXLAN_UDP_DPORT"]
	if !ok || dc.Value != 4789 {
		t.Fatalf("KUNAI_VXLAN_UDP_DPORT = %+v", dc)
	}
	if len(dc.AltValues) != 1 || dc.AltValues[0] != 8472 {
		t.Errorf("AltValues = %v, want [8472]", dc.AltValues)
	}
	if _, ok := indexByName(vxlan.Consts)["KUNAI_VXLAN_UDP_DPORT_ALT_LINUX_LEGACY"]; ok {
		t.Error("_ALT_<NAME> const must be folded into the base, not kept as its own edge")
	}
}

// altVocabFS builds a two-protocol vocab where foo dispatches under
// bar with the given const block, for the alt-dispatch error tests.
func altVocabFS(consts string) fstest.MapFS {
	return fstest.MapFS{
		"vocab/bar.p4": &fstest.MapFile{Data: []byte(`
header bar_h { bit<8> x; }
parser B(packet_in pkt, out bar_h h) { state start { pkt.extract(h); transition accept; } }
`)},
		"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
header foo_h { bit<8> y; }
` + consts + `
parser F(packet_in pkt, out foo_h h) { state start { pkt.extract(h); transition accept; } }
`)},
	}
}

// siblingVocabFS builds a vocab where foo and baz both dispatch under
// bar, for the dispatch-collision tests.
func siblingVocabFS(fooConsts, bazConsts string) fstest.MapFS {
	child := func(name, consts string) *fstest.MapFile {
		return &fstest.MapFile{Data: []byte(`
header ` + name + `_h { bit<8> y; }
` + consts + `
parser P(packet_in pkt, out ` + name + `_h h) { state start { pkt.extract(h); transition accept; } }
`)}
	}
	return fstest.MapFS{
		"vocab/bar.p4": &fstest.MapFile{Data: []byte(`
header bar_h { bit<8> x; bit<8> z; }
parser B(packet_in pkt, out bar_h h) { state start { pkt.extract(h); transition accept; } }
`)},
		"vocab/baz.p4": child("baz", bazConsts),
		"vocab/foo.p4": child("foo", fooConsts),
	}
}

func TestLoadDispatchCollision(t *testing.T) {
	for _, tc := range []struct{ name, foo, baz, want string }{
		{"same value", "const bit<8> KUNAI_FOO_BAR_X = 1;", "const bit<8> KUNAI_BAZ_BAR_X = 1;",
			`vocab/foo.p4: dispatch const "KUNAI_FOO_BAR_X" claims bar.x == 1, which "KUNAI_BAZ_BAR_X" in vocab/baz.p4 already claims`},
		{"through an alt value", "const bit<8> KUNAI_FOO_BAR_X = 1;", "const bit<8> KUNAI_BAZ_BAR_X = 2;\nconst bit<8> KUNAI_BAZ_BAR_X_ALT_OTHER = 1;",
			`"KUNAI_FOO_BAR_X" claims bar.x == 1, which "KUNAI_BAZ_BAR_X" (through an _ALT_ value) in vocab/baz.p4 already claims`},
		{"whatever the declared width", "const bit<8> KUNAI_FOO_BAR_X = 1;", "const bit<16> KUNAI_BAZ_BAR_X = 1;",
			`"KUNAI_FOO_BAR_X" claims bar.x == 1`},
	} {
		_, err := Load(siblingVocabFS(tc.foo, tc.baz), "vocab")
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}
	// The same value on another field of the parent is no collision.
	if _, err := Load(siblingVocabFS("const bit<8> KUNAI_FOO_BAR_X = 1;", "const bit<8> KUNAI_BAZ_BAR_Z = 1;"), "vocab"); err != nil {
		t.Errorf("same value on another field: %v", err)
	}
	// A self edge claims its value like any other child.
	fs := siblingVocabFS("const bit<8> KUNAI_FOO_BAR_X = 4;", "")
	fs["vocab/bar.p4"] = &fstest.MapFile{Data: []byte(`
header bar_h { bit<8> x; bit<8> z; }
const bit<8> KUNAI_BAR_BAR_X = 4;
parser B(packet_in pkt, out bar_h h) { state start { pkt.extract(h); transition accept; } }
`)}
	if _, err := Load(fs, "vocab"); err == nil || !strings.Contains(err.Error(), `"KUNAI_FOO_BAR_X" claims bar.x == 4, which "KUNAI_BAR_BAR_X" in vocab/bar.p4 already claims`) {
		t.Errorf("self edge: err = %v", err)
	}
	// NO_CHECK edges carry no value, so two under one parent are fine.
	if _, err := Load(siblingVocabFS("const bool KUNAI_FOO_BAR_NO_CHECK = true;", "const bool KUNAI_BAZ_BAR_NO_CHECK = true;"), "vocab"); err != nil {
		t.Errorf("two NO_CHECK edges: %v", err)
	}
}

func TestLoadOneFieldDispatchPerParent(t *testing.T) {
	_, err := Load(siblingVocabFS("const bit<8> KUNAI_FOO_BAR_X = 1;\nconst bit<8> KUNAI_FOO_BAR_Z = 2;", ""), "vocab")
	want := `vocab/foo.p4: dispatch consts "KUNAI_FOO_BAR_X" and "KUNAI_FOO_BAR_Z" both dispatch under "bar"`
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("err = %v, want %q", err, want)
	}
	// A field dispatch next to a NO_CHECK one under the same parent is
	// allowed: SelectDispatchConst prefers the field.
	if _, err := Load(siblingVocabFS("const bit<8> KUNAI_FOO_BAR_X = 1;\nconst bool KUNAI_FOO_BAR_NO_CHECK = true;", ""), "vocab"); err != nil {
		t.Errorf("field and NO_CHECK under one parent: %v", err)
	}
}

func TestLoadAltDispatchMerges(t *testing.T) {
	specs, err := Load(altVocabFS(`
const bit<8> KUNAI_FOO_BAR_X = 1;
const bit<8> KUNAI_FOO_BAR_X_ALT = 2;
const bit<8> KUNAI_FOO_BAR_X_ALT_VENDOR_B = 3;
`), "vocab")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	dc := specs["foo"].SelectDispatchConst("bar")
	if dc == nil || dc.Value != 1 {
		t.Fatalf("SelectDispatchConst = %+v", dc)
	}
	if len(dc.AltValues) != 2 || dc.AltValues[0] != 2 || dc.AltValues[1] != 3 {
		t.Errorf("AltValues = %v, want [2 3]", dc.AltValues)
	}
}

func TestLoadRejectsRemovedDispatchRequireAnnotation(t *testing.T) {
	for _, tc := range []struct {
		name, constName, decl string
	}{
		{"base", "KUNAI_FOO_BAR_X", "@kunai_dispatch_require[field=x, mask=1] const bit<8> KUNAI_FOO_BAR_X = 1;"},
		{"alternate", "KUNAI_FOO_BAR_X_ALT_OTHER", "const bit<8> KUNAI_FOO_BAR_X = 1;\n@kunai_dispatch_require[field=x, mask=1] const bit<8> KUNAI_FOO_BAR_X_ALT_OTHER = 2;"},
		{"value-only", "FOO_OPT_SPECIAL", "const bit<8> KUNAI_FOO_BAR_X = 1;\n@kunai_dispatch_require[field=x, mask=1] const bit<8> FOO_OPT_SPECIAL = 2;"},
		{"structural", "FOO_MAX_DEPTH", "const bit<8> KUNAI_FOO_BAR_X = 1;\n@kunai_dispatch_require[field=x, mask=1] const bit<8> FOO_MAX_DEPTH = 2;"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(altVocabFS(tc.decl), "vocab")
			if err == nil || !strings.Contains(err.Error(), tc.constName) || !strings.Contains(err.Error(), "has been removed") {
				t.Fatalf("Load error = %v, want removal error naming %q", err, tc.constName)
			}
		})
	}
}

func TestLoadAltDispatchWithoutBase(t *testing.T) {
	_, err := Load(altVocabFS(`
const bit<8> KUNAI_FOO_BAR_X_ALT = 2;
`), "vocab")
	if err == nil || !strings.Contains(err.Error(), "no base") {
		t.Errorf("expected 'no base' error, got %v", err)
	}
}

func TestLoadAltDispatchDuplicateValue(t *testing.T) {
	_, err := Load(altVocabFS(`
const bit<8> KUNAI_FOO_BAR_X = 1;
const bit<8> KUNAI_FOO_BAR_X_ALT = 1;
`), "vocab")
	if err == nil || !strings.Contains(err.Error(), "duplicates value") {
		t.Errorf("expected duplicate-value error, got %v", err)
	}
}

func TestLoadAltDispatchBitsMismatch(t *testing.T) {
	_, err := Load(altVocabFS(`
const bit<8> KUNAI_FOO_BAR_X = 1;
const bit<16> KUNAI_FOO_BAR_X_ALT = 2;
`), "vocab")
	if err == nil || !strings.Contains(err.Error(), "bit<") {
		t.Errorf("expected width-mismatch error, got %v", err)
	}
}

func TestLoadAltDispatchRejectsNumberedSuffix(t *testing.T) {
	_, err := Load(altVocabFS(`
const bit<8> KUNAI_FOO_BAR_X = 1;
const bit<8> KUNAI_FOO_BAR_X_ALT2 = 2;
`), "vocab")
	if err == nil || !strings.Contains(err.Error(), "_ALT_<NAME>") {
		t.Errorf("expected numbered-suffix rejection pointing at _ALT_<NAME>, got %v", err)
	}
}

// TestOptionRegionFault pins the one place the spec D-029 rule is
// decided: which bundled parsers skip a fault inside their declared
// region (ipv4, tcp, geneve), which fail (srv6, annotated), and which
// have no declared region at all (ipv6 / gtp extension chains).
func TestOptionRegionFault(t *testing.T) {
	specs, err := Load(protocols.FS, ".")
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"ipv4": true, "tcp": true, "geneve": true, "srv6": false, "ipv6": false, "gtp": false, "udp": false} {
		if _, got := specs[name].SkipsRegionFault(); got != want {
			t.Errorf("%s: SkipsRegionFault = %v, want %v", name, got, want)
		}
	}
	if _, ok := specs["srv6"].RegionLoopState(); !ok {
		t.Errorf("srv6: the segment walk is a declared region (it fails rather than skips)")
	}
	if specs["srv6"].OptionRegionFault != OnFaultFail {
		t.Errorf("srv6: OptionRegionFault = %q, want %q", specs["srv6"].OptionRegionFault, OnFaultFail)
	}
}

// TestOptionRegionAnnotationErrors: a bad on_fault value, and a region
// counted in elements left at the default skip, are load errors.
func TestOptionRegionAnnotationErrors(t *testing.T) {
	const counter = `
extern ParserCounter {
    ParserCounter();
    void set(in bit<8> value);
    void decrement(in bit<8> value);
    bool is_zero();
}
header foo_h { bit<8> n; bit<8> next; }
header seg_h { bit<32> v; }
`
	parser := func(ann string) string {
		return counter + ann + `
parser F(packet_in pkt, out foo_h h, out seg_h[4] segs) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 1)); transition walk; }
    state walk { transition select(pc.is_zero()) { true: accept; false: seg; } }
    state seg { pkt.extract(segs.next); pc.decrement(1); transition walk; }
}
`
	}
	for _, tc := range []struct{ ann, want string }{
		{"@kunai_option_region[on_fault=drop]", "must be `skip` or `fail`"},
		{"", "add @kunai_option_region[on_fault=fail]"},
		{"@kunai_option_region[on_fault=skip]", "add @kunai_option_region[on_fault=fail]"},
	} {
		fsys := fstest.MapFS{"vocab/foo.p4": &fstest.MapFile{Data: []byte(parser(tc.ann))}}
		_, err := Load(fsys, "vocab")
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: Load error = %v, want it to mention %q", tc.ann, err, tc.want)
		}
	}
	fsys := fstest.MapFS{"vocab/foo.p4": &fstest.MapFile{Data: []byte(parser("@kunai_option_region[on_fault=fail]"))}}
	if _, err := Load(fsys, "vocab"); err != nil {
		t.Errorf("on_fault=fail: %v", err)
	}
}

// TestOptionRegionAnnotationNeedsRegion: the annotation on a parser with
// no header-bounded region, or given twice, is a load error.
func TestOptionRegionAnnotationNeedsRegion(t *testing.T) {
	const plain = `
header foo_h { bit<8> a; }
%s
parser F(packet_in pkt, out foo_h h) { state start { pkt.extract(h); transition accept; } }
`
	for _, tc := range []struct{ ann, want string }{
		{"@kunai_option_region[on_fault=skip]", "no header-bounded region"},
		{"@kunai_option_region[on_fault=fail]\n@kunai_option_region[on_fault=fail]", "given twice"},
	} {
		fsys := fstest.MapFS{"vocab/foo.p4": &fstest.MapFile{Data: []byte(strings.Replace(plain, "%s", tc.ann, 1))}}
		if _, err := Load(fsys, "vocab"); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: Load error = %v, want it to mention %q", tc.ann, err, tc.want)
		}
	}
}

// TestOptionRegionByteMeasure pins each clause of the skip eligibility:
// every arm decrements the loop's counter by the bytes it consumes. The
// region's length is an expression over the primary header only when the
// entry state alone gives the counter its value (RegionLengthBytes).
func TestOptionRegionByteMeasure(t *testing.T) {
	const head = `
extern ParserCounter {
    ParserCounter();
    void set(in bit<8> value);
    void decrement(in bit<8> value);
    bool is_zero();
}
header foo_h { bit<8> n; bit<8> m; }
header opt_h { bit<8> kind; bit<8> length; bit<16> v; }
@kunai_variable_tail[len_field=length, scale=1, min_total=2]
header tail_h { bit<8> kind; bit<8> length; }
@kunai_variable_tail[len_field=length, scale=1]
header more_h { bit<8> kind; bit<8> length; }
const bit<8> FOO_MAX_DEPTH = 3;
parser F(packet_in pkt, out foo_h h, out opt_h o, out tail_h t, out more_h m) {
    ParserCounter() pc;
`
	walk := `
    state walk {
        transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) {
            (true, _):  accept;
            (false, 7): parse_opt;
            (false, _): reject;
        }
    }
`
	seeded := `    state start { pkt.extract(h); pc.set(((bit<8>)(h.n - 0)) << 5); transition walk; }
`
	for _, tc := range []struct {
		name, body, wantErr string
	}{
		{"bytes", seeded + walk + "    state parse_opt { pkt.extract(o); pc.decrement(4); transition walk; }\n}\n", ""},
		{"length that counts the tail", seeded + walk + "    state parse_opt { pkt.extract(t); pc.decrement(t.length); transition walk; }\n}\n", ""},
		{"length without the fixed part", seeded + walk + "    state parse_opt { pkt.extract(m); pc.decrement(m.length); transition walk; }\n}\n", "not counted in bytes"},
		{"stack push", seeded + walk + "    state parse_opt { pkt.extract(s.next); pc.decrement(4); transition walk; }\n}\n", ""},
		{"short decrement", seeded + walk + "    state parse_opt { pkt.extract(o); pc.decrement(3); transition walk; }\n}\n", "not counted in bytes"},
		{"field decrement", seeded + walk + "    state parse_opt { pkt.extract(o); pc.decrement(o.length); transition walk; }\n}\n", "not counted in bytes"},
		{"seeded late", "    state start { pkt.extract(h); transition prep; }\n    state prep { pc.set(((bit<8>)(h.n - 0)) << 5); transition walk; }\n" + walk + "    state parse_opt { pkt.extract(o); pc.decrement(4); transition walk; }\n}\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := head + tc.body
			if strings.Contains(src, "s.next") {
				src = strings.Replace(src, "out more_h m)", "out more_h m, out opt_h[4] s)", 1)
			}
			fsys := fstest.MapFS{"vocab/foo.p4": &fstest.MapFile{Data: []byte(src)}}
			specs, err := Load(fsys, "vocab")
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("Load: %v", err)
				}
				if loop, ok := specs["foo"].SkipsRegionFault(); !ok || specs["foo"].ParseStateMachine.States[loop].Name != "walk" {
					t.Errorf("SkipsRegionFault = %d, %v; want the walk state", loop, ok)
				}
				if got, want := specs["foo"].RegionLengthBytes() != nil, tc.name != "seeded late"; got != want {
					t.Errorf("RegionLengthBytes is the seed: %t; want %t", got, want)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("Load error = %v, want it to mention %q", err, tc.wantErr)
			}
		})
	}
}

// TestOptionRegionAnnotationSyntax: an unknown key, a missing on_fault,
// and a non-identifier value are load errors, on a parser that does have
// a byte-counted region (so no other check fires first).
func TestOptionRegionAnnotationSyntax(t *testing.T) {
	const region = `
extern ParserCounter {
    ParserCounter();
    void set(in bit<8> value);
    void decrement(in bit<8> value);
    bool is_zero();
}
header foo_h { bit<8> n; bit<8> m; }
ANN
parser F(packet_in pkt, out foo_h h) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set(((bit<8>)(h.n - 0)) << 5); transition walk; }
    state walk {
        transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) {
            (true, _):  accept;
            (false, 1): parse_nop;
            (false, _): reject;
        }
    }
    state parse_nop { pkt.advance(8); pc.decrement(1); transition walk; }
}
`
	load := func(ann string) error {
		fsys := fstest.MapFS{"vocab/foo.p4": &fstest.MapFile{Data: []byte(strings.Replace(region, "ANN", ann, 1))}}
		_, err := Load(fsys, "vocab")
		return err
	}
	if err := load("@kunai_option_region[on_fault=skip]"); err != nil {
		t.Fatalf("well-formed annotation: %v", err)
	}
	for _, tc := range []struct{ ann, want string }{
		{"@kunai_option_region[mode=fail]", "mode"},
		{"@kunai_option_region[on_fault=fail, x=1]", "x"},
		{"@kunai_option_region[on_fault=1]", "must be `skip` or `fail`"},
	} {
		if err := load(tc.ann); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: Load error = %v, want it to mention %q", tc.ann, err, tc.want)
		}
	}
}

// TestOptionRegionLengthFromLoopCounter: with two counters seeded in the
// entry state, the region's length is the seed of the counter the loop
// ends on, not the first one set.
func TestOptionRegionLengthFromLoopCounter(t *testing.T) {
	const src = `
extern ParserCounter {
    ParserCounter();
    void set(in bit<8> value);
    void decrement(in bit<8> value);
    bool is_zero();
}
header foo_h { bit<8> a; bit<8> b; }
parser F(packet_in pkt, out foo_h h) {
    ParserCounter() hl;
    ParserCounter() pc;
    state start {
        pkt.extract(h);
        hl.set(((bit<8>)(h.a - 0)) << 5);
        pc.set(((bit<8>)(h.b - 0)) << 5);
        transition walk;
    }
    state walk {
        transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) {
            (true, _):  accept;
            (false, 1): parse_nop;
            (false, _): reject;
        }
    }
    state parse_nop { pkt.advance(8); pc.decrement(1); transition walk; }
}
`
	specs, err := Load(fstest.MapFS{"vocab/foo.p4": &fstest.MapFile{Data: []byte(src)}}, "vocab")
	if err != nil {
		t.Fatal(err)
	}
	hl := specs["foo"].RegionLengthBytes()
	if hl == nil || hl.LenByteOff != 1 {
		t.Fatalf("RegionLengthBytes = %+v, want the seed of pc (field b at byte 1)", hl)
	}
}

// TestStackCapacityHoldsEveryPush: outside a declared region a stack must
// hold every entry the walk can push (1 + MAX_DEPTH for a looping push),
// since a push onto a full stack rejects (P-Extract-Stack-Full).
func TestStackCapacityHoldsEveryPush(t *testing.T) {
	const src = `
header foo_h { bit<8> next; }
header foo_ext_h { bit<8> len; bit<8> next_ext; }
const bit<8> FOO_MAX_DEPTH = 8;
parser F(packet_in pkt, out foo_h h, out foo_ext_h[CAP] exts) {
  state start { pkt.extract(h); transition parse_ext; }
  state parse_ext {
    pkt.extract(exts.next);
    transition select(exts.last.next_ext) { 0: accept; _: parse_ext; }
  }
}
`
	for cap, wantErr := range map[string]bool{"8": true, "9": false} {
		fsys := fstest.MapFS{"vocab/foo.p4": &fstest.MapFile{Data: []byte(strings.Replace(src, "CAP", cap, 1))}}
		_, err := Load(fsys, "vocab")
		if gotErr := err != nil && strings.Contains(err.Error(), "can push 9 entries onto exts but it holds 8"); gotErr != wantErr {
			t.Errorf("capacity %s: Load error = %v, want error %v", cap, err, wantErr)
		}
	}
}

func TestDispatchEquivalentForChainEndSelfValidating(t *testing.T) {
	foo := &ProtocolSpec{
		Name:     "foo",
		Fields:   []Field{{Name: "nxt", Bits: 8}, {Name: "end", Bits: 1}, {Name: "pad", Bits: 7}},
		requires: []Requirement{{Field: "nxt", Values: []uint64{1}}},
		Consts: []DispatchConst{
			{Parent: "foo", Type: DispatchNoCheck, Bool: true},
			{Parent: "mid", Type: DispatchNoCheck, Bool: true},
			{Parent: "bar", Type: DispatchNoCheck, Bool: true},
		},
		ChainEnd: &ChainEndConst{Name: "FOO_CHAIN_END_END", FieldName: "end", Bits: 1, Value: 1},
	}
	mid := &ProtocolSpec{
		Name:   "mid",
		Fields: []Field{{Name: "nxt", Bits: 8}},
	}
	bar := &ProtocolSpec{
		Name:   "bar",
		Fields: []Field{{Name: "nxt", Bits: 8}},
	}
	if got := foo.SelectDispatch("foo"); got == nil || got.Type != DispatchNoCheck {
		t.Fatalf("self edge = %+v, want plain NO_CHECK", got)
	}
	if eq, err := mid.DispatchEquivalentFor(foo, foo); err != nil || eq {
		t.Fatalf("mid.DispatchEquivalentFor(foo, foo) = (%v, %v); want (false, nil)", eq, err)
	}
	if eq, err := foo.DispatchEquivalentFor(foo, mid); err != nil || eq {
		t.Fatalf("foo.DispatchEquivalentFor(foo, mid) = (%v, %v); want (false, nil)", eq, err)
	}
	if eq, err := mid.DispatchEquivalentFor(foo, bar); err != nil || !eq {
		t.Fatalf("mid.DispatchEquivalentFor(foo, bar) = (%v, %v); want (true, nil)", eq, err)
	}
}

// TestAnnotationsWithoutStateMachine loads every annotation on a parser that
// only extracts its primary header, which has no ParseStateMachine.
func TestAnnotationsWithoutStateMachine(t *testing.T) {
	const headers = `
header foo_h { bit<8> next; bit<8> n; }
header o_h { bit<8> k; bit<8> len; }
`
	const tail = "@kunai_variable_tail[len_field=len, scale=1] @kunai_writeback[source=k, parent=foo.next] header o_h"
	const stack = "@kunai_layout[after=primary] @kunai_stack_count[field=n, offset=1] out o_h[4] s"
	for _, tc := range []struct{ name, headers, before, param, wantErr string }{
		{"stack count", headers, "", ", " + stack, ""},
		{"stack count and a depth", headers, "const bit<8> FOO_MAX_DEPTH = 3;", ", " + stack, ""},
		{"stack count of entries with a tail and a write-back", strings.Replace(headers, "header o_h", tail, 1), "", ", " + stack, ""},
		{"stack count without a layout", headers, "", ", @kunai_stack_count[field=n] out o_h[4] s", "has no @kunai_layout annotation"},
		{"layout", headers, "", ", @kunai_layout[after=primary] out o_h[4] s", ""},
		{"tail and write-back of an aux", strings.Replace(headers, "header o_h", tail, 1), "", ", out o_h o", ""},
		{"option segment", headers, "@kunai_option_segment[name=tlv]", "", ""},
		{"option region", headers, "@kunai_option_region[on_fault=fail]", "", "with no header-bounded region"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := tc.headers + tc.before + "\nparser F(packet_in pkt, out foo_h h" + tc.param + ") { state start { pkt.extract(h); transition accept; } }"
			specs, err := Load(fstest.MapFS{"vocab/foo.p4": {Data: []byte(src)}}, "vocab")
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			foo := specs["foo"]
			if foo.ParseStateMachine != nil {
				t.Fatal("the parser has a state machine; the test needs one without")
			}
			if strings.Contains(tc.param, stack) {
				if cnt := foo.StackCounts["s"]; cnt == nil || *cnt != (StackCountSpec{ByteOff: 1, Addend: 1}) {
					t.Errorf("StackCounts[s] = %+v, want n + 1", cnt)
				}
			}
		})
	}
}

// TestOptionKinds pins the kinds that make an aux an option of the walk:
// those of the cases that can lead to its states, whether the aux is
// extracted there or found by the kind byte.
func TestOptionKinds(t *testing.T) {
	src := `
header foo_h { bit<8> a; }
header o_h { bit<8> k; bit<8> len; }
parser F(packet_in pkt, out foo_h h, out o_h one, out o_h two, out o_h skipped, out o_h rest) {
    state start { pkt.extract(h); transition walk; }
    state walk { transition select(pkt.lookahead<bit<8>>()) {
        0: accept; 1: parse_one; 2: parse_two; 3: again; 4: parse_skipped; 5: parse_skipped; 1: parse_skipped; default: parse_rest; } }
    state parse_one { pkt.extract(one); transition walk; }
    state parse_two { pkt.extract(two); transition walk; }
    state again { pkt.extract(two); transition walk; }
    state parse_skipped { pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3); transition walk; }
    state parse_rest { pkt.extract(rest); transition walk; }
}`
	specs, err := Load(fstest.MapFS{"vocab/foo.p4": {Data: []byte(src)}}, "vocab")
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]struct {
		kinds    []uint64
		recorded bool
	}{
		"one":     {[]uint64{1}, false},
		"two":     {[]uint64{2, 3}, true},
		"skipped": {[]uint64{4, 5}, false},
		"rest":    {nil, true},
	} {
		l := specs["foo"].ParseStateMachine.AuxLayouts[name]
		if !slices.Equal(l.Kinds, want.kinds) || l.Recorded != want.recorded || l.IsDynamicEligible == want.recorded {
			t.Errorf("%s: kinds %v, recorded %t, by kind %t; want %+v", name, l.Kinds, l.Recorded, l.IsDynamicEligible, want)
		}
	}
}

// TestParserWithoutAccept: a parser that rejects every packet is refused;
// the kernel would refuse the filter for its unreachable code. The faults of
// a region reject here, or the walk could end in one.
func TestParserWithoutAccept(t *testing.T) {
	for name, states := range map[string]string{
		"reject": `state start { pkt.extract(h); transition reject; }`,
		"accept in a case no packet takes": `state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero()) { _: reject; true: accept; false: step; } }
    state step { pkt.advance(8); pc.decrement(1); transition walk; }`,
		"accept in a state no packet reaches": `state start { pkt.extract(h); transition select(h.n) { _: reject; 1: other; } }
    state other { transition accept; }`,
	} {
		_, err := Load(fstest.MapFS{"vocab/foo.p4": {Data: []byte("header foo_h { bit<8> n; }\n" + parserCounterExtern + `@kunai_option_region[on_fault=fail]
parser P(packet_in pkt, out foo_h h) {
    ParserCounter() pc;
    ` + states + `
}`)}}, "vocab")
		if err == nil || !strings.Contains(err.Error(), `no packet leads parser "P" to accept`) {
			t.Errorf("%s: err = %v, want a refusal", name, err)
		}
	}
}

// TestExitBeforePrimaryHeader: a walk that can end without a reject before it
// has consumed the bytes of the primary header is refused, whatever ends it.
func TestExitBeforePrimaryHeader(t *testing.T) {
	for _, tc := range []struct{ name, params, states, refused string }{
		{"nothing consumed", "", `state start { transition accept; }`, `state "start" after 0 bytes`},
		{"a shorter header", ", out x_h x", `state start { pkt.extract(x); transition accept; }`, `state "start" after 1 bytes`},
		{"a shorter advance", "", `state start { pkt.advance(8); transition accept; }`, `state "start" after 1 bytes`},
		{"one path only", ", out x_h x", `state start { pkt.extract(x); pc.set((bit<8>)(x.n + 0)); transition select(pc.is_zero()) { true: accept; default: more; } }
    state more { pkt.extract(h); transition accept; }`, `state "start" after 1 bytes`},
		{"a region whose faults are skipped", ", out x_h x", `state start { pkt.extract(x); pc.set((bit<8>)(x.n + 0)); transition walk; }
    state walk { transition select(pc.is_zero()) { true: reject; false: reject; } }`, `state "walk" after 1 bytes`},
		{"the depth limit", "", `state start { pkt.advance(8); transition select(pkt.lookahead<bit<8>>()) { 1: start; default: last; } }
    state last { pkt.extract(h); transition accept; }`, `state "start" after 1 bytes`},
		{"a shorter header, then a reject", ", out x_h x", `state start { pkt.extract(x); transition select(x.n) { 1: more; default: reject; } }
    state more { pkt.extract(h); transition accept; }`, ""},
		{"another header of the same length", ", out y_h y", `state start { pkt.extract(y); transition accept; }`, ""},
		{"an advance over the primary header", "", `state start { pkt.advance(16); transition accept; }`, ""},
		{"an advance by a peeked length behind its byte", "", `state start { pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3); transition accept; }`, ""},
	} {
		_, err := Load(fstest.MapFS{"vocab/foo.p4": {Data: []byte(`header foo_h { bit<16> word; }
header x_h { bit<8> n; }
header y_h { bit<8> n; bit<8> m; }
` + parserCounterExtern + `parser P(packet_in pkt, out foo_h h` + tc.params + `) {
    ParserCounter() pc;
    ` + tc.states + `
}`)}}, "vocab")
		if tc.refused == "" && err != nil || tc.refused != "" && (err == nil || !strings.Contains(err.Error(), `parser "P" can end in `+tc.refused+", but foo_h has 2")) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.refused)
		}
	}
}

// TestSelfValidatingBySelect: a parser validates itself when its first
// select requires a value of a field of the header at the start of the
// layer; a case no packet takes says nothing, nor does a byte that a
// write-back replaced.
func TestSelfValidatingBySelect(t *testing.T) {
	for _, tc := range []struct {
		body, cases string
		want        []Requirement
	}{
		{"pkt.extract(h);", "transition select(h.n) { 1: accept; default: reject; }", []Requirement{{"n", []uint64{1}}}},
		{"pkt.extract(h);", "transition select(h.n) { 1: accept; _: reject; default: accept; }", []Requirement{{"n", []uint64{1}}}},
		{"pkt.extract(h);", "transition select(h.n) { _: accept; default: accept; }", nil},
		{"pkt.extract(h);", "transition select(h.n) { _: accept; default: reject; }", nil},
		{"pkt.extract(h);", "transition select(h.n) { default: accept; 1: reject; }", nil},
		{"pkt.extract(h); pkt.extract(h);", "transition select(h.n) { 1: accept; default: reject; }", nil},
		{"pkt.extract(h); pkt.extract(a);", "transition select(a.n) { 1: accept; default: reject; }", nil},
		{"pkt.extract(h); pkt.extract(a);", "transition select(h.n) { 1: accept; default: reject; }", []Requirement{{"n", []uint64{1}}}},
		{"pkt.extract(h);", "transition select(h.n, h.v) { (1, _): accept; (_, 1): accept; (_, _): reject; default: accept; }", nil},
		{"pkt.extract(h); pkt.extract(w);", "transition select(h.n) { 1: accept; default: reject; }", nil},
		{"pkt.extract(h); pkt.extract(w);", "transition select(h.n, h.v) { (1, 2): accept; default: reject; }", []Requirement{{"v", []uint64{2}}}},
	} {
		v, err := Load(fstest.MapFS{"vocab/foo.p4": {Data: []byte("header foo_h { bit<8> n; bit<8> v; }\n@kunai_writeback[source=k, parent=foo.n]\nheader w_h { bit<8> k; }\nparser P(packet_in pkt, out foo_h h, out foo_h a, out w_h w) { state start { " + tc.body + tc.cases + " } }")}}, "vocab")
		if err != nil {
			t.Fatal(err)
		}
		foo := v["foo"]
		if got := foo.Requires(); foo.IsSelfValidating() != (tc.want != nil) || fmt.Sprint(got) != fmt.Sprint(tc.want) {
			t.Errorf("%s %s: self-validating = %v, Requires() = %v, want %v", tc.body, tc.cases, foo.IsSelfValidating(), got, tc.want)
		}
	}
}

// TestStateNoPacketReaches: a vocabulary loads although the state that fills
// a stack, owns it or walks the region is one that no packet reaches.
func TestStateNoPacketReaches(t *testing.T) {
	const (
		skip   = `pc.decrement((bit<8>)pkt.lookahead<bit<16>>()[7:0]); pkt.advance(((bit<32>)pkt.lookahead<bit<16>>()[7:0]) << 3); transition walk;`
		start  = `ParserCounter() pc; state start { pkt.extract(h); pc.set((bit<8>)(h.n + 0)); `
		option = ` state parse_o { ` + skip + ` } `
	)
	for name, parser := range map[string]string{
		"push": `parser P(packet_in pkt, out foo_h h, out o_h[1] s) {
    state start { pkt.extract(h); transition select(h.n) { 1: accept; 1: push; default: accept; } }
    state push { pkt.extract(s.next); transition accept; } }`,
		"owner of a stack": `parser P(packet_in pkt, out foo_h h, out o_h o, out o_h[1] s) { ` + start + `transition walk; }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 1): skip; (false, 1): parse_o; (false, _): skip; } }
    state skip { ` + skip + ` }` + option + `}`,
		"region": `@kunai_option_region[on_fault=skip] parser P(packet_in pkt, out foo_h h, out o_h o) { ` + start + `transition select(h.n) { 1: accept; 1: walk; default: accept; } }
    state walk { transition select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, _): parse_o; } }` + option + `}`,
	} {
		if _, err := Load(fstest.MapFS{"vocab/foo.p4": {Data: []byte("header foo_h { bit<8> n; }\nheader o_h { bit<8> kind; bit<8> length; }\n" + parserCounterExtern + parser)}}, "vocab"); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestLoopBodyEnteredFromOutside: a loop runs its other states in its
// callback, so no other path may enter one of them.
func TestLoopBodyEnteredFromOutside(t *testing.T) {
	for _, tc := range []struct{ name, states, want string }{
		{"from the entry state", `state start { pkt.extract(h); transition select(h.n) { 1: more; default: walk; } }
    state walk { transition select(pkt.lookahead<bit<8>>()) { 1: more; default: accept; } }
    state more { pkt.extract(o); transition walk; }`, `state "more" belongs to the loop of state "walk" and is also entered from state "start"`},
		{"by the parser's start", `state start { pkt.extract(h); transition walk; }
    state walk { transition select(pkt.lookahead<bit<8>>()) { 1: start; default: accept; } }`, `the parser starts in state "start", which the loop of state "walk" also runs`},
		{"in a case no packet takes", `state start { pkt.extract(h); transition select(h.n) { _: walk; 1: more; } }
    state walk { transition select(pkt.lookahead<bit<8>>()) { 1: more; default: accept; } }
    state more { pkt.extract(o); transition walk; }`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(fstest.MapFS{"vocab/foo.p4": {Data: []byte(`header foo_h { bit<8> n; }
header o_h { bit<8> v; }
parser P(packet_in pkt, out foo_h h, out o_h o) {
    ` + tc.states + `
}`)}}, "vocab")
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

// TestOwnedStackNeedsLengthField: the option's `length` field counts the
// entries behind it, so an option without one is refused.
func TestOwnedStackNeedsLengthField(t *testing.T) {
	for _, tc := range []struct {
		fields string
		off    int // of the length, -1 when refused
	}{
		{"bit<8> kind; bit<8> length;", 1},
		{"bit<8> kind; bit<8> flags; bit<8> length;", 2},
		{"bit<8> kind; bit<8> len;", -1},
		{"bit<8> kind; bit<16> length;", -1},
		{"bit<4> kind; bit<8> length; bit<4> flags;", -1},
	} {
		field := "length"
		if !strings.Contains(tc.fields, field) {
			field = "len"
		}
		if strings.Contains(tc.fields, "bit<16>") || strings.Contains(tc.fields, "bit<4>") {
			field = "l"
			tc.fields += " bit<8> l;"
		}
		specs, err := Load(fstest.MapFS{"vocab/foo.p4": {Data: []byte(`header foo_h { bit<8> n; }
header a_h { ` + tc.fields + ` }
header b_h { bit<8> v; }
parser P(packet_in pkt, out foo_h h, out a_h a, out b_h[4] blocks) {
    state start { pkt.extract(h); transition walk; }
    state walk { transition select(pkt.lookahead<bit<8>>()) { 1: parse_a; default: accept; } }
    state parse_a { pkt.extract(a); pkt.advance(((bit<32>)(a.` + field + ` - 2)) << 3); transition walk; }
}`)}}, "vocab")
		if tc.off < 0 {
			if err == nil || !strings.Contains(err.Error(), "has no byte-aligned `bit<8> length` field") {
				t.Errorf("%s: err = %v, want the missing length", tc.fields, err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if got := specs["foo"].ParseStateMachine.StackRefs["blocks"].OwnerLenByteOff; got != tc.off {
			t.Errorf("%s: length at byte %d, want %d", tc.fields, got, tc.off)
		}
	}
}

// TestOwnerExtractedWithoutItsStack: every state that extracts the option
// must step over the entries behind it, or they lie in what follows.
func TestOwnerExtractedWithoutItsStack(t *testing.T) {
	_, err := Load(fstest.MapFS{"vocab/foo.p4": {Data: []byte(`header foo_h { bit<8> n; }
header a_h { bit<8> kind; bit<8> length; }
header b_h { bit<8> v; }
parser P(packet_in pkt, out foo_h h, out a_h a, out b_h[4] blocks) {
    state start { pkt.extract(h); transition walk; }
    state walk { transition select(pkt.lookahead<bit<8>>()) { 1: parse_a; 2: bare; default: accept; } }
    state parse_a { pkt.extract(a); pkt.advance(((bit<32>)(a.length - 2)) << 3); transition walk; }
    state bare { pkt.extract(a); transition walk; }
}`)}}, "vocab")
	const want = `state "bare" extracts option "a" without skipping the entries of stack "blocks" behind it, as state "parse_a" does`
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("err = %v, want it to contain %q", err, want)
	}
}

// TestCountedPushWalk: a field of the primary header is the element count
// of a pushed stack only when the parser pushes exactly that many entries.
// Any other stack is counted by its pushes and must hold all of them.
func TestCountedPushWalk(t *testing.T) {
	const walk = `header foo_h { bit<8> next; bit<8> n; }
header seg_h { bit<8> k; bit<8> len; }
` + parserCounterExtern + `const bit<8> FOO_MAX_DEPTH = 4;
@kunai_option_region[on_fault=fail]
parser P(packet_in pkt, out foo_h h, out seg_h[4] s) {
    ParserCounter() pc;
    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 1)); transition walk; }
    state walk { transition select(pc.is_zero()) { true: accept; false: push; } }
    state push { pkt.extract(s.next); pc.decrement(1); transition walk; }
}`
	for _, tc := range []struct {
		name, from, to string
		counted        bool
	}{
		{"the counter alone", "", "", true},
		{"the entry state rejects some packets", "transition walk; }\n    state walk", "transition select(h.next) { 4: walk; default: reject; } }\n    state walk", true},
		{"the entry state accepts some packets", "transition walk; }\n    state walk", "transition select(h.next) { 4: accept; default: walk; } }\n    state walk", false},
		{"counter changed in the entry state", "(h.n + 1));", "(h.n + 1)); pc.decrement(1);", false},
		{"the loop tests another counter", "ParserCounter() pc;\n    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 1)); transition walk; }\n    state walk { transition select(pc.", "ParserCounter() pc;\n    ParserCounter() other;\n    state start { pkt.extract(h); pc.set((bit<8>)(h.n + 1)); transition walk; }\n    state walk { transition select(other.", false},
		{"end marker", "select(pc.is_zero()) { true: accept; false: push; }", "select(pc.is_zero(), pkt.lookahead<bit<8>>()) { (true, _): accept; (false, 0): accept; (false, _): push; }", false},
		{"entries checked", "pc.decrement(1); transition walk;", "pc.decrement(1); transition select(s.last.k) { 1: walk; default: reject; }", false},
		{"bytes between the entries", "pc.decrement(1);", "pc.decrement(1); pkt.advance(8);", false},
		{"counter in steps of two", "pc.decrement(1);", "pc.decrement(2);", false},
		{"entries with a tail", "header seg_h", "@kunai_variable_tail[len_field=len, scale=1]\nheader seg_h", false},
		{"entries written back", "header seg_h", "@kunai_writeback[source=k, parent=foo.next]\nheader seg_h", false},
		{"depth below the capacity", "seg_h[4]", "seg_h[5]", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := strings.Replace(walk, tc.from, tc.to, 1)
			if tc.from != "" && src == walk {
				t.Fatal("the variant changes nothing")
			}
			load := func(src string) (*ProtocolSpec, error) {
				specs, err := Load(fstest.MapFS{"vocab/foo.p4": {Data: []byte(src)}}, "vocab")
				return specs["foo"], err
			}
			foo, err := load(src)
			if !tc.counted && tc.from != "seg_h[4]" {
				if err == nil || !strings.Contains(err.Error(), "the parser can push 5 entries onto s but it holds 4") {
					t.Fatalf("err = %v, want the capacity error", err)
				}
				foo, err = load(strings.Replace(src, "seg_h[4]", "seg_h[5]", 1))
			}
			if err != nil {
				t.Fatal(err)
			}
			_, _, tail := foo.AuxWalkSegmentTail()
			if cnt := foo.StackCounts["s"]; (cnt != nil) != tc.counted || tail != tc.counted {
				t.Errorf("StackCounts[s] = %+v, layer end by the count: %t; want both: %t", cnt, tail, tc.counted)
			}
			if tc.counted && *foo.StackCounts["s"] != (StackCountSpec{ByteOff: 1, Addend: 1}) {
				t.Errorf("StackCounts[s] = %+v, want n + 1", *foo.StackCounts["s"])
			}
		})
	}
}
