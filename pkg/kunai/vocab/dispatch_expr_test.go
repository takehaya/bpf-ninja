package vocab

import (
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

func TestLoadBoolDispatchExprRangeAndMultiField(t *testing.T) {
	fs := fstest.MapFS{
		"vocab/eth.p4": &fstest.MapFile{Data: []byte(`
header eth_h { bit<48> dst; bit<48> src; bit<16> ethertype; }
parser EthParser(packet_in pkt, out eth_h hdr) { state start { pkt.extract(hdr); transition accept; } }
`)},
		"vocab/vlan.p4": &fstest.MapFile{Data: []byte(`
header vlan_h { bit<16> tci; bit<16> ethertype; }
const bit<16> KUNAI_VLAN_ETH_ETHERTYPE = 0x8100;
parser VlanParser(packet_in pkt, out vlan_h hdr) { state start { pkt.extract(hdr); transition accept; } }
`)},
		"vocab/llc.p4": &fstest.MapFile{Data: []byte(`
header llc_h { bit<8> dsap; bit<8> ssap; bit<8> ctrl; }
const tuple<bit<8>, bit<8>> LLC_OPT_RAW_IPX = { 0xFF, 0xFF };
const bool KUNAI_LLC_ETH  = eth.ethertype <= 0x05DC;
const bool KUNAI_LLC_VLAN = vlan.ethertype <= 0x05DC;
parser LlcParser(packet_in pkt, out llc_h hdr) {
    state start {
        pkt.extract(hdr);
        transition select(hdr.dsap, hdr.ssap) {
            LLC_OPT_RAW_IPX: reject;
            default:         accept;
        }
    }
}
`)},
		"vocab/snap.p4": &fstest.MapFile{Data: []byte(`
header snap_h { bit<24> oui; bit<16> pid; }
const bool KUNAI_SNAP_LLC = llc.dsap == 0xAA && llc.ssap == 0xAA && llc.ctrl == 0x03;
parser SnapParser(packet_in pkt, out snap_h hdr) { state start { pkt.extract(hdr); transition accept; } }
`)},
		"vocab/ipv4.p4": &fstest.MapFile{Data: []byte(`
header ipv4_h { bit<8> ver_ihl; bit<8> tos; bit<16> total_len; }
const bit<16> KUNAI_IPV4_ETH_ETHERTYPE = 0x0800;
const bool KUNAI_IPV4_SNAP = snap.oui == 0x000000 && snap.pid == 0x0800;
parser Ipv4Parser(packet_in pkt, out ipv4_h hdr) { state start { pkt.extract(hdr); transition accept; } }
`)},
		"vocab/cdp.p4": &fstest.MapFile{Data: []byte(`
header cdp_h { bit<8> ver; bit<8> ttl; }
const bool KUNAI_CDP_SNAP = snap.oui == 0x00000C && snap.pid == 0x0800;
parser CdpParser(packet_in pkt, out cdp_h hdr) { state start { pkt.extract(hdr); transition accept; } }
`)},
	}
	specs, err := Load(fs, "vocab")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	// eth/llc and vlan/llc both check -16 bits from parent end with [0, 0x05DC]: equivalent!
	eq, err := specs["eth"].DispatchEquivalentFor(specs["llc"], specs["vlan"])
	if err != nil || !eq {
		t.Errorf("eth.DispatchEquivalentFor(llc, vlan) = (%v, %v); want (true, nil)", eq, err)
	}
	snapDC := specs["snap"].SelectDispatchConst("llc")
	if snapDC == nil || !slices.Equal(snapDC.ReferencedFields(), []string{"dsap", "ssap", "ctrl"}) {
		t.Errorf("snap.ReferencedFields = %v", snapDC.ReferencedFields())
	}
	// ipv4 and cdp share snap.pid == 0x0800 but disagree on snap.oui (0x000000 vs 0x00000C),
	// so Load must succeed without false collision.
	if specs["cdp"].SelectDispatchConst("snap") == nil {
		t.Fatal("missing cdp dispatch under snap")
	}
}

func TestLoadBoolDispatchExprCollisions(t *testing.T) {
	baseEth := `
header eth_h { bit<48> dst; bit<48> src; bit<16> ethertype; }
parser EthParser(packet_in pkt, out eth_h hdr) { state start { pkt.extract(hdr); transition accept; } }
`
	cases := []struct {
		name    string
		a, b    string
		wantErr string
	}{
		{
			name:    "range_overlaps_scalar",
			a:       `const bool KUNAI_AAA_ETH = eth.ethertype <= 0x05DC;`,
			b:       `const bit<16> KUNAI_BBB_ETH_ETHERTYPE = 0x0500;`,
			wantErr: `claims eth.ethertype == 1280`,
		},
		{
			name:    "range_disjoint_scalar",
			a:       `const bool KUNAI_AAA_ETH = eth.ethertype <= 0x05DC;`,
			b:       `const bit<16> KUNAI_BBB_ETH_ETHERTYPE = 0x0800;`,
			wantErr: "",
		},
		{
			name:    "mask_disjoint",
			a:       `const bool KUNAI_AAA_ETH = (eth.ethertype & 0x0001) == 0x0001 && eth.ethertype <= 0x0100;`,
			b:       `const bool KUNAI_BBB_ETH = (eth.ethertype & 0x0001) == 0x0000 && eth.ethertype <= 0x0100;`,
			wantErr: "",
		},
		{
			name:    "mask_and_range_overlap",
			a:       `const bool KUNAI_AAA_ETH = (eth.ethertype & 0x0001) == 0x0001 && eth.ethertype >= 10 && eth.ethertype <= 20;`,
			b:       `const bool KUNAI_BBB_ETH = (eth.ethertype & 0x0003) == 0x0003 && eth.ethertype >= 10 && eth.ethertype <= 20;`,
			wantErr: `claims eth.ethertype == 11`,
		},
		{
			name:    "mask_ne_disjoint",
			a:       `const bool KUNAI_AAA_ETH = (eth.ethertype & 0x0003) == 0x0000;`,
			b:       `const bool KUNAI_BBB_ETH = (eth.ethertype & 0x0003) != 0x0000;`,
			wantErr: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := fstest.MapFS{
				"vocab/eth.p4": &fstest.MapFile{Data: []byte(baseEth)},
				"vocab/aaa.p4": &fstest.MapFile{Data: []byte("header aaa_h { bit<8> x; }\n" + tc.a + "\nparser A(packet_in pkt, out aaa_h h) { state start { pkt.extract(h); transition accept; } }\n")},
				"vocab/bbb.p4": &fstest.MapFile{Data: []byte("header bbb_h { bit<8> x; }\n" + tc.b + "\nparser B(packet_in pkt, out bbb_h h) { state start { pkt.extract(h); transition accept; } }\n")},
			}
			_, err := Load(fs, "vocab")
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("Load unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("Load err = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestLoadBoolDispatchExprRejects(t *testing.T) {
	parent := `
header par_h { bit<8> a; bit<16> b; bit<48> mac; }
parser P(packet_in pkt, out par_h h) { state start { pkt.extract(h); transition accept; } }
`
	cases := []struct {
		name string
		decl string
		want string
	}{
		{"missing_kunai_prefix", `const bool FOO_PAR = par.a == 1;`, "prefix it with KUNAI_"},
		{"extra_field_suffix", `const bool KUNAI_FOO_PAR_A = par.a == 1;`, "must be named KUNAI_FOO_<PARENT>"},
		{"wrong_parent_in_expr", `const bool KUNAI_FOO_PAR = foo.x == 1;`, `dispatches from parent "par"`},
		{"unknown_parent_field", `const bool KUNAI_FOO_PAR = par.nope == 1;`, "unknown field par.nope"},
		{"field_too_wide", `const bool KUNAI_FOO_PAR = par.mac == 1;`, "48 bits (max 32)"},
		{"value_overflow", `const bool KUNAI_FOO_PAR = par.a == 300;`, "does not fit par.a bit<8>"},
		{"unsigned_lt_zero", `const bool KUNAI_FOO_PAR = par.a < 0;`, "always false"},
		{"gt_max", `const bool KUNAI_FOO_PAR = par.a > 255;`, "always false"},
		{"zero_mask", `const bool KUNAI_FOO_PAR = (par.a & 0) == 0;`, "must be non-zero"},
		{"val_outside_mask", `const bool KUNAI_FOO_PAR = (par.a & 0x0F) == 0x10;`, "sets bits outside the mask"},
		{"ordered_on_mask", `const bool KUNAI_FOO_PAR = (par.a & 0x0F) < 2;`, "supports only '==' and '!=' on masked fields"},
		{"unsatisfiable", `const bool KUNAI_FOO_PAR = par.a >= 10 && par.a <= 5;`, "unsatisfiable"},
		{"tautology", `const bool KUNAI_FOO_PAR = par.a >= 0 && par.a <= 255;`, "matches unconditionally"},
		{"bool_literal_no_check", `const bool KUNAI_FOO_PAR = true;`, "KUNAI_FOO_PAR_NO_CHECK = true"},
		{"kunai_tuple_const", `const tuple<bit<16>, bit<16>> KUNAI_FOO_PAR_B = { 0, 10 };`, "cannot have tuple type"},
		{"tuple_max_depth", `const tuple<bit<8>> FOO_MAX_DEPTH = { 8 };`, "MAX_DEPTH const \"FOO_MAX_DEPTH\" must be bit<N>, got tuple"},
		{"field_to_field", `const bool KUNAI_FOO_PAR = par.a == par.b;`, "cannot compare two parent fields"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := fstest.MapFS{
				"vocab/par.p4": &fstest.MapFile{Data: []byte(parent)},
				"vocab/foo.p4": &fstest.MapFile{Data: []byte("header foo_h { bit<8> x; }\n" + tc.decl + "\nparser F(packet_in pkt, out foo_h h) { state start { pkt.extract(h); transition accept; } }\n")},
			}
			_, err := Load(fs, "vocab")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Load err = %v, want substring %q", err, tc.want)
			}
		})
	}
}
