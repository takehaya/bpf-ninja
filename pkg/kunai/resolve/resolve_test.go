package resolve

import (
	"strings"
	"testing"
	"testing/fstest"

	"github.com/takehaya/bpf-ninja/pkg/kunai/ast"
	"github.com/takehaya/bpf-ninja/pkg/kunai/dslvocab"
	xdphost "github.com/takehaya/bpf-ninja/pkg/kunai/host/xdp"
	"github.com/takehaya/bpf-ninja/pkg/kunai/ir"
	"github.com/takehaya/bpf-ninja/pkg/kunai/parser"
	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab"
	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab/p4lite"
)

func loadVocab(t *testing.T) map[string]*vocab.ProtocolSpec {
	t.Helper()
	v, err := dslvocab.Bundled()
	if err != nil {
		t.Fatalf("load vocab: %v", err)
	}
	return v
}

// xdpTestActions points at the canonical XDP action map shipped by
// the host/xdp adapter so this test keeps its action symbols in sync
// with what real hosts use. Tests that exercise `where action == XDP_*`
// atoms pass it to resolveOK / resolveErr; non-action tests pass nil
// so action atoms are rejected.
var xdpTestActions = xdphost.Actions

func resolveOK(t *testing.T, expr string, actions map[string]int32) *ir.Program {
	t.Helper()
	f, err := parser.Parse(expr, "t.dsl", reservedFromActions(actions))
	if err != nil {
		t.Fatalf("parse(%q): %v", expr, err)
	}
	p, err := Resolve(f, loadVocab(t), actions)
	if err != nil {
		t.Fatalf("resolve(%q): %v", expr, err)
	}
	return p
}

func resolveErr(t *testing.T, expr string, actions map[string]int32, wantContains string) {
	t.Helper()
	f, err := parser.Parse(expr, "t.dsl", reservedFromActions(actions))
	if err != nil {
		t.Fatalf("parse(%q): %v", expr, err)
	}
	_, err = Resolve(f, loadVocab(t), actions)
	if err == nil {
		t.Fatalf("resolve(%q): expected error", expr)
	}
	if wantContains != "" && !strings.Contains(err.Error(), wantContains) {
		t.Errorf("resolve(%q) error = %v; want contains %q", expr, err, wantContains)
	}
}

// reservedFromActions mirrors kunai.Compile's auto-derivation: parser
// gets a label-rejection set built from action map keys. Lives in
// the test rather than as a kunai-package export because resolve is
// below the kunai-package layer in the import graph.
func reservedFromActions(actions map[string]int32) map[string]bool {
	if actions == nil {
		return nil
	}
	out := make(map[string]bool, len(actions))
	for k := range actions {
		out[k] = true
	}
	return out
}

func TestResolveSimpleChain(t *testing.T) {
	p := resolveOK(t, "eth/ipv4/tcp", nil)
	if len(p.Layers) != 3 {
		t.Fatalf("layers==%d", len(p.Layers))
	}
	if p.Layers[0].Spec.Name != "eth" {
		t.Errorf("layer0 = %q", p.Layers[0].Spec.Name)
	}
	if p.Layers[0].Dispatch != nil {
		t.Errorf("root layer should have no dispatch: %+v", p.Layers[0].Dispatch)
	}
	ipv4Dispatch := p.Layers[1].Dispatch
	if ipv4Dispatch == nil || ipv4Dispatch.Const.Name != "KUNAI_IPV4_ETH_ETHERTYPE" || ipv4Dispatch.Const.Value != 0x0800 {
		t.Errorf("ipv4 dispatch = %+v", ipv4Dispatch)
	}
	tcpDispatch := p.Layers[2].Dispatch
	if tcpDispatch == nil || tcpDispatch.Const.Name != "KUNAI_TCP_IPV4_PROTOCOL" || tcpDispatch.Const.Value != 6 {
		t.Errorf("tcp dispatch = %+v", tcpDispatch)
	}
}

func TestChainRootWarning(t *testing.T) {
	// Standard L2 entry (root == eth) must NOT raise a warning.
	p := resolveOK(t, "eth/ipv4/tcp", nil)
	if len(p.Warnings) != 0 {
		t.Errorf("eth/ipv4/tcp: unexpected warnings: %v", p.Warnings)
	}

	// Bare non-eth root SHOULD warn. The chain itself still resolves
	// — non-eth roots are valid for tunnels / raw-IP capture, just
	// rarely what users mean.
	p2 := resolveOK(t, "tcp", nil)
	if len(p2.Warnings) == 0 {
		t.Fatalf("tcp: expected chain root warning, got none")
	}
	if !strings.Contains(p2.Warnings[0], "chain root") || !strings.Contains(p2.Warnings[0], "eth") {
		t.Errorf("warning message lacks expected substrings: %q", p2.Warnings[0])
	}

	// ipv4-root (without eth) is the canonical "I forgot eth/" case
	// and must also warn.
	p3 := resolveOK(t, "ipv4/tcp", nil)
	if len(p3.Warnings) == 0 {
		t.Fatalf("ipv4/tcp: expected chain root warning, got none")
	}
}

func TestChainRootWarningPayload(t *testing.T) {
	v := loadVocab(t)
	opts := Options{PacketStartsAtPayload: true}
	actions := map[string]int32{"SK_DROP": 0, "SK_PASS": 1}

	for _, expr := range []string{"tcp", "ipv4/tcp", "where action == SK_PASS"} {
		f, err := parser.Parse(expr, "t.dsl", reservedFromActions(actions))
		if err != nil {
			t.Fatalf("parse(%q): %v", expr, err)
		}
		p, err := ResolveWithOptions(f, v, actions, opts)
		if err != nil {
			t.Fatalf("resolve(%q): %v", expr, err)
		}
		if len(p.Warnings) != 0 {
			t.Errorf("%q with PacketStartsAtPayload: unexpected warnings: %v", expr, p.Warnings)
		}
	}
}

// TestQuantifiedLayerReferences pins D-003 / D-013 / D-018 at the
// resolver: an unlabelled reference to a layer that may repeat is
// ambiguous, a label binds it, and a quantified layer plus the layers a
// where clause reads after it are marked for runtime addressing.
func TestQuantifiedLayerReferences(t *testing.T) {
	for _, expr := range []string{"eth/mpls{1,3}/ipv4/tcp where mpls.label == 7", "eth/mpls+/ipv4/tcp capture mpls", "eth/vlan*/ipv4/tcp where vlan.tci == 1"} {
		f, err := parser.Parse(expr, "t.dsl", nil)
		if err != nil {
			t.Fatalf("parse(%q): %v", expr, err)
		}
		if _, err := Resolve(f, loadVocab(t), nil); err == nil || !strings.Contains(err.Error(), "ambiguous") || !strings.Contains(err.Error(), "@label") {
			t.Errorf("%s: expected an ambiguity error pointing at @label, got %v", expr, err)
		}
	}
	resolveOK(t, "eth/vlan{0,1}/ipv4/tcp where vlan.tci == 1", nil)
	resolveOK(t, "eth/vlan{1,1}/ipv4/tcp where vlan.tci == 1", nil)
	resolveErr(t, "eth/vlan{0,0}/ipv4/tcp where vlan.tci == 1", nil, "quantified {0,0} and matches no header")
	resolveOK(t, "eth/mpls@m{1,3}/ipv4/tcp where m.label == 7", nil)
	resolveOK(t, "eth/mpls@m+/ipv4/tcp where m.label == 7", nil)
	p := resolveOK(t, "eth/vlan?/ipv4/tcp where vlan.tci == 1 and ipv4.ttl == 64", nil)
	for i, want := range []bool{false, true, true, false} {
		if got := p.Layers[i].NeedsRuntimeOffset; got != want {
			t.Errorf("layer %d (%s) NeedsRuntimeOffset = %v, want %v", i, p.Layers[i].Spec.Name, got, want)
		}
	}
}

// TestRuntimeParentDispatch pins that a layer after an absentable layer
// needs a dispatch from every layer it can meet at run time (D-034).
func TestRuntimeParentDispatch(t *testing.T) {
	for _, expr := range []string{"eth/mpls?/ipv4/tcp", "eth/vlan?/ipv4/tcp", "eth/vlan?/mpls?/ipv4/tcp"} {
		resolveOK(t, expr, nil)
	}
	// eth has no constant under udp, so vxlan's absence would leave it undispatched.
	for _, expr := range []string{"eth/mpls?/cw/eth", "eth/ipv4/udp/vxlan?/eth/ipv4/tcp"} {
		f, err := parser.Parse(expr, "t.dsl", nil)
		if err != nil {
			t.Fatalf("parse(%q): %v", expr, err)
		}
		if _, err := Resolve(f, loadVocab(t), nil); err == nil || !strings.Contains(err.Error(), "no dispatch constant") {
			t.Errorf("%s: expected a no-dispatch-constant error, got %v", expr, err)
		}
	}
	// A repeated layer also needs a constant under itself (D-037); vxlan
	// has none, and `{0,0}` never extracts a second header.
	for expr, want := range map[string]string{
		"eth/ipv4/udp/vxlan*/eth/ipv4/tcp":     "under itself",
		"eth/ipv4/udp/vxlan{0,2}/eth/ipv4/tcp": "under itself",
		"eth/ipv4/udp/vxlan{0,0}/eth/ipv4/tcp": "no dispatch constant",
	} {
		f, err := parser.Parse(expr, "t.dsl", nil)
		if err != nil {
			t.Fatalf("parse(%q): %v", expr, err)
		}
		if _, err := Resolve(f, loadVocab(t), nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: expected an error containing %q, got %v", expr, want, err)
		}
	}
}

func TestUnreachableChainWarning(t *testing.T) {
	warned := func(t *testing.T, expr string) string {
		t.Helper()
		for _, w := range resolveOK(t, expr, nil).Warnings {
			if strings.Contains(w, "never backtrack") {
				return w
			}
		}
		return ""
	}
	// The fold the warning proposes, per filter ("" when it cannot spell
	// one).
	for expr, fold := range map[string]string{
		"eth/mpls{1,8}/mpls/ipv4/tcp": "mpls{2,9}",
		"eth/vlan+/vlan/ipv4/tcp":     "vlan{2,}",
		"eth/mpls*/mpls":              "mpls+",
		// `?` is `{0,1}` (D-005): the label it takes must end the stack,
		// so the second mpls never matches.
		"eth/mpls?/mpls/ipv4/tcp":     "mpls{1,2}",
		"eth/mpls{0,1}/mpls/ipv4/tcp": "mpls{1,2}",
		"eth/mpls{1}/mpls/ipv4/tcp":   "mpls{2}",
		"eth/mpls{1,1}/mpls/ipv4/tcp": "mpls{2}",
		// The follower's own quantifier adds to the fold.
		"eth/mpls?/mpls?/ipv4/tcp":     "mpls{0,2}",
		"eth/mpls+/mpls*/ipv4/tcp":     "mpls+",
		"eth/mpls+/mpls{2,3}/ipv4/tcp": "mpls{3,}",
		// No fold past a cap, or for layers a quantifier cannot merge.
		"eth/mpls{8,}/mpls/ipv4/tcp":          "",
		"eth/mpls{1,32}/mpls/ipv4/tcp":        "",
		"eth/mpls[label == 5]+/mpls/ipv4/tcp": "",
		"eth/mpls+/mpls@inner/ipv4/tcp":       "",
	} {
		w := warned(t, expr)
		switch {
		case w == "":
			t.Errorf("%s: expected unreachable-chain warning", expr)
		case fold == "" && !strings.Contains(w, "Fold the two layers into one quantifier."):
			t.Errorf("%s: warning %q proposes a fold", expr, w)
		case fold != "" && !strings.Contains(w, "`"+fold+"`"):
			t.Errorf("%s: warning %q does not propose %s", expr, w, fold)
		}
	}
	if w := warned(t, "eth/mpls?/mpls/ipv4/tcp"); !strings.HasPrefix(w, `"mpls?" is immediately followed by "mpls"`) || !strings.Contains(w, "never matches") {
		t.Errorf("warning %q does not spell the layers or the reason", w)
	}
	// The layers on either side of a `{0,0}` one are the pair compared.
	if w := warned(t, "eth/mpls?/mpls{0,0}/mpls/ipv4/tcp"); !strings.Contains(w, `"mpls?" is immediately followed by "mpls"`) {
		t.Errorf("mpls?/mpls{0,0}/mpls: warning %q; want the mpls?/mpls pair", w)
	}
	if w := warned(t, "eth/vlan+/vlan/ipv4/tcp"); !strings.Contains(w, "deeper than the 8 headers") {
		t.Errorf("warning %q does not give the open bound's depth", w)
	}
	// The proposed folds resolve, without the warning.
	for _, expr := range []string{"eth/mpls{2,9}/ipv4/tcp", "eth/vlan{2,}/ipv4/tcp", "eth/mpls{0,2}/ipv4/tcp", "eth/mpls{3,}/ipv4/tcp", "eth/mpls{2}/ipv4/tcp"} {
		if w := warned(t, expr); w != "" {
			t.Errorf("%s: a proposed fold warns: %q", expr, w)
		}
	}
	for _, expr := range []string{
		"eth/mpls{1,8}/ipv4/tcp", "eth/vlan+/ipv4/tcp", "eth/vlan/vlan/ipv4/tcp",
		"eth/vlan{1}/vlan/ipv4/tcp", "eth/vlan{1,2}/vlan/ipv4/tcp",
		"eth/mpls/mpls/ipv4/tcp",
		// A bounded quantifier on VLAN leaves deeper stacks to the follower.
		"eth/vlan?/vlan/ipv4/tcp", "eth/vlan{0,1}/vlan/ipv4/tcp",
		// `{0,0}` takes no header; the follower is the first label, and a
		// `{0,0}` follower matches nothing by itself.
		"eth/mpls{0,0}/mpls/ipv4/tcp", "eth/mpls?/mpls{0,0}/ipv4/tcp",
	} {
		if w := warned(t, expr); w != "" {
			t.Errorf("%s: unexpected warning %q", expr, w)
		}
	}
}

func TestShadowedAlternativeWarning(t *testing.T) {
	shadowWarnings := func(t *testing.T, expr string) []string {
		t.Helper()
		var ws []string
		for _, w := range resolveOK(t, expr, nil).Warnings {
			if strings.Contains(w, "never tries the rest") {
				ws = append(ws, w)
			}
		}
		return ws
	}
	// The members named, the ones that never match, and the fix.
	for _, tc := range []struct {
		expr, members, shadowed, fix string
	}{
		{"eth/(ipv4[ttl == 1]|ipv4)/tcp", "ipv4 at 1:6 and ipv4 at 1:21", "so ipv4 at 1:21 never matches.", "combine their predicates with `or`"},
		{"eth/ipv4/(tcp[dport == 80]|tcp[sport == 22])", "tcp at 1:11 and tcp at 1:28", "so tcp at 1:28 never matches.", "combine their predicates"},
		{"eth/(ipv4|ipv4)/tcp", "ipv4 at 1:6 and ipv4 at 1:11", "so ipv4 at 1:11 never matches.", "Keep one of them."},
		{"eth/(ipv4@a|ipv4@b)/tcp", "ipv4@a at 1:6 and ipv4@b at 1:13", "so ipv4@b at 1:13 never matches.", "Keep one of them."},
		// Not adjacent, flattened from a nested group, under a group parent.
		{"eth/(ipv4|ipv6|ipv4)/tcp", "ipv4 at 1:6 and ipv4 at 1:16", "so ipv4 at 1:16 never matches.", "Keep one of them."},
		{"eth/((vlan|qinq)|vlan)/ipv4/tcp", "vlan at 1:7 and vlan at 1:18", "so vlan at 1:18 never matches.", "Keep one of them."},
		{"eth/(ipv4|ipv6)/(tcp|tcp)", "tcp at 1:18 and tcp at 1:22", "so tcp at 1:22 never matches.", "Keep one of them."},
		{"eth/ipv4/(tcp|tcp|tcp)", "tcp at 1:11, tcp at 1:15 and tcp at 1:19", "so tcp at 1:15 and tcp at 1:19 never match.", "Keep one of them."},
	} {
		ws := shadowWarnings(t, tc.expr)
		if len(ws) != 1 {
			t.Errorf("%s: want one shadowed-member warning, got %q", tc.expr, ws)
			continue
		}
		w := ws[0]
		if !strings.HasPrefix(w, tc.members+" are members of one alternation with the same protocol;") ||
			!strings.Contains(w, tc.shadowed) || !strings.Contains(w, tc.fix) {
			t.Errorf("%s: warning %q, want members %q, %q, %q", tc.expr, w, tc.members, tc.shadowed, tc.fix)
		}
		if tc.fix == "Keep one of them." && !strings.HasSuffix(w, tc.fix) {
			t.Errorf("%s: warning %q proposes more than keeping one member", tc.expr, w)
		}
	}
	// One warning per protocol the group repeats.
	if ws := shadowWarnings(t, "eth/(vlan|qinq|vlan|qinq)/ipv4/tcp"); len(ws) != 2 ||
		!strings.HasPrefix(ws[0], "vlan at") || !strings.HasPrefix(ws[1], "qinq at") {
		t.Errorf("want a vlan and a qinq warning, got %q", ws)
	}
	for _, expr := range []string{
		"eth/(ipv4|ipv6)/tcp", "eth/(vlan|qinq)/ipv4/tcp", "eth/(ipv4|ipv6)/(tcp|udp)",
		"eth/ipv4/ipv4/tcp", "eth/mpls?/mpls/ipv4/tcp",
	} {
		if ws := shadowWarnings(t, expr); len(ws) != 0 {
			t.Errorf("%s: unexpected warning %q", expr, ws)
		}
	}
	// A by-name where on the repeated protocol fails before any warning;
	// a label on the shadowed member resolves and warns.
	resolveErr(t, "eth/(ipv4[ttl == 1]|ipv4)/tcp where ipv4.ttl == 64", nil, "ambiguous")
	if ws := shadowWarnings(t, "eth/(ipv4@a|ipv4@b)/tcp where b.ttl == 1"); len(ws) != 1 {
		t.Errorf("label on the shadowed member: want one warning, got %q", ws)
	}
}

func TestResolveIPv6Chain(t *testing.T) {
	p := resolveOK(t, "eth/ipv6/tcp", nil)
	// tcp is dual-declared; under ipv6 we expect TCP_IPV6_NEXT_HEADER==6.
	tcp := p.Layers[2].Dispatch
	if tcp == nil || tcp.Const.Name != "KUNAI_TCP_IPV6_NEXT_HEADER" {
		t.Errorf("tcp dispatch = %+v", tcp)
	}
}

func TestResolveGtpChainUsesSelfValidating(t *testing.T) {
	// gtp has GTP_UDP_DPORT==2152 (field dispatch from udp); ipv4 under
	// gtp resolves via DispatchSelfValidating because gtp has no type
	// field and ipv4's parser block validates `version == 4` itself.
	p := resolveOK(t, "eth/ipv4/udp/gtp/ipv4/tcp", nil)
	gtp := p.Layers[3].Dispatch
	if gtp == nil || gtp.Const.Name != "KUNAI_GTP_UDP_DPORT" || gtp.Const.Value != 2152 {
		t.Errorf("gtp dispatch = %+v", gtp)
	}
	innerIPv4 := p.Layers[4].Dispatch
	if innerIPv4 == nil || innerIPv4.Type != vocab.DispatchSelfValidating || innerIPv4.Const == nil || innerIPv4.Const.Name != "KUNAI_IPV4_GTP_NO_CHECK" {
		t.Errorf("inner ipv4 dispatch = %+v, want DispatchSelfValidating via KUNAI_IPV4_GTP_NO_CHECK", innerIPv4)
	}
}

func TestResolveAutoIndex(t *testing.T) {
	p := resolveOK(t, "eth/ipv4/udp/gtp/ipv4/tcp", nil)
	outer := p.Layers[1]
	inner := p.Layers[4]
	if outer.Spec.Name != "ipv4" || outer.Index != 0 {
		t.Errorf("outer = %+v", outer)
	}
	if inner.Spec.Name != "ipv4" || inner.Index != 1 {
		t.Errorf("inner = %+v", inner)
	}
	// Both auto keys should be registered in LabelTable.
	if _, ok := p.LabelTable["ipv4#0"]; !ok {
		t.Error("ipv4#0 not registered")
	}
	if _, ok := p.LabelTable["ipv4#1"]; !ok {
		t.Error("ipv4#1 not registered")
	}
}

func TestResolveExplicitLabels(t *testing.T) {
	p := resolveOK(t, "eth/ipv4@outer/udp/gtp/ipv4@inner/tcp", nil)
	outer := p.LabelTable["outer"]
	inner := p.LabelTable["inner"]
	if outer == nil || inner == nil {
		t.Fatal("labels not registered")
	}
	if outer.Index != 0 || inner.Index != 1 {
		t.Errorf("indexes %d / %d", outer.Index, inner.Index)
	}
	if outer.Label != "outer" || inner.Label != "inner" {
		t.Errorf("labels %q / %q", outer.Label, inner.Label)
	}
}

func TestResolveDuplicateLabelRejected(t *testing.T) {
	resolveErr(t, "eth/ipv4@foo/udp/ipv4@foo/tcp", nil, "duplicate label")
}

func TestResolveLabelCollidesWithProto(t *testing.T) {
	// "ipv4" is a protocol name; using it as a label must fail.
	resolveErr(t, "eth/udp@ipv4/tcp", nil, `label "ipv4" collides with protocol name; choose another label`)
}

func TestResolveMvpLabelCap(t *testing.T) {
	// Three user-labeled ipv4 instances exceed the MVP cap of 2.
	// GTP-in-GTP nesting is unusual at runtime but valid for resolver checks.
	resolveErr(t, "eth/ipv4@a/udp/gtp/ipv4@b/udp/gtp/ipv4@c/tcp", nil, "MVP supports up to 2")
}

func TestResolveUnknownProtocol(t *testing.T) {
	resolveErr(t, "eth/bogus/tcp", nil, `unknown protocol "bogus"`)
}

func TestResolveUnknownField(t *testing.T) {
	resolveErr(t, "eth/ipv4[bogus==1]/tcp", nil, `has no field "bogus"`)
}

func TestResolveMissingDispatch(t *testing.T) {
	// tcp has no TCP_ETH_* dispatch constant and no parent-less
	// sanity, so "tcp directly under eth" must fail.
	resolveErr(t, "eth/tcp", nil, "no dispatch constant")
}

func TestResolveRejectsValueWiderThanField(t *testing.T) {
	// tcp.dport is 16 bits; 99999 does not fit.
	resolveErr(t, "eth/ipv4/tcp[dport==99999]", nil, "does not fit")
}

func TestResolvePredicateField(t *testing.T) {
	p := resolveOK(t, "eth/ipv4/tcp[dport==443]", nil)
	tcp := p.Layers[2]
	if len(tcp.Predicates) != 1 {
		t.Fatalf("preds==%d", len(tcp.Predicates))
	}
	pr := tcp.Predicates[0]
	if pr.Field == nil || pr.Field.Field.Name != "dport" || pr.Field.Layer != tcp {
		t.Errorf("pred field = %+v", pr.Field)
	}
	if pr.Op != ast.CmpEq || pr.Value.Int != 443 {
		t.Errorf("pred op/value = %v / %+v", pr.Op, pr.Value)
	}
}

func TestResolveBracketAuxField(t *testing.T) {
	// `gtp[opt.next_ext == 0]`: aux field via bracket form. The
	// resolver should produce a FieldRef with Aux populated, the
	// gating coming from the parser block (E|S|PN gate on byte 0).
	p := resolveOK(t, "eth/ipv4/udp/gtp[opt.next_ext==0]/ipv4/tcp", nil)
	gtp := p.Layers[3]
	if len(gtp.Predicates) != 1 {
		t.Fatalf("expected 1 predicate on gtp, got %d", len(gtp.Predicates))
	}
	pr := gtp.Predicates[0]
	if pr.Field == nil || pr.Field.Aux == nil {
		t.Fatalf("expected pred with Aux set, got %+v", pr.Field)
	}
	aux := pr.Field.Aux
	if aux.OutParam != "opt" || aux.HeaderName != "gtp_opt_h" {
		t.Errorf("aux = %+v", aux)
	}
	if aux.OffsetInLayer != 8 || aux.HeaderSize != 4 {
		t.Errorf("aux offset/size = %d/%d, want 8/4", aux.OffsetInLayer, aux.HeaderSize)
	}
	if aux.Gating == nil || aux.Gating.Mask != 0x07 {
		t.Errorf("aux gating = %+v, want mask 0x07", aux.Gating)
	}
	if aux.FieldBitOff != 24 || aux.FieldBitWidth != 8 {
		t.Errorf("field window = (%d, %d), want (24, 8)", aux.FieldBitOff, aux.FieldBitWidth)
	}
}

func TestResolveWhereAuxField(t *testing.T) {
	// `where gtp.opt.next_ext == 0`: 3-part path in where clause.
	p := resolveOK(t, "eth/ipv4/udp/gtp/ipv4/tcp where gtp.opt.next_ext == 0", nil)
	if p.Where == nil {
		t.Fatal("where condition missing")
	}
	// Walk to the leaf comparison and check its Field.Aux is populated.
	leaf := p.Where
	for leaf.Left != nil || leaf.Inner != nil {
		switch {
		case leaf.Left != nil:
			leaf = leaf.Left
		case leaf.Inner != nil:
			leaf = leaf.Inner
		}
	}
	if leaf.ArithL == nil || leaf.ArithL.Field == nil || leaf.ArithL.Field.Aux == nil {
		t.Fatalf("leaf condition has no Aux field ref: %+v", leaf)
	}
	if leaf.ArithL.Field.Aux.OutParam != "opt" {
		t.Errorf("aux out param = %q, want opt", leaf.ArithL.Field.Aux.OutParam)
	}
}

func TestResolveAuxStackRejectsSinglePath(t *testing.T) {
	// Stack auxes (gtp.exts) need an index inside a bracket
	// predicate. Without one the resolver suggests `[N]` or a
	// surrounding any/all.
	resolveErr(t, "eth/ipv4/udp/gtp[exts.next_ext==0]/ipv4/tcp", nil, "needs an index")
}

func TestResolveBracketStaticStackIndex(t *testing.T) {
	// `srv6[segments[0].addr == ...]`: a constant index binds a fixed
	// stack element, mirroring `where srv6.segments[0].addr == ...`.
	p := resolveOK(t, "eth/ipv6/srv6[segments[0].addr==fc00::1]", nil)
	srv6 := p.Layers[2]
	if len(srv6.Predicates) != 1 {
		t.Fatalf("expected 1 predicate on srv6, got %d", len(srv6.Predicates))
	}
	aux := srv6.Predicates[0].Field.Aux
	if aux == nil || aux.Stack == nil {
		t.Fatalf("expected an aux-stack field ref, got %+v", srv6.Predicates[0].Field)
	}
	if !aux.Stack.IsStatic || aux.Stack.Static != 0 || aux.Stack.IsIterator {
		t.Errorf("stack index = %+v, want IsStatic=true Static=0", aux.Stack)
	}
	if aux.OutParam != "segments" || aux.FieldBitWidth != 128 {
		t.Errorf("aux = %+v, want segments/128", aux)
	}
}

func TestResolveBracketRejectsDynamicStackIndex(t *testing.T) {
	// A dynamic index needs a runtime offset compute that only the
	// where clause emits; inside a bracket it is rejected.
	resolveErr(t, "eth/ipv6/srv6[segments[srv6.last_entry].addr==fc00::1]", nil, "constant index")
}

func TestResolveQuantSameStackMultipleRefs(t *testing.T) {
	// any()/all() require exactly one iteration *target* stack, not
	// exactly one textual reference. The same stack may appear more
	// than once; each ref reads the current element per iteration.
	p := resolveOK(t, "eth/ipv6/srv6/tcp where any(srv6.segments.addr == fc00::1 or srv6.segments.addr == fc00::2)", nil)
	if p.Where == nil || p.Where.QuantTarget == nil {
		t.Fatalf("expected a QuantTarget on the any() condition, got %+v", p.Where)
	}
	if p.Where.QuantTarget.OutParam != "segments" {
		t.Errorf("quant target out param = %q, want segments", p.Where.QuantTarget.OutParam)
	}
}

func TestResolveQuantTwoDistinctStacksRejected(t *testing.T) {
	// ipv6 and gtp both expose a stack named "exts", so identity by
	// out param alone would miss this. Iterating two different stacks
	// in one any() is two iteration dimensions and must be rejected at
	// resolve time (with position info), not slip through to codegen.
	resolveErr(t,
		"eth/ipv6/udp/gtp/ipv4/tcp where any(ipv6.exts.next_header == 0 or gtp.exts.next_ext == 0)",
		nil, "single aux header stack")
}

func TestResolvePredicateInIntegerAcceptsResolve(t *testing.T) {
	// F7 landed: integer alternatives now resolve cleanly. The
	// predicate is no longer flagged Unsupported.
	p := resolveOK(t, "eth/ipv4/tcp[dport in [80, 443]]", nil)
	pr := p.Layers[2].Predicates[0]
	if pr.Unsupported != "" {
		t.Errorf("PredIn integer should NOT be Unsupported, got %q", pr.Unsupported)
	}
	if len(pr.List) != 2 {
		t.Errorf("List length = %d, want 2", len(pr.List))
	}
}

func TestResolvePredicateInSetBinds(t *testing.T) {
	// The field binds (so field-name errors surface here); set existence
	// and the host slot are validated at codegen (it holds the resolver),
	// so resolve does NOT flag PredInSet Unsupported.
	p := resolveOK(t, "eth/ipv4/udp/gtp[teid in @teids]", nil)
	pr := p.Layers[3].Predicates[0]
	if pr.Kind != ast.PredInSet || pr.SetName != "teids" {
		t.Fatalf("pred = %+v", pr)
	}
	if pr.Field == nil || pr.Field.Field == nil || pr.Field.Field.Name != "teid" {
		t.Errorf("field not bound: %+v", pr.Field)
	}
	if pr.Unsupported != "" {
		t.Errorf("PredInSet should not be Unsupported at resolve, got %q", pr.Unsupported)
	}
}

func TestResolvePredicateInSetUnknownFieldErrors(t *testing.T) {
	resolveErr(t, "eth/ipv4/udp/gtp[nope in @teids]", nil, "no field")
}

func TestResolvePredicateInSetRejectsOptionalLayer(t *testing.T) {
	// An optional layer may be absent, leaving the host key buffer
	// unwritten while the filter still accepts — reject `in @set` there.
	resolveErr(t, "eth/vlan[tci in @vlans]?/ipv4/tcp", nil, "mandatory layer")
	resolveErr(t, "eth/vlan[tci in @vlans]{1,2}/ipv4/tcp", nil, "(quantifier {1,2})")
}

func TestResolvePredicateInSetSliceKeyWidth(t *testing.T) {
	// A set key is at most 64 bits or the whole 128-bit field: a slice
	// between them has no key type (spec checkPred).
	resolveErr(t, "eth/ipv6[dst[0:96] in @d]/tcp", nil, "a 96-bit slice; a set key is at most 64 bits")
	resolveErr(t, "eth/ipv6[dst[0:72] in @d]/tcp", nil, "a 72-bit slice")
	resolveOK(t, "eth/ipv6[dst[0:128] in @d]/tcp", nil)
	resolveOK(t, "eth/ipv6[dst[64:128] in @d]/tcp", nil)
}

func TestResolvePredicateInSetRejectsAlternationMember(t *testing.T) {
	// An alternation branch may not be taken; reject `in @set` inside one.
	resolveErr(t, "eth/(vlan[tci in @vlans]|qinq)/ipv4/tcp", nil, "alternation")
}

func TestResolveAlternationResolves(t *testing.T) {
	// Alternatives resolve (each is a valid protocol) and the group
	// is not flagged Unsupported because codegen can emit it.
	p := resolveOK(t, "eth/(vlan|qinq)", nil)
	alt := p.Layers[1]
	if alt.Unsupported != "" {
		t.Errorf("alternation group should not be Unsupported, got %q", alt.Unsupported)
	}
	if len(alt.Alternation) != 2 {
		t.Errorf("alt count==%d", len(alt.Alternation))
	}
}

func TestResolveAlternationNestedFlattens(t *testing.T) {
	// P3-13: nested alt groups are equivalent to a flat alt because
	// alt members are single layers without their own chain /
	// quantifier / predicate (= grouping has no extra semantic).
	// The resolver flattens `((a|b)|c)` into `(a|b|c)` so codegen
	// sees a 3-way alt and runs the existing P3-12 path.
	for _, tc := range []struct {
		expr     string
		wantLeaf []string
	}{
		// Outer-2 with one nested-2 + one leaf → flat 3.
		{"eth/((vlan|qinq)|ipv4)", []string{"vlan", "qinq", "ipv4"}},
		// Both members nested → flat 4 (= altCountCap).
		{"eth/((vlan|qinq)|(ipv4|ipv6))", []string{"vlan", "qinq", "ipv4", "ipv6"}},
		// Three-deep nesting still flattens.
		{"eth/(((vlan|qinq)|ipv4)|ipv6)", []string{"vlan", "qinq", "ipv4", "ipv6"}},
	} {
		t.Run(tc.expr, func(t *testing.T) {
			p := resolveOK(t, tc.expr, nil)
			if len(p.Layers) < 2 {
				t.Fatalf("layers=%d, want >=2", len(p.Layers))
			}
			alt := p.Layers[1]
			if alt.Alternation == nil {
				t.Fatal("layer 1 should be an alt group")
			}
			if got := len(alt.Alternation); got != len(tc.wantLeaf) {
				t.Fatalf("flatten count = %d; want %d (%v)", got, len(tc.wantLeaf), tc.wantLeaf)
			}
			for i, leafName := range tc.wantLeaf {
				m := alt.Alternation[i]
				if m.Spec == nil || m.Spec.Name != leafName {
					t.Errorf("alt[%d].Spec.Name = %v; want %s", i, m.Spec, leafName)
				}
				if m.Alternation != nil {
					t.Errorf("alt[%d] still nested (Alternation != nil)", i)
				}
			}
		})
	}
}

func TestResolveAlternationFollowedLayerAgreesOnDispatch(t *testing.T) {
	// IPv4 sits under either VLAN or QinQ via ethertype==0x0800 — the
	// dispatch agrees across alternatives, so the post-group layer
	// resolves cleanly with one representative DispatchChoice.
	p := resolveOK(t, "eth/(vlan|qinq)/ipv4", nil)
	follow := p.Layers[2]
	if follow.Unsupported != "" {
		t.Errorf("post-alt layer should resolve, got %q", follow.Unsupported)
	}
	if follow.Dispatch == nil {
		t.Fatal("post-alt layer should carry a representative dispatch")
	}
	if follow.Dispatch.Const.FieldName != "ethertype" || follow.Dispatch.Const.Value != 0x0800 {
		t.Errorf("post-alt dispatch = %+v; want ethertype==0x0800", follow.Dispatch.Const)
	}
}

func TestResolveMarksRuntimeOffsetForLayersPastHetAlt(t *testing.T) {
	// `eth/(ipv4|ipv6)/tcp where tcp.dport == 443` — the alt members
	// disagree on header size (20 vs 40), so tcp.dport's offset is
	// runtime-variable and the resolver must mark tcp with
	// NeedsRuntimeOffset so codegen knows to address through a
	// per-layer entry slot rather than R0+static_prefix.
	p := resolveOK(t, "eth/(ipv4|ipv6)/tcp where tcp.dport == 443", nil)
	if len(p.Layers) != 3 {
		t.Fatalf("layers=%d; want 3", len(p.Layers))
	}
	eth, alt, tcp := p.Layers[0], p.Layers[1], p.Layers[2]

	if eth.LayerPos != 0 || alt.LayerPos != 1 || tcp.LayerPos != 2 {
		t.Errorf("LayerPos = %d/%d/%d; want 0/1/2", eth.LayerPos, alt.LayerPos, tcp.LayerPos)
	}
	for _, m := range alt.Alternation {
		if m.LayerPos != 1 {
			t.Errorf("alt member %q LayerPos = %d; want 1 (alt group's pos)", m.Spec.Name, m.LayerPos)
		}
	}

	if eth.NeedsRuntimeOffset || alt.NeedsRuntimeOffset {
		t.Error("eth / alt should NOT need runtime offset (eth precedes het-alt; alt itself has no Spec)")
	}
	if !tcp.NeedsRuntimeOffset {
		t.Error("tcp SHOULD need runtime offset (sits past het-alt and is referenced by where)")
	}
}

func TestResolveMarksRuntimeOffsetForVariableLayoutAltMember(t *testing.T) {
	// `udp/(vxlan|geneve)/eth/ipv4@inner/tcp where inner.dst` — vxlan and
	// geneve share the 8-byte fixed size, so the alt is NOT heterogeneous,
	// but geneve carries an opt_len-driven options trailer. The alt is
	// therefore a runtime-offset boundary, so the inner ipv4 read by the
	// where clause must be marked NeedsRuntimeOffset.
	//
	// The root is udp (not eth/ipv4/udp) on purpose: every layer before
	// the alt is fixed-size, so the alt is the *first* runtime boundary
	// and this test isolates the alt-member check. With a variable ipv4
	// (options) ahead of the alt, @inner would be marked regardless, and
	// a regression in slices.ContainsFunc(l.Alternation, hasVarBody)
	// would go undetected.
	p := resolveOK(t, "udp/(vxlan|geneve)/eth/ipv4@inner/tcp where inner.dst == 10.0.0.1", nil)
	var sawInner bool
	for _, l := range p.Layers {
		if l.Label != "inner" {
			continue
		}
		sawInner = true
		if !l.NeedsRuntimeOffset {
			t.Error("inner ipv4 SHOULD need runtime offset (alt member geneve has a variable-length options trailer)")
		}
	}
	if !sawInner {
		t.Fatal("inner ipv4 layer (@inner) not found in resolved chain")
	}
}

func TestResolveUniformAltIsNotRuntimeOffsetBoundary(t *testing.T) {
	// `eth/(vlan|qinq)/ipv4/tcp where tcp.dport == 443` — the alt is
	// uniform-size (4 bytes each), so it is NOT a runtime-offset
	// boundary. ipv4 *is* a boundary (variable options shift later
	// layers), so tcp — read by the where clause, past ipv4 — is
	// correctly marked. eth, the alt, and ipv4 itself must stay
	// unmarked: if the uniform alt were wrongly treated as a boundary,
	// ipv4 (which sits past it) would also be marked.
	p := resolveOK(t, "eth/(vlan|qinq)/ipv4/tcp where tcp.dport == 443", nil)
	for _, l := range p.Layers {
		name := "<alt>"
		if l.Spec != nil {
			name = l.Spec.Name
		}
		wantMarked := name == "tcp" // only tcp sits past ipv4's variable boundary and is read
		if l.NeedsRuntimeOffset != wantMarked {
			t.Errorf("layer %q (pos %d) NeedsRuntimeOffset=%v; want %v", name, l.LayerPos, l.NeedsRuntimeOffset, wantMarked)
		}
		for _, m := range l.Alternation {
			if m.NeedsRuntimeOffset {
				t.Errorf("alt member %q was marked NeedsRuntimeOffset; want false (uniform-size alt is not a boundary)", m.Spec.Name)
			}
		}
	}
}

func TestResolveDoesNotMarkRuntimeOffsetWithoutWhere(t *testing.T) {
	// Het-alt without any where / capture reference: nothing to
	// address through a slot, so no layer needs the marker.
	p := resolveOK(t, "eth/(ipv4|ipv6)/tcp", nil)
	for _, l := range p.Layers {
		if l.NeedsRuntimeOffset {
			name := "<alt>"
			if l.Spec != nil {
				name = l.Spec.Name
			}
			t.Errorf("layer %q (pos %d) was marked NeedsRuntimeOffset; want false (no where/capture references)", name, l.LayerPos)
		}
	}
}

func TestResolveMarksRuntimeOffsetForCaptureTargetPastHetAlt(t *testing.T) {
	// `capture proto+0` targeting tcp through a het-alt: the resolver
	// must mark tcp so codegen routes the capture's offset through
	// a slot.
	p := resolveOK(t, "eth/(ipv4|ipv6)/tcp capture tcp+0", nil)
	tcp := p.Layers[2]
	if !tcp.NeedsRuntimeOffset {
		t.Error("tcp SHOULD need runtime offset (capture target past het-alt)")
	}
}

func TestResolveAlternationFollowedLayerDivergesAccepted(t *testing.T) {
	// P3-12: alts that disagree on the post-group dispatch field used
	// to be a hard reject; now they resolve with IsAltDiverged=true
	// and AltConsts populated, and codegen routes through a per-alt
	// JNE check gated on the matched-alt index. Sanity-check the
	// resolver's IR shape here; the actual emit is tested in
	// pkg/kunai/codegen and end-to-end in compile_test / load_dsl_test.
	p := resolveOK(t, "eth/(ipv4|ipv6)/tcp", nil)
	if len(p.Layers) != 3 {
		t.Fatalf("layers = %d; want 3", len(p.Layers))
	}
	tcp := p.Layers[2]
	if tcp.Dispatch == nil {
		t.Fatal("tcp dispatch nil")
	}
	if !tcp.Dispatch.IsAltDiverged {
		t.Error("tcp.Dispatch.IsAltDiverged = false; want true")
	}
	if len(tcp.Dispatch.AltConsts) != 2 {
		t.Fatalf("len(AltConsts) = %d; want 2", len(tcp.Dispatch.AltConsts))
	}
	if tcp.Dispatch.AltConsts[0].FieldName != "protocol" {
		t.Errorf("AltConsts[0].FieldName = %q; want protocol", tcp.Dispatch.AltConsts[0].FieldName)
	}
	if tcp.Dispatch.AltConsts[1].FieldName != "next_header" {
		t.Errorf("AltConsts[1].FieldName = %q; want next_header", tcp.Dispatch.AltConsts[1].FieldName)
	}
}

func TestResolveAlternationSameFieldNameDifferentLayoutDiverges(t *testing.T) {
	// Different variable-layout parents sharing a dispatch field name
	// (srv6.next_header at byte 0 vs ipv6.next_header at byte 6 + write-back)
	// and repeated write-back parents (each member has its own write-back slot)
	// must route through genFieldDispatchAltDiverged rather than reading off
	// Alternation[0]. Fixed-layout parents with identical tail offsets
	// (vlan|qinq) and repeated non-write-back parents (ipv4|ipv4) keep the
	// shared fast path.
	cases := []struct {
		expr     string
		wantDiv  bool
		childIdx int
	}{
		{"eth/ipv6/(srv6|ipv6)/tcp", true, 3},
		{"eth/ipv6/(ipv6|srv6)/tcp", true, 3},
		{"eth/(ipv6@a|ipv6@b)/tcp", true, 2},
		{"eth/(vlan|qinq)/ipv4", false, 2},
		{"eth/(ipv4[ttl == 1]|ipv4)/tcp", false, 2},
	}
	for _, tc := range cases {
		p := resolveOK(t, tc.expr, nil)
		child := p.Layers[tc.childIdx]
		if child.Dispatch == nil {
			t.Fatalf("%s: child dispatch nil", tc.expr)
		}
		if child.Dispatch.IsAltDiverged != tc.wantDiv {
			t.Errorf("%s: IsAltDiverged = %v; want %v", tc.expr, child.Dispatch.IsAltDiverged, tc.wantDiv)
		}
	}
}

func TestResolveAlternationMixedNoCheckDispatch(t *testing.T) {
	// Diverged alternation dispatches may include plain NO_CHECK or
	// self-validating NO_CHECK branches, both directly and after
	// dropping `{0,0}` layers.
	cases := []struct {
		expr      string
		childIdx  int
		wantTypes []vocab.DispatchType
	}{
		{"eth/ipv4/udp/(gre|vxlan)/eth", 4, []vocab.DispatchType{vocab.DispatchField, vocab.DispatchNoCheck}},
		{"eth/ipv4/udp/(vxlan|gre)/eth", 4, []vocab.DispatchType{vocab.DispatchNoCheck, vocab.DispatchField}},
		{"eth/ipv4/udp/(geneve|vxlan)/eth", 4, []vocab.DispatchType{vocab.DispatchField, vocab.DispatchNoCheck}},
		{"eth/ipv4/udp/(vxlan|geneve)/eth", 4, []vocab.DispatchType{vocab.DispatchNoCheck, vocab.DispatchField}},
		{"eth/(nsh|mpls)/mpls{0,0}/eth", 2, []vocab.DispatchType{vocab.DispatchField, vocab.DispatchNoCheck}},
		{"eth/(mpls|nsh)/mpls{0,0}/eth", 2, []vocab.DispatchType{vocab.DispatchNoCheck, vocab.DispatchField}},
		{"eth/ipv4/udp/(geneve|mpls)/ipv4", 4, []vocab.DispatchType{vocab.DispatchField, vocab.DispatchSelfValidating}},
		{"eth/(vlan|mpls)/mpls?", 2, []vocab.DispatchType{vocab.DispatchField, vocab.DispatchNoCheck}},
		{"eth/(mpls|vlan)/mpls?", 2, []vocab.DispatchType{vocab.DispatchNoCheck, vocab.DispatchField}},
	}
	for _, tc := range cases {
		p := resolveOK(t, tc.expr, nil)
		child := p.Layers[tc.childIdx]
		if child.Unsupported != "" {
			t.Errorf("%s: child.Unsupported = %q; want empty", tc.expr, child.Unsupported)
		}
		if child.Dispatch == nil || !child.Dispatch.IsAltDiverged {
			t.Fatalf("%s: child.Dispatch = %+v; want IsAltDiverged", tc.expr, child.Dispatch)
		}
		if len(child.Dispatch.AltConsts) != len(tc.wantTypes) {
			t.Fatalf("%s: len(AltConsts) = %d; want %d", tc.expr, len(child.Dispatch.AltConsts), len(tc.wantTypes))
		}
		for i, want := range tc.wantTypes {
			if got := child.Dispatch.AltConsts[i].Type; got != want {
				t.Errorf("%s: AltConsts[%d].Type = %v; want %v", tc.expr, i, got, want)
			}
		}
	}

	// An optional child cannot detect absence on a plain non-self NO_CHECK
	// branch regardless of which alternative comes first.
	for _, expr := range []string{
		"eth/ipv4/udp/(gre|vxlan)/eth?",
		"eth/ipv4/udp/(vxlan|gre)/eth?",
		"eth/(nsh|mpls)/mpls{0,0}/eth?",
		"eth/(mpls|nsh)/mpls{0,0}/eth?",
	} {
		resolveErr(t, expr, nil, "cannot detect absence")
	}

	// The error names the group as written, also when every member is
	// unchecked.
	resolveErr(t, "eth/ipv4/udp/(mpls|vxlan)/eth?", nil, "cannot detect absence (under (mpls|vxlan))")
	resolveErr(t, "eth/ipv4/udp/(vxlan|gre)/eth?", nil, "cannot detect absence (under (vxlan|gre))")

	// A chain-end self edge under every member can be absent.
	resolveOK(t, "eth/(mpls[label == 100]|mpls[label == 200])/mpls?/ipv4", nil)
}

func TestResolveMixedChainEndParents(t *testing.T) {
	for _, prefix := range []string{"eth/(vlan|mpls)", "eth/ipv4/udp/(mpls|geneve)"} {
		for _, q := range []string{"", "?", "*", "+", "{0,3}", "{2,6}"} {
			expr := prefix + "/mpls" + q + "/ipv4"
			p := resolveOK(t, expr, nil)
			group, child := p.Layers[len(p.Layers)-3], p.Layers[len(p.Layers)-2]
			d := child.Dispatch
			if d == nil || !d.IsAltDiverged || len(d.AltConsts) != 2 {
				t.Fatalf("%s: expected two member dispatches, got %+v", expr, d)
			}
			for i, parent := range group.Alternation {
				c := d.AltConsts[i]
				if c.Parent != parent.Spec.Name || (c.Type == vocab.DispatchNoCheck) != (parent.Spec == child.Spec) {
					t.Errorf("%s: wrong edge under %s: %+v", expr, parent.Spec.Name, c)
				}
			}
			if child.Absentable() && !child.NeedsRuntimeOffset {
				t.Errorf("%s: missing presence slot for IPv4's parent dispatch", expr)
			}
		}
	}
}

func TestResolveCaptureBasic(t *testing.T) {
	p := resolveOK(t, "eth/ipv4/tcp[dport==443] capture headers+64", nil)
	if len(p.Captures) != 1 {
		t.Fatalf("captures==%d", len(p.Captures))
	}
	c := p.Captures[0]
	if c.Kind != ast.CapHeadersPlus || c.Extra != 64 {
		t.Errorf("capture = %+v", c)
	}
}

// --- Where clause resolution ---

func TestResolveWhereAction(t *testing.T) {
	p := resolveOK(t, "eth/ipv4/tcp where action == XDP_DROP", xdpTestActions)
	if p.Where == nil || p.Where.Kind != ast.WAtomAction || p.Where.ActionValue != "XDP_DROP" {
		t.Errorf("where = %+v", p.Where)
	}
	if p.Where.Unsupported != "" {
		t.Errorf("action should not be Unsupported: %q", p.Where.Unsupported)
	}
}

func TestResolveWhereRejectsUnknownAction(t *testing.T) {
	// Parser already restricts action to IDENT; resolver enforces the
	// XDP_* whitelist.
	resolveErr(t, "eth/ipv4/tcp where action == SOMETHING_ELSE", xdpTestActions, "unknown action")
}

func TestResolveWhereArithWithLabels(t *testing.T) {
	expr := "eth/ipv4@outer/udp/gtp/ipv4@inner/tcp where outer.total_length == inner.total_length + 36"
	p := resolveOK(t, expr, nil)
	if p.Where == nil || p.Where.Kind != ast.WAtomArith {
		t.Fatalf("where = %+v", p.Where)
	}
	outerField := p.Where.ArithL.Field
	if outerField == nil || outerField.Layer.Label != "outer" || outerField.Field.Name != "total_length" {
		t.Errorf("outer field = %+v", outerField)
	}
	innerField := p.Where.ArithR.Left.Field
	if innerField == nil || innerField.Layer.Label != "inner" || innerField.Field.Name != "total_length" {
		t.Errorf("inner field = %+v", innerField)
	}
	if p.Where.ArithR.Right.Const != 36 {
		t.Errorf("constant = %d", p.Where.ArithR.Right.Const)
	}
}

func TestResolveWhereBarePredicate(t *testing.T) {
	// "tcp.dport" uses a bare protocol name; since the filter has exactly
	// one tcp layer, it resolves to that instance.
	p := resolveOK(t, "eth/ipv4/tcp where tcp.dport == 443", nil)
	fld := p.Where.ArithL.Field
	if fld == nil || fld.Layer.Spec.Name != "tcp" || fld.Field.Name != "dport" {
		t.Errorf("field = %+v", fld)
	}
}

func TestResolveWhereAmbiguousBareRef(t *testing.T) {
	// Two unlabeled ipv4 instances make the bare name ambiguous.
	// Where-clause values are integers (IPv4 literals only appear inside
	// predicate brackets), so we compare against an integer here.
	resolveErr(t, "eth/ipv4/udp/gtp/ipv4/tcp where ipv4.src == 0", nil, "ambiguous")
}

func TestResolveWhereUnknownQualifier(t *testing.T) {
	resolveErr(t, "eth/ipv4/tcp where notaproto.src == 0", nil, `unknown label or protocol "notaproto"`)
}

func TestResolveWhereUnknownField(t *testing.T) {
	resolveErr(t, "eth/ipv4/tcp where tcp.nosuchfield == 0", nil, `has no field "nosuchfield"`)
}

func TestResolveWhereAndOrNot(t *testing.T) {
	p := resolveOK(t, "eth/ipv4/tcp where not tcp.dport == 443 and tcp.sport == 80 or tcp.sport == 81", nil)
	// Top-level: or(and(not(==),==),==)
	if p.Where.Kind != ast.WOr {
		t.Fatalf("top = %v", p.Where.Kind)
	}
	if p.Where.Left.Kind != ast.WAnd || p.Where.Left.Left.Kind != ast.WNot {
		t.Errorf("left branches = %+v", p.Where.Left)
	}
}

// --- Per-capture where ---

func TestResolveCaptureWhereAttached(t *testing.T) {
	p := resolveOK(t, "eth/ipv4/tcp[dport==443] capture headers where action == XDP_PASS capture all where action == XDP_DROP", xdpTestActions)
	if len(p.Captures) != 2 {
		t.Fatalf("captures==%d", len(p.Captures))
	}
	if p.Captures[0].Where == nil || p.Captures[0].Where.ActionValue != "XDP_PASS" {
		t.Errorf("c0 where = %+v", p.Captures[0].Where)
	}
	if p.Captures[1].Where == nil || p.Captures[1].Where.ActionValue != "XDP_DROP" {
		t.Errorf("c1 where = %+v", p.Captures[1].Where)
	}
}

func TestResolveCaptureFieldsMarksUnsupported(t *testing.T) {
	p := resolveOK(t, "eth/ipv4/tcp capture ipv4.src, tcp.dport", nil)
	c := p.Captures[0]
	if c.Kind != ast.CapFields || c.Unsupported == "" {
		t.Errorf("capture = %+v", c)
	}
	if len(c.Fields) != 2 {
		t.Fatalf("fields==%d", len(c.Fields))
	}
	if c.Fields[0].Field.Name != "src" || c.Fields[1].Field.Name != "dport" {
		t.Errorf("fields = %+v, %+v", c.Fields[0], c.Fields[1])
	}
}

func TestResolveCaptureToLayerByLabel(t *testing.T) {
	p := resolveOK(t, "eth/ipv4@outer/udp/gtp/ipv4@inner/tcp capture inner+8", nil)
	c := p.Captures[0]
	if c.Kind != ast.CapToLayer || c.Extra != 8 {
		t.Fatalf("capture = %+v", c)
	}
	if c.TargetLayer == nil || c.TargetLayer.Spec.Name != "ipv4" {
		t.Errorf("target = %+v", c.TargetLayer)
	}
}

func TestResolveCaptureToLayerByProto(t *testing.T) {
	p := resolveOK(t, "eth/ipv4/tcp capture ipv4", nil)
	c := p.Captures[0]
	if c.Kind != ast.CapToLayer || c.TargetLayer == nil || c.TargetLayer.Spec.Name != "ipv4" {
		t.Fatalf("capture = %+v", c)
	}
}

func TestResolveCaptureToLayerRejectsUnknownLabel(t *testing.T) {
	resolveErr(t, "eth/ipv4/tcp capture nope", nil, "unknown")
}

func TestResolveCaptureToLayerRejectsAmbiguousProto(t *testing.T) {
	resolveErr(t, "eth/ipv4/udp/gtp/ipv4/tcp capture ipv4", nil, "ambiguous")
}

func TestResolveCaptureAbsolute(t *testing.T) {
	p := resolveOK(t, "eth/ipv4/tcp capture absolute 96", nil)
	c := p.Captures[0]
	if c.Kind != ast.CapAbsolute || c.Extra != 96 {
		t.Fatalf("capture = %+v", c)
	}
}

func TestResolveCaptureAbsoluteRejectsZero(t *testing.T) {
	resolveErr(t, "eth/ipv4/tcp capture absolute 0", nil, "must be > 0")
}

func TestResolveLayerlessCaptureHeadersRejected(t *testing.T) {
	resolveErr(t, "where true capture headers", nil, "requires at least one protocol layer")
	resolveErr(t, "where true capture headers+0", nil, "requires at least one protocol layer")
	resolveErr(t, "where true capture headers+64", nil, "requires at least one protocol layer")

	p := resolveOK(t, "where true capture absolute 64", nil)
	if len(p.Captures) != 1 || p.Captures[0].Kind != ast.CapAbsolute || p.Captures[0].Extra != 64 {
		t.Fatalf("capture = %+v", p.Captures)
	}
	p = resolveOK(t, "where true capture all", nil)
	if len(p.Captures) != 1 || p.Captures[0].Kind != ast.CapAll {
		t.Fatalf("capture = %+v", p.Captures)
	}
	actions := map[string]int32{"SK_DROP": 0, "SK_PASS": 1}
	resolveOK(t, "where action == SK_PASS", actions)
}

// --- Integration: every canonical filter example from docs/ja/dsl-grammar.md & dsl-usage.md ---

func TestResolveArithFitCheckRejectsOverwidthLiteral(t *testing.T) {
	// tcp.dport is bit<16>; 99999 cannot be narrowed to Int<16> per
	// dsl-types.md §6.1.
	resolveErr(t, "eth/ipv4/tcp where tcp.dport > 99999", nil, "does not fit")
}

func TestResolveArithStaticDivByZero(t *testing.T) {
	resolveErr(t, "eth/ipv4/tcp where tcp.dport / 0 == 1", nil, "division by zero")
}

func TestResolveArithStaticModByZero(t *testing.T) {
	resolveErr(t, "eth/ipv4/tcp where tcp.dport % 0 == 1", nil, "modulo by zero")
}

func TestResolveArithFieldOnlyCmpAccepted(t *testing.T) {
	// Two integer fields: no literal, no fit-check needed; widening
	// per §5.2 keeps it well-typed.
	resolveOK(t, "eth/ipv4/tcp where tcp.dport == tcp.sport", nil)
}

func TestResolveNegativeLiteralFitsInt16(t *testing.T) {
	// -1 narrows to bit<16> as 0xffff via 2's complement (§4.1, §7.3).
	resolveOK(t, "eth/ipv4/tcp where tcp.dport == -1", nil)
}

func TestResolveNegativeLiteralOutOfRangeInt8(t *testing.T) {
	// -129 cannot fit in bit<8>: signed range is [-128, 256).
	resolveErr(t, "eth/ipv4/tcp where ipv4.ttl == -129", nil, "does not fit")
}

// resolveStrict parses expr and resolves it with StrictArithLint
// enabled, returning the error (if any) for assertion. Helper keeps
// the F1 tests compact.
func resolveStrict(t *testing.T, expr string) error {
	t.Helper()
	f, err := parser.Parse(expr, "t.dsl", nil)
	if err != nil {
		t.Fatalf("parse(%q): %v", expr, err)
	}
	_, err = ResolveWithOptions(f, loadVocab(t), nil, Options{StrictArithLint: true})
	return err
}

func TestResolveStrictArithLintRejectsTwoFieldAdd(t *testing.T) {
	err := resolveStrict(t, "eth/ipv4/tcp where tcp.dport + tcp.sport > 100")
	if err == nil || !strings.Contains(err.Error(), "likely overflows") {
		t.Fatalf("err = %v; want overflow-suspect error", err)
	}
}

func TestResolveStrictArithLintAllowsFieldPlusConst(t *testing.T) {
	// Single field + small const is the common, intentional pattern;
	// strict mode must not false-positive on it.
	if err := resolveStrict(t, "eth/ipv4/tcp where tcp.dport + 1 > 100"); err != nil {
		t.Fatalf("err = %v; want clean resolve", err)
	}
}

func TestResolveStrictArithLintRejectsFieldMinusEqualWidth(t *testing.T) {
	err := resolveStrict(t, "eth/ipv4/tcp where tcp.dport - tcp.sport > 100")
	if err == nil || !strings.Contains(err.Error(), "likely underflows") {
		t.Fatalf("err = %v; want underflow-suspect error", err)
	}
}

func TestResolveStrictArithLintOffByDefault(t *testing.T) {
	// Without StrictArithLint, two-field arith resolves cleanly —
	// the typed-OK / silent-wrap contract from §6.1 stays intact.
	resolveOK(t, "eth/ipv4/tcp where tcp.dport + tcp.sport > 100", nil)
}

func TestResolveAllExamples(t *testing.T) {
	// Each entry lists: (expr, should resolve?). Examples that require
	// protocols or features outside the MVP vocabulary — MPLS, VXLAN,
	// CW, three-stage SRv6 — are expected to fail clearly.
	cases := []struct {
		name      string
		expr      string
		wantErr   bool
		wantInErr string
	}{
		{"basic", "eth/ipv4/tcp[dport==443]", false, ""},
		{"cidr", "eth/ipv4[src==10.0.0.0/8]/tcp", false, ""},
		{"vlan_opt", "eth/vlan?/ipv4/tcp", false, ""},
		{"mpls_stack", "eth/mpls{1,8}/ipv4/tcp", false, ""},
		{"vxlan_with_labels", "eth/ipv4@outer/udp/vxlan[vni==100]/eth/ipv4@inner/tcp[dport==80]", false, ""},
		// Three labeled IPv6 instances exceed the label cap.
		{"srv6_three_stage", "eth/ipv6@transit/srv6/ipv6@service/srv6/ipv6@user/tcp", true, "3 labeled instances"},
		{"gtp", "eth/ipv4/udp/gtp[teid==0x12345]/ipv4/tcp[dport==443]", false, ""},
		{"l3vpn", "eth/mpls+/ipv4/tcp", false, ""},
		{"l2vpn_no_cw", "eth/mpls+/eth@inner/ipv4/tcp", false, ""},
		// cw has only a NO_CHECK edge under mpls, so its absence cannot be
		// detected: `cw?` is ill-typed (spec vector typ-optional-nocheck).
		{"l2vpn_cw", "eth/mpls+/cw/eth@inner/ipv4/tcp", false, ""},
		{"l2vpn_cw_optional", "eth/mpls+/cw?/eth@inner/ipv4/tcp", true, "cannot detect absence"},
		{"where_arith_gtp", "eth/ipv4@outer/udp/gtp/ipv4@inner/tcp where outer.total_length == inner.total_length + 36", false, ""},
		{"where_action", "eth/ipv4/tcp where action == XDP_DROP", false, ""},
		{"capture_truncated", "eth/ipv4/tcp[dport==443] capture headers+64", false, ""},
		{"capture_conditional", "eth/ipv4/tcp[dport==443] capture headers where action == XDP_PASS capture all where action == XDP_DROP", false, ""},
	}
	// Example list mixes action-bearing and pure expressions; pass the
	// XDP action map throughout so action atoms resolve. Reserved
	// labels match so tests that touch @label collisions stay honest.
	reserved := reservedFromActions(xdpTestActions)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, err := parser.Parse(tc.expr, "ex.dsl", reserved)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			_, err = Resolve(f, loadVocab(t), xdpTestActions)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error containing %q", tc.wantInErr)
				}
				if tc.wantInErr != "" && !strings.Contains(err.Error(), tc.wantInErr) {
					t.Errorf("error = %v; want contains %q", err, tc.wantInErr)
				}
			} else if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

// TestResolveBracketNestedOptionPath: inside a bracket an option the walk
// locates can be named the long way (`options.MSS.value`, the same ref as
// `mss.value`) and a stack inside it through the option
// (`options.SACK.blocks[0].left`); the stack alone is refused, in a bracket
// and in a where clause, as in the spec.
func TestResolveBracketNestedOptionPath(t *testing.T) {
	long := resolveOK(t, "eth/ipv4/tcp[options.MSS.value == 1460]", nil)
	short := resolveOK(t, "eth/ipv4/tcp[mss.value == 1460]", nil)
	l, s := long.Layers[2].Predicates[0].Field, short.Layers[2].Predicates[0].Field
	if l.Aux.OutParam != s.Aux.OutParam || l.Aux.FieldBitOff != s.Aux.FieldBitOff || l.Aux.FieldBitWidth != s.Aux.FieldBitWidth {
		t.Errorf("options.MSS.value resolves to %+v, mss.value to %+v", *l.Aux, *s.Aux)
	}
	sack := resolveOK(t, "eth/ipv4/tcp[options.SACK.blocks[1].right == 5]", nil).Layers[2].Predicates[0].Field
	if sack.Aux.OwnerOption == nil || sack.Aux.Stack == nil || !sack.Aux.Stack.IsStatic || sack.Aux.Stack.Static != 1 {
		t.Errorf("options.SACK.blocks[1].right: aux %+v", *sack.Aux)
	}
	resolveOK(t, "eth/ipv4[options.RR.addrs[0].addr == 10.0.0.1]/tcp", nil)
	for expr, want := range map[string]string{
		"eth/ipv4/tcp[blocks[0].left == 5]":                       "tcp.blocks is reached through tcp.options.SACK",
		"eth/ipv4/tcp where tcp.blocks[0].left == 5":              "tcp.blocks is reached through tcp.options.SACK",
		"eth/ipv4/tcp[options.SACK.blocks.left == 5]":             "needs an index inside a bracket predicate",
		"eth/ipv4/tcp[options.SACK.blocks[tcp.window].left == 5]": "requires a constant index",
		"eth/ipv4/tcp[options.MSS.exists == 1]":                   "Bool atom of a where clause",
		"eth/ipv4/tcp[options.NOPE.value == 1]":                   `no option named "NOPE" (declared options: [MSS SACK SACK_PERM TS WS])`,
		"eth/ipv4/tcp[opts.MSS.value == 1]":                       "nested field access",
		"eth/ipv4/tcp[options[0].MSS.value == 1]":                 "does not take an index",
	} {
		resolveErr(t, expr, nil, want)
	}
}

// TestResolveNamedConstBracket: a constant of the field's enum becomes
// its integer in the IR, and the AST keeps the name.
func TestResolveNamedConstBracket(t *testing.T) {
	f, err := parser.Parse("eth/ipv4/tcp[flags == SYN]", "t.dsl", nil)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	p, err := Resolve(f, loadVocab(t), nil)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if v := p.Layers[2].Predicates[0].Value; v.Kind != ast.ValInt || v.Int != 2 || v.Raw != "SYN" {
		t.Errorf("IR value = %+v, want the integer 2 (raw SYN)", v)
	}
	if v := f.Layers[2].Predicates[0].Value; v.Kind != ast.ValIdent || v.Ident != "SYN" {
		t.Errorf("AST value = %+v, want the identifier SYN untouched", v)
	}

	f, err = parser.Parse("eth/ipv4/icmp[type in [ECHO_REQUEST, 3, ECHO_REPLY]]", "t.dsl", nil)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	p, err = Resolve(f, loadVocab(t), nil)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	got := p.Layers[2].Predicates[0].List
	if len(got) != 3 || got[0].Kind != ast.ValInt || got[0].Int != 8 || got[1].Int != 3 || got[2].Kind != ast.ValInt || got[2].Int != 0 {
		t.Errorf("IR list = %+v, %+v, %+v; want 8, 3, 0", got[0], got[1], got[2])
	}
	if l := f.Layers[2].Predicates[0].List; l[0].Kind != ast.ValIdent || l[2].Kind != ast.ValIdent {
		t.Errorf("AST list was rewritten: %+v, %+v", l[0], l[2])
	}
}

// TestResolveNamedConstWhere: the bare identifiers of one comparison
// take their values from the enum its qualified fields share.
func TestResolveNamedConstWhere(t *testing.T) {
	p := resolveOK(t, "eth/ipv4/tcp where tcp.flags & (SYN | ACK) == SYN", nil)
	c := p.Where
	if c.ArithR.Kind != ast.ArithConst || c.ArithR.Const != 2 {
		t.Errorf("right side = %+v, want the constant 2", c.ArithR)
	}
	or := c.ArithL.Right
	if or.Left.Kind != ast.ArithConst || or.Left.Const != 2 || or.Right.Kind != ast.ArithConst || or.Right.Const != 0x10 {
		t.Errorf("(SYN | ACK) = %+v | %+v, want 2 | 0x10", or.Left, or.Right)
	}
	// every reference of the comparison names the same enum
	resolveOK(t, "eth/ipv4/tcp where tcp.flags & SYN == tcp.flags & ACK", nil)
	resolveOK(t, "eth/ipv4@outer/ipv4@inner/tcp where outer.flags == inner.flags | DF", nil)
	// the scope is one comparison: two enums in two comparisons are fine
	resolveOK(t, "eth/ipv4/tcp where tcp.flags & SYN != 0 and ipv4.flags & DF != 0", nil)
	resolveOK(t, "eth/ipv4/udp/gtp where any(gtp.exts.next_ext == PDU_SESSION_CONTAINER)", nil)
}

func TestResolveNamedConstRejects(t *testing.T) {
	cases := []struct{ expr, want string }{
		// unknown name: the enum's names are listed
		{"eth/ipv4/tcp[flags == NO_SUCH_FLAG]", `tcp.flags has no named constant "NO_SUCH_FLAG" (enum tcp_flags_t declares: FIN, SYN,`},
		{"eth/ipv4/tcp[flags == syn]", `tcp.flags has no named constant "syn"`},
		{"eth/ipv4/icmp[type in [ECHO_REQUEST, NOPE]]", `icmp.type has no named constant "NOPE"`},
		{"eth/ipv4/tcp where tcp.flags & NO_SUCH_FLAG != 0", `tcp.flags has no named constant "NO_SUCH_FLAG"`},
		// a constant of another field
		{"eth/ipv4/tcp[dport == SYN]", `tcp.dport has no named constants, so "SYN" is not a predicate value for it`},
		{"eth/ipv4/tcp where tcp.dport == SYN", `"SYN" is not a field reference (a field in a where clause is qualified: '<proto>.<field>' or '<label>.<field>'), and tcp.dport has no named constants it could stand for`},
		// a forgotten qualifier in a where comparison: the message names
		// that mistake, not the bracket's "predicate value"
		{"eth/ipv4/tcp where tcp.sport == dport", `"dport" is not a field reference (a field in a where clause is qualified`},
		{"eth/ipv4/tcp where tcp.sport + sport == dport", `"sport" is not a field reference`},
		{"eth/ipv4/tcp where dport == 80", `field path "dport" must be qualified`},
		// a labelled layer and a stack element are named as the filter names them
		{"eth/ipv4@o/udp/vxlan/eth/ipv4@i/tcp where i.ttl == NOPE", `and i.ttl has no named constants`},
		{"eth/ipv4/udp/gtp where gtp.exts[1].next_ext == NOPE", `gtp.exts[1].next_ext has no named constant "NOPE"`},
		// a Bool literal is not a constant of the enum
		{"eth/ipv4/tcp[flags == true]", `tcp.flags has no named constant "true" (enum tcp_flags_t declares: FIN, SYN,`},
		// `in [...]`: the first alternative that fails is the one reported
		{"eth/ipv4/icmp[type in [256, NOPE]]", `value 256 does not fit in 8-bit field icmp.type`},
		{"eth/ipv4/icmp[type in [NOPE, 256]]", `icmp.type has no named constant "NOPE"`},
		{"eth/ipv4/icmp[type == SYN]", `icmp.type has no named constant "SYN"`},
		{"eth/ipv4/sctp[chunk.flags == INIT]", `sctp.chunk.flags has no named constants`},
		// a bit-slice has no named constants
		{"eth/ipv4/tcp[flags[0:4] == SYN]", `named constant "SYN" cannot be used with the bit-slice tcp.flags[0:4]`},
		{"eth/ipv4/tcp where tcp.flags[0:4] == SYN", `named constant "SYN" cannot be used with the bit-slice tcp.flags[0:4]`},
		{"eth/ipv4/tcp where tcp.flags & SYN == tcp.flags[0:4]", `cannot be used with the bit-slice tcp.flags[0:4]`},
		// fields of two enums (or of one and none) in one comparison
		{"eth/ipv4/icmp where (ipv4.flags & DF) == icmp.type", `named constant "DF" is ambiguous: ipv4.flags and icmp.type`},
		{"eth/ipv4/tcp where tcp.flags & SYN == tcp.dport", `named constant "SYN" is ambiguous: tcp.flags and tcp.dport`},
		// no field at all: the identifier is an unqualified field path
		{"eth/ipv4/tcp where SYN == 2", `field path "SYN" must be qualified`},
		{"eth/ipv4/tcp where foo == 1", `field path "foo" must be qualified`},
		// an ill-formed field is reported before the constant
		{"eth/ipv4/tcp where tcp.nope & SYN != 0", `protocol "tcp" has no field "nope"`},
	}
	for _, tc := range cases {
		t.Run(tc.expr, func(t *testing.T) { resolveErr(t, tc.expr, nil, tc.want) })
	}
}

// TestResolveNamedConstTableRule pins when two fields of one comparison
// share their named constants: when their tables are equal member by
// member, in declaration order. The enum's name and its width are not
// part of the rule.
func TestResolveNamedConstTableRule(t *testing.T) {
	v, err := vocab.Load(fstest.MapFS{"vocab/foo.p4": &fstest.MapFile{Data: []byte(`
enum bit<8>  a_t     { X = 1, Y = 2 }
enum bit<8>  b_t     { X = 1, Y = 2 }
enum bit<8>  rev_t   { Y = 2, X = 1 }
enum bit<16> wide_t  { X = 1, Y = 2 }
header foo_h { a_t a; b_t b; rev_t rev; wide_t wide; }
parser F(packet_in pkt, out foo_h h) { state start { pkt.extract(h); transition accept; } }
`)}}, "vocab")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	cases := []struct{ expr, want string }{
		{"foo where foo.a == foo.b | X", ""},    // another enum, the same table
		{"foo where foo.a == foo.wide | X", ""}, // the same table at another width
		{"foo where foo.a == foo.rev | X", `named constant "X" is ambiguous: foo.a and foo.rev`},
	}
	for _, tc := range cases {
		t.Run(tc.expr, func(t *testing.T) {
			f, err := parser.Parse(tc.expr, "t.dsl", nil)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			p, err := Resolve(f, v, nil)
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("err = %v, want it to contain %q", err, tc.want)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolve: %v", err)
			}
			if x := p.Where.ArithR.Right; x.Kind != ast.ArithConst || x.Const != 1 {
				t.Errorf("X = %+v, want the constant 1", x)
			}
		})
	}
}

// TestUnboundNamedConstFails: a bare name is a field node without a
// field until bindNamedConsts gives it its value. One that was never
// bound must stop the type check instead of reading as a number.
func TestUnboundNamedConstFails(t *testing.T) {
	var sc constScope
	e, err := (&resolver{}).resolveArith(&ast.ArithExpr{Kind: ast.ArithField, Field: &ast.FieldPath{Parts: []string{"SYN"}}}, &sc)
	if err != nil || len(sc.bare) != 1 {
		t.Fatalf("resolveArith = %+v, %v (bare %d)", e, err, len(sc.bare))
	}
	if e.Kind == ast.ArithConst {
		t.Fatalf("unbound name is already a constant: %+v", e)
	}
	c := &ir.Condition{Kind: ast.WAtomArith, ArithL: e, ArithR: &ir.ArithExpr{Kind: ast.ArithConst, Const: 2}}
	if err := checkArithCondition(c); err == nil || !strings.Contains(err.Error(), "named constant left unbound") {
		t.Errorf("checkArithCondition = %v, want the unbound error", err)
	}
}

// TestResolveLiteralCmpNamedConst: a hand-built literal comparison whose
// value is an identifier resolves like the arithmetic form the parser
// writes (spec Where.litCmp).
func TestResolveLiteralCmpNamedConst(t *testing.T) {
	f, err := parser.Parse("eth/ipv4/icmp where icmp.type == 8", "t.dsl", nil)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	lit := func(name string) {
		f.Where = &ast.WhereExpr{
			Kind:         ast.WAtomLiteralCmp,
			LiteralField: &ast.FieldPath{Parts: []string{"icmp", "type"}},
			LiteralOp:    ast.CmpEq,
			LiteralValue: &ast.Value{Kind: ast.ValIdent, Ident: name, Raw: name},
		}
	}
	lit("ECHO_REQUEST")
	p, err := Resolve(f, loadVocab(t), nil)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if c := p.Where; c.Kind != ast.WAtomArith || c.ArithL.Field == nil || c.ArithR.Const != 8 || c.Op != ast.CmpEq {
		t.Errorf("condition = %+v, want icmp.type == 8 as an arithmetic atom", c)
	}
	lit("NOPE")
	if _, err := Resolve(f, loadVocab(t), nil); err == nil || !strings.Contains(err.Error(), `has no named constant "NOPE"`) {
		t.Errorf("err = %v", err)
	}
}

// TestHeaderFieldCarriesEnum: every aux, stack and option field goes
// through headerField, so the enum constants and the bit offset of a
// field must both come out of it.
func TestHeaderFieldCarriesEnum(t *testing.T) {
	e := &p4lite.Enum{Name: "kind_t", Bits: 8, Members: []p4lite.EnumMember{{Name: "A", Value: 1}, {Name: "B", Value: 0x85}}}
	h := &p4lite.Header{Name: "opt_h", Fields: []p4lite.Field{
		{Name: "len", Bits: 12},
		{Name: "kind", Bits: 8, Enum: e},
	}}
	f, bitOff, ok := headerField(h, "kind")
	if !ok || bitOff != 12 || f.Bits != 8 {
		t.Fatalf("headerField(kind) = %+v, %d, %v", f, bitOff, ok)
	}
	if v, found := f.FindConst("B"); !found || v != 0x85 {
		t.Errorf("FindConst(B) = %#x, %v", v, found)
	}
	if _, found := f.FindConst("b"); found {
		t.Error("FindConst is case-sensitive: b must not match B")
	}
	plain, _, ok := headerField(h, "len")
	if !ok || plain.Enum != nil || len(plain.Consts()) != 0 {
		t.Errorf("plain field = %+v", plain)
	}
	if _, _, ok := headerField(h, "nope"); ok {
		t.Error("unknown field must not be found")
	}
	if _, _, ok := headerField(nil, "kind"); ok {
		t.Error("nil header must not be found")
	}
}

// TestResolveBracketRejectsFieldIndexAndExists: non-slice field indexes
// and `<aux>.exists` inside bracket predicates are rejected at resolve
// time (matching Lean applySlice / resolveRest).
func TestResolveBracketRejectsFieldIndexAndExists(t *testing.T) {
	v := loadVocab(t)
	cases := []struct {
		expr string
		want string
	}{
		{"eth/ipv4/tcp[flags[999] == 2]", `primary-header field "flags" does not accept an index`},
		{"eth/ipv4/tcp[flags[999] == SYN]", `primary-header field "flags" does not accept an index`},
		{"eth/ipv4/sctp[chunk.type[7] == 1]", `index on trailing field "type" is not supported`},
		{"eth/ipv4/sctp[chunk.type[7] == INIT]", `index on trailing field "type" is not supported`},
		{"eth/ipv4/udp/gtp[exts[0].next_ext[0] == 0]", `index on trailing field "next_ext" is not supported`},
		{"eth/ipv4/udp/gtp[exts[0].next_ext[0] == NONE]", `index on trailing field "next_ext" is not supported`},
		{"eth/ipv4/udp/gtp[opt.exists == 1]", `gtp.opt.exists is a Bool atom of a where clause`},
		{"eth/ipv4/udp/gtp[opt.exists == NONE]", `gtp.opt.exists is a Bool atom of a where clause`},
		{"eth/ipv4/udp/gtp[opt.exists == 1..2]", `gtp.opt.exists is a Bool atom of a where clause`},
		{"eth/ipv4/tcp[dport[9223372036854775808:9223372036854775816] == 0]", `exceeds field width bit<16>`},
		{"eth/ipv4/tcp where tcp.options[0].MSS.value == 1460", `"options" in tcp.options[0].MSS.value does not take an index`},
		{"eth/ipv4/tcp where tcp.options.MSS[0].value == 1460", `"MSS" in tcp.options.MSS[0].value does not take an index`},
		{"eth/ipv4/tcp where tcp.options[0].SACK.blocks[0].left == 0", `"options" in tcp.options[0].SACK.blocks[0].left does not take an index`},
		{"eth/ipv4/tcp where tcp.options.SACK[0].blocks[0].left == 0", `"SACK" in tcp.options.SACK[0].blocks[0].left does not take an index`},
		{"eth/ipv4/tcp where tcp.options[0].MSS.exists", `"options" in tcp.options[0].MSS.exists does not take an index`},
		{"eth/ipv4/tcp where tcp.options.MSS[0].exists", `"MSS" in tcp.options.MSS[0].exists does not take an index`},
		{"eth/ipv4/udp/gtp where gtp.opt.exists[0] == 1", `index on trailing field "exists" is not supported`},
		{"eth/ipv4/udp/gtp where gtp.opt.exists[0:1] == 1", `gtp.opt.exists is a Bool atom of a where clause`},
		{"eth/ipv4/udp/gtp where gtp.exts[0:1].next_ext == 0", `stack "exts" does not take a bit-slice`},
		{"eth/ipv4/udp/gtp where true or gtp.exts[ipv4.ttl].next_ext == 0", `dynamic index "ipv4.ttl" must reference a primary-header field of gtp`},
	}
	for _, tc := range cases {
		t.Run(tc.expr, func(t *testing.T) {
			f, err := parser.Parse(tc.expr, "t.dsl", nil)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if _, err := Resolve(f, v, nil); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Resolve(%q) err = %v, want substring %q", tc.expr, err, tc.want)
			}
		})
	}
}

// TestResolveQuantifierBindingAndUnboundIterators: unbound index-less
// stack references (including inside constant-folded branches, option
// stacks, and capture conditions) and nested quantifiers over an
// already-bound stack are rejected by the resolver (spec Eval/Check.lean).
func TestResolveQuantifierBindingAndUnboundIterators(t *testing.T) {
	v := loadVocab(t)
	rejects := []struct {
		expr string
		want string
	}{
		{"eth/ipv4/udp/gtp where gtp.exts.next_ext == 0", "index-less stack reference gtp.exts.next_ext outside any/all"},
		{"eth/ipv4/udp/gtp where false and gtp.exts.next_ext == 0", "index-less stack reference gtp.exts.next_ext outside any/all"},
		{"eth/ipv4/udp/gtp where true or gtp.exts.next_ext == NONE", "index-less stack reference gtp.exts.next_ext outside any/all"},
		{"eth/ipv4/udp/gtp where (gtp.exts.next_ext == 0) == true", "index-less stack reference gtp.exts.next_ext outside any/all"},
		{"eth/ipv4/udp/gtp where any(any(gtp.exts.next_ext == 0))", "any/all requires exactly one unbound index-less aux header stack reference inside"},
		{"eth/ipv4/udp/gtp where true or any(any(gtp.exts.next_ext == NONE))", "any/all requires exactly one unbound index-less aux header stack reference inside"},
		{"eth/ipv4/udp/gtp where any(gtp.exts.next_ext == 0 and any(gtp.exts.next_ext == 0))", "any/all requires exactly one unbound index-less aux header stack reference inside"},
		{"eth/ipv4/udp/gtp where any(gtp.exts.next_ext == 0) and gtp.exts.next_ext == 0", "index-less stack reference gtp.exts.next_ext outside any/all"},
		{"eth/ipv4/udp/gtp where any(gtp.exts.next_ext == 0) == (gtp.exts.next_ext == 0)", "index-less stack reference gtp.exts.next_ext outside any/all"},
		{"eth/ipv4/tcp where tcp.options.SACK.blocks.left == 0", "index-less stack reference tcp.options.SACK.blocks.left outside any/all"},
		{"eth/ipv4/udp/gtp capture headers where gtp.exts.next_ext == 0", "index-less stack reference gtp.exts.next_ext outside any/all"},
	}
	for _, tc := range rejects {
		t.Run("reject/"+tc.expr, func(t *testing.T) {
			f, err := parser.Parse(tc.expr, "t.dsl", nil)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if _, err := Resolve(f, v, nil); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Resolve(%q) err = %v, want substring %q", tc.expr, err, tc.want)
			}
		})
	}
	accepts := []string{
		"eth/ipv4/udp/gtp where any((gtp.exts.next_ext == NONE) == true)",
		"eth/ipv4/udp/gtp where any(gtp.opt.exists == (gtp.exts.next_ext == NONE))",
		"eth/ipv4/udp/gtp where all((gtp.exts.next_ext == 0) != false)",
		"eth/ipv4/udp/gtp where any(gtp.exts.next_ext == 0) and any(gtp.exts.next_ext == NONE)",
		"eth/ipv4/tcp where any((tcp.options.SACK.blocks.left == 1) == true)",
	}
	for _, expr := range accepts {
		t.Run("accept/"+expr, func(t *testing.T) {
			f, err := parser.Parse(expr, "t.dsl", nil)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if _, err := Resolve(f, v, nil); err != nil {
				t.Errorf("Resolve(%q) unexpected err = %v", expr, err)
			}
		})
	}
}

// TestResolveLiteralCmpNilValueDoesNotPanic verifies a programmatic
// WAtomLiteralCmp with a nil LiteralValue returns an error rather than
// panicking.
func TestResolveLiteralCmpNilValueDoesNotPanic(t *testing.T) {
	f, err := parser.Parse("eth/ipv4/tcp", "t.dsl", nil)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	f.Where = &ast.WhereExpr{
		Kind:         ast.WAtomLiteralCmp,
		LiteralField: &ast.FieldPath{Parts: []string{"ipv4", "src"}},
		LiteralOp:    ast.CmpEq,
		LiteralValue: nil,
	}
	if _, err := Resolve(f, loadVocab(t), nil); err == nil || !strings.Contains(err.Error(), "nil literal value") {
		t.Errorf("Resolve(nil LiteralValue) err = %v, want nil literal value error", err)
	}
}

// TestResolveExistsIndexParserAndProgrammaticGuards exercises resolver
// rejection of indexed/sliced `.exists` atoms (which the parser no
// longer strips into bare WAtomBoolExists) and programmatic AST
// nil/index guards so invalid hand-built ASTs return errors rather than
// panicking.
func TestResolveExistsIndexParserAndProgrammaticGuards(t *testing.T) {
	v := loadVocab(t)
	for _, tc := range []struct {
		expr string
		want string
	}{
		{"eth/ipv4/udp/gtp where gtp.opt.exists[0]", `index on trailing field "exists" is not supported`},
		{"eth/ipv4/udp/gtp where gtp.opt.exists[0:1]", `gtp.opt.exists is a Bool atom of a where clause`},
		{"eth/ipv4/udp/gtp where gtp.opt.exists[gtp.exts.next_ext]", `index on trailing field "exists" is not supported`},
		{"eth/ipv4/tcp where tcp.options.MSS.exists[99]", `index on trailing field "exists" is not supported`},
	} {
		t.Run("indexed-exists/"+tc.expr, func(t *testing.T) {
			f, err := parser.Parse(tc.expr, "t.dsl", nil)
			if err != nil {
				return
			}
			if _, err := Resolve(f, v, nil); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Resolve(%q) err = %v, want substring %q", tc.expr, err, tc.want)
			}
		})
	}
	base := func(expr string) *ast.Filter {
		f, err := parser.Parse(expr, "t.dsl", nil)
		if err != nil {
			t.Fatalf("parse %q: %v", expr, err)
		}
		return f
	}
	cases := []struct {
		name  string
		build func() *ast.Filter
		want  string
	}{
		{
			name: "arith-exists",
			build: func() *ast.Filter {
				f := base("eth/ipv4/udp/gtp")
				f.Where = &ast.WhereExpr{
					Kind:   ast.WAtomArith,
					ArithL: &ast.ArithExpr{Kind: ast.ArithField, Field: &ast.FieldPath{Parts: []string{"gtp", "opt", "exists"}}},
					ArithR: &ast.ArithExpr{Kind: ast.ArithConst, Const: 1},
					Op:     ast.CmpEq,
				}
				return f
			},
			want: "gtp.opt.exists is a Bool atom of a where clause",
		},
		{
			name: "nil-bool-exists",
			build: func() *ast.Filter {
				f := base("eth/ipv4/udp/gtp")
				f.Where = &ast.WhereExpr{Kind: ast.WAtomBoolExists}
				return f
			},
			want: "empty bool-exists field path",
		},
		{
			name: "short-bool-valid",
			build: func() *ast.Filter {
				f := base("eth/ipv4/tcp")
				f.Where = &ast.WhereExpr{Kind: ast.WAtomBoolValid, BoolField: &ast.FieldPath{Parts: []string{"tcp"}}}
				return f
			},
			want: "options.valid requires <layer>.<option_segment>",
		},
		{
			name: "indexed-bool-valid",
			build: func() *ast.Filter {
				f := base("eth/ipv4/tcp")
				f.Where = &ast.WhereExpr{
					Kind: ast.WAtomBoolValid,
					BoolField: &ast.FieldPath{
						Parts:   []string{"tcp", "options"},
						Indices: []*ast.IndexExpr{nil, {IsInt: true, Int: 0}},
					},
				}
				return f
			},
			want: `"options" in tcp.options[0].valid does not take an index`,
		},
		{
			name: "nil-pred-valid",
			build: func() *ast.Filter {
				f := base("eth/ipv4/tcp")
				f.Layers[2].Predicates = []*ast.Predicate{{Kind: ast.PredValid}}
				return f
			},
			want: "empty options.valid field path",
		},
		{
			name: "indexed-pred-valid",
			build: func() *ast.Filter {
				f := base("eth/ipv4/tcp")
				f.Layers[2].Predicates = []*ast.Predicate{{
					Kind:  ast.PredValid,
					Field: &ast.FieldPath{Parts: []string{"options"}, Indices: []*ast.IndexExpr{{IsInt: true, Int: 0}}},
				}}
				return f
			},
			want: `"options" in options[0].valid does not take an index`,
		},
		{
			name: "nil-pred-cmp-value",
			build: func() *ast.Filter {
				f := base("eth/ipv4/tcp")
				f.Layers[2].Predicates = []*ast.Predicate{{
					Kind:  ast.PredCmp,
					Field: &ast.FieldPath{Parts: []string{"dport"}},
					Op:    ast.CmpEq,
				}}
				return f
			},
			want: "nil predicate value",
		},
		{
			name: "nil-pred-in-elem",
			build: func() *ast.Filter {
				f := base("eth/ipv4/tcp")
				f.Layers[2].Predicates = []*ast.Predicate{{
					Kind:  ast.PredIn,
					Field: &ast.FieldPath{Parts: []string{"dport"}},
					List:  []*ast.Value{nil},
				}}
				return f
			},
			want: "nil alternative in 'in' predicate",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Resolve(tc.build(), v, nil); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Resolve(%s) err = %v, want substring %q", tc.name, err, tc.want)
			}
		})
	}
}

func TestResolvePktLenTyping(t *testing.T) {
	v := loadVocab(t)
	for _, good := range []string{
		"where pkt_len() > 1500",
		"where pkt_len() == 4294967295",
		"where pkt_len() == -1",
		"eth/ipv4/tcp where ipv4.total_length + 14 == pkt_len()",
		"eth/ipv6/tcp where ipv6.src + pkt_len() == ipv6.dst",
		"eth/ipv4/tcp where tcp.flags + pkt_len() != SYN",
	} {
		f, err := parser.Parse(good, "t", nil)
		if err != nil {
			t.Fatalf("Parse(%q): %v", good, err)
		}
		if _, err := Resolve(f, v, nil); err != nil {
			t.Errorf("Resolve(%q): unexpected error: %v", good, err)
		}
	}

	for _, bad := range []struct {
		src, want string
	}{
		{"where pkt_len() == 4294967296", "bit<32>"},
		{"eth/ipv4 where ipv4.ttl + 300 == pkt_len()", "bit<8>"},
	} {
		f, err := parser.Parse(bad.src, "t", nil)
		if err != nil {
			t.Fatalf("Parse(%q): %v", bad.src, err)
		}
		if _, err := Resolve(f, v, nil); err == nil || !strings.Contains(err.Error(), bad.want) {
			t.Errorf("Resolve(%q) err = %v, want substring %q", bad.src, err, bad.want)
		}
	}

	// StrictArithLint is restricted to field operands, so safe pkt_len()
	// arithmetic must remain accepted under StrictArithLint.
	for _, expr := range []string{
		"where pkt_len() - pkt_len() == 0",
		"where pkt_len() + pkt_len() > 0",
	} {
		f, err := parser.Parse(expr, "t", nil)
		if err != nil {
			t.Fatalf("Parse(%q): %v", expr, err)
		}
		if _, err := ResolveWithOptions(f, v, nil, Options{StrictArithLint: true}); err != nil {
			t.Errorf("ResolveWithOptions(%q, StrictArithLint): unexpected error: %v", expr, err)
		}
	}
}

func TestMissingDispatchMessage(t *testing.T) {
	const guidance = "arp can follow eth, qinq, snap, vlan. To allow ipv4/arp, declare KUNAI_ARP_IPV4_<FIELD> or KUNAI_ARP_IPV4_NO_CHECK in arp.p4"
	for _, expr := range []string{"eth/ipv4/arp", "eth/(ipv4|ipv6)/arp"} {
		resolveErr(t, expr, nil, `no dispatch constant for "arp" under "ipv4". `+guidance)
	}
	resolveErr(t, "eth/ipv4/udp/geneve?/eth", nil, `no dispatch constant for "eth" under "udp" (eth follows udp when geneve? is absent)`)
	resolveErr(t, "eth/(ipv4|ipv6)/udp?/dns", nil, `no dispatch constant for "dns" under "ipv4" (dns follows ipv4 when udp? is absent)`)
	resolveErr(t, "eth/ipv4/udp?/(dns|gtp)", nil, `no dispatch constant for "dns" under "ipv4" (dns follows ipv4 when udp? is absent)`)
}

// Each alternative needs a field under every parent, even when the
// first parent uses a field and the second uses a child probe.
func TestAlternativesNeedFieldsUnderAllParents(t *testing.T) {
	for _, parents := range []string{"(geneve|gtp)", "(gtp|geneve)"} {
		resolveErr(t, "eth/ipv4/udp/"+parents+"/(ipv4|ipv6)", nil, "alternative ipv4 needs a field dispatch under gtp")
	}
}
