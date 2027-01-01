package dsltest

import "testing"

// TestMplsOptionalSelfEdge pins the optional continuation of an MPLS
// stack (`mpls/mpls?`, `mpls/mpls*`): the previous label's s bit decides
// whether the optional layer is present, so a one-label stack skips it
// and deeper stacks consume it.
func TestMplsOptionalSelfEdge(t *testing.T) {
	mpls := func(labels ...uint32) []byte {
		o := Defaults()
		o.MPLS = labels
		return Build(t, o)
	}
	opt := New(t, "eth/mpls/mpls?/ipv4/tcp")
	opt.MustMatch(t, mpls(16), "one label: the optional is absent")
	opt.MustMatch(t, mpls(16, 17), "two labels")
	opt.MustReject(t, mpls(16, 17, 18), "three labels: the second must end the stack")

	star := New(t, "eth/mpls/mpls*/ipv4/tcp")
	star.MustMatch(t, mpls(16), "one label")
	star.MustMatch(t, mpls(16, 17, 18, 19), "four labels")
	star.MustReject(t, mpls(), "no label: the mandatory first one is missing")

	rng := New(t, "eth/mpls/mpls{0,3}/ipv4/tcp")
	rng.MustMatch(t, mpls(16), "one label: zero optional labels")
	rng.MustMatch(t, mpls(16, 17), "two labels")
	rng.MustMatch(t, mpls(16, 17, 18, 19), "four labels: three optional")
	rng.MustReject(t, mpls(16, 17, 18, 19, 20), "five labels: over-run")

	// Each `mpls?` is "zero or one label ending the stack" (D-024): a
	// label it consumes must carry the s bit, so three labels over-run
	// the first optional even though a second optional follows.
	two := New(t, "eth/mpls/mpls?/mpls?/ipv4/tcp")
	two.MustMatch(t, mpls(16), "one label: both optionals read the first label's s bit")
	two.MustMatch(t, mpls(16, 17), "two labels")
	two.MustReject(t, mpls(16, 17, 18), "three labels: the first optional's label does not end the stack")

	// A mandatory self edge misses too once the previous label ended the
	// stack: `mpls/mpls` needs two labels (spec parent_dispatch).
	mandatory := New(t, "eth/mpls/mpls/ipv4/tcp")
	mandatory.MustMatch(t, mpls(16, 17), "two labels")
	mandatory.MustReject(t, mpls(16), "one label: the second mpls has no label to match")
}

// The group consumes the first label only on the MPLS branch. Put it
// first here to exercise the opposite member order to the Lean vectors.
func TestMplsMixedSelfEdge(t *testing.T) {
	packet := func(tag bool, labels ...uint32) []byte {
		o := Defaults()
		if tag {
			o.VLAN = []uint16{100}
		}
		o.MPLS = labels
		return Build(t, o)
	}
	const prefix = "eth/(mpls|vlan)/mpls"
	mandatory := New(t, prefix)
	mandatory.MustMatch(t, packet(true, 16), "VLAN dispatches to the first label")
	mandatory.MustMatch(t, packet(false, 16, 17), "the first label permits another")
	mandatory.MustReject(t, packet(false, 16), "an ended stack cannot consume IPv4 as a label")
	mandatory.MustReject(t, packet(true), "VLAN names IPv4")

	opt := New(t, prefix+"?/ipv4/tcp")
	opt.MustMatch(t, packet(false, 16), "ended stack skips the optional")
	opt.MustMatch(t, packet(false, 16, 17), "one more label")
	opt.MustReject(t, packet(false, 16, 17, 18), "optional label must end the stack")
	opt.MustMatch(t, packet(true), "absent label leaves VLAN as IPv4's parent")

	two := New(t, prefix+"?/mpls?/ipv4/tcp")
	two.MustMatch(t, packet(false, 16), "both peeks see the ended label")
	two.MustMatch(t, packet(true), "both peeks miss under VLAN")
	two.MustMatch(t, packet(true, 16), "second peek sees the first optional label")

	for _, q := range []string{"{0,3}", "{0,6}", "*"} {
		r := New(t, prefix+q+"/ipv4/tcp")
		r.MustMatch(t, packet(false, 16), q+" skips the ended stack")
		r.MustMatch(t, packet(true, 16, 17, 18), q+" consumes all three labels")
		wrong := packet(true)
		wrong[16], wrong[17] = 0x86, 0xdd
		r.MustReject(t, wrong, q+" cannot skip VLAN's IPv4 dispatch")
	}
	for _, q := range []string{"{2,3}", "{2,6}"} {
		r := New(t, prefix+q+"/ipv4/tcp")
		r.MustReject(t, packet(false, 16, 17), q+" excludes the group label from the minimum")
		r.MustMatch(t, packet(true, 16, 17), q+" counts both labels under VLAN")
		r.MustMatch(t, packet(false, 16, 17, 18), q+" counts two more labels")
	}
}

// Two adjacent mixed groups need field edges, which no bundled chain-end
// protocol has under itself. The vocabulary is the one of
// TestCompileAlternationMixedChainEndSelfEdge; the verdicts are the Lean
// evaluator's for the same vocabulary.
func TestMixedChainEndFieldSelfEdge(t *testing.T) {
	r := NewWithVocab(t, "root/(foo|bar)/(foo|bar)", loadVocab(t, map[string]string{
		"root": `header root_h { bit<8> proto; }`,
		"foo": `
const bit<8> KUNAI_FOO_ROOT_PROTO = 1;
const bit<8> KUNAI_FOO_FOO_NXT = 7;
const bit<8> KUNAI_FOO_BAR_NXT = 7;
const bit<1> FOO_CHAIN_END_END = 1;
header foo_h { bit<1> end; bit<7> pad; bit<8> nxt; }
`,
		"bar": `
const bit<8> KUNAI_BAR_ROOT_PROTO = 2;
const bit<8> KUNAI_BAR_FOO_NXT = 8;
const bit<8> KUNAI_BAR_BAR_NXT = 8;
header bar_h { bit<8> pad; bit<8> nxt; }
`,
	}))
	// root.proto, then the first byte (foo.end is its high bit) and nxt of
	// the first group's header; zeros fill the frame.
	packet := func(proto, first, nxt byte) []byte {
		return append([]byte{proto, first, nxt}, make([]byte, 15)...)
	}
	r.MustMatch(t, packet(1, 0x00, 7), "foo names foo")
	r.MustReject(t, packet(1, 0x80, 7), "an ended foo cannot continue with foo")
	r.MustMatch(t, packet(1, 0x80, 8), "an ended foo may continue with bar")
	r.MustMatch(t, packet(2, 0x80, 7), "bar has no end bit")
	r.MustMatch(t, packet(2, 0x00, 8), "bar names bar")
	r.MustReject(t, packet(1, 0x00, 9), "foo names neither")
	r.MustReject(t, packet(2, 0x00, 9), "bar names neither")
}
