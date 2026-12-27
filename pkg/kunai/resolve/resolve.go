// Package resolve binds an AST filter to a loaded vocabulary,
// producing a resolved IR that codegen can walk without re-consulting
// the vocabulary. The resolver:
//
//   - Looks up each protocol leaf in the vocabulary
//   - Selects a dispatch for each adjacent (parent, child) pair: the
//     child's Field const for that parent, else its NoCheck const
//     (vocab.ProtocolSpec.SelectDispatchConst), else self-validation
//     when the child's parser block rejects by default (selectDispatch)
//   - Tracks @label assignments, auto-indexes repeated protocols
//     without labels, and enforces the cap of MaxLabelInstancesPerProto
//     labeled instances per protocol
//   - Rejects unknown protocols and unknown field references
//   - Rejects chain shapes the typing rules exclude (alternation or
//     optional first layer, alternatives without a field dispatch,
//     optional layers whose absence cannot be detected) and marks the
//     predicates codegen does not emit yet
//
// Where-clause and capture-clause resolution live in where.go and
// capture.go.
package resolve

import (
	"fmt"
	"slices"
	"strings"

	"github.com/takehaya/bpf-ninja/pkg/kunai/ast"
	"github.com/takehaya/bpf-ninja/pkg/kunai/ir"
	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab"
)

// MaxLabelInstancesPerProto is the MVP limit on how many user-labeled
// instances of the same protocol a single filter may contain. The SRv6
// three-segment labelling case (@transit/@service/@user) is deferred.
const MaxLabelInstancesPerProto = 2

// Options control optional resolver passes that are off by default.
// Add fields here when introducing strict / lint-style checks that
// callers may opt into without changing the default behaviour.
type Options struct {
	// Values are integer expressions the host requests for matching packets.
	Values     []*ast.ArithExpr
	WideValues bool // allow a single field to occupy two result words

	// StrictArithLint promotes the F1 overflow-suspect lint from
	// silent to a resolver-level error. Triggered by where-clause
	// arith binops that almost certainly wrap at the field's natural
	// width — currently `field + field` / `field * field` and
	// `field - field` with RHS at least as wide as LHS. Off by
	// default so the existing typed-OK / silent-wrap behaviour stays
	// the contract for unaware callers.
	StrictArithLint bool

	// PacketStartsAtL3 mirrors codegen.HostLayout.PacketStartsAtL3:
	// the host's packet window begins at the network header, so the
	// chain-root advice flips — an `eth/...` root would misparse and
	// draw the warning, while ipv4/ipv6 roots are the expected entry.
	PacketStartsAtL3 bool

	// PacketStartsAtPayload mirrors codegen.HostLayout.PacketStartsAtPayload:
	// the host's packet window begins at L7 payload bytes (no L2/L3 header),
	// so the L2 `'eth'` chain-root warning is suppressed.
	PacketStartsAtPayload bool
}

// Resolve walks an AST filter, binds every symbolic reference to the
// vocabulary, and returns a resolved IR program. allowedActions names
// the symbolic identifiers the host accepts in `where action == NAME`
// atoms; pass nil when the host disables action atoms (the resolver
// will then reject any such atom with a clear error). Typically this
// is the keys of Capabilities.Action.
func Resolve(f *ast.Filter, vocabulary map[string]*vocab.ProtocolSpec, allowedActions map[string]int32) (*ir.Program, error) {
	return ResolveWithOptions(f, vocabulary, allowedActions, Options{})
}

// ResolveWithOptions is Resolve with caller-supplied Options.
// Existing callers should keep using Resolve; this entry point is
// for hosts that want to enable a lint pass.
func ResolveWithOptions(f *ast.Filter, vocabulary map[string]*vocab.ProtocolSpec, allowedActions map[string]int32, opts Options) (*ir.Program, error) {
	if f == nil {
		return nil, errorf(ast.Position{}, "nil filter")
	}
	r := &resolver{
		vocab:           vocabulary,
		allowedActions:  allowedActions,
		opts:            opts,
		labels:          make(map[string]*ir.LayerInstance),
		protoLabelCount: make(map[string]int),
		protoAutoIndex:  make(map[string]int),
	}
	return r.resolveFilter(f)
}

type resolver struct {
	vocab           map[string]*vocab.ProtocolSpec
	allowedActions  map[string]int32             // host-declared action symbols
	opts            Options                      // caller-supplied resolver options
	labels          map[string]*ir.LayerInstance // explicit @labels + auto "proto#index"
	protoLabelCount map[string]int               // count of user-labeled instances per proto
	protoAutoIndex  map[string]int               // next auto-index per proto

	// flatLayers is populated as layers are resolved, giving
	// where-clause resolution a complete map of reachable instances.
	flatLayers []*ir.LayerInstance
}

func (r *resolver) resolveFilter(f *ast.Filter) (*ir.Program, error) {
	layers := make([]*ir.LayerInstance, 0, len(f.Layers))
	for i, al := range f.Layers {
		var parent *ir.LayerInstance
		if i > 0 {
			parent = layers[i-1]
		}
		li, err := r.resolveLayer(al, parent)
		if err != nil {
			return nil, err
		}
		layers = append(layers, li)
	}

	if err := checkChainShape(layers); err != nil {
		return nil, err
	}

	for proto, count := range r.protoLabelCount {
		if count > MaxLabelInstancesPerProto {
			return nil, errorf(f.Pos, "protocol %q has %d labeled instances; MVP supports up to %d (@outer/@inner). SRv6 3-stage labelling is deferred", proto, count, MaxLabelInstancesPerProto)
		}
	}

	var where *ir.Condition
	if f.Where != nil {
		w, err := r.resolveWhere(f.Where)
		if err != nil {
			return nil, err
		}
		where = w
	}

	captures := make([]*ir.CaptureClause, 0, len(f.Captures))
	for _, ac := range f.Captures {
		c, err := r.resolveCapture(ac)
		if err != nil {
			return nil, err
		}
		captures = append(captures, c)
	}

	p := &ir.Program{
		Layers:     layers,
		Where:      where,
		Captures:   captures,
		LabelTable: r.labels,
		Pos:        f.Pos,
	}
	for i, a := range r.opts.Values {
		e, err := r.resolveValue(a)
		if err != nil {
			return nil, fmt.Errorf("value %d: %w", i+1, err)
		}
		p.Values = append(p.Values, e)
	}
	addChainRootWarning(p, f, r.opts)
	if err := checkRuntimeParents(p, f); err != nil {
		return nil, err
	}
	if err := dropEmptyLayers(p); err != nil {
		return nil, err
	}
	addUnreachableChainWarning(p)
	addShadowedAlternativeWarning(p)
	markRuntimeOffsetLayers(p)
	if err := markCascadeParents(p); err != nil {
		return nil, err
	}
	return p, nil
}

// markCascadeParents makes the optional layers whose presence codegen
// must test record it (NeedsRuntimeOffset): a layer that follows several
// possible runtime parents dispatching it differently
// (ir.NeedsParentCascade, D-034) picks its dispatch by testing those
// optionals' entry slots. Runs whose parents dispatch alike need no slot.
func markCascadeParents(p *ir.Program) error {
	for i := range p.Layers {
		needed, parents, _, err := ir.NeedsParentCascade(p.Layers, i)
		if err != nil {
			return errorf(p.Layers[i].Pos, "%v", err) // ResolveError carries a message, not a cause
		}
		if !needed {
			continue
		}
		for _, j := range parents {
			if p.Layers[j].Absentable() {
				p.Layers[j].NeedsRuntimeOffset = true
			}
		}
	}
	return nil
}

// checkChainShape rejects chain shapes the typing rules exclude (§12,
// mirrored by the spec's static check and worded like it): an
// alternation or an optional layer cannot open the chain (nothing to
// dispatch from, nothing to peek for absence), an alternative needs a
// field constant under every layer that can precede it at run time (the
// static predecessor, and earlier layers reached by skipping absentable
// ones) to be told apart from its siblings, and an optional layer with a
// no-check dispatch cannot detect its own absence unless it is a
// self-edge of a protocol with a chain-end signal (`mpls/mpls*`, whose
// s-bit ends the chain), and a layer that can extract a second header
// needs a dispatch constant under its own protocol (D-037). The codegen
// keeps guards for the same shapes, but the resolver is the authority.
func checkChainShape(layers []*ir.LayerInstance) error {
	if len(layers) == 0 {
		return nil
	}
	if first := layers[0]; first.Alternation != nil {
		return errorf(first.Pos, "alternation cannot be the first layer (it has no parent to dispatch from)")
	} else if first.Absentable() {
		return errorf(first.Pos, "the first layer cannot be optional (there is no parent field to peek for its absence)")
	}
	for i, l := range layers {
		if l.Alternation != nil {
			if err := checkAlternatives(layers, i); err != nil {
				return err
			}
			continue
		}
		if err := checkSelfDispatch(l); err != nil {
			return err
		}
		if err := checkChainDepth(l); err != nil {
			return err
		}
		if err := checkOpenBound(l); err != nil {
			return err
		}
		if i == 0 {
			continue
		}
		if err := checkNoCheckAbsence(l, layers[i-1]); err != nil {
			return err
		}
	}
	return nil
}

// checkAlternatives refuses a member of the alternation group at
// layers[i] that carries a quantifier or nests a group, or that has no
// field dispatch under a layer that can precede the group at run time.
func checkAlternatives(layers []*ir.LayerInstance, i int) error {
	for _, alt := range layers[i].Alternation {
		if alt.Alternation != nil || alt.Quant != ast.QuantOne {
			return errorf(alt.Pos, "alternatives cannot carry quantifiers or nest alternation groups")
		}
		for _, parent := range runtimeParents(layers, i) {
			if c := alt.Spec.SelectDispatchConst(parent.Spec.Name); c == nil || c.Type != vocab.DispatchField {
				return errorf(alt.Pos, "alternative %s needs a field dispatch under %s (to be told apart from the other alternatives)", alt.Spec.Name, parent.Spec.Name)
			}
		}
	}
	return nil
}

// checkSelfDispatch refuses a layer that can repeat when its protocol
// declares no dispatch constant under itself.
func checkSelfDispatch(l *ir.LayerInstance) error {
	// A layer that can repeat dispatches its second and later
	// instances against its own protocol, which needs a declared
	// constant: self-validation is not a chain link (spec D-037).
	if l.CanRepeat() && l.Spec.SelectDispatchConst(l.Spec.Name) == nil {
		self := strings.ToUpper(l.Spec.Name)
		return errorf(l.Pos, "repeated %s needs a dispatch constant under itself (declare KUNAI_%s_%s_<FIELD> or KUNAI_%s_%s_NO_CHECK in %s.p4); without one it can be optional (`?`), not repeated", l.Spec.Name, self, self, self, self, l.Spec.Name)
	}
	return nil
}

// checkChainDepth refuses a layer whose quantifier upper bound (or
// protocol MAX_DEPTH for open quantifiers) exceeds ChainCap (32),
// mirroring the spec's checkProtoShape chainCap check.
func checkChainDepth(l *ir.LayerInstance) error {
	_, hi := l.Bounds()
	if hi < 0 {
		hi = l.Spec.ChainDepth()
	}
	if hi > ChainCap {
		return errorf(l.Pos, "chain depth %d on %s exceeds %d", hi, l.Spec.Name, ChainCap)
	}
	return nil
}

// checkOpenBound refuses an open quantifier `{n,}` whose minimum exceeds
// the depth the open bound stands for.
func checkOpenBound(l *ir.LayerInstance) error {
	// An open bound stands for MAX_DEPTH instances (spec evalProtoLayer:
	// fuel := m.getD maxDepth), so `{n,}` with n above it can never be
	// satisfied: the spec's `iterate` runs out of fuel below the minimum
	// and makes the filter ill-typed rather than always false.
	if l.Quant == ast.QuantRange && l.RangeMax < 0 && l.RangeMin > l.Spec.ChainDepth() {
		bound := fmt.Sprintf("the default MAX_DEPTH (%d)", l.Spec.ChainDepth())
		if l.Spec.MaxDepth != 0 {
			bound = fmt.Sprintf("%s_MAX_DEPTH (%d)", strings.ToUpper(l.Spec.Name), l.Spec.MaxDepth)
		}
		return errorf(l.Pos, "{%d,} on %s: the minimum exceeds %s, the bound an open quantifier stands for", l.RangeMin, l.Spec.Name, bound)
	}
	return nil
}

// checkNoCheckAbsence refuses an absentable layer whose dispatch under
// prev is no-check: nothing tells its header from the next layer's, unless
// it follows itself and its protocol marks the end of the chain.
func checkNoCheckAbsence(l, prev *ir.LayerInstance) error {
	if !l.Absentable() || l.Dispatch == nil || l.Dispatch.Type != vocab.DispatchNoCheck {
		return nil
	}
	selfEnd := prev.Alternation == nil && prev.Spec == l.Spec && l.Spec.ChainEnd != nil
	if !selfEnd {
		return errorf(l.Pos, "optional %s with no-check dispatch cannot detect absence (under %s)", l.Spec.Name, prev.DisplayName())
	}
	return nil
}

// runtimeParents lists the non-alternation layers that can precede layer
// `i` at run time: its static predecessor, then each earlier layer while
// the one after it may be absent. An alternation group ends the walk
// (its members keep the static rule).
func runtimeParents(layers []*ir.LayerInstance, i int) []*ir.LayerInstance {
	var out []*ir.LayerInstance
	for j := i - 1; j >= 0; j-- {
		prev := layers[j]
		if prev.Alternation != nil {
			break
		}
		out = append(out, prev)
		if !prev.Absentable() {
			break
		}
	}
	return out
}

// checkRuntimeParents requires a dispatch (constant or self-validation)
// from every layer that can precede a layer at run time, not only from
// its static predecessor: §13.4 evaluates parent_dispatch against σ, and
// an absentable predecessor leaves the layer before it as the parent.
// Alternation groups keep the static rule.
func checkRuntimeParents(p *ir.Program, f *ast.Filter) error {
	for i := 2; i < len(p.Layers) && i < len(f.Layers); i++ {
		cur := p.Layers[i]
		if cur.Alternation != nil || !p.Layers[i-1].Absentable() {
			continue
		}
		for j := i - 2; j >= 0; j-- {
			prev := p.Layers[j]
			if prev.Alternation != nil {
				break
			}
			if _, err := selectDispatch(cur.Spec, prev.Spec.Name, f.Layers[i].Pos); err != nil {
				return err
			}
			if !prev.Absentable() {
				break
			}
		}
	}
	return nil
}

// addUnreachableChainWarning flags a quantified layer immediately
// followed by the same protocol (`mpls{1,8}/mpls`, `mpls?/mpls`,
// `vlan+/vlan`). Quantifiers are greedy and never backtrack, so the
// following layer has nothing left to match: for a chain-end protocol
// (MPLS s-bit) the iteration stops on the header that ends the chain or
// on a dispatch miss, and either way the follower misses too; for an open
// quantifier on another protocol the follower only matches past
// MAX_DEPTH; a bounded quantifier there leaves deeper stacks to the
// follower, so no warning. `?` is `{0,1}` (D-005) and warns alike.
// It runs after dropEmptyLayers: a `{0,0}` layer consumes nothing, so
// the layers on either side of one are the pair to compare. A plain
// `mpls/mpls` is fine: only a quantifier demands the end signal at its
// bound (D-024), so `mpls{1}/mpls` warns while `mpls/mpls` does not.
// Alternation groups are left alone.
func addUnreachableChainWarning(p *ir.Program) {
	for i := 0; i+1 < len(p.Layers); i++ {
		l, next := p.Layers[i], p.Layers[i+1]
		if l.Alternation != nil || next.Alternation != nil || l.Spec == nil || next.Spec == nil {
			continue
		}
		if l.Quant == ast.QuantOne || l.Spec.Name != next.Spec.Name {
			continue
		}
		_, hi := l.Bounds()
		if hi > 0 && l.Spec.ChainEnd == nil {
			continue
		}
		why := fmt.Sprintf("so the second %q never matches", next.Spec.Name)
		if l.Spec.ChainEnd == nil {
			why = fmt.Sprintf("so the second %q only matches stacks deeper than the %d headers an open quantifier stands for", next.Spec.Name, l.Spec.ChainDepth())
		}
		fix := "Fold the two layers into one quantifier."
		if fold, ok := foldedQuantifier(l, next); ok {
			fix = fmt.Sprintf("Fold them into one quantifier: `%s%s`.", l.Spec.Name, fold)
		}
		p.Warnings = append(p.Warnings, fmt.Sprintf(
			"%q is immediately followed by %q; quantifiers are greedy and never backtrack, %s. %s",
			l.Spec.Name+l.QuantText(), next.Spec.Name+next.QuantText(), why, fix))
	}
}

// addShadowedAlternativeWarning flags an alternation that names one
// protocol in two or more members (`(tcp[dport == 80]|tcp[sport == 22])`).
// An alternation commits to the first member whose parent dispatch
// matches and never tries the rest ([E-Layer-Alt-First], D-004), and
// members of one protocol dispatch alike under every parent, so the later
// ones never match. One warning per protocol a group repeats. Two
// protocols whose dispatch constants collide under one parent would
// shadow too, but that is a vocabulary defect vocab.Load rejects
// (checkDispatchCollisions), so it is not checked here.
func addShadowedAlternativeWarning(p *ir.Program) {
	for _, l := range p.Layers {
		if l.Alternation == nil {
			continue
		}
		var order []*vocab.ProtocolSpec
		bySpec := map[*vocab.ProtocolSpec][]*ir.LayerInstance{}
		for _, m := range l.Alternation {
			if m.Spec == nil {
				continue
			}
			if _, seen := bySpec[m.Spec]; !seen {
				order = append(order, m.Spec)
			}
			bySpec[m.Spec] = append(bySpec[m.Spec], m)
		}
		for _, spec := range order {
			ms := bySpec[spec]
			if len(ms) < 2 {
				continue
			}
			fix := "Keep one of them."
			for _, m := range ms {
				if len(m.Predicates) > 0 {
					fix = "Keep one of them and combine their predicates with `or` in a where clause."
					break
				}
			}
			p.Warnings = append(p.Warnings, ir.AlternationShadowText(ms)+". "+fix)
		}
	}
}

// foldedQuantifier spells the quantifier that matches what l followed by
// next of the same protocol was meant to: the bounds add up. ok is false
// when it cannot be written for them: either layer carries a predicate or
// a label, which one quantifier cannot keep apart, or the sum exceeds a
// cap (an open minimum above MAX_DEPTH, a bound above 32).
func foldedQuantifier(l, next *ir.LayerInstance) (string, bool) {
	if len(l.Predicates) > 0 || len(next.Predicates) > 0 || l.Label != "" || next.Label != "" {
		return "", false
	}
	lo, hi := l.Bounds()
	nlo, nhi := next.Bounds()
	lo += nlo
	switch {
	case hi < 0 || nhi < 0:
		hi = -1
	default:
		hi += nhi
	}
	if (hi < 0 && lo > l.Spec.ChainDepth()) || hi > ChainCap {
		return "", false
	}
	folded := ir.LayerInstance{Quant: ast.QuantRange, RangeMin: lo, RangeMax: hi}
	switch {
	case lo == 0 && hi == 1:
		return "?", true
	case lo == 1 && hi < 0:
		return "+", true
	case lo == 0 && hi < 0:
		return "*", true
	case lo == hi:
		return fmt.Sprintf("{%d}", lo), true
	}
	return folded.QuantText(), true
}

// ChainCap is the language cap on quantifier iterations: the spec's
// chainCap and codegen's bpf_loop cap.
const ChainCap = 32

// addChainRootWarning appends a notice to p.Warnings when the chain's
// root protocol does not match the host's packet entry point. For the
// default L2 layout a non-eth root is almost always a typo (e.g. `tcp`
// instead of `eth/ipv4/tcp`); for an L3-start host (PacketStartsAtL3)
// the polarity flips — an `eth/...` root would misparse because the
// window has no Ethernet header, and ipv4/ipv6 are the expected roots.
// Either way it can be legitimate for unusual datapaths, so it stays a
// warning rather than an error. Skips alternation-group roots and
// empty chains; both are handled by other passes.
func addChainRootWarning(p *ir.Program, f *ast.Filter, opts Options) {
	if p == nil || len(f.Layers) == 0 {
		return
	}
	root := f.Layers[0]
	if root.Kind == ast.LayerAltGroup {
		return
	}
	if root.ProtoName == "" {
		return
	}
	if opts.PacketStartsAtPayload {
		return
	}
	if opts.PacketStartsAtL3 {
		switch root.ProtoName {
		case "ipv4", "ipv6":
			return
		case "eth":
			p.Warnings = append(p.Warnings,
				"chain root is 'eth' but this attach point has no Ethernet header in the packet bytes; start the chain at 'ipv4/...' or 'ipv6/...'. Use --dump-asm filter (with --dump-hook matching the attach point) to inspect the generated BPF.")
		default:
			p.Warnings = append(p.Warnings, fmt.Sprintf(
				"chain root %q is not 'ipv4' or 'ipv6'; this attach point's packet bytes start at the network header. Use --dump-asm filter (with --dump-hook matching the attach point) to inspect the generated BPF.",
				root.ProtoName,
			))
		}
		return
	}
	if root.ProtoName == "eth" {
		return
	}
	p.Warnings = append(p.Warnings, fmt.Sprintf(
		"chain root %q is not 'eth'; standard L2 packet entry expects 'eth/...'. Use --dump-asm filter to inspect the generated BPF.",
		root.ProtoName,
	))
}

// markRuntimeOffsetLayers populates LayerPos on every layer (including
// alt members) and sets NeedsRuntimeOffset on layers whose runtime
// position cannot be computed via the static-prefix path because an
// earlier layer has a runtime-variable size. Two things make a layer's
// size runtime-variable: a heterogeneous-size alternation group, or a
// variable-length layer body (parser-machine trailer / pkt.advance
// skip — ipv4 options, gtp opt/exts, ipv6 exts, srv6 segments, geneve
// options). Either one shifts every later layer's start offset by a
// runtime amount.
//
// Codegen consumes NeedsRuntimeOffset to decide whether a layer must
// store offsetBase (R4) into its per-layer entry slot, and whether
// downstream where / capture / option-walk loads must address through
// that slot rather than R0+static_prefix.
//
// Alt members share the alt group's LayerPos so all members write
// into the same slot — codegen's per-alt advance logic guarantees
// whichever alt matched is the one whose R4 entry was just stored.
func markRuntimeOffsetLayers(p *ir.Program) {
	boundary := assignLayerPositions(p.Layers)
	if boundary == -1 {
		return
	}

	// Members of a heterogeneous alternation share one entry slot. A
	// where read tests which member matched before it uses the slot. A
	// capture target does not read the slot (its length is a static upper
	// bound), so it is not a reason to mark the member.
	hetAltMember := heterogeneousAltMembers(p.Layers)
	// A quantified layer marks itself (its slot carries presence and the
	// last instance); a het-alt / variable-body boundary layer does not,
	// since its own start is still the static prefix.
	mark := func(target *ir.LayerInstance, captureTarget bool) {
		if target == nil || (captureTarget && hetAltMember[target]) || (target.Quant == ast.QuantOne && target.LayerPos <= boundary) {
			return
		}
		target.NeedsRuntimeOffset = true
		for _, alt := range target.Alternation {
			if alt != nil {
				alt.NeedsRuntimeOffset = true
			}
		}
	}

	visitField := func(f *ir.FieldRef) {
		if f != nil {
			mark(f.Layer, false)
		}
	}

	for _, e := range p.Values {
		ir.WalkArithFieldRefs(e, visitField)
	}

	// Walk a folded view of the merged where + capture conditions so
	// dead branches (e.g. a dropped {0,0} layer making any(...) fold to
	// false) do not reserve unnecessary runtime entry slots, without
	// mutating p.Where or c.Where.
	merged := p.Where
	for _, c := range p.Captures {
		if c == nil {
			continue
		}
		mark(c.TargetLayer, true)
		if c.Where != nil {
			if merged == nil {
				merged = c.Where
			} else {
				merged = &ir.Condition{Kind: ast.WAnd, Left: merged, Right: c.Where, Pos: c.Pos}
			}
		}
		for _, f := range c.Fields {
			visitField(f)
		}
	}
	if folded := ir.FoldBooleanConstantsWithLayers(p.Layers, merged); folded != nil {
		ir.WalkConditionFieldRefs(folded, visitField)
	}
}

// assignLayerPositions sets LayerPos on every layer and alt member and
// returns the index of the earliest runtime boundary, -1 when the chain
// has none.
func assignLayerPositions(layers []*ir.LayerInstance) int {
	boundary := -1
	for i, l := range layers {
		if l == nil {
			continue
		}
		l.LayerPos = i
		for _, alt := range l.Alternation {
			if alt != nil {
				alt.LayerPos = i
			}
		}
		// The earliest runtime boundary fixes the point past which every
		// later layer's start offset is runtime, so downstream where /
		// capture reads must address through the per-layer entry slot
		// instead of a compile-time prefix.
		if boundary == -1 && isRuntimeBoundary(l) {
			boundary = i
		}
	}
	return boundary
}

// hasVarBody reports whether l has a variable-length layer body.
func hasVarBody(l *ir.LayerInstance) bool {
	return l != nil && l.Spec != nil && l.Spec.HasVariableLayout()
}

// isRuntimeBoundary reports whether l makes the start offset of every
// later layer a runtime fact.
func isRuntimeBoundary(l *ir.LayerInstance) bool {
	// A layer makes every later layer's start offset runtime-variable
	// when it is a heterogeneous-size alternation or has a variable-
	// length body (parser-machine trailer / pkt.advance skip). A
	// uniform-size alt group is not heterogeneous, but a member with a
	// variable-length body still shifts post-alt offsets on the branch
	// that matches it (e.g. `(vxlan|geneve)` — both 8-byte fixed, but
	// geneve carries an opt_len-driven options trailer), so the alt
	// members are checked too.
	//
	// A quantified layer is a boundary too: how many headers it matched
	// (zero included) decides where everything after it starts, and its
	// own presence and last-instance start are runtime facts (D-003).
	return ir.IsHeterogeneousAlt(l) || hasVarBody(l) || slices.ContainsFunc(l.Alternation, hasVarBody) || l.Quant != ast.QuantOne
}

// heterogeneousAltMembers collects the members of every heterogeneous-
// size alternation group in the chain.
func heterogeneousAltMembers(layers []*ir.LayerInstance) map[*ir.LayerInstance]bool {
	hetAltMember := map[*ir.LayerInstance]bool{}
	for _, l := range layers {
		if ir.IsHeterogeneousAlt(l) {
			for _, alt := range l.Alternation {
				hetAltMember[alt] = true
			}
		}
	}
	return hetAltMember
}
