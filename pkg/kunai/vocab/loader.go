package vocab

import (
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab/p4lite"
)

// Load reads every *.p4 file directly under root in the given file
// system, parses each with p4lite, and classifies its dispatch
// constants into a ProtocolSpec keyed by lowercase protocol name.
//
// Only files directly in root are considered; subdirectories are
// ignored.
func Load(fsys fs.FS, root string) (map[string]*ProtocolSpec, error) {
	entries, err := fs.ReadDir(fsys, root)
	if err != nil {
		return nil, fmt.Errorf("read vocab dir %q: %w", root, err)
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".p4") {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)

	// knownProtos is the set of real protocol names present in this
	// vocab dir, derived mechanically from the .p4 filenames. It is the
	// oracle that classifyConsts uses to tell an inter-layer dispatch
	// edge (`<CHILD>_<PARENT>_<FIELD>` with a real <PARENT>) apart from a
	// value-only select-match const (`<SELF>_<PHANTOM>_<FIELD>` whose
	// <PHANTOM> — ROUTING / NH / OPT — is not a protocol). No protocol
	// name is hard-coded; adding a new <name>.p4 grows this set.
	knownProtos := make(map[string]bool, len(names))
	for _, name := range names {
		knownProtos[strings.ToLower(strings.TrimSuffix(name, ".p4"))] = true
	}

	out := make(map[string]*ProtocolSpec, len(names))
	for _, name := range names {
		full := path.Join(root, name)
		spec, err := loadFile(fsys, full, knownProtos)
		if err != nil {
			return nil, err
		}
		if prev, ok := out[spec.Name]; ok {
			return nil, fmt.Errorf("duplicate protocol %q: %s and %s", spec.Name, prev.Source, spec.Source)
		}
		out[spec.Name] = spec
	}
	if err := resolveHeaderWritebackTargets(out); err != nil {
		return nil, err
	}
	if err := validateDispatchRequiredMasks(out); err != nil {
		return nil, err
	}
	if err := checkDispatchCollisions(out); err != nil {
		return nil, err
	}
	return out, nil
}

func validateDispatchRequiredMasks(specs map[string]*ProtocolSpec) error {
	for _, spec := range specs {
		for i := range spec.Consts {
			c := &spec.Consts[i]
			if c.RequiredMask == nil {
				continue
			}
			parent := specs[c.Parent]
			bitOff, bits, ok := BitOffsetIn(parent.Fields, c.RequiredMask.FieldName)
			if !ok {
				return fmt.Errorf("%s: dispatch requirement on %q references unknown field %s.%s", spec.Source, c.Name, c.Parent, c.RequiredMask.FieldName)
			}
			if bitOff%8 != 0 || bits%8 != 0 || bits > 32 {
				return fmt.Errorf("%s: dispatch requirement on %q needs a byte-aligned parent field of at most 32 bits, got %s.%s at bit %d with width %d", spec.Source, c.Name, c.Parent, c.RequiredMask.FieldName, bitOff, bits)
			}
			if c.RequiredMask.Mask >= uint64(1)<<bits {
				return fmt.Errorf("%s: dispatch requirement mask %#x on %q does not fit %s.%s bit<%d>", spec.Source, c.RequiredMask.Mask, c.Name, c.Parent, c.RequiredMask.FieldName, bits)
			}
		}
	}
	return nil
}

// checkDispatchCollisions rejects two children that claim one value of
// one parent field: a packet carrying it would match both, so an
// alternation or an optional layer naming them takes the first and never
// the other. Every value an edge accepts counts, its _ALT_ values
// included, whatever bit<N> the const declares: the parent field has one
// width. Self edges count too; NO_CHECK edges carry no value. Children
// are visited in name order so the error is the same on every run.
func checkDispatchCollisions(specs map[string]*ProtocolSpec) error {
	type claimKey struct {
		parent, field string
		value         uint64
	}
	type claim struct {
		spec *ProtocolSpec
		name string
	}
	names := make([]string, 0, len(specs))
	for name := range specs {
		names = append(names, name)
	}
	sort.Strings(names)
	claims := map[claimKey]claim{}
	for _, name := range names {
		spec := specs[name]
		for _, c := range spec.Consts {
			if c.Type != DispatchField {
				continue
			}
			for _, v := range append([]uint64{c.Value}, c.AltValues...) {
				// AltValues no longer carry their const names; say the
				// value comes from an _ALT_ const of the base.
				name := fmt.Sprintf("%q", c.Name)
				if v != c.Value {
					name += " (through an _ALT_ value)"
				}
				k := claimKey{c.Parent, c.FieldName, v}
				if prev, ok := claims[k]; ok {
					return fmt.Errorf("%s: dispatch const %s claims %s.%s == %d, which %s in %s already claims; a packet with that value would match both, so an alternation or an optional layer naming them takes the first and never the other; give one of them a different value, or fold them into one protocol told apart by a predicate",
						spec.Source, name, c.Parent, c.FieldName, v, prev.name, prev.spec.Source)
				}
				claims[k] = claim{spec, name}
			}
		}
	}
	return nil
}

func loadFile(fsys fs.FS, p string, knownProtos map[string]bool) (*ProtocolSpec, error) {
	data, err := fs.ReadFile(fsys, p)
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", p, err)
	}
	file, err := p4lite.Parse(data, p)
	if err != nil {
		return nil, err
	}
	base := path.Base(p)
	protoName := strings.ToLower(strings.TrimSuffix(base, ".p4"))
	if protoName == "" {
		return nil, fmt.Errorf("%s: empty protocol name after stripping .p4", p)
	}
	if err := checkEnumMemberNames(file, p); err != nil {
		return nil, err
	}
	primary, err := findPrimaryHeader(file, protoName, p)
	if err != nil {
		return nil, err
	}
	fields := make([]Field, len(primary.Fields))
	for i, f := range primary.Fields {
		fields[i] = FieldFromP4(f)
	}
	res, err := classifyConsts(file.Consts, protoName, p, knownProtos)
	if err != nil {
		return nil, err
	}
	machine, err := buildParseStateMachine(file, primary, p)
	if err != nil {
		return nil, err
	}
	flagsOff, triggers, err := buildFlagTriggers(res.OptFlags, fields, p)
	if err != nil {
		return nil, err
	}
	headerAnnotations, err := readHeaderAnnotations(file, p)
	if err != nil {
		return nil, err
	}
	optionSegment, err := readParserOptionSegment(file, p)
	if err != nil {
		return nil, err
	}
	onFault, err := readParserOptionRegion(file, p)
	if err != nil {
		return nil, err
	}
	if optionSegment == "" {
		optionSegment = "options"
	}
	stackLayouts, err := readParserParamLayouts(file, p)
	if err != nil {
		return nil, err
	}
	stackCounts, err := loadStackCounts(file, fields, machine, p)
	if err != nil {
		return nil, err
	}
	spec := &ProtocolSpec{
		Name:              protoName,
		HeaderName:        primary.Name,
		Fields:            fields,
		Consts:            res.Consts,
		MaxDepth:          res.MaxDepth,
		ChainEnd:          res.ChainEnd,
		FlagTriggers:      triggers,
		FlagsByteOffset:   flagsOff,
		ParseStateMachine: machine,
		HeaderAnnotations: headerAnnotations,
		StackLayouts:      stackLayouts,
		StackCounts:       stackCounts,
		OptionSegment:     optionSegment,
		OptionRegionFault: onFault,
		File:              file,
		Source:            p,
	}
	if err := resolveStackLayouts(spec); err != nil {
		return nil, err
	}
	if err := validateLoadedSpec(spec); err != nil {
		return nil, err
	}
	spec.selfValidating = computeSelfValidating(spec)
	spec.requires = computeRequires(spec)
	return spec, nil
}

// kunaiWhereWords are the words a Kunai where clause reads as its own
// syntax (the lexer's keywords and the `.exists` / `.valid` atoms).
var kunaiWhereWords = map[string]bool{
	"and": true, "or": true, "not": true, "in": true, "any": true,
	"all": true, "where": true, "capture": true, "headers": true,
	"action": true, "true": true, "false": true, "exists": true,
	"valid": true,
}

// checkEnumMemberNames rejects an enum member named like a word of the
// filter language: a bracket could write it, but a where clause would
// read the word as syntax, so the constant would work in one place only.
func checkEnumMemberNames(file *p4lite.File, source string) error {
	for _, e := range file.Enums {
		for _, m := range e.Members {
			if kunaiWhereWords[m.Name] {
				return fmt.Errorf("%s:%s: enum %q declares member %q, which is a word of the Kunai filter language and could not be written in a where clause; rename it", source, m.Pos, e.Name, m.Name)
			}
		}
	}
	return nil
}

// findPrimaryHeader returns the primary header of protocol protoName
// in file. (A header name declared twice is a p4lite parse error.)
func findPrimaryHeader(file *p4lite.File, protoName, source string) (*p4lite.Header, error) {
	// A vocab file must declare a primary header named "<protoname>_h".
	// Additional headers are allowed for auxiliary layouts (GTP option
	// headers, SRv6 segment entries, etc.) and are accessible via File.
	primaryName := protoName + "_h"
	var primary *p4lite.Header
	for _, h := range file.Headers {
		if h.Name == primaryName {
			primary = h
		}
	}
	if primary == nil {
		names := make([]string, len(file.Headers))
		for i, h := range file.Headers {
			names[i] = h.Name
		}
		return nil, fmt.Errorf("%s: missing primary header %q (declared headers: %v)", source, primaryName, names)
	}
	return primary, nil
}

// loadStackCounts resolves the runtime element count of each aux stack:
// the @kunai_stack_count annotations first, then the counts derived
// from the parser machine for the stacks left without one.
func loadStackCounts(file *p4lite.File, fields []Field, machine *ParseStateMachine, source string) (map[string]*StackCountSpec, error) {
	stackCounts, err := readParserParamCounts(file, fields, source)
	if err != nil {
		return nil, err
	}
	// Derive element counts for aux stacks driven by an element-granular
	// ParserCounter walk (the annotation-free SRv6 segment path). The
	// explicit @kunai_stack_count annotation, when present, wins.
	derivedCounts, err := deriveStackCountsFromCounters(machine, source)
	if err != nil {
		return nil, err
	}
	for stack, spec := range derivedCounts {
		if _, annotated := stackCounts[stack]; annotated {
			continue
		}
		if stackCounts == nil {
			stackCounts = make(map[string]*StackCountSpec)
		}
		stackCounts[stack] = spec
	}
	return stackCounts, nil
}

// validateLoadedSpec runs the load-time checks that need the assembled
// spec, after its stack layouts are resolved.
func validateLoadedSpec(spec *ProtocolSpec) error {
	if err := validateOptionRegion(spec); err != nil {
		return err
	}
	if err := validateStackCapacity(spec); err != nil {
		return err
	}
	if err := validateDeclareOnlyStacks(spec); err != nil {
		return err
	}
	if spec.ChainEnd != nil {
		// Validate the field exists in the primary header now; the
		// loader is the right place because resolver / codegen otherwise
		// have to re-derive the same diagnostic per-call.
		if _, ok := spec.FindField(spec.ChainEnd.FieldName); !ok {
			return fmt.Errorf("%s: CHAIN_END const %q references unknown field %q", spec.Source, spec.ChainEnd.Name, spec.ChainEnd.FieldName)
		}
	}
	return validateLayoutExclusivity(spec)
}

// validateLayoutExclusivity rejects vocab files that combine the
// flag-triggered optional family with a non-trivial parser block.
// genLayerInner dispatches on ParseStateMachine first, so the
// FlagTriggers would silently never run — a real bug masquerading
// as success. Refuse it at load time.
func validateLayoutExclusivity(s *ProtocolSpec) error {
	if s.ParseStateMachine == nil {
		return nil
	}
	if len(s.FlagTriggers) > 0 {
		return fmt.Errorf("%s: protocol %q declares both a non-trivial parser block and OPT_TRIGGER_* — choose one channel for variable-length layout", s.Source, s.Name)
	}
	return nil
}

// maxDepthCap bounds the MAX_DEPTH value so the future bpf_loop
// callback cannot spin for absurd numbers of iterations even if a
// vocab author sets a silly value.
const maxDepthCap = 64

// Regexes applied to the suffix after "<SELF>_". Parent names are
// single tokens (no underscores); field names may contain underscores.
//
// Order in classifyBareConst matters: reChainEnd is matched *before*
// reField so a const literally named `<SELF>_CHAIN_END_<X>` is
// classified as a chain-end signal even though reField would also
// accept it (parent="CHAIN", field="END_X"). A protocol whose
// parent is genuinely named "chain" therefore cannot use a Field
// dispatch const whose field name starts with "END_".
//
// reSanityName is here purely to surface a clear error if someone
// declares a legacy `<SELF>_<PARENT>_SANITY_<TYPE>` or `<SELF>_SANITY_<TYPE>`
// const. The SANITY family was removed in favour of parser-block
// self-validation (transition select with `default: reject`); without
// this check the name would fall through to reField and silently
// become a Field dispatch. The optional prefix accepts `[A-Z0-9_]+_`
// so multi-token parents (e.g. `FOO_BAR_SANITY_NIBBLE`) are caught
// alongside the single-token shapes — false positives like a const
// that happens to contain the substring `_SANITY_` are accepted as
// the cost of making the loud-fail exhaustive.
var (
	reNoCheck    = regexp.MustCompile(`^([A-Z0-9]+)_NO_CHECK$`)
	reSanityName = regexp.MustCompile(`^(?:[A-Z0-9_]+_)?SANITY_[A-Z0-9_]+$`)
	reChainEnd   = regexp.MustCompile(`^CHAIN_END_([A-Z0-9_]+)$`)
	reField      = regexp.MustCompile(`^([A-Z0-9]+)_([A-Z0-9_]+)$`)
	// reAltDispatch matches the lowercase FieldName a `..._ALT` or
	// `..._ALT_<NAME>` dispatch const parses into ("dport_alt",
	// "dport_alt_linux_legacy", ...); m[1] is the base field the alt
	// value folds into, and <NAME> documents where the value comes
	// from. `_alt` is therefore a reserved suffix in dispatch-field
	// position. A numbered `_ALT<n>` shape is rejected with its own
	// diagnostic (reAltNumbered) — a number cannot say what the value
	// means, a name can.
	reAltDispatch = regexp.MustCompile(`^(.+)_alt(?:_[a-z0-9][a-z0-9_]*)?$`)
	reAltNumbered = regexp.MustCompile(`^.+_alt[0-9]+$`)
)

// classifyResult bundles the per-protocol metadata classifyConsts
// peels out of the raw const list. Every field is optional; the
// loader fills in whatever the .p4 declared.
type classifyResult struct {
	Consts   []DispatchConst
	MaxDepth int
	ChainEnd *ChainEndConst
	OptFlags optFlagConsts
}

// optFlagConsts collects raw <SELF>_OPT_{FLAGS_BYTE_OFFSET, TRIGGER_<N>, LEN_<N>}
// constants in declaration order. buildFlagTriggers cross-references
// TRIGGER_<N> with LEN_<N> after the full file is parsed so order is
// preserved regardless of which key appears first in the source.
type optFlagConsts struct {
	HasFlagsByteOffset bool
	FlagsByteOffset    int
	// triggerOrder lists trigger names in the order they were first
	// seen — used to keep advance ordering deterministic and aligned
	// with protocols where the optional fields are sequential (GRE).
	triggerOrder []string
	triggers     map[string]int // name → bit mask
	lengths      map[string]int // name → byte length
}

// setOptFlagsField parses one <SELF>_OPT_* key. Recognised forms:
//
//	OPT_FLAGS_BYTE_OFFSET — single declaration; flag-byte position
//	OPT_TRIGGER_<NAME>    — bit mask gating LEN_<NAME>
//	OPT_LEN_<NAME>        — byte length advanced when the trigger fires
//
// TRIGGER_<NAME> and LEN_<NAME> are paired by NAME (uppercase).
// Order is preserved via triggerOrder so codegen advances optional
// fields in the order GRE / future protocols expect.
func setOptFlagsField(of *optFlagConsts, key string, c *p4lite.Const, source string) error {
	if key == "FLAGS_BYTE_OFFSET" {
		if of.HasFlagsByteOffset {
			return fmt.Errorf("%s: duplicate OPT_FLAGS_BYTE_OFFSET declaration %q", source, c.Name)
		}
		of.HasFlagsByteOffset = true
		of.FlagsByteOffset = int(c.Int)
		return nil
	}
	if name, ok := strings.CutPrefix(key, "TRIGGER_"); ok {
		return recordOptField(of, &of.triggers, "TRIGGER", name, c, source)
	}
	if name, ok := strings.CutPrefix(key, "LEN_"); ok {
		return recordOptField(of, &of.lengths, "LEN", name, c, source)
	}
	return fmt.Errorf("%s: OPT const %q has unknown key %q (expected FLAGS_BYTE_OFFSET|TRIGGER_<NAME>|LEN_<NAME>)", source, c.Name, key)
}

// recordOptField stores one TRIGGER_<NAME> or LEN_<NAME> value into
// the named map and threads the name into triggerOrder so the
// builder later iterates declarations in source order.
func recordOptField(of *optFlagConsts, dst *map[string]int, kind, name string, c *p4lite.Const, source string) error {
	if name == "" {
		return fmt.Errorf("%s: OPT_%s_ const %q has empty name", source, kind, c.Name)
	}
	if *dst == nil {
		*dst = make(map[string]int)
	}
	if _, dup := (*dst)[name]; dup {
		return fmt.Errorf("%s: duplicate OPT_%s_%s declaration %q", source, kind, name, c.Name)
	}
	(*dst)[name] = int(c.Int)
	of.triggerOrder = appendIfNew(of.triggerOrder, name)
	return nil
}

func appendIfNew(s []string, v string) []string {
	if slices.Contains(s, v) {
		return s
	}
	return append(s, v)
}

// buildFlagTriggers cross-references TRIGGER_<N> with LEN_<N> in
// declaration order, returning the flag byte offset and the resolved
// trigger list. Returns (0, nil, nil) when the .p4 declared no OPT_
// constants at all.
func buildFlagTriggers(of optFlagConsts, fields []Field, source string) (int, []FlagTrigger, error) {
	if !of.HasFlagsByteOffset && len(of.triggerOrder) == 0 {
		return 0, nil, nil
	}
	if !of.HasFlagsByteOffset {
		return 0, nil, fmt.Errorf("%s: OPT_TRIGGER_/OPT_LEN_ declared without OPT_FLAGS_BYTE_OFFSET", source)
	}
	headerBytes := SumBits(fields) / 8
	if of.FlagsByteOffset < 0 || of.FlagsByteOffset >= headerBytes {
		return 0, nil, fmt.Errorf("%s: OPT_FLAGS_BYTE_OFFSET %d is out of range for %d-byte primary header", source, of.FlagsByteOffset, headerBytes)
	}
	triggers := make([]FlagTrigger, 0, len(of.triggerOrder))
	for _, name := range of.triggerOrder {
		mask, hasT := of.triggers[name]
		length, hasL := of.lengths[name]
		switch {
		case hasT && !hasL:
			return 0, nil, fmt.Errorf("%s: OPT_TRIGGER_%s declared without matching OPT_LEN_%s", source, name, name)
		case !hasT && hasL:
			return 0, nil, fmt.Errorf("%s: OPT_LEN_%s declared without matching OPT_TRIGGER_%s", source, name, name)
		}
		if mask <= 0 || mask > 0xFF {
			return 0, nil, fmt.Errorf("%s: OPT_TRIGGER_%s mask %#x must be in (0, 0xFF]", source, name, mask)
		}
		if length <= 0 {
			return 0, nil, fmt.Errorf("%s: OPT_LEN_%s %d must be > 0", source, name, length)
		}
		triggers = append(triggers, FlagTrigger{Name: name, BitMask: mask, LenBytes: length})
	}
	return of.FlagsByteOffset, triggers, nil
}

func classifyConsts(cs []*p4lite.Const, protoName, source string, knownProtos map[string]bool) (classifyResult, error) {
	protoUpper := strings.ToUpper(protoName)
	res := classifyResult{Consts: make([]DispatchConst, 0, len(cs))}
	// A const name declared twice is a p4lite parse error (`duplicate
	// const`), so each name is seen once here.
	for _, c := range cs {
		if err := classifyConst(&res, c, protoUpper, source, knownProtos); err != nil {
			return classifyResult{}, err
		}
	}
	if err := mergeAltDispatchConsts(&res, source); err != nil {
		return classifyResult{}, err
	}
	if err := checkOneFieldDispatchPerParent(res, source); err != nil {
		return classifyResult{}, err
	}
	return res, nil
}

// classifyConst files one const into res: a KUNAI_-prefixed const as a
// dispatch edge in res.Consts, a bare one through classifyBareConst.
func classifyConst(res *classifyResult, c *p4lite.Const, protoUpper, source string, knownProtos map[string]bool) error {
	// KUNAI_ is the authoritative marker for an inter-layer dispatch
	// edge. A KUNAI_-prefixed const must be a real dispatch:
	// `KUNAI_<SELF>_<PARENT>_<FIELD>` with a real <PARENT>, or
	// `KUNAI_<SELF>_<PARENT>_NO_CHECK`. Strip the prefix and hand it to
	// classifyKunaiConst, which rejects a phantom-parent (value-only)
	// const — those must be written *without* KUNAI_. The original
	// c.Name is kept for diagnostics and dup detection.
	s, ok := strings.CutPrefix(c.Name, "KUNAI_")
	if !ok {
		return classifyBareConst(res, c, protoUpper, source, knownProtos)
	}
	if s == "" {
		return fmt.Errorf("%s: const %q has empty name after the KUNAI_ prefix", source, c.Name)
	}
	dc, err := classifyKunaiConst(c, s, protoUpper, source, knownProtos)
	if err != nil {
		return err
	}
	res.Consts = append(res.Consts, *dc)
	return nil
}

// classifyBareConst files one const that lacks the KUNAI_ prefix: it
// records a structural marker in res, accepts a value-only select-match
// value, and rejects everything else.
func classifyBareConst(res *classifyResult, c *p4lite.Const, protoUpper, source string, knownProtos map[string]bool) error {
	if req, err := dispatchRequiredMask(c, source); err != nil {
		return err
	} else if req != nil {
		return fmt.Errorf("%s: @kunai_dispatch_require is valid only on a base field dispatch const, not %q", source, c.Name)
	}
	// A bare (non-KUNAI_) const is never a dispatch edge. It is a
	// structural marker (MAX_DEPTH / CHAIN_END / OPT-flag) or a
	// value-only select-match value (routing_type / ext / option kind,
	// parent is a phantom). Run it through the structural families and
	// the value-only <PARENT>_<FIELD> path; a bare const whose shape
	// *would* be a dispatch (real parent, or NO_CHECK) is an
	// enforcement error pointing the author at the KUNAI_ prefix.
	name := c.Name
	if !strings.HasPrefix(name, protoUpper+"_") {
		return fmt.Errorf("%s: const %q must begin with %q (self-prefix derived from filename)", source, c.Name, protoUpper+"_")
	}
	rest := name[len(protoUpper)+1:]
	if rest == "MAX_DEPTH" {
		return setMaxDepth(res, c, source)
	}
	// Only the flag-trigger OPT_ keys are structural. Other OPT_*
	// names (OPT_EOL, OPT_NOP, OPT_RR, ... — option *kinds*) are
	// value-only select-match values whose phantom parent is "opt";
	// they fall through to the reField path below and fold into the
	// select arm. Without this narrowing a value-only const like
	// IPV4_OPT_EOL (rest "OPT_EOL") would be mis-routed into the
	// flag-trigger machinery and rejected.
	if isOptFlagKey(rest) {
		if c.IsBool {
			return fmt.Errorf("%s: OPT const %q must be bit<N>, got bool", source, c.Name)
		}
		return setOptFlagsField(&res.OptFlags, rest[len("OPT_"):], c, source)
	}
	if strings.HasPrefix(rest, "HDRLEN_") {
		return fmt.Errorf("%s: HDRLEN_* const family is no longer supported; express the variable trailer with `pkt.advance(((bit<N>)(hdr.<F> - K)) << S)` inside the parser block instead (const %q)", source, c.Name)
	}
	if m := reChainEnd.FindStringSubmatch(rest); m != nil {
		return setChainEnd(res, c, m[1], source)
	}
	if m := reNoCheck.FindStringSubmatch(rest); m != nil {
		// NO_CHECK is an inter-layer dispatch edge: it must carry the
		// KUNAI_ marker. A bare NO_CHECK is an enforcement error.
		return fmt.Errorf("%s: NO_CHECK const %q is an inter-layer dispatch edge — prefix it with KUNAI_ (KUNAI_%s)", source, c.Name, c.Name)
	}
	if reSanityName.MatchString(rest) {
		return fmt.Errorf("%s: const %q uses the SANITY family, which has been removed — declare a parser-block `transition select(<field>) { ...; default: reject; }` to self-validate the protocol instead", source, c.Name)
	}
	if m := reField.FindStringSubmatch(rest); m != nil {
		return checkValueOnlyConst(c, m[1], source, knownProtos)
	}
	return fmt.Errorf("%s: const %q does not match <SELF>_{<PARENT>_<FIELD>|MAX_DEPTH|CHAIN_END_<FIELD>} or KUNAI_<SELF>_{<PARENT>_<FIELD>|<PARENT>_NO_CHECK}", source, c.Name)
}

// setMaxDepth records the protocol's <SELF>_MAX_DEPTH const in res: a
// single bit<N> declaration within [1, maxDepthCap].
func setMaxDepth(res *classifyResult, c *p4lite.Const, source string) error {
	if c.IsBool {
		return fmt.Errorf("%s: MAX_DEPTH const %q must be bit<N>, got bool", source, c.Name)
	}
	if c.Int == 0 {
		return fmt.Errorf("%s: MAX_DEPTH const %q must be >= 1", source, c.Name)
	}
	if c.Int > maxDepthCap {
		return fmt.Errorf("%s: MAX_DEPTH const %q = %d exceeds cap %d", source, c.Name, c.Int, maxDepthCap)
	}
	if res.MaxDepth != 0 {
		return fmt.Errorf("%s: duplicate MAX_DEPTH declaration %q", source, c.Name)
	}
	res.MaxDepth = int(c.Int)
	return nil
}

// setChainEnd records the protocol's <SELF>_CHAIN_END_<FIELD> const in
// res; field is the <FIELD> part as declared (uppercase).
func setChainEnd(res *classifyResult, c *p4lite.Const, field, source string) error {
	if c.IsBool {
		return fmt.Errorf("%s: CHAIN_END const %q must be bit<N>, got bool", source, c.Name)
	}
	if res.ChainEnd != nil {
		return fmt.Errorf("%s: duplicate CHAIN_END declaration %q (only one chain-termination signal per protocol is supported)", source, c.Name)
	}
	res.ChainEnd = &ChainEndConst{
		Name:      c.Name,
		FieldName: strings.ToLower(field),
		Value:     c.Int,
		Bits:      c.Bits,
	}
	return nil
}

// checkValueOnlyConst validates a bare <SELF>_<PARENT>_<FIELD> const,
// which must be a value-only select-match value; parentToken is the
// <PARENT> part as declared (uppercase).
func checkValueOnlyConst(c *p4lite.Const, parentToken, source string, knownProtos map[string]bool) error {
	if c.IsBool {
		return fmt.Errorf("%s: field-dispatch const %q must be bit<N>, got bool", source, c.Name)
	}
	parent := strings.ToLower(parentToken)
	if knownProtos[parent] {
		// A real parent makes this a dispatch edge, which must
		// carry the KUNAI_ marker. Loud-fail and point the author
		// at the prefix.
		return fmt.Errorf("%s: const %q dispatches to layer %q — it is an inter-layer dispatch edge, prefix it with KUNAI_ (KUNAI_%s)", source, c.Name, parent, c.Name)
	}
	// Phantom parent: a value-only select-match const (routing_type
	// / ext / option kind). Validated as bit<N> above; folded into
	// the select arm by p4lite. Not a dispatch edge, so it does not
	// enter res.Consts.
	return nil
}

// checkOneFieldDispatchPerParent rejects a child with two field
// dispatches under one parent: SelectDispatchConst takes the first
// declared and the other is never read. Another value of the same field
// is an _ALT_<NAME> const, folded in by mergeAltDispatchConsts. A field
// dispatch next to a NO_CHECK one is left alone: SelectDispatchConst
// prefers the field on purpose.
func checkOneFieldDispatchPerParent(res classifyResult, source string) error {
	first := map[string]string{}
	for _, c := range res.Consts {
		if c.Type != DispatchField {
			continue
		}
		if prev, ok := first[c.Parent]; ok {
			return fmt.Errorf("%s: dispatch consts %q and %q both dispatch under %q; a child dispatches on one parent field, and the first declared would win silently; keep one, and write another value of the same field as an _ALT_<NAME> const",
				source, prev, c.Name, c.Parent)
		}
		first[c.Parent] = c.Name
	}
	return nil
}

// mergeAltDispatchConsts folds `KUNAI_<SELF>_<PARENT>_<FIELD>_ALT` and
// `..._ALT_<NAME>` consts into the AltValues of their base
// `KUNAI_<SELF>_<PARENT>_<FIELD>` const, so one dispatch edge can
// accept several field values (e.g. VXLAN over the IANA port 4789 and
// the Linux legacy port 8472). <NAME> is purely documentary — it says
// where the value comes from — and P4's identifier uniqueness keeps
// alts apart; a numbered `_ALT<n>` is rejected in favor of a name.
// classifyKunaiConst has already parsed the alt const as a regular
// field dispatch whose FieldName carries the `_alt[n]` suffix; here we
// strip the suffix, locate the base const with the same parent and
// field, and move the value across. An alt without a base, a width
// mismatch, or a value already accepted on the edge is a load error.
func mergeAltDispatchConsts(res *classifyResult, source string) error {
	var alts []*DispatchConst
	kept := res.Consts[:0]
	for i := range res.Consts {
		c := res.Consts[i]
		if c.Type == DispatchField {
			if reAltNumbered.MatchString(c.FieldName) {
				return fmt.Errorf("%s: alt dispatch const %q uses a numbered _ALT<n> suffix — name the value instead (_ALT_<NAME>, e.g. _ALT_LINUX_LEGACY) so the vocab says what it is", source, c.Name)
			}
			if m := reAltDispatch.FindStringSubmatch(c.FieldName); m != nil {
				c.FieldName = m[1]
				alts = append(alts, &c)
				continue
			}
		}
		kept = append(kept, c)
	}
	res.Consts = kept
	for _, a := range alts {
		if a.RequiredMask != nil {
			return fmt.Errorf("%s: @kunai_dispatch_require is valid only on a base field dispatch const, not %q", source, a.Name)
		}
		var base *DispatchConst
		for i := range res.Consts {
			c := &res.Consts[i]
			if c.Type == DispatchField && c.Parent == a.Parent && c.FieldName == a.FieldName {
				base = c
				break
			}
		}
		if base == nil {
			return fmt.Errorf("%s: alt dispatch const %q has no base KUNAI_ const for parent %q field %q to fold into", source, a.Name, a.Parent, a.FieldName)
		}
		if base.Bits != a.Bits {
			return fmt.Errorf("%s: alt dispatch const %q is bit<%d> but base %q is bit<%d>", source, a.Name, a.Bits, base.Name, base.Bits)
		}
		if a.Value == base.Value || slices.Contains(base.AltValues, a.Value) {
			return fmt.Errorf("%s: alt dispatch const %q duplicates value %d already accepted on edge %q", source, a.Name, a.Value, base.Name)
		}
		base.AltValues = append(base.AltValues, a.Value)
	}
	return nil
}

// isOptFlagKey reports whether the suffix after "<SELF>_" names one of
// the structural OPT flag-trigger keys (OPT_FLAGS_BYTE_OFFSET /
// OPT_TRIGGER_<N> / OPT_LEN_<N>). Every other OPT_* name is a
// value-only option-kind select value (phantom parent "opt") and must
// fall through to the value-only <PARENT>_<FIELD> path.
func isOptFlagKey(rest string) bool {
	return rest == "OPT_FLAGS_BYTE_OFFSET" ||
		strings.HasPrefix(rest, "OPT_TRIGGER_") ||
		strings.HasPrefix(rest, "OPT_LEN_")
}

// classifyKunaiConst classifies a KUNAI_-prefixed const. The prefix is
// the authoritative marker for an inter-layer dispatch edge, so the
// const must be a real dispatch in one of two shapes:
//
//	KUNAI_<SELF>_<PARENT>_NO_CHECK = true   (DispatchNoCheck)
//	KUNAI_<SELF>_<PARENT>_<FIELD>  = value  (DispatchField, real <PARENT>)
//
// name is c.Name with the KUNAI_ prefix already stripped. A phantom
// parent (ROUTING / NH / OPT — not a .p4 in this vocab) or a const with
// no <PARENT>_<FIELD> shape is a value-only select-match value that must
// be written *without* KUNAI_; it is rejected here with a diagnostic
// pointing at the bare name. It returns the dispatch const on success
// and a non-nil error otherwise.
func classifyKunaiConst(c *p4lite.Const, name, protoUpper, source string, knownProtos map[string]bool) (*DispatchConst, error) {
	if !strings.HasPrefix(name, protoUpper+"_") {
		return nil, fmt.Errorf("%s: const %q must begin with %q (self-prefix derived from filename)", source, c.Name, "KUNAI_"+protoUpper+"_")
	}
	rest := name[len(protoUpper)+1:]
	if m := reNoCheck.FindStringSubmatch(rest); m != nil {
		if req, err := dispatchRequiredMask(c, source); err != nil {
			return nil, err
		} else if req != nil {
			return nil, fmt.Errorf("%s: @kunai_dispatch_require is valid only on a base field dispatch const, not %q", source, c.Name)
		}
		if !c.IsBool {
			return nil, fmt.Errorf("%s: NO_CHECK const %q must be declared as bool", source, c.Name)
		}
		if !c.Bool {
			return nil, fmt.Errorf("%s: NO_CHECK const %q must be true; false has no meaning", source, c.Name)
		}
		return &DispatchConst{
			Name:   c.Name,
			Type:   DispatchNoCheck,
			Parent: strings.ToLower(m[1]),
			Bool:   true,
		}, nil
	}
	m := reField.FindStringSubmatch(rest)
	if m == nil {
		return nil, fmt.Errorf("%s: KUNAI_ marks an inter-layer dispatch edge but %q has no <PARENT>_<FIELD> / <PARENT>_NO_CHECK shape — drop the KUNAI_ prefix for a value-only select-match const", source, c.Name)
	}
	if c.IsBool {
		return nil, fmt.Errorf("%s: field-dispatch const %q must be bit<N>, got bool", source, c.Name)
	}
	parent := strings.ToLower(m[1])
	if !knownProtos[parent] {
		// Phantom parent: this is a value-only select-match value, not a
		// dispatch edge. KUNAI_ is reserved for dispatch, so reject it and
		// point the author at the bare name.
		return nil, fmt.Errorf("%s: KUNAI_ marks an inter-layer dispatch edge; %q has parent %q which is not a protocol — drop the KUNAI_ prefix for a value-only select-match const", source, c.Name, parent)
	}
	requiredMask, err := dispatchRequiredMask(c, source)
	if err != nil {
		return nil, err
	}
	return &DispatchConst{
		Name:         c.Name,
		Type:         DispatchField,
		Parent:       parent,
		FieldName:    strings.ToLower(m[2]),
		Bits:         c.Bits,
		Value:        c.Int,
		RequiredMask: requiredMask,
	}, nil
}

func dispatchRequiredMask(c *p4lite.Const, source string) (*DispatchFieldMask, error) {
	var found *p4lite.Annotation
	for i := range c.Annotations {
		a := &c.Annotations[i]
		if a.Name != "kunai_dispatch_require" {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("%s: const %q has duplicate @kunai_dispatch_require annotations", source, c.Name)
		}
		found = a
	}
	if found == nil {
		return nil, nil
	}
	if len(found.KVs) != 2 {
		return nil, fmt.Errorf("%s: @kunai_dispatch_require on %q accepts exactly field and mask", source, c.Name)
	}
	field, ok := found.KVs["field"]
	if !ok || field.Kind != p4lite.AnnotationIdent {
		return nil, fmt.Errorf("%s: @kunai_dispatch_require on %q needs field=<identifier>", source, c.Name)
	}
	mask, ok := found.KVs["mask"]
	if !ok || mask.Kind != p4lite.AnnotationInt || mask.Int == 0 {
		return nil, fmt.Errorf("%s: @kunai_dispatch_require on %q needs a nonzero integer mask", source, c.Name)
	}
	return &DispatchFieldMask{FieldName: strings.ToLower(field.Ident), Mask: mask.Int}, nil
}
