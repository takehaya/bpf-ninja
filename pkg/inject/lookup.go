package inject

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/takehaya/bpf-ninja/internal/ctxflow"
	"github.com/takehaya/bpf-ninja/internal/hookabi"
)

// LookupSite describes a map_lookup_elem helper in a flattened XDP, tc or
// cgroup_skb program, or with Op another map helper (DiscoverMapCalls).
// Empty names or zero Line mean the input did not supply that information.
// Reason explains why a site cannot be injected; discovery still lists it.
type LookupSite struct {
	Op               HookKind // HookLookup, HookUpdate, HookDelete, HookPush, HookPop or HookPeek; HookTailCall on a tail call; empty, with no pc, on a skipped Maps name that matches no site (SkipUnmatchedMaps)
	MapName          string
	KeyTypeName      string
	ValueTypeName    string
	FuncName         string
	File             string
	Line             uint32
	SitePC           uint32 // raw BPF slot index; LDIMM64 occupies two slots
	InstructionIndex int    // index in the decoded instruction slice
	Reason           string
	CtxSource        string // entry, r6-r9, fp-N or callback:PARAM:fp-X (see callbackCtxSource) or pass:rN@START,... (see passCtxSource)
	Floor            int16  // selected floor of FuncName's frame, when known
	// Generic marks a lookup with a Reason that Auto still instruments,
	// through the generic hook (see LookupHook.Generic).
	Generic bool
	// Wrapper names the function that holds this lookup's helper and hook call,
	// when its frame has no room for the slots (see lookupWrapper).
	Wrapper string
	Call    string `json:",omitempty"` // callee name of a HookCall site
	// KernelAdded marks a Calls name, with no op and no pc, that the kernel
	// may also call from instructions it adds at load (see kernelAddedCalls).
	KernelAdded bool `json:",omitempty"`
}

// LookupSelector identifies lookups of one map. FuncName and Line optionally
// filter the containing BTF function and effective BTF line_info. By default
// exactly one site must match.
type LookupSelector struct {
	MapName  string
	FuncName string
	Line     uint32
	// SitePCs selects explicit raw PCs, each of which must also match the filters.
	// Empty means unspecified; duplicates and missing PCs are refused.
	SitePCs []uint32
	// AllMatches selects every matching site. Mutually exclusive with SitePCs.
	AllMatches bool
}

// empty reports whether s sets no field, so it selects no lookup.
func (s LookupSelector) empty() bool {
	return s.MapName == "" && s.FuncName == "" && s.Line == 0 && len(s.SitePCs) == 0 && !s.AllMatches
}

// LookupRequest describes one hash-bound lookup transformation. A subprogram
// site is supported only when BTF and context flow prove its context source;
// it initializes the context slot in its own frame, at the site or, in a
// synchronous callback, at the callback's entry. Stack certifies the
// reserved spill slots below the audited bound, three, four when a hook takes the map pointer (generic or Dispatch),
// plus the value copy with CopyReadOnly, including aliases and callee stacks.
// No caller-saved register liveness certification is required at helper calls.
//
// Auto instruments every supported lookup instead of Site, which must then be
// empty. HookName becomes a prefix: each statically known map gets its own hook,
// int PREFIX_MAP(struct xdp_md *ctx, u32 site, const KEY *key, const VALUE *value),
// where site is the original SitePC. Lookups whose map Auto cannot bind to a
// typed hook (a map-in-map, an indirect map reference, an XSK map, a sockmap or
// a sockhash) share one PREFIX_any generic hook (see LookupHook.Generic). Sites that
// cannot be instrumented are reported in Skipped instead of refusing the
// transform: an unsupported site or map kind, a hook name past MaxHookName,
// slots past the audited stack, or, when the instrumented program would break
// a kernel call-chain stack limit, first the sites in callbacks, then the
// sites that need the map slot or a value copy and then every lookup. Auto
// refuses only when nothing at all would be instrumented.
//
// Maps limits Auto to lookups on the named maps (exact kernel names); the
// others are reported in Skipped. A name that matches no discovered lookup is
// a refusal, so a typo cannot silently instrument nothing; with
// SkipUnmatchedMaps it is reported in Skipped instead (a site with only
// MapName and Reason), so deleting an op never turns the other hooks off. A lookup whose map
// is known only at run time has no name and is never selected.
//
// The hooks take the entry function's context: struct xdp_md * in an XDP
// program, struct __sk_buff * in a tc (SchedCLS or SchedACT) or CGroupSKB
// program, struct bpf_nf_ctx * in a Netfilter program. The signatures below
// show the XDP form.
//
// Entry also calls int HOOKNAME_entry(struct xdp_md *ctx) once at program
// entry, which runs when the program is entered through a tail call, unlike an
// fentry on the program itself. TailCalls calls int HOOKNAME_tail_call(
// struct xdp_md *ctx, u32 site, u32 index) whenever a bpf_tail_call returns,
// that is, when the tail call failed. This covers tail calls in subprograms,
// whose hook gets the ctx that subprogram passed to the helper. With either,
// Site may be empty to instrument no lookup.
//
// CopyReadOnly gives a BPF_F_RDONLY_PROG map a typed hook instead of an
// untrusted one: each site copies the value to the stack below the spill
// slots and passes the copy. Kernels without arg:untrusted load it. A value
// with a special field (see LookupHook.Untrusted) is never copied.
//
// StaticUntrusted gives every hook that would take arg:untrusted pointers
// (see LookupHook.Untrusted, and the generic hook) static linkage and an empty
// body instead. The verifier checks a static function at each call with the
// caller's registers, so the hook needs no tag and kernels without
// arg:untrusted load it. With CopyReadOnly, a read-only map still gets the
// typed hook.
//
// Dispatch sends every instrumented site, lookups, the entry and failed tail
// calls, to one hook named HookName with the generic hook's signature (see
// genericHook), so one observer attach sees them all. A lookup passes its
// SitePC, key, value and map. A failed tail call passes its SitePC, a pointer
// to the spilled index register in key (a u64 whose low 32 bits the helper
// used), a NULL value and the prog array in map. The entry passes
// DispatchEntrySite and NULL pointers. With StaticUntrusted the hook is
// static. Dispatch does not combine with CopyReadOnly.
//
// Lookups picks the lookup results the hooks observe: LookupHit (the
// default) calls them when the lookup found an entry, LookupMiss when it
// returned NULL, LookupAny on both. A miss on a typed hook calls int
// NAME_miss(struct xdp_md *ctx, u32 site, const KEY *key) (without site when
// Auto is off) instead; with LookupAny both are generated. Kernels 6.12 and 7.0
// do load and run a typed global hook given a NULL value, but they refuse
// arg:nullable, and a read-only map's value cannot be passed as typed memory.
// A generic or Dispatch hook is called with a NULL value on a miss.
// LookupNone instruments no lookup, for a request that observes only
// updates or deletes.
//
// MissFirst lays out each lookup's guard so the miss falls through and a hit
// jumps over it. The verifier then finishes the miss before walking the hit:
// no state stays pending where the program goes on after a hit, and one more
// does where it goes on after a miss. By default a site that observes hits
// lets the hit fall through; a miss-only site is laid out miss-first anyway.
//
// Updates and Deletes, which need Auto, also instrument map_update_elem and
// map_delete_elem in the entry function: CallError calls the hook when the
// helper failed, CallAny after every call. Each map gets
// int PREFIX_MAP_update(struct xdp_md *ctx, u32 site, const KEY *key,
// const VALUE *value, u64 status) and int PREFIX_MAP_delete(struct xdp_md
// *ctx, u32 site, const KEY *key, u64 status), where status is
// (u32)ret | flags << 32 (flags is zero for a delete). An update or delete
// on a map known only at run time goes to the generic hook PREFIX_any_update
// or PREFIX_any_delete. A generic or Dispatch hook gets the result in its
// info argument instead (see genericHook); a delete passes a NULL value.
//
// Pushes, Pops and Peeks, which need Auto too, instrument map_push_elem,
// map_pop_elem and map_peek_elem on queue, stack and bloom filter maps the
// same way. They take no key: each map gets int PREFIX_MAP_push(struct
// xdp_md *ctx, u32 site, const VALUE *value, u64 status), and _pop and _peek
// alike, where status is (u32)ret | flags << 32 (flags is zero for a pop or
// peek). A pop or peek's value is what the helper wrote, zeroes when the
// queue or stack was empty; on another error, such as EBUSY, the kernel
// writes nothing. A bloom filter peek's value is the one tested. A push, pop
// or peek on a map known only at run time goes to PREFIX_any_push,
// PREFIX_any_pop or PREFIX_any_peek. A generic or Dispatch hook gets a NULL
// key and the value. A key or value pointer that may point into a
// BPF_F_RDONLY_PROG map's value, such as a .rodata constant, makes its map's
// hooks for that op untrusted, or static with StaticUntrusted (see
// readOnlyPointers). bpf_map_lookup_percpu_elem counts as a lookup: its hooks
// do not get the CPU.
type LookupRequest struct {
	ELFSHA256       string
	ProgramName     string
	Site            LookupSelector
	Auto            bool
	Maps            []string
	Entry           bool
	TailCalls       bool
	CopyReadOnly    bool
	StaticUntrusted bool
	Dispatch        bool
	MissFirst       bool
	Lookups         LookupWhen
	Updates         CallWhen
	Deletes         CallWhen
	Pushes          CallWhen
	Pops            CallWhen
	Peeks           CallWhen
	HookName        string
	Stack           StackAudit
	Calls           []string            // helper names, and kernel-function names from the call table; each gets PREFIX_<name>; see CallRow
	Kernel          *btf.Spec           // kernel BTF for naming kfunc calls by id and for typing arguments; nil is allowed
	Modules         map[int16]*btf.Spec // module BTF (split on Kernel) by a kfunc call's fd_array offset; a missing offset leaves the call unnamed

	SkipUnmatchedMaps bool // a Maps name matching no site is skipped, not refused; see Maps
	// Drop maps a site's SitePC to the reason it gets no hook: the site is
	// listed as skipped with that reason, "dropped" when it is empty. An
	// explicitly selected lookup (Site) is refused instead. Tail-call sites
	// are dropped the same way.
	Drop map[uint32]string
}

// dropped is the reason of a site LookupRequest.Drop names with an empty one.
const dropped = "dropped"

// LookupWhen is a set of lookup results; see LookupRequest.Lookups.
type LookupWhen string

const (
	LookupHit  LookupWhen = "hit"
	LookupMiss LookupWhen = "miss"
	LookupAny  LookupWhen = "any"
	LookupNone LookupWhen = "none"
)

// hit and miss say whether w observes found entries and misses; the empty
// set is LookupHit.
func (w LookupWhen) hit() bool  { return w == "" || w == LookupHit || w == LookupAny }
func (w LookupWhen) miss() bool { return w == LookupMiss || w == LookupAny }

func (w LookupWhen) valid() bool {
	return w == "" || w == LookupHit || w == LookupMiss || w == LookupAny || w == LookupNone
}

// CallWhen is a set of results of a map call other than a lookup (update,
// delete, push, pop or peek); see LookupRequest.Updates. The empty set observes none.
type CallWhen string

const (
	CallError CallWhen = "error"
	CallAny   CallWhen = "any"
)

func (w CallWhen) valid() bool { return w == "" || w == CallError || w == CallAny }

// calls returns the results req observes for op, a map call other than a
// lookup, or "".
func (req LookupRequest) calls(op HookKind) CallWhen {
	return map[HookKind]CallWhen{HookUpdate: req.Updates, HookDelete: req.Deletes,
		HookPush: req.Pushes, HookPop: req.Pops, HookPeek: req.Peeks}[op]
}

// mapCalls reports whether req observes any map call other than a lookup.
func (req LookupRequest) mapCalls() bool {
	return req.Updates != "" || req.Deletes != "" || req.Pushes != "" || req.Pops != "" || req.Peeks != ""
}

// observes reports whether req instruments sites of op.
func (req LookupRequest) observes(op HookKind) bool {
	if op == HookCall {
		return len(req.Calls) != 0
	}
	if op.MapCall() {
		return req.calls(op) != ""
	}
	return req.Lookups != LookupNone
}

// checkOps refuses result sets req cannot instrument.
func checkOps(req LookupRequest) error {
	if !req.Lookups.valid() {
		return refuse("Lookups must be hit, miss, any or none; got %q", req.Lookups)
	}
	if !req.Updates.valid() || !req.Deletes.valid() {
		return refuse("Updates and Deletes must be error or any; got %q and %q", req.Updates, req.Deletes)
	}
	if !req.Pushes.valid() || !req.Pops.valid() || !req.Peeks.valid() {
		return refuse("Pushes, Pops and Peeks must be error or any; got %q, %q and %q", req.Pushes, req.Pops, req.Peeks)
	}
	if req.mapCalls() && !req.Auto {
		return refuse("Updates, Deletes, Pushes, Pops and Peeks need Auto")
	}
	if req.Lookups == LookupNone && !req.Site.empty() {
		return refuse("Lookups none selects no lookup; Site must be empty")
	}
	if len(req.Calls) > 0 && req.Dispatch {
		return refuse("Calls does not combine with Dispatch")
	}
	for i, name := range req.Calls {
		if name == "" || slices.Contains(req.Calls[:i], name) {
			return refuse("Calls names must be non-empty and unique; got %q", name)
		}
		// A name that is neither a helper nor a kernel function the load
		// passes has no site in this program; a configuration check without
		// kernel BTF cannot tell it from a kernel function either.
		if row, reason := namedCall(name, req.Kernel, req.Modules); row == nil && reason != "" {
			return refuse("Calls name %q cannot be hooked: %s", name, reason)
		}
	}
	return nil
}

// unknownCalls lists, without a site, each Calls name that is neither a
// helper nor a kernel function of this load (namedCall gives no row and no
// reason) and names none of the call sites the rule hooks or skips: it has
// no site in this program, but a misspelt name must not pass unseen. A known
// name the program does not call is not listed.
func unknownCalls(req LookupRequest, groups []lookupGroup, skipped []LookupSite) []LookupSite {
	var out []LookupSite
	for _, name := range req.Calls {
		if slices.ContainsFunc(groups, func(g lookupGroup) bool { return g.call != nil && g.call.Name == name }) ||
			slices.ContainsFunc(skipped, func(site LookupSite) bool { return site.Call == name }) {
			continue
		}
		if row, reason := namedCall(name, req.Kernel, req.Modules); row == nil && reason == "" {
			out = append(out, LookupSite{Call: name, Reason: fmt.Sprintf("Calls name %q is neither a helper nor a kernel function of this load", name)})
		}
	}
	return out
}

// UnknownCallsName reports a skipped entry of unknownCalls: no op, no pc
// and a callee name.
func UnknownCallsName(site LookupSite) bool {
	return site.Op == "" && site.SitePC == 0 && site.Call != "" && !site.KernelAdded
}

// normal is w with the empty set spelled LookupHit.
func (w LookupWhen) normal() LookupWhen {
	if w == "" {
		return LookupHit
	}
	return w
}

// DispatchEntrySite is the site a Dispatch hook reports for the entry call. A
// raw slot index cannot reach it.
const DispatchEntrySite = ^uint32(0)

// HookKind is what a generated hook observes.
type HookKind string

const (
	HookLookup   HookKind = "lookup"
	HookEntry    HookKind = "entry"
	HookTailCall HookKind = "tail_call"
	// HookUpdate and HookDelete observe map_update_elem and map_delete_elem
	// (LookupRequest.Updates and Deletes).
	HookUpdate HookKind = "update"
	HookDelete HookKind = "delete"
	// HookPush, HookPop and HookPeek observe map_push_elem, map_pop_elem and
	// map_peek_elem (LookupRequest.Pushes, Pops and Peeks).
	HookPush HookKind = "push"
	HookPop  HookKind = "pop"
	HookPeek HookKind = "peek"
	HookCall HookKind = "call" // a helper or kernel-function call from the call table (LookupRequest.Calls)
)

// MapCall reports whether k is a map helper other than a lookup: an update,
// delete, push, pop or peek, which takes a CallWhen and an info op.
func (k HookKind) MapCall() bool {
	switch k {
	case HookUpdate, HookDelete, HookPush, HookPop, HookPeek:
		return true
	}
	return false
}

// keyless reports whether k's helper takes a value in R2 instead of a key.
func (k HookKind) keyless() bool { return k == HookPush || k == HookPop || k == HookPeek }

// LookupHook is one generated hook and the sites that call it, in original
// instruction order. An entry hook has no sites; a tail-call hook's sites are
// bpf_tail_call helpers with only location fields set. TypeID and FuncInfo are
// set by TransformLookupRaw only.
//
// Untrusted is set for a lookup hook on a map that programs cannot write or
// cannot read (BPF_F_RDONLY_PROG or BPF_F_WRONLY_PROG), or whose value holds a
// field the verifier lets programs reach only through helpers and kfuncs: a
// bpf_spin_lock, bpf_timer, kptr and the like. Its key and value are const void * tagged
// arg:untrusted, so an observer reads them by the map's sizes. Miss, update,
// delete, push, pop and peek hooks stay typed, since their key and value are
// usually the program's memory, unless they may point into a read-only map's
// value (see LookupRequest).
//
// Copied is set for a typed hook on a BPF_F_RDONLY_PROG map with
// CopyReadOnly: its value points to a stack copy, not into the map.
//
// Static is set instead of Untrusted with StaticUntrusted. The kernel may then
// ignore the hook's BTF, as 7.0 does: an fentry observer gets every argument,
// ctx included, as a u64 and reads through them with bpf_probe_read_kernel.
//
// ReadOnly is set for a typed lookup hook on a BPF_F_RDONLY_PROG map, a
// devmap or a devmap hash (see progFlags), which CopyReadOnly turns from an
// untrusted hook into a copied one.
//
// Generic is set for Auto's one hook over lookups whose map is not known
// statically (R1 is not a direct map reference), is a map-in-map, or is of a
// genericKinds kind, which a typed hook refuses. It has no MapName and takes
// the map pointer as a fifth argument; see genericHook.
//
// Dispatch is set on every hook of a Dispatch request. They all share Name and
// the one hook's Untrusted and Static flags; Kind, MapName and Sites still
// group the sites, so an observer maps a site to its kind, map and key and
// value types from them.
//
// SiteArg is set when a lookup hook takes the site's SitePC after ctx: a
// generic or Dispatch hook, and a typed one with Auto.
type LookupHook struct {
	Name      string
	Kind      HookKind
	When      string // the results that call it: a LookupWhen for a lookup hook, a CallWhen for any other map call's hook
	MapName   string
	Sites     []LookupSite
	Untrusted bool
	Copied    bool
	Static    bool
	ReadOnly  bool
	Generic   bool
	Dispatch  bool
	SiteArg   bool
	TypeID    btf.TypeID
	FuncInfo  []byte
	Call      string `json:",omitempty"` // callee name; set iff Kind == HookCall
	ArgReg    int    `json:",omitempty"` // 1..5: the callee register the hook's arg parameter carries; 0: no arg
	ArgType   string `json:",omitempty"` // BTF type name of arg's pointee (a struct, or a kernel function's scalar); "" with ArgReg != 0: struct { u8 bytes[ArgSize]; }
	ArgSize   uint32 `json:",omitempty"` // size of arg's pointee in bytes
	RetPtr    bool   `json:",omitempty"` // ret is const void *; false: u64 ret
	RetSize   uint32 `json:",omitempty"` // byte size of the callee's integer result when narrower than 8: only its low bytes are the result
	RetSigned bool   `json:",omitempty"` // that narrow result is a signed integer or enum
	RetType   string `json:",omitempty"` // with RetPtr, the kernel struct or union ret points to (the ret_type decl tag); "": untyped
	ArgReason string `json:",omitempty"` // why the hook of a callee whose row has an argument takes none (selectCalls); "" otherwise
}

// LookupResult reports the selected original sites and the transformed clone.
// Result.HookName and Site describe the first hook and the first selected
// lookup: exact for a single-site request, but with Auto, Entry, TailCalls or
// Dispatch the first hook is the first lookup hook in Hooks (the entry or
// tail-call hook when there is no lookup), so use Hooks and Sites.
// Result.InsertedAt is zero (the ctx spill); InsertedSlots includes that spill,
// the lookup instrumentation and generated hooks. Checksums have Result's scope.
type LookupResult struct {
	Result
	Site    LookupSite   // first element of Sites; zero without lookups
	Sites   []LookupSite // all selected lookups in original instruction order
	Hooks   []LookupHook // lookup hooks (one; with Auto one per map, then the generic hook), then the entry and tail-call hooks; with Dispatch all share one name
	Skipped []LookupSite // with Auto, discovered lookups that were not instrumented
}

// DiscoverLookups lists every map_lookup_elem and map_lookup_percpu_elem
// helper in programName, in raw
// instruction order, without loading BPF or requiring a stack audit. It resolves
// only direct R1 map loads in the same basic block. Unsupported relocation
// shapes refuse the listing. Callback loads must reference subprogram starts.
// Unresolved maps and unsupported sites get Reason.
func DiscoverLookups(elf []byte, programName string) ([]LookupSite, error) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(bytes.Clone(elf)))
	if err != nil {
		return nil, fmt.Errorf("inject: parsing ELF: %w", err)
	}
	return discoverLookups(spec, programName)
}

// TransformLookup instruments the program req describes and returns an
// independent clone. A selected lookup calls
// int HOOK(CTX *ctx, const KEY *key, const VALUE *value) for non-null results,
// where CTX is the program's context type: struct xdp_md for XDP, struct
// __sk_buff for tc (SchedCLS or SchedACT) and CGroupSKB, struct bpf_nf_ctx
// for Netfilter. See LookupRequest for the Auto,
// Entry, TailCalls and Dispatch hooks. This never loads or attaches BPF.
func TransformLookup(elf []byte, req LookupRequest) (*LookupResult, error) {
	// Reuse the existing hash/name/stack validation, without its load contract.
	if err := validateRequest(Request{ELFSHA256: req.ELFSHA256, ProgramName: req.ProgramName,
		HookName: req.HookName, Stack: req.Stack, Load: LoadShape{PtrReg: asm.R0}}); err != nil {
		return nil, err
	}
	elf = bytes.Clone(elf)
	sum := sha256.Sum256(elf)
	want, _ := hex.DecodeString(req.ELFSHA256)
	if !bytes.Equal(sum[:], want) {
		return nil, refuse("ELF hash %x does not match audited %s", sum, req.ELFSHA256)
	}
	src, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(elf))
	if err != nil {
		return nil, fmt.Errorf("inject: parsing ELF: %w", err)
	}
	work := src.Copy()
	plan, err := transformLookup(work, req)
	if err != nil {
		return nil, err
	}
	before, after := src.Programs[req.ProgramName].Instructions, work.Programs[req.ProgramName].Instructions
	sourceSum, err := checksum(before, src.ByteOrder)
	if err != nil {
		return nil, fmt.Errorf("inject: checksumming source: %w", err)
	}
	resultSum, err := checksum(after, work.ByteOrder)
	if err != nil {
		return nil, fmt.Errorf("inject: checksumming result: %w", err)
	}
	added := int(after.Size() - before.Size())
	return &LookupResult{Result: Result{Spec: work, HookName: plan.hooks[0].Name, // first generated hook, as in the raw API
		SourceChecksum: sourceSum, TransformedChecksum: resultSum,
		InsertedAt: 0, InsertedSlots: added / asm.InstructionSize, AddedBytes: added},
		Site: plan.first(), Sites: plan.sites, Hooks: plan.hooks, Skipped: plan.skipped}, nil
}

// DiscoverMapCalls is DiscoverLookups for every map_lookup_elem,
// map_lookup_percpu_elem, map_update_elem, map_delete_elem, map_push_elem,
// map_pop_elem and map_peek_elem helper, told apart by Op. Each site gets the
// Reason and Generic its hook would (see LookupRequest.Updates and Pushes).
func DiscoverMapCalls(elf []byte, programName string) ([]LookupSite, error) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(bytes.Clone(elf)))
	if err != nil {
		return nil, fmt.Errorf("load collection spec: %w", err)
	}
	prog := spec.Programs[programName]
	if prog == nil {
		return nil, refuse("program %q not found", programName)
	}
	sites, err := discoverMapCalls(prog.Instructions, prog.Type, elfLookupMaps(spec))
	return publicLookupSites(sites), err
}

func discoverLookups(spec *ebpf.CollectionSpec, name string) ([]LookupSite, error) {
	prog := spec.Programs[name]
	if prog == nil {
		return nil, refuse("program %q not found", name)
	}
	sites, err := discoverLookupProgram(prog.Instructions, prog.Type, elfLookupMaps(spec))
	return publicLookupSites(sites), err
}

// lookupMapResolver returns identity separately from the selectable map name.
type lookupMapResolver func(*asm.Instruction) (string, *RawMap)

// generic marks a lookup whose map Auto passes at run time to the generic
// hook: R1 is not a direct map reference, or the map is a map-in-map.
// typedOnly marks a direct lookup that a typed hook refuses (checkLookupMap)
// on a map of a genericKinds kind; Auto also sends it to the generic hook.
// readOnlyArg marks a site whose key or value pointer may point into the
// value of a BPF_F_RDONLY_PROG map, such as a .rodata constant (see
// readOnlyPointers): a typed hook cannot take it as memory, so its hook takes
// untrusted pointers.
type discoveredLookup struct {
	LookupSite
	mapID       string
	mapInfo     *RawMap
	generic     bool
	typedOnly   bool
	readOnlyArg bool
	// noFloor is set when per-frame audit has no floor for the site's
	// function. The site is skipped even if the generic hook could take it.
	noFloor bool
	ctxReg  asm.Register
	ctxSlot int16
	// callback is set for a site in a synchronous callback starting at
	// callbackStart; it gets its context through the callback's prologue.
	callback      *ctxflow.Callback
	callbackStart int
	// pass is set for a site whose function gets the context passed down
	// from the entry; it starts with that function.
	pass []ctxflow.Pass
	// row is a HookCall site's call-table row; argOwn says its argument
	// register holds R10 plus a constant set in this block, argSize is the
	// constant its size register holds, and argReason says why the size is
	// not such a constant (the callee's hook then carries no argument).
	row       *CallRow
	argOwn    bool
	argSize   uint32
	argReason string
	module    int16 // a module kfunc call's fd_array offset, else 0
}

func kfuncModule(ins *asm.Instruction) int16 {
	if ins.IsKfuncCall() {
		return ins.Offset
	}
	return 0
}

func publicLookupSites(sites []discoveredLookup) []LookupSite {
	var result []LookupSite
	for _, site := range sites {
		result = append(result, site.LookupSite)
	}
	return result
}

func elfLookupMaps(spec *ebpf.CollectionSpec) lookupMapResolver {
	return func(ins *asm.Instruction) (string, *RawMap) {
		name := ins.Reference()
		m := spec.Maps[name]
		if m == nil {
			return name, nil
		}
		var innerFlags uint32
		if m.InnerMap != nil {
			innerFlags = progFlags(&RawMap{Type: m.InnerMap.Type, Flags: m.InnerMap.Flags})
		}
		return name, &RawMap{Name: name, Type: m.Type, KeySize: m.KeySize, ValueSize: m.ValueSize, Flags: m.Flags, InnerFlags: innerFlags, Key: m.Key, Value: m.Value}
	}
}

// ContextType names the BTF struct the ctx argument of every hook in a
// program of type typ points to, empty if TransformLookup does not support
// the type.
func ContextType(typ ebpf.ProgramType) string { return lookupContext(typ) }

// lookupContext names the context struct the hooks of a program of type typ
// take, and whose first field they read (see ctxRead): struct xdp_md for XDP,
// struct __sk_buff (len) for tc and cgroup_skb, struct bpf_nf_ctx (state) for
// netfilter. Empty means the type is not supported.
func lookupContext(typ ebpf.ProgramType) string {
	switch typ {
	case ebpf.XDP:
		return "xdp_md"
	case ebpf.SchedCLS, ebpf.SchedACT, ebpf.CGroupSKB, ebpf.LWTIn, ebpf.LWTOut, ebpf.LWTXmit, ebpf.LWTSeg6Local, ebpf.FlowDissector, ebpf.SocketFilter, ebpf.SkSKB:
		return "__sk_buff"
	case ebpf.Netfilter:
		return "bpf_nf_ctx"
	case ebpf.SkReuseport:
		return "sk_reuseport_md"
	case ebpf.SockOps:
		return "bpf_sock_ops"
	case ebpf.SkMsg:
		return "sk_msg_md"
	}
	return ""
}

// ctxRead is a hook's first instruction, a read of its context's allowed field:
// 8 bytes from struct bpf_nf_ctx, struct sk_reuseport_md, or struct sk_msg_md
// (whose offset-0 fields are 8-byte pointers), 4 bytes at offset 76
// (__sk_buff.data) for flow dissector (flow_dissector_is_valid_access forbids
// offset 0 __sk_buff.len), and 4 bytes at offset 0 for the other contexts.
func ctxRead(typ ebpf.ProgramType, ctx btf.Type) asm.Instruction {
	if typ == ebpf.FlowDissector {
		return asm.LoadMem(asm.R0, asm.R1, 76, asm.Word)
	}
	if p, ok := btf.UnderlyingType(ctx).(*btf.Pointer); ok {
		if s, ok := btf.UnderlyingType(p.Target).(*btf.Struct); ok && (s.Name == "bpf_nf_ctx" || s.Name == "sk_reuseport_md" || s.Name == "sk_msg_md") {
			return asm.LoadMem(asm.R0, asm.R1, 0, asm.DWord)
		}
	}
	return asm.LoadMem(asm.R0, asm.R1, 0, asm.Word)
}

// mapCallOps are the helpers discoverMapCalls lists.
var mapCallOps = map[asm.BuiltinFunc]HookKind{
	asm.FnMapLookupElem: HookLookup, asm.FnMapUpdateElem: HookUpdate, asm.FnMapDeleteElem: HookDelete,
	asm.FnMapPushElem: HookPush, asm.FnMapPopElem: HookPop, asm.FnMapPeekElem: HookPeek,
	// The value of the CPU the program names, as typed as a lookup's.
	asm.FnMapLookupPercpuElem: HookLookup,
}

func discoverLookupProgram(insns asm.Instructions, typ ebpf.ProgramType, resolve lookupMapResolver) ([]discoveredLookup, error) {
	sites, err := discoverMapCalls(insns, typ, resolve)
	return slices.DeleteFunc(sites, func(site discoveredLookup) bool { return site.Op != HookLookup }), err
}

func discoverMapCalls(insns asm.Instructions, typ ebpf.ProgramType, resolve lookupMapResolver) ([]discoveredLookup, error) {
	return discoverSites(insns, typ, resolve, LookupRequest{})
}

// discoverSites is discoverMapCalls plus, for the callees req.Calls names,
// their HookCall sites.
func discoverSites(insns asm.Instructions, typ ebpf.ProgramType, resolve lookupMapResolver, req LookupRequest) ([]discoveredLookup, error) {
	if lookupContext(typ) == "" {
		return nil, refuse("program type %s is not supported", typ)
	}
	if err := checkRegisters(insns); err != nil {
		return nil, err
	}
	indices := make(map[int]int)
	it := insns.Iterate()
	for it.Next() {
		indices[int(it.Offset)] = it.Index
	}
	starts, err := discoverBlockStarts(insns, indices)
	if err != nil {
		return nil, err
	}
	var sites []discoveredLookup
	readOnly, err := readOnlyPointers(insns, indices, resolve)
	if err != nil {
		return nil, err
	}
	ctxStruct := lookupCtxStruct(insns)
	d := siteDiscovery{insns: insns, resolve: resolve, readOnly: readOnly, proofs: ctxflow.Prove(insns, ctxStruct), funcStart: -1}
	it = insns.Iterate()
	for it.Next() {
		pc, ins := int(it.Offset), it.Ins
		if starts[pc] {
			d.enterBlock()
		}
		d.trackLocation(ins, pc)
		if call := discoverCall(ins, req); call.op != "" {
			sites = append(sites, d.site(call, ins, pc, it.Index))
		}
		d.trackDefinitions(ins)
	}
	return sites, nil
}

func lookupCtxStruct(insns asm.Instructions) btf.Type {
	if len(insns) == 0 {
		return nil
	}
	fn := btf.FuncMetadata(&insns[0])
	if fn == nil {
		return nil
	}
	proto, ok := fn.Type.(*btf.FuncProto)
	if !ok || len(proto.Params) == 0 {
		return nil
	}
	ptr, ok := btf.UnderlyingType(proto.Params[0].Type).(*btf.Pointer)
	if !ok {
		return nil
	}
	return btf.UnderlyingType(ptr.Target)
}

func lookupTypeName(t btf.Type) string {
	if t == nil {
		return ""
	}
	if name := t.TypeName(); name != "" {
		return name
	}
	return btf.UnderlyingType(t).TypeName()
}

// genericKinds are the map kinds a typed hook refuses whose direct lookups Auto
// passes to the generic hook; testGenericKinds loads each one, XDP and tc, with
// and without Dispatch, on the kernel matrix. A sockmap or sockhash lookup
// returns a socket reference; the hook only reads it, and the verifier still
// demands the program's own release. Auto skips a lookup on any other refused
// kind (a cpumap or reuseport array lookup does not load at all). Add a kind
// only together with its kernel test.
var genericKinds = map[ebpf.MapType]bool{
	ebpf.XSKMap: true, ebpf.SockMap: true, ebpf.SockHash: true,
}

// sockKinds are the genericKinds whose updates and deletes Auto also passes to
// the generic hook; testSockUpdate updates a sockhash from tc.
var sockKinds = map[ebpf.MapType]bool{ebpf.SockMap: true, ebpf.SockHash: true}

// bpfFRdonlyProg and bpfFWronlyProg are BPF_F_RDONLY_PROG and
// BPF_F_WRONLY_PROG from the BPF UAPI.
const (
	bpfFRdonlyProg = 1 << 7
	bpfFWronlyProg = 1 << 8
)

// progFlags is m's map_flags as the verifier applies them: the kernel makes a
// devmap or devmap hash read-only to programs even without BPF_F_RDONLY_PROG.
func progFlags(m *RawMap) uint32 {
	if m.Type == ebpf.DevMap || m.Type == ebpf.DevMapHash {
		return m.Flags | bpfFRdonlyProg
	}
	return m.Flags
}

// lookupLayout is where the transform's slots sit below the 8-byte-aligned
// floor of the audited mark: ctx, key and result (the three base slots), and
// mapSlot (the fourth, for a hook that takes the map pointer). A CopyReadOnly
// value copy goes below mapSlot, at copyAt. An update site keeps its flags in
// the result slot until the helper returns, and its value pointer in the map
// slot, or with a hook that takes the map in value, the fifth slot. A push
// keeps its flags in the result slot too, and a push, pop or peek its value
// pointer in the key slot. spliceLookupCalls places the slots by this layout, and CheckLookupStack and
// groupStackReach measure it.
type lookupLayout struct {
	ctx, key, result, mapSlot, value int
}

func lookupSlots(lowest int16) lookupLayout {
	floor := int(lowest)
	if m := floor % 8; m != 0 {
		floor -= 8 + m
	}
	return lookupLayout{ctx: floor - 8, key: floor - 16, result: floor - 24, mapSlot: floor - 32, value: floor - 40}
}

// updateValue is the slot an update site keeps its value pointer in.
func (l lookupLayout) updateValue(withMap bool) int {
	if withMap {
		return l.value
	}
	return l.mapSlot
}

// copyAt is where a size-byte value copy starts, in 8-byte units below mapSlot.
func (l lookupLayout) copyAt(size uint32) int {
	return l.mapSlot - int((size+7)/8*8)
}

// copiesValue reports whether a typed hook on m gets a stack copy of the value
// instead of a pointer into the map: m is BPF_F_RDONLY_PROG and req asks for
// CopyReadOnly.
func copiesValue(m *RawMap, req LookupRequest) bool {
	if !req.CopyReadOnly || progFlags(m)&bpfFRdonlyProg == 0 || m.Flags&bpfFWronlyProg != 0 {
		return false
	}
	field, err := specialField(m.Value)
	return field == "" && err == nil
}

// LookupStackReserve reports the bytes the transform reserves strictly below
// the audited floor, as far as a request's flags determine it statically. The
// entry always spills ctx (8 bytes); a tail-call site also keeps its index in
// the key slot (16); a lookup site, possible with Site or Auto, also spills R0
// (24). With Dispatch, lookup and tail-call sites also pass the map, so they
// need the map slot (32); a dispatch entry call passes only constants. An
// update site also keeps its value pointer (32), with Dispatch in the fifth
// slot (40). A generic hook's map and value slots and a CopyReadOnly value
// copy are program-dependent and enforced during the transform (Auto skips
// the site, explicit selection refuses), not here.
func LookupStackReserve(req LookupRequest) int {
	lookups := req.Auto || !req.Site.empty() || len(req.Calls) != 0
	updates := req.Auto && req.Updates != ""
	switch {
	case req.Dispatch && updates:
		return 40
	case updates || req.Dispatch && (lookups || req.TailCalls):
		return 32
	case lookups:
		return 24
	case req.TailCalls:
		return 16
	case req.Entry:
		return 8
	}
	// Nothing is selected: the transform refuses ("lookup MapName is
	// required"), so reserve as for a lookup.
	return 24
}

// CheckLookupStack validates an audited LowestOffset. Auto can only require
// the three base lookup slots before discovery; transformLookupProgram checks
// the actual groups below. Explicit selection remains fixed by its flags.
func CheckLookupStack(req LookupRequest) error {
	reserve := LookupStackReserve(req)
	if req.Auto {
		reserve = 24
	}
	return checkLookupStack(req, reserve)
}

// checkLookupStackFlags is the preflight used when no program is available,
// such as syscall interception validation. Auto can only check the base slots
// here; the transform applies larger reserves to the groups it discovers.
func checkLookupStackFlags(req LookupRequest) error {
	return CheckLookupStack(req)
}

func checkLookupStack(req LookupRequest, reserve int) error {
	lo := int(req.Stack.LowestOffset)
	if lo > 0 || lo < -512 {
		return refuse("StackAudit.LowestOffset must be in [-512, 0]")
	}
	if req.Stack.FrameRounding != 0 && req.Stack.FrameRounding != 16 && req.Stack.FrameRounding != 32 {
		return refuse("StackAudit.FrameRounding must be 16 or 32")
	}
	// In name order, so that the refusal names the same frame on every run.
	for _, name := range slices.Sorted(maps.Keys(req.Stack.Frames)) {
		if offset := req.Stack.Frames[name]; offset > 0 || offset < -512 {
			return refuse("StackAudit.Frames[%q] must be in [-512, 0]", name)
		}
	}
	if req.Stack.perFrame() {
		return nil
	}
	// Every reserved slot is in a frame that calls a hook (the entry hook, a
	// tail-call or a lookup hook), so the slots must stay within
	// siteFrameLimit, not the full 512 bytes.
	floor := lookupSlots(req.Stack.LowestOffset).ctx + 8
	if floor-reserve < -siteFrameLimit(req.Stack) {
		return refuse("Stack.LowestOffset %d leaves no room for %d reserved bytes below the audited floor", lo, reserve)
	}
	return nil
}

// siteFrameLimit is how deep a frame holding a lookup site may reach. The
// interpreter counts the empty hook as 32 bytes; the 6.9+ JIT rule counts it
// as zero (Linux v6.12 verifier.c:5991-5999; v7.0:6723-6731).
func siteFrameLimit(stack StackAudit) int {
	if stack.FrameRounding == 16 {
		return maxCombinedStack
	}
	return maxCombinedStack - 32
}

// siteStackReach returns the most-negative stack offset instrumenting site
// within group needs, using group's shared hook properties (generic, op, copies).
func siteStackReach(group lookupGroup, site discoveredLookup, req LookupRequest) int {
	if site.Wrapper != "" {
		return 0 // only the entry ctx slot, which wrapSites checked
	}
	withMap := group.generic || req.Dispatch
	slots := lookupSlots(req.Stack.floor(site.FuncName))
	switch {
	case group.op == HookUpdate:
		return slots.updateValue(withMap)
	case withMap:
		return slots.mapSlot
	case group.op == HookLookup && group.copies(req):
		return slots.copyAt(site.mapInfo.ValueSize)
	default:
		return slots.result
	}
}

// groupStackReach returns the most-negative stack offset instrumenting group
// needs. A generic or dispatch hook needs the map slot; a CopyReadOnly value
// copy goes below it; an update keeps its value pointer below the map slot or
// in it; a plain typed lookup, delete, push, pop or peek uses only the three
// base slots, which CheckLookupStack already keeps within siteFrameLimit.
func groupStackReach(group lookupGroup, req LookupRequest) int {
	reach := 0
	for _, site := range group.sites {
		if at := siteStackReach(group, site, req); at < reach {
			reach = at
		}
	}
	return reach
}

// wrapSites moves each lookup whose slots pass siteFrameLimit into a wrapper,
// where the kernel's rounding allows it. A wrapper has no frame only under the
// 6.9+ JIT rule (FrameRounding 16); the 32-byte rule charges it 32 bytes. A value
// copy needs stack and stays refused. An entry-frame site still reads ctx from
// the entry spill, so that one slot must fit. A callback site is not wrapped:
// its ctx comes through the callback's prologue, which a wrapper prelude does
// not read, nor is a passed-context site, whose context the prelude would read
// from the slot the function's entry fills (see ctxflow.Pass).
func wrapSites(group lookupGroup, req LookupRequest) lookupGroup {
	if group.op != HookLookup || req.Stack.FrameRounding != 16 {
		return group
	}
	withMap := group.generic || req.Dispatch
	if !withMap && group.copies(req) {
		return group
	}
	group.sites = slices.Clone(group.sites)
	for i := range group.sites {
		site := &group.sites[i]
		if siteStackReach(group, *site, req) >= -siteFrameLimit(req.Stack) {
			continue
		}
		if site.callback != nil || site.pass != nil {
			continue
		}
		if site.CtxSource == "entry" && lookupSlots(req.Stack.floor(site.FuncName)).ctx < -siteFrameLimit(req.Stack) {
			continue
		}
		site.Wrapper = fmt.Sprintf("%s__site%d", req.HookName, site.SitePC)
	}
	return group
}

// rewrapGroup clears any previously assigned wrappers on group and re-runs
// wrapSites, so groups whose readOnlyArg / copies status changed after sites
// were dropped never retain stale wrappers.
func rewrapGroup(group lookupGroup, req LookupRequest) lookupGroup {
	group.sites = slices.Clone(group.sites)
	for i := range group.sites {
		group.sites[i].Wrapper = ""
	}
	return wrapSites(group, req)
}

// siteFrameReason says why group's slots pass siteFrameLimit. Only the map
// slot or a value copy can reach that far (groupStackReach). With Dispatch
// every group, typed or not, passes the map, but CheckLookupStack already
// reserves its slot then, so the dispatch reason is kept only for accuracy.
func siteFrameReason(group lookupGroup, req LookupRequest) string {
	floorLabel := fmt.Sprintf("Stack.LowestOffset %d", req.Stack.LowestOffset)
	copySize := uint32(0)
	if group.sites[0].mapInfo != nil {
		copySize = group.sites[0].mapInfo.ValueSize
	}
	if req.Stack.perFrame() {
		offender := group.sites[0]
		deepest := 0
		for _, site := range group.sites {
			if reach := siteStackReach(group, site, req); reach < deepest {
				deepest, offender = reach, site
				if site.mapInfo != nil {
					copySize = site.mapInfo.ValueSize
				}
			}
		}
		floorLabel = fmt.Sprintf("function %q stack floor %d", offender.FuncName, req.Stack.floor(offender.FuncName))
	}
	switch {
	case group.op == HookUpdate:
		slots := 4
		if group.generic || req.Dispatch {
			slots = 5
		}
		return fmt.Sprintf("update hook needs %d spill slots for the value pointer; %s too low", slots, floorLabel)
	case req.Dispatch:
		return fmt.Sprintf("dispatch hook needs the 4th spill slot for the map pointer; %s too low", floorLabel)
	case group.generic:
		return fmt.Sprintf("runtime-map hook needs the 4th spill slot; %s too low", floorLabel)
	case group.op == HookLookup && group.copies(req):
		return fmt.Sprintf("read-only value copy needs %d bytes below the spill slots; %s too low", copySize, floorLabel)
	}
	return fmt.Sprintf("hook needs 3 spill slots; %s too low", floorLabel)
}

// reachesBelowBase reports whether group uses slots below the three base ones:
// the generic or dispatch hook's map slot, or a value copy. Under Dispatch
// that is every lookup group, so Auto's first retry already drops them all.
func reachesBelowBase(group lookupGroup, req LookupRequest) bool {
	for _, site := range group.sites {
		if siteStackReach(group, site, req) < lookupSlots(req.Stack.floor(site.FuncName)).result {
			return true
		}
	}
	return false
}

// checkLookupMap returns why a typed hook cannot take m's key and value, or
// "". The two consumers wrap it: the explicit-selection refusal adds the
// ErrRefused prefix once, and discovery leaves it bare in LookupSite.Reason.
func checkLookupMap(m *RawMap) string {
	// These maps return ordinary value memory. Other map kinds can return
	// special objects (notably map-in-map), so do not infer their pointer ABI.
	switch m.Type {
	case ebpf.Hash, ebpf.Array, ebpf.PerCPUHash, ebpf.PerCPUArray, ebpf.LRUHash, ebpf.LRUCPUHash, ebpf.LPMTrie, ebpf.DevMap, ebpf.DevMapHash:
	default:
		return fmt.Sprintf("map type %s is unsupported", m.Type)
	}
	if reason := checkMapField("key", m.Key, m.KeySize); reason != "" {
		return reason
	}
	return checkMapField("value", m.Value, m.ValueSize)
}

// checkQueueMap returns why a typed push, pop or peek hook cannot take m's
// value, or "". Only queue, stack and bloom filter maps take these helpers;
// the verifier refuses them on any other kind.
func checkQueueMap(m *RawMap) string {
	switch m.Type {
	case ebpf.Queue, ebpf.Stack, ebpf.BloomFilter:
	default:
		return fmt.Sprintf("map type %s is unsupported", m.Type)
	}
	return checkMapField("value", m.Value, m.ValueSize)
}

// checkMapField returns why a typed hook cannot take a pointer to typ, a map's
// key or value of size bytes, or "". A nil typ is fine: lookupABI passes it as
// opaque bytes.
func checkMapField(name string, typ btf.Type, size uint32) string {
	if typ == nil {
		return ""
	}
	if n, err := btf.Sizeof(typ); err != nil || n <= 0 || uint64(n) != uint64(size) {
		return fmt.Sprintf("map %s BTF size does not match map size %d", name, size)
	}
	if s, ok := btf.UnderlyingType(typ).(*btf.Struct); ok && (s.Name == "xdp_md" || s.Name == "__sk_buff" || s.Name == "bpf_nf_ctx" || s.Name == "sk_reuseport_md" || s.Name == "bpf_sock_ops" || s.Name == "sk_msg_md" || s.Name == "bpf_dynptr") {
		return fmt.Sprintf("map %s type %q has a special global-function pointer ABI", name, s.Name)
	}
	return ""
}

// specialStructs are the value fields the verifier lets a program reach only
// through their helpers and kfuncs, never as memory passed to a function.
var specialStructs = map[string]bool{
	"bpf_spin_lock": true, "bpf_res_spin_lock": true, "bpf_timer": true, "bpf_wq": true, "bpf_task_work": true,
	"bpf_list_head": true, "bpf_list_node": true, "bpf_rb_root": true, "bpf_rb_node": true, "bpf_refcount": true,
}

// specialField returns the name of the first special field (see
// specialStructs) or kptr in typ, a map value type, or "". A typed lookup hook
// passes the value as memory, which the verifier refuses for these fields
// ("bpf_spin_lock cannot be accessed directly by load/store", "kptr cannot be
// accessed indirectly by helper"). Malformed pointee chains return an error.
func specialField(typ btf.Type) (string, error) {
	var walk func(t btf.Type, depth int) (string, error)
	walk = func(t btf.Type, depth int) (string, error) {
		if depth > 8 {
			return "", nil
		}
		switch t := btf.UnderlyingType(t).(type) {
		case *btf.Struct:
			if specialStructs[t.Name] {
				return t.Name, nil
			}
			for _, m := range t.Members {
				if name, err := walk(m.Type, depth+1); name != "" || err != nil {
					return name, err
				}
			}
		case *btf.Union:
			for _, m := range t.Members {
				if name, err := walk(m.Type, depth+1); name != "" || err != nil {
					return name, err
				}
			}
		case *btf.Array:
			return walk(t.Type, depth+1)
		case *btf.Pointer:
			_, field, err := walkPointee(t.Target, false)
			return field, err
		}
		return "", nil
	}
	if typ == nil {
		return "", nil
	}
	return walk(typ, 0)
}

// lookupABI returns the hook's key and value types. A side the map declares
// only by size, without BTF, is passed as struct { u8 bytes[size]; }.
func lookupABI(m *RawMap) (key, value btf.Type) {
	return orBytes(m.Key, m.KeySize), orBytes(m.Value, m.ValueSize)
}

func orBytes(typ btf.Type, size uint32) btf.Type {
	if typ != nil {
		return typ
	}
	bytes := &btf.Array{Index: &btf.Int{Name: "u32", Size: 4}, Type: &btf.Int{Name: "u8", Size: 1}, Nelems: size}
	return &btf.Struct{Size: size, Members: []btf.Member{{Name: "bytes", Type: bytes}}}
}

// lookupPlan is what transformLookupProgram selected and generated.
type lookupPlan struct {
	sites   []LookupSite
	hooks   []LookupHook
	skipped []LookupSite
}

func (p lookupPlan) first() LookupSite {
	if len(p.sites) == 0 {
		return LookupSite{}
	}
	return p.sites[0]
}

// tailCallSite is a bpf_tail_call helper. A site outside the entry function
// cannot reach the entry frame's ctx spill, so it saves its own R1 (the ctx
// the helper takes) in its own frame.
type tailCallSite struct {
	LookupSite
	local bool
}

// tailCallSites lists bpf_tail_call helpers in every function.
func tailCallSites(insns asm.Instructions) []tailCallSite {
	var sites []tailCallSite
	var funcName, file string
	var line uint32
	funcStart := -1
	it := insns.Iterate()
	for it.Next() {
		pc, ins := int(it.Offset), it.Ins
		if fn := btf.FuncMetadata(ins); fn != nil {
			funcName, funcStart, file, line = fn.Name, pc, "", 0
		}
		if src, ok := ins.Source().(*btf.Line); ok {
			file, line = src.FileName(), src.LineNumber()
		}
		if ins.IsBuiltinCall() && ins.Constant == int64(asm.FnTailCall) {
			site := LookupSite{Op: HookTailCall, FuncName: funcName, File: file, Line: line, SitePC: uint32(pc), InstructionIndex: it.Index}
			sites = append(sites, tailCallSite{site, funcStart != 0})
		}
	}
	return sites
}

func transformLookup(work *ebpf.CollectionSpec, req LookupRequest) (lookupPlan, error) {
	return transformLookupGuarded(work, req, nil)
}

func transformLookupGuarded(work *ebpf.CollectionSpec, req LookupRequest, probe func() error) (lookupPlan, error) {
	prog := work.Programs[req.ProgramName]
	if prog == nil {
		return lookupPlan{}, refuse("program %q not found", req.ProgramName)
	}
	out, plan, err := transformLookupProgramGuarded(prog.Instructions, prog.Type, work.Types, elfLookupMaps(work), req, probe)
	if err != nil {
		return plan, err
	}
	for _, hook := range plan.hooks {
		if err := checkNoCollision(work, hook.Name); err != nil {
			return plan, err
		}
	}
	prog.Instructions = out
	return plan, nil
}

// lookupGroup is one generated hook and its selected sites, all of one op.
type lookupGroup struct {
	name     string
	missName string // a typed lookup group's NAME_miss hook, with Lookups observing misses
	op       HookKind
	sites    []discoveredLookup
	generic  bool
	// A HookCall group's row and the pointee of its hook's arg (see
	// selectCalls); typed says the hook takes const T *arg, and argReason
	// why a row callee's hook takes no arg.
	call      *CallRow
	argType   btf.Type
	argName   string
	argSize   uint32
	typed     bool
	argReason string
	retType   string // the kernel struct or union behind a pointer result (retTypeOf); "" untyped
}

// readOnlyArg reports whether a site of group may pass a pointer into a
// read-only map's value (see discoveredLookup).
func (group lookupGroup) readOnlyArg() bool {
	return slices.ContainsFunc(group.sites, func(site discoveredLookup) bool { return site.readOnlyArg })
}

// copies reports whether group's typed lookup hook takes a stack copy of the
// value. Miss-only lookups emit no value copy, and hooks whose key may point
// into a read-only map are untrusted or static and copy nothing.
func (group lookupGroup) copies(req LookupRequest) bool {
	return req.Lookups.hit() && copiesValue(group.sites[0].mapInfo, req) && !group.readOnlyArg()
}

// KernelObjName is the name the kernel keeps for an object named name: an ELF
// map's symbol cut to BPF_OBJ_NAME_LEN-1 bytes.
func KernelObjName(name string) string {
	if len(name) > 15 {
		return name[:15]
	}
	return name
}

// selectLookups groups the selected map calls by hook: one group per map and
// op, and one generic group per op. Auto hook names avoid reserved, the entry
// and tail-call hook names; with Dispatch every group is named HookName.
func selectLookups(sites []discoveredLookup, req LookupRequest, reserved []string) ([]lookupGroup, []LookupSite, error) {
	if req.Auto {
		return selectAutoLookups(sites, req, reserved)
	}
	return selectSiteLookups(sites, req)
}

// suffixedHookName is name+suffix, made unused like autoHookName's names.
func suffixedHookName(name, suffix string, used map[string]bool) string {
	name += suffix
	for used[name] {
		name += "_"
	}
	used[name] = true
	return name
}

// autoHookName derives PREFIX_MAP, falling back to PREFIX_<index> when the
// map name does not make a valid, unused identifier.
func autoHookName(prefix, mapName string, index int, used map[string]bool) string {
	var b strings.Builder
	for _, r := range mapName {
		if r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	name := prefix + "_" + b.String()
	if b.Len() == 0 || !validIdent(name) || used[name] {
		name = fmt.Sprintf("%s_%d", prefix, index)
	}
	for used[name] {
		name += "_"
	}
	used[name] = true
	return name
}

func transformLookupProgramGuarded(insns asm.Instructions, typ ebpf.ProgramType, types *btf.Spec, resolve lookupMapResolver, req LookupRequest, probe func() error) (asm.Instructions, lookupPlan, error) {
	t := lookupTransform{insns: insns, typ: typ, types: types, resolve: resolve, req: req, probe: probe}
	if err := t.run(); err != nil {
		return nil, t.plan, err
	}
	return t.spliced, t.plan, nil
}

// isPassSite reports a site whose context is passed down (see ctxflow.Pass),
// and isCallbackSite one in a callback.
func isPassSite(site discoveredLookup) bool     { return site.pass != nil }
func isCallbackSite(site discoveredLookup) bool { return site.callback != nil }

// newSiteKinds is the order Auto drops sites in when a limit breaks, newest
// kind first, so that a program keeps every site an earlier release kept.
var newSiteKinds = []func(discoveredLookup) bool{isPassSite, isCallbackSite}

// dropSites removes the sites drop selects from groups, keeping each group's
// other sites, and lists them as skipped with reason.
func dropSites(groups []lookupGroup, skipped []LookupSite, reason string, drop func(discoveredLookup) bool) ([]lookupGroup, []LookupSite) {
	var kept []lookupGroup
	for _, group := range groups {
		sites := slices.DeleteFunc(slices.Clone(group.sites), func(site discoveredLookup) bool {
			if drop(site) {
				s := site.LookupSite
				s.Reason = reason
				skipped = append(skipped, s)
				return true
			}
			return false
		})
		if len(sites) != 0 {
			group.sites = sites
			kept = append(kept, group)
		}
	}
	return kept, skipped
}

// skipGroup appends group's sites to skipped with reason.
func skipGroup(skipped []LookupSite, group lookupGroup, reason string) []LookupSite {
	for _, site := range group.sites {
		s := site.LookupSite
		s.Reason = reason
		skipped = append(skipped, s)
	}
	return skipped
}

// lookupEmitter generates the hooks for a set of lookup groups, plus the
// entry and tail-call hooks req asks for, and splices their calls into insns.
type lookupEmitter struct {
	insns               asm.Instructions
	req                 LookupRequest
	progType            ebpf.ProgramType
	ctxType             btf.Type
	tails               []tailCallSite
	entryName, tailName string
}

func (e lookupEmitter) splice(groups []lookupGroup) (asm.Instructions, []LookupHook, error) {
	req := e.req
	gen := spliceHookSet{emit: e, calls: map[uint32]siteCall{},
		shared: LookupHook{Untrusted: !req.StaticUntrusted, Static: req.StaticUntrusted, Dispatch: req.Dispatch, SiteArg: true}}
	if req.Dispatch {
		gen.hooks = gen.untrustedABI(req.HookName)
	}
	for _, group := range groups {
		if err := gen.addGroup(group); err != nil {
			return nil, nil, err
		}
	}
	// With Dispatch the entry and tail-call hooks are the shared hook; otherwise
	// each gets its own scalar hook.
	gen.addEntryHook()
	gen.addTailCallHook()
	entryFunc := btf.FuncMetadata(&e.insns[0]).Name
	entry := entryCall{name: e.entryName, on: req.Entry, dispatch: req.Dispatch, frameFloor: req.Stack.floor(entryFunc)}
	out, err := spliceLookupCalls(e.insns, gen.calls, req.Stack, gen.hooks, entry)
	return out, gen.plan, err
}

// entryCall is the hook called right after the entry ctx spill, if on. A
// dispatch entry call also passes DispatchEntrySite and NULL pointers.
type entryCall struct {
	name       string
	on         bool
	dispatch   bool
	frameFloor int16
}

type ctxSource struct {
	reg           asm.Register
	slot          int16
	helperR1      bool
	callback      *ctxflow.Callback // read once at callbackStart, the callback's entry, not at the site
	callbackStart int
	pass          []ctxflow.Pass // stored once at the function's entry, not at the site
}

func siteCtxSource(site discoveredLookup) ctxSource {
	return ctxSource{reg: site.ctxReg, slot: site.ctxSlot, callback: site.callback, callbackStart: site.callbackStart, pass: site.pass}
}

// callbackCtxSource names a callback's context source: the register holding
// the caller's stack pointer and that pointer's offset in the entry frame.
func callbackCtxSource(c ctxflow.Callback) string {
	return fmt.Sprintf("callback:%s:fp%d", strings.ToLower(c.Param.String()), c.Arg)
}

// passCtxSource names a passed context: each function from the site's own up
// to the entry, as its register and decoded start index, prefixed saved- when
// it saves its own context parameter.
func passCtxSource(chain []ctxflow.Pass) string {
	parts := make([]string, len(chain))
	for i, pass := range chain {
		parts[i] = fmt.Sprintf("%s@%d", strings.ToLower(pass.Reg.String()), pass.Index)
		if pass.Saved {
			parts[i] = "saved-" + parts[i]
		}
	}
	return "pass:" + strings.Join(parts, ",")
}

// siteCall is the hook a helper site calls, whether it passes its SitePC and
// the helper's map pointer (R1 of a lookup, R2 of a tail call), and whether
// the site is a bpf_tail_call rather than a lookup. A localCtx tail call saves
// its own ctx before the helper. dispatch selects the dispatch hook's argument
// layout: a dispatch tail call passes the index by pointer, a NULL value and
// the prog array. A nonzero copySize passes a stack copy of that many value
// bytes. when selects the lookup results that call a hook; on a miss a typed
// lookup calls missHook without a value, a generic one hook with NULL. An
// update, delete, push, pop or peek site (op) calls hook on results.
type siteCall struct {
	hook       string
	missHook   string     // a typed lookup's NAME_miss hook
	when       LookupWhen // the lookup results that call a hook
	missFirst  bool       // the guard falls through to the miss (LookupRequest.MissFirst)
	op         HookKind   // the helper: a lookup when empty
	results    CallWhen   // the results of another map call that call hook
	withSite   bool
	withMap    bool
	tailCall   bool
	dispatch   bool
	ctxFrom    ctxSource
	copySize   uint32
	frameFloor int16
	wrapper    string // the helper and its hook call live in this function
	argReg     asm.Register // a HookCall site's argument, kept in the key slot
}

// spliceLookup splices one plain typed hook's calls, the narrow entry point
// the splicing tests drive. Without CheckLookupStack in front of it, it checks
// that the three base slots stay within the 512-byte stack itself.
func spliceLookup(input asm.Instructions, sitePCs []uint32, req LookupRequest) (asm.Instructions, error) {
	if req.Stack.LowestOffset < -512 || req.Stack.LowestOffset > 0 {
		return nil, refuse("StackAudit.LowestOffset must be in [-512, 0]")
	}
	if lookupSlots(req.Stack.LowestOffset).result < -512 {
		return nil, refuse("three lookup spill slots exceed the 512-byte stack")
	}
	calls := make(map[uint32]siteCall, len(sitePCs))
	for _, pc := range sitePCs {
		calls[pc] = siteCall{hook: req.HookName, frameFloor: req.Stack.LowestOffset}
	}
	return spliceLookupCalls(input, calls, req.Stack, nil, entryCall{frameFloor: req.Stack.LowestOffset})
}

// spliceLookupCalls instruments each helper in calls and places hook right
// after the entry function. An entry hook is called with ctx right after the
// entry ctx spill. The caller has checked that every slot the calls use lies
// within the stack (CheckLookupStack and groupStackReach, or spliceLookup).
func spliceLookupCalls(input asm.Instructions, calls map[uint32]siteCall, stack StackAudit, hook asm.Instructions, entryHook entryCall) (asm.Instructions, error) {
	s := spliceRewrite{input: input, calls: calls, stack: stack, hook: hook}
	s.planSiteCode(entryHook)
	if err := s.planCtxPasses(); err != nil {
		return nil, err
	}
	s.layout()
	return s.emit()
}

// lookupRegion calls a lookup site's hook after the helper, reading what it
// keeps across the helper through ctxOf, keyOf and mapOf. save and restore keep
// R0 across the hook.
func lookupRegion(pc uint32, call siteCall, ctxOf, keyOf, mapOf func(asm.Register) asm.Instruction, copyAt func() int, save, restore asm.Instruction) asm.Instructions {
	// hit calls the hook with the value in R0; on a miss a generic hook
	// gets R0 too, which is then NULL, and a typed one its miss hook.
	hit := func(copySize uint32) asm.Instructions {
		var args asm.Instructions
		if copySize > 0 {
			args = copyValue(asm.R0, int16(copyAt()), copySize)
		}
		args = append(args, ctxOf(asm.R1))
		if call.withSite {
			args = append(args, asm.Mov.Imm32(asm.R2, int32(pc)), keyOf(asm.R3), asm.Mov.Reg(asm.R4, asm.R0))
			if call.withMap {
				args = append(args, mapOf(asm.R5))
			}
		} else {
			args = append(args, keyOf(asm.R2), asm.Mov.Reg(asm.R3, asm.R0))
		}
		if copySize > 0 {
			value := args[len(args)-1].Dst // the register given R0
			args = append(args, asm.Mov.Reg(value, asm.RFP), asm.Add.Imm(value, int32(copyAt())))
		}
		return append(args, asm.Call.Label(call.hook))
	}
	miss := func() asm.Instructions {
		if call.withMap {
			return hit(0)
		}
		args := asm.Instructions{ctxOf(asm.R1)}
		if call.withSite {
			args = append(args, asm.Mov.Imm32(asm.R2, int32(pc)), keyOf(asm.R3))
		} else {
			args = append(args, keyOf(asm.R2))
		}
		return append(args, asm.Call.Label(call.missHook))
	}
	// Each path tests R0 first, so a hook gets a value the verifier knows
	// to be either a map value or zero. Both paths end by restoring R0.
	out := asm.Instructions{save}
	switch {
	case call.when.hit() && call.when.miss():
		onHit, onMiss := hit(call.copySize), miss()
		if call.missFirst {
			found := asm.JNE.Imm(asm.R0, 0, "")
			found.Offset = int16(len(onMiss) + 1)
			done := asm.Ja.Label("")
			done.Offset = int16(len(onHit))
			out = append(append(append(append(out, found), onMiss...), done), onHit...)
			break
		}
		null := asm.JEq.Imm(asm.R0, 0, "")
		null.Offset = int16(len(onHit) + 1)
		done := asm.Ja.Label("")
		done.Offset = int16(len(onMiss))
		out = append(append(append(append(out, null), onHit...), done), onMiss...)
	case call.when.miss():
		onMiss := miss()
		found := asm.JNE.Imm(asm.R0, 0, "")
		found.Offset = int16(len(onMiss))
		out = append(append(out, found), onMiss...)
	default:
		onHit := hit(call.copySize)
		if call.missFirst {
			found := asm.JNE.Imm(asm.R0, 0, "")
			found.Offset = 1
			skip := asm.Ja.Label("")
			skip.Offset = int16(len(onHit))
			out = append(append(append(out, found), skip), onHit...)
			break
		}
		null := asm.JEq.Imm(asm.R0, 0, "")
		null.Offset = int16(len(onHit))
		out = append(append(out, null), onHit...)
	}
	return append(out, restore)
}

// lookupWrapper is the function a site without room for its slots calls in
// place of the lookup helper: void *NAME(map, key, cpu, ctx). It keeps ctx, the
// key, the map and the result in its own R6-R9, which the kernel saves and
// restores for the caller, runs the helper and the lookup region, and returns
// the helper's R0. It touches no stack, so with its zero frame the chain stays
// within the kernel's limit under the 6.9+ JIT rule. Ctx comes in R4: a lookup
// reads only R1 and R2, a per-CPU lookup R3 too, and all are unreadable after.
// A site that copies its value needs stack for the copy, so it is refused.
func lookupWrapper(site discoveredLookup, helper asm.Instruction, call siteCall, ctx btf.Type) (asm.Instructions, error) {
	if call.copySize > 0 {
		return nil, refuse("lookup at %d: a wrapper has no stack for a %d-byte value copy", site.SitePC, call.copySize)
	}
	regOf := func(reg asm.Register) func(asm.Register) asm.Instruction {
		return func(dst asm.Register) asm.Instruction { return asm.Mov.Reg(dst, reg) }
	}
	void := &btf.Pointer{Target: &btf.Void{}}
	fn := &btf.Func{Name: site.Wrapper, Linkage: btf.StaticFunc, Type: &btf.FuncProto{Return: void, Params: []btf.FuncParam{
		{Name: "map", Type: void}, {Name: "key", Type: void}, {Name: "cpu", Type: &btf.Int{Name: "u64", Size: 8}}, {Name: "ctx", Type: ctx}}}}
	head := btf.WithFuncMetadata(asm.Mov.Reg(asm.R6, asm.R4).WithSymbol(site.Wrapper).
		WithSource(asm.Comment("generated wrapper of lookup "+site.Wrapper)), fn)
	out := asm.Instructions{head, asm.Mov.Reg(asm.R7, asm.R2)}
	if call.withMap {
		out = append(out, asm.Mov.Reg(asm.R9, asm.R1))
	}
	out = append(out, asm.BuiltinFunc(helper.Constant).Call())
	region := lookupRegion(site.SitePC, call, regOf(asm.R6), regOf(asm.R7), regOf(asm.R9), nil, asm.Mov.Reg(asm.R8, asm.R0), asm.Mov.Reg(asm.R0, asm.R8))
	return append(append(out, region...), asm.Return()), nil
}

// InfoOpUpdate, InfoOpDelete, InfoOpPush, InfoOpPop and InfoOpPeek are the
// ops in bits 32-35 of a generic or Dispatch hook's info argument. A lookup,
// the entry and a failed tail call leave bits 32-63 zero, so their info is
// the site alone.
const (
	InfoOpUpdate = 1
	InfoOpDelete = 2
	InfoOpPush   = 3
	InfoOpPop    = 4
	InfoOpPeek   = 5
)

var infoOps = map[HookKind]int32{HookUpdate: InfoOpUpdate, HookDelete: InfoOpDelete,
	HookPush: InfoOpPush, HookPop: InfoOpPop, HookPeek: InfoOpPeek}

// mapCallAfter calls a map call site's hook after the helper, on every
// result or (CallError) when R0 is negative, then restores R0. A typed hook
// gets status = (u32)ret | flags << 32 after its key and value (a push, pop
// or peek: its value alone). A generic or dispatch hook gets info = site |
// op << 32 | (flags & 0xff) << 36 | (u16)ret << 48, the key or NULL, the
// value or NULL, and the map.
func mapCallAfter(pc uint32, call siteCall, slots lookupLayout) asm.Instructions {
	update, keyless := call.op == HookUpdate, call.op.keyless()
	flags := update || call.op == HookPush
	ctx, key, spillR0 := int16(slots.ctx), int16(slots.key), int16(slots.result)
	value := int16(slots.updateValue(call.withMap))
	// word builds status or info. An update or push loads its flags into it
	// before R0 takes their slot.
	word := asm.R4
	switch {
	case call.withMap:
		word = asm.R2
	case update:
		word = asm.R5
	}
	var out asm.Instructions
	if flags {
		out = append(out, asm.LoadMem(word, asm.RFP, spillR0, asm.DWord))
	}
	out = append(out, asm.StoreMem(asm.RFP, spillR0, asm.R0, asm.DWord))
	var args asm.Instructions
	if call.withMap {
		if flags {
			args = append(args, asm.And.Imm(word, 0xff), asm.LSh.Imm(word, 36))
		} else {
			args = append(args, asm.Mov.Imm(word, 0))
		}
		args = append(args,
			asm.Mov.Reg(asm.R3, asm.R0), asm.LSh.Imm(asm.R3, 48), asm.Or.Reg(word, asm.R3),
			asm.Mov.Imm(asm.R3, infoOps[call.op]), asm.LSh.Imm(asm.R3, 32), asm.Or.Reg(word, asm.R3),
			asm.Mov.Imm32(asm.R3, int32(pc)), asm.Or.Reg(word, asm.R3),
			asm.LoadMem(asm.R1, asm.RFP, ctx, asm.DWord))
		switch {
		case keyless:
			args = append(args, asm.Mov.Imm(asm.R3, 0), asm.LoadMem(asm.R4, asm.RFP, key, asm.DWord))
		case update:
			args = append(args, asm.LoadMem(asm.R3, asm.RFP, key, asm.DWord), asm.LoadMem(asm.R4, asm.RFP, value, asm.DWord))
		default:
			args = append(args, asm.LoadMem(asm.R3, asm.RFP, key, asm.DWord), asm.Mov.Imm(asm.R4, 0))
		}
		args = append(args, asm.LoadMem(asm.R5, asm.RFP, int16(slots.mapSlot), asm.DWord))
	} else {
		if flags {
			args = append(args, asm.LSh.Imm(word, 32), asm.Mov.Reg32(asm.R2, asm.R0), asm.Or.Reg(word, asm.R2))
		} else {
			args = append(args, asm.Mov.Reg32(word, asm.R0))
		}
		args = append(args,
			asm.LoadMem(asm.R1, asm.RFP, ctx, asm.DWord),
			asm.Mov.Imm32(asm.R2, int32(pc)),
			asm.LoadMem(asm.R3, asm.RFP, key, asm.DWord))
		if update {
			args = append(args, asm.LoadMem(asm.R4, asm.RFP, value, asm.DWord))
		}
	}
	args = append(args, asm.Call.Label(call.hook))
	if call.results == CallError {
		// The sign of W0, not R0: on 6.1 the kernel replaces the helper
		// with the map's own int-returning op, so an error leaves the upper
		// half of R0 zero.
		ok := asm.JSGE.Imm32(asm.R0, 0, "")
		ok.Offset = int16(len(args))
		out = append(out, ok)
	}
	out = append(out, args...)
	return append(out, asm.LoadMem(asm.R0, asm.RFP, spillR0, asm.DWord))
}

// copyValue copies size bytes from src to the stack at off with R1 as scratch,
// widest loads first, so every stack access stays aligned.
func copyValue(src asm.Register, off int16, size uint32) asm.Instructions {
	var out asm.Instructions
	done := int16(0)
	for _, width := range []struct {
		n    uint32
		size asm.Size
	}{{8, asm.DWord}, {4, asm.Word}, {2, asm.Half}, {1, asm.Byte}} {
		for size-uint32(done) >= width.n {
			out = append(out, asm.LoadMem(asm.R1, src, done, width.size), asm.StoreMem(asm.RFP, off+done, asm.R1, width.size))
			done += int16(width.n)
		}
	}
	return out
}

// HookTag is the func-level BTF decl tag on every hook the transform
// generates, so an observer can tell a generated hook from an ordinary
// function with the same parameter names (see internal/hookabi). The
// library-only Transform hook is not tagged.
const HookTag = hookabi.HookTag

// setHookSizeTags attaches func-level BTF decl tags carrying the key and
// value sizes (bytes) to a generated hook whose key or value is an untyped
// const void * (an untrusted or generic hook), so an observer can read them
// by size although the BTF no longer carries their types. A zero size is
// left out. The kernel stores these decl tags without interpreting them.
func setHookSizeTags(hook asm.Instructions, keySize, valueSize uint32) {
	fn := btf.FuncMetadata(&hook[0])
	if fn == nil {
		return
	}
	if keySize > 0 {
		fn.Tags = append(fn.Tags, hookabi.SizeTag("key", keySize))
	}
	if valueSize > 0 {
		fn.Tags = append(fn.Tags, hookabi.SizeTag("value", valueSize))
	}
}

// taggedSize is the size an untyped hook may declare for a key or value of
// type typ, or 0 unless every byte of it is plain data (hookabi.Plain): a
// pointer or bpf_* field is never sized, so its bytes cannot reach a
// recording. A side the map declares only by size (typ nil) is sized: the
// kernel parses special fields only from value BTF, so those bytes hold
// none, and a typed or static hook records them as struct { u8 bytes[]; }.
func taggedSize(typ btf.Type, size uint32) uint32 {
	if typ != nil && !hookabi.Plain(typ) {
		return 0
	}
	return size
}

// genericHook is int NAME(struct xdp_md *ctx, u64 info, const void *key,
// const void *value, const void *map), the pointers tagged arg:untrusted like
// lookupHook's. The low 32 bits of info are the site; any other map call
// adds its op, flags and result (see mapCallAfter and InfoOpUpdate). A push,
// pop or peek passes a NULL key and its value. map is the
// helper's R1 at run time: the map itself, or for an inner lookup the inner
// map an outer lookup returned. For an outer map-in-map lookup, value is that
// inner map rather than value memory.
func genericHook(name string, typ ebpf.ProgramType, ctx btf.Type) asm.Instructions {
	void := func() btf.Type { return &btf.Pointer{Target: &btf.Const{Type: &btf.Void{}}} }
	params := []btf.FuncParam{{Name: "ctx", Type: ctx}, {Name: "info", Type: &btf.Int{Name: "u64", Size: 8}},
		{Name: "key", Type: void()}, {Name: "value", Type: void()}, {Name: "map", Type: void()}}
	untrusted := []string{"arg:untrusted"}
	fn := &btf.Func{Name: name, Linkage: btf.GlobalFunc, Type: &btf.FuncProto{
		Return: &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}, Params: params,
	}, Tags: []string{HookTag}, ParamTags: [][]string{nil, nil, untrusted, untrusted, untrusted}}
	head := btf.WithFuncMetadata(ctxRead(typ, ctx).WithSymbol(name).
		WithSource(asm.Comment("generated generic lookup observation hook "+name)), fn)
	return append(asm.Instructions{head}, untrustedReads(asm.R3, asm.R4, asm.R5)...)
}

// staticHook gives a generated hook static linkage and replaces its body with
// return 0. The reads that keep a global hook's arguments live are not
// needed, and through a pointer into a write-only map or to a map itself the
// verifier would reject them.
func staticHook(hook asm.Instructions) asm.Instructions {
	fn := *btf.FuncMetadata(&hook[0])
	fn.Linkage, fn.ParamTags = btf.StaticFunc, nil
	head := btf.WithFuncMetadata(asm.Mov.Imm(asm.R0, 0).WithSymbol(hook[0].Symbol()).WithSource(hook[0].Source()), &fn)
	return asm.Instructions{head, asm.Return()}
}

// untrustedReads reads one byte through each arg:untrusted pointer, then
// returns zero. Such a pointer is not nullable, so comparing it with zero is
// a pointer comparison that loaders without CAP_PERFMON may not make. The
// reads need no null check: the verifier turns them into fault-handled
// loads, which read zero from a NULL pointer.
func untrustedReads(regs ...asm.Register) asm.Instructions {
	var out asm.Instructions
	for _, reg := range regs {
		out = append(out, asm.LoadMem(asm.R0, reg, 0, asm.Byte))
	}
	return append(out, asm.Mov.Imm(asm.R0, 0), asm.Return())
}

// scalarHook is int NAME(struct xdp_md *ctx, u32 scalars...): it reads ctx
// like lookupHook and returns zero.
func scalarHook(name string, typ ebpf.ProgramType, ctx btf.Type, scalars ...string) asm.Instructions {
	params := []btf.FuncParam{{Name: "ctx", Type: ctx}}
	for _, scalar := range scalars {
		params = append(params, btf.FuncParam{Name: scalar, Type: &btf.Int{Name: "u32", Size: 4}})
	}
	fn := &btf.Func{Name: name, Linkage: btf.GlobalFunc, Type: &btf.FuncProto{
		Return: &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}, Params: params,
	}, Tags: []string{HookTag}}
	head := btf.WithFuncMetadata(ctxRead(typ, ctx).WithSymbol(name).
		WithSource(asm.Comment("generated observation hook "+name)), fn)
	return asm.Instructions{head, asm.Mov.Imm(asm.R0, 0), asm.Return()}
}

// valueHook is a push, pop or peek hook, int NAME(ctx, u32 site, const VALUE
// *value, u64 status): lookupHook's miss hook with the pointer named value.
func valueHook(name string, typ ebpf.ProgramType, ctx, value btf.Type, untrusted bool) asm.Instructions {
	return pointerHook(name, typ, ctx, []btf.FuncParam{{Name: "value", Type: value}}, true, untrusted, "status")
}

// lookupHook generates a hook taking const KEY * and const VALUE *. With
// untrusted, both are const void * tagged arg:untrusted instead: the verifier
// checks an ordinary global-function memory argument for writes, even through
// const, which a value of a BPF_F_RDONLY_PROG map fails; an untrusted one is
// not checked at the call and is read with fault-handled loads. A nil value
// makes a miss hook, which takes only the key. scalars are u64 parameters
// after the pointers, such as an update hook's status.
func lookupHook(name string, typ ebpf.ProgramType, ctx, key, value btf.Type, withSite, untrusted bool, scalars ...string) asm.Instructions {
	ptrs := []btf.FuncParam{{Name: "key", Type: key}}
	if value != nil {
		ptrs = append(ptrs, btf.FuncParam{Name: "value", Type: value})
	}
	return pointerHook(name, typ, ctx, ptrs, withSite, untrusted, scalars...)
}

// pointerHook generates lookupHook's hooks with one const pointer parameter
// per ptrs entry, each a pointer to that entry's type.
func pointerHook(name string, typ ebpf.ProgramType, ctx btf.Type, ptrs []btf.FuncParam, withSite, untrusted bool, scalars ...string) asm.Instructions {
	params := []btf.FuncParam{{Name: "ctx", Type: ctx}}
	regs := []asm.Register{asm.R2, asm.R3}
	if withSite {
		params = append(params, btf.FuncParam{Name: "site", Type: &btf.Int{Name: "u32", Size: 4}})
		regs = []asm.Register{asm.R3, asm.R4}
	}
	regs = regs[:len(ptrs)]
	pointers := len(params)
	for _, ptr := range ptrs {
		t := ptr.Type
		if untrusted {
			t = &btf.Void{}
		}
		params = append(params, btf.FuncParam{Name: ptr.Name, Type: &btf.Pointer{Target: &btf.Const{Type: t}}})
	}
	for _, scalar := range scalars {
		params = append(params, btf.FuncParam{Name: scalar, Type: &btf.Int{Name: "u64", Size: 8}})
	}
	fn := &btf.Func{Name: name, Linkage: btf.GlobalFunc, Type: &btf.FuncProto{
		Return: &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}, Params: params,
	}, Tags: []string{HookTag}}
	if untrusted {
		fn.ParamTags = make([][]string, len(params))
		for i := pointers; i < pointers+len(regs); i++ {
			fn.ParamTags[i] = []string{"arg:untrusted"}
		}
	}
	// Global functions are verified independently with nullable memory args.
	// Actual reads keep every argument live, even after dead-register pruning.
	head := btf.WithFuncMetadata(ctxRead(typ, ctx).WithSymbol(name).
		WithSource(asm.Comment("generated lookup observation hook "+name)), fn)
	if untrusted {
		return append(asm.Instructions{head}, untrustedReads(regs...)...)
	}
	out := asm.Instructions{head}
	for _, reg := range regs {
		null := asm.JEq.Imm(reg, 0, "")
		null.Offset = 1
		out = append(out, null, asm.LoadMem(asm.R0, reg, 0, asm.Byte))
	}
	return append(out, asm.Mov.Imm(asm.R0, 0), asm.Return())
}
