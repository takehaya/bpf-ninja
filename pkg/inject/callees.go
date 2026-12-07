package inject

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// Callee is one helper or kernel function a program calls, outside the map
// helpers and bpf_tail_call, which have their own kinds. Typed means a rule
// naming it gets a typed hook in this program (const T *arg, as the
// transform groups its sites); a rule's Calls may name every callee without
// a Reason, which says why the callee gets no hook. Module is the fd_array
// offset of a module kernel function, zero for vmlinux. Sites are its call
// sites' raw PCs.
type Callee struct {
	Name   string
	Kind   string // "helper" or "kfunc"
	Module int16
	Ret    CalleeRet // "" when unknown
	// RetType is the kernel struct or union behind a pointer result
	// (retTypeOf), "" when untyped or unknown.
	RetType string
	Typed   bool
	Sites   []uint32
	Reason  string
}

// FuncRange is a BTF function and its raw instruction slots [Start, End).
type FuncRange struct {
	Name       string
	Start, End uint32
}

// CallDiscovery lists every helper and kernel-function call of one program
// beside its map calls: Sites are the HookCall sites in PC order, a site of a
// callee with a row carrying the transform's Reason and CtxSource, any other
// site its callee's Reason (a helper without a row that may be hooked counts
// as a callee with a row); TailCalls are the bpf_tail_call sites. Labels names
// every site of the full discovery, map calls included, by PC (see SiteLabels),
// and Fingerprint identifies the listing (see ListingFingerprint).
type CallDiscovery struct {
	Sites       []LookupSite
	TailCalls   []LookupSite
	Callees     []Callee
	Funcs       []FuncRange
	Labels      map[uint32]string
	Fingerprint string
}

// DiscoverCallSitesRaw lists the helper, kernel-function and tail-call sites of
// p and labels them together with mapCalls, the program's DiscoverMapCallsRaw.
// p.Kernel and p.Modules name kernel-function calls; without them such a call
// is listed unnamed. It performs no syscalls and changes nothing the
// transform does.
func DiscoverCallSitesRaw(p RawProgram, mapCalls []LookupSite) (CallDiscovery, error) {
	insns, types, resolve, err := prepareRawLookup(p)
	if err != nil {
		return CallDiscovery{}, err
	}
	// The sites of callees with a row, with the reasons a rule naming them would see.
	known, err := discoverSites(insns, p.Type, resolve, LookupRequest{Calls: callsWithRows(insns, p), Kernel: p.Kernel, Modules: p.Modules})
	if err != nil {
		return CallDiscovery{}, err
	}
	l := callListing{program: p, rows: map[uint32]LookupSite{}, typed: map[string]bool{}, callees: map[string]int{}}
	var callSites []discoveredLookup
	for _, site := range known {
		if site.Op == HookCall {
			l.rows[site.SitePC] = site.LookupSite
			callSites = append(callSites, site)
		}
	}
	// A callee is typed as the transform's grouping makes its hook.
	groups, _ := selectCalls(callSites, LookupRequest{Kernel: p.Kernel, Modules: p.Modules}, types)
	for _, group := range groups {
		l.typed[group.call.Name] = group.typed
	}
	it := insns.Iterate()
	for it.Next() {
		l.add(uint32(it.Offset), it.Index, it.Ins)
	}
	d := l.d
	if n := len(d.Funcs); n != 0 {
		d.Funcs[n-1].End = uint32(insns.Size() / asm.InstructionSize)
	}
	all := slices.Concat(mapCalls, d.Sites, d.TailCalls)
	d.Labels = SiteLabels(d.Funcs, all)
	d.Fingerprint, err = ListingFingerprint(p, d.Funcs, d.Labels, all)
	return d, err
}

// callsWithRows names every callee of insns a rule may hook: the supported
// and the hookable helpers, and each kernel function p calls that has a row.
func callsWithRows(insns asm.Instructions, p RawProgram) []string {
	calls := slices.Concat(SupportedCalls(), hookableHelpers())
	for i := range insns {
		ins := &insns[i]
		if !ins.IsKfuncCall() {
			continue
		}
		if _, name, _ := callee(ins, p.Kernel, p.Modules); !slices.Contains(calls, name) {
			if row, _ := kfuncRow(name, kfuncProto(ins, p.Kernel, p.Modules)); row != nil {
				calls = append(calls, name)
			}
		}
	}
	return calls
}

// callListing is the walk of DiscoverCallSitesRaw over a program's
// instructions: what the transform's discovery said about the call sites,
// the function and source line the walk is in, and the listing so far.
type callListing struct {
	program RawProgram
	rows    map[uint32]LookupSite // the transform's site by PC, for a callee with a row
	typed   map[string]bool       // by callee name

	funcName, file string
	line           uint32

	d       CallDiscovery
	callees map[string]int // kind and name to the index in d.Callees
}

// add lists the instruction at pc. A function start ends the function
// before it; a tail call goes to TailCalls; a map call is not listed; any
// other helper or kernel-function call goes to Sites and to its callee.
func (l *callListing) add(pc uint32, index int, ins *asm.Instruction) {
	d := &l.d
	if fn := btf.FuncMetadata(ins); fn != nil {
		l.funcName, l.file, l.line = fn.Name, "", 0
		if n := len(d.Funcs); n != 0 {
			d.Funcs[n-1].End = pc
		}
		d.Funcs = append(d.Funcs, FuncRange{Name: fn.Name, Start: pc})
	}
	if src, ok := ins.Source().(*btf.Line); ok {
		l.file, l.line = src.FileName(), src.LineNumber()
	}
	if !ins.IsBuiltinCall() && !ins.IsKfuncCall() {
		return
	}
	site := LookupSite{Op: HookCall, FuncName: l.funcName, File: l.file, Line: l.line, SitePC: pc, InstructionIndex: index}
	if ins.IsBuiltinCall() {
		if _, ok := mapCallOps[asm.BuiltinFunc(ins.Constant)]; ok {
			return
		}
		if asm.BuiltinFunc(ins.Constant) == asm.FnTailCall {
			site.Op = HookTailCall
			d.TailCalls = append(d.TailCalls, site)
			return
		}
	}
	l.addCall(site, ins)
}

// addCall lists a call site and its callee. The site of a callee with a row
// is the transform's; any other carries its callee's Reason.
func (l *callListing) addCall(site LookupSite, ins *asm.Instruction) {
	d, pc := &l.d, site.SitePC
	c := calleeOf(ins, l.program.Kernel, l.program.Modules)
	if row, ok := l.rows[pc]; ok {
		site = row
	} else {
		site.Reason = c.Reason
	}
	site.Call = c.Name
	i, ok := l.callees[c.Kind+"\x00"+c.Name]
	if !ok {
		i = len(d.Callees)
		l.callees[c.Kind+"\x00"+c.Name] = i
		c.Typed = l.typed[c.Name]
		d.Callees = append(d.Callees, c)
	}
	d.Callees[i].Sites = append(d.Callees[i].Sites, pc)
	d.Sites = append(d.Sites, site)
}

// calleeOf describes the callee of a helper or kernel-function call, without sites.
func calleeOf(ins *asm.Instruction, kernel *btf.Spec, modules map[int16]*btf.Spec) Callee {
	row, name, named := callee(ins, kernel, modules)
	c := Callee{Kind: "kfunc", Name: name, Module: kfuncModule(ins)}
	if ins.IsBuiltinCall() {
		c.Kind = "helper"
		h, ok := helperByID(ins.Constant)
		if !ok {
			c.Name = fmt.Sprintf("helper_%d", ins.Constant)
			c.Reason = fmt.Sprintf("helper id %d is past the helper table", ins.Constant)
			return c
		}
		c.Name, c.Ret, c.RetType = h.Name, h.Ret, h.RetType
		_, c.Reason = helperCall(asm.BuiltinFunc(ins.Constant))
		return c
	} else if named {
		c.Ret = kfuncRet(ins, kernel, modules)
		c.RetType = retTypeOf(0, kfuncProto(ins, kernel, modules))
	}
	switch {
	case !named:
		c.Reason = unnamedKfuncReason
	case row == nil:
		_, c.Reason = kfuncRow(c.Name, kfuncProto(ins, kernel, modules))
	}
	return c
}

// kfuncRet is the result kind of a kernel-function call's BTF prototype
// (kfuncProto), modifiers and typedefs skipped: an integer or enum is a
// scalar, any pointer a pointer, none void; "" when the prototype cannot be
// read.
func kfuncRet(ins *asm.Instruction, kernel *btf.Spec, modules map[int16]*btf.Spec) CalleeRet {
	proto := kfuncProto(ins, kernel, modules)
	if proto == nil {
		return ""
	}
	switch btf.UnderlyingType(proto.Return).(type) {
	case *btf.Void, nil:
		return RetVoid
	case *btf.Pointer:
		return RetPointer
	case *btf.Int, *btf.Enum:
		return RetScalar
	}
	return ""
}

// UnnamedKfunc stands in PremiseCalls for kernel-function calls that could not be named.
const UnnamedKfunc = "a kernel function that could not be named"

// PremiseCalls returns the names of the helpers that helperPremise marks,
// of the kernel functions on the deny list (denyReason), and of the kernel
// functions whose prototype takes a callback (protoTakesCallback), that
// insns call anywhere, in call order without
// repeats. The equivalence theorem assumes the original program calls none of
// them. The transform adds no helper or kernel-function call, so a rewritten
// program gives the same names as its original. A kernel-function call that
// kernel and modules cannot name may be a denied one: it is reported once as
// UnnamedKfunc.
func PremiseCalls(insns asm.Instructions, kernel *btf.Spec, modules map[int16]*btf.Spec) []string {
	var names []string
	for i := range insns {
		ins := &insns[i]
		if !ins.IsBuiltinCall() && !ins.IsKfuncCall() {
			continue
		}
		name, marked := "", false
		if h, ok := helperByID(ins.Constant); ins.IsBuiltinCall() && ok {
			name = h.Name
			marked = helperPremise(name) != ""
		} else if ins.IsKfuncCall() {
			var named bool
			if _, name, named = callee(ins, kernel, modules); !named {
				name, marked = UnnamedKfunc, true
			} else if proto := kfuncProto(ins, kernel, modules); proto != nil && protoTakesCallback(proto) || denyReason(name) != "" {
				marked = true
			}
		}
		if marked && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names
}

// denyReason says why a callee is never hooked by name, or "": a helper
// that helperPremise marks, or one of the kernel functions below.
func denyReason(name string) string {
	has := func(prefix string) bool { return strings.HasPrefix(name, prefix) }
	switch {
	case helperPremise(name) != "":
		return helperPremise(name)
	case has("bpf_res_spin_lock") || has("bpf_res_spin_unlock") ||
		name == "bpf_preempt_disable" || name == "bpf_preempt_enable" || name == "bpf_rcu_read_lock" || name == "bpf_rcu_read_unlock" ||
		name == "bpf_local_irq_save" || name == "bpf_local_irq_restore":
		return premiseLockReason
	case slices.Contains([]string{"bpf_rbtree_add_impl", "bpf_wq_set_callback", "bpf_wq_set_callback_impl", "bpf_task_work_schedule_signal",
		"bpf_task_work_schedule_signal_impl", "bpf_task_work_schedule_resume", "bpf_task_work_schedule_resume_impl"}, name):
		return callbackReason
	case name == "bpf_throw":
		return "does not return"
	case has("bpf_iter_") && (strings.HasSuffix(name, "_new") || strings.HasSuffix(name, "_next") || strings.HasSuffix(name, "_destroy")):
		return "an iterator: the verifier forks and prunes loop states at its next"
	case has("bpf_list_") || has("bpf_rbtree_") || name == "bpf_refcount_acquire_impl" || has("bpf_stream_") ||
		has("bpf_arena_") && strings.HasSuffix(name, "_pages"):
		return "the verifier lets it run with a lock held"
	case slices.Contains([]string{"bpf_obj_new_impl", "bpf_percpu_obj_new_impl", "bpf_obj_drop_impl", "bpf_percpu_obj_drop_impl"}, name):
		return "the verifier inserts arguments at the call"
	case name == "bpf_cast_to_kern_ctx" || name == "bpf_rdonly_cast":
		return "the verifier rewrites the call to a register move"
	case name == "bpf_session_cookie" || name == "bpf_session_is_return" || name == "__bpf_trap":
		return "the verifier inlines or refuses the call"
	}
	return ""
}

// SiteLabels names every site by PC: NAME@FUNC:LINE, or NAME@FUNC+SLOT
// without line info, where SLOT is the site's slot offset from its function's
// first instruction. NAME is the map of a lookup ((any) when known only at
// run time), MAP/OP for another map call, the callee of a call and tail_call
// for a tail call. A kernel map name holds only letters, digits, _ and ., so
// neither the / nor (any) can be part of one. When several sites share a
// label, every one of them gets #1, #2, ... in PC order, so the label
// without a suffix names them all. Labels are computed over the full
// discovery, so a listing and a later selection agree.
func SiteLabels(funcs []FuncRange, sites []LookupSite) map[uint32]string {
	sites = slices.SortedFunc(slices.Values(sites), func(a, b LookupSite) int { return cmp.Compare(a.SitePC, b.SitePC) })
	labels := make(map[uint32]string, len(sites))
	count := map[string]int{}
	for _, site := range sites {
		name := cmp.Or(site.MapName, "(any)")
		switch {
		case site.Op == HookCall:
			name = site.Call
		case site.Op == HookTailCall:
			name = "tail_call"
		case site.Op != HookLookup:
			name += "/" + string(site.Op)
		}
		label := fmt.Sprintf("%s@%s:%d", name, site.FuncName, site.Line)
		if site.Line == 0 {
			start := uint32(0)
			for _, f := range funcs {
				if f.Start <= site.SitePC && site.SitePC < f.End {
					start = f.Start
				}
			}
			label = fmt.Sprintf("%s@%s+%d", name, site.FuncName, site.SitePC-start)
		}
		count[label]++
		labels[site.SitePC] = label
	}
	seen := map[string]int{}
	for _, site := range sites {
		label := labels[site.SitePC]
		if count[label] > 1 {
			seen[label]++
			labels[site.SitePC] = fmt.Sprintf("%s#%d", label, seen[label])
		}
	}
	return labels
}

// ListingFingerprint identifies the program a listing was made from:
// "sha256:" and the hex SHA-256 over the instructions as the loader passed
// them, with the fd immediate of every map reference by fd (BPF_PSEUDO_MAP_FD
// and BPF_PSEUDO_MAP_VALUE) zeroed and the value offset kept; the name and
// type of each map reference; the label, PC, kind, name, function, file and
// line of every site; and the BTF function names with their slot ranges.
// Each section starts with its name and record count, so no section's bytes
// can stand for another's.
// Loader-side relocations that differ per load (kfunc BTF ids, ksym
// addresses, CO-RE) change it.
func ListingFingerprint(p RawProgram, funcs []FuncRange, labels map[uint32]string, sites []LookupSite) (string, error) {
	insns := slices.Clone(p.Instructions)
	h := sha256.New()
	var refs bytes.Buffer
	for i := range insns {
		ins := &insns[i]
		if ins.OpCode != asm.LoadImmOp(asm.DWord) || (ins.Src != asm.PseudoMapFD && ins.Src != asm.PseudoMapValue) {
			continue
		}
		m := p.Maps[int32(ins.Constant)]
		fmt.Fprintf(&refs, "map %q %d\n", m.Name, m.Type)
		ins.Constant &^= 0xffffffff
	}
	_, _ = fmt.Fprintf(h, "insns %d\n", len(insns))
	if err := insns.Marshal(h, rawByteOrder()); err != nil {
		return "", err
	}
	_, _ = fmt.Fprintf(h, "\nmaps %d\n", bytes.Count(refs.Bytes(), []byte("\n")))
	h.Write(refs.Bytes())
	sites = slices.SortedFunc(slices.Values(sites), func(a, b LookupSite) int { return cmp.Compare(a.SitePC, b.SitePC) })
	_, _ = fmt.Fprintf(h, "sites %d\n", len(sites))
	for _, site := range sites {
		_, _ = fmt.Fprintf(h, "site %q %d %s %q %q %q %d\n", labels[site.SitePC], site.SitePC, site.Op,
			cmp.Or(site.Call, site.MapName), site.FuncName, site.File, site.Line)
	}
	_, _ = fmt.Fprintf(h, "funcs %d\n", len(funcs))
	for _, f := range funcs {
		_, _ = fmt.Fprintf(h, "func %q %d %d\n", f.Name, f.Start, f.End)
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}
