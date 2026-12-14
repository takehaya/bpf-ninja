package inject

import (
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/takehaya/bpf-ninja/internal/ctxflow"
)

// spliceHookSet collects what lookupEmitter.splice generates: the hook
// functions, their plan entries, and the call each site makes.
type spliceHookSet struct {
	emit  lookupEmitter
	hooks asm.Instructions
	plan  []LookupHook
	calls map[uint32]siteCall
	// shared is the plan entry of a hook with the generic signature, before
	// its name, kind and sites.
	shared LookupHook
}

// untrustedABI is a hook with the generic signature: the generic group's, or
// with Dispatch the one hook every site calls.
func (g *spliceHookSet) untrustedABI(name string) asm.Instructions {
	hook := genericHook(name, g.emit.progType, g.emit.ctxType)
	if g.emit.req.StaticUntrusted {
		hook = staticHook(hook)
	}
	return hook
}

// addGroup generates group's hooks and the calls of its sites, by the kind
// of hook the group gets.
func (g *spliceHookSet) addGroup(group lookupGroup) error {
	if group.op == HookCall {
		g.addCallGroup(group)
		return nil
	}
	if group.generic || g.emit.req.Dispatch {
		return g.addGenericGroup(group)
	}
	// A key or value pointer that may point into a read-only map's value
	// fails a typed hook's memory check like a read-only map's own value
	// does.
	readOnlyArg := group.readOnlyArg()
	if group.op != HookLookup {
		g.addMapCallGroup(group, readOnlyArg)
		return nil
	}
	return g.addLookupGroup(group, readOnlyArg)
}

// addCallGroup adds a call group's hook.
func (g *spliceHookSet) addCallGroup(group lookupGroup) {
	req := g.emit.req
	hook, entry := callHook(group, g.emit.progType, g.emit.ctxType, req)
	g.hooks, g.plan = append(g.hooks, hook...), append(g.plan, entry)
	for _, site := range group.sites {
		g.calls[site.SitePC] = siteCall{hook: group.name, op: HookCall, withSite: true, ctxFrom: siteCtxSource(site),
			frameFloor: req.Stack.floor(site.FuncName), argReg: group.call.ArgReg}
	}
}

// spliceGroupWhen returns the results of a map-call group's helper that call
// its hook, and how the plan spells them.
func spliceGroupWhen(group lookupGroup, req LookupRequest) (results CallWhen, when string) {
	results = req.calls(group.op)
	when = string(results)
	if group.op == HookLookup {
		when = string(req.Lookups.normal())
	}
	return results, when
}

// addGenericGroup adds a group whose sites call a hook with the generic
// signature: the group's own, or with Dispatch the shared one.
func (g *spliceHookSet) addGenericGroup(group lookupGroup) error {
	req := g.emit.req
	results, when := spliceGroupWhen(group, req)
	if !req.Dispatch {
		g.hooks = append(g.hooks, g.untrustedABI(group.name)...)
	}
	hook := g.shared
	hook.Name, hook.Kind, hook.Sites, hook.Generic = group.name, group.op, publicLookupSites(group.sites), group.generic
	hook.When = when
	if !group.generic {
		hook.MapName = group.sites[0].MapName
	}
	g.plan = append(g.plan, hook)
	for _, site := range group.sites {
		call := siteCall{hook: group.name, op: group.op, withSite: true, withMap: true,
			dispatch: req.Dispatch, when: req.Lookups, missFirst: req.MissFirst, results: results, ctxFrom: siteCtxSource(site), frameFloor: req.Stack.floor(site.FuncName), wrapper: site.Wrapper}
		if err := g.addWrappableSite(site, call); err != nil {
			return err
		}
	}
	return nil
}

// addWrappableSite records the call site makes, and generates the site's
// wrapper function when it has one.
func (g *spliceHookSet) addWrappableSite(site discoveredLookup, call siteCall) error {
	g.calls[site.SitePC] = call
	if site.Wrapper == "" {
		return nil
	}
	wrapper, err := lookupWrapper(site, g.emit.insns[site.InstructionIndex], g.calls[site.SitePC], g.emit.ctxType)
	if err != nil {
		return err
	}
	g.hooks = append(g.hooks, wrapper...)
	return nil
}

// addMapCallGroup adds the typed hook of an update, delete, push, pop or
// peek group.
func (g *spliceHookSet) addMapCallGroup(group lookupGroup, readOnlyArg bool) {
	req := g.emit.req
	results, when := spliceGroupWhen(group, req)
	// The key and value are usually the program's memory, never the
	// map's, so the hook is typed even on a write-only map.
	static := readOnlyArg && req.StaticUntrusted
	untrusted := readOnlyArg && !static
	hook := spliceMapCallHook(group, g.emit.progType, g.emit.ctxType, untrusted)
	if static {
		hook = staticHook(hook)
	}
	g.hooks = append(g.hooks, hook...)
	g.plan = append(g.plan, LookupHook{Name: group.name, Kind: group.op, When: when, MapName: group.sites[0].MapName, Sites: publicLookupSites(group.sites),
		Untrusted: untrusted, Static: static})
	for _, site := range group.sites {
		g.calls[site.SitePC] = siteCall{hook: group.name, op: group.op, results: results, withSite: true, ctxFrom: siteCtxSource(site), frameFloor: req.Stack.floor(site.FuncName)}
	}
}

// spliceMapCallHook generates the typed hook of an update, delete, push, pop
// or peek group: it takes the pointers the helper takes, and its status.
func spliceMapCallHook(group lookupGroup, typ ebpf.ProgramType, ctx btf.Type, untrusted bool) asm.Instructions {
	m := group.sites[0].mapInfo
	key, value := lookupABI(m)
	var hook asm.Instructions
	switch {
	case group.op.keyless():
		hook = valueHook(group.name, typ, ctx, value, untrusted)
		if untrusted {
			setHookSizeTags(hook, 0, taggedSize(m.Value, m.ValueSize))
		}
	case group.op == HookDelete:
		hook = lookupHook(group.name, typ, ctx, key, nil, true, untrusted, "status")
		if untrusted {
			setHookSizeTags(hook, taggedSize(m.Key, m.KeySize), 0)
		}
	default:
		hook = lookupHook(group.name, typ, ctx, key, value, true, untrusted, "status")
		if untrusted {
			setHookSizeTags(hook, taggedSize(m.Key, m.KeySize), taggedSize(m.Value, m.ValueSize))
		}
	}
	return hook
}

// spliceValueAccess says how a typed lookup group's hit hook gets the map's
// value: by untrusted pointer, as a static function, or as a stack copy.
// readOnly says the program may not write the value.
type spliceValueAccess struct {
	untrusted, static, copied, readOnly bool
}

// spliceLookupAccess decides how the hit hook of group gets the value.
func spliceLookupAccess(group lookupGroup, req LookupRequest, readOnlyArg bool) (spliceValueAccess, error) {
	m := group.sites[0].mapInfo
	// The verifier checks an ordinary memory argument for both reads and
	// writes, so either restriction needs untrusted arguments, unless a
	// readable value is copied to the stack, or the hook is static. A
	// value with a special field cannot be passed as memory at all, nor
	// copied.
	field, err := specialField(m.Value)
	if err != nil {
		return spliceValueAccess{}, refuse("map %q value BTF: %v", m.Name, err)
	}
	restricted := progFlags(m)&(bpfFRdonlyProg|bpfFWronlyProg) != 0 || field != "" || readOnlyArg
	copied := group.copies(req)
	static := restricted && !copied && req.StaticUntrusted
	untrusted := restricted && !copied && !static
	readOnly := progFlags(m)&bpfFRdonlyProg != 0 && m.Flags&bpfFWronlyProg == 0
	return spliceValueAccess{untrusted: untrusted, static: static, copied: copied, readOnly: readOnly}, nil
}

// addLookupGroup adds a typed lookup group's hit and miss hooks.
func (g *spliceHookSet) addLookupGroup(group lookupGroup, readOnlyArg bool) error {
	req := g.emit.req
	m := group.sites[0].mapInfo
	access, err := spliceLookupAccess(group, req, readOnlyArg)
	if err != nil {
		return err
	}
	var copySize uint32
	if access.copied {
		copySize = m.ValueSize
	}
	if req.Lookups.hit() {
		g.addHitHook(group, access)
	}
	if group.missName != "" {
		g.addMissHook(group, readOnlyArg, access.readOnly)
	}
	for _, site := range group.sites {
		call := siteCall{hook: group.name, missHook: group.missName, when: req.Lookups, missFirst: req.MissFirst,
			withSite: req.Auto, copySize: copySize, ctxFrom: siteCtxSource(site), frameFloor: req.Stack.floor(site.FuncName), wrapper: site.Wrapper}
		if err := g.addWrappableSite(site, call); err != nil {
			return err
		}
	}
	return nil
}

// addHitHook adds the hook a typed lookup group calls with the value found.
func (g *spliceHookSet) addHitHook(group lookupGroup, access spliceValueAccess) {
	req := g.emit.req
	m := group.sites[0].mapInfo
	key, value := lookupABI(m)
	body := lookupHook(group.name, g.emit.progType, g.emit.ctxType, key, value, req.Auto, access.untrusted)
	if access.untrusted {
		setHookSizeTags(body, taggedSize(m.Key, m.KeySize), taggedSize(m.Value, m.ValueSize))
	}
	if access.static {
		body = staticHook(body) // keeps the typed proto; the kernel need not trust it
	}
	g.hooks = append(g.hooks, body...)
	g.plan = append(g.plan, LookupHook{Name: group.name, Kind: HookLookup, When: string(LookupHit), MapName: group.sites[0].MapName, Sites: publicLookupSites(group.sites),
		Untrusted: access.untrusted, Copied: access.copied, Static: access.static, ReadOnly: access.readOnly, SiteArg: req.Auto})
}

// addMissHook adds a typed lookup group's NAME_miss hook, which takes the
// key alone.
func (g *spliceHookSet) addMissHook(group lookupGroup, readOnlyArg, readOnly bool) {
	req := g.emit.req
	m := group.sites[0].mapInfo
	key, _ := lookupABI(m)
	// The key is usually program memory, never the map's, so the
	// miss hook needs no untrusted arguments even on a restricted map.
	missStatic := readOnlyArg && req.StaticUntrusted
	missUntrusted := readOnlyArg && !missStatic
	miss := lookupHook(group.missName, g.emit.progType, g.emit.ctxType, key, nil, req.Auto, missUntrusted)
	if missUntrusted {
		setHookSizeTags(miss, taggedSize(m.Key, m.KeySize), 0)
	}
	if missStatic {
		miss = staticHook(miss)
	}
	g.hooks = append(g.hooks, miss...)
	g.plan = append(g.plan, LookupHook{Name: group.missName, Kind: HookLookup, When: string(LookupMiss), MapName: group.sites[0].MapName,
		Sites: publicLookupSites(group.sites), ReadOnly: readOnly, Untrusted: missUntrusted, Static: missStatic, SiteArg: req.Auto})
}

// kindHook is the plan entry of the entry or the tail-call hook: the shared
// hook with Dispatch, else a scalar hook of its own, which it generates.
func (g *spliceHookSet) kindHook(name string, kind HookKind, scalars ...string) LookupHook {
	if g.emit.req.Dispatch {
		hook := g.shared
		hook.Name, hook.Kind = name, kind
		return hook
	}
	g.hooks = append(g.hooks, scalarHook(name, g.emit.progType, g.emit.ctxType, scalars...)...)
	return LookupHook{Name: name, Kind: kind}
}

// addEntryHook adds the entry hook, if req asks for one.
func (g *spliceHookSet) addEntryHook() {
	if g.emit.req.Entry {
		g.plan = append(g.plan, g.kindHook(g.emit.entryName, HookEntry))
	}
}

// addTailCallHook adds the tail-call hook and the calls of the tail-call
// sites, if req asks for them.
func (g *spliceHookSet) addTailCallHook() {
	req := g.emit.req
	if !req.TailCalls {
		return
	}
	hook := g.kindHook(g.emit.tailName, HookTailCall, "site", "index")
	for _, site := range g.emit.tails {
		hook.Sites = append(hook.Sites, site.LookupSite)
		from := ctxSource{}
		if site.local {
			from.helperR1 = true
		}
		g.calls[site.SitePC] = siteCall{hook: g.emit.tailName, withSite: true, withMap: req.Dispatch,
			dispatch: req.Dispatch, tailCall: true, ctxFrom: from, frameFloor: req.Stack.floor(site.FuncName)}
	}
	g.plan = append(g.plan, hook)
}

// spliceRewrite is one spliceLookupCalls run: the code it inserts around the
// original instructions, and where each of them lands.
type spliceRewrite struct {
	input asm.Instructions
	calls map[uint32]siteCall
	stack StackAudit
	hook  asm.Instructions

	// entryCtx is the entry frame's ctx slot, and prologue what follows the
	// entry ctx spill.
	entryCtx int16
	prologue asm.Instructions
	// after is what follows each site's helper call.
	after map[uint32]asm.Instructions
	// callbackPrologue is, by original offset, what a callback with a site
	// or a function the context is passed down to starts with; passLoad is
	// what precedes a call that passes the context in a register.
	callbackPrologue, passLoad map[int]asm.Instructions

	// hookAt is the original offset the hook is placed before, the second
	// function's, or -1 to place it at the end.
	hookAt int
	// indices and mapped give an original offset's instruction index and
	// its new offset.
	indices, mapped map[int]int
}

// spliceSiteAfter is what follows the helper call of the site at pc: the
// call of its hook, around whatever the hook must not clobber.
func spliceSiteAfter(pc uint32, call siteCall) asm.Instructions {
	// Every site of every hook shares the slots: sites run one at a time.
	// A tail-call site keeps its index (R3) in the key slot.
	slots := lookupSlots(call.frameFloor)
	ctx, key, spillR0, mapSlot := int16(slots.ctx), int16(slots.key), int16(slots.result), int16(slots.mapSlot)
	copyAt := func() int { return slots.copyAt(call.copySize) }
	if call.wrapper != "" {
		return nil
	}
	if call.op == HookCall {
		return callAfter(pc, call, slots)
	}
	if call.op.MapCall() {
		return mapCallAfter(pc, call, slots)
	}
	if call.tailCall && call.dispatch {
		// A dispatch hook takes the index by pointer to its spill and the
		// prog array as the map.
		return asm.Instructions{
			asm.LoadMem(asm.R1, asm.RFP, ctx, asm.DWord),
			asm.Mov.Imm32(asm.R2, int32(pc)),
			asm.Mov.Reg(asm.R3, asm.RFP), asm.Add.Imm(asm.R3, int32(key)),
			asm.Mov.Imm(asm.R4, 0),
			asm.LoadMem(asm.R5, asm.RFP, mapSlot, asm.DWord),
			asm.Call.Label(call.hook),
		}
	}
	if call.tailCall {
		// bpf_tail_call returned, so the tail call failed. The verifier
		// leaves R0-R5 unreadable after it, so nothing needs restoring.
		return asm.Instructions{
			asm.LoadMem(asm.R1, asm.RFP, ctx, asm.DWord),
			asm.Mov.Imm32(asm.R2, int32(pc)),
			asm.LoadMem(asm.R3, asm.RFP, key, asm.DWord), asm.Mov.Reg32(asm.R3, asm.R3),
			asm.Call.Label(call.hook),
		}
	}
	load := func(off int16) func(asm.Register) asm.Instruction {
		return func(dst asm.Register) asm.Instruction { return asm.LoadMem(dst, asm.RFP, off, asm.DWord) }
	}
	return lookupRegion(pc, call, load(ctx), load(key), load(mapSlot), copyAt,
		asm.StoreMem(asm.RFP, spillR0, asm.R0, asm.DWord), asm.LoadMem(asm.R0, asm.RFP, spillR0, asm.DWord))
}

// spliceSiteBefore is what precedes a site's helper call: the spills of the
// registers the hook call reads after it, or for a wrapped site the context
// in R4.
func spliceSiteBefore(call siteCall) asm.Instructions {
	slots := lookupSlots(call.frameFloor)
	ctx := int16(slots.ctx)
	if call.wrapper != "" {
		return spliceWrapperCtx(call.ctxFrom, ctx)
	}
	return spliceInitCtx(call.ctxFrom, ctx, spliceSiteSpill(call, slots))
}

// spliceWrapperCtx loads the context a wrapped site passes its wrapper in
// R4.
func spliceWrapperCtx(from ctxSource, ctx int16) asm.Instructions {
	switch {
	case from.reg != 0:
		return asm.Instructions{asm.Mov.Reg(asm.R4, from.reg)}
	case from.slot != 0:
		return asm.Instructions{asm.LoadMem(asm.R4, asm.RFP, from.slot, asm.DWord)}
	}
	return asm.Instructions{asm.LoadMem(asm.R4, asm.RFP, ctx, asm.DWord)}
}

// spliceInitCtx appends to spill the store of the context into the ctx slot,
// for a site that does not read the slot its function already keeps it in.
func spliceInitCtx(from ctxSource, ctx int16, spill asm.Instructions) asm.Instructions {
	switch {
	case from.helperR1:
		return append(spill, asm.StoreMem(asm.RFP, ctx, asm.R1, asm.DWord))
	case from.reg != 0:
		return append(spill, asm.StoreMem(asm.RFP, ctx, from.reg, asm.DWord))
	case from.slot != 0:
		return append(spill, asm.LoadMem(asm.R0, asm.RFP, from.slot, asm.DWord),
			asm.StoreMem(asm.RFP, ctx, asm.R0, asm.DWord))
	default:
		return spill
	}
}

// spliceSiteSpill saves the helper's arguments that the hook call reads back
// after the helper returns.
func spliceSiteSpill(call siteCall, slots lookupLayout) asm.Instructions {
	key, mapSlot := int16(slots.key), int16(slots.mapSlot)
	if call.op == HookCall {
		// The argument waits in the key slot; a site that reads the
		// entry's ctx slot and has no argument has no prelude.
		var spill asm.Instructions
		if call.argReg != 0 {
			spill = asm.Instructions{asm.StoreMem(asm.RFP, key, call.argReg, asm.DWord)}
		}
		return spill
	}
	if call.op.MapCall() {
		return spliceMapCallSpill(call, slots)
	}
	if call.tailCall {
		spill := asm.Instructions{asm.StoreMem(asm.RFP, key, asm.R3, asm.DWord)}
		if call.withMap {
			spill = append(spill, asm.StoreMem(asm.RFP, mapSlot, asm.R2, asm.DWord))
		}
		return spill
	}
	spill := asm.Instructions{asm.StoreMem(asm.RFP, key, asm.R2, asm.DWord)}
	if call.withMap {
		spill = append(spill, asm.StoreMem(asm.RFP, mapSlot, asm.R1, asm.DWord))
	}
	return spill
}

// spliceMapCallSpill saves the arguments of an update, delete, push, pop or
// peek.
func spliceMapCallSpill(call siteCall, slots lookupLayout) asm.Instructions {
	key, spillR0, mapSlot := int16(slots.key), int16(slots.result), int16(slots.mapSlot)
	// R2 is the key, or the value of a push, pop or peek; the key
	// slot keeps either.
	spill := asm.Instructions{asm.StoreMem(asm.RFP, key, asm.R2, asm.DWord)}
	switch call.op {
	case HookUpdate:
		// The flags wait in the result slot until the helper returns.
		spill = append(spill, asm.StoreMem(asm.RFP, spillR0, asm.R4, asm.DWord),
			asm.StoreMem(asm.RFP, int16(slots.updateValue(call.withMap)), asm.R3, asm.DWord))
	case HookPush:
		spill = append(spill, asm.StoreMem(asm.RFP, spillR0, asm.R3, asm.DWord))
	}
	if call.withMap {
		spill = append(spill, asm.StoreMem(asm.RFP, mapSlot, asm.R1, asm.DWord))
	}
	return spill
}

// planSiteCode prepares what follows each site's helper, and the entry
// prologue.
func (s *spliceRewrite) planSiteCode(entryHook entryCall) {
	s.after = make(map[uint32]asm.Instructions, len(s.calls))
	for pc, call := range s.calls {
		s.after[pc] = spliceSiteAfter(pc, call)
	}
	// At entry only R1 and R10 are initialized, so the entry hook may clobber
	// R0-R5; ctx is reloaded into R1.
	entrySlots := lookupSlots(entryHook.frameFloor)
	s.entryCtx = int16(entrySlots.ctx)
	s.prologue = asm.Instructions{}
	if entryHook.dispatch && entryHook.on {
		// The callee reads every argument register, so none may be left
		// uninitialized.
		s.prologue = asm.Instructions{asm.Mov.Imm32(asm.R2, -1) /* DispatchEntrySite */, asm.Mov.Imm(asm.R3, 0),
			asm.Mov.Imm(asm.R4, 0), asm.Mov.Imm(asm.R5, 0)}
	}
	if entryHook.on {
		s.prologue = append(s.prologue, asm.Call.Label(entryHook.name), asm.LoadMem(asm.R1, asm.RFP, s.entryCtx, asm.DWord))
	}
}

// passSlot is the ctx slot of the function named name.
func (s *spliceRewrite) passSlot(name string) int16 {
	return int16(lookupSlots(s.stack.floor(name)).ctx)
}

// planCtxPasses prepares the code that brings the context to the sites
// outside the entry function: the prologues of their callbacks and
// functions, and the loads before the calls that pass it.
func (s *spliceRewrite) planCtxPasses() error {
	// A callback with a site loads the context from the entry's slot through the
	// pointer it receives. R0 is unreadable at a callback's entry.
	s.callbackPrologue = map[int]asm.Instructions{}
	for _, call := range s.calls {
		if c := call.ctxFrom.callback; c != nil {
			s.callbackPrologue[call.ctxFrom.callbackStart] = asm.Instructions{
				asm.LoadMem(asm.R0, c.Param, s.entryCtx-c.Arg, asm.DWord),
				asm.StoreMem(asm.RFP, int16(lookupSlots(call.frameFloor).ctx), asm.R0, asm.DWord),
			}
		}
	}
	// A function the context is passed down to stores it on entry, and a call
	// into one that takes it in a free register first sets that register from
	// the caller's slot, the entry's or the caller's own (see ctxflow.Pass).
	passes := map[int]ctxflow.Pass{}
	for _, call := range s.calls {
		for _, pass := range call.ctxFrom.pass {
			passes[pass.Start] = pass
		}
	}
	for start, pass := range passes {
		s.callbackPrologue[start] = asm.Instructions{asm.StoreMem(asm.RFP, s.passSlot(pass.Name), pass.Reg, asm.DWord)}
	}
	var err error
	s.passLoad, err = s.passLoads(passes)
	return err
}

// spliceSymbolOffsets maps each symbol of input to its offset.
func spliceSymbolOffsets(input asm.Instructions) map[string]int {
	symbols := map[string]int{}
	for it := input.Iterate(); it.Next(); {
		if sym := it.Ins.Symbol(); sym != "" {
			symbols[sym] = int(it.Offset)
		}
	}
	return symbols
}

// spliceCallTarget is the offset the function call ins at old calls.
func spliceCallTarget(ins *asm.Instruction, old int, symbols map[string]int) int {
	target := old + 1 + int(ins.Constant)
	if ref := ins.Reference(); ref != "" {
		target = symbols[ref]
	}
	return target
}

// passLoads returns, by the original offset of each call into a function of
// passes that takes the context in a register, the load of that register
// from the caller's ctx slot.
func (s *spliceRewrite) passLoads(passes map[int]ctxflow.Pass) (map[int]asm.Instructions, error) {
	passLoad := map[int]asm.Instructions{}
	if len(passes) == 0 {
		return passLoad, nil
	}
	symbols := spliceSymbolOffsets(s.input)
	callerStart, callerName := 0, ""
	for it := s.input.Iterate(); it.Next(); {
		old := int(it.Offset)
		if fn := btf.FuncMetadata(it.Ins); fn != nil {
			callerStart, callerName = old, fn.Name
		}
		if !it.Ins.IsFunctionCall() {
			continue
		}
		pass, ok := passes[spliceCallTarget(it.Ins, old, symbols)]
		if !ok || pass.Saved {
			continue
		}
		from := s.entryCtx
		if callerStart != 0 {
			if _, ok := passes[callerStart]; !ok {
				return nil, refuse("call at %d passes the context to %s, but %s holds none", old, pass.Name, callerName)
			}
			from = s.passSlot(callerName)
		}
		passLoad[old] = asm.Instructions{asm.LoadMem(pass.Reg, asm.RFP, from, asm.DWord)}
	}
	return passLoad, nil
}

// layout finds where the hook goes and maps every original offset to its
// offset in the output.
func (s *spliceRewrite) layout() {
	hookSlots := int(s.hook.Size() / asm.InstructionSize)
	s.hookAt = -1
	s.indices, s.mapped = map[int]int{}, map[int]int{}
	pc := 1 + len(s.prologue) // entry ctx spill and entry hook call
	it := s.input.Iterate()
	for it.Next() {
		old := int(it.Offset)
		if s.hookAt < 0 && old > 0 && btf.FuncMetadata(it.Ins) != nil {
			s.hookAt = old
			pc += hookSlots
		}
		pc += len(s.callbackPrologue[old]) // a branch to the first instruction skips it
		s.indices[old], s.mapped[old] = it.Index, pc
		pc += len(s.passLoad[old]) // a branch to a call must set the register first
		call, site := s.calls[uint32(old)]
		if site {
			pc += len(spliceSiteBefore(call)) // branch to helper must execute the spills first
		}
		pc += int(it.Ins.Size() / asm.InstructionSize)
		if site {
			pc += len(s.after[uint32(old)])
		}
	}
}

// emit writes the output: the entry ctx spill and prologue, then every
// original instruction with its inserted code, and the hook where layout
// placed it.
func (s *spliceRewrite) emit() (asm.Instructions, error) {
	input := s.input
	entry := btf.WithFuncMetadata(asm.StoreMem(asm.RFP, s.entryCtx, asm.R1, asm.DWord).
		WithSymbol(input[0].Symbol()).WithSource(input[0].Source()), btf.FuncMetadata(&input[0]))
	out := append(asm.Instructions{entry}, s.prologue...)
	it := input.Iterate()
	for it.Next() {
		old := int(it.Offset)
		if old == s.hookAt {
			out = append(out, s.hook...)
		}
		var err error
		if out, err = s.emitInstruction(out, old, *it.Ins); err != nil {
			return nil, err
		}
	}
	if s.hookAt < 0 {
		out = append(out, s.hook...)
	}
	return out, nil
}

// emitInstruction appends the original instruction at old, relocated, with
// the code inserted before and after it.
func (s *spliceRewrite) emitInstruction(out asm.Instructions, old int, ins asm.Instruction) (asm.Instructions, error) {
	if ins.IsFunctionCall() && ins.Reference() != "" && ins.Reference() == s.input[0].Symbol() {
		return nil, refuse("call to program entry is unsupported")
	}
	out, newPC := s.emitBefore(out, old, &ins)
	if err := s.relocate(&ins, old, newPC); err != nil {
		return nil, err
	}
	if old == 0 {
		ins = btf.WithFuncMetadata(ins.WithSymbol(""), nil)
	}
	call, site := s.calls[uint32(old)]
	if site && call.wrapper != "" {
		c := asm.Call.Label(call.wrapper)
		ins.OpCode, ins.Src, ins.Constant = c.OpCode, c.Src, c.Constant
		ins = ins.WithReference(call.wrapper)
	}
	out = append(out, ins)
	if site {
		out = append(out, s.after[uint32(old)]...)
	}
	return out, nil
}

// emitBefore appends what is inserted before the instruction at old, moving
// the instruction's symbol and function metadata to the first inserted
// instruction a branch or call to it must run. It returns the instruction's
// own new offset.
func (s *spliceRewrite) emitBefore(out asm.Instructions, old int, ins *asm.Instruction) (asm.Instructions, int) {
	if prologue := s.callbackPrologue[old]; prologue != nil {
		spliceMoveLabel(&prologue[0], ins)
		out = append(out, prologue...)
	}
	newPC := s.mapped[old]
	if load := s.passLoad[old]; load != nil {
		if spliceLabelled(old, ins) {
			spliceMoveLabel(&load[0], ins)
		}
		out = append(out, load...)
		newPC += len(load)
	}
	if call, site := s.calls[uint32(old)]; site {
		spill := spliceSiteBefore(call)
		if len(spill) != 0 && spliceLabelled(old, ins) {
			// A function that starts at the site starts at its spills.
			spliceMoveLabel(&spill[0], ins)
		}
		out = append(out, spill...)
		newPC += len(spill)
	}
	return out, newPC
}

// spliceLabelled reports whether the instruction at old, other than the
// entry's first, carries a symbol or function metadata.
func spliceLabelled(old int, ins *asm.Instruction) bool {
	return old > 0 && (ins.Symbol() != "" || btf.FuncMetadata(ins) != nil)
}

// spliceMoveLabel moves the symbol, source and function metadata of ins to
// first, the instruction inserted before it.
func spliceMoveLabel(first, ins *asm.Instruction) {
	*first = btf.WithFuncMetadata(first.WithSymbol(ins.Symbol()).WithSource(ins.Source()), btf.FuncMetadata(ins))
	*ins = btf.WithFuncMetadata(ins.WithSymbol("").WithSource(nil), nil)
}

// relocate points the branch or call of ins, the instruction at old that
// lands at newPC, at its target's new offset.
func (s *spliceRewrite) relocate(ins *asm.Instruction, old, newPC int) error {
	target, relative, function, err := relocTarget(ins, old, s.indices, s.input)
	if err != nil {
		return err
	}
	if !relative {
		return nil
	}
	if function && target == 0 {
		return refuse("call to program entry is unsupported")
	}
	// A branch to original slot zero skips the one-time ctx spill.
	to := s.mapped[target]
	if function {
		to -= len(s.callbackPrologue[target]) // a callback is entered through its prologue
	}
	return relocateOffset(ins, old, newPC, to, function)
}
