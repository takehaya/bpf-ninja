package inject

import (
	"fmt"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/takehaya/bpf-ninja/internal/ctxflow"
)

// discoverBlockStarts marks the pcs discoverSites starts a basic block at:
// pc 0, every BTF function start, every numeric branch, call or callback
// target, and the instruction after a jump-class instruction.
func discoverBlockStarts(insns asm.Instructions, indices map[int]int) (map[int]bool, error) {
	starts := map[int]bool{0: true}
	it := insns.Iterate()
	for it.Next() {
		pc, ins := int(it.Offset), it.Ins
		if btf.FuncMetadata(ins) != nil {
			starts[pc] = true
		}
		target, relative, _, err := relocTarget(ins, pc, indices, insns)
		if err != nil {
			return nil, err
		}
		if relative {
			starts[target] = true
		}
		if ins.OpCode.Class().IsJump() {
			starts[pc+1] = true
		}
	}
	return starts, nil
}

// siteDiscovery is what discoverSites carries along its walk of a program:
// the function and source line the walk is in, and what the current basic
// block has set so far.
type siteDiscovery struct {
	insns    asm.Instructions
	resolve  lookupMapResolver
	readOnly map[int]readOnlyState
	proofs   map[int]ctxflow.Proof

	funcName, file string
	line           uint32
	// funcStart is the pc of the function the walk is in, -1 before the
	// first instruction with BTF function info.
	funcStart int

	// mapID, mapName and m are the map R1 directly refers to in this block,
	// empty and nil when it refers to none.
	mapID, mapName string
	m              *RawMap
	// ownStack marks registers holding R10 plus a constant, set in this block,
	// and consts those holding a constant set in this block.
	ownStack, isConst [asm.R10 + 1]bool
	consts            [asm.R10 + 1]int64
}

// enterBlock forgets what the previous basic block set.
func (d *siteDiscovery) enterBlock() {
	d.mapID, d.mapName, d.m = "", "", nil
	d.ownStack, d.isConst = [asm.R10 + 1]bool{}, [asm.R10 + 1]bool{}
}

// trackLocation follows the function and the source line ins, at pc, is in.
func (d *siteDiscovery) trackLocation(ins *asm.Instruction, pc int) {
	if fn := btf.FuncMetadata(ins); fn != nil {
		d.funcName, d.funcStart, d.file, d.line = fn.Name, pc, "", 0
	}
	if src, ok := ins.Source().(*btf.Line); ok {
		d.file, d.line = src.FileName(), src.LineNumber()
	}
}

// discoveredCall says what kind of site an instruction is: op is empty when
// it is none, and row is a HookCall site's call-table row.
type discoveredCall struct {
	op  HookKind
	row *CallRow
	// unhooked is the reason a kernel-function call the rule may name
	// gets no hook: it cannot be named, or the rule names it and its
	// prototype gives no row. Such a site is listed as skipped.
	unhooked, unhookedName string
}

// discoverCall classifies ins: a map helper of mapCallOps, a call to a callee
// req.Calls may name (see discoverCallee), or no site.
func discoverCall(ins *asm.Instruction, req LookupRequest) discoveredCall {
	op := mapCallOps[asm.BuiltinFunc(ins.Constant)]
	if !ins.IsBuiltinCall() {
		op = ""
	}
	if op == "" && len(req.Calls) != 0 && (ins.IsBuiltinCall() || ins.IsKfuncCall()) {
		return discoverCallee(ins, req)
	}
	return discoveredCall{op: op}
}

// discoverCallee classifies a helper or kernel-function call other than a map
// helper: a HookCall site when req.Calls names its callee, with the callee's
// row or the reason it has none, or no site.
func discoverCallee(ins *asm.Instruction, req LookupRequest) discoveredCall {
	r, name, named := callee(ins, req.Kernel, req.Modules)
	var reason string
	if r == nil && ins.IsBuiltinCall() {
		r, _ = helperCall(asm.BuiltinFunc(ins.Constant))
	} else if r == nil && named {
		r, reason = kfuncRow(name, kfuncProto(ins, req.Kernel, req.Modules))
	}
	switch {
	case r != nil && slices.Contains(req.Calls, r.Name):
		return discoveredCall{op: HookCall, row: r}
	case ins.IsKfuncCall() && !named:
		return discoveredCall{op: HookCall, unhooked: "call: " + unnamedKfuncReason, unhookedName: name}
	case ins.IsKfuncCall() && r == nil && slices.Contains(req.Calls, name):
		return discoveredCall{op: HookCall, unhooked: "call: " + reason, unhookedName: name}
	}
	return discoveredCall{}
}

// site describes the call ins, at pc and instruction index, as the site of
// kind call: where it is, where its context comes from, and why no hook, or
// only the generic one, can take it.
func (d *siteDiscovery) site(call discoveredCall, ins *asm.Instruction, pc, index int) discoveredLookup {
	found := discoveredLookup{mapID: d.mapID, mapInfo: d.m, row: call.row, module: kfuncModule(ins)}
	found.LookupSite = LookupSite{Op: call.op, MapName: d.mapName, FuncName: d.funcName, File: d.file, Line: d.line,
		SitePC: uint32(pc), InstructionIndex: index}
	if call.row != nil {
		found.MapName, found.Call = "", call.row.Name
	} else if call.unhooked != "" {
		found.MapName, found.Call = "", call.unhookedName
	} else if d.m != nil {
		found.KeyTypeName, found.ValueTypeName = lookupTypeName(d.m.Key), lookupTypeName(d.m.Value)
	}
	d.siteCtx(&found, pc)
	if found.Reason == "" && call.row != nil {
		d.siteCallArg(&found, pc)
	}
	if call.unhooked != "" {
		found.Reason = call.unhooked
	}
	if found.Reason == "" && call.row == nil {
		discoverMapReason(&found)
	}
	found.Generic = found.generic || found.typedOnly
	found.readOnlyArg = d.siteReadOnlyArg(&found, pc)
	return found
}

// siteCtx sets where found's hook gets the program context at pc (CtxSource
// and the fields behind it), or the Reason it gets none.
func (d *siteDiscovery) siteCtx(found *discoveredLookup, pc int) {
	switch {
	case d.funcStart < 0:
		found.Reason = "program lacks BTF function info"
	case d.funcStart == 0:
		found.CtxSource = "entry"
	default:
		d.siteSubprogCtx(found, pc)
	}
}

// siteSubprogCtx is siteCtx for a site outside the entry function: the context
// comes through a callback's prologue, from the register or slot the function
// holds it in at pc, or passed down from the entry.
func (d *siteDiscovery) siteSubprogCtx(found *discoveredLookup, pc int) {
	proof := d.proofs[d.funcStart]
	state, stateOK := proof.States[pc]
	switch {
	case proof.Callback != nil:
		found.callback, found.callbackStart = proof.Callback, d.funcStart
		found.CtxSource = callbackCtxSource(*proof.Callback)
	case !proof.Proven:
		found.Reason = proof.Reason
	case !stateOK:
		found.Reason = "context state is unavailable at the site"
	default:
		found.ctxReg, found.ctxSlot, stateOK = ctxflow.HeldAt(state)
		if !stateOK {
			found.Reason = "context is not held in a callee-saved register or an 8-byte slot at the site"
		} else if found.ctxReg != 0 {
			found.CtxSource = strings.ToLower(found.ctxReg.String())
		} else {
			found.CtxSource = fmt.Sprintf("fp%d", found.ctxSlot)
		}
	}
	// Without a context at the site, the function's callers can pass
	// it down from the entry (see ctxflow.Pass).
	if found.Reason != "" && found.callback == nil {
		if proof.Pass != nil {
			found.Reason, found.pass = "", proof.Pass
			found.CtxSource = passCtxSource(found.pass)
		} else {
			found.Reason += "; " + proof.PassReason
		}
	}
}

// siteCallArg sets what a HookCall site's hook carries of the callee's
// argument (argOwn, argSize), why it carries none (argReason), or the Reason
// the call takes no hook at all.
func (d *siteDiscovery) siteCallArg(found *discoveredLookup, pc int) {
	row := found.row
	switch {
	case callReason(d.insns, found.InstructionIndex) != "":
		found.Reason = callReason(d.insns, found.InstructionIndex)
	case row.ArgReg != 0 && row.SizeReg == 0:
		found.argOwn = d.ownStack[row.ArgReg] // the prototype gives the size (kfuncArg)
	case row.ArgReg != 0 && !d.isConst[row.SizeReg]:
		found.argReason = fmt.Sprintf("the argument size in %s at pc %d is not a constant set in its basic block", regName(row.SizeReg), pc)
	case row.ArgReg != 0 && (d.consts[row.SizeReg] <= 0 || d.consts[row.SizeReg] > 512):
		found.argReason = fmt.Sprintf("the argument size in %s at pc %d is %d, outside 1 to 512", regName(row.SizeReg), pc, d.consts[row.SizeReg])
	case row.ArgReg != 0:
		found.argOwn, found.argSize = d.ownStack[row.ArgReg], uint32(d.consts[row.SizeReg])
	}
}

// discoverMapReason sets the Reason a typed hook cannot take a map call's map, if
// any, and whether Auto passes the site to the generic hook instead (generic,
// typedOnly).
func discoverMapReason(found *discoveredLookup) {
	op, m := found.Op, found.mapInfo
	switch {
	case found.mapID == "":
		found.Reason, found.generic = "R1 is not a direct map reference in this basic block", true
	case m == nil:
		found.Reason = "map reference is not defined in the collection"
	case op == HookLookup && (m.Type == ebpf.HashOfMaps || m.Type == ebpf.ArrayOfMaps):
		found.Reason, found.generic = "map-in-map lookup returns an inner map", true
	default:
		// A program cannot update or delete in a map-in-map, a devmap
		// or an xskmap, so those sites fail here too. A socket map's
		// update takes a socket, which only the generic hook's
		// untyped value accepts; its delete goes along.
		if op.keyless() {
			found.Reason = checkQueueMap(m)
		} else if op != HookLookup && (m.Type == ebpf.DevMap || m.Type == ebpf.DevMapHash) {
			found.Reason = fmt.Sprintf("map type %s is unsupported", m.Type)
		} else if reason := checkLookupMap(m); reason != "" {
			found.Reason, found.typedOnly = reason, genericKinds[m.Type] && (op == HookLookup || sockKinds[m.Type])
		}
	}
}

// siteReadOnlyArg reports whether the key or value pointer of the map call
// found, at pc, may point into read-only memory (see discoveredLookup).
func (d *siteDiscovery) siteReadOnlyArg(found *discoveredLookup, pc int) bool {
	op, row := found.Op, found.row
	// The key is in R2, or for a push, pop or peek the value; an
	// update's value is in R3.
	regs := d.readOnly[pc].regs
	readOnlyArg := row == nil && (regs[asm.R2].readOnly || op == HookUpdate && regs[asm.R3].readOnly)
	// Kernel helpers pass read-only callback arguments (such as a
	// bpf_for_each_map_elem key) even in programs without BPF_F_RDONLY_PROG
	// maps, so callback sites still take untrusted pointers unless the key,
	// and an update's value, are the callback's own R10 plus a constant in
	// this block.
	if found.callback != nil && row == nil && (!d.ownStack[asm.R2] || op == HookUpdate && !d.ownStack[asm.R3]) {
		readOnlyArg = true
	}
	return readOnlyArg
}

// trackDefinitions updates what the block has set with ins's effect: the map
// R1 refers to, and the registers holding a constant or R10 plus a constant.
func (d *siteDiscovery) trackDefinitions(ins *asm.Instruction) {
	// Track direct R1 definitions only; calls also clobber R1. Atomic
	// operations and legacy packet loads are conservatively barriers.
	class := ins.OpCode.Class()
	if class.IsJump() || (class == asm.LdClass && (ins.OpCode != asm.LoadImmOp(asm.DWord) || ins.Dst == asm.R1)) ||
		((class.IsALU() || class == asm.LdXClass) && ins.Dst == asm.R1) ||
		(class == asm.StXClass && ins.OpCode.Mode() == asm.AtomicMode) {
		d.mapID, d.mapName, d.m = "", "", nil
	}
	d.trackConsts(ins)
	d.trackOwnStack(ins)
	if ins.IsLoadFromMap() && ins.Src == asm.PseudoMapFD && ins.Dst == asm.R1 {
		d.mapID, d.m = d.resolve(ins)
		d.mapName = ins.Reference()
		if d.m != nil {
			d.mapName = d.m.Name
		}
	}
}

// trackConsts follows ins's effect on the registers holding a constant set in
// this block.
func (d *siteDiscovery) trackConsts(ins *asm.Instruction) {
	class := ins.OpCode.Class()
	switch {
	case class.IsJump() || class == asm.LdClass && ins.OpCode != asm.LoadImmOp(asm.DWord):
		d.isConst = [asm.R10 + 1]bool{}
	case class == asm.StXClass && ins.OpCode.Mode() == asm.AtomicMode:
		d.isConst[asm.R0], d.isConst[ins.Src], d.isConst[ins.Dst] = false, false, false
	case class.IsALU() && ins.OpCode.ALUOp() == asm.Mov && ins.OpCode.Source() == asm.ImmSource:
		d.isConst[ins.Dst], d.consts[ins.Dst] = true, ins.Constant
		if class == asm.ALUClass {
			d.consts[ins.Dst] = int64(uint32(ins.Constant))
		}
	case class.IsALU() || class == asm.LdXClass || class == asm.LdClass:
		d.isConst[ins.Dst] = false
	}
}

// trackOwnStack follows ins's effect on the registers holding R10 plus a
// constant set in this block.
func (d *siteDiscovery) trackOwnStack(ins *asm.Instruction) {
	class := ins.OpCode.Class()
	switch {
	case class.IsJump() || class == asm.LdClass && ins.OpCode != asm.LoadImmOp(asm.DWord):
		d.ownStack = [asm.R10 + 1]bool{} // calls and legacy packet loads clobber R0-R5
	case class == asm.StXClass && ins.OpCode.Mode() == asm.AtomicMode:
		d.ownStack[asm.R0], d.ownStack[ins.Src], d.ownStack[ins.Dst] = false, false, false
	case ins.OpCode == asm.Mov.Reg(asm.R0, asm.RFP).OpCode && ins.Src == asm.RFP && ins.Offset == 0:
		d.ownStack[ins.Dst] = true
	case ins.OpCode == asm.Add.Imm(asm.R0, 0).OpCode:
	case class.IsALU() || class == asm.LdXClass || class == asm.LdClass:
		d.ownStack[ins.Dst] = false
	}
}
