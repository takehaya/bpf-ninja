package inject

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/takehaya/bpf-ninja/internal/ctxflow"
)

// lookupTransform is one transformLookupProgramGuarded run: its inputs, and
// what each phase of run leaves for the later ones.
type lookupTransform struct {
	insns   asm.Instructions
	typ     ebpf.ProgramType
	types   *btf.Spec
	resolve lookupMapResolver
	// req loses TailCalls when no tail-call hook is generated; every later
	// check reads it.
	req   LookupRequest
	probe func() error

	// plan lists the skipped sites from selection on, also when run refuses.
	plan lookupPlan
	// sites are the discovered sites req observes, until selectGroups
	// divides them.
	sites []discoveredLookup
	// reserved names the entry and tail-call hooks a request without
	// Dispatch generates.
	reserved            []string
	entryName, tailName string
	// groups are the groups to hook: the map groups, and from fitSiteFrames
	// on the call groups after them.
	groups, callGroups []lookupGroup
	// unknown and added are the skipped Calls names and kernel-added calls
	// that noCalls reports.
	unknown, added []LookupSite
	tails          []tailCallSite
	emit           lookupEmitter
	// spliced and hooks are the latest splice of groups, and broken the
	// stack limit it breaks, if any.
	spliced asm.Instructions
	hooks   []LookupHook
	broken  string
}

// run takes the program through the phases in order; the first refusal ends
// it.
func (t *lookupTransform) run() error {
	phases := []func() error{
		t.discover,
		t.checkRequest,
		t.selectGroups,
		t.fitSiteFrames,
		t.selectTailCalls,
		t.checkHookNames,
		t.prepareEmitter,
		t.spliceWithinBranchRange,
		t.guardTailCallReachability,
		t.fitStackLimits,
		t.fitFuncLimit,
		t.finish,
	}
	for _, phase := range phases {
		if err := phase(); err != nil {
			return err
		}
	}
	return nil
}

// discover lists the sites req observes, each with its frame's floor, and
// gives the ones no hook may take their Reason.
func (t *lookupTransform) discover() error {
	req := t.req
	// Context proof and relocation both require complete function metadata.
	if err := checkExtInfo(t.insns); err != nil {
		return err
	}
	sites, err := discoverSites(t.insns, t.typ, t.resolve, req)
	if err != nil {
		return err
	}
	sites = slices.DeleteFunc(sites, func(site discoveredLookup) bool { return !req.observes(site.Op) })
	if req.Stack.perFrame() {
		for i := range sites {
			sites[i].Floor = req.Stack.floor(sites[i].FuncName)
			sites[i].noFloor = req.Stack.markNoFloor(&sites[i].LookupSite)
		}
	}
	t.rejectUnusableSites(sites)
	t.sites = sites
	return nil
}

// rejectUnusableSites gives a Reason to each site whose context cannot be
// kept where its hook call reads it, and to each site req drops.
func (t *lookupTransform) rejectUnusableSites(sites []discoveredLookup) {
	req := t.req
	// Every function a context is passed through reserves a slot below its
	// own audited floor.
	for i := range sites {
		if reason := transformCtxPassReason(sites[i].pass, req.Stack); reason != "" {
			transformRejectSite(&sites[i], reason)
		}
	}
	// A callback_ctx below the entry floor points at the slots the callback
	// reads its context from, and the callback may write through it.
	callerFloor := req.Stack.floor(btf.FuncMetadata(&t.insns[0]).Name)
	for i, site := range sites {
		if site.callback != nil && site.callback.Arg < callerFloor {
			transformRejectSite(&sites[i], fmt.Sprintf("callback: callback_ctx fp%d is below the entry stack floor %d", site.callback.Arg, callerFloor))
		}
	}
	for i, site := range sites {
		if reason, ok := req.Drop[site.SitePC]; ok {
			transformRejectSite(&sites[i], cmp.Or(reason, dropped))
		}
	}
}

// transformRejectSite gives site the reason no hook takes it.
func transformRejectSite(site *discoveredLookup, reason string) {
	site.Reason = reason
	site.generic, site.typedOnly, site.Generic = false, false, false // not for the generic hook either
}

// transformCtxPassReason says why the first function of chain that cannot
// hold a passed context's slot cannot, or "" when every one can.
func transformCtxPassReason(chain []ctxflow.Pass, stack StackAudit) string {
	for _, pass := range chain {
		_, audited := stack.Frames[pass.Name]
		switch {
		case stack.perFrame() && !audited:
			return fmt.Sprintf("ctx pass: stack floor unavailable for %s", pass.Name)
		case lookupSlots(stack.floor(pass.Name)).ctx < -siteFrameLimit(stack):
			return fmt.Sprintf("ctx pass: the context slot of %s does not fit below its stack floor %d", pass.Name, stack.floor(pass.Name))
		}
	}
	return ""
}

// checkRequest refuses a request that its options or the entry's stack floor
// rule out whatever the sites, and names the entry and tail-call hooks.
func (t *lookupTransform) checkRequest() error {
	req := t.req
	if req.Dispatch && req.CopyReadOnly {
		return refuse("Dispatch passes untrusted pointers; it does not combine with CopyReadOnly")
	}
	if err := checkOps(req); err != nil {
		return err
	}
	t.entryName, t.tailName = req.HookName+"_entry", req.HookName+"_tail_call"
	if req.Dispatch {
		t.entryName, t.tailName = req.HookName, req.HookName
	} else {
		if req.Entry {
			t.reserved = append(t.reserved, t.entryName)
		}
		if req.TailCalls {
			t.reserved = append(t.reserved, t.tailName)
		}
	}
	// Checked before selection, which would otherwise refuse with the
	// entry's sites skipped or unusable.
	if entry := btf.FuncMetadata(&t.insns[0]).Name; req.Stack.perFrame() {
		if _, ok := req.Stack.Frames[entry]; !ok {
			return refuse("entry function %q has no usable stack floor", entry)
		}
	}
	return nil
}

// selectGroups groups the map-call sites and the call sites req selects, and
// starts the list of skipped sites.
func (t *lookupTransform) selectGroups() error {
	req := t.req
	// Call sites are selected apart from the map calls, and Auto's hook names
	// avoid theirs.
	callSites := slices.DeleteFunc(slices.Clone(t.sites), func(site discoveredLookup) bool { return site.Op != HookCall })
	sites := slices.DeleteFunc(t.sites, func(site discoveredLookup) bool { return site.Op == HookCall })
	avoid := slices.Clone(t.reserved)
	for _, name := range req.Calls {
		avoid = append(avoid, callHookName(req, name))
	}
	groups, skipped, err := selectLookups(sites, req, avoid)
	t.plan.skipped = skipped
	if err != nil {
		return err
	}
	callGroups, callSkipped := selectCalls(callSites, req, t.types)
	t.plan.skipped = append(t.plan.skipped, callSkipped...)
	t.unknown = unknownCalls(req, callGroups, callSkipped)
	t.plan.skipped = append(t.plan.skipped, t.unknown...)
	added, err := kernelAddedCalls(t.insns, t.typ, req)
	if err != nil {
		return err
	}
	t.added = added
	t.plan.skipped = append(t.plan.skipped, added...)
	t.groups, t.callGroups = groups, callGroups
	return nil
}

// skippedCount counts the skipped sites other than kernel-added calls.
func (t *lookupTransform) skippedCount() int {
	count := 0
	for _, site := range t.plan.skipped {
		if !site.KernelAdded {
			count++
		}
	}
	return count
}

// noCalls refuses a Calls request left with nothing to instrument, naming
// the calls that could not be.
func (t *lookupTransform) noCalls() error {
	req := t.req
	if len(req.Calls) == 0 || len(t.groups) != 0 || req.Entry || req.TailCalls {
		return nil
	}
	var quoted []string
	for _, site := range t.unknown {
		quoted = append(quoted, strconv.Quote(site.Call))
	}
	names := ""
	if len(quoted) != 0 {
		names = "; Calls names that are neither a helper nor a kernel function of this load: " + strings.Join(quoted, ", ")
	}
	for _, site := range t.added {
		names += fmt.Sprintf("; call %q (%s)", site.Call, site.Reason)
	}
	return refuse("no call site is instrumented (%d skipped)%s", t.skippedCount(), names)
}

// fitSiteFrames keeps the map groups whose slots fit their frames, appends
// the call groups, and refuses when nothing is left to hook.
func (t *lookupTransform) fitSiteFrames() error {
	req := t.req
	if err := CheckLookupStack(req); err != nil {
		return err
	}
	entryFunc := btf.FuncMetadata(&t.insns[0]).Name
	entryFloor := req.Stack.floor(entryFunc)
	if req.Entry && lookupSlots(entryFloor).ctx < -siteFrameLimit(req.Stack) {
		return refuse("entry hook does not fit below function %q stack floor %d", entryFunc, entryFloor)
	}
	// Drop groups whose slots reach past siteFrameLimit. Auto skips the
	// sites and lists them; explicit selection refuses, since the user named
	// them. Dropping the one generic group means no hook takes the map pointer.
	var kept []lookupGroup
	for _, group := range t.groups {
		fit, ok, err := t.fitGroupFrame(group)
		if err != nil {
			return err
		}
		if ok {
			kept = append(kept, fit)
		}
	}
	t.groups = append(kept, t.callGroups...)
	if err := t.noCalls(); err != nil {
		return err
	}
	if len(t.groups) == 0 && !req.Entry && !req.TailCalls {
		return refuse("no lookup site fits the audited stack (%d skipped)", t.skippedCount())
	}
	return nil
}

// fitGroupFrame returns group with its wrapped sites when its slots lie
// within siteFrameLimit. For Auto a group that reaches past it is cut down
// to the sites that fit, or skipped whole (ok false); otherwise it is
// refused.
func (t *lookupTransform) fitGroupFrame(group lookupGroup) (fit lookupGroup, ok bool, err error) {
	req := t.req
	group = rewrapGroup(group, req)
	if groupStackReach(group, req) >= -siteFrameLimit(req.Stack) {
		return group, true, nil
	}
	reason := siteFrameReason(group, req)
	if !req.Auto {
		return group, false, refuse("%s", reason)
	}
	// Without its passed-context sites, then without its callback
	// sites too, the group is the one an earlier release kept.
	origReason := reason
	rest, skipped := []lookupGroup{group}, t.plan.skipped
	for _, drop := range newSiteKinds {
		if rest, skipped = dropSites(rest, skipped, reason, drop); len(rest) == 1 {
			cand := rewrapGroup(rest[0], req)
			if groupStackReach(cand, req) >= -siteFrameLimit(req.Stack) {
				t.plan.skipped = skipped
				return cand, true, nil
			}
			rest[0] = cand
			reason = siteFrameReason(cand, req)
		}
	}
	t.plan.skipped = skipGroup(t.plan.skipped, group, origReason)
	return group, false, nil
}

// selectTailCalls picks the bpf_tail_call sites a TailCalls request hooks,
// skipping the dropped ones and those whose frame has no room.
func (t *lookupTransform) selectTailCalls() error {
	if !t.req.TailCalls {
		return nil
	}
	allTails := tailCallSites(t.insns)
	for _, tail := range allTails {
		if reason := t.tailCallSkipReason(&tail); reason != "" {
			site := tail.LookupSite
			site.Reason = reason
			t.plan.skipped = append(t.plan.skipped, site)
			continue
		}
		t.tails = append(t.tails, tail)
	}
	if len(allTails) == 0 {
		return refuse("TailCalls: no bpf_tail_call in the program")
	}
	if len(t.tails) == 0 {
		// A tail-call hook nothing calls is not a subprogram to the
		// kernel, which then refuses the func_info that lists it.
		t.req.TailCalls = false
		if len(t.groups) == 0 && !t.req.Entry {
			return refuse("no tail-call site can be hooked (%d skipped)", t.skippedCount())
		}
	}
	return nil
}

// tailCallSkipReason says why tail gets no hook, or "" when it gets one. It
// sets tail's Floor once the floor of its function is known.
func (t *lookupTransform) tailCallSkipReason(tail *tailCallSite) string {
	req := t.req
	if reason, ok := req.Drop[tail.SitePC]; ok {
		return cmp.Or(reason, dropped)
	}
	floor, ok := req.Stack.Frames[tail.FuncName]
	if req.Stack.perFrame() && !ok {
		return "stack floor unavailable for this function"
	}
	if !req.Stack.perFrame() {
		floor = req.Stack.LowestOffset
	}
	tail.Floor = floor
	reserve := 16
	if req.Dispatch {
		reserve = 32
	}
	if lookupSlots(floor).ctx+8-reserve < -siteFrameLimit(req.Stack) {
		return fmt.Sprintf("tail-call hook does not fit below function %q stack floor %d", tail.FuncName, floor)
	}
	return ""
}

// checkHookNames refuses a generated name that is used twice, is no
// identifier, or collides with the program's own names.
func (t *lookupTransform) checkHookNames() error {
	names, err := t.hookNames()
	if err != nil {
		return err
	}
	if err := checkStackBounds(t.insns, t.req.Stack); err != nil {
		return err
	}
	sorted := make([]string, 0, len(names))
	for name := range names {
		sorted = append(sorted, name)
	}
	sort.Strings(sorted) // report the same collision on every run
	for _, name := range sorted {
		if err := t.checkNameCollision(name); err != nil {
			return err
		}
	}
	return nil
}

// hookNames collects the name of every function the transform generates.
func (t *lookupTransform) hookNames() (map[string]bool, error) {
	req := t.req
	names := map[string]bool{}
	for _, group := range t.groups {
		if names[group.name] && !req.Dispatch {
			return nil, refuse("hook name %q is invalid or used twice", group.name)
		}
		names[group.name] = true
	}
	for _, group := range t.groups {
		if err := transformClaimExtraNames(names, group); err != nil {
			return nil, err
		}
	}
	if req.Dispatch {
		names[req.HookName] = true
	}
	for _, name := range t.reserved {
		if err := transformClaimHookName(names, name); err != nil {
			return nil, err
		}
	}
	return names, nil
}

// transformClaimExtraNames adds the names of group's miss hook and of its
// sites' wrappers to names.
func transformClaimExtraNames(names map[string]bool, group lookupGroup) error {
	extra := []string{group.missName}
	for _, site := range group.sites {
		extra = append(extra, site.Wrapper)
	}
	for _, name := range extra {
		if name == "" {
			continue
		}
		if err := transformClaimHookName(names, name); err != nil {
			return err
		}
	}
	return nil
}

// transformClaimHookName adds name to names, refusing one that is taken or
// is no identifier.
func transformClaimHookName(names map[string]bool, name string) error {
	if names[name] || !validIdent(name) {
		return refuse("hook name %q is invalid or used twice", name)
	}
	names[name] = true
	return nil
}

// checkNameCollision refuses a generated name the program already uses as a
// symbol, a BTF name or a reference.
func (t *lookupTransform) checkNameCollision(name string) error {
	if err := checkInstructionCollision(t.insns, name); err != nil {
		return err
	}
	if err := checkBTFCollision(t.types, name); err != nil {
		return err
	}
	return checkInstructionReferences(t.insns, name, func(ins *asm.Instruction) bool { _, m := t.resolve(ins); return m != nil })
}

// prepareEmitter builds the emitter around the entry's context type, which
// every hook takes.
func (t *lookupTransform) prepareEmitter() error {
	fn := btf.FuncMetadata(&t.insns[0])
	proto, ok := fn.Type.(*btf.FuncProto)
	ctxName := lookupContext(t.typ)
	if !ok || len(proto.Params) != 1 {
		return refuse("entry BTF must take one struct %s pointer", ctxName)
	}
	ctx, ok := btf.UnderlyingType(proto.Params[0].Type).(*btf.Pointer)
	if !ok {
		return refuse("entry BTF context is not a pointer")
	}
	ctxStruct, ok := btf.UnderlyingType(ctx.Target).(*btf.Struct)
	if !ok || ctxStruct.Name != ctxName {
		return refuse("entry BTF context is not struct %s", ctxName)
	}
	t.emit = lookupEmitter{insns: t.insns, req: t.req, progType: t.typ, ctxType: proto.Params[0].Type, tails: t.tails, entryName: t.entryName, tailName: t.tailName}
	return nil
}

// resplice splices the current groups into the original program.
func (t *lookupTransform) resplice() (err error) {
	t.spliced, t.hooks, err = t.emit.splice(t.groups)
	return err
}

// recheckStackLimits reads anew which stack limit the spliced program
// breaks.
func (t *lookupTransform) recheckStackLimits() (err error) {
	t.broken, err = stackLimitsBroken(t.insns, t.spliced, t.req.Stack)
	return err
}

// respliceAndRecheck splices the current groups and rechecks the stack
// limits.
func (t *lookupTransform) respliceAndRecheck() error {
	if err := t.resplice(); err != nil {
		return err
	}
	return t.recheckStackLimits()
}

// spliceWithinBranchRange makes the first splice, once more without the call
// sites when they push a branch out of range.
func (t *lookupTransform) spliceWithinBranchRange() error {
	err := t.resplice()
	// A branch the inserted code pushes out of range drops the call sites
	// first, as a broken stack limit does; fewer insertions never lengthen a
	// branch, so later splices cannot break it again.
	if overflow := (branchRangeError{}); errors.As(err, &overflow) {
		var dropped bool
		if t.groups, t.plan.skipped, dropped = dropCalls(t.groups, t.plan.skipped, overflow.reason()); dropped {
			if err := t.noCalls(); err != nil {
				return err
			}
			err = t.resplice()
		}
	}
	return err
}

// guardTailCallReachability runs probe when the spliced program introduces a
// tail-call reachability loss (see losesTailCallReachability). When the probe
// fails it keeps only the groups, and the tail-call hook, that introduce
// none.
func (t *lookupTransform) guardTailCallReachability() error {
	introduced, err := introducesTailCallReachabilityLoss(t.insns, t.spliced)
	if err != nil {
		return err
	}
	if t.probe == nil || !introduced {
		return nil
	}
	probeErr := t.probe()
	if probeErr == nil {
		return nil
	}
	reason := "kernel tail-call reachability probe did not establish safe JIT behavior: " + probeErr.Error()
	t.groups, t.plan.skipped, _ = dropCalls(t.groups, t.plan.skipped, reason)
	guardedReq := t.req
	guardedReq.TailCalls = false
	guardedEmit := t.emit
	guardedEmit.req, guardedEmit.tails = guardedReq, nil
	if t.req.Auto {
		t.groups, t.plan.skipped = dropSites(t.groups, t.plan.skipped, reason, func(site discoveredLookup) bool { return isPassSite(site) || isCallbackSite(site) })
		t.refitGroupsAfterDrop()
	}
	if err := t.keepReachabilitySafeGroups(guardedEmit, reason); err != nil {
		return err
	}
	if t.req.TailCalls {
		if guardedEmit, err = t.retryTailCallHook(guardedEmit, reason); err != nil {
			return err
		}
	}
	// Every later check reads req: without a tail hook its TailCalls
	// must say so, as when no tail call fits.
	t.emit, t.req.TailCalls = guardedEmit, guardedEmit.req.TailCalls
	if len(t.groups) == 0 && !t.emit.req.Entry && !t.emit.req.TailCalls {
		return refuse("no hook site is safe on this kernel (%d skipped): %s", t.skippedCount(), reason)
	}
	return t.resplice()
}

// spliceIntroducesReachabilityLoss reports whether emit's splice of groups
// introduces a tail-call reachability loss.
func (t *lookupTransform) spliceIntroducesReachabilityLoss(emit lookupEmitter, groups []lookupGroup) (bool, error) {
	out, _, err := emit.splice(groups)
	if err != nil {
		return false, err
	}
	return introducesTailCallReachabilityLoss(t.insns, out)
}

// keepReachabilitySafeGroups keeps, in order, each group that guardedEmit
// splices on top of the ones kept before it without a reachability loss, and
// skips the others with reason.
func (t *lookupTransform) keepReachabilitySafeGroups(guardedEmit lookupEmitter, reason string) error {
	var safe []lookupGroup
	for _, group := range t.groups {
		trial := append(slices.Clone(safe), group)
		lost, err := t.spliceIntroducesReachabilityLoss(guardedEmit, trial)
		if err != nil {
			return err
		}
		if lost {
			t.plan.skipped = skipGroup(t.plan.skipped, group, reason)
		} else {
			safe = append(safe, group)
		}
	}
	t.groups = safe
	return nil
}

// retryTailCallHook returns guardedEmit with the tail-call hook back when
// the safe groups stay safe with it; otherwise it skips the tail-call sites
// with reason and returns guardedEmit as it is.
func (t *lookupTransform) retryTailCallHook(guardedEmit lookupEmitter, reason string) (lookupEmitter, error) {
	trialEmit := guardedEmit
	trialEmit.req.TailCalls, trialEmit.tails = true, t.tails
	lost, err := t.spliceIntroducesReachabilityLoss(trialEmit, t.groups)
	if err != nil {
		return guardedEmit, err
	}
	if !lost {
		return trialEmit, nil
	}
	for _, tail := range t.tails {
		site := tail.LookupSite
		site.Reason = reason
		t.plan.skipped = append(t.plan.skipped, site)
	}
	return guardedEmit, nil
}

// fitStackLimits drops sites until the spliced program keeps the kernel's
// stack limits on call chains: the call sites, then for Auto the newer site
// kinds and the lookup groups. It refuses when a limit stays broken.
func (t *lookupTransform) fitStackLimits() error {
	// Deeper frames and the hook frames count toward the kernel's limits on
	// call chains; refuse rather than emit a program the verifier would reject.
	if err := t.recheckStackLimits(); err != nil {
		return err
	}
	if err := t.dropCallsOverLimits(); err != nil {
		return err
	}
	if err := t.dropNewSiteKindsOverStack(); err != nil {
		return err
	}
	if err := t.dropLookupGroupsOverStack(); err != nil {
		return err
	}
	if t.broken != "" {
		return refuse("%s", t.broken)
	}
	return nil
}

// dropCallsOverLimits drops call groups while a stack limit or the function
// limit is broken.
func (t *lookupTransform) dropCallsOverLimits() error {
	// Call sites go first, for every request, when a limit breaks: all of
	// them for a stack limit, and for the function limit as many call groups
	// as it takes, from the end of RetryRank's order.
	for n := funcCount(t.spliced); t.broken != "" || n > maxFuncs; n = funcCount(t.spliced) {
		dropped, wasBroken := false, t.broken != ""
		if wasBroken {
			t.groups, t.plan.skipped, dropped = dropCalls(t.groups, t.plan.skipped, t.broken)
		} else {
			reason := fmt.Sprintf("call: the program would have %d functions, more than the kernel's %d", n, maxFuncs)
			t.groups, t.plan.skipped, dropped = dropLastCalls(t.groups, t.plan.skipped, n-maxFuncs, reason)
		}
		if !dropped {
			break
		}
		if err := t.noCalls(); err != nil {
			return err
		}
		if err := t.respliceAndRecheck(); err != nil {
			return err
		}
		if wasBroken {
			break
		}
	}
	return nil
}

// dropNewSiteKindsOverStack drops, for Auto, the newer kinds of site while a
// stack limit is broken.
func (t *lookupTransform) dropNewSiteKindsOverStack() error {
	req := t.req
	// Passed-context sites go first, then callback sites, each kind at once:
	// without the first the program is the one instrumented before contexts
	// were passed down, without both the one before callbacks were supported.
	for _, drop := range newSiteKinds {
		if t.broken == "" || !req.Auto {
			continue
		}
		before := len(t.plan.skipped)
		t.groups, t.plan.skipped = dropSites(t.groups, t.plan.skipped, t.broken, drop)
		if len(t.plan.skipped) != before {
			t.refitGroupsAfterDrop()
			if len(t.groups) == 0 && !req.Entry && !req.TailCalls {
				return refuse("no lookup site fits the audited stack (%d skipped): %s", t.skippedCount(), t.broken)
			}
			if err := t.respliceAndRecheck(); err != nil {
				return err
			}
		}
	}
	return nil
}

// refitGroupsAfterDrop re-evaluates wrappers and frame limits for groups after
// dropSites shrinks them, since dropping a readOnlyArg site can flip copies(req)
// from false to true. It uses fitGroupFrame so staged newSiteKinds drops (for
// example dropping a deep callback site while keeping normal sites) still apply.
func (t *lookupTransform) refitGroupsAfterDrop() {
	kept := make([]lookupGroup, 0, len(t.groups))
	for _, group := range t.groups {
		if fit, ok, _ := t.fitGroupFrame(group); ok {
			kept = append(kept, fit)
		}
	}
	t.groups = kept
}

// dropLookupGroupsOverStack drops, for Auto, lookup groups while a stack
// limit is broken.
func (t *lookupTransform) dropLookupGroupsOverStack() error {
	req := t.req
	// Auto gives up lookups before the whole rule: first the groups that
	// reach below the base slots (the generic hook's map slot, a value copy),
	// then every lookup group, keeping the entry and tail-call hooks. Each
	// dropped site is skipped with the limit it broke. Splicing is pure, so
	// each retry starts again from insns.
	for _, keep := range []func(lookupGroup) bool{
		func(group lookupGroup) bool { return !reachesBelowBase(group, req) },
		func(lookupGroup) bool { return false },
	} {
		if t.broken == "" || !req.Auto {
			break
		}
		fewer := t.skipGroupsOverStack(keep)
		if len(fewer) == len(t.groups) {
			continue
		}
		if t.groups = fewer; len(t.groups) == 0 && !req.Entry && !req.TailCalls {
			return refuse("no lookup site fits the audited stack (%d skipped): %s", t.skippedCount(), t.broken)
		}
		if err := t.respliceAndRecheck(); err != nil {
			return err
		}
	}
	return nil
}

// skipGroupsOverStack returns the groups keep selects, and skips the others
// with the stack limit that is broken.
func (t *lookupTransform) skipGroupsOverStack(keep func(lookupGroup) bool) []lookupGroup {
	var fewer []lookupGroup
	for _, group := range t.groups {
		if keep(group) {
			fewer = append(fewer, group)
		} else {
			t.plan.skipped = skipGroup(t.plan.skipped, group, t.broken)
		}
	}
	return fewer
}

// fitFuncLimit drops, for Auto, map groups until the spliced program has no
// more functions than the kernel allows, and refuses when it still has.
func (t *lookupTransform) fitFuncLimit() error {
	// With no call group left to drop, auto drops map groups from the end of
	// RetryRank's order until the program fits, as for the stack limits.
	for n := funcCount(t.spliced); n > maxFuncs && t.req.Auto; n = funcCount(t.spliced) {
		reason := fmt.Sprintf("the program would have %d functions, more than the kernel's %d", n, maxFuncs)
		var dropped bool
		if t.groups, t.plan.skipped, dropped = dropLast(t.groups, t.plan.skipped, n-maxFuncs, reason, func(group lookupGroup) bool { return group.op != HookCall }); !dropped {
			break
		}
		if err := t.respliceAndRecheck(); err != nil {
			return err
		}
		if t.broken != "" {
			return refuse("%s", t.broken)
		}
	}
	// The hooks that remain, which may not be dropped, still count.
	if n := funcCount(t.spliced); n > maxFuncs {
		return refuse("the program would have %d functions, more than the kernel's %d", n, maxFuncs)
	}
	return nil
}

// finish refuses a program left without a hook, and fills the plan with the
// hooks and their sites in program order.
func (t *lookupTransform) finish() error {
	if len(t.hooks) == 0 {
		return refuse("no hook is left to generate (%d skipped)", t.skippedCount())
	}
	var selected []discoveredLookup
	for _, group := range t.groups {
		selected = append(selected, group.sites...)
	}
	sort.Slice(selected, func(i, j int) bool { return selected[i].SitePC < selected[j].SitePC })
	t.plan.sites, t.plan.hooks = publicLookupSites(selected), t.hooks
	return nil
}
