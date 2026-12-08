package inject

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/cilium/ebpf/asm"
	"github.com/takehaya/bpf-ninja/pkg/injectcheck"
)

var ErrCheckerNotApplicable = errors.New("checker not applicable")

func isIndirectJump(ins *asm.Instruction) bool {
	return ins.OpCode.Class().IsJump() && ins.OpCode.JumpOp() == asm.Ja && ins.OpCode.Source() == asm.RegSource
}

// IndirectJump returns the raw slot of the first BPF_JA|BPF_X instruction.
func IndirectJump(insns asm.Instructions) (int, bool) {
	for it := insns.Iterate(); it.Next(); {
		if isIndirectJump(it.Ins) {
			return int(it.Offset), true
		}
	}
	return 0, false
}

// BuildLookupTargets builds the checker's trusted target binding from the
// rewrite plan and generated hook symbols, never from transformed call targets.
func BuildLookupTargets(out asm.Instructions, hooks []LookupHook) ([]injectcheck.SiteTarget, error) {
	for i, ins := range out {
		if ins.OpCode.Class().IsJump() && ins.OpCode.JumpOp() == asm.Call && ins.OpCode.Source() == asm.RegSource {
			return nil, fmt.Errorf("%w: cannot pair indirect callx at instruction %d", ErrCheckerNotApplicable, i)
		}
	}
	starts, err := generatedHookStarts(out, hooks)
	if err != nil {
		return nil, err
	}

	set := lookupTargetSet{targets: make([]injectcheck.SiteTarget, 0), seen: map[lookupTargetKey]bool{}}
	for _, hook := range hooks {
		if err := set.addHook(hook, starts[hook.Name]); err != nil {
			return nil, err
		}
	}
	targets := set.targets
	sort.Slice(targets, func(i, j int) bool {
		if targets[i].Site != targets[j].Site {
			return targets[i].Site < targets[j].Site
		}
		return targets[i].When < targets[j].When
	})
	return targets, nil
}

// generatedHookStarts finds the instruction that carries each hook's symbol.
// Every hook name must label exactly one instruction of out.
func generatedHookStarts(out asm.Instructions, hooks []LookupHook) (map[string]int, error) {
	wanted := map[string]bool{}
	for _, hook := range hooks {
		wanted[hook.Name] = true
	}
	starts := map[string]int{}
	for i, ins := range out {
		name := ins.Symbol()
		if !wanted[name] {
			continue
		}
		if _, exists := starts[name]; exists {
			return nil, fmt.Errorf("inject: duplicate generated hook symbol %q", name)
		}
		starts[name] = i
	}
	// In the order of hooks, so that the error names the same hook on every
	// run.
	for _, hook := range hooks {
		if _, ok := starts[hook.Name]; !ok {
			return nil, fmt.Errorf("inject: generated hook symbol %q not found", hook.Name)
		}
	}
	return starts, nil
}

// lookupTargetKey is what tells two targets apart: one site may have one
// target per condition.
type lookupTargetKey struct {
	site int
	when injectcheck.TargetWhen
}

// lookupTargetSet collects the targets of BuildLookupTargets in hook order.
type lookupTargetSet struct {
	targets []injectcheck.SiteTarget
	seen    map[lookupTargetKey]bool
}

// add appends target, unless its site already has one for the same condition.
func (set *lookupTargetSet) add(target injectcheck.SiteTarget) error {
	key := lookupTargetKey{target.Site, target.When}
	if set.seen[key] {
		return fmt.Errorf("inject: duplicate target site=%d when=%s", target.Site, target.When)
	}
	set.seen[key] = true
	set.targets = append(set.targets, target)
	return nil
}

// addHook adds the targets of one hook, whose symbol is at instruction start:
// one for the program's entry, or one for each of the hook's sites.
func (set *lookupTargetSet) addHook(hook LookupHook, start int) error {
	when, err := hookTargetWhen(hook)
	if err != nil {
		return err
	}
	if hook.Kind == HookEntry {
		return set.add(injectcheck.SiteTarget{Site: -1, When: when, Hook: start})
	}
	for _, site := range hook.Sites {
		target, err := hookSiteTarget(hook, site, when, start)
		if err != nil {
			return err
		}
		if err := set.add(target); err != nil {
			return err
		}
	}
	return nil
}

// hookSiteTarget is the target of hook at one of its sites: where the site
// finds the context and which arguments the hook takes there.
func hookSiteTarget(hook LookupHook, site LookupSite, when injectcheck.TargetWhen, start int) (injectcheck.SiteTarget, error) {
	ctx, err := targetCtxSource(site)
	if err != nil {
		return injectcheck.SiteTarget{}, err
	}
	target := injectcheck.SiteTarget{Site: site.InstructionIndex, When: when, Hook: start, Ctx: ctx, Args: lookupHookArgs(hook, when)}
	if hook.Kind == HookCall {
		// The two call argument lists (injectcheck's callABIs).
		target.Args = []injectcheck.ArgRole{injectcheck.ArgCtx, injectcheck.ArgSite, injectcheck.ArgRet}
		if hook.ArgReg != 0 {
			target.Args = []injectcheck.ArgRole{injectcheck.ArgCtx, injectcheck.ArgSite, injectcheck.ArgArg, injectcheck.ArgRet}
		}
		target.ArgReg = hook.ArgReg
	}
	if hook.SiteArg && target.Args != nil {
		target.SitePC = int32(site.SitePC)
	}
	return target, nil
}

// hookTargetWhen is the condition under which the checker expects hook's
// call: always for an entry, tail-call or call hook, a lookup result for a
// lookup hook (a hit when unset), and an error or any result for another map
// call's hook.
func hookTargetWhen(hook LookupHook) (injectcheck.TargetWhen, error) {
	when := injectcheck.TargetWhen(hook.When)
	switch {
	case hook.Kind == HookEntry || hook.Kind == HookTailCall || hook.Kind == HookCall:
		when = injectcheck.TargetAny
	case hook.Kind == HookLookup && when == "":
		when = injectcheck.TargetHit
	case hook.Kind == HookLookup && (when == injectcheck.TargetHit || when == injectcheck.TargetMiss || when == injectcheck.TargetAny):
	case hook.Kind != HookLookup && (when == injectcheck.TargetError || when == injectcheck.TargetAny):
	default:
		return "", fmt.Errorf("inject: invalid target condition %q for %s hook %q", hook.When, hook.Kind, hook.Name)
	}
	return when, nil
}

// lookupHookArgs is the argument list a lookup hook takes (see genericHook and
// lookupHook): a typed miss hook has no value, a generic or Dispatch one
// adds the map.
func lookupHookArgs(hook LookupHook, when injectcheck.TargetWhen) []injectcheck.ArgRole {
	if hook.Kind != HookLookup {
		return nil
	}
	list := []injectcheck.ArgRole{injectcheck.ArgCtx}
	if hook.SiteArg {
		list = append(list, injectcheck.ArgSite)
	}
	list = append(list, injectcheck.ArgKey)
	switch {
	case hook.Generic || hook.Dispatch:
		list = append(list, injectcheck.ArgValue, injectcheck.ArgMap)
	case when != injectcheck.TargetMiss:
		list = append(list, injectcheck.ArgValue)
	}
	return list
}

// targetCtxSource parses a site's CtxSource into the checker's premise about
// where the context is at the site; nil is the entry's R1.
func targetCtxSource(site LookupSite) (*injectcheck.CtxSource, error) {
	var param, arg int
	if n, err := fmt.Sscanf(site.CtxSource, "callback:r%d:fp%d", &param, &arg); err == nil && n == 2 &&
		arg >= -512 && arg <= -8 && fmt.Sprintf("callback:r%d:fp%d", param, arg) == site.CtxSource {
		return &injectcheck.CtxSource{Param: param, Arg: int16(arg)}, nil
	}
	if chain, ok := strings.CutPrefix(site.CtxSource, "pass:"); ok {
		return passCtxPremise(site, chain)
	}
	switch {
	case site.CtxSource == "" || site.CtxSource == "entry":
		return nil, nil
	case len(site.CtxSource) == 2 && site.CtxSource[0] == 'r':
		reg, err := strconv.Atoi(site.CtxSource[1:])
		if err == nil && reg >= int(asm.R6) && reg <= int(asm.R9) {
			return &injectcheck.CtxSource{Reg: reg}, nil
		}
	case strings.HasPrefix(site.CtxSource, "fp-"):
		off, err := strconv.ParseInt(site.CtxSource[2:], 10, 16)
		if err == nil && off <= -8 && off >= -512 && off%8 == 0 {
			return &injectcheck.CtxSource{Slot: int16(off)}, nil
		}
	}
	return nil, fmt.Errorf("inject: invalid context source %q at site %d", site.CtxSource, site.InstructionIndex)
}

// passCtxPremise parses a passCtxSource chain: rN@START, or saved-rN@START for
// a function that saves its own context parameter.
func passCtxPremise(site LookupSite, chain string) (*injectcheck.CtxSource, error) {
	ctx := &injectcheck.CtxSource{}
	for _, part := range strings.Split(chain, ",") {
		var frame injectcheck.PassFrame
		text, saved := strings.CutPrefix(part, "saved-")
		n, err := fmt.Sscanf(text, "r%d@%d", &frame.Reg, &frame.Start)
		frame.Saved = saved
		if err != nil || n != 2 || fmt.Sprintf("r%d@%d", frame.Reg, frame.Start) != text || frame.Reg < int(asm.R1) || frame.Reg > int(asm.R5) || frame.Start <= 0 {
			return nil, fmt.Errorf("inject: invalid context source %q at site %d", site.CtxSource, site.InstructionIndex)
		}
		ctx.Pass = append(ctx.Pass, frame)
	}
	return ctx, nil
}
