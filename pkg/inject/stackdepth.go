package inject

import (
	"fmt"
	"sort"
	"strings"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// Limits of the kernel's check_max_stack_depth (kernel/bpf/verifier.c), which
// walks every call chain from the entry through bpf-to-bpf calls and callback
// references (BPF_PSEUDO_FUNC loads):
//   - a subprogram other than the entry that calls bpf_tail_call must be
//     entered with less than maxCallerDepth bytes of caller frames,
//   - the frames along a chain may total at most maxCombinedStack bytes,
//   - a chain may hold at most maxCallFrames functions, the entry included.
const (
	maxCallerDepth   = 256
	maxCombinedStack = 512 // MAX_BPF_STACK
	maxCallFrames    = 8   // MAX_CALL_FRAMES
)

// frameRounding is how the selected kernel path rounds each frame's stack
// depth before summing.
type frameRounding struct {
	name  string
	round func(int) int
}

var (
	frameRounding32 = frameRounding{"32", func(n int) int { return (max(n, 1) + 31) / 32 * 32 }}
	frameRounding16 = frameRounding{"16", func(n int) int { return (n + 15) / 16 * 16 }}
)

func selectedFrameRoundings(stack StackAudit) []frameRounding {
	if stack.FrameRounding == 16 {
		return []frameRounding{frameRounding16}
	}
	return []frameRounding{frameRounding32}
}

// stackFunc is one function of a program's call graph.
type stackFunc struct {
	name     string
	depth    int // see stackCallGraph
	tailCall bool
	changed  bool  // new in the transform, or deeper than in the original
	callees  []int // deduplicated
	walk     []int // every call/reference in instruction order
}

// stackCallGraph splits insns into functions at BTF function metadata and
// links them by bpf-to-bpf calls and callback references, symbolic or
// numeric. Function 0 is the entry. Every callback reference is an edge, an
// async registration included (see checkStackLimits).
//
// Frame depths include locally tracked R10 aliases, with the audited bound
// lowest as the fallback when an alias cannot be followed (see stackFrameDepth).
func stackCallGraph(insns asm.Instructions, lowest int16) ([]stackFunc, error) {
	return stackCallGraphAudit(insns, StackAudit{LowestOffset: lowest})
}

func stackCallGraphAudit(insns asm.Instructions, audit StackAudit) ([]stackFunc, error) {
	g := indexStackFuncs(insns)
	if err := g.linkCalls(insns); err != nil {
		return nil, err
	}
	funcs, starts := g.funcs, append(g.starts, len(insns))
	for i := range funcs {
		funcs[i].depth = stackFrameDepth(insns[starts[i]:starts[i+1]], audit.floor(funcs[i].name))
	}
	return funcs, nil
}

// stackFuncIndex locates the functions of a program for stackCallGraphAudit:
// the instruction index each starts at, and the function at a raw slot or
// behind a symbol.
type stackFuncIndex struct {
	funcs    []stackFunc
	starts   []int
	byStart  map[int]int
	bySymbol map[string]int
}

// indexStackFuncs splits insns into functions at BTF function metadata; the
// first instruction starts the entry with or without it.
func indexStackFuncs(insns asm.Instructions) *stackFuncIndex {
	g := &stackFuncIndex{byStart: map[int]int{}, bySymbol: map[string]int{}}
	it := insns.Iterate()
	for it.Next() {
		fn := btf.FuncMetadata(it.Ins)
		if fn == nil && it.Offset != 0 {
			continue
		}
		g.starts = append(g.starts, it.Index)
		name := it.Ins.Symbol()
		if fn != nil {
			name = fn.Name
		}
		g.byStart[int(it.Offset)] = len(g.funcs)
		if sym := it.Ins.Symbol(); sym != "" {
			g.bySymbol[sym] = len(g.funcs)
		}
		g.funcs = append(g.funcs, stackFunc{name: name})
	}
	return g
}

// linkCalls gives each function its tail-call flag and the functions its
// bpf-to-bpf calls and callback references target.
func (g *stackFuncIndex) linkCalls(insns asm.Instructions) error {
	edges := make([]map[int]bool, len(g.funcs))
	cur := 0
	it := insns.Iterate()
	for it.Next() {
		pc, ins := int(it.Offset), it.Ins
		if i, ok := g.byStart[pc]; ok {
			cur = i
		}
		f := &g.funcs[cur]
		if ins.IsBuiltinCall() && ins.Constant == int64(asm.FnTailCall) {
			f.tailCall = true
		}
		if !ins.IsFunctionCall() && !ins.IsLoadOfFunctionPointer() {
			continue
		}
		target, ok := g.referenced(pc, ins)
		if !ok {
			return refuse("function reference at %d does not target a subprogram", pc)
		}
		f.walk = append(f.walk, target)
		if edges[cur] == nil {
			edges[cur] = map[int]bool{}
		}
		if !edges[cur][target] {
			edges[cur][target] = true
			f.callees = append(f.callees, target)
		}
	}
	return nil
}

// referenced is the function a call or a callback reference at pc targets,
// by its symbol or by its numeric offset.
func (g *stackFuncIndex) referenced(pc int, ins *asm.Instruction) (int, bool) {
	if ref := ins.Reference(); ref != "" {
		target, ok := g.bySymbol[ref]
		return target, ok
	}
	delta := int(ins.Constant)
	if ins.IsLoadOfFunctionPointer() {
		var ok bool
		if delta, ok = funcPointerDelta(ins.Constant); !ok {
			return 0, false
		}
	}
	target, ok := g.byStart[pc+1+delta]
	return target, ok
}

// stackTopoOrder lists funcs callers first. A cycle is recursion, which the
// kernel rejects.
func stackTopoOrder(funcs []stackFunc) ([]int, error) {
	const (
		open = iota + 1
		done
	)
	state := make([]int, len(funcs))
	var postorder []int
	var visit func(i int) error
	visit = func(i int) error {
		switch state[i] {
		case open:
			return refuse("recursive call through %s", funcs[i].name)
		case done:
			return nil
		}
		state[i] = open
		for _, c := range funcs[i].callees {
			if err := visit(c); err != nil {
				return err
			}
		}
		state[i] = done
		postorder = append(postorder, i)
		return nil
	}
	for i := range funcs {
		if err := visit(i); err != nil {
			return nil, err
		}
	}
	for i, j := 0, len(postorder)-1; i < j; i, j = i+1, j-1 {
		postorder[i], postorder[j] = postorder[j], postorder[i]
	}
	return postorder, nil
}

// A chainKind selects the call chains to a function that a limit is measured
// over.
type chainKind int

const (
	anyChain     chainKind = iota // every chain
	changedChain                  // the chains through a changed caller
)

// callerChain is one chain of callers above a function: their rounded frame
// bytes and count, the direct caller the chain ends with (-1 at a root), and
// which of that caller's own chains it extends.
type callerChain struct {
	bytes, frames int
	caller        int
	from          chainKind
}

// callerChains are the longest chains of callers above a function, by bytes
// and by frames (the two can differ), or none when found is false.
type callerChains struct {
	found    bool
	byBytes  callerChain
	byFrames callerChain
}

// extend adds caller, whose frame holds bytes, to from's chains and keeps
// whichever is longer. Ties keep the earlier caller.
func (cc *callerChains) extend(from callerChains, kind chainKind, caller, bytes int) {
	if !from.found {
		return
	}
	grow := func(c callerChain) callerChain {
		return callerChain{bytes: c.bytes + bytes, frames: c.frames + 1, caller: caller, from: kind}
	}
	if c := grow(from.byBytes); !cc.found || c.bytes > cc.byBytes.bytes {
		cc.byBytes = c
	}
	if c := grow(from.byFrames); !cc.found || c.frames > cc.byFrames.frames {
		cc.byFrames = c
	}
	cc.found = true
}

// stackReach is what the longest chains reach at each function of a call
// graph: reach[i][anyChain] over every chain to i, reach[i][changedChain]
// over the chains through a changed caller of i.
type stackReach struct {
	funcs []stackFunc
	reach [][2]callerChains
}

// stackChains measures funcs' call chains with each frame rounded by round.
// Callbacks count as frames under their referencing function, and a function
// no chain reaches (an exception callback, say) starts a chain of its own.
func stackChains(funcs []stackFunc, round func(int) int) (*stackReach, error) {
	order, err := stackTopoOrder(funcs)
	if err != nil {
		return nil, err
	}
	s := &stackReach{funcs: funcs, reach: make([][2]callerChains, len(funcs))}
	for i := range funcs {
		s.reach[i][anyChain] = callerChains{found: true, byBytes: callerChain{caller: -1}, byFrames: callerChain{caller: -1}}
	}
	for _, i := range order {
		f := funcs[i]
		// Below a changed function every chain counts as changed.
		pass := changedChain
		if f.changed {
			pass = anyChain
		}
		for _, c := range f.callees {
			s.reach[c][anyChain].extend(s.reach[i][anyChain], anyChain, i, round(f.depth))
			s.reach[c][changedChain].extend(s.reach[i][pass], pass, i, round(f.depth))
		}
	}
	return s, nil
}

// counted returns the chains to i that a changed chain through i is measured
// over: every chain when i itself changed, else those with a changed caller.
func (s *stackReach) counted(i int) callerChains {
	if s.funcs[i].changed {
		return s.reach[i][anyChain]
	}
	return s.reach[i][changedChain]
}

// names spells out the chain c leads to i along, root first.
func (s *stackReach) names(i int, c callerChain, byFrames bool) string {
	names := []string{s.funcs[i].name}
	for c.caller >= 0 {
		names = append([]string{s.funcs[c.caller].name}, names...)
		if next := s.reach[c.caller][c.from]; byFrames {
			c = next.byFrames
		} else {
			c = next.byBytes
		}
	}
	return strings.Join(names, " -> ")
}

// stackLimitBroken describes a limit that a changed chain of funcs breaks
// under round, or returns "". A chain is changed when it passes through a
// changed function; for the caller-depth limit, through a changed caller of
// the tail-calling function. Of the chains to a function it takes the longest
// changed one: the most caller bytes for the stack limits, the most frames for
// the frame limit.
func stackLimitBroken(funcs []stackFunc, round func(int) int) (string, error) {
	s, err := stackChains(funcs, round)
	if err != nil {
		return "", err
	}
	broken := map[string]string{}
	for i, f := range funcs {
		if callers := s.reach[i][changedChain]; i != 0 && f.tailCall && callers.found && callers.byBytes.bytes >= maxCallerDepth {
			broken["caller:"+f.name] = fmt.Sprintf("the frames calling %s (%s) total %d bytes, at or past the kernel's %d-byte caller-depth limit for a subprogram that calls bpf_tail_call",
				f.name, s.names(i, callers.byBytes, false), callers.byBytes.bytes, maxCallerDepth)
		}
		counted := s.counted(i)
		if !counted.found {
			continue
		}
		if total := counted.byBytes.bytes + round(f.depth); total > maxCombinedStack {
			broken["combined:"+f.name] = fmt.Sprintf("the call chain %s uses %d bytes of stack, past the kernel's %d-byte combined limit",
				s.names(i, counted.byBytes, false), total, maxCombinedStack)
		}
		if count := counted.byFrames.frames + 1; count > maxCallFrames {
			broken["frames:"+f.name] = fmt.Sprintf("the call chain %s is %d frames deep, past the kernel's %d-frame limit",
				s.names(i, counted.byFrames, true), count, maxCallFrames)
		}
	}
	if len(broken) == 0 {
		return "", nil
	}
	keys := make([]string, 0, len(broken))
	for key := range broken {
		keys = append(keys, key)
	}
	sort.Strings(keys) // report the same limit on every run
	return broken[keys[0]], nil
}

// checkStackLimits refuses when out, the transformed program, breaks one of
// check_max_stack_depth's limits on a call chain the transform made deeper.
// The transform deepens frames to its spill slots and adds its hooks as frames
// called from each function holding a site, so a program the kernel accepted
// can cross the caller-depth limit of a tail-calling subprogram, the combined
// 512-byte stack, or the 8-frame call depth.
//
// Depths come from instructions, not from the verifier's walk, so they can
// overstate what the kernel counts: a store behind a branch the verifier
// never takes still deepens its function. An original chain past a limit is
// therefore no evidence that the kernel tolerates it, and only a chain the
// transform left unchanged may stay past a limit. A function is changed when
// it is new (a hook), reaches deeper than in the original, or reaches below
// the audited bound. That last check ensures new slots count even if an
// unused pointer formation overstates the original frame's actual depth.
// Every original direct reference respects the audit (checkStackBound).
// Each limit is checked under each kernel frame rounding. lowest is the
// audited fallback bound for aliases stackFrameDepth cannot follow.
//
// The model stays conservative in three known ways, each of which can only
// refuse a program the kernel would load, never accept one it rejects. The
// rewriter does not know the target kernel, so it keeps to what holds on
// every one from 6.1 on:
//   - An alias that stackFrameDepth cannot follow is charged the audited
//     bound. This includes stack-pointer spills, variable offsets, aliases
//     crossing basic-block boundaries, and stack arguments to unknown helpers
//     or BPF/kfunc calls. Those calls may access below the passed pointer,
//     growing its owner's frame; the audit covers that by contract.
//   - An async callback (bpf_timer_set_callback, and the kfuncs
//     bpf_wq_set_callback_impl and bpf_task_work_schedule_*) is walked under
//     the chain that registers it. The kernel marks a callback is_async_cb
//     only in do_check, when it analyzes the registering call
//     (__check_func_call); check_max_stack_depth then skips a reference to
//     a marked callback (6.1) or walks it as a root of its own instead (6.6
//     on, and the 6.1 stable branch). A registration behind a branch the
//     verifier proves dead by value is never analyzed, so its callback stays
//     unmarked and check_max_stack_depth, which runs before
//     opt_remove_dead_code, walks the reference as a plain call with the
//     callback's frames counted (at their unverified depth, 0 before
//     rounding). The instruction shape cannot tell a live registration from
//     a dead one, so dropping the edge on shape alone accepted a program
//     6.1 and 6.6 reject (a live 448-byte entry, a dead registration and
//     cb -> sub: 448+32+32 originally, 480+32+32 once the entry spills).
//   - The frame count never restarts. 7.1 restarts it at a global function
//     (check_max_stack_depth_subprog: `frame = bpf_subprog_is_global(env,
//     idx) ? 0 : frame + 1`), but 6.1 through 7.0 count every frame of the
//     chain (`frame++`), so a chain over eight frames through a global
//     function loads on 7.1 and is rejected on every earlier kernel. An
//     opt-in would move that decision to the caller for little gain, since
//     the limit binds only on chains eight frames deep.
//
// The split into changed and unchanged chains matters only where an original
// chain can stay unchanged: in the single-site Transform, and for an
// exception callback or other root no chain from the entry reaches. The
// lookup transform always deepens the entry (its ctx spill lies below the
// audited bound), so every chain from the entry counts as changed.
func checkStackLimits(in, out asm.Instructions, stack StackAudit) error {
	broken, err := stackLimitsBroken(in, out, stack)
	if err != nil {
		return err
	}
	if broken != "" {
		return refuse("%s", broken)
	}
	return nil
}

// stackLimitsBroken is checkStackLimits' limit description without the
// ErrRefused prefix, or "" when out keeps every limit; Auto uses it as a
// skip reason.
func stackLimitsBroken(in, out asm.Instructions, stack StackAudit) (string, error) {
	before, err := stackCallGraphAudit(in, stack)
	if err != nil {
		return "", err
	}
	after, err := stackCallGraphAudit(out, stack)
	if err != nil {
		return "", err
	}
	depth := map[string]int{}
	for _, f := range before {
		if _, dup := depth[f.name]; dup {
			depth[f.name] = -1 // ambiguous: every match counts as changed
			continue
		}
		depth[f.name] = f.depth
	}
	for i := range after {
		d, ok := depth[after[i].name]
		after[i].changed = !ok || d < 0 || after[i].depth > d || after[i].depth > -int(stack.floor(after[i].name))
	}
	for _, r := range selectedFrameRoundings(stack) {
		broken, err := stackLimitBroken(after, r.round)
		if err != nil {
			return "", err
		}
		if broken != "" {
			return fmt.Sprintf("after the transform %s (frames rounded to %s bytes)", broken, r.name), nil
		}
	}
	return "", nil
}
