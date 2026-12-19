package inject

import (
	"slices"

	"github.com/cilium/ebpf/asm"
)

const maxExactAsyncCallbacks = 6

// losesTailCallReachability models the buggy check_max_stack_depth_subprog
// walk which replaces the local flag on callee entry but doesn't restore it,
// and reports whether any reachable function loses its tail-call reachability
// mark.
func losesTailCallReachability(insns asm.Instructions) (bool, error) {
	p, err := buildTailCallProgram(insns)
	if err != nil || p == nil {
		return false, err
	}
	return slices.Contains(p.lossForSkip(nil), true), nil
}

type tailEdge struct {
	target     int
	pseudoFunc bool
}

type tailCallProgram struct {
	funcs      []stackFunc
	rawEdges   [][]tailEdge
	mayBeAsync []bool
	order      []int // callers-first topological order of the full graph
}

func scanTailEdges(g *stackFuncIndex, insns asm.Instructions) ([][]tailEdge, []bool, []bool, bool, error) {
	n := len(g.funcs)
	rawEdges := make([][]tailEdge, n)
	hasAsyncReg := make([]bool, n)
	hasFuncCall := make([]bool, n)
	progHasAsyncReg := false

	cur := 0
	for it := insns.Iterate(); it.Next(); {
		pc, ins := int(it.Offset), it.Ins
		if i, ok := g.byStart[pc]; ok {
			cur = i
		}
		if ins.IsBuiltinCall() {
			switch asm.BuiltinFunc(ins.Constant) {
			case asm.FnTailCall:
				g.funcs[cur].tailCall = true
			case asm.FnTimerSetCallback:
				hasAsyncReg[cur], progHasAsyncReg = true, true
			}
		} else if ins.IsKfuncCall() {
			hasAsyncReg[cur], progHasAsyncReg = true, true
		}
		if ins.IsFunctionCall() {
			hasFuncCall[cur] = true
		}
		if !ins.IsFunctionCall() && !ins.IsLoadOfFunctionPointer() {
			continue
		}
		target, ok := g.referenced(pc, ins)
		if !ok {
			return nil, nil, nil, false, refuse("function reference at %d does not target a subprogram", pc)
		}
		rawEdges[cur] = append(rawEdges[cur], tailEdge{target: target, pseudoFunc: ins.IsLoadOfFunctionPointer()})
	}
	return rawEdges, hasAsyncReg, hasFuncCall, progHasAsyncReg, nil
}

func findAsyncCallbacks(rawEdges [][]tailEdge, hasAsyncReg, hasFuncCall []bool, progHasAsyncReg bool) []bool {
	mayBeAsync := make([]bool, len(rawEdges))
	if !progHasAsyncReg {
		return mayBeAsync
	}
	for i, edges := range rawEdges {
		if !hasAsyncReg[i] && !hasFuncCall[i] {
			continue
		}
		for _, e := range edges {
			if e.pseudoFunc && e.target > 0 {
				mayBeAsync[e.target] = true
			}
		}
	}
	return mayBeAsync
}

func buildTailCallProgram(insns asm.Instructions) (*tailCallProgram, error) {
	g := indexStackFuncs(insns)
	rawEdges, hasAsyncReg, hasFuncCall, progHasAsyncReg, err := scanTailEdges(g, insns)
	if err != nil {
		return nil, err
	}
	if len(g.funcs) == 0 {
		return nil, nil
	}
	p := &tailCallProgram{
		funcs:      g.funcs,
		rawEdges:   rawEdges,
		mayBeAsync: findAsyncCallbacks(rawEdges, hasAsyncReg, hasFuncCall, progHasAsyncReg),
	}
	order, err := stackTopoOrder(p.filteredFuncs(nil))
	if err != nil {
		return nil, err
	}
	p.order = order
	return p, nil
}

func (p *tailCallProgram) filteredFuncs(skip []bool) []stackFunc {
	out := make([]stackFunc, len(p.funcs))
	for i, f := range p.funcs {
		out[i].name = f.name
		out[i].tailCall = f.tailCall
		edges := p.rawEdges[i]
		seen := make(map[int]bool, len(edges))
		for _, e := range edges {
			if e.pseudoFunc && skip != nil && skip[e.target] {
				continue
			}
			out[i].walk = append(out[i].walk, e.target)
			if !seen[e.target] {
				seen[e.target] = true
				out[i].callees = append(out[i].callees, e.target)
			}
		}
	}
	return out
}

func (p *tailCallProgram) lossForSkip(skip []bool) []bool {
	funcs := p.filteredFuncs(skip)
	reachable := reachableFromEntry(funcs)
	want := tailCallWant(funcs, p.order)
	if !want[0] {
		return make([]bool, len(funcs))
	}
	marked := simulateBuggyTailWalk(funcs, p.order, reachable)
	lost := make([]bool, len(funcs))
	for i := range funcs {
		lost[i] = reachable[i] && want[i] && !marked[i]
	}
	return lost
}

// lossBounds computes sound O(V+E) may/must loss bounds across all 2^K
// live/dead assignments of mayBeAsync callbacks: mustLose[i] holds only when
// function i loses reachability under every assignment, and mayLose[i] holds
// whenever function i can lose reachability under some assignment.
func (p *tailCallProgram) lossBounds(optional []bool) (mustLose, mayLose []bool) {
	full := p.filteredFuncs(nil)
	mand := p.filteredFuncs(optional)
	mayReach := reachableFromEntry(full)
	mustReach := reachableFromEntry(mand)
	mayWant := tailCallWant(full, p.order)
	mustWant := tailCallWant(mand, p.order)
	maySubtree, mustSubtree := p.markBounds(optional)

	n := len(p.funcs)
	mustLose = make([]bool, n)
	mayLose = make([]bool, n)
	for i, f := range p.funcs {
		mayMark := f.tailCall || (mayReach[i] && maySubtree[i])
		mustMark := f.tailCall || (mustReach[i] && mustSubtree[i])
		mustLose[i] = mustReach[i] && mustWant[i] && !mayMark
		mayLose[i] = mayReach[i] && mayWant[i] && !mustMark
	}
	return mustLose, mayLose
}

func (p *tailCallProgram) markBounds(optional []bool) (maySubtree, mustSubtree []bool) {
	n := len(p.funcs)
	mayEnd := make([]bool, n)
	mustEnd := make([]bool, n)
	maySubtree = make([]bool, n)
	mustSubtree = make([]bool, n)
	for idx := len(p.order) - 1; idx >= 0; idx-- {
		i := p.order[idx]
		edges := p.rawEdges[i]
		mayE, mustE, allOpt := false, true, true
		for r := len(edges) - 1; r >= 0; r-- {
			e := edges[r]
			mayE = mayE || mayEnd[e.target]
			mustE = mustE && mustEnd[e.target]
			if !e.pseudoFunc || !optional[e.target] {
				allOpt = false
				break
			}
		}
		if allOpt {
			own := i > 0 && p.funcs[i].tailCall
			mayE = mayE || own
			mustE = mustE && own
		}
		mayEnd[i], mustEnd[i] = mayE, mustE
		mayS, mustS := mayE, mustE
		for _, e := range edges {
			if maySubtree[e.target] {
				mayS = true
			}
			if (!e.pseudoFunc || !optional[e.target]) && mustSubtree[e.target] {
				mustS = true
			}
		}
		maySubtree[i], mustSubtree[i] = mayS, mustS
	}
	return maySubtree, mustSubtree
}

func reachableFromEntry(funcs []stackFunc) []bool {
	reachable := make([]bool, len(funcs))
	stack := []int{0}
	reachable[0] = true
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, callee := range funcs[cur].callees {
			if !reachable[callee] {
				reachable[callee] = true
				stack = append(stack, callee)
			}
		}
	}
	return reachable
}

// tailCallWant computes bottom-up (reverse topological order, since order is
// callers-first) which functions can reach a bpf_tail_call.
func tailCallWant(funcs []stackFunc, order []int) []bool {
	want := make([]bool, len(funcs))
	for idx := len(order) - 1; idx >= 0; idx-- {
		i := order[idx]
		if funcs[i].tailCall {
			want[i] = true
			continue
		}
		for _, callee := range funcs[i].callees {
			if want[callee] {
				want[i] = true
				break
			}
		}
	}
	return want
}

// simulateBuggyTailWalk evaluates the buggy check_max_stack_depth_subprog walk
// in O(V+E) time using reverse topological order. Each callee entry overwrites
// the shared local flag with funcs[callee].tailCall, so the value of local on
// exit from walk(i) depends only on the last callee in funcs[i].walk, and a
// reachable function gets marked iff its own tailCall is true or any node in
// its walk-subtree exits with local == true.
func simulateBuggyTailWalk(funcs []stackFunc, order []int, reachable []bool) []bool {
	n := len(funcs)
	endLocal := make([]bool, n)
	subtreeMarks := make([]bool, n)
	for idx := len(order) - 1; idx >= 0; idx-- {
		i := order[idx]
		w := funcs[i].walk
		if len(w) == 0 {
			endLocal[i] = i > 0 && funcs[i].tailCall
		} else {
			endLocal[i] = endLocal[w[len(w)-1]]
		}
		m := endLocal[i]
		for _, callee := range w {
			if subtreeMarks[callee] {
				m = true
				break
			}
		}
		subtreeMarks[i] = m
	}
	marked := make([]bool, n)
	for i := range funcs {
		marked[i] = funcs[i].tailCall || (reachable[i] && subtreeMarks[i])
	}
	return marked
}

// matchOriginalFuncs maps each function in before to its corresponding index
// in after, plus a mask of matched indices in after.
func matchOriginalFuncs(before, after []stackFunc) ([]int, []bool) {
	mapped := make([]int, len(before))
	for i := range mapped {
		mapped[i] = -1
	}
	matchedAfter := make([]bool, len(after))
	if shift := len(after) - len(before); shift >= 0 {
		allMatch := true
		for i := range before {
			j := i + shift
			if i == 0 {
				j = 0
			}
			if before[i].name != after[j].name {
				allMatch = false
				break
			}
		}
		if allMatch {
			for i := range before {
				j := i + shift
				if i == 0 {
					j = 0
				}
				mapped[i] = j
				matchedAfter[j] = true
			}
			return mapped, matchedAfter
		}
	}
	afterByName := make(map[string][]int, len(after))
	for j, f := range after {
		afterByName[f.name] = append(afterByName[f.name], j)
	}
	seen := make(map[string]int, len(before))
	for i, f := range before {
		occ := seen[f.name]
		seen[f.name] = occ + 1
		if occ < len(afterByName[f.name]) {
			j := afterByName[f.name][occ]
			mapped[i] = j
			matchedAfter[j] = true
		}
	}
	return mapped, matchedAfter
}

type asyncPair struct {
	beforeIdx int
	afterIdx  int
}

func collectAsyncPairs(before, after *tailCallProgram, mapped []int, matchedAfter []bool) []asyncPair {
	var pairs []asyncPair
	for i := range before.funcs {
		j := mapped[i]
		if before.mayBeAsync[i] || (j >= 0 && after.mayBeAsync[j]) {
			pairs = append(pairs, asyncPair{beforeIdx: i, afterIdx: j})
		}
	}
	for j := range after.funcs {
		if !matchedAfter[j] && after.mayBeAsync[j] {
			pairs = append(pairs, asyncPair{beforeIdx: -1, afterIdx: j})
		}
	}
	return pairs
}

func hasNewLoss(beforeLost, afterLost []bool, mapped []int, matchedAfter []bool) bool {
	return hasNewLossOutside(beforeLost, afterLost, mapped, matchedAfter, nil)
}

func hasNewLossOutside(beforeLost, afterLost []bool, mapped []int, matchedAfter, unchanged []bool) bool {
	for i := range beforeLost {
		if unchanged != nil && unchanged[i] {
			continue
		}
		if j := mapped[i]; j >= 0 && !beforeLost[i] && afterLost[j] {
			return true
		}
	}
	for j := range afterLost {
		if !matchedAfter[j] && afterLost[j] {
			return true
		}
	}
	return false
}

const (
	tailEdgeOptional  uint8 = 1
	tailEdgeMandatory uint8 = 2
)

func hasMandatoryEdge(edges []tailEdge, opt []bool) bool {
	for _, e := range edges {
		if !e.pseudoFunc || !opt[e.target] {
			return true
		}
	}
	return false
}

func sameOptionalTargets(eb, ea []tailEdge, mapped []int) bool {
	want := make(map[int]bool, len(eb))
	for _, e := range eb {
		t := mapped[e.target]
		if t < 0 {
			return false
		}
		want[t] = true
	}
	got := make(map[int]bool, len(ea))
	for _, e := range ea {
		if !want[e.target] {
			return false
		}
		got[e.target] = true
	}
	return len(got) == len(want)
}

func mayWantEdgeKinds(edges []tailEdge, mayWant, opt []bool) map[int]uint8 {
	out := map[int]uint8{}
	for _, e := range edges {
		if !mayWant[e.target] {
			continue
		}
		kind := tailEdgeMandatory
		if e.pseudoFunc && opt[e.target] {
			kind = tailEdgeOptional
		}
		if kind > out[e.target] {
			out[e.target] = kind
		}
	}
	return out
}

func sameMayWantEdges(kb, ka map[int]uint8, mapped []int, same []bool) bool {
	if len(kb) != len(ka) {
		return false
	}
	for tb, kind := range kb {
		ta := mapped[tb]
		if ta < 0 || ka[ta] != kind || !same[tb] {
			return false
		}
	}
	return true
}

// sameTailSubgraph reports, for each function i in before, whether i's
// tail-call-relevant subgraph is equivalent to mapped[i]'s in after across
// every live/dead async callback assignment.
func sameTailSubgraph(before, after *tailCallProgram, mayWantBefore, mayWantAfter, optBefore, optAfter []bool, mapped []int) []bool {
	same := make([]bool, len(before.funcs))
	for idx := len(before.order) - 1; idx >= 0; idx-- {
		i := before.order[idx]
		j := mapped[i]
		if j < 0 || before.funcs[i].tailCall != after.funcs[j].tailCall || mayWantBefore[i] != mayWantAfter[j] {
			continue
		}
		if !mayWantBefore[i] {
			same[i] = true
			continue
		}
		if i > 0 && before.funcs[i].tailCall {
			mandB := hasMandatoryEdge(before.rawEdges[i], optBefore)
			mandA := hasMandatoryEdge(after.rawEdges[j], optAfter)
			if mandB != mandA || (!mandB && !sameOptionalTargets(before.rawEdges[i], after.rawEdges[j], mapped)) {
				continue
			}
		}
		kb := mayWantEdgeKinds(before.rawEdges[i], mayWantBefore, optBefore)
		ka := mayWantEdgeKinds(after.rawEdges[j], mayWantAfter, optAfter)
		same[i] = sameMayWantEdges(kb, ka, mapped, same)
	}
	return same
}

type incomingTailEdge struct {
	from int
	kind uint8
}

// noNewReachFromEntry reports, for each function i in before, whether every
// path from entry 0 to mapped[i] in after (along tail-call-reaching edges) is
// already present in before with at least as strong non-optionality, so
// reachable_after[mapped[i]] implies reachable_before[i] under every async
// callback assignment.
func noNewReachFromEntry(before, after *tailCallProgram, mayWantBefore, mayWantAfter, optBefore, optAfter []bool, mapped []int) []bool {
	origOfAfter := make([]int, len(after.funcs))
	for j := range origOfAfter {
		origOfAfter[j] = -1
	}
	for i, j := range mapped {
		if j >= 0 {
			origOfAfter[j] = i
		}
	}
	kb := make([]map[int]uint8, len(before.funcs))
	for i := range before.funcs {
		kb[i] = mayWantEdgeKinds(before.rawEdges[i], mayWantBefore, optBefore)
	}
	inAfter := make([][]incomingTailEdge, len(after.funcs))
	for u := range after.funcs {
		for dst, kind := range mayWantEdgeKinds(after.rawEdges[u], mayWantAfter, optAfter) {
			inAfter[dst] = append(inAfter[dst], incomingTailEdge{from: u, kind: kind})
		}
	}
	noNew := make([]bool, len(before.funcs))
	noNew[0] = true
	for _, j := range after.order {
		if j == 0 || !mayWantAfter[j] {
			continue
		}
		i := origOfAfter[j]
		if i < 0 {
			continue
		}
		ok := true
		for _, in := range inAfter[j] {
			origU := origOfAfter[in.from]
			if origU < 0 || !noNew[origU] {
				ok = false
				break
			}
			kindB := kb[origU][i]
			if kindB != tailEdgeMandatory && (kindB != tailEdgeOptional || in.kind != tailEdgeOptional) {
				ok = false
				break
			}
		}
		noNew[i] = ok
	}
	return noNew
}

func introducesTailCallReachabilityLoss(original, transformed asm.Instructions) (bool, error) {
	before, err := buildTailCallProgram(original)
	if err != nil {
		return false, err
	}
	after, err := buildTailCallProgram(transformed)
	if err != nil || before == nil || after == nil {
		return false, err
	}
	mapped, matchedAfter := matchOriginalFuncs(before.funcs, after.funcs)
	pairs := collectAsyncPairs(before, after, mapped, matchedAfter)
	if len(pairs) == 0 {
		return hasNewLoss(before.lossForSkip(nil), after.lossForSkip(nil), mapped, matchedAfter), nil
	}
	if len(pairs) <= maxExactAsyncCallbacks {
		return introducesLossExact(before, after, pairs, mapped, matchedAfter), nil
	}
	return introducesLossBounds(before, after, pairs, mapped, matchedAfter), nil
}

func introducesLossExact(before, after *tailCallProgram, pairs []asyncPair, mapped []int, matchedAfter []bool) bool {
	skipBefore := make([]bool, len(before.funcs))
	skipAfter := make([]bool, len(after.funcs))
	for mask := range 1 << len(pairs) {
		clear(skipBefore)
		clear(skipAfter)
		for bit, pair := range pairs {
			if mask&(1<<bit) == 0 {
				continue
			}
			if pair.beforeIdx >= 0 {
				skipBefore[pair.beforeIdx] = true
			}
			if pair.afterIdx >= 0 {
				skipAfter[pair.afterIdx] = true
			}
		}
		if hasNewLoss(before.lossForSkip(skipBefore), after.lossForSkip(skipAfter), mapped, matchedAfter) {
			return true
		}
	}
	return false
}

func introducesLossBounds(before, after *tailCallProgram, pairs []asyncPair, mapped []int, matchedAfter []bool) bool {
	optBefore := make([]bool, len(before.funcs))
	optAfter := make([]bool, len(after.funcs))
	for _, pair := range pairs {
		if pair.beforeIdx >= 0 {
			optBefore[pair.beforeIdx] = true
		}
		if pair.afterIdx >= 0 {
			optAfter[pair.afterIdx] = true
		}
	}
	mayWantBefore := tailCallWant(before.filteredFuncs(nil), before.order)
	mayWantAfter := tailCallWant(after.filteredFuncs(nil), after.order)
	same := sameTailSubgraph(before, after, mayWantBefore, mayWantAfter, optBefore, optAfter, mapped)
	noNew := noNewReachFromEntry(before, after, mayWantBefore, mayWantAfter, optBefore, optAfter, mapped)
	unchanged := make([]bool, len(before.funcs))
	for i := range unchanged {
		unchanged[i] = same[i] && noNew[i]
	}
	mustLoseBefore, _ := before.lossBounds(optBefore)
	_, mayLoseAfter := after.lossBounds(optAfter)
	return hasNewLossOutside(mustLoseBefore, mayLoseAfter, mapped, matchedAfter, unchanged)
}
