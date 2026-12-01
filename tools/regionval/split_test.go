package regionval

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// Shared runs: the inserted code between two adjacent helper calls, and the
// code before a call that starts its function, have no mark where the first
// window ends. The layout tries the cuts and keeps one where both windows
// validate.

var resultHook = []a{movi(0, 0).begins("hook"), exit()}

// adjacentCalls: helper 5 right before helper 7, both hooked. The run
// T[3:10] holds the postlude of 5 (a result hook) and the prelude of 7 (it
// saves r1 for 7's hook). Slots: ctx -24, result -32, saved r1 -40.
func adjacentCalls() pair {
	return pair{
		o: []a{mov(6, 1).begins("main"), helper(5), helper(7), exit()},
		t: slices.Concat([]a{
			stx(-24, 1).begins("main"), // prologue
			mov(6, 1),
			helper(5),
			stx(-32, 0), ldx(1, -24), movw(2, 1), mov(3, 0), call("hook"), ldx(0, -32), // T3-T8
			stx(-40, 1), // T9
			helper(7),
			stx(-32, 0), ldx(1, -24), movw(2, 2), ldx(3, -40), mov(4, 0), call("hook"), ldx(0, -32),
			exit(),
		}, resultHook),
		kappa: []int{1, 2, 10, 18}, floor: -16,
	}
}

// startCall: the entry function starts with helper 5. The run T[0:5] holds
// the entry prologue (ctx spill, an entry hook, r1 restored) and the
// prelude of 5 (it saves r2 for 5's hook).
func startCall() pair {
	return pair{
		o: []a{helper(5).begins("main"), exit()},
		t: slices.Concat([]a{
			stx(-24, 1).begins("main"), movw(2, 0), call("hook"), ldx(1, -24), // T0-T3
			stx(-40, 2), // T4
			helper(5),
			stx(-32, 0), ldx(1, -24), movw(2, 1), ldx(3, -40), mov(4, 0), call("hook"), ldx(0, -32),
			exit(),
		}, resultHook),
		kappa: []int{5, 13}, floor: -16,
	}
}

func edited(p pair, at int, x a) pair {
	p.t = slices.Clone(p.t)
	x.fn, x.label = p.t[at].fn, p.t[at].label
	p.t[at] = x
	return p
}

// wantNoCut requires that the load fails at stage windows because no cut
// of a shared run validates.
func wantNoCut(t *testing.T, name string, p pair) {
	t.Helper()
	_, err := Analyze(p.capture(t))
	var se *StructError
	if !errors.As(err, &se) || se.Stage != "windows" || !strings.Contains(se.Msg, "no cut") {
		t.Errorf("%s: got %v, want stage windows, no cut", name, err)
	}
	if r := runFile(t, p.capture(t)); r.Validated || r.Structure.OK {
		t.Errorf("%s: %+v", name, r)
	}
}

func wantWindows(t *testing.T, name string, p pair, want []win) {
	t.Helper()
	l, err := Analyze(p.capture(t))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if got := windows(l); !slices.Equal(got, want) {
		t.Errorf("%s: windows %v, want %v", name, got, want)
	}
	if r := runFile(t, p.capture(t)); !r.Validated {
		t.Errorf("%s: not validated, rejected by %v: %+v", name, rejectedBy(r), r.Windows)
	}
}

// The first cut tried leaves the second call no prelude; it validates, so
// T9 goes with the postlude of 5. Each planted fault in the run fails in
// whichever window a cut puts it, so no cut validates.
func TestSharedRunAdjacentCalls(t *testing.T) {
	wantWindows(t, "correct", adjacentCalls(), []win{{"prologue", 0, 1, -1}, {"site", 2, 10, 2}, {"site", 10, 18, 10}, {"hook", 19, 21, -1}})
	for _, c := range []struct {
		name string
		at   int
		x    a
	}{
		{"r0 restored from the wrong slot", 8, ldx(0, -40)},
		{"callee-saved r7 clobbered", 6, mov(7, 0)},
		{"store to an original stack slot", 9, stx(-8, 1)},
	} {
		wantNoCut(t, c.name, edited(adjacentCalls(), c.at, c.x))
	}
}

// An original branch to the second call fixes its entry, and with it the
// cut: on the prelude, on the call, or inside the postlude of the first
// call, where the postlude then ends before its r0 restore.
func TestSharedRunBranchFixesCut(t *testing.T) {
	branchTo := func(label string) pair {
		return pair{
			o: []a{mov(6, 1).begins("main"), jeq(6, "second"), helper(5), helper(7).at("second"), exit()},
			t: slices.Concat([]a{
				stx(-24, 1).begins("main"),
				mov(6, 1), jeq(6, label),
				helper(5),
				stx(-32, 0), ldx(1, -24), movw(2, 1), mov(3, 0), call("hook"), ldx(0, -32).at("restore"), // T4-T9
				stx(-40, 1).at("pre"), // T10
				helper(7).at("call7"),
				stx(-32, 0), ldx(1, -24), movw(2, 2), ldx(3, -40), mov(4, 0), call("hook"), ldx(0, -32),
				exit(),
			}, resultHook),
			kappa: []int{1, 2, 3, 11, 19}, floor: -16,
		}
	}
	wantWindows(t, "on the prelude", branchTo("pre"), []win{{"prologue", 0, 1, -1}, {"site", 3, 10, 3}, {"site", 10, 19, 11}, {"hook", 20, 22, -1}})
	wantWindows(t, "on the call", branchTo("call7"), []win{{"prologue", 0, 1, -1}, {"site", 3, 11, 3}, {"site", 11, 19, 11}, {"hook", 20, 22, -1}})
	wantNoCut(t, "before the r0 restore", branchTo("restore"))
}

// The entry prologue takes the whole run first; that validates. Planted
// faults in the run fail in either window. A branch back to the call
// fixes the cut: on the prelude it validates; inside the prologue the
// prelude starts with the entry hook call, which clobbers r1 to r5.
func TestSharedRunPrologue(t *testing.T) {
	wantWindows(t, "correct", startCall(), []win{{"prologue", 0, 5, -1}, {"site", 5, 13, 5}, {"hook", 14, 16, -1}})
	for _, c := range []struct {
		name string
		at   int
		x    a
	}{
		{"r1 restored from the wrong slot", 3, ldx(1, -40)},
		{"callee-saved r6 clobbered", 1, mov(6, 0)},
		{"store to an original stack slot", 4, stx(-8, 2)},
	} {
		wantNoCut(t, c.name, edited(startCall(), c.at, c.x))
	}
	loop := func(label string) pair {
		p := startCall()
		p.o = []a{helper(5).begins("main").at("top"), jeq(0, "top"), exit()}
		p.t = slices.Clone(p.t)
		p.t[2].label, p.t[4].label = "hookcall", "pre"
		p.t = slices.Insert(p.t, 13, jeq(0, label))
		p.kappa = []int{5, 13, 14}
		return p
	}
	wantWindows(t, "branch on the prelude", loop("pre"), []win{{"prologue", 0, 4, -1}, {"site", 4, 13, 5}, {"hook", 15, 17, -1}})
	wantNoCut(t, "branch inside the prologue", loop("hookcall"))
}

// rbLookup: a lookup right before helper 7. The lookup's postlude saves
// and restores r1 to r5 around its hit hook. A cut before the saves would
// move the hook into the prelude of helper 7, which is no lookup and so
// gets no RB check, and that window would validate.
func rbLookup() pair {
	return pair{
		o: []a{mov(2, 10).begins("main"), addi(2, -4), mapfd(1, 3), helper(1), helper(7), exit()},
		t: slices.Concat([]a{
			stx(-16, 1).begins("main"),
			mov(2, 10), addi(2, -4), mapfd(1, 3),
			stx(-24, 2), // prelude: the key pointer
			helper(1),
			stx(-32, 0), stx(-40, 1), stx(-48, 2), stx(-56, 3), stx(-64, 4), stx(-72, 5), // T6-T11
			jeq(0, "skip"), ldx(1, -16), movw(2, 1), ldx(3, -24), mov(4, 0), call("hit"), // T12-T17
			ldx(1, -40).at("skip"), ldx(2, -48), ldx(3, -56), ldx(4, -64), ldx(5, -72), ldx(0, -32), // T18-T23
			helper(7),
			exit(),
		}, []a{movi(0, 0).begins("hit"), exit()}),
		kappa: []int{1, 2, 3, 5, 24, 25}, floor: -8,
		params: map[string][]string{"hit": {"ctx", "site", "key", "value"}},
	}
}

// RB keeps the hit hook in the lookup's window: with the right key the
// whole run is the lookup's postlude; with the key slot changed no cut
// that keeps the hook there validates, and the cuts that would move it out
// are not taken.
func TestSharedRunKeepsRB(t *testing.T) {
	wantWindows(t, "correct", rbLookup(), []win{{"prologue", 0, 1, -1}, {"site", 4, 24, 5}, {"hook", 26, 28, -1}})
	wantNoCut(t, "key from the ctx slot", edited(rbLookup(), 15, ldx(3, -16)))
}

// A wrapper site has no postlude: the run after `call W` is the prelude
// of the next call.
func TestSharedRunAfterWrapper(t *testing.T) {
	p := pair{
		o: []a{mov(2, 10).begins("main"), addi(2, -4), mapfd(1, 3), helper(1), helper(7), exit()},
		t: []a{
			mov(2, 10).begins("main"), addi(2, -4), mapfd(1, 3),
			ldx(4, -16), call("w"),
			stx(-24, 1), helper(7),
			exit(),
			mov(6, 4).begins("w"), helper(1), mov(8, 0), jeq(0, "out"), mov(1, 6), call("hook"), mov(0, 8).at("out"), exit(),
			movi(0, 0).begins("hook"), exit(),
		},
		kappa: []int{0, 1, 2, 4, 6, 7}, floor: -8,
	}
	wantWindows(t, "wrapper then helper", p, []win{{"site", 3, 5, 4}, {"site", 5, 7, 6}, {"hook", 16, 18, -1}})
}

// Three adjacent calls with a result hook after each: two shared runs, each
// cut at its end.
func TestSharedRunChain(t *testing.T) {
	post := func(id int32) []a {
		return []a{stx(-16, 0), ldx(1, -8), movw(2, id), mov(3, 0), call("hook"), ldx(0, -16)}
	}
	p := pair{
		o:     []a{mov(6, 1).begins("main"), helper(5), helper(7), helper(8), exit()},
		t:     slices.Concat([]a{stx(-8, 1).begins("main"), mov(6, 1), helper(5)}, post(1), []a{helper(7)}, post(2), []a{helper(8)}, post(3), []a{exit()}, resultHook),
		kappa: []int{1, 2, 9, 16, 23}, floor: 0,
	}
	wantWindows(t, "chain", p, []win{{"prologue", 0, 1, -1}, {"site", 2, 9, 2}, {"site", 9, 16, 9}, {"site", 16, 23, 16}, {"hook", 24, 26, -1}})
}

// Chains of adjacent calls to helper 7 (no arguments): the runs share the
// window of each middle call. late: the second run writes r0, so it is
// valid only as the third call's prelude; the left-to-right search judges
// the middle call with all of the second run as its postlude and finds no
// cut, so the chain is cut again from its end. early is its mirror image.
// lateRestore: the first run saves and clobbers r6 and the second restores
// it, so both belong to the middle call; cut from the end first, the middle
// call would be judged with no prelude and fail, which the left-to-right
// order, tried first, avoids. both needs the first order for its first two
// runs and the second for its last two; a joint choice exists, but neither
// order finds it, so it is refused.
func TestSharedRunChainOrder(t *testing.T) {
	chain := func(n int, runs ...[]a) pair {
		o := []a{mov(6, 1).begins("main")}
		tt := []a{mov(6, 1).begins("main")}
		kappa := []int{0}
		for i := 0; i < n; i++ {
			o = append(o, helper(7))
			if i > 0 {
				tt = append(tt, runs[i-1]...)
			}
			kappa = append(kappa, len(tt))
			tt = append(tt, helper(7))
		}
		kappa = append(kappa, len(tt))
		return pair{o: append(o, exit()), t: append(tt, exit()), kappa: kappa, floor: -8}
	}
	save, clobber, restore, store, r0 := stx(-16, 6), movi(6, 0), ldx(6, -16), stx(-24, 6), movi(0, 0)
	wantWindows(t, "late", chain(3, []a{save}, []a{r0}), []win{{"site", 1, 3, 1}, {"site", 4, 6, 5}})
	wantWindows(t, "early", chain(3, []a{r0}, []a{save}), []win{{"site", 2, 5, 3}})
	wantWindows(t, "lateRestore", chain(3, []a{save, clobber}, []a{restore}), []win{{"site", 2, 6, 4}})
	wantNoCut(t, "both", chain(5, []a{save, clobber}, []a{restore}, []a{store}, []a{r0}))
}

// A floor that is not a multiple of 8 is rounded down, as the whole-run
// theorem takes it (Floor8): with floor -12, a 4-byte store at r10-16 is
// above the rounded floor -16 and refused (C1); one at r10-20 is below it.
func TestFloorRoundedDown(t *testing.T) {
	stw := func(o int16, s uint8) a { return a{op: 0x63, dst: 10, src: s, off: o} }
	at := func(off, floor int16) pair {
		return pair{o: []a{mov(6, 1).begins("main"), helper(7), exit()},
			t:     []a{mov(6, 1).begins("main"), stw(off, 6), helper(7), exit()},
			kappa: []int{0, 2, 3}, floor: floor}
	}
	l, err := Analyze(at(-16, -12).capture(t))
	if err != nil || l.Floors["main"] != -16 {
		t.Fatalf("floor %v, %v; want -16", l.Floors, err)
	}
	for _, c := range []struct {
		off, floor int16
		ok         bool
	}{{-16, -12, false}, {-16, -16, false}, {-20, -12, true}, {-16, -8, true}} {
		r := runFile(t, at(c.off, c.floor).capture(t))
		if r.Validated != c.ok || !c.ok && !slices.Equal(rejectedBy(r), []string{"C1"}) {
			t.Errorf("store at %d, floor %d: validated %v, rejected by %v; want %v", c.off, c.floor, r.Validated, rejectedBy(r), c.ok)
		}
	}
}
