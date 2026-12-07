package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/takehaya/bpf-ninja/internal/output"
	"github.com/takehaya/bpf-ninja/internal/setmap"
)

// tickOutput runs one lifecycle tick and returns its result with what it
// wrote on stderr.
func tickOutput(t *testing.T, lc *capLifecycle) (exit bool, stderr string) {
	t.Helper()
	_, stderr, _ = captureStdio(t, func() error {
		exit = lc.tick()
		return nil
	})
	return exit, stderr
}

// These ticks run without set maps, so the snapshot is empty: every tag the
// finalizer knows is absent from it and is finalized.
func TestTickWithoutFinalizerOrCaps(t *testing.T) {
	for _, exitWhenCapped := range []bool{false, true} {
		lc := newCapLifecycle(nil, nil, nil, "", exitWhenCapped)
		if exit, stderr := tickOutput(t, lc); exit || stderr != "" {
			t.Fatalf("exitWhenCapped=%v: exit=%v stderr=%q", exitWhenCapped, exit, stderr)
		}
	}
}

func TestTickFinalizesAbsentTagsInOrder(t *testing.T) {
	fin := newTestFinalizer(t, 1)
	fin.stateFor(9)
	fin.stateFor(3)
	fin.stateFor(0) // tag 0 is never finalized
	lc := newCapLifecycle(nil, fin, nil, fin.basePath, false)
	exit, stderr := tickOutput(t, lc)
	want := fmt.Sprintf("tag 3 finalized -> %s\ntag 9 finalized -> %s\n", output.TagMergedPath(fin.basePath, 3), output.TagMergedPath(fin.basePath, 9))
	if exit || stderr != want {
		t.Fatalf("exit=%v stderr=%q, want %q", exit, stderr, want)
	}
	for _, tag := range []uint32{3, 9} {
		if !fin.isMerged(tag) {
			t.Errorf("tag %d not merged", tag)
		}
		if _, err := os.Stat(output.TagMergedPath(fin.basePath, tag)); err != nil {
			t.Errorf("tag %d: %v", tag, err)
		}
	}
	// A merged tag is not finalized again.
	if exit, stderr := tickOutput(t, lc); exit || stderr != "" {
		t.Fatalf("second tick: exit=%v stderr=%q", exit, stderr)
	}
}

// A merge that fails is retried: the tick warns, goes on with the other tags
// and does not stop the capture.
func TestTickMergeFailureWarnsAndRetries(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "gone")
	fin := newTestFinalizer(t, 1)
	fin.basePath = filepath.Join(missing, "out.pcap")
	fin.stateFor(4)
	fin.stateFor(6)
	lc := newCapLifecycle(nil, fin, nil, fin.basePath, true)
	exit, stderr := tickOutput(t, lc)
	lines := strings.Split(strings.TrimSuffix(stderr, "\n"), "\n")
	if exit || len(lines) != 2 ||
		!strings.HasPrefix(lines[0], "warning: finalizing tag 4 (will retry): ") ||
		!strings.HasPrefix(lines[1], "warning: finalizing tag 6 (will retry): ") {
		t.Fatalf("exit=%v stderr=%q", exit, stderr)
	}
	if err := os.Mkdir(missing, 0o755); err != nil {
		t.Fatal(err)
	}
	exit, stderr = tickOutput(t, lc)
	want := fmt.Sprintf("tag 4 finalized -> %s\ntag 6 finalized -> %s\n", output.TagMergedPath(fin.basePath, 4), output.TagMergedPath(fin.basePath, 6))
	if exit || stderr != want {
		t.Fatalf("after the cause cleared: exit=%v stderr=%q, want %q", exit, stderr, want)
	}
}

// A writer that cannot be closed is a terminal failure: the tick warns about
// it, still finalizes the other tags and then stops the capture.
func TestTickTerminalFailureStopsAfterFinalizing(t *testing.T) {
	fin := newTestFinalizer(t, 1)
	w, err := output.NewWriter("/dev/full", output.Config{})
	if err != nil {
		t.Fatal(err)
	}
	fin.register(2, 0, w)
	fin.stateFor(2)
	fin.stateFor(5)
	lc := newCapLifecycle(nil, fin, nil, fin.basePath, false)
	exit, stderr := tickOutput(t, lc)
	lines := strings.Split(strings.TrimSuffix(stderr, "\n"), "\n")
	if !exit || len(lines) != 2 ||
		!strings.HasPrefix(lines[0], "warning: closing tag 2 shard writers: ") ||
		lines[1] != fmt.Sprintf("tag 5 finalized -> %s", output.TagMergedPath(fin.basePath, 5)) {
		t.Fatalf("exit=%v stderr=%q", exit, stderr)
	}
	// The failure stays: the next tick stops at once, before any other work.
	fin.stateFor(8)
	if exit, stderr := tickOutput(t, lc); !exit || stderr != "" {
		t.Fatalf("second tick: exit=%v stderr=%q", exit, stderr)
	}
	if fin.isMerged(8) {
		t.Fatal("a tick that starts with a terminal failure finalized a tag")
	}
}

// A barrier that cannot start fails the tag inside the finalizer step: the
// tick has nothing to finalize or print and stops the capture.
func TestTickBarrierFailureStops(t *testing.T) {
	fin := newTestFinalizer(t, 1)
	fin.begin = nil
	fin.stateFor(7)
	lc := newCapLifecycle(newByteCaps(true, 0), fin, nil, fin.basePath, true)
	if exit, stderr := tickOutput(t, lc); !exit || stderr != "" {
		t.Fatalf("exit=%v stderr=%q", exit, stderr)
	}
}

// A capped tag without an active entry in the snapshot is not parked, and
// --exit-when-capped does not fire while no entry participates.
func TestTickCappedTagWithoutActiveEntry(t *testing.T) {
	for _, withFin := range []bool{false, true} {
		caps := newByteCaps(true, 0)
		caps.refreshLimits([]setmap.TagInfo{{Tag: 4, MaxBytes: 10}})
		if !caps.addTag(caps.counterFor(4), 10) {
			t.Fatal("tag 4 did not cap")
		}
		var fin *tagFinalizer
		if withFin {
			fin = newTestFinalizer(t, 1)
		}
		lc := newCapLifecycle(caps, fin, nil, "", true)
		if exit, stderr := tickOutput(t, lc); exit || stderr != "" {
			t.Fatalf("withFin=%v: exit=%v stderr=%q", withFin, exit, stderr)
		}
		if len(lc.parkLogged) != 0 || len(lc.everActive) != 0 {
			t.Fatalf("withFin=%v: parkLogged=%v everActive=%v", withFin, lc.parkLogged, lc.everActive)
		}
	}
}

// The tick's steps, driven with a snapshot the tests above cannot produce
// without a set map. A set whose value layout has no state field accepts
// SetState without touching its map.

func TestNoteActive(t *testing.T) {
	lc := newCapLifecycle(nil, nil, nil, "", false)
	got := lc.noteActive([]setmap.TagInfo{
		{Tag: 1},
		{Tag: 2, State: setmap.StateCapped},
		{Tag: 3, State: setmap.StateFinalized},
		{Tag: 0}, // tag 0 is not a tag
		{Tag: 4, State: setmap.StateCapped},
		{Tag: 4},
	})
	if len(got) != 2 || !got[1] || !got[4] {
		t.Fatalf("hasActive = %v, want tags 1 and 4", got)
	}
	// everActive keeps a tag that is no longer active.
	if got := lc.noteActive([]setmap.TagInfo{{Tag: 4, State: setmap.StateCapped}, {Tag: 5}}); len(got) != 1 || !got[5] {
		t.Fatalf("hasActive = %v, want tag 5", got)
	}
	if len(lc.everActive) != 3 || !lc.everActive[1] || !lc.everActive[4] || !lc.everActive[5] {
		t.Fatalf("everActive = %v, want tags 1, 4 and 5", lc.everActive)
	}
}

func TestParkCappedSaysSoOncePerTag(t *testing.T) {
	sets := []*setmap.Set{{Def: &setmap.Definition{}}, {Def: &setmap.Definition{}}}
	caps := newByteCaps(true, 0)
	caps.refreshLimits([]setmap.TagInfo{{Tag: 4, MaxBytes: 10}, {Tag: 6, MaxBytes: 10}, {Tag: 8, MaxBytes: 10}})
	caps.addTag(caps.counterFor(4), 10)
	caps.addTag(caps.counterFor(6), 10)
	park := func(lc *capLifecycle, hasActive map[uint32]bool) string {
		t.Helper()
		_, stderr, _ := captureStdio(t, func() error {
			lc.parkCapped(hasActive)
			return nil
		})
		return stderr
	}
	lc := newCapLifecycle(caps, newTestFinalizer(t, 1), sets, "", false)
	// Tag 6 capped but has no active entry; tag 8 is active but not capped.
	if got := park(lc, map[uint32]bool{4: true, 8: true}); got != "tag 4 parked (state=capped)\n" {
		t.Fatalf("stderr = %q", got)
	}
	// Still active in a later snapshot: parked again, said once.
	if got := park(lc, map[uint32]bool{4: true, 6: true}); got != "tag 6 parked (state=capped)\n" {
		t.Fatalf("second pass: stderr = %q", got)
	}
	if len(lc.parkLogged) != 2 || !lc.parkLogged[4] || !lc.parkLogged[6] {
		t.Fatalf("parkLogged = %v", lc.parkLogged)
	}
	// Parking is the finalizer's first step: without one nothing is parked.
	for _, lc := range []*capLifecycle{
		newCapLifecycle(caps, nil, sets, "", false),
		newCapLifecycle(nil, newTestFinalizer(t, 1), sets, "", false),
	} {
		if got := park(lc, map[uint32]bool{4: true, 6: true}); got != "" || len(lc.parkLogged) != 0 {
			t.Fatalf("stderr = %q parkLogged = %v", got, lc.parkLogged)
		}
	}
}

func TestFinalizeQuiescedKeepsActiveTags(t *testing.T) {
	fin := newTestFinalizer(t, 1)
	fin.stateFor(3)
	fin.stateFor(9)
	lc := newCapLifecycle(nil, fin, []*setmap.Set{{Def: &setmap.Definition{}}}, fin.basePath, false)
	_, stderr, _ := captureStdio(t, func() error {
		lc.finalizeQuiesced([]setmap.TagInfo{{Tag: 9}, {Tag: 3, State: setmap.StateCapped}})
		return nil
	})
	if want := fmt.Sprintf("tag 3 finalized -> %s\n", output.TagMergedPath(fin.basePath, 3)); stderr != want {
		t.Fatalf("stderr = %q, want %q", stderr, want)
	}
	if !fin.isMerged(3) || fin.isMerged(9) {
		t.Fatalf("merged: tag 3 %v, tag 9 %v", fin.isMerged(3), fin.isMerged(9))
	}
	// Without a finalizer the step is a no-op.
	newCapLifecycle(nil, nil, nil, "", false).finalizeQuiesced([]setmap.TagInfo{{Tag: 9}})
}
