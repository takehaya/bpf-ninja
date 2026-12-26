package main

import (
	"path/filepath"
	"testing"

	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/capture"
	"github.com/takehaya/bpf-ninja/internal/hook"
	"github.com/takehaya/bpf-ninja/internal/output"
	"github.com/takehaya/bpf-ninja/internal/program"
)

// TestObserverSession: the comment names the attached targets only, each with
// its program's entry function, and numbers them as the hook layout does.
func TestObserverSession(t *testing.T) {
	restoreRunGlobals(t)
	capture.LegacyTimestamp, capture.WallOffsetNs, program.HWTimestampKfuncID = false, 1000, 0
	h, _ := hook.ByName(hook.KindXDP)
	r := &observerRun{
		infos: []*attach.ProgInfo{{ProgID: 7, FuncName: "first"}, {ProgID: 9, FuncName: "second"}},
		targets: []attach.Target{
			{ProgID: 7, FuncName: "decap"}, {ProgID: 7, FuncName: "skipped"}, {ProgID: 9, FuncName: "second"},
		},
	}
	for _, tc := range []struct {
		name   string
		bySite bool
		want   string
	}{
		{"plain", false, "bpf-ninja capture\nclock=monotonic wall_offset_ns=1000\n" +
			"program id=7 hook=xdp name=first func=decap\nprogram id=9 hook=xdp name=second func=second"},
		{"by site", true, "bpf-ninja capture\nclock=monotonic wall_offset_ns=1000\n" +
			"program site_id=1 id=7 hook=xdp name=first func=decap\nprogram site_id=3 id=9 hook=xdp name=second func=second"},
	} {
		if got := r.session(h, []int{0, 2}, tc.bySite).Comment(); got != tc.want {
			t.Errorf("%s: comment = %q\nwant %q", tc.name, got, tc.want)
		}
	}
}

func TestCaptureClock(t *testing.T) {
	restoreRunGlobals(t)
	for _, tc := range []struct {
		legacy bool
		kfunc  uint32
		want   output.Session
	}{
		{false, 0, output.Session{Clock: output.ClockMonotonic, WallOffsetNs: 1000}},
		{true, 0, output.Session{Clock: output.ClockReader}},
		{false, 5, output.Session{Clock: output.ClockRxHWTS}},
	} {
		capture.LegacyTimestamp, capture.WallOffsetNs, program.HWTimestampKfuncID = tc.legacy, 1000, tc.kfunc
		if got := captureClock(); got.Comment() != tc.want.Comment() {
			t.Errorf("legacy=%v kfunc=%d: %q, want %q", tc.legacy, tc.kfunc, got.Comment(), tc.want.Comment())
		}
	}
}

// TestRawDumpSession: convert states the clock only when every input has the
// same offset, so that one number is right for all packets.
func TestRawDumpSession(t *testing.T) {
	dump := func(name string, offset uint64) string {
		path := filepath.Join(t.TempDir(), name)
		w, err := output.NewRawDumpWriter(path, offset)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return path
	}
	a, b, other, none := dump("a", 1000), dump("b", 1000), dump("other", 2000), dump("none", 0)
	for _, tc := range []struct {
		name  string
		files []string
		want  string
	}{
		{"one run", []string{a, b}, "bpf-ninja capture\nclock=monotonic wall_offset_ns=1000"},
		{"two runs", []string{a, other}, ""},
		{"no offset", []string{none}, ""},
		{"missing file", []string{a, filepath.Join(t.TempDir(), "missing")}, ""},
	} {
		if got := rawDumpSession(tc.files); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}
