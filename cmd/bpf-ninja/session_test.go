package main

import (
	"testing"

	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/capture"
	"github.com/takehaya/bpf-ninja/internal/hook"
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
		if got := r.sessionComment(h, []int{0, 2}, tc.bySite); got != tc.want {
			t.Errorf("%s: comment = %q\nwant %q", tc.name, got, tc.want)
		}
	}
}
