//go:build linux && amd64

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/takehaya/bpf-ninja/internal/follow"
	"github.com/takehaya/bpf-ninja/internal/program"
	"github.com/takehaya/bpf-ninja/internal/testutil"
	"github.com/takehaya/bpf-ninja/pkg/inject"
	"github.com/takehaya/bpf-ninja/pkg/syscallhook"
	"golang.org/x/sys/unix"
)

func reattachOwner(t *testing.T, names ...string) *counterOwner {
	t.Helper()
	testutil.SkipIfNotRoot(t)
	o := new(counterOwner)
	for _, name := range names {
		c, err := newCounter(name, []string{"bytes"}, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		o.counters = append(o.counters, c)
	}
	t.Cleanup(func() {
		if err := o.close(); err != nil {
			t.Error(err)
		}
	})
	return o
}

func TestBpfStatReattach(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	o := new(counterOwner)
	var opts syscallhook.Options
	stop, err := startInjectionServer(&opts, o, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	a, aid, drop := loadLookupGeneration(t, 1, "rec", inject.LookupAny)
	info, err := a.Info()
	if err != nil {
		t.Fatal(err)
	}
	maps, ok := info.MapIDs()
	if !ok || len(maps) == 0 {
		t.Fatal("no policy map")
	}
	opts.OnInject(counterInjection(t, a, aid, "rec_pols", "rec_pols_miss"))
	statCLI(t, "add", "--func", "rec_pols", "--stat", "(bytes,lo=min(arg:value->pol_rc))", "--stat", "bytes by arg:key->policy_index", "--arg-filter", "value->pol_rc>=2")
	statCLI(t, "add", "--func", "rec_pols_miss", "--stat", "calls")
	sendPolicies(t, a, 1, 2, 2, 3, 4)
	drop()
	b, bid, _ := loadFollowGeneration(t, 2)
	opts.OnInject(counterInjection(t, b, bid, "rec_pols"))
	sendPolicies(t, b, 1, 2, 3)
	if got := statCLI(t, "reattach", "rec_pols_miss", "--pid", fmt.Sprint(os.Getpid())); got != fmt.Sprintf("PID %d  rec_pols_miss freed=0 reattached=1 left_alone=0 skipped=0\n", os.Getpid()) {
		t.Fatal(got)
	}
	// The hit counter alone kept the old version alive.
	if tracingLinksForProgram(t, aid) != 2 {
		t.Fatal("lost an unselected hook")
	}
	c := o.counters[0]
	p := c.points[1]
	prev := p.linkID
	for n := 1; n <= 3; n++ {
		args := []string{"reattach", "--json"}
		if n > 1 {
			args = append(args, "rec_pols", "rec_pols_miss")
		}
		got := statCLI(t, args...)
		lines := strings.Split(strings.TrimSpace(got), "\n")
		if len(lines) != 2 {
			t.Fatal(got)
		}
		for i, name := range []string{"rec_pols", "rec_pols_miss"} {
			var result reattachResult
			want := reattachResult{PID: os.Getpid(), Func: name, Reattached: 1 - i}
			if n == 1 {
				want.Freed = 1
			}
			if err := json.Unmarshal([]byte(lines[i]), &result); err != nil || result != want {
				t.Fatalf("want %+v: %v %s", want, err, got)
			}
		}
		links := (follow.Options{}).CounterLinks(bid)
		if len(links) != 1 || links[prev] || !links[p.linkID] || tracingLinksForProgram(t, bid) != 1 || len(o.links[aid]) != 0 {
			t.Fatalf("stale links: %v old=%d current=%d", links, prev, p.linkID)
		}
		prev = p.linkID
		sendPolicies(t, b, 1, 3, 3)
		out := statCLI(t, "--json", "*")
		d := json.NewDecoder(strings.NewReader(out))
		for i, want := range []int{3, 2 + 2*n} {
			var row statRowJSON
			if err := d.Decode(&row); err != nil || row.Point != []int{1, 3}[i] || row.Slot == nil || *row.Slot != i ||
				row.State != []string{statGone, statFollow}[i] || row.ProgID != []uint32{aid, bid}[i] ||
				row.Calls.Total.Int64() != int64(want) || (*row.Values)[0].Total.Int64() != int64(64*want) || (*row.Values)[1].Total.Int64() != 2 ||
				row.FollowGaps.Total.Int64() != int64(i*n) || row.FollowGapMs.Total.Int64() < int64(i*n) {
				t.Fatalf("row %d: %v %s", i, err, out)
			}
		}
		for _, want := range []int{3, 2, 1, 0, 2 + 2*n, 1 + 2*n, 1, 0, 1} {
			var line statLine
			if err := d.Decode(&line); err != nil || int(line.Calls.Total) != want {
				t.Fatalf("want %d: %v %s", want, err, out)
			}
		}
		var absent statRowJSON
		if err := d.Decode(&absent); err != nil || absent.ProgID != bid || absent.Func != "rec_pols_miss" || absent.Calls != nil || absent.State != "skipped" || !strings.Contains(absent.SkipReason, "absent") {
			t.Fatal(out)
		}
		var st statStatusJSON
		if err := d.Decode(&st); err != nil || st.Status != "incomplete" || *st.Retained != 1 || *st.FollowAttached != 1 || *st.FollowGaps != uint64(n+2) || *st.FollowGapMs < uint64(n+1) {
			t.Fatal(out)
		}
	}
	if old, err := ebpf.NewProgramFromID(ebpf.ProgramID(aid)); !errors.Is(err, os.ErrNotExist) {
		if old != nil {
			_ = old.Close()
		}
		t.Fatalf("old program still open: %v", err)
	}
	for end := time.Now().Add(2 * time.Second); ; time.Sleep(time.Millisecond) {
		m, err := ebpf.NewMapFromID(maps[0])
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		_ = m.Close()
		if time.Now().After(end) {
			t.Fatal("old map still open")
		}
	}
	if text := strings.Join(strings.Fields(statCLI(t, "del", "rec_pols")), " "); !strings.Contains(text, "rec_pols gone 3 - 192") || !strings.Contains(text, "rec_pols follow 8 - 512") {
		t.Fatal(text)
	}
}

func TestBpfStatReattachOwners(t *testing.T) {
	for _, owner := range []string{"interface", "program array"} {
		t.Run(owner, func(t *testing.T) {
			o := reattachOwner(t, "rec_pols")
			p, id, drop := loadFollowGeneration(t, 1)
			o.onInject(nil)(counterInjection(t, p, id, "rec_pols"))
			sendPolicies(t, p, 1, 2, 3)
			var release func() error
			if owner == "interface" {
				lo, err := net.InterfaceByName("lo")
				if err != nil {
					t.Fatal(err)
				}
				l, err := link.AttachXDP(link.XDPOptions{Program: p, Interface: lo.Index, Flags: link.XDPGenericMode})
				if err != nil {
					t.Fatal(err)
				}
				release = l.Close
			} else {
				m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.ProgramArray, KeySize: 4, ValueSize: 4, MaxEntries: 1})
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = m.Close() }()
				if err := m.Put(uint32(0), p); err != nil {
					t.Fatal(err)
				}
				release = func() error { return m.Delete(uint32(0)) }
			}
			drop()
			reply, err := o.request(follow.StatRequest{Op: "reattach"})
			if err != nil || !strings.Contains(reply.Output, "reattached=1") {
				t.Fatalf("%v %+v", err, reply)
			}
			live, err := ebpf.NewProgramFromID(ebpf.ProgramID(id))
			if err != nil {
				t.Fatal(err)
			}
			sendPolicies(t, live, 1, 2)
			_ = live.Close()
			if err := release(); err != nil {
				t.Fatal(err)
			}
			reply, err = o.request(follow.StatRequest{Op: "reattach"})
			if err != nil || !strings.Contains(reply.Output, "freed=1") {
				t.Fatalf("%v %+v", err, reply)
			}
			read, err := o.request(follow.StatRequest{Op: "read", Func: "*", JSON: true})
			if err != nil || !strings.Contains(read.Output, `"calls":{"total":5}`) || !strings.Contains(read.Output, `"retained_programs":0`) || !strings.Contains(read.Output, `"follow_gaps":1`) {
				t.Fatalf("%v %+v", err, read)
			}
		})
	}
}

func TestBpfStatReattachDuringLoad(t *testing.T) {
	o := reattachOwner(t, "rec_pols")
	a, aid, _ := loadFollowGeneration(t, 1)
	b, bid, _ := loadFollowGeneration(t, 2)
	o.onInject(nil)(counterInjection(t, a, aid, "rec_pols"))
	sendPolicies(t, a, 1, 2, 3)
	inj := counterInjection(t, b, bid, "rec_pols")
	unlock, err := program.LockFollowers()
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	done := make(chan error, 1)
	go func() {
		reply, err := o.request(follow.StatRequest{Op: "reattach"})
		if err == nil && !strings.Contains(reply.Output, "reattached=1") {
			err = fmt.Errorf("reattach: %+v", reply)
		}
		done <- err
	}()
	for end := time.Now().Add(time.Second); o.mu.TryLock(); {
		o.mu.Unlock()
		if time.Now().After(end) {
			t.Fatal("reattach did not start")
		}
		time.Sleep(time.Millisecond)
	}
	start := time.Now()
	o.onInject(func(syscallhook.Injection) { unlock() })(inj)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	t.Logf("load during reattach took %s", time.Since(start))
	sendPolicies(t, a, 3)
	sendPolicies(t, b, 1, 2)
	read, err := o.request(follow.StatRequest{Op: "read", Func: "*", JSON: true})
	if err != nil || !strings.Contains(read.Output, `"calls":{"total":4}`) || !strings.Contains(read.Output, `"calls":{"total":2}`) || !strings.Contains(read.Output, `"follow_gaps":1`) || tracingLinksForProgram(t, aid) != 1 || tracingLinksForProgram(t, bid) != 1 {
		t.Fatalf("%v %+v", err, read)
	}
}

// Use only fentry observers, as in the tail-call guard tests. The ordinary
// attach path keeps its independent check even if preflight regresses.
// A counter on a tail-calling program is reattached beside another tool's
// fentry on every kernel, and left alone beside its fexit where loading a
// program for that function breaks the kernel's trampoline (CVE-2026-92485).
func TestBpfStatReattachGuard(t *testing.T) {
	for _, other := range []ebpf.AttachType{ebpf.AttachTraceFEntry, ebpf.AttachTraceFExit} {
		t.Run(other.String(), func(t *testing.T) { testStatReattachGuard(t, other) })
	}
}

func testStatReattachGuard(t *testing.T, kind ebpf.AttachType) {
	o := reattachOwner(t, "mark")
	const src = `
#include <linux/bpf.h>
#define SEC(tag) __attribute__((section(tag),used))
static long (*jump)(void *,void *,__u32)=(void *)12;
struct { int (*type)[BPF_MAP_TYPE_PROG_ARRAY]; int (*max_entries)[1];
 __u32 *key; __u32 *value; } tab SEC(".maps");
__attribute__((noinline,btf_decl_tag("bpf-ninja:hook")))
int mark(struct xdp_md *ctx) { return ctx->data_end == ctx->data ? XDP_ABORTED : XDP_PASS; }
SEC("xdp") int caller(struct xdp_md *ctx) { jump(ctx,&tab,0); return mark(ctx); }
char _license[] SEC("license")="GPL";`
	spec, err := ebpf.LoadCollectionSpec(testutil.CompileBPFSource(t, src))
	if err != nil {
		t.Fatal(err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatal(err)
	}
	defer coll.Close()
	prog := coll.Programs["caller"]
	info, err := prog.Info()
	if err != nil {
		t.Fatal(err)
	}
	id, _ := info.ID()
	o.onInject(nil)(counterInjection(t, prog, uint32(id), "mark"))
	p := o.counters[0].points[0]
	old := p.linkID
	sendPolicies(t, prog, 1, 2)
	other, err := ebpf.NewProgram(&ebpf.ProgramSpec{Name: "other_tool", Type: ebpf.Tracing, AttachType: kind, AttachTo: "mark", AttachTarget: prog, License: "GPL",
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	l, err := link.AttachTracing(link.TracingOptions{Program: other, AttachType: kind})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	req := follow.StatRequest{Op: "reattach"}
	reply, err := o.request(req)
	if err != nil {
		t.Fatal(err)
	}
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		t.Fatal(err)
	}
	var major, minor, patch int
	if n, _ := fmt.Sscanf(unix.ByteSliceToString(uts.Release[:]), "%d.%d.%d", &major, &minor, &patch); n < 2 {
		t.Fatal("unknown kernel")
	}
	affected := major == 6 && minor == 19 || major == 7 && (minor < 2 || minor == 2 && patch < 6)
	if affected && kind == ebpf.AttachTraceFExit {
		if old == 0 || p.linkID != old || p.gaps != 0 || !strings.Contains(reply.Output, "left_alone=1") || !strings.Contains(reply.Diagnostic, "already attached") {
			t.Fatalf("guard: %+v %+v", reply, p)
		}
	} else if p.linkID == old || p.gaps != 1 || !strings.Contains(reply.Output, "reattached=1") {
		t.Fatalf("unexpected refusal: %+v %+v", reply, p)
	}
	sendPolicies(t, prog, 3, 4)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	reply, err = o.request(req)
	if err != nil || !strings.Contains(reply.Output, "reattached=1") {
		t.Fatalf("own link: %v %+v", err, reply)
	}
	sendPolicies(t, prog, 5)
	read, err := o.request(follow.StatRequest{Op: "read", Func: "*", JSON: true})
	if err != nil || !strings.Contains(read.Output, `"calls":{"total":5}`) {
		t.Fatalf("%v %+v", err, read)
	}
}

func TestBpfStatReattachFailure(t *testing.T) {
	for _, mode := range []string{"identity", "filter", "duplicate link"} {
		t.Run(mode, func(t *testing.T) {
			o := reattachOwner(t, "rec_pols")
			prog, id, _ := loadFollowGeneration(t, 1)
			o.onInject(nil)(counterInjection(t, prog, id, "rec_pols"))
			c := o.counters[0]
			p := c.points[0]
			old := p.linkID
			sendPolicies(t, prog, 1, 2)
			p.gaps, p.gapMs = 2, 4
			switch mode {
			case "identity":
				p.load.seen = 0
			case "filter":
				c.args = []string{"value->absent==1"}
			case "duplicate link":
				l, err := link.NewFromID(link.ID(old))
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = l.Close() }()
			}
			reply, err := o.request(follow.StatRequest{Op: "reattach"})
			if err != nil {
				t.Fatal(err)
			}
			if mode == "identity" {
				if p.linkID != old || p.gaps != 2 || !strings.Contains(reply.Diagnostic, "no longer matches") || !strings.Contains(reply.Output, "left_alone=1") {
					t.Fatal(reply)
				}
				return
			}
			if mode == "duplicate link" {
				sendPolicies(t, prog, 3)
				if tracingLinksForProgram(t, id) != 1 || !strings.Contains(reply.Diagnostic, "still open") {
					t.Fatal(reply)
				}
			}
			if p.linkID != 0 || p.gaps != 3 || p.gapMs <= 4 || !strings.Contains(reply.Output, "skipped=1") || !strings.Contains(reply.Diagnostic, "failed twice") {
				t.Fatalf("%+v %+v", reply, p)
			}
			read, err := o.request(follow.StatRequest{Op: "read", Func: "*", JSON: true})
			want := 2
			if mode == "duplicate link" {
				want++
			}
			if err != nil || !strings.Contains(read.Output, fmt.Sprintf(`"calls":{"total":%d}`, want)) || !strings.Contains(read.Output, `"state":"skipped","skip_reason":`) || !strings.Contains(read.Output, `"retained_programs":0`) || !strings.Contains(read.Output, `"status":"incomplete"`) || !strings.Contains(read.Diagnostic, "failed twice") {
				t.Fatalf("%v %+v", err, read)
			}
		})
	}
}

// Another process can hold the counter's link open across a reattach. The old
// observer then still counts, so a second one must not join its slot.
func TestBpfStatReattachHeldLink(t *testing.T) {
	setup := func(t *testing.T) (*counterOwner, *ebpf.Program, *ownedPoint, link.Link) {
		o := reattachOwner(t, "rec_pols")
		prog, id, _ := loadFollowGeneration(t, 1)
		o.onInject(nil)(counterInjection(t, prog, id, "rec_pols"))
		sendPolicies(t, prog, 1, 2)
		p := o.counters[0].points[0]
		held, err := link.NewFromID(link.ID(p.linkID))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = held.Close() })
		return o, prog, p, held
	}
	reattach := func(t *testing.T, o *counterOwner, want string) {
		t.Helper()
		reply, err := o.request(follow.StatRequest{Op: "reattach"})
		if err != nil || !strings.Contains(reply.Output, want) {
			t.Errorf("want %s: %+v %v", want, reply, err)
		}
	}
	check := func(t *testing.T, o *counterOwner, state string, calls int) {
		t.Helper()
		read, err := o.request(follow.StatRequest{Op: "read", Func: "*", JSON: true})
		if err != nil {
			t.Fatal(err)
		}
		var row statRowJSON
		if err := json.NewDecoder(strings.NewReader(read.Output)).Decode(&row); err != nil || row.Point != 1 || row.Slot == nil || *row.Slot != 0 ||
			row.State != state || row.Calls.Total.Int64() != int64(calls) || row.FollowGaps.Total.Int64() != 1 ||
			strings.Count(read.Output, `"type":"stat"`) != 1 || (row.SkipReason != "") != (state == statSkipped) {
			t.Errorf("want one %s row with %d calls: %v %s", state, calls, err, read.Output)
		}
	}
	t.Run("retry", func(t *testing.T) {
		o, prog, p, held := setup(t)
		old := p.linkID
		reattach(t, o, "skipped=1")
		sendPolicies(t, prog, 3)
		check(t, o, statSkipped, 3)
		reattach(t, o, "skipped=1")
		sendPolicies(t, prog, 3)
		check(t, o, statSkipped, 4)
		if err := held.Close(); err != nil {
			t.Fatal(err)
		}
		sendPolicies(t, prog, 1)
		detached, gapMs := p.detached, p.gapMs
		reattach(t, o, "reattached=1")
		sendPolicies(t, prog, 1, 2)
		check(t, o, statFollow, 6)
		if p.linkID == 0 || p.linkID == old || tracingLinksForProgram(t, p.progID) != 1 || p.gapMs <= gapMs || p.gapMs-gapMs > uint64(time.Since(detached).Milliseconds())+1 {
			t.Errorf("wrong link or gap: %+v", p)
		}
	})
	t.Run("released while waiting", func(t *testing.T) {
		o, prog, _, held := setup(t)
		open := linkOpen
		defer func() { linkOpen = open }()
		polls := 0
		linkOpen = func(id uint32) error {
			if polls++; polls == 1 {
				time.AfterFunc(20*time.Millisecond, func() { _ = held.Close() })
			}
			return open(id)
		}
		reattach(t, o, "reattached=1")
		if polls < 3 {
			t.Errorf("did not wait for the link: %d polls", polls)
		}
		sendPolicies(t, prog, 3)
		check(t, o, statFollow, 3)
	})
	t.Run("program released", func(t *testing.T) {
		o := reattachOwner(t, "rec_pols")
		prog, id, drop := loadFollowGeneration(t, 1)
		o.onInject(nil)(counterInjection(t, prog, id, "rec_pols"))
		sendPolicies(t, prog, 1, 2)
		p := o.counters[0].points[0]
		held, err := link.NewFromID(link.ID(p.linkID))
		if err != nil {
			t.Fatal(err)
		}
		reattach(t, o, "skipped=1")
		drop()
		if err := held.Close(); err != nil {
			t.Fatal(err)
		}
		reattach(t, o, "freed=1")
		check(t, o, statGone, 2)
		reattach(t, o, "freed=0 reattached=0 left_alone=0 skipped=0")
	})
}
