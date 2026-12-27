package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"github.com/vishvananda/netlink"

	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/follow"
	"github.com/takehaya/bpf-ninja/internal/program"
	"github.com/takehaya/bpf-ninja/internal/testutil"
	"github.com/takehaya/bpf-ninja/pkg/inject"
)

const statTargetSource = `
#include <linux/bpf.h>
#define SEC(NAME) __attribute__((section(NAME), used))
SEC("xdp") int stat_target(struct xdp_md *ctx) { return XDP_PASS; }
char _license[] SEC("license") = "GPL";
`

func loadStatTarget(t *testing.T) (prog *ebpf.Program, id uint32) {
	t.Helper()
	coll, err := ebpf.LoadCollection(testutil.CompileBPFSource(t, statTargetSource))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(coll.Close)
	prog = coll.Programs["stat_target"]
	info, err := prog.Info()
	if err != nil {
		t.Fatal(err)
	}
	progID, _ := info.ID()
	return prog, uint32(progID)
}

// statLine has the fields of a --json line these tests compare.
type statLine struct {
	Stat                int
	By                  string
	Key                 *program.StatKey
	Other               bool
	Type, State, Status string
	Func                string
	SkipReason          string `json:"skip_reason"`
	ProgID              uint32 `json:"prog_id"`
	Calls               struct{ Total uint64 }
	Values              []struct {
		Total   uint64
		Missing struct{ Total uint64 }
	}
}

// runStat runs a --stat --json command on this goroutine, whose thread may be
// in a network namespace of its own. drive runs beside it: next returns the
// next line, and the run is interrupted when drive returns. runStat returns
// the last row, the status and stderr.
func runStat(t *testing.T, drive func(next func() statLine), argv ...string) (row, status statLine, stderr string) {
	t.Helper()
	rows, status, stderr := runStatRows(t, drive, argv...)
	if len(rows) != 0 {
		row = rows[len(rows)-1]
	}
	return row, status, stderr
}

func runStatRows(t *testing.T, drive func(next func() statLine), argv ...string) (rows []statLine, status statLine, stderr string) {
	t.Helper()
	// Also catch the signal here, so that it cannot end the test when the
	// run has already returned.
	caught := make(chan os.Signal, 1)
	signal.Notify(caught, syscall.SIGINT)
	defer signal.Stop(caught)

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	prevOut, prevErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = outW, w
	defer func() { os.Stdout, os.Stderr = prevOut, prevErr }()

	errText, driven := make(chan string, 1), make(chan struct{})
	go func() { b, _ := io.ReadAll(r); errText <- string(b) }()
	lines := make(chan statLine, 64)
	go func() {
		defer close(lines)
		for sc := bufio.NewScanner(outR); sc.Scan(); {
			var l statLine
			if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
				t.Errorf("stdout has %q: %v", sc.Text(), err)
			}
			lines <- l
		}
	}()
	record := func(l statLine) {
		if l.Type == "status" {
			status = l
		} else {
			rows = append(rows, l)
		}
	}
	go func() {
		defer close(driven)
		drive(func() statLine {
			select {
			case l := <-lines:
				record(l)
				return l
			case <-time.After(20 * time.Second):
				t.Error("no line within 20 seconds")
				return statLine{}
			}
		})
		_ = syscall.Kill(os.Getpid(), syscall.SIGINT)
		for l := range lines {
			record(l)
		}
	}()
	err = newRootCommand().Run(t.Context(), append([]string{"bpf-ninja", "--json"}, argv...))
	_, _ = outW.Close(), w.Close()
	stderr = <-errText
	<-driven
	if err != nil {
		t.Fatalf("%v: %v\n%s", argv, err, stderr)
	}
	return rows, status, stderr
}

// TestBpfStatReloadCLI loads the target's program again while its first
// generation is counted. A function that is not a hook is not followed: the
// row stays as it was and the run is complete.
func TestBpfStatReloadCLI(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	gen1, id1 := loadStatTarget(t)
	row, status, stderr := runStat(t, func(next func() statLine) {
		next()
		sendPolicies(t, gen1, 1, 2, 3, 4, 5)
		for next().Calls.Total != 5 && !t.Failed() {
		}
		gen2, _ := loadStatTarget(t)
		sendPolicies(t, gen2, 1, 2, 3)
		next()
		next()
	}, "--stat", "(calls, bytes)", "-p", fmt.Sprint(id1))
	if row.ProgID != id1 || row.State != statNoFollow || row.Calls.Total != 5 || len(row.Values) != 1 || row.Values[0].Total != 5*64 {
		t.Errorf("last row %+v, want 5 calls of 64 bytes at prog %d, %s", row, id1, statNoFollow)
	}
	if status.Status != "complete" || !strings.Contains(stderr, "func stat_target: not following reloads; if the program is replaced, counting stops") {
		t.Errorf("status %q, stderr:\n%s", status.Status, stderr)
	}
}

// TestBpfStatInterfaceReplacedCLI gives the counted interface another program.
func TestBpfStatInterfaceReplacedCLI(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	devBoundNetNS(t)
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	gen1, id1 := loadStatTarget(t)
	gen2, _ := loadStatTarget(t)
	l, err := link.AttachXDP(link.XDPOptions{Program: gen1, Interface: lo.Attrs().Index, Flags: link.XDPGenericMode})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	row, status, stderr := runStat(t, func(next func() statLine) {
		if state := next().State; state != statNoFollow {
			t.Errorf("state %q before the replacement, want %s", state, statNoFollow)
		}
		sendPolicies(t, gen1, 1, 2, 3, 4)
		for next().Calls.Total != 4 && !t.Failed() {
		}
		if err := l.Update(gen2); err != nil {
			t.Error(err)
			return
		}
		sendPolicies(t, gen2, 1, 2, 3)
		next()
		next()
	}, "--stat", "calls", "-i", "lo")
	if row.ProgID != id1 || row.State != statReplaced || row.Calls.Total != 4 {
		t.Errorf("last row %+v, want 4 calls at prog %d, %s", row, id1, statReplaced)
	}
	if status.Status != "incomplete" {
		t.Errorf("status %q, want incomplete; stderr:\n%s", status.Status, stderr)
	}
}

func checkLookupRows(t *testing.T, rows []statLine, id uint32, state string, hits, misses uint64) {
	t.Helper()
	if len(rows) < 4 || len(rows)%2 != 0 {
		t.Fatalf("expected pairs of hook rows: %+v", rows)
	}
	for i, name := range []string{"ninja_pols", "ninja_pols_miss"} {
		first, last := rows[i], rows[len(rows)-2+i]
		if first.Type != "stat" || first.Func != name || first.Calls.Total != 0 ||
			last.Type != "stat" || last.Func != name || last.ProgID != id || last.State != state || last.Calls.Total != []uint64{hits, misses}[i] {
			t.Errorf("%s: first %+v, last %+v", name, first, last)
		}
	}
}

// Exercise both sides of a real injected lookup, including the JSON
// point rows that remain available with --sum-progs.
func TestBpfStatLookupCLI(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	prog, id, _ := loadLookupGeneration(t, 1, "ninja", inject.LookupAny)
	rows, status, stderr := runStatRows(t, func(next func() statLine) {
		next()
		next()
		sendPolicies(t, prog, 1, 2, 3, 4, 5)
	}, "--func", "ninja_pols", "--func", "ninja_pols_miss", "--stat", "calls", "--sum-progs", "--no-follow", "-p", fmt.Sprint(id))
	checkLookupRows(t, rows, id, statNoFollow, 3, 2)
	if status.Status != "complete" {
		t.Errorf("status %+v, %s", status, stderr)
	}
}

// A member needed only for a sum must be resolved again after a reload.
// The second program still has rec_pols, but its value has no port.
func TestBpfStatArgFollowerCLI(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	first, id, _ := loadFollowGeneration(t, 1)
	var later uint32
	row, status, stderr := runStat(t, func(next func() statLine) {
		next()
		sendPolicies(t, first, 1, 2, 3, 4)
		_, later, _ = loadFollowGeneration(t, 2)
		for range 15 {
			l := next()
			if t.Failed() {
				return
			}
			if l.ProgID == later {
				return
			}
			if l.ProgID != id || l.Calls.Total != 3 || len(l.Values) != 1 || l.Values[0].Total != 3006 {
				t.Errorf("first generation: %+v", l)
				return
			}
		}
		t.Error("no row for the second program")
	}, "--stat", "sum(arg:value->port)", "--func", "rec_pols", "-p", fmt.Sprint(id))
	if row.ProgID != later || row.State != statSkipped || !strings.Contains(row.SkipReason, "filter_unresolved") || !strings.Contains(row.SkipReason, "port") || status.Status != "incomplete" {
		t.Errorf("last row %+v, status %+v\n%s", row, status, stderr)
	}
}

func TestBpfStatBySiteCLI(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	src := strings.Replace(followFixture(1), "return XDP_PASS;", `
 p=bpf_map_lookup_elem(&pols,&key);
 return p ? XDP_PASS : XDP_DROP;`, 1)
	elf, err := os.ReadFile(testutil.CompileBPFSource(t, src))
	if err != nil {
		t.Fatal(err)
	}
	result, err := inject.TransformLookup(elf, inject.LookupRequest{
		ELFSHA256: fmt.Sprintf("%x", sha256.Sum256(elf)), ProgramName: "follow_target", Auto: true, HookName: "rec", Stack: inject.StackAudit{LowestOffset: -64},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := result.Hooks[0]
	if len(h.Sites) != 2 {
		t.Fatalf("sites %v", h.Sites)
	}
	coll, err := ebpf.NewCollection(result.Spec)
	if err != nil {
		t.Fatal(err)
	}
	defer coll.Close()
	prog := coll.Programs["follow_target"]
	if err := coll.Maps["pols"].Put(uint32(1), [2]uint32{1, 2}); err != nil {
		t.Fatal(err)
	}
	info, err := prog.Info()
	if err != nil {
		t.Fatal(err)
	}
	id, _ := info.ID()
	path := filepath.Join(t.TempDir(), "hooks.json")
	file := hooksFileJSON{Version: hooksJSONVersion, Programs: []injectedProgJSON{{ProgID: uint32(id), Tag: "wrong", Hooks: []hookJSON{
		newHookJSON(h, h.When, []hookSiteJSON{siteJSON(h.Kind, h.Sites[0]), siteJSON(h.Kind, h.Sites[1])}),
	}}}}
	if err := writeJSONFile(path, file); err != nil {
		t.Fatal(err)
	}
	if _, err := statSites(path, []attach.Target{{Program: prog, ProgID: uint32(id), FuncName: h.Name}}); err == nil || !strings.Contains(err.Error(), "another load") {
		t.Fatalf("wrong tag: %v", err)
	}
	file.Programs[0].Tag = info.Tag
	if err := writeJSONFile(path, file); err != nil {
		t.Fatal(err)
	}
	last, status, stderr := runStat(t, func(next func() statLine) {
		first, other := next(), next()
		if first.By != "arg:site" || first.State != statNoFollow || !other.Other || other.Calls.Total != 0 {
			t.Errorf("first: %+v %+v", first, other)
			return
		}
		sendPolicies(t, prog, 1, 2, 1, 1)
		all := next()
		if all.Key != nil || all.Other || all.Calls.Total != 6 {
			t.Errorf("total: %+v", all)
			return
		}
		for _, site := range h.Sites {
			row := next()
			if row.Key == nil || row.Key.Value != int64(site.SitePC) || row.Calls.Total != 3 {
				t.Errorf("site %d: %+v", site.SitePC, row)
			}
		}
	}, "-p", fmt.Sprint(id), "--func", h.Name, "--hooks-json", path, "--stat", "calls by arg:site")
	if !last.Other || last.Calls.Total != 0 || status.Status != "complete" || !strings.Contains(stderr, "not following reloads") {
		t.Errorf("last %+v status %+v stderr %s", last, status, stderr)
	}
}

func TestBpfStatByFieldCLI(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	prog, id := loadStatTarget(t)
	last, status, _ := runStat(t, func(next func() statLine) {
		next()
		next()
		for _, proto := range []byte{6, 17, 6} {
			pkt := make([]byte, 64)
			pkt[12], pkt[14], pkt[17], pkt[23] = 8, 0x45, 50, proto
			if _, err := prog.Run(&ebpf.RunOptions{Data: pkt}); err != nil {
				t.Error(err)
				return
			}
		}
		for i, n := range []uint64{3, 2, 1} {
			row := next()
			if row.By != "ipv4.protocol" || row.Calls.Total != n || len(row.Values) != 2 || row.Values[0].Total != 30*n || row.Values[1].Missing.Total != n || i > 0 && (row.Key == nil || row.Key.Value != []int64{0, 6, 17}[i]) {
				t.Errorf("row %d: %+v", i, row)
			}
		}
	}, "-p", fmt.Sprint(id), "--stat", "(payload=sum(ipv4.total_length - ipv4.ihl * 4),sum(vlan.tci)) by ipv4.protocol", "eth/vlan?/ipv4")
	if !last.Other || last.Calls.Total != 0 || status.Status != "complete" {
		t.Errorf("other %+v, status %+v", last, status)
	}
}

func TestBpfStatTablesCLI(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	prog, id := loadStatTarget(t)
	last, status, _ := runStat(t, func(next func() statLine) {
		for _, stat := range []int{1, 2, 2, 3} {
			if row := next(); row.Stat != stat {
				t.Errorf("table %d: %+v", stat, row)
			}
		}
		pkt := make([]byte, 64)
		pkt[12], pkt[14], pkt[17], pkt[22], pkt[23] = 8, 0x45, 50, 64, 6
		for range 3 {
			if _, err := prog.Run(&ebpf.RunOptions{Data: pkt}); err != nil {
				t.Error(err)
				return
			}
		}
		for i, want := range []uint64{150, 192, 192, 0, 18} {
			row := next()
			if row.Stat != []int{1, 2, 2, 2, 3}[i] || row.Calls.Total != []uint64{3, 3, 3, 0, 3}[i] || len(row.Values) != 1 || row.Values[0].Total != want {
				t.Errorf("row %d: %+v", i, row)
			}
		}
	}, "-p", fmt.Sprint(id), "--stat", "sum(ipv4.total_length)", "--stat", "bytes by ipv4.ttl", "--stat", "sum(ipv4.protocol)", "eth/ipv4")
	if last.Stat != 3 || last.Calls.Total != 3 || status.Status != "complete" {
		t.Fatalf("last %+v status %+v", last, status)
	}
}

func TestBpfStatCaptureCLI(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	t.Run("default", func(t *testing.T) { checkStatCapture(t, 3) })
	t.Run("ident", func(t *testing.T) { checkStatCapture(t, 3, "--record-ident") })
	t.Run("none", func(t *testing.T) { checkStatCapture(t, 0, "--record", "none") })
	t.Run("exit-ident", func(t *testing.T) {
		checkStatCapture(t, 0, "--mode", "exit", "--record", "none", "--record-ident", "--legacy-timestamp")
	})
}

func checkStatCapture(t *testing.T, wantPorts int, flags ...string) {
	restoreRunGlobals(t)
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	prog, id, _ := loadFollowGeneration(t, 1)
	path := filepath.Join(t.TempDir(), "counts.pcapng")
	row, status, stderr := runStat(t, func(next func() statLine) {
		for _, n := range []int{1, 2} {
			if l := next(); l.Stat != n || l.Calls.Total != 0 {
				t.Errorf("initial row %+v", l)
				return
			}
		}
		sendPolicies(t, prog, 1, 2, 3, 4)
		l := next()
		if l.Stat != 1 || l.Calls.Total != 3 || len(l.Values) != 3 || l.Values[0].Total != 1001 || l.Values[1].Total != 1003 || l.Values[2].Total != 3006 {
			t.Errorf("values %+v", l)
		}
	}, append(flags, "-p", fmt.Sprint(id), "--func", "rec_pols", "--arg-filter", "value->port>=1001", "--stat", "(min(arg:value->port),max(arg:value->port),sum(arg:value->port))", "--stat", "(bytes,hist(pkt_len()))", "-w", path)...)
	if status.Status != "complete" || row.Stat != 2 || row.Calls.Total != 3 || len(row.Values) != 2 || row.Values[0].Total != 192 || !strings.Contains(stderr, "capture status=complete selected=3 exported=3") {
		t.Errorf("row %+v status %+v\n%s", row, status, stderr)
	}
	if n, err := countPcapPackets(path); err != nil || n != 3 {
		t.Errorf("merged pcapng %d records, %v", n, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	site := ""
	if wantPorts != 0 {
		site = "site_id=1 "
	}
	target := fmt.Sprintf("\nprogram %sid=%d hook=xdp name=follow_target func=rec_pols", site, id)
	clock := "clock=monotonic wall_offset_ns="
	if slices.Contains(flags, "--legacy-timestamp") {
		clock = "clock=reader"
	}
	if !strings.Contains(string(data), "bpf-ninja capture\n"+clock) || !strings.Contains(string(data), target) {
		t.Errorf("%v: missing clock or target %q in session comment", flags, target)
	}
	wantIdent := 0
	if slices.Contains(flags, "--record-ident") {
		wantIdent = 3
	}
	if got := len(regexp.MustCompile(`data_hard_start=0x[89a-f][0-9a-f]{15}`).FindAll(data, -1)); got != wantIdent {
		t.Errorf("%v: found %d packet identities, want %d", flags, got, wantIdent)
	}
	if got := strings.Count(string(data), "value->port="); got != wantPorts {
		t.Errorf("%v: found %d recorded port values", flags, got)
	}
}

func TestBpfStatByHeldCLI(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	server, err := follow.Listen(follow.Options{Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	first, id, _ := loadFollowGeneration(t, 1)
	_, status, stderr := runStat(t, func(next func() statLine) {
		if r := next(); r.State != statFollow || !next().Other {
			t.Errorf("first %+v", r)
			return
		}
		sendPolicies(t, first, 1)
		second, id2, _ := loadFollowGeneration(t, 1)
		if n, h := server.Announce(id2, []string{"rec_pols"}); n != 1 || h != 1 {
			t.Errorf("announced %d held %d", n, h)
			return
		}
		sendPolicies(t, second, 2, 2, 4)
		for range 12 {
			r := next()
			if r.Key == nil {
				continue
			}
			if r.Key.Value != 0 || r.State != statFollow || r.ProgID == id && r.Calls.Total != 1 {
				t.Errorf("key %+v", r)
				return
			}
			if r.ProgID == id2 && r.Calls.Total == 2 {
				return
			}
		}
		t.Error("missing later key")
	}, "--stat", "calls by eth.src[0:8]", "--func", "rec_pols", "-p", fmt.Sprint(id), "eth")
	if status.Status != "complete" {
		t.Errorf("status %+v stderr %s", status, stderr)
	}
}

func TestBpfStatRuntimeFollowerCLI(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	first, id, _ := loadFollowGeneration(t, 1)
	var later uint32
	row, status, stderr := runStat(t, func(next func() statLine) {
		next()
		next()
		sendPolicies(t, first, 1, 2, 2, 4)
		for i, want := range []uint64{3, 2, 1, 0} {
			l := next()
			if l.ProgID != id || l.Calls.Total != want || i == 1 && (l.Key == nil || l.Key.Value != 1002) || i == 2 && (l.Key == nil || l.Key.Value != 1001) || i == 3 && !l.Other {
				t.Errorf("row %d: %+v", i, l)
				return
			}
		}
		_, later, _ = loadFollowGeneration(t, 2)
		for range 60 {
			if l := next(); t.Failed() || l.ProgID == later {
				return
			}
		}
		t.Error("missing second program")
	}, "--stat", "calls by arg:value->port", "--func", "rec_pols", "-p", fmt.Sprint(id))
	if row.ProgID != later || row.State != statSkipped || !strings.Contains(row.SkipReason, "filter_unresolved") || !strings.Contains(row.SkipReason, "port") || status.Status != "incomplete" {
		t.Errorf("last row %+v, status %+v\n%s", row, status, stderr)
	}
}

// The replacement predates the poll cursor. Neither of its hooks is covered.
func TestBpfStatPreloadedLookupCLI(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	devBoundNetNS(t)
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	first, id, _ := loadLookupGeneration(t, 1, "ninja", inject.LookupAny)
	second, _, _ := loadLookupGeneration(t, 2, "ninja", inject.LookupAny)
	l, err := link.AttachXDP(link.XDPOptions{Program: first, Interface: lo.Attrs().Index, Flags: link.XDPGenericMode})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	rows, status, stderr := runStatRows(t, func(next func() statLine) {
		next()
		next()
		sendPolicies(t, first, 1, 2, 4, 5)
		if err := l.Update(second); err != nil {
			t.Error(err)
			return
		}
		sendPolicies(t, second, 1, 1, 1, 1)
	}, "--func", "ninja_pols", "--func", "ninja_pols_miss", "--stat", "calls", "-i", "lo")
	checkLookupRows(t, rows, id, statReplaced, 2, 2)
	if status.Status != "incomplete" {
		t.Fatalf("status %+v, %s", status, stderr)
	}
}
