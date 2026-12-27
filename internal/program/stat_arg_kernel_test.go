package program

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/setmap"
	"github.com/takehaya/bpf-ninja/internal/testutil"
)

func statArgs(t *testing.T, target attach.Target, expressions ...string) filter.TargetFilters {
	t.Helper()
	tf := filter.TargetFilters{StatArgs: map[int]filter.StatArg{}}
	for i, expr := range expressions {
		if expr == "" {
			continue
		}
		name, be := strings.CutPrefix(expr, "be:")
		p, err := target.ResolveStatArg(name)
		if err != nil {
			t.Fatal(err)
		}
		tf.StatArgs[i] = filter.StatArg{Param: p, BigEndian: be}
	}
	return tf
}

func TestBpfStatArgStatus(t *testing.T) {
	f := loadArgIndexFixture(t)
	for _, name := range []string{"idx_sessions_update", "idx_copies_update"} {
		t.Run(name, func(t *testing.T) {
			target := f.targets[name]
			tf := statArgs(t, target, "status.ret", "status.flags", "key[0]")
			p := loadStatOrFail(t, []attach.Target{target}, Stage{}, []filter.TargetFilters{tf}, "ret", "flags", "keys")
			f.resetSessions()
			for _, k := range []byte{1, 1, 2, 1} {
				runWithMarker(t, target.Program, k)
			}
			s := readStatOrFail(t, p, 0)
			if got := s.totals(); !slices.Equal(got, []uint64{4, ^uint64(33), 4, 5}) || !slices.Equal(s.Signed, []bool{true, false, false}) || sumCPUs(s.Missing[2]) != 0 || !p.plan.packetFree() {
				t.Fatalf("calls and sums %v, signed %v, missing %v, packet free %v", got, s.Signed, s.Missing, p.plan.packetFree())
			}
		})
	}
}

// Mutate the same map element in the callee. A NULL argument on one run
// must affect only the member columns, at both entry and exit.
func TestBpfStatArgMembers(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	src := strings.Replace(argMemberSource, "return 0;", `
    __u32 k = 0;
    struct classifier_query *v = bpf_map_lookup_elem(&queries, &k);
    if (v) v->target.small = -9;
    return 0;`, 1)
	prog := loadXDPByName(t, src, "member_target")
	target := followerTarget(t, progID(t, prog), "sdf_classify")
	for _, exit := range []bool{false, true} {
		t.Run(fmt.Sprintf("exit=%v", exit), func(t *testing.T) {
			tf := statArgs(t, target, "q->target.small", "be:q->target.port", "be:q->target.pdr_id", "be:q->seid", "n", "", "be:n", "q->target.pdr_id")
			names := []string{"small", "port", "id_be", "seid", "n", "bytes", "n_be", "id"}
			stage := Stage{IsFexit: exit, RawReturn: exit, Expr: "where pkt_len() == 64"}
			p := loadStatOrFail(t, []attach.Target{target}, stage, []filter.TargetFilters{tf}, names...)
			for _, k := range []byte{0, 1, 0} {
				runWithMarker(t, prog, k)
			}
			s := readStatOrFail(t, p, 0)
			small := int64(-14)
			if exit {
				small = -18
			}
			// 0xfffa -> 0xfaff, signed 0xfffffffd -> 0xfdffffff.
			want := []uint64{3, uint64(small), 2 * 64255, ^uint64(67108865), 10 << 56, 21, 192, 21 << 24, ^uint64(5)}
			if got := s.totals(); !slices.Equal(got, want) {
				t.Errorf("calls and sums %v want %v", got, want)
			}
			for i, n := range []uint64{1, 1, 1, 1, 0, 0, 0, 1} {
				if got := sumCPUs(s.Missing[i]); got != n {
					t.Errorf("%s missing %d want %d", names[i], got, n)
				}
			}
			fields := append([]string{"calls"}, names...)
			fields = append(fields, "small_missing", "port_missing", "id_be_missing", "seid_missing", "id_missing")
			if got := statColumnNames(t, p); !slices.Equal(got, fields) {
				t.Errorf("BTF fields %v, want %v", got, fields)
			}
		})
	}
}

// Force -EFAULT after the first member's NULL check. This must not
// suppress the following member or turn a failed read into a valid zero.
func TestBpfStatArgFault(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	prog := loadXDPByName(t, argMemberSource, "member_target")
	target := followerTarget(t, progID(t, prog), "sdf_classify")
	tf := statArgs(t, target, "q->imsi", "q->seid")
	plan := statPlan(t, ebpf.XDP, Stage{})
	p := &Probe{plan: plan}
	defer func() { _ = p.Close() }()
	plan.slots = 1
	plan.stages[0].Stats = []StatSpec{{Columns: []string{"imsi", "seid"}}}
	if err := p.createStatMaps([]attach.Target{target}, []filter.TargetFilters{tf}, false, false); err != nil {
		t.Fatal(err)
	}
	insns := plan.statInsns(t, tf, 0)
	i := slices.Index(insns, asm.FnProbeReadKernel.Call())
	if i < 0 {
		t.Fatal("no member read")
	}
	insns = slices.Insert(insns, i, asm.Mov.Imm(asm.R3, 1))
	if err := attachTracingProbe(p, prog, "stat_fault", target.FuncName, ebpf.AttachTraceFEntry, insns, false, target.Availability); err != nil {
		t.Fatal(err)
	}
	plan.stat.bind(0, p.progs[0], false, tf.StatArgs)
	for range 3 {
		runWithMarker(t, prog, 0)
	}
	s := readStatOrFail(t, p, 0)
	if !slices.Equal(s.totals(), []uint64{3, 0, 15}) || sumCPUs(s.Missing[0]) != 3 || sumCPUs(s.Missing[1]) != 0 {
		t.Errorf("counts %v, missing %v", s.totals(), s.Missing)
	}
}

func TestBpfStatArgStatic(t *testing.T) {
	testutil.SkipIfNotRoot(t)
	live := strings.Replace(statDeadCtxSource, "KEEP", `asm volatile("" : : "r"(ctx));`, 1)
	middle := strings.Replace(live, "int value", "int unused, int value", 1)
	middle = strings.Replace(middle, "classify(ctx, g)", "classify(ctx, g + 1, g)", 1)
	t.Run("filter with dead middle", func(t *testing.T) {
		prog := loadXDPByName(t, middle, "dead_ctx")
		target := followerTarget(t, progID(t, prog), "classify")
		args, err := filter.ParseAndValidateFilters([]string{"value==7"}, target.Params)
		if err != nil {
			t.Fatal(err)
		}
		unused, err := filter.ParseAndValidateFilters([]string{"unused==8"}, target.Params)
		if err != nil {
			t.Fatal(err)
		}
		a := statSet(t, "a", "unused:u32")
		for _, x := range []uint64{7, 8} {
			if err := a.Def.Add(map[string]string{"unused": fmt.Sprint(x)}, setmap.EntryValue{Tag: x + 100}); err != nil {
				t.Fatal(err)
			}
		}
		sets := []*setmap.Set{a}
		fs, err := filter.ResolveSetFilters(sets, []string{"a"}, target.Params)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name string
			tf   filter.TargetFilters
			sets []*setmap.Set
			by   string
		}{
			{"value", filter.TargetFilters{Args: args}, nil, ""},
			{"unused", filter.TargetFilters{Args: unused}, nil, ""},
			{"tag", filter.TargetFilters{Sets: fs}, sets, "@a"},
		} {
			for _, exit := range []bool{false, true} {
				for _, columns := range [][]string{nil, {"bytes"}} {
					stage := Stage{IsFexit: exit, RawReturn: exit, Stats: []StatSpec{{Columns: columns, By: tc.by}}}
					probe, err := LoadStat([]attach.Target{target}, stage, []filter.TargetFilters{tc.tf}, true, tc.sets, false)
					if probe != nil {
						_ = probe.Close()
					}
					if err == nil || !strings.Contains(err.Error(), "cannot verify argument position") {
						t.Errorf("%s exit=%t columns=%v: got %v, want refusal about the argument position", tc.name, exit, columns, err)
					}
				}
			}
		}
	})
	for _, tc := range []struct {
		name, src string
		refused   bool
	}{
		{"live", live, false},
		{"dead ctx", strings.Replace(statDeadCtxSource, "KEEP", "", 1), true},
		{"dead middle", middle, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prog := loadXDPByName(t, tc.src, "dead_ctx")
			target := followerTarget(t, progID(t, prog), "classify")
			tf := statArgs(t, target, "value")
			p, err := LoadStat([]attach.Target{target}, Stage{Stats: []StatSpec{{Columns: []string{"v"}}}}, []filter.TargetFilters{tf}, true, nil, false)
			if p != nil {
				defer func() { _ = p.Close() }()
			}
			if tc.refused {
				if err == nil || !strings.Contains(err.Error(), `cannot verify argument position for "value"`) {
					t.Errorf("got %v, want refusal about the argument position", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for range 3 {
				runWithMarker(t, prog, 1)
			}
			if got := readStatOrFail(t, p, 0).totals(); !slices.Equal(got, []uint64{3, 21}) {
				t.Fatal(got)
			}
		})
	}
}
