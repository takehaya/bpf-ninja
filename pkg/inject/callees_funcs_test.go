package inject

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// calleesSubprogRaw is the raw load of an XDP program p that reads the clock
// and calls its subprogram q, which reads the clock and the NUMA node and
// tail-calls through map fd 8.
func calleesSubprogRaw(t *testing.T) RawProgram {
	t.Helper()
	u32 := &btf.Int{Name: "u32", Size: 4}
	i32 := &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}
	ctx := &btf.Pointer{Target: &btf.Struct{Name: "xdp_md", Size: 24, Members: []btf.Member{{Name: "data", Type: u32}}}}
	proto := &btf.FuncProto{Return: i32, Params: []btf.FuncParam{{Name: "ctx", Type: ctx}}}
	pFn := &btf.Func{Name: "p", Linkage: btf.GlobalFunc, Type: proto}
	qFn := &btf.Func{Name: "q", Linkage: btf.StaticFunc, Type: proto}
	call := asm.Instruction{OpCode: asm.OpCode(asm.JumpClass).SetJumpOp(asm.Call), Src: asm.PseudoCall, Constant: 2}
	insns := asm.Instructions{
		btf.WithFuncMetadata(asm.Mov.Reg(asm.R6, asm.R1).WithSymbol("p").WithSource(asm.Comment("entry")), pFn),
		asm.FnKtimeGetNs.Call(),
		asm.Mov.Reg(asm.R1, asm.R6), call,
		asm.Mov.Imm(asm.R0, 2), asm.Return(),
		btf.WithFuncMetadata(asm.Mov.Reg(asm.R6, asm.R1).WithSymbol("q").WithSource(asm.Comment("sub")), qFn),
		asm.FnKtimeGetNs.Call(),
		asm.FnGetNumaNodeId.Call().WithSource(asm.Comment("node")),
		asm.Mov.Reg(asm.R1, asm.R6), asm.LoadMapPtr(asm.R2, 8), asm.Mov.Imm(asm.R3, 0), asm.FnTailCall.Call(),
		asm.Mov.Imm(asm.R0, 0), asm.Return(),
	}
	builder := new(btf.Builder)
	fi, li, err := btf.MarshalExtInfos(insns, builder)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := builder.Marshal(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	types, err := btf.LoadSpecFromReader(bytes.NewReader(blob))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := insns.Marshal(&buf, rawByteOrder()); err != nil {
		t.Fatal(err)
	}
	raw, err := asm.AppendInstructions(nil, &buf, rawByteOrder(), "linux")
	if err != nil {
		t.Fatal(err)
	}
	return RawProgram{Instructions: raw, Type: ebpf.XDP, BTF: types, FuncInfo: fi, LineInfo: li, Maps: map[int32]RawMap{
		8: {Name: "progs", Type: ebpf.ProgramArray, KeySize: 4, ValueSize: 4},
	}}
}

// DiscoverCallSitesRaw ends each function where the next starts, names every
// site's function, and lists a callee once with its sites in every function.
func TestDiscoverCallSitesRawSubprogram(t *testing.T) {
	raw := calleesSubprogRaw(t)
	d, err := DiscoverCallSitesRaw(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := []FuncRange{{Name: "p", Start: 0, End: 6}, {Name: "q", Start: 6, End: 16}}; !slices.Equal(d.Funcs, want) {
		t.Errorf("funcs %+v, want %+v", d.Funcs, want)
	}
	type site struct {
		op         HookKind
		call, fn   string
		pc         uint32
		index      int
		ctx, cause string
	}
	list := func(sites []LookupSite) []site {
		var out []site
		for _, s := range sites {
			out = append(out, site{s.Op, s.Call, s.FuncName, s.SitePC, s.InstructionIndex, s.CtxSource, s.Reason})
		}
		return out
	}
	const adjacent = "call: the instruction before or after the call is a call"
	wantSites := []site{
		{HookCall, "bpf_ktime_get_ns", "p", 1, 1, "entry", ""},
		{HookCall, "bpf_ktime_get_ns", "q", 7, 7, "r6", adjacent},
		{HookCall, "bpf_get_numa_node_id", "q", 8, 8, "r6", adjacent},
	}
	if got := list(d.Sites); !slices.Equal(got, wantSites) {
		t.Errorf("sites %+v, want %+v", got, wantSites)
	}
	if got, want := list(d.TailCalls), []site{{HookTailCall, "", "q", 13, 12, "", ""}}; !slices.Equal(got, want) {
		t.Errorf("tail calls %+v, want %+v", got, want)
	}
	if len(d.Callees) != 2 || d.Callees[0].Name != "bpf_ktime_get_ns" || !slices.Equal(d.Callees[0].Sites, []uint32{1, 7}) ||
		d.Callees[1].Name != "bpf_get_numa_node_id" || !slices.Equal(d.Callees[1].Sites, []uint32{8}) {
		t.Errorf("callees %+v", d.Callees)
	}
	wantLabels := map[uint32]string{1: "bpf_ktime_get_ns@p+1", 7: "bpf_ktime_get_ns@q+1", 8: "bpf_get_numa_node_id@q+2", 13: "tail_call@q+7"}
	for pc, label := range wantLabels {
		if d.Labels[pc] != label {
			t.Errorf("label of %d is %q, want %q", pc, d.Labels[pc], label)
		}
	}
	if len(d.Labels) != len(wantLabels) || len(d.Fingerprint) != len("sha256:")+64 {
		t.Errorf("labels %v, fingerprint %q", d.Labels, d.Fingerprint)
	}
}

// A program the transform does not take lists nothing: the refusal of its
// site discovery is the result.
func TestDiscoverCallSitesRawRefusals(t *testing.T) {
	raw := calleesSubprogRaw(t)
	raw.Type = ebpf.Kprobe
	d, err := DiscoverCallSitesRaw(raw, nil)
	if !errors.Is(err, ErrRefused) || err.Error() != "inject: refused: only XDP, tc, cgroup_skb and netfilter programs are supported" {
		t.Errorf("kprobe: %v", err)
	}
	if d.Sites != nil || d.Funcs != nil || d.Labels != nil || d.Fingerprint != "" {
		t.Errorf("kprobe: discovery %+v", d)
	}
	raw = calleesSubprogRaw(t)
	raw.BTF = nil
	if _, err := DiscoverCallSitesRaw(raw, nil); !errors.Is(err, ErrRefused) || err.Error() != "inject: refused: program BTF is required" {
		t.Errorf("no BTF: %v", err)
	}
}
