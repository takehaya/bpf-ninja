package program

import (
	"slices"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/hook"
	"github.com/takehaya/bpf-ninja/internal/testutil"
	"github.com/takehaya/bpf-ninja/pkg/kunai/codegen"
)

func loadBenchStaticTCTarget(tb testing.TB) *ebpf.Program {
	tb.Helper()
	testutil.SkipIfNotRoot(tb)
	integer := &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}
	ctx := &btf.Pointer{Target: &btf.Struct{Name: "__sk_buff", Size: 192}}
	entry := &btf.Func{Name: "tc_target", Linkage: btf.GlobalFunc, Type: &btf.FuncProto{Return: integer, Params: []btf.FuncParam{{Name: "ctx", Type: ctx}}}}
	fn := &btf.Func{Name: "static_hook", Linkage: btf.StaticFunc, Type: &btf.FuncProto{Return: integer, Params: []btf.FuncParam{
		{Name: "ctx", Type: ctx}, {Name: "value", Type: &btf.Pointer{Target: integer}},
	}}}
	insns := asm.Instructions{
		asm.StoreImm(asm.RFP, -8, 7, asm.Word), asm.Mov.Reg(asm.R2, asm.RFP), asm.Add.Imm(asm.R2, -8), asm.Call.Label(fn.Name),
		asm.Mov.Imm(asm.R0, 0), asm.Return(),
		btf.WithFuncMetadata(asm.Mov.Imm(asm.R0, 2).WithSymbol(fn.Name), fn), asm.Return(),
	}
	insns[0] = btf.WithFuncMetadata(insns[0].WithSymbol(entry.Name), entry)
	target, err := ebpf.NewProgram(&ebpf.ProgramSpec{Name: "tc_static_bench", Type: ebpf.SchedCLS, License: "GPL", Instructions: insns})
	if err != nil {
		tb.Fatalf("target load: %+v", err)
	}
	tb.Cleanup(func() { _ = target.Close() })
	return target
}

func summarizeTrials(samples []float64) (median, minV, maxV float64) {
	cp := slices.Clone(samples)
	slices.Sort(cp)
	return cp[len(cp)/2], cp[0], cp[len(cp)-1]
}

func runTestRunNsPerOp(tb testing.TB, prog *ebpf.Program, pkt []byte, repeat uint32) float64 {
	tb.Helper()
	_, dur, err := prog.Benchmark(pkt, int(repeat), nil)
	if err != nil {
		tb.Fatalf("prog.Benchmark: %v", err)
	}
	return float64(dur.Nanoseconds())
}

func countHelpers(insns asm.Instructions) (lookups, probeReads, jiffies int) {
	for _, ins := range insns {
		if !ins.IsBuiltinCall() {
			continue
		}
		switch asm.BuiltinFunc(ins.Constant) {
		case asm.FnMapLookupElem:
			lookups++
		case asm.FnProbeReadKernel:
			probeReads++
		case asm.FnJiffies64:
			jiffies++
		}
	}
	return lookups, probeReads, jiffies
}

// BenchmarkDatapathTuning runs 7 interleaved A/B trials (Repeat=100_000 in
// BPF_PROG_TEST_RUN) for each of the three datapath optimizations:
//  1. NoPacketRead zero-scratch fast path (`where action == XDP_DROP` reject)
//  2. GatedEarlySkip symmetric pre-hold bail-out on packetless callbacks
//  3. emitBatchedProbeReads in static subfunction prologues (`staticTCHook`)
//
// Run with:
//
//	sudo go test -tags=enable_libpcap -bench=BenchmarkDatapathTuning -benchtime=1x -v ./internal/program/
func BenchmarkDatapathTuning(b *testing.B) {
	testutil.SkipIfNotRoot(b)
	const (
		trials = 7
		repeat = uint32(100_000)
	)
	pkt := tcpPacket(0x55, 1234, 443)

	b.Run("Item1_NoPacketRead", func(b *testing.B) {
		target := loadDummyXDP(b)
		h, _ := hook.ByName(hook.KindXDP)
		stages := []Stage{{Expr: "where action == XDP_DROP", IsFexit: true}}
		comp, _, _, err := compileStages(stages, true, ebpf.XDP, nil)
		if err != nil {
			b.Fatal(err)
		}
		baseOut := comp[0].out
		baseOut.Capture.NoPacketRead = false // simulate pre-tuning scratch copy
		tunedOut := comp[0].out              // NoPacketRead == true

		attachVariant := func(out codegen.Output, needScratch bool) (*Probe, asm.Instructions) {
			outer, inners, err := createShardedRingbuf("bench_i1")
			if err != nil {
				b.Fatal(err)
			}
			probe := &Probe{EventsMap: outer, InnerMaps: inners, IsFexit: true, maps: append([]*ebpf.Map{outer}, inners...)}
			if err := probe.initExportStats(); err != nil {
				_ = probe.Close()
				b.Fatal(err)
			}
			scratchFD := 0
			if needScratch {
				scratchFD, err = probe.createScratch("bench_i1")
				if err != nil {
					_ = probe.Close()
					b.Fatal(err)
				}
			}
			insns, err := buildTracingInsnsForHook(h, out, filter.TargetFilters{}, outer.FD(), scratchFD, probe.StatsMap.FD(), true, 8, nil, nil, 0)
			if err != nil {
				_ = probe.Close()
				b.Fatal(err)
			}
			if err := attachTracingProbe(probe, target, "bench_i1", xdpFuncName, ebpf.AttachTraceFExit, insns, false, attach.FuncAvailability{}); err != nil {
				_ = probe.Close()
				b.Fatal(err)
			}
			return probe, insns
		}

		// Warmup & verify zero captures on reject path + measure baseline trampoline cost.
		baseOnly := runTestRunNsPerOp(b, target, pkt, repeat)
		var baseSamples, tunedSamples []float64
		var baseInsns, tunedInsns asm.Instructions

		for i := range trials {
			if i%2 == 0 {
				pA, insA := attachVariant(baseOut, true)
				baseInsns = insA
				baseSamples = append(baseSamples, runTestRunNsPerOp(b, target, pkt, repeat))
				stA, err := pA.ExportStats()
				if err != nil || stA.Submitted != 0 {
					_ = pA.Close()
					b.Fatalf("Item1 baseline unexpected stats: %+v err=%v", stA, err)
				}
				_ = pA.Close()

				pB, insB := attachVariant(tunedOut, false)
				tunedInsns = insB
				tunedSamples = append(tunedSamples, runTestRunNsPerOp(b, target, pkt, repeat))
				stB, err := pB.ExportStats()
				if err != nil || stB.Submitted != 0 {
					_ = pB.Close()
					b.Fatalf("Item1 tuned unexpected stats: %+v err=%v", stB, err)
				}
				_ = pB.Close()
			} else {
				pB, insB := attachVariant(tunedOut, false)
				tunedInsns = insB
				tunedSamples = append(tunedSamples, runTestRunNsPerOp(b, target, pkt, repeat))
				stB, err := pB.ExportStats()
				if err != nil || stB.Submitted != 0 {
					_ = pB.Close()
					b.Fatalf("Item1 tuned unexpected stats: %+v err=%v", stB, err)
				}
				_ = pB.Close()

				pA, insA := attachVariant(baseOut, true)
				baseInsns = insA
				baseSamples = append(baseSamples, runTestRunNsPerOp(b, target, pkt, repeat))
				stA, err := pA.ExportStats()
				if err != nil || stA.Submitted != 0 {
					_ = pA.Close()
					b.Fatalf("Item1 baseline unexpected stats: %+v err=%v", stA, err)
				}
				_ = pA.Close()
			}
		}

		bMed, bMin, bMax := summarizeTrials(baseSamples)
		tMed, tMin, tMax := summarizeTrials(tunedSamples)
		bL, bP, _ := countHelpers(baseInsns)
		tL, tP, _ := countHelpers(tunedInsns)
		b.Logf("Item1 unattached=%.2f ns/op | baseline=%.2f [%.2f..%.2f] ns/op (%d insns, %d lookups, %d probe_reads) | tuned=%.2f [%.2f..%.2f] ns/op (%d insns, %d lookups, %d probe_reads) | delta=%.2f ns/op (%.1f%%)",
			baseOnly, bMed, bMin, bMax, len(baseInsns), bL, bP, tMed, tMin, tMax, len(tunedInsns), tL, tP, tMed-bMed, (tMed-bMed)/bMed*100)
	})

	b.Run("Item2_GatedEarlySkip", func(b *testing.B) {
		target := loadDummyXDP(b)
		xdpH, _ := hook.ByName(hook.KindXDP)
		// Construct a hook modeling a packetless callback (e.g. sock-ops STATE_CB /
		// sk-reuseport NULL skb): PacketPrologue exits to "exit" immediately, and
		// GatedEarlySkip checks the same condition before touching holdDepth.
		makeHook := func(withSkip bool) *hook.Hook {
			clone := *xdpH
			clone.PrologueCanExit = true
			clone.PacketPrologue = func() (asm.Instructions, error) {
				base, err := xdpH.PacketPrologue()
				if err != nil {
					return nil, err
				}
				// Runtime-conditional bail-out matching sock-ops/sk-reuseport
				// packetless callbacks (both branches reachable to the verifier).
				return append(asm.Instructions{
					asm.LoadMem(asm.R2, asm.R1, 0, asm.DWord),
					asm.JNE.Imm(asm.R2, 0, "exit"),
				}, base...), nil
			}
			if withSkip {
				clone.GatedEarlySkip = func() (asm.Instructions, error) {
					return asm.Instructions{
						asm.LoadMem(asm.R2, asm.R1, 0, asm.DWord),
						asm.JNE.Imm(asm.R2, 0, "exit"), // exits before holdDepth on packetless callback
					}, nil
				}
			}
			return &clone
		}

		attachGated := func(h *hook.Hook) (*Probe, asm.Instructions, asm.Instructions) {
			outer, inners, err := createShardedRingbuf("bench_i2")
			if err != nil {
				b.Fatal(err)
			}
			probe := &Probe{EventsMap: outer, InnerMaps: inners, IsFexit: true, maps: append([]*ebpf.Map{outer}, inners...)}
			if err := probe.initExportStats(); err != nil {
				_ = probe.Close()
				b.Fatal(err)
			}
			holdFD, holdStopFD, entryCapLen, err := probe.createGatedHold(64, EmitBoth)
			if err != nil {
				_ = probe.Close()
				b.Fatal(err)
			}
			entryInsns, err := buildGatedEntryInsns(h, codegen.Output{}, filter.TargetFilters{}, holdFD, holdStopFD, probe.StatsMap.FD(), 0, nil, nil, EmitBoth, entryCapLen, 0)
			if err != nil {
				_ = probe.Close()
				b.Fatal(err)
			}
			exitInsns, err := buildGatedExitInsns(h, codegen.Output{}, filter.TargetFilters{}, outer.FD(), holdFD, probe.StatsMap.FD(), 0, nil, nil, EmitBoth, entryCapLen, 8, 0, true)
			if err != nil {
				_ = probe.Close()
				b.Fatal(err)
			}
			if err := attachTracingProbe(probe, target, "bench_i2_ent", xdpFuncName, ebpf.AttachTraceFEntry, entryInsns, false, attach.FuncAvailability{}); err != nil {
				_ = probe.Close()
				b.Fatal(err)
			}
			if err := attachTracingProbe(probe, target, "bench_i2_ext", xdpFuncName, ebpf.AttachTraceFExit, exitInsns, false, attach.FuncAvailability{}); err != nil {
				_ = probe.Close()
				b.Fatal(err)
			}
			return probe, entryInsns, exitInsns
		}

		var baseSamples, tunedSamples []float64
		var bEnt, bExt, tEnt, tExt asm.Instructions

		for i := range trials {
			runOne := func(withSkip bool) float64 {
				p, ent, ext := attachGated(makeHook(withSkip))
				if withSkip {
					tEnt, tExt = ent, ext
				} else {
					bEnt, bExt = ent, ext
				}
				ns := runTestRunNsPerOp(b, target, pkt, repeat)
				st, err := p.ExportStats()
				if err != nil || st.Submitted != 0 || st.HoldUnpaired != 0 || st.HoldOverwrite != 0 {
					_ = p.Close()
					b.Fatalf("Item2 (withSkip=%v) unexpected stats: %+v err=%v", withSkip, st, err)
				}
				_ = p.Close()
				return ns
			}
			if i%2 == 0 {
				baseSamples = append(baseSamples, runOne(false))
				tunedSamples = append(tunedSamples, runOne(true))
			} else {
				tunedSamples = append(tunedSamples, runOne(true))
				baseSamples = append(baseSamples, runOne(false))
			}
		}

		bMed, bMin, bMax := summarizeTrials(baseSamples)
		tMed, tMin, tMax := summarizeTrials(tunedSamples)
		bL1, _, bJ1 := countHelpers(bEnt)
		bL2, _, _ := countHelpers(bExt)
		b.Logf("Item2 baseline=%.2f [%.2f..%.2f] ns/op (entry=%d+%d lookups/jiffies, exit=%d lookups) | tuned=%.2f [%.2f..%.2f] ns/op (0 hold helpers on early skip; entry=%d insns, exit=%d insns) | delta=%.2f ns/op (%.1f%%)",
			bMed, bMin, bMax, bL1, bJ1, bL2, tMed, tMin, tMax, len(tEnt), len(tExt), tMed-bMed, (tMed-bMed)/bMed*100)
	})

	b.Run("Item3_BatchedProbeReads", func(b *testing.B) {
		target := loadBenchStaticTCTarget(b)
		dataOff, lenOff, dataLenOff, err := hook.SkBuffPacketOffsets()
		if err != nil {
			b.Fatal(err)
		}
		// Build a minimal fentry program with `where false` (NoPacketRead=true)
		// to isolate staticSkbPrologue's bpf_probe_read_kernel calls (3 separate vs 1 batched).
		stages := []Stage{{Expr: "where false", IsFexit: false}}
		comp, _, _, err := compileStages(stages, true, ebpf.SchedCLS, nil)
		if err != nil {
			b.Fatal(err)
		}
		makeStaticHook := func(batched bool) *hook.Hook {
			if batched {
				return staticTCHook(tcTestHook, "static_hook")
			}
			// Literal pre-tuning staticSkbPrologue: 3 separate bpf_probe_read_kernel calls.
			clone := *tcTestHook
			clone.PacketPrologue = func() (asm.Instructions, error) {
				insns := asm.Instructions{
					asm.StoreMem(asm.R10, -48, asm.R1, asm.DWord),
					asm.LoadMem(asm.R6, asm.R1, 0, asm.DWord),
				}
				for _, field := range []struct {
					offset uint32
					slot   int32
					size   int32
				}{{dataOff, -160, 8}, {lenOff, -152, 4}, {dataLenOff, -148, 4}} {
					insns = append(insns,
						asm.Mov.Reg(asm.R3, asm.R6), asm.Add.Imm(asm.R3, int32(field.offset)),
						asm.Mov.Reg(asm.R1, asm.R10), asm.Add.Imm(asm.R1, field.slot),
						asm.Mov.Imm(asm.R2, field.size), asm.FnProbeReadKernel.Call(),
						asm.JNE.Imm(asm.R0, 0, "exit"),
					)
				}
				return append(insns,
					asm.LoadMem(asm.R7, asm.R10, -160, asm.DWord),
					asm.LoadMem(asm.R9, asm.R10, -152, asm.Word),
					asm.LoadMem(asm.R8, asm.R10, -148, asm.Word),
					asm.Sub.Reg(asm.R9, asm.R8),
					asm.Add.Reg(asm.R8, asm.R9),
				), nil
			}
			return &clone
		}

		if p, err := makeStaticHook(false).PacketPrologue(); err != nil || countProbeReads(p) != 3 {
			b.Fatalf("baseline prologue reads=%d err=%v, want 3", countProbeReads(p), err)
		}
		if p, err := makeStaticHook(true).PacketPrologue(); err != nil || countProbeReads(p) != 1 {
			b.Fatalf("tuned prologue reads=%d err=%v, want 1", countProbeReads(p), err)
		}

		attachStatic := func(batched bool) (*Probe, asm.Instructions) {
			outer, inners, err := createShardedRingbuf("bench_i3")
			if err != nil {
				b.Fatal(err)
			}
			probe := &Probe{EventsMap: outer, InnerMaps: inners, maps: append([]*ebpf.Map{outer}, inners...)}
			if err := probe.initExportStats(); err != nil {
				_ = probe.Close()
				b.Fatal(err)
			}
			insns, err := buildTracingInsnsForHook(makeStaticHook(batched), comp[0].out, filter.TargetFilters{}, outer.FD(), 0, probe.StatsMap.FD(), false, 0, nil, nil, 0)
			if err != nil {
				_ = probe.Close()
				b.Fatal(err)
			}
			if err := attachTracingProbe(probe, target, "bench_i3", "static_hook", ebpf.AttachTraceFEntry, insns, false, attach.FuncAvailability{}); err != nil {
				_ = probe.Close()
				b.Fatal(err)
			}
			return probe, insns
		}

		unattached := runTestRunNsPerOp(b, target, pkt, repeat)
		var baseSamples, tunedSamples []float64
		var baseInsns, tunedInsns asm.Instructions

		for i := range trials {
			runOne := func(batched bool) (float64, asm.Instructions) {
				p, ins := attachStatic(batched)
				ns := runTestRunNsPerOp(b, target, pkt, repeat)
				st, err := p.ExportStats()
				if err != nil || st.Submitted != 0 {
					_ = p.Close()
					b.Fatalf("Item3 (batched=%v) unexpected stats: %+v err=%v", batched, st, err)
				}
				_ = p.Close()
				return ns, ins
			}
			if i%2 == 0 {
				nsA, insA := runOne(false) // 3 separate reads (pre-tuning)
				baseSamples, baseInsns = append(baseSamples, nsA), insA
				nsB, insB := runOne(true) // 1 batched read
				tunedSamples, tunedInsns = append(tunedSamples, nsB), insB
			} else {
				nsB, insB := runOne(true)
				tunedSamples, tunedInsns = append(tunedSamples, nsB), insB
				nsA, insA := runOne(false)
				baseSamples, baseInsns = append(baseSamples, nsA), insA
			}
		}

		bMed, bMin, bMax := summarizeTrials(baseSamples)
		tMed, tMin, tMax := summarizeTrials(tunedSamples)
		_, bP, _ := countHelpers(baseInsns)
		_, tP, _ := countHelpers(tunedInsns)
		b.Logf("Item3 unattached=%.2f ns/op | baseline(3 reads)=%.2f [%.2f..%.2f] ns/op (%d insns, %d probe_reads) | tuned(1 read)=%.2f [%.2f..%.2f] ns/op (%d insns, %d probe_reads) | delta=%.2f ns/op (%.1f%%)",
			unattached, bMed, bMin, bMax, len(baseInsns), bP, tMed, tMin, tMax, len(tunedInsns), tP, tMed-bMed, (tMed-bMed)/bMed*100)
	})
}
