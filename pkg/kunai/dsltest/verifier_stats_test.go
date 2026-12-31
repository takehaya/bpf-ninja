package dsltest

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/cilium/ebpf"

	"github.com/takehaya/bpf-ninja/pkg/kunai"
)

// verifierProbes are the filters behind the kernel 7.0 measurements in
// docs/ja/adr/0003-mask-bpf-loop-cursor.md: TCP option walks (S, P), an
// IPv4 option walk (P3) and controls without option walks (C). W1 has
// several walks in a row: where the verifier knows the values at a loop's
// entry, each walk multiplies its work (emitLoopCall,
// docs/en/adr/0004-hide-loop-entry-values.md).
var verifierProbes = []struct{ name, expr string }{
	{"S1", "eth/ipv4/tcp where ipv4.options.valid and (tcp.options.valid and ((tcp.options.MSS.value == 1460) and (tcp.options.WS.shift == 7)))"},
	{"S2", "eth/ipv4/tcp[options.valid] where (tcp.options.MSS.value == 1460) and (tcp.options.WS.shift == 7)"},
	{"S3", "eth/ipv4/tcp[options.valid, mss.value == 1460, ws.shift == 7]"},
	{"S4", "eth/ipv4/tcp[mss.value == 1460, ws.shift == 7] where tcp.dport == 80"},
	{"S5", "eth/ipv4/(tcp[mss.value == 1460, ws.shift == 7]|udp) where tcp.options.valid"},
	{"S6", "eth/vlan?/ipv4/tcp where all((tcp.options.SACK.blocks.right == 200) or (vlan.tci == 5))"},
	{"P1", "eth/ipv4/tcp[mss.value == 1460]"},
	{"P2", "eth/ipv4/tcp where tcp.options.valid"},
	{"P3", "eth/ipv4/tcp where ipv4.options.valid"},
	{"C1", "eth/ipv6{1,5}/tcp"},
	{"C2", "eth/vlan?/ipv6/tcp where ipv6.exts[ipv6.hop_limit].next_header == 6"},
	{"C3", "eth/(ipv4|ipv6)/tcp"},
	{"W1", "eth/mpls+/ipv6/udp/geneve/ipv4[rr.length == 3, router_alert.length == 4]"},
}

// verifierBaseline holds the processed insns of each probe on the
// ghcr.io/cilium/ci-kernels images, keyed by kernelKey. Refresh a row by
// pasting the VSTAT-BASELINE line that TestVerifierStats logs.
var verifierBaseline = map[string]map[string]int{
	"6.1":  {"S1": 2771, "S2": 1431, "S3": 1429, "S4": 1371, "S5": 1387, "S6": 5089, "P1": 1631, "P2": 1009, "P3": 959, "C1": 6858, "C2": 2577, "C3": 1208, "W1": 2819},
	"6.6":  {"S1": 4724, "S2": 2089, "S3": 2087, "S4": 2017, "S5": 2031, "S6": 7459, "P1": 3240, "P2": 1575, "P3": 1661, "C1": 7882, "C2": 3015, "C3": 1490, "W1": 5916},
	"6.12": {"S1": 2471, "S2": 1246, "S3": 1244, "S4": 1224, "S5": 1227, "S6": 4874, "P1": 1559, "P2": 1012, "P3": 940, "C1": 3979, "C2": 2562, "C3": 1209, "W1": 2609},
	"6.15": {"S1": 2442, "S2": 1223, "S3": 1221, "S4": 1208, "S5": 1222, "S6": 4593, "P1": 1554, "P2": 1008, "P3": 901, "C1": 3974, "C2": 2541, "C3": 1240, "W1": 7635},
	"6.18": {"S1": 2442, "S2": 1223, "S3": 1221, "S4": 1208, "S5": 1222, "S6": 4747, "P1": 1554, "P2": 1008, "P3": 901, "C1": 3862, "C2": 2529, "C3": 1234, "W1": 2356},
	"7.0":  {"S1": 5352, "S2": 2653, "S3": 2651, "S4": 2630, "S5": 2651, "S6": 5380, "P1": 1870, "P2": 1174, "P3": 969, "C1": 4002, "C2": 2585, "C3": 1262, "W1": 2574},
	"7.1":  {"S1": 2648, "S2": 1330, "S3": 1328, "S4": 1296, "S5": 1335, "S6": 4779, "P1": 1570, "P2": 1024, "P3": 917, "C1": 3982, "C2": 2577, "C3": 1258, "W1": 2386},
	"7.2":  {"S1": 2648, "S2": 1330, "S3": 1328, "S4": 1296, "S5": 1335, "S6": 4779, "P1": 1570, "P2": 1024, "P3": 917, "C1": 3982, "C2": 2577, "C3": 1258, "W1": 2386},
	"7.3":  {"S1": 2648, "S2": 1330, "S3": 1328, "S4": 1296, "S5": 1335, "S6": 4779, "P1": 1570, "P2": 1024, "P3": 917, "C1": 3982, "C2": 2577, "C3": 1258, "W1": 2386},
}

// verifierHeadroom scales a baseline into the budget. Point releases move
// processed by a few percent; the regressions this guards against were 2-4x.
const verifierHeadroom = 1.5

var (
	verifierStatsRe = regexp.MustCompile(`processed (\d+) insns \(limit \d+\) max_states_per_insn (\d+) total_states (\d+) peak_states (\d+) mark_read (\d+)`)
	verifierTimeRe  = regexp.MustCompile(`verification time (\d+) usec`)
)

// kernelKey reduces a kernel release such as "7.3.0-rc4" to "7.3", so a
// point release or an rc-to-GA move keeps its baseline row.
func kernelKey(release string) string {
	parts := strings.SplitN(release, ".", 3)
	if len(parts) < 2 {
		return release
	}
	return parts[0] + "." + parts[1]
}

// TestVerifierStats logs one VSTAT line per probe with the verifier's
// statistics on the running kernel, then a VSTAT-BASELINE line in the shape
// of a verifierBaseline row. It runs only as root and returns otherwise
// rather than skipping, so the privileged runner sees no unexpected skip.
// With KUNAI_VERIFIER_STRICT=1, which privileged.py --kernel sets, a probe
// whose processed exceeds its baseline times verifierHeadroom fails, and so
// does a kernel or probe without a baseline. Without it, the same findings
// are only logged, so a developer host kernel never fails. vtime_us depends
// on the kernel build; compare only processed and the state counts.
func TestVerifierStats(t *testing.T) {
	if os.Getuid() != 0 {
		return
	}
	strict := os.Getenv("KUNAI_VERIFIER_STRICT") == "1"
	report := t.Logf
	if strict {
		report = t.Errorf
	}
	release, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	kernel := strings.TrimSpace(string(release))
	key := kernelKey(kernel)
	processed := make(map[string]int, len(verifierProbes))
	for _, p := range verifierProbes {
		out, err := kunai.Compile(p.expr, specHostCaps["xdp_entry"]())
		if err != nil {
			t.Fatalf("%s: compile %q: %v", p.name, p.expr, err)
		}
		scratch, err := ebpf.NewMap(&ebpf.MapSpec{Name: "dslt_sc", Type: ebpf.PerCPUArray, KeySize: 4, ValueSize: scratchSize + fakeArgsSize, MaxEntries: 1})
		if err != nil {
			t.Fatalf("create scratch map: %v", err)
		}
		keys, err := ebpf.NewMap(&ebpf.MapSpec{Name: "dslt_key", Type: ebpf.Array, KeySize: 4, ValueSize: keyValueSize, MaxEntries: 1})
		if err != nil {
			_ = scratch.Close()
			t.Fatalf("create key map: %v", err)
		}
		insns := buildXDPWrapper(out, scratch.FD(), keys.FD(), XDPPass, nil)
		spec := &ebpf.ProgramSpec{Name: "dslt_stat", Type: ebpf.XDP, Instructions: insns, License: "GPL"}
		prog, err := ebpf.NewProgramWithOptions(spec, ebpf.ProgramOptions{LogLevel: ebpf.LogLevelStats, LogSizeStart: 1 << 16})
		_ = scratch.Close()
		_ = keys.Close()
		if err != nil {
			t.Fatalf("%s: load: %v", p.name, err)
		}
		log := prog.VerifierLog
		_ = prog.Close()
		s, v := verifierStatsRe.FindStringSubmatch(log), verifierTimeRe.FindStringSubmatch(log)
		if s == nil || v == nil {
			t.Fatalf("%s: no statistics in the verifier log: %q", p.name, log)
		}
		n, err := strconv.Atoi(s[1])
		if err != nil {
			t.Fatalf("%s: parse processed %q: %v", p.name, s[1], err)
		}
		processed[p.name] = n
		t.Logf("VSTAT kernel=%s probe=%s insns=%d processed=%s max_states_per_insn=%s total_states=%s peak_states=%s mark_read=%s vtime_us=%s",
			kernel, p.name, len(insns), s[1], s[2], s[3], s[4], s[5], v[1])
	}

	var row strings.Builder
	fmt.Fprintf(&row, "VSTAT-BASELINE %q: {", key)
	for i, p := range verifierProbes {
		if i > 0 {
			row.WriteString(", ")
		}
		fmt.Fprintf(&row, "%q: %d", p.name, processed[p.name])
	}
	row.WriteString("},")
	t.Logf("%s strict=%v", row.String(), strict)

	base, ok := verifierBaseline[key]
	if !ok {
		if strict {
			t.Errorf("no verifier baseline for kernel %s (%s); add the VSTAT-BASELINE line above to verifierBaseline", key, kernel)
		} else {
			t.Logf("no verifier baseline for kernel %s (%s); the table covers the ci-kernels images only", key, kernel)
		}
		return
	}
	for _, p := range verifierProbes {
		b, ok := base[p.name]
		if !ok {
			report("%s: no verifier baseline on kernel %s; refresh the row from the VSTAT-BASELINE line above", p.name, key)
			continue
		}
		budget := int(float64(b) * verifierHeadroom)
		switch got := processed[p.name]; {
		case got > budget:
			report("%s: processed %d exceeds budget %d (baseline %d x %.1f) on kernel %s", p.name, got, budget, b, verifierHeadroom, key)
		case float64(got) < float64(b)/verifierHeadroom:
			t.Logf("%s: processed %d is well below baseline %d on kernel %s; refresh the row", p.name, got, b, key)
		}
	}
}
