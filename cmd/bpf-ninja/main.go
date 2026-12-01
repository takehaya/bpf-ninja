package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/cilium/ebpf"
	"io"
	"os"
	"os/signal"
	"runtime/pprof"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/urfave/cli/v3"

	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/capture"
	"github.com/takehaya/bpf-ninja/internal/capture/fastrb"
	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/follow"
	"github.com/takehaya/bpf-ninja/internal/hook"
	"github.com/takehaya/bpf-ninja/internal/output"
	"github.com/takehaya/bpf-ninja/internal/program"
	"github.com/takehaya/bpf-ninja/internal/record"
	"github.com/takehaya/bpf-ninja/internal/setmap"
)

// Set via -ldflags "-X main.version=... -X main.commit=... -X main.date=... -X main.builtBy=..."
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
	builtBy = "unknown"
)

// rootFlags returns a fresh set of root flags on every call. urfave/cli
// resets a flag's value on each Run but keeps its IsSet state and use
// count (which OnlyOnce checks), so a shared slice let one run's flags
// leak into the next newRootCommand() (tests run it many times).
func rootFlags() []cli.Flag {
	return []cli.Flag{
		&cli.StringFlag{
			Name: "interface", Aliases: []string{"i"},
			Usage: "network interface to capture on",
		},
		&cli.IntSliceFlag{
			Name: "prog-id", Aliases: []string{"p"},
			Usage: "BPF program ID to attach to (use instead of -i for multi-prog setups); repeatable to attach several programs in one run",
		},
		&cli.StringSliceFlag{
			Name:  "prog-name",
			Usage: "select target program(s) by name instead of ID (requires -i); resolved against the interface's reachable program tree, so you skip looking up numeric IDs. Repeatable. Kernel program names are truncated to 15 chars; a full name matches by prefix",
		},
		&cli.StringFlag{
			Name:  "cgroup",
			Usage: "capture on the cgroup-skb program(s) attached to this cgroup v2 path (enumerated via BPF_PROG_QUERY, ingress + egress); alternative to -i / -p",
		},
		&cli.StringFlag{
			Name: "write", Aliases: []string{"w"},
			Usage: "write packets to pcap file instead of stdout",
		},
		&cli.StringSliceFlag{
			Name: "mode", Value: []string{"entry"},
			Usage: "capture point: entry / exit (fentry/fexit observer on the target program, hook auto-detected) or xdp (attach as native XDP). Repeatable with one quoted filter after each: --mode entry EXPR --mode exit EXPR captures only the packets that match both (see README). tc-entry / tc-exit are deprecated aliases",
		},
		&cli.StringFlag{
			Name: "emit", Value: "both",
			Usage: "with two --mode: which image(s) to write for a packet that matched both filters — both, entry, or exit",
		},
		&cli.IntFlag{
			Name: "count", Aliases: []string{"c"},
			Usage: "exit after capturing N packets (0 = unlimited)",
		},
		&cli.StringSliceFlag{
			Name:  "func",
			Usage: "attach to a specific __noinline subfunction (by BTF name) instead of the entry function; repeatable; distinct names select multiple targets, skipping unavailable functions with warnings",
		},
		&cli.BoolFlag{
			Name:  "allow-dispatcher-slot",
			Usage: "allow probes on unreplaced global dispatcher functions (may block later freplace with EBUSY)",
		},
		&cli.BoolFlag{
			Name:  "list-funcs",
			Usage: "list BTF functions with loaded availability and exit",
		},
		&cli.BoolFlag{
			Name:  "list-progs",
			Usage: "list programs reachable from the target: freplace + tail calls + CPUMAP/DEVMAP/DEVMAP_HASH redirect targets (followed transitively), then exit",
		},
		&cli.BoolFlag{
			Name:  "list-maps",
			Usage: "with --list-progs, also list each function's calls and the maps it uses, with the op (lookup, update, delete, tail_call, ...) and source line, as a tree that replaces the --list-progs text; needs root to read the translated instructions",
		},
		&cli.StringFlag{
			Name:  "lookups-json",
			Usage: "with --list-maps, read the file inject-run --lookups-json wrote and mark each map use with the load-time site of the same call and why it cannot be instrumented",
		},
		&cli.BoolFlag{
			Name:  "json",
			Usage: "emit --list-progs / --list-funcs / --list-params output as JSON on stdout instead of human-readable text on stderr",
		},
		&cli.StringFlag{
			Name:  "site",
			Usage: "capture at one injected site: a label or pc from the file inject-run --hooks-json wrote (needs --hooks-json and one -p); sets --func to the site's hook, adds --arg-filter site==PC, ANDed with other --arg-filter, and does not follow reloads",
		},
		&cli.StringFlag{
			Name:  "hooks-json",
			Usage: "with --site, the file inject-run --hooks-json wrote; its entry for -p must have the loaded program's tag",
		},
		&cli.StringSliceFlag{
			Name:  "arg-filter",
			Usage: "filter by function argument value (requires --func or an entry function with filterable parameters); format: param=value (or ==), param!=value, param>=val, param<=val, param=min..max; also param->member.member with constant array indexes as in param->member[N].member, param[0], status.ret and status.flags at a generated hook, be16/32/64(value) for equality, pointer=null/!=null, or @NAME to match against a --set pinned-map set",
		},
		&cli.StringSliceFlag{
			Name:  "set",
			Usage: "define a named match set backed by a pinned BPF hash map: NAME=/sys/fs/bpf/path[,key(field=arg:param,...)]; reference it with --arg-filter @NAME (function arg) or the DSL predicate layer[field in @NAME] (packet field). Use bpf-ninja set to update entries during capture without re-attaching",
		},
		&cli.BoolFlag{
			Name:  "list-params",
			Usage: "list filterable parameters for the target function (requires --func or an entry function with filterable parameters) and exit",
		},
		&cli.BoolFlag{
			Name:  "members",
			Usage: "with --list-params, show pointer members and whether --arg-filter / --arg-echo accepts them",
		},
		&cli.IntFlag{
			Name: "members-depth", Value: attach.DefaultMembersDepth,
			Usage: "maximum named member levels with --list-params --members (1..32)",
		},
		&cli.BoolFlag{
			Name:  "arg-echo",
			Usage: "diagnostic: print integer args (or positional argument expressions, as for --arg-filter) for each call (gated by --arg-filter if set) instead of capturing packets; requires --func or an entry function with filterable parameters; combine with -c N to stop after N",
		},
		&cli.BoolFlag{
			Name:  "cbpf",
			Usage: "use the legacy tcpdump/cBPF filter syntax (requires a build with -tags enable_libpcap and libpcap); default is the built-in DSL",
		},
		&cli.BoolFlag{
			Name:  "dsl-help",
			Usage: "print the bpf-ninja DSL grammar and bundled protocol list, then exit; pass a protocol name as a positional argument to inspect its fields, e.g. --dsl-help ipv4",
		},
		&cli.StringFlag{
			Name:  "dump-asm",
			Usage: "compile the filter and print the resulting eBPF asm without loading; values: filter (kunai/cbpfc Main + Callbacks) | full (wrapped tracing program)",
		},
		&cli.StringFlag{
			Name:  "dump-hook",
			Usage: "hook whose capabilities/prologue --dump-asm renders (no target program exists to auto-detect from): xdp | tc | cgroup-skb | netfilter (default xdp; deprecated --mode tc-* aliases imply tc)",
		},
		&cli.BoolFlag{
			Name: "verbose", Aliases: []string{"v"},
			Usage: "verbose output to stderr",
		},
		&cli.IntFlag{
			Name:  "snaplen",
			Value: 0,
			Usage: fmt.Sprintf("force the per-packet capture length (0 = use the DSL capture clause's value, falling back to the host default of %d bytes)", program.DefaultCapLen),
		},
		&cli.BoolFlag{
			Name:  "null-output",
			Usage: "skip pcap-ng emission and just count packets (bench / profiling)",
		},
		&cli.StringFlag{
			Name:  "cpuprofile",
			Usage: "write Go cpu profile to file (bench / debugging)",
		},
		&cli.BoolFlag{
			Name:  "no-async-preempt-off",
			Usage: "keep Go's SIGURG-based goroutine preemption enabled (diagnostic opt-out)",
		},
		&cli.BoolFlag{
			Name:  "bench-drop",
			Usage: "(--mode xdp only) return XDP_DROP after capturing instead of XDP_PASS, bypassing kernel skb-create / IP drop path. Bench-only; production should leave this off",
		},
		&cli.BoolFlag{
			Name:  "no-cpu-affinity",
			Usage: "disable pinning each per-shard ringbuf reader to its producer CPU (diagnostic opt-out)",
		},
		&cli.BoolFlag{
			Name:  "no-follow",
			Usage: "observe only the programs given at start; by default a capture at a hook inject-run generated also attaches to programs loaded later that carry the hook",
		},
		&cli.IntFlag{
			Name:  "ringbuf-size",
			Value: 64,
			Usage: "total ringbuf capacity in MiB (power of two, at most 2048); in sharded modes split evenly across CPUs",
		},
		&cli.BoolFlag{
			Name:  "legacy-timestamp",
			Usage: "use a per-batch userland time.Now() instead of the per-packet kernel bpf_ktime_get_ns() timestamp",
		},
		&cli.BoolFlag{
			Name:  "raw-dump",
			Usage: "dump ringbuf records verbatim to per-CPU .raw files; reconstruct standard pcap-ng offline via bpf-ninja convert",
		},
		&cli.BoolFlag{
			Name:  "split-by-tag",
			Usage: "route matched packets to a separate pcap per set-map value (tag): -w out.pcap yields out.<tag>.pcap. requires -w (not stdout); live per-CPU files are flushed each second so they can be pulled mid-capture",
		},
		&cli.IntFlag{
			Name:  "max-bytes",
			Usage: "stop the whole capture once total output bytes reach N (pcap-ng packet-block bytes; per-file headers excluded, batch-granular). Works with or without --split-by-tag; the shards are merged and the process exits 0 as with -c. Per-tag caps moved to the set entries: set add ... max-bytes=N (0 / omitted = uncapped)",
		},
		&cli.BoolFlag{
			Name:  "finalize-on-del",
			Usage: "with --split-by-tag and --set: when a tag's last set entry is removed and a kernel grace period and reader drain barrier have completed, flush+close its per-CPU shards and merge them into <stem>.<tag><ext> while the capture keeps running — the merged file appearing is the completion ack. Finalized tags are single-use: re-added entries with that tag stay blocked",
		},
		&cli.BoolFlag{
			Name:  "exit-when-capped",
			Usage: "with --split-by-tag and --set: exit 0 once every entry that has a per-entry cap (set add ... max-bytes=N) reached it; uncapped entries and tag 0 do not participate",
		},
		&cli.BoolFlag{
			Name:  "fast-reader",
			Usage: "use the in-tree mmap+atomic batch ringbuf reader instead of cilium/ebpf's per-record API; supported in both --raw-dump and pcap-ng paths",
		},
		&cli.BoolFlag{
			Name:  "no-wakeup",
			Usage: "set BPF_RB_NO_WAKEUP on every ringbuf submit, so the kernel never wakes the reader; each fast-reader shard then polls every 1 ms, even when idle, instead of waiting up to 50 ms for a quarter of its ring to fill. requires --fast-reader",
		},
		&cli.BoolFlag{
			Name:  "busy-poll",
			Usage: "spin the fast-reader shard goroutines on ReadBatch instead of blocking in epoll_wait; the consumer never sleeps so it drains continuously and needs no wakeup. burns a core per shard. requires --fast-reader; pair with --no-wakeup",
		},
		&cli.IntFlag{
			Name:  "rx-cores",
			Value: 0,
			Usage: "pin all shard readers to permitted CPU IDs >=N; every producer shard is drained. requires --fast-reader; configure RX affinity separately",
		},
		&cli.IntFlag{
			Name:  "in-memory-buffer",
			Value: 0,
			Usage: "if >0, allocate this many MiB per raw-dump shard in a pre-touched mmap buffer; hold bytes until Close to bypass write(2) and tmpfs page faults in the hot path (raw-dump only)",
		},
		&cli.BoolFlag{
			Name:  "rx-hwts",
			Usage: "use NIC hardware timestamps (bpf_xdp_metadata_rx_timestamp kfunc, Linux 6.8+); --mode xdp only; software fallback if kfunc / driver unsupported",
		},
		&cli.BoolFlag{
			Name:  "tc-vlan-reinsert",
			Usage: "at tc, put the outer VLAN tag the kernel moved into skb metadata back into the DSL filter's bytes, so the filter matches the frame as on the wire (eth/vlan[tci==100]/... works; eth/ipv4/tcp no longer matches tagged frames). Captured bytes are unchanged. Refused with a filter at a static --func whose context is read with bpf_probe_read_kernel. Default off",
		},
		&cli.BoolFlag{
			Name:  "observer-prefetch",
			Usage: "force the fentry/fexit filter to probe_read the full 512-byte scratch regardless of the chain's actual prefix needs. Trades a per-packet helper-CPU cost for warming the ice driver's L1 dcache; on prod_tx_reflect-style targets this accelerated the observed XDP program by ~70% in our measurements. Default off — most deployments prefer lower observer CPU",
		},
		&cli.IntFlag{
			Name:  "latency-sample-period",
			Value: 0,
			Usage: "if >0, sample every Nth ringbuf record's BPF-submit→reader-read latency per shard. Samples land in --latency-sample-output (default stderr summary) for offline percentile analysis. Raw-dump path only",
		},
		&cli.StringFlag{
			Name:  "latency-sample-output",
			Value: "",
			Usage: "tsv path to dump latency samples (one int64 ns per line). Empty = print summary (p50/p90/p99/p99.9/p99.99/max) to stderr",
		},
		&cli.StringFlag{
			Name: "record", Value: string(record.ModeFilter),
			Usage: "at an injected hook, write decision state as each packet's pcapng comment: filter (the arguments and members --arg-filter and --set keys read), entry (site, status, key and value bytes where the hook has them; only site and info at a generic or dispatch hook) or none. The default records only at hooks inject-run generated (which carry its bpf-ninja:hook BTF tag); an explicit value records at every --func target",
		},
		&cli.IntFlag{
			Name: "record-max", Value: record.DefaultMaxBytes,
			Usage: fmt.Sprintf("with --record entry, record at most N bytes each of the key and the value (0..%d)", record.MaxBytesLimit),
		},
	}
}

func init() {
	cli.VersionFlag = &cli.BoolFlag{
		Name:        "version",
		Aliases:     []string{"V"},
		Usage:       "print the version",
		HideDefault: true,
		Local:       true,
	}
}

// ensureAsyncPreemptDisabled re-execs the process with
// GODEBUG=asyncpreemptoff=1 unless already set or --no-async-preempt-off
// is on argv. SIGURG-driven preemption otherwise dominates CPU when the
// per-CPU ringbuf reader goroutines run tight loops without natural
// yield points; this loads the equivalent setting before any
// goroutines start. The flag scan is intentionally simple — it runs
// before cli/v3 parses args.
func ensureAsyncPreemptDisabled() {
	for _, a := range os.Args[1:] {
		if a == "--no-async-preempt-off" {
			return
		}
	}
	debug := os.Getenv("GODEBUG")
	if strings.Contains(debug, "asyncpreemptoff=1") {
		return
	}

	var newDebug string
	if debug == "" {
		newDebug = "asyncpreemptoff=1"
	} else {
		newDebug = "asyncpreemptoff=1," + debug
	}
	env := os.Environ()
	replaced := false
	for i, e := range env {
		if strings.HasPrefix(e, "GODEBUG=") {
			env[i] = "GODEBUG=" + newDebug
			replaced = true
			break
		}
	}
	if !replaced {
		env = append(env, "GODEBUG="+newDebug)
	}
	exe, err := os.Executable()
	if err != nil {
		// Fall through silently; the user just loses the perf win,
		// not correctness.
		return
	}
	_ = syscall.Exec(exe, os.Args, env)
}

func main() {
	ensureAsyncPreemptDisabled()
	app := newRootCommand()

	if err := app.Run(context.Background(), os.Args); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		var exit cli.ExitCoder
		if errors.As(err, &exit) {
			os.Exit(exit.ExitCode())
		}
		os.Exit(1)
	}
}

// ringbufBytes converts --ringbuf-size from MiB to the uint32 byte count
// program.RingbufSize holds. It checks the range before converting so a
// size such as 4096 MiB cannot wrap to 0 and slip past the power-of-two check.
func ringbufBytes(mib int) (uint32, error) {
	if mib <= 0 || mib > 2048 || mib&(mib-1) != 0 {
		return 0, fmt.Errorf("--ringbuf-size %d MiB must be a power of two from 1 to 2048", mib)
	}
	return uint32(mib) << 20, nil
}

// newRootCommand builds the top-level CLI. Extracted from main so tests can
// assert its parsing behaviour (see TestSetFlagNotCommaSplit). Every
// call builds fresh commands and flags, subcommands included: urfave/cli
// keeps a flag's IsSet across Run calls on the same object.
func newRootCommand() *cli.Command {
	return &cli.Command{
		Name:      "bpf-ninja",
		Version:   fmt.Sprintf("%s, commit %s, built at %s, built by %s", version, commit, date, builtBy),
		Usage:     "capture packets at BPF hook points (XDP / tc-bpf fentry/fexit observer, or standalone XDP)",
		ArgsUsage: "[filter expression]",
		Description: `Outputs pcap (pcapng) to stdout. Pipe to tcpdump, wireshark, etc.

Modes (--mode):
  entry     fentry observer — see packets before the target program runs (default)
  exit      fexit observer — also see the verdict returned (filter on XDP_PASS / TC_ACT_OK / ...)
  xdp       attach as the primary XDP on the netdev (no existing XDP needed)

The hook kind (XDP, tc clsact, ...) is auto-detected from the target
program's type: -p <prog-id> works for any supported program, -i looks
up the interface's XDP program. tc-entry / tc-exit remain as deprecated
aliases for entry / exit.

Examples:
  bpf-ninja -i eth0 | tcpdump -n -r -
  bpf-ninja -i eth0 "eth/ipv4[dst==10.0.0.1]" | tcpdump -r -
  bpf-ninja -i eth0 --mode exit | tcpdump -r -
  bpf-ninja --mode xdp -i eth0 "eth/ipv4/tcp[dport==443]" | tcpdump -r -
  bpf-ninja --cbpf --mode xdp -i eth0 "tcp port 443" | tcpdump -r -   # requires the enable_libpcap build
  bpf-ninja -p 42 | tcpdump -n -r -                  # XDP or tc program, auto-detected
  bpf-ninja -p 42 --mode exit "eth/ipv4 where action == TC_ACT_SHOT"  # tc verdict filter
  bpf-ninja -i eth0 --mode entry "eth/ipv4/udp[dport==6081]" --mode exit "eth/ipv4/tcp where action == XDP_DROP" -w both.pcapng
      # gated: only packets matching BOTH; entry image (outer header) + exit image, paired by epb_packetid
  bpf-ninja -i eth0 --mode entry "eth/ipv4/udp[dport==6081]" --mode exit "eth where action == XDP_DROP" --emit entry
      # the pre-decap header of packets the program dropped, and nothing else
  bpf-ninja -i eth0 -w out.pcap`,
		Flags:                 rootFlags(),
		Action:                run,
		Commands:              []*cli.Command{newConvertCommand(), newSetCommand(), newMergeCommand(), newInjectRunCommand(), newRegionvalCommand()},
		EnableShellCompletion: true,
		// Do not split slice-flag values on commas. --set carries a key
		// mapping whose own syntax uses commas
		// (NAME=/path,key(f1=arg:p1,f2=arg:p2)), which the default separator
		// would tear apart. Every root slice flag (--set, --func,
		// --prog-name, --arg-filter, --prog-id/-p) therefore takes one value
		// per occurrence; pass them multiple times instead of comma-joining.
		// Subcommands keep the default separator.
		DisableSliceFlagSeparator: true,
	}
}

func run(ctx context.Context, cmd *cli.Command) error {
	if cmd.Bool("dsl-help") {
		// Positional arg, when present, names a bundled protocol
		// whose fields the user wants to inspect.
		if args := cmd.Args().Slice(); len(args) > 0 {
			return printProtoHelp(os.Stdout, args[0])
		}
		return printDSLHelp(os.Stdout)
	}

	if cmd.Bool("cbpf") && !program.CBPFEnabled {
		return program.ErrCBPFUnavailable
	}

	if path := cmd.String("cpuprofile"); path != "" {
		f, err := os.Create(path)
		if err != nil {
			return fmt.Errorf("cpuprofile: %w", err)
		}
		defer func() { _ = f.Close() }()
		if err := pprof.StartCPUProfile(f); err != nil {
			return fmt.Errorf("cpuprofile start: %w", err)
		}
		defer pprof.StopCPUProfile()
	}

	capture.LegacyTimestamp = cmd.Bool("legacy-timestamp")
	capture.DisableCPUAffinity = cmd.Bool("no-cpu-affinity")
	capture.BusyPoll = cmd.Bool("busy-poll")
	if capture.BusyPoll && !cmd.Bool("fast-reader") {
		return fmt.Errorf("--busy-poll requires --fast-reader (it spins the in-tree fast reader)")
	}
	capture.SplitCoreRX = int(cmd.Int("rx-cores"))
	if capture.SplitCoreRX > 0 && !cmd.Bool("fast-reader") {
		return fmt.Errorf("--rx-cores requires --fast-reader (split-core mode only applies to the in-tree fast reader)")
	}
	sz, err := ringbufBytes(cmd.Int("ringbuf-size"))
	if err != nil {
		return err
	}
	program.RingbufSize = sz
	if cmd.Bool("no-wakeup") {
		if !cmd.Bool("fast-reader") {
			return fmt.Errorf("--no-wakeup requires --fast-reader")
		}
		capture.NoWakeup = true
	}
	if mib := cmd.Int("in-memory-buffer"); mib > 0 {
		if !cmd.Bool("raw-dump") {
			return fmt.Errorf("--in-memory-buffer requires --raw-dump")
		}
	}
	if cmd.Bool("split-by-tag") {
		// Splitting routes packets into per-tag files, so it needs a file
		// base to derive names from; stdout is a single stream, and the
		// raw/null paths do not produce pcap files to split.
		switch {
		case cmd.String("write") == "":
			return fmt.Errorf("--split-by-tag requires -w <path> (stdout is a single stream and cannot be split)")
		case cmd.Bool("raw-dump"):
			return fmt.Errorf("--split-by-tag cannot be combined with --raw-dump")
		case cmd.Bool("null-output"):
			return fmt.Errorf("--split-by-tag cannot be combined with --null-output")
		}
	}
	if cmd.Int("max-bytes") < 0 {
		return fmt.Errorf("--max-bytes must be >= 0")
	}
	if cmd.Int("max-bytes") > 0 {
		// The cap counts pcap-ng bytes at the writer; the raw and null
		// paths never reach that writer.
		switch {
		case cmd.Bool("raw-dump"):
			return fmt.Errorf("--max-bytes cannot be combined with --raw-dump")
		case cmd.Bool("null-output"):
			return fmt.Errorf("--max-bytes cannot be combined with --null-output")
		}
	}
	if cmd.Bool("exit-when-capped") {
		switch {
		case !cmd.Bool("split-by-tag"):
			return fmt.Errorf("--exit-when-capped requires --split-by-tag (per-entry caps apply to per-tag files)")
		case len(cmd.StringSlice("set")) == 0:
			return fmt.Errorf("--exit-when-capped requires at least one --set (caps come from `set add ... max-bytes=N` entries)")
		}
	}
	if cmd.Bool("finalize-on-del") {
		switch {
		case !cmd.Bool("split-by-tag"):
			return fmt.Errorf("--finalize-on-del requires --split-by-tag (it finalizes per-tag files)")
		case len(cmd.StringSlice("set")) == 0:
			return fmt.Errorf("--finalize-on-del requires at least one --set (entry removal is the finalize signal)")
		}
	}
	if snaplen := cmd.Int("snaplen"); snaplen > 0 {
		program.SnaplenOverride = int(snaplen)
	}
	if cmd.Bool("observer-prefetch") {
		program.ObserverPrefetch = true
	}
	if err := applyTCVlanReinsert(cmd); err != nil {
		return err
	}
	if period := cmd.Int("latency-sample-period"); period > 0 {
		capture.LatencySamplePeriod = int64(period)
	}

	modes := cmd.StringSlice("mode")
	// The hook kind (xdp / tc / ...) is auto-detected from the target
	// program's type; --mode only picks the capture point(s). dumpHook is
	// the one place a hook must be named explicitly, because --dump-asm
	// compiles without a target program to detect from.
	dumpHook := hook.Kind(cmd.String("dump-hook"))
	var isFexit, isXDPNative bool
	for i, m := range modes {
		switch m {
		case "entry":
		case "exit":
			isFexit = true
		case "tc-entry", "tc-exit":
			newMode := strings.TrimPrefix(m, "tc-")
			fmt.Fprintf(os.Stderr, "warning: --mode %s is deprecated; the hook is auto-detected from the target program, use --mode %s\n", m, newMode)
			if dumpHook == "" {
				dumpHook = hook.KindTC
			}
			modes[i] = newMode
			if newMode == "exit" {
				isFexit = true
			}
		case "xdp":
			isXDPNative = true
		default:
			return fmt.Errorf("invalid mode %q: must be entry, exit, or xdp (tc-entry / tc-exit are deprecated aliases)", m)
		}
	}
	// Two modes (entry + exit) take one quoted filter after each --mode
	// (urfave keeps flags and positionals interleaved in order), or none.
	args := cmd.Args().Slice()
	if len(modes) > 1 {
		switch {
		case isXDPNative:
			return fmt.Errorf("--mode xdp cannot be combined with other modes")
		case modes[0] == modes[1] || len(modes) > 2:
			return fmt.Errorf("--mode accepts entry and exit at most once each (got %s)", strings.Join(modes, ", "))
		case len(args) != 0 && len(args) != len(modes):
			return fmt.Errorf("with %d --mode flags give one quoted filter after each --mode (or none); got %d positional arguments", len(modes), len(args))
		case cmd.Bool("arg-echo"):
			return fmt.Errorf("--arg-echo takes a single --mode (it attaches one probe and prints its args; no gated capture)")
		case cmd.Bool("split-by-tag"):
			return fmt.Errorf("--split-by-tag takes a single --mode (per-tag files use the single-point layout)")
		}
	}
	// mode is the single capture point for the paths that take exactly
	// one (--dump-asm, native XDP) and the run label otherwise.
	mode := strings.Join(modes, "+")
	if dumpHook == "" {
		dumpHook = hook.KindXDP
	}
	// --emit is validated here, before the --dump-asm / --mode xdp /
	// --arg-echo early returns, so a stray value never passes silently.
	emit, err := program.ParseEmit(cmd.String("emit"))
	if err != nil {
		return err
	}
	if cmd.IsSet("emit") && len(modes) < 2 {
		return fmt.Errorf("--emit only applies with two --mode (entry + exit); a single --mode always emits its own records")
	}
	rec, err := parseRecordFlags(cmd)
	if err != nil {
		return err
	}
	if cmd.Bool("rx-hwts") {
		if !isXDPNative {
			return fmt.Errorf("--rx-hwts requires --mode xdp (kfunc only available on XDP-native)")
		}
		if err := program.ResolveHWTimestampKfunc(); err != nil {
			fmt.Fprintf(os.Stderr, "warning: --rx-hwts requested but kfunc unavailable (%v); falling back to software bpf_ktime_get_ns\n", err)
		} else {
			// ice xdp_metadata_rx_timestamp returns wall-clock-aligned
			// ns (PHC initialised to system time at driver load), so
			// ParseRawSample must NOT add the monotonic→wall offset.
			capture.WallOffsetNs = 0
		}
	}

	if err := validateMembersFlags(cmd); err != nil {
		return err
	}

	if scope := cmd.String("dump-asm"); scope != "" {
		if err := rec.unsupported("--dump-asm"); err != nil {
			return err
		}
		if cmd.String("site") != "" || cmd.String("hooks-json") != "" {
			return fmt.Errorf("--dump-asm does not take --site or --hooks-json: they select a site of a running program")
		}
		if len(modes) > 1 {
			return fmt.Errorf("--dump-asm renders one capture point; pass a single --mode")
		}
		filterExpr := strings.Join(cmd.Args().Slice(), " ")
		useDSL, err := resolveFilterSyntax(cmd)
		if err != nil {
			return err
		}
		return program.DumpAsm(os.Stdout, os.Stderr, program.DumpScope(scope), filterExpr, useDSL, mode, dumpHook)
	}

	if isXDPNative {
		if err := rec.unsupported("--mode xdp"); err != nil {
			return err
		}
		return runXDPNative(cmd)
	}

	startedAt := bootNow()
	boundaryID := uint32(0)
	if !cmd.Bool("no-follow") && len(modes) == 1 {
		boundaryID = latestProgramID()
	}
	infos, err := findTargets(cmd)
	if err != nil {
		return err
	}
	defer func() {
		for _, in := range infos {
			_ = in.Program.Close()
		}
	}()
	if err := expandSite(cmd, infos); err != nil {
		return err
	}

	// --json only shapes the --list-* output; on a normal capture run it
	// would silently do nothing while pcap still streamed to stdout. Reject
	// it early so a JSON-consuming pipeline fails loudly instead.
	if cmd.Bool("json") && !cmd.Bool("list-progs") && !cmd.Bool("list-funcs") && !cmd.Bool("list-params") {
		return fmt.Errorf("--json only applies to --list-progs / --list-funcs / --list-params")
	}

	if cmd.Bool("list-maps") && !cmd.Bool("list-progs") {
		return fmt.Errorf("--list-maps needs --list-progs")
	}
	if cmd.String("lookups-json") != "" && !cmd.Bool("list-maps") {
		return fmt.Errorf("--lookups-json needs --list-maps")
	}

	// --list-progs: show reachable programs (tail calls +
	// CPUMAP/DEVMAP/DEVMAP_HASH redirect targets, followed
	// transitively) for each target, then exit
	if cmd.Bool("list-progs") {
		asJSON := cmd.Bool("json")
		withFuncs := cmd.Bool("list-funcs")
		var maps *mapsLister
		if cmd.Bool("list-maps") {
			if maps, err = newMapsLister(cmd.String("lookups-json")); err != nil {
				return err
			}
		}
		var jsonOut []progsTargetJSON
		for _, info := range infos {
			progs, err := attach.WalkReachablePrograms(info.Program, info.ProgID)
			if err != nil {
				return err
			}
			if asJSON {
				jt := progsTargetJSON{ID: info.ProgID, Func: info.FuncName, Reachable: []progNodeJSON{}}
				if withFuncs {
					f := funcsToJSON(fetchNodeFuncs(info.ProgID, info))
					jt.Funcs = &f
				}
				if maps != nil {
					m := maps.list(info.ProgID, info.Program)
					jt.Maps, jt.MapsNote = mapsToJSON(m), m.maps.Note
				}
				for _, p := range progs {
					n := progNodeJSON{ID: p.ProgID, Name: p.ProgName, Via: p.Via, Keys: p.Keys, Depth: p.Depth, Parent: p.ParentID}
					if withFuncs {
						f := funcsToJSON(fetchNodeFuncs(p.ProgID, nil))
						n.Funcs = &f
					}
					if maps != nil {
						m := maps.list(p.ProgID, nil)
						n.Maps, n.MapsNote = mapsToJSON(m), m.maps.Note
					}
					jt.Reachable = append(jt.Reachable, n)
				}
				jsonOut = append(jsonOut, jt)
				continue
			}
			byParent := map[uint32][]attach.ReachableProgram{}
			for _, p := range progs {
				byParent[p.ParentID] = append(byParent[p.ParentID], p)
			}
			if maps != nil {
				printTree(os.Stderr, maps.progTree(info.ProgID, info.FuncName, "", info.Program, byParent))
				continue
			}
			fmt.Fprintf(os.Stderr, "id=%-6d %s\n", info.ProgID, info.FuncName)
			if withFuncs {
				printNodeFuncs(info.ProgID, info, "    ")
			}
			var printProgs func(parent uint32, indent string)
			printProgs = func(parent uint32, indent string) {
				for _, c := range byParent[parent] {
					fmt.Fprintf(os.Stderr, "%sid=%-6d %s (%s[%s])\n",
						indent, c.ProgID, c.ProgName, c.Via, formatKeyRanges(c.Keys))
					if withFuncs {
						printNodeFuncs(c.ProgID, nil, indent+"    ")
					}
					printProgs(c.ProgID, indent+"  ")
				}
			}
			printProgs(info.ProgID, "  ")
		}
		if asJSON {
			return emitJSON(jsonOut)
		}
		return nil
	}

	// --list-funcs: print all BTF functions with loaded availability and exit.
	// (When combined with --list-progs, the funcs are printed per reachable
	// node in the list-progs handler above, which returns first.)
	if cmd.Bool("list-funcs") {
		asJSON := cmd.Bool("json")
		var jsonOut []funcsTargetJSON
		for _, info := range infos {
			funcs, err := info.ListFuncs()
			if err != nil {
				return fmt.Errorf("program (id=%d): %w", info.ProgID, err)
			}
			if asJSON {
				jsonOut = append(jsonOut, funcsTargetJSON{ID: info.ProgID, Funcs: funcsToJSON(funcs)})
				continue
			}
			fmt.Fprintf(os.Stderr, "BTF functions in program (id=%d):\n", info.ProgID)
			printFuncRows(os.Stderr, funcs, "  ")
		}
		if asJSON {
			return emitJSON(jsonOut)
		}
		return nil
	}

	// Resolve the concrete (program, func) attach pairs: each --func
	// selects matching BTF functions in every target program. Unavailable
	// functions fail a single selection or are skipped in multi-selections;
	// without --func each program contributes its entry function.
	funcNames := cmd.StringSlice("func")
	targets, diagnostics, err := attach.ResolveTargets(infos, funcNames, cmd.Bool("allow-dispatcher-slot"))
	printTargetDiagnostics(os.Stderr, diagnostics)
	if err != nil {
		return err
	}
	if err := validateImplicitEntryParams(cmd, targets); err != nil {
		return err
	}
	for _, t := range targets {
		logVerbose(cmd, "attach target: prog id=%d func=%q", t.ProgID, t.FuncName)
	}

	// --list-params: show filterable parameters per attach pair, then exit.
	// Params were resolved once from each program's cached BTF during
	// ResolveTargets.
	if cmd.Bool("list-params") {
		asJSON := cmd.Bool("json")
		var jsonOut []paramsTargetJSON
		for _, t := range targets {
			jt := paramsToJSON(t, cmd.Bool("members"), cmd.Int("members-depth"))
			if asJSON {
				jsonOut = append(jsonOut, jt)
				continue
			}
			printParams(os.Stderr, jt)
		}
		if asJSON {
			return emitJSON(jsonOut)
		}
		return nil
	}

	// --set: open the named pinned-map sets. The CLI owns the map handles;
	// they must stay open until the tracing programs are loaded (the
	// kernel then holds its own reference).
	var sets []*setmap.Set
	defer func() {
		for _, s := range sets {
			s.Def.Close()
		}
	}()
	if len(cmd.StringSlice("set")) > 0 && cmd.Bool("arg-echo") {
		// Reject before opening any pinned map (which can fail).
		return fmt.Errorf("--set is not supported with --arg-echo")
	}
	var setErr error
	if sets, setErr = openDeclaredSets(cmd); setErr != nil {
		return setErr
	}

	// --arg-filter: split "@NAME" set references from plain expressions,
	// then validate and resolve both per target — the same param name can
	// sit at a different arg index (or width) in different funcs, so each
	// attach pair gets filters bound to its own BTF param layout.
	setRefs, plainExprs := filter.SplitFilterExprs(cmd.StringSlice("arg-filter"))
	resolveFilters := func(t attach.Target) (filter.TargetFilters, error) {
		return resolveTargetFilters(cmd, plainExprs, setRefs, sets, t)
	}
	var filters []filter.TargetFilters
	if len(plainExprs) > 0 || len(setRefs) > 0 {
		filters = make([]filter.TargetFilters, len(targets))
		for i, t := range targets {
			if filters[i], err = resolveFilters(t); err != nil {
				return err
			}
		}
	}

	// --arg-echo: emit the function's integer args instead of capturing
	// packets. Single-target diagnostic — with multiple attach pairs the
	// interleaved output would be ambiguous, so require exactly one; set
	// references are not supported on this path in v1.
	if cmd.Bool("arg-echo") {
		if err := rec.unsupported("--arg-echo"); err != nil {
			return err
		}
		if len(targets) != 1 {
			return fmt.Errorf("--arg-echo supports exactly one (program, func) target; %d resolved", len(targets))
		}
		if len(setRefs) > 0 {
			return fmt.Errorf("--arg-echo does not support set references (@%s); use plain --arg-filter expressions", setRefs[0])
		}
		t := targets[0]
		var af []filter.ArgFilter
		if filters != nil {
			af = filters[0].Args
		}
		echoParams, err := attach.ResolveEchoArgs(args, t.Params)
		if err != nil {
			return err
		}
		probe, err := program.LoadArgEcho(t.Program, t.FuncName, af, echoParams, isFexit, t.AllowDispatcherSlot, t.Availability)
		if err != nil {
			return err
		}
		printProbeWarnings(probe)
		return runArgEchoLoop(cmd, probe, t.FuncName)
	}

	// One capture stage per --mode. A single mode takes the positional
	// words joined as its filter (unquoted `tcp port 80` still works);
	// two modes take one filter each (validated above).
	var stages []program.Stage
	if len(modes) == 1 {
		filterExpr := strings.Join(args, " ")
		if filterExpr != "" {
			logVerbose(cmd, "filter: %s", filterExpr)
		}
		stages = []program.Stage{{IsFexit: isFexit, Expr: filterExpr}}
	} else {
		for i, m := range modes {
			expr := ""
			if len(args) > 0 {
				expr = args[i]
			}
			logVerbose(cmd, "%s filter: %s", m, expr)
			stages = append(stages, program.Stage{IsFexit: m == "exit", Expr: expr})
		}
	}
	multiPoint := len(stages) > 1

	useDSL, err := resolveFilterSyntax(cmd)
	if err != nil {
		return err
	}
	if multiPoint {
		for _, st := range stages {
			if !st.IsFexit && st.Expr == "" && emit != program.EmitExit {
				fmt.Fprintf(os.Stderr, "warning: no entry filter — every packet is copied into the hold slot until its exit verdict is known\n")
			}
		}
		if rt, err := os.ReadFile("/sys/kernel/realtime"); err == nil && strings.TrimSpace(string(rt)) == "1" {
			fmt.Fprintf(os.Stderr, "warning: PREEMPT_RT kernel: the per-CPU hold of a gated capture assumes the fentry and fexit of one invocation run back to back; pairs may be dropped\n")
		}
		logVerbose(cmd, "gated capture: entry AND exit, emit=%s", cmd.String("emit"))
	}
	if multiPoint {
		if err := rec.unsupported("a gated (entry + exit) capture"); err != nil {
			return err
		}
	}
	if cmd.Bool("raw-dump") {
		if err := rec.unsupported("--raw-dump"); err != nil {
			return err
		}
	}
	layouts, err := rec.layouts(targets, filters)
	if err != nil {
		return err
	}
	for _, m := range rec.omitted(targets, filters) {
		logVerbose(cmd, "%s", m)
	}
	followEnabled := !cmd.Bool("no-follow") && !multiPoint
	loadProbe := captureLoadProbe(followEnabled)
	probe, err := loadProbe(targets, stages, filters, useDSL, sets, emit, layouts)
	if err != nil {
		return err
	}
	printTargetDiagnostics(os.Stderr, probe.TargetDiagnostics)
	printPartialCoverage(os.Stderr, len(targets), probe.AttachedTargetIndices)
	printProbeWarnings(probe)

	attached := attachedTargets(targets, probe.AttachedTargetIndices)
	iface := ""
	if len(targets) == 1 {
		iface = infos[0].IfaceName
	}
	label := captureTargetLabel(attached, iface)
	h, ok := hook.ByProgramType(attached[0].EffectiveHookType())
	if !ok {
		return hook.UnsupportedTypeError(targets[0].Type)
	}
	cfg := outputConfigFor(h, isFexit)
	if isFexit && len(cmd.StringSlice("func")) > 0 {
		// Explicit capture points can return application values unrelated to
		// the enclosing hook's verdict. Keep their raw bits in the pcap name.
		cfg.RawReturn = true
		cfg.Actions = []output.ActionName{{Value: 0, Name: "return:0x00000000"}}
	}
	cfg.MultiPoint = multiPoint
	if layouts != nil {
		recordOutput(&cfg, targets, layouts, probe.AttachedTargetIndices, isFexit)
		for _, i := range probe.AttachedTargetIndices {
			l := layouts[i]
			if l != nil {
				logVerbose(cmd, "record %s at %s (id=%d)", l.Mode, targets[i].FuncName, targets[i].ProgID)
			}
		}
	}
	var following *followManager
	if followEnabled {
		fc := followConfig{filters: resolveFilters, stderr: os.Stderr, boundaryID: boundaryID, startedAt: startedAt,
			lock: program.LockFollowers, logf: func(format string, args ...any) { logVerbose(cmd, format, args...) }}
		if layouts != nil {
			fc.layout = rec.layout
		}
		fc.newClient = func(hooks []string, handle follow.Handler) followClient {
			return follow.NewClient(hooks, handle, follow.Options{Logf: fc.logf})
		}
		following = newFollowManager(probe, &kernelFollowSource{hook: h, allowSlot: cmd.Bool("allow-dispatcher-slot")},
			targets, probe.AttachedTargetIndices, fc)
	}
	return runCaptureLoop(cmd, probe, cfg, fmt.Sprintf("%s, mode=%s", label, mode), sets, following)
}

type captureProbeLoader func([]attach.Target, []program.Stage, []filter.TargetFilters, bool, []*setmap.Set, program.Emit, []*record.Layout) (*program.Probe, error)

func captureLoadProbe(follow bool) captureProbeLoader {
	if follow {
		return program.LoadMultiPointRecordFollow
	}
	return program.LoadMultiPointRecord
}

func latestProgramID() uint32 {
	var last uint32
	for {
		id, err := ebpf.ProgramGetNextID(ebpf.ProgramID(last))
		if err != nil {
			return last
		}
		last = uint32(id)
	}
}

// resolveTargetFilters binds the --arg-filter expressions (plain ones and
// "@NAME" set references) to one target's own BTF parameter layout.
func resolveTargetFilters(cmd *cli.Command, plainExprs, setRefs []string, sets []*setmap.Set, t attach.Target) (filter.TargetFilters, error) {
	var tf filter.TargetFilters
	if len(plainExprs) > 0 {
		fs, err := filter.ParseAndValidateFilters(plainExprs, t.Params)
		if err != nil {
			return tf, fmt.Errorf("func %s (id=%d): %w", t.FuncName, t.ProgID, err)
		}
		tf.Args = fs
		for _, f := range fs {
			logVerbose(cmd, "arg filter on %s: %s", t.FuncName, f.String())
		}
	}
	if len(setRefs) > 0 {
		sf, err := filter.ResolveSetFilters(sets, setRefs, t.Params)
		if err != nil {
			return tf, fmt.Errorf("func %s (id=%d): %w", t.FuncName, t.ProgID, err)
		}
		tf.Sets = sf
	}
	return tf, nil
}

// outputConfigFor renders a hook descriptor into the writer layout for
// one capture run (per-verdict interfaces in exit mode, link type).
func outputConfigFor(h *hook.Hook, isFexit bool) output.Config {
	cfg := output.Config{
		IsFexit:  isFexit,
		LinkType: h.LinkType,
		HookName: string(h.Kind),
	}
	if isFexit {
		cfg.Actions = make([]output.ActionName, len(h.Actions))
		for i, a := range h.Actions {
			cfg.Actions[i] = output.ActionName{Value: a.Value, Name: a.Name}
		}
	}
	return cfg
}

// runArgEchoLoop reads the probe's dedicated arg-echo ringbuf and prints
// one line per matched call, collapsing runs of identical arg tuples into
// a single "(xN)" line. Honors -c/--count (0 = until SIGINT).
func runArgEchoLoop(cmd *cli.Command, probe *program.Probe, funcName string) error {
	defer func() {
		if cerr := probe.Close(); cerr != nil {
			fmt.Fprintf(os.Stderr, "warning: closing probe: %v\n", cerr)
		}
	}()

	// Use the in-tree fastrb reader (mmap + epoll), consistent with the
	// capture path, rather than cilium/ebpf's ringbuf.Reader.
	rd, err := fastrb.New(probe.EchoRing.FD(), program.EchoRingSize)
	if err != nil {
		return fmt.Errorf("opening arg-echo ringbuf: %w", err)
	}
	defer func() { _ = rd.Close() }()

	var stopped atomic.Bool
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	done := make(chan struct{})
	defer close(done) // let the signal goroutine exit when the loop returns
	go func() {
		select {
		case <-sigCh:
			stopped.Store(true)
		case <-done:
		}
	}()

	count := int64(cmd.Int("count"))
	params := probe.EchoParams
	recSize := len(params) * 8

	fmt.Fprintf(os.Stderr, "arg-echo on %s (%d param(s)); Ctrl-C to stop\n", funcName, len(params))

	var seen int64
	var lastLine string
	var repeat int
	flush := func() {
		if repeat == 0 {
			return
		}
		if repeat > 1 {
			fmt.Fprintf(os.Stderr, "%s (x%d)\n", lastLine, repeat)
		} else {
			fmt.Fprintln(os.Stderr, lastLine)
		}
		repeat = 0
	}

	for !stopped.Load() {
		// Short timeout so a Ctrl-C between records is noticed promptly.
		n, werr := rd.WaitForData(250)
		if werr != nil {
			return fmt.Errorf("waiting on arg-echo ringbuf: %w", werr)
		}
		if n == 0 {
			continue // timeout, re-check stop flag
		}
		rd.ReadBatch(func(rec []byte) {
			if (count > 0 && seen >= count) || len(rec) < recSize {
				return
			}
			line := formatEchoArgs(funcName, params, rec)
			if repeat > 0 && line == lastLine {
				repeat++
			} else {
				flush()
				lastLine = line
				repeat = 1
			}
			seen++
		})
		if count > 0 && seen >= count {
			break
		}
	}
	flush()
	return nil
}

// formatEchoArgs renders one echo record as "func: name=DEC (0xHEX) ...".
func formatEchoArgs(funcName string, params []attach.FuncParamInfo, raw []byte) string {
	var b strings.Builder
	b.WriteString(funcName)
	b.WriteByte(':')
	for i, p := range params {
		v := binary.NativeEndian.Uint64(raw[i*8 : i*8+8])
		var dec any = v
		if p.Signed {
			dec = int64(v)
		}
		fmt.Fprintf(&b, " %s=%d (0x%x)", p.Name, dec, v)
	}
	return b.String()
}

// printProbeWarnings prints the probe's resolver / codegen notices on
// stderr; program.WriteWarnings sets the format.
func printProbeWarnings(probe *program.Probe) {
	program.WriteWarnings(os.Stderr, probe.Warnings)
}

// resolveFilterSyntax returns whether to use the DSL path (default)
// or the legacy cBPF path (--cbpf).
// applyTCVlanReinsert sets program.TCVlanReinsert from --tc-vlan-reinsert.
// The option changes the bytes a DSL filter reads; a --cbpf filter always
// reads the bytes as the kernel holds them, so the combination is refused.
func applyTCVlanReinsert(cmd *cli.Command) error {
	if !cmd.Bool("tc-vlan-reinsert") {
		return nil
	}
	if cmd.Bool("cbpf") {
		return fmt.Errorf("--tc-vlan-reinsert applies to DSL filters; a --cbpf filter reads the bytes as the kernel holds them")
	}
	program.TCVlanReinsert = true
	return nil
}

func resolveFilterSyntax(cmd *cli.Command) (useDSL bool, err error) {
	useCBPF := cmd.Bool("cbpf")
	if useCBPF {
		fmt.Fprintln(os.Stderr, "warning: --cbpf selects the legacy cBPF path; prefer the default DSL.")
	}
	return !useCBPF, nil
}

// runCaptureLoop wires a loaded probe to the per-CPU sharded reader
// and pumps until SIGINT/SIGTERM. Every attach mode populates
// probe.InnerMaps after the R22 sharded-ringbuf hoist, so the
// sharded path is the only live path; captureLoopSharded owns the
// per-shard writer lifecycle.
//
// For `-w path`, packets land in per-CPU `path.cpuN` shard files during
// capture; afterward output.MergeShardFiles merges them into a single
// time-ordered pcap-ng at `path` (the shards are left in place). Integration
// tests (run_pcap_test) read the `.cpuN` shards.
func runCaptureLoop(cmd *cli.Command, probe *program.Probe, cfg output.Config, label string, sets []*setmap.Set, following *followManager) (retErr error) {
	ctl := &captureControl{quiesce: probe.Quiesce, blockTag: probe.BlockTag, outputErr: newOutputFailure()}
	if following != nil {
		// No observer is attached once the capture starts to detach them.
		ctl.follow = &following.stats
		ctl.quiesce = func() error {
			following.stop()
			return probe.Quiesce()
		}
		following.start()
	}
	defer func() {
		following.stop()
		retErr = errors.Join(retErr, probe.Quiesce())
		kernel, statsErr := probe.ExportStats()
		retErr = errors.Join(retErr, statsErr, probe.Close())
		fmt.Fprintln(os.Stderr, captureReport(kernel, statsErr, retErr, ctl))
	}()

	if len(probe.InnerMaps) == 0 {
		return fmt.Errorf("probe has no inner ringbufs — sharded ringbuf hoist (R22) should populate them for every attach mode")
	}
	// Built here (not in the capture loop) so the shutdown merge below can
	// skip the tags already finalized mid-run.
	var fin *tagFinalizer
	if cmd.Bool("split-by-tag") && cmd.Bool("finalize-on-del") {
		fin = newTagFinalizer(cmd.String("write"), cfg, len(probe.InnerMaps))
	}
	if err := captureLoopSharded(cmd, probe.InnerMaps, cfg, label, sets, fin, ctl); err != nil {
		return err
	}

	// After capture, merge the per-CPU shard files into a single
	// time-ordered pcap-ng at the base path, so `-w out.pcap` yields one
	// ready-to-use file (the .cpuN shards are left in place). Only the
	// normal pcap path produces shard files; --raw-dump has its own
	// offline `convert`, --null-output writes nothing, and stdout is
	// already a single merged stream.
	basePath := cmd.String("write")
	if basePath != "" && !cmd.Bool("raw-dump") && !cmd.Bool("null-output") {
		// captureLoopSharded returns on Ctrl-C (or -c). Announce the
		// post-capture merge so the pause isn't mistaken for a hang.
		if cmd.Bool("split-by-tag") {
			// Split capture wrote <base>.cpuN.<tag> files; merge each tag's
			// shards into <base>.<tag>. A kill skips this — `bpf-ninja merge`
			// reconciles the leftover per-CPU files later. Tags finalized
			// mid-run (--finalize-on-del) are skipped: their per-tag file
			// is a consumed ack the collector may have already taken.
			var skip map[uint32]bool
			if fin != nil {
				skip = fin.mergedTags()
			}
			fmt.Fprintf(os.Stderr, "merging per-CPU tag shards for %s ...\n", basePath)
			if err := output.MergeTagShards(basePath, cfg, skip); err != nil {
				return fmt.Errorf("merging tag shards for %s: %w", basePath, err)
			} else {
				fmt.Fprintf(os.Stderr, "merged per tag (per-CPU .cpuN.<tag> kept)\n")
			}
		} else {
			fmt.Fprintf(os.Stderr, "merging %d shard(s) into %s ...\n", len(probe.InnerMaps), basePath)
			if err := output.MergeShardFiles(basePath, len(probe.InnerMaps), cfg); err != nil {
				return fmt.Errorf("merging shards into %s: %w", basePath, err)
			} else {
				fmt.Fprintf(os.Stderr, "merged into %s (per-CPU .cpuN kept)\n", basePath)
			}
		}
	}
	return nil
}

// captureLoopSharded: per-CPU shard goroutines. With -w each shard writes
// its own .cpuN pcap file with no mutex (the high-throughput path); to
// stdout all shards funnel into one writer serialized by a mutex.
// --null-output skips file writes for benchmarking; --raw-dump switches to
// the raw-bytes path.
func captureLoopSharded(cmd *cli.Command, inners []*ebpf.Map, cfg output.Config, label string, sets []*setmap.Set, fin *tagFinalizer, ctl *captureControl) (retErr error) {
	cfg.OnError = ctl.outputErr.record
	basePath := cmd.String("write")
	null := cmd.Bool("null-output")
	rawDump := cmd.Bool("raw-dump")
	if rawDump {
		return captureLoopShardedRaw(cmd, inners, label, basePath, ctl)
	}
	// Per-entry caps can only apply on the split path, and only when at
	// least one attached map's value layout carries a max_bytes field —
	// a pinned map's layout is static for the life of the capture (even
	// `set resize` reuses the old BTF verbatim), so legacy-layout and
	// capless deployments keep the flag-era quiet path: no per-batch
	// accounting, no wakeup poll, no ~1s map iteration. The aggregate
	// --max-bytes works everywhere pcap-ng does (run() already rejected
	// it with --raw-dump / --null-output).
	perTagPossible := false
	if cmd.Bool("split-by-tag") {
		for _, s := range sets {
			if _, ok := s.Def.ValField(setmap.ValFieldMaxBytes); ok {
				perTagPossible = true
				break
			}
		}
	}
	caps := newByteCaps(perTagPossible, uint64(cmd.Int("max-bytes")))
	if cmd.Bool("split-by-tag") {
		// run() already rejected --split-by-tag with stdout / --raw-dump /
		// --null-output, so basePath is a real file here.
		return captureLoopShardedSplit(cmd, inners, cfg, label, basePath, caps, sets, fin, ctl)
	}

	// stdout (no -w) merges every shard into a single pcap-ng stream,
	// serialized by sharedMu so no per-core packets are dropped. With -w
	// each shard writes its own mutex-free .cpuN file (the high-throughput
	// path); runCaptureLoop merges those into the base path after capture.
	stdoutMerge := basePath == "" && !null

	writers := make([]*output.Writer, len(inners))
	var sharedW *output.Writer
	var sharedMu sync.Mutex
	// Registered before opening any writer so a mid-loop open failure still
	// closes the writers already created (no fd leak on partial setup).
	defer func() {
		if sharedW != nil {
			retErr = errors.Join(retErr, sharedW.Close())
		}
		for _, w := range writers {
			if w != nil {
				retErr = errors.Join(retErr, w.Close())
			}
		}
	}()
	if !null {
		if stdoutMerge {
			w, err := output.NewWriter("", cfg)
			if err != nil {
				return fmt.Errorf("opening stdout writer: %w", err)
			}
			sharedW = w
		} else {
			for i := range inners {
				w, err := output.NewWriter(fmt.Sprintf("%s.cpu%d", basePath, i), cfg)
				if err != nil {
					return fmt.Errorf("opening per-CPU writer %d: %w", i, err)
				}
				writers[i] = w
			}
		}
	}

	// Pick the write strategy once: null = drop, stdout = one writer
	// serialized by sharedMu, -w = mutex-free per-CPU writer. Keeps the
	// shared/per-CPU/null distinction out of the per-batch hot path.
	var writeShard func(shardIdx int, pkts []capture.Packet) error
	switch {
	case null:
		writeShard = func(_ int, pkts []capture.Packet) error { ctl.nullRecords.Add(uint64(len(pkts))); return nil }
	case sharedW != nil:
		writeShard = func(_ int, pkts []capture.Packet) error {
			sharedMu.Lock()
			defer sharedMu.Unlock()
			if err := sharedW.WriteBatch(pkts); err != nil {
				return err
			}
			ctl.written.Add(uint64(len(pkts)))
			if caps != nil {
				caps.addTotal(epbBytes(sharedW, pkts))
			}
			return nil
		}
	default:
		writeShard = func(shardIdx int, pkts []capture.Packet) error {
			if writers[shardIdx] == nil {
				return nil
			}
			if err := writers[shardIdx].WriteBatch(pkts); err != nil {
				return err
			}
			ctl.written.Add(uint64(len(pkts)))
			if caps != nil {
				caps.addTotal(epbBytes(writers[shardIdx], pkts))
			}
			return nil
		}
	}

	return pumpShards(cmd, inners, label, writeShard, caps, sets, nil, ctl)
}

// epbBytes is the on-disk pcap-ng size the writer emitted for the batch it
// last wrote; the writer counts it as it writes, so a record comment is
// rendered once.
func epbBytes(w *output.Writer, _ []capture.Packet) uint64 {
	return w.LastBatchBytes()
}

// captureLoopShardedSplit is the --split-by-tag path: each shard writes a
// live pcap per tag it sees (<base>.cpu<N>.<tag><ext>), lazily opened on
// first sight and flushed every second so a reader can pull a tag's file
// mid-capture. Each shard's tag->writer map is owned by its own goroutine,
// so there is no lock on the write path. runCaptureLoop merges the per-CPU
// tag files into <base>.<tag><ext> on a clean shutdown.
func captureLoopShardedSplit(cmd *cli.Command, inners []*ebpf.Map, cfg output.Config, label, basePath string, caps *byteCaps, sets []*setmap.Set, fin *tagFinalizer, ctl *captureControl) (retErr error) {
	cfg.OnError = ctl.outputErr.record
	// One tag->writer map per shard; only ever touched by that shard's
	// goroutine (writeShard runs single-threaded per shardIdx). The entry
	// caches the tag's shared byte counter and finalize state so the
	// write path never takes the byteCaps / finalizer lock.
	type tagShard struct {
		w   *output.Writer
		ctr *tagCounter  // non-nil only when per-entry caps can apply (split + sets)
		st  *tagFinState // non-nil only with --finalize-on-del
	}
	shardWriters := make([]map[uint32]*tagShard, len(inners))
	for i := range shardWriters {
		shardWriters[i] = map[uint32]*tagShard{}
	}
	defer func() {
		// With the finalizer active its registry is the ground truth for
		// not-yet-closed writers: it excludes what finalize already
		// closed, but still covers a tag whose stop sign was raised and
		// then the process was signalled before its close+merge cycle.
		if fin != nil {
			retErr = errors.Join(retErr, fin.closeAll())
			return
		}
		for _, m := range shardWriters {
			for _, e := range m {
				if e.w != nil {
					retErr = errors.Join(retErr, e.w.Close())
				}
			}
		}
	}()

	perTag := caps != nil && caps.perTag
	entryFor := func(shardIdx int, tag uint32) *tagShard {
		m := shardWriters[shardIdx]
		if e := m[tag]; e != nil {
			return e
		}
		e := &tagShard{}
		if perTag {
			e.ctr = caps.counterFor(tag)
		}
		if fin != nil {
			e.st = fin.stateFor(tag)
		}
		m[tag] = e
		return e
	}

	openWriter := func(shardIdx int, tag uint32) (*output.Writer, error) {
		w, err := output.NewWriter(output.TagShardPath(basePath, shardIdx, tag), cfg)
		if err != nil {
			// Splitting opens one file (and fd) per distinct tag per CPU, so
			// a large tag cardinality can exhaust the fd limit mid-capture;
			// surface that cause instead of a bare "too many open files".
			if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) {
				return nil, fmt.Errorf("%w — --split-by-tag opens one file per (CPU, tag); raise `ulimit -n` or reduce the number of distinct tags", err)
			}
			return nil, err
		}
		// Keep the live file current so it is complete within a second of
		// the last write (e.g. after its set entry is removed).
		w.EnablePeriodicFlush(time.Second)
		return w, nil
	}

	writeShard := func(shardIdx int, pkts []capture.Packet) error {
		// Write same-tag runs as batches; packets from one set-map value
		// tend to arrive together, so this stays close to WriteBatch cost.
		for i := 0; i < len(pkts); {
			tag := pkts[i].Tag
			j := i + 1
			for j < len(pkts) && pkts[j].Tag == tag {
				j++
			}
			e := entryFor(shardIdx, tag)
			if e.st != nil && e.st.finalized.Load() {
				// Finalized (its set entry was removed and it quiesced):
				// its writers belong to the finalizer now, which closed
				// them before merging. Records can only appear here if
				// the entry was re-added after finalize — drop them.
				e.w = nil
				warnDropped(tag, e.st)
				ctl.limited.Add(uint64(j - i))
				i = j
				continue
			}
			if e.ctr != nil && e.ctr.capped.Load() {
				ctl.limited.Add(uint64(j - i))
				// Capped (possibly by another shard): drop the run and
				// release the fd. capped is one-way, so the writer is
				// never reopened (NewWriter would truncate the file).
				if e.w != nil {
					if err := e.w.Close(); err != nil {
						if fin != nil {
							fin.fail(tag, err)
						}
						return err
					}
					e.w = nil
					if fin != nil {
						fin.deregister(tag, shardIdx)
					}
				}
				i = j
				continue
			}
			if e.w == nil {
				w, err := openWriter(shardIdx, tag)
				if err != nil {
					if fin != nil {
						fin.fail(tag, err)
					}
					return err
				}
				e.w = w
				if fin != nil {
					fin.register(tag, shardIdx, w)
				}
			}

			if err := e.w.WriteBatch(pkts[i:j]); err != nil {
				if fin != nil {
					fin.fail(tag, err)
				}
				return err
			}
			ctl.written.Add(uint64(j - i))
			if caps != nil {
				n := epbBytes(e.w, pkts[i:j])
				if e.ctr != nil && caps.addTag(e.ctr, n) {
					// The printed limit is the effective per-tag reduction
					// (see effectiveLimits), not necessarily any single
					// entry's max-bytes value.
					fmt.Fprintf(os.Stderr, "tag %d capped at %d bytes (effective max-bytes %d)\n",
						tag, e.ctr.bytes.Load(), e.ctr.limit.Load())
					// Release this shard's fd right away instead of on
					// the next sighting — traffic may stop here. Other
					// shards close theirs when they next see the tag
					// (their writers are not ours to touch).
					if err := e.w.Close(); err != nil {
						if fin != nil {
							fin.fail(tag, err)
						}
						return err
					}
					e.w = nil
					if fin != nil {
						fin.deregister(tag, shardIdx)
					}
				}
				if caps.totalLimit > 0 {
					caps.addTotal(n)
				}
			}
			i = j
		}
		return nil
	}

	return pumpShards(cmd, inners, label, writeShard, caps, sets, fin, ctl)
}

// pumpShards runs the per-shard reader, handing each batch to writeShard,
// until SIGINT/SIGTERM, a limit, or an output failure. The first write
// failure stops the capture and is returned to the caller.
func pumpShards(cmd *cli.Command, inners []*ebpf.Map, label string, writeShard func(int, []capture.Packet) error, caps *byteCaps, sets []*setmap.Set, fin *tagFinalizer, ctl *captureControl) error {

	fastReader := cmd.Bool("fast-reader")
	null := cmd.Bool("null-output")
	count := int64(cmd.Int("count"))
	exitWhenCapped := cmd.Bool("exit-when-capped")
	var captured atomic.Int64
	failure := ctl.outputErr

	sink := func(shardIdx int, pkts []capture.Packet) error {
		if count > 0 {
			n := claimPackets(&captured, count, int64(len(pkts)))
			ctl.limited.Add(uint64(len(pkts)) - uint64(n))
			pkts = pkts[:n]
			if n == 0 {
				return nil
			}
		}
		if caps != nil && caps.totalReached() {
			ctl.limited.Add(uint64(len(pkts)))
			// --max-bytes hit: stop writing while the poll loop below
			// notices and shuts the shards down.
			return nil
		}
		if failure.err() != nil {
			return failure.err()
		}
		if err := writeShard(shardIdx, pkts); err != nil {
			failure.record(fmt.Errorf("writing shard %d: %w", shardIdx, err))
			return err
		}
		if count <= 0 {
			captured.Add(int64(len(pkts)))
		}
		return nil
	}

	// Seed the per-entry cap limits BEFORE the shard readers start, so
	// not even the first batch of a busy tag is accounted against an
	// unseeded (uncapped) limit. The same startup snapshot powers the
	// misconfiguration diagnostics: caps moved from a validated flag to
	// map data, so silently-unenforced budgets deserve one stderr line
	// while the operator is still watching.
	if len(sets) > 0 {
		if infos, err := unionTagInfos(sets); err == nil {
			perTagOn := caps != nil && caps.perTag
			if perTagOn {
				caps.refreshLimits(infos)
			}
			hasCapEntry := false
			for _, in := range infos {
				if in.Tag != 0 && in.MaxBytes > 0 {
					hasCapEntry = true
					break
				}
			}
			if hasCapEntry && !perTagOn {
				fmt.Fprintf(os.Stderr, "warning: set entries carry max-bytes caps, but per-entry caps are only enforced with --split-by-tag on a cap-capable map layout — they will be ignored in this run\n")
			}
			if exitWhenCapped && !hasCapEntry {
				if perTagOn {
					fmt.Fprintf(os.Stderr, "warning: no set entry currently carries max-bytes; --exit-when-capped will not trigger until one is added\n")
				} else {
					fmt.Fprintf(os.Stderr, "warning: no attached set layout can carry max-bytes (plain tag value); --exit-when-capped can never trigger in this run — recreate the map with the default --value layout to use per-entry caps\n")
				}
			}
		} else if caps != nil && caps.perTag {
			fmt.Fprintf(os.Stderr, "warning: reading set map entries: %v (per-entry caps start unenforced)\n", err)
		}
	}

	var stop func()
	var readerErr func() error
	var readerFailure <-chan struct{}
	readerLabel := "ringbuf.Reader"
	if fastReader {
		fr, err := capture.NewFastShardedReader(inners)
		if err != nil {
			return err
		}
		stop, err = fr.RunShardsFast(sink)
		readerErr = fr.Err
		readerFailure = fr.Failures()
		ctl.barrier = fr.Barrier
		ctl.stats = fr.Stats()
		if err != nil {
			return err
		}
		readerLabel = "fastrb (mmap bypass)"
	} else {
		r, err := capture.NewShardedReader(inners)
		if err != nil {
			return err
		}
		stop, err = r.RunShards(sink)
		readerErr = r.Err
		readerFailure = r.Failures()
		ctl.barrier = r.Barrier
		ctl.stats = r.Stats()
		if err != nil {
			return err
		}
	}

	stop = ctl.stopBeforeDrain(stop, readerErr, failure)
	if fin != nil {
		fin.begin = func(tag uint32) (func() (bool, error), error) {
			if ctl.blockTag == nil || ctl.barrier == nil {
				return nil, fmt.Errorf("capture has no tag barrier")
			}
			if err := ctl.blockTag(tag); err != nil {
				return nil, err
			}
			return ctl.barrier(), nil
		}
	}
	mode := "sharded"
	if null {
		mode = "sharded null-output"
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sig)

	fmt.Fprintf(os.Stderr, "capturing (%s, %s, %d shards via %s)...\n", label, mode, len(inners), readerLabel)

	// Poll only when something can actually end the capture early or
	// needs a periodic decision (per-entry caps need the ~1s snapshot
	// to refresh limits and park capped entries).
	needSnapshot := exitWhenCapped || fin != nil || (caps != nil && caps.perTag)
	needPoll := count > 0 || caps != nil || needSnapshot
	if needPoll {
		// Same 10 ms poll as -c; the set-map iteration costs syscalls,
		// so one shared ~1s lifecycle tick handles the limit refresh,
		// the state transitions, the exit decision, and the finalizer
		// (see capLifecycle.tick for the ordering contract).
		lc := newCapLifecycle(caps, fin, sets, cmd.String("write"), exitWhenCapped)
		for it := 0; ; it++ {
			select {
			case <-readerFailure:
				failure.record(readerErr())
				goto done
			case <-failure.done:
				goto done
			case <-sig:
				goto done
			default:
				if count > 0 && captured.Load() >= count {
					goto done
				}
				if caps != nil && caps.totalReached() {
					fmt.Fprintf(os.Stderr, "\ntotal output cap reached (--max-bytes %d); stopping\n", caps.totalLimit)
					goto done
				}
				if needSnapshot && it%100 == 0 && lc.tick() {
					goto done
				}
				time.Sleep(10 * time.Millisecond)
			}
		}
	} else {
		select {
		case <-sig:
		case <-readerFailure:
			failure.record(readerErr())
			goto done
		case <-failure.done:
		}
	}

done:
	stop()
	fmt.Fprintf(os.Stderr, "\n%d packets captured\n", ctl.written.Load()+ctl.nullRecords.Load())
	if fin != nil {
		return errors.Join(failure.err(), fin.Err())
	}
	return failure.err()
}

// captureLoopShardedRaw is the --raw-dump variant: per-CPU goroutines
// splat ringbuf record bytes verbatim into
// <basePath>.W<wall_offset_ns>.cpu<N>.raw files; offline conversion
// happens via the convert subcommand.
func captureLoopShardedRaw(cmd *cli.Command, inners []*ebpf.Map, label, basePath string, ctl *captureControl) (retErr error) {

	if basePath == "" {
		return fmt.Errorf("--raw-dump requires -w <path> (per-CPU files are not streamable to stdout)")
	}

	offset := capture.WallOffsetNs
	inMemMiB := cmd.Int("in-memory-buffer")
	writers := make([]output.Sink, len(inners))
	// Parallelise writer init: each in-memory writer mmaps and
	// MAP_POPULATE-prefaults its buffer (page-allocation blocks for
	// the full buffer size), so sequential init across all shards
	// would visibly delay capture start.
	var initWg sync.WaitGroup
	initErrs := make([]error, len(inners))
	for i := range inners {
		initWg.Add(1)
		go func(i int) {
			defer initWg.Done()
			path := fmt.Sprintf("%s.W%d.cpu%d.raw", basePath, offset, i)
			var w output.Sink
			var err error
			if inMemMiB > 0 {
				w, err = output.NewInMemoryRawDumpWriter(path, offset, int(inMemMiB)*1024*1024)
			} else {
				w, err = output.NewRawDumpWriter(path, offset)
			}
			if err != nil {
				initErrs[i] = err
				return
			}
			writers[i] = w
		}(i)
	}
	initWg.Wait()
	for i, err := range initErrs {
		if err != nil {
			for _, prev := range writers {
				if prev != nil {
					_ = prev.Close()
				}
			}
			return fmt.Errorf("opening raw-dump writer %d: %w", i, err)
		}
	}
	defer func() {
		for _, w := range writers {
			if w != nil {
				retErr = errors.Join(retErr, w.Close())
			}
		}
	}()

	fastReader := cmd.Bool("fast-reader")
	count := int64(cmd.Int("count"))
	// Per-shard local counter, padded to a full 64 B cacheline so
	// adjacent goroutines incrementing their own slot don't
	// ping-pong the line across cores at 10+ Mpps. The hot path is
	// shardCounts[shardIdx].n++; only one shard goroutine ever
	// writes its own slot, and the final reader runs after stop().
	type paddedCounter struct {
		n int64
		_ [56]byte
	}
	shardCounts := make([]paddedCounter, len(inners))
	var captured atomic.Int64

	failure := ctl.outputErr
	var rawSink capture.RawShardSink
	if count > 0 {
		rawSink = func(shardIdx int, raw []byte) error {
			if claimPackets(&captured, count, 1) == 0 {
				ctl.limited.Add(1)
				return nil
			}
			if err := writers[shardIdx].WriteRaw(raw); err != nil {
				return err
			}
			shardCounts[shardIdx].n++
			return nil
		}
	} else {
		rawSink = func(shardIdx int, raw []byte) error {
			if err := writers[shardIdx].WriteRaw(raw); err != nil {
				return err
			}
			shardCounts[shardIdx].n++
			return nil
		}
	}

	writeRaw := rawSink
	rawSink = func(shardIdx int, raw []byte) error {
		if failure.err() != nil {
			return failure.err()
		}
		err := writeRaw(shardIdx, raw)
		if err != nil {
			failure.record(fmt.Errorf("writing raw shard %d: %w", shardIdx, err))
		}
		return err
	}
	var stop func()
	var readerErr func() error
	var readerFailure <-chan struct{}
	if fastReader {
		fr, err := capture.NewFastShardedReader(inners)
		if err != nil {
			return err
		}
		stop, err = fr.RunRawShardsFast(rawSink)
		readerErr = fr.Err
		readerFailure = fr.Failures()
		ctl.barrier = fr.Barrier
		ctl.stats = fr.Stats()
		if err != nil {
			return err
		}
	} else {
		r, err := capture.NewShardedReader(inners)
		if err != nil {
			return err
		}
		stop, err = r.RunRawShards(rawSink)
		readerErr = r.Err
		readerFailure = r.Failures()
		ctl.barrier = r.Barrier
		ctl.stats = r.Stats()
		if err != nil {
			return err
		}
	}

	stop = ctl.stopBeforeDrain(stop, readerErr, failure)
	readerLabel := "ringbuf.Reader"
	if fastReader {
		readerLabel = "fastrb (mmap bypass)"
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sig)

	fmt.Fprintf(os.Stderr, "capturing (%s, sharded raw-dump, %d shards via %s, wall_offset_ns=%d)...\n",
		label, len(inners), readerLabel, offset)

	if count > 0 {
		for {
			select {
			case <-readerFailure:
				failure.record(readerErr())
				goto done
			case <-failure.done:
				goto done
			case <-sig:
				goto done
			default:
				if captured.Load() >= count {
					goto done
				}
				time.Sleep(10 * time.Millisecond)
			}
		}
	} else {
		select {
		case <-sig:
		case <-readerFailure:
			failure.record(readerErr())
			goto done
		case <-failure.done:
		}
	}

done:
	stop()
	var total uint64
	for i := range shardCounts {
		total += uint64(shardCounts[i].n)
	}
	ctl.written.Store(total)
	// Close writers eagerly so flushAll() runs before we print the
	// durability summary; the deferred Close becomes a no-op for
	// nil'd slots.
	var anomalies output.WriteAnomalies
	for i, w := range writers {
		if w == nil {
			continue
		}
		if cerr := w.Close(); cerr != nil {
			retErr = errors.Join(retErr, fmt.Errorf("closing raw shard %d: %w", i, cerr))
		}
		if r, ok := w.(output.AnomalyReporter); ok {
			anomalies.Add(r.Anomalies())
		}
		writers[i] = nil
	}
	fmt.Fprintf(os.Stderr, "\n%d packets captured (raw-dump)\n", total)
	if anomalies.Any() {
		retErr = errors.Join(retErr, fmt.Errorf("raw output lost data: flush_errors=%d short_writes=%d bytes_lost=%d", anomalies.FlushErrors, anomalies.ShortWrites, anomalies.BytesLost))
		fmt.Fprintf(os.Stderr,
			"warning: write-path anomalies: flush_errors=%d short_writes=%d bytes_lost=%d (%.1f MiB)\n",
			anomalies.FlushErrors, anomalies.ShortWrites, anomalies.BytesLost,
			float64(anomalies.BytesLost)/1024.0/1024.0)
	}
	if capture.LatencySamplePeriod > 0 {
		reportLatencySamples(cmd.String("latency-sample-output"))
	}
	return errors.Join(retErr, failure.err())
}

// reportLatencySamples drains capture.LatencySamples (filled by the
// fast-reader's per-shard goroutines) into either a tsv file or a
// stderr percentile summary. Empty path = stderr summary; non-empty
// path = one int64 ns per line, all shards concatenated.
func reportLatencySamples(outputPath string) {
	var all []int64
	for _, shard := range capture.LatencySamples {
		all = append(all, shard...)
	}
	if len(all) == 0 {
		fmt.Fprintln(os.Stderr, "latency-sample: no samples collected")
		return
	}
	slices.Sort(all)
	pct := func(p float64) int64 {
		idx := int(float64(len(all)-1) * p)
		return all[idx]
	}
	fmt.Fprintf(os.Stderr,
		"latency-sample n=%d (ns): p50=%d p90=%d p99=%d p99.9=%d p99.99=%d max=%d\n",
		len(all), pct(0.50), pct(0.90), pct(0.99), pct(0.999), pct(0.9999), all[len(all)-1])
	if outputPath == "" {
		return
	}
	f, err := os.Create(outputPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "latency-sample: cannot write %s: %v\n", outputPath, err)
		return
	}
	defer func() { _ = f.Close() }()
	bw := bufio.NewWriter(f)
	for _, v := range all {
		_, _ = fmt.Fprintln(bw, v)
	}
	_ = bw.Flush()
	fmt.Fprintf(os.Stderr, "latency-sample: %d samples → %s\n", len(all), outputPath)
}

// runXDPNative handles --mode xdp: bpf-ninja is itself the XDP
// program on the netdev (no fentry/fexit piggybacking).
// openDeclaredSets parses and opens every --set spec, rejecting duplicate
// names. The caller owns the returned handles (defer Def.Close) until the
// program is loaded. On error it returns whatever opened so far so the
// caller's deferred close still runs.
func openDeclaredSets(cmd *cli.Command) ([]*setmap.Set, error) {
	var sets []*setmap.Set
	seen := map[string]bool{}
	for _, spec := range cmd.StringSlice("set") {
		ref, err := setmap.ParseSetSpec(spec)
		if err != nil {
			return sets, err
		}
		if seen[ref.Name] {
			return sets, fmt.Errorf("--set %q: set name %q defined more than once", spec, ref.Name)
		}
		seen[ref.Name] = true
		s, err := setmap.OpenSet(ref)
		if err != nil {
			return sets, err
		}
		sets = append(sets, s)
		logVerbose(cmd, "set %q: %s (key %d B, %d field(s))", s.Name, s.Path, s.Def.KeySize, len(s.Def.Fields))
	}
	return sets, nil
}

func runXDPNative(cmd *cli.Command) error {
	if err := validateXDPNativeFlags(cmd); err != nil {
		return err
	}

	// DSL `layer[field in @NAME]` extracts packet fields into a host key
	// buffer and looks the pinned set up after the filter; open the sets.
	sets, err := openDeclaredSets(cmd)
	defer func() {
		for _, s := range sets {
			s.Def.Close()
		}
	}()
	if err != nil {
		return err
	}

	if cmd.Bool("bench-drop") {
		program.XDPNativeBenchDrop = true
		fmt.Fprintln(os.Stderr, "warning: --bench-drop active: returning XDP_DROP after capture (bench-only)")
	}
	filterExpr := strings.Join(cmd.Args().Slice(), " ")
	useDSL, err := resolveFilterSyntax(cmd)
	if err != nil {
		return err
	}

	ifaceName := cmd.String("interface")
	state, err := attach.InspectInterface(ifaceName)
	if err != nil {
		return err
	}

	if state.Existing != nil {
		return fmt.Errorf(
			"interface %s already has XDP program (id=%d, mode=%s); use --mode entry to observe it via fentry, or detach the existing program first",
			ifaceName, state.Existing.ProgID, state.Existing.Mode,
		)
	}

	logVerbose(cmd, "attaching bpf-ninja as native XDP on %s (filter: %s)", ifaceName, filterExpr)

	probe, err := program.LoadXDPNative(state, filterExpr, useDSL, sets)
	if err != nil {
		return err
	}
	printProbeWarnings(probe)
	xdpHook, _ := hook.ByName(hook.KindXDP)
	return runCaptureLoop(cmd, probe, outputConfigFor(xdpHook, false), fmt.Sprintf("xdp-native on %s", ifaceName), sets, nil)
}

// validateXDPNativeFlags rejects flags that don't apply to --mode xdp
// (entry/exit-only flags) so the user gets a clear error before any
// netlink lookup.
func validateXDPNativeFlags(cmd *cli.Command) error {
	if cmd.String("interface") == "" {
		return fmt.Errorf("--mode xdp requires -i <interface>")
	}
	if len(cmd.IntSlice("prog-id")) > 0 {
		return fmt.Errorf("--mode xdp does not accept -p (the program is bpf-ninja itself, not an existing one)")
	}
	if len(cmd.StringSlice("prog-name")) > 0 {
		return fmt.Errorf("--mode xdp does not accept --prog-name (the program is bpf-ninja itself, not an existing one)")
	}
	if cmd.String("cgroup") != "" {
		return fmt.Errorf("--mode xdp does not accept --cgroup (it attaches to a netdev, not a cgroup)")
	}
	if len(cmd.StringSlice("func")) > 0 {
		return fmt.Errorf("--func is only valid with --mode entry/exit (no BTF subfunction concept in xdp-native)")
	}
	if len(cmd.StringSlice("arg-filter")) > 0 {
		return fmt.Errorf("--arg-filter is only valid with --mode entry/exit (no tracing args in xdp-native)")
	}
	if cmd.String("site") != "" || cmd.String("hooks-json") != "" {
		return fmt.Errorf("--site and --hooks-json are only valid with --mode entry/exit (they select a hook of a running program)")
	}
	// --set is valid on xdp-native for DSL `layer[field in @NAME]` (packet
	// extraction). arg-filter @NAME (which needs tracing args) is already
	// rejected by the --arg-filter check above.
	if cmd.Bool("list-funcs") || cmd.Bool("list-progs") || cmd.Bool("list-params") {
		return fmt.Errorf("--list-* flags are only valid with --mode entry/exit")
	}
	return nil
}

// findTargets resolves `-p` (repeatable) or `-i` into the target programs.
// Several programs come from repeated -p, or from -i with --prog-name (which
// picks named programs out of the interface's reachable tree); a bare -i
// resolves to just the single XDP program attached to the interface.
//
// -p accepts any program type the hook registry supports — the hook kind
// is detected from the opened program, not from a flag. -i remains an
// XDP lookup (there is no interface-based clsact qdisc walk yet; select
// tc targets with -p <prog-id>).
func findTargets(cmd *cli.Command) ([]*attach.ProgInfo, error) {
	ifaceName := cmd.String("interface")
	progIDs := cmd.IntSlice("prog-id")
	progNames := cmd.StringSlice("prog-name")
	cgroupPath := cmd.String("cgroup")

	selectors := 0
	for _, set := range []bool{ifaceName != "", len(progIDs) > 0, cgroupPath != ""} {
		if set {
			selectors++
		}
	}
	if selectors > 1 {
		return nil, fmt.Errorf("specify only one of -i, -p, or --cgroup")
	}
	if selectors == 0 {
		return nil, fmt.Errorf("specify -i <interface>, -p <prog-id>, or --cgroup <path>")
	}
	if len(progNames) > 0 && ifaceName == "" {
		return nil, fmt.Errorf("--prog-name requires -i <interface> (names resolve against the interface's reachable program tree)")
	}

	if cgroupPath != "" {
		return attach.FindCgroupSKBPrograms(cgroupPath)
	}

	if ifaceName != "" {
		if len(progNames) > 0 {
			return attach.ResolveXDPTargetsByName(ifaceName, progNames)
		}
		info, err := attach.FindXDPProgram(ifaceName)
		if err != nil {
			return nil, err
		}
		return []*attach.ProgInfo{info}, nil
	}

	var infos []*attach.ProgInfo
	seen := map[uint32]bool{}
	for _, id := range progIDs {
		if id <= 0 {
			return nil, fmt.Errorf("invalid prog-id %d: must be a positive BPF program ID", id)
		}
		pid := uint32(id)
		if seen[pid] {
			continue
		}
		seen[pid] = true
		info, err := attach.FindBPFProgramByID(pid)
		if err != nil {
			for _, prev := range infos {
				_ = prev.Program.Close()
			}
			return nil, err
		}
		infos = append(infos, info)
	}
	return infos, nil
}

// fetchNodeFuncs resolves the BTF functions of one reachable-tree node for
// the combined --list-progs --list-funcs view. root is the already-open node
// (its handle is borrowed); a nil root means open the program by ID and close
// it here. A node without BTF (or that fails to open) yields no funcs rather
// than an error, so one unreadable node does not abort the whole listing.
func fetchNodeFuncs(progID uint32, root *attach.ProgInfo) []attach.FuncInfo {
	info := root
	if info == nil {
		// Open by generic program ID, not XDP-specific: BTF is type-agnostic,
		// and a reachable node may be a tc (or other) program whose functions
		// should still be listed.
		opened, err := attach.FindBPFProgramByID(progID)
		if err != nil {
			return nil
		}
		defer func() { _ = opened.Program.Close() }()
		info = opened
	}
	// ListFuncs reuses the node's cached BTF and loaded func_info.
	funcs, err := info.ListFuncs()
	if err != nil {
		return nil
	}
	return funcs
}

// printNodeFuncs prints a node's BTF functions indented under it (text mode).
func printNodeFuncs(progID uint32, root *attach.ProgInfo, indent string) {
	printFuncRows(os.Stderr, fetchNodeFuncs(progID, root), indent)
}

func printFuncRows(w io.Writer, funcs []attach.FuncInfo, indent string) {
	var detail string
	for _, f := range funcs {
		_, _ = fmt.Fprintf(w, "%s%-40s [%s] %s\n", indent, f.Name, f.Linkage, f.Availability)
		if detail == "" && f.Availability.Reason == attach.FuncUnknown {
			detail = f.Availability.Detail
		}
	}
	if detail != "" {
		_, _ = fmt.Fprintf(w, "%savailability unknown: %s\n", indent, strings.Join(strings.Fields(detail), " "))
	}
}

// formatKeyRanges renders a sorted key list compactly, collapsing runs of
// consecutive keys: [0,1,2,3] -> "0-3", [0,1,3,4,5] -> "0-1,3-5".
func formatKeyRanges(keys []uint32) string {
	if len(keys) == 0 {
		return ""
	}
	rng := func(a, b uint32) string {
		if a == b {
			return fmt.Sprintf("%d", a)
		}
		return fmt.Sprintf("%d-%d", a, b)
	}
	var parts []string
	start, prev := keys[0], keys[0]
	for _, k := range keys[1:] {
		if k == prev+1 {
			prev = k
			continue
		}
		parts = append(parts, rng(start, prev))
		start, prev = k, k
	}
	parts = append(parts, rng(start, prev))
	return strings.Join(parts, ",")
}

func logVerbose(cmd *cli.Command, format string, args ...any) {
	if cmd.Bool("verbose") {
		fmt.Fprintf(os.Stderr, format+"\n", args...)
	}
}

// validateImplicitEntryParams runs after target resolution so EXT entry
// parameters are available without requiring an explicit --func.
func validateImplicitEntryParams(cmd *cli.Command, targets []attach.Target) error {
	if len(cmd.StringSlice("func")) > 0 {
		return nil
	}
	var option string
	switch {
	case cmd.Bool("list-params"):
		option = "--list-params"
	case cmd.Bool("arg-echo"):
		option = "--arg-echo"
	case len(cmd.StringSlice("arg-filter")) > 0:
		option = "--arg-filter"
	default:
		return nil
	}
	for _, target := range targets {
		if len(target.Params) == 0 {
			return fmt.Errorf("%s requires --func or an entry function with filterable parameters; entry %q (program id=%d) has none", option, target.FuncName, target.ProgID)
		}
	}
	return nil
}
