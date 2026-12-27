package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/cilium/ebpf"
	"io"
	"math"
	"os"
	"os/signal"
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
			Usage: "capture on the cgroup-skb or sock-ops program(s) attached to this cgroup v2 path (enumerated via BPF_PROG_QUERY, ingress + egress + sock-ops); alternative to -i / -p / --netns / --sockmap",
		},
		&cli.StringFlag{
			Name:  "netns",
			Usage: "capture on the flow-dissector program(s) attached to this network namespace path (e.g. /proc/self/ns/net or /var/run/netns/foo, enumerated via BPF_PROG_QUERY); alternative to -i / -p / --cgroup / --sockmap",
		},
		&cli.StringFlag{
			Name:  "sockmap",
			Usage: "capture on the sk-skb or sk-msg program(s) attached to this sockmap/sockhash (numeric map ID or pinned bpffs path, enumerated via BPF_PROG_QUERY); alternative to -i / -p / --cgroup / --netns",
		},
		&cli.StringFlag{
			Name: "write", Aliases: []string{"w"},
			Usage: "write packets to pcap file instead of stdout",
		},
		&cli.StringSliceFlag{
			Name: "mode", Value: []string{"entry"},
			Usage: "capture point: entry / exit (fentry/fexit observer on the target program, hook auto-detected) or xdp (attach as native XDP). Repeatable with one quoted filter after each: --mode entry EXPR --mode exit EXPR captures only the packets that match both. tc-entry / tc-exit are deprecated aliases",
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
			Usage: "emit --list-progs / --list-funcs / --list-params output as JSON on stdout instead of human-readable text on stderr; with --stat, print the counts and the final status as JSON Lines on stdout instead of a table",
		},
		&cli.StringFlag{
			Name:  "site",
			Usage: "capture at one injected site: a label or pc from the file inject-run --hooks-json wrote (needs --hooks-json and one -p); sets --func to the site's hook, adds --arg-filter site==PC, ANDed with other --arg-filter, and does not follow reloads",
		},
		&cli.StringFlag{
			Name:  "hooks-json",
			Usage: "with --site or by arg:site, use the file written by inject-run --hooks-json. Each selected program's ID and kernel tag must match",
		},
		&cli.StringSliceFlag{
			Name:  "arg-filter",
			Usage: "filter by function argument value (requires --func or an entry function with filterable parameters); format: param=value (or ==), param!=value, param>=val, param<=val, param<val, param=min..max; also param->member.member with constant array indexes as in param->member[N].member, param[0], status.ret and status.flags at a generated hook, be16/32/64(value) for equality, pointer=null/!=null, or @NAME to match against a --set pinned-map set",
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
		&cli.StringSliceFlag{
			Name:  "stat",
			Usage: "count the matching calls of each target in a BPF map and print the counts on stdout. Add -w PATH to capture the same matches to a file. Columns include calls, bytes (short for sum(pkt_len())), sum(arg:site), sum(ipv4.ttl), hist(pkt_len()) for log2 buckets, min(pkt_len()), max(pkt_len()). Repeat for separate tables with shared filters. Group up to eight value columns per table in parentheses. All tables share eight packet expression slots. Group by action, by @NAME, by an integer argument such as arg:site or by a packet field such as ipv4.dst. After the key, max_entries N sets the table total across targets and reloads (1 to 1000000, default 16384 or 1024 with hist). Each target gets an extra other row. Packet keys use one slot through 64 bits and two through 128 bits. Only by arg:site disables following reloads. calls is always counted. A call is one run of the target function, not one packet",
		},
		&cli.BoolFlag{
			Name:  "sum-progs",
			Usage: "add counts across programs for each function in the table, keeping JSON rows separate",
		},
		topFlag(),
		&cli.IntFlag{
			Name: "interval", Value: 1, Config: cli.IntegerConfig{Base: 10},
			Usage: "with --stat, print the counts every N seconds (0 = only when the run ends)",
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
			Usage: "hook whose capabilities/prologue --dump-asm renders (no target program exists to auto-detect from): xdp | tc | cgroup-skb | netfilter | lwt | flow-dissector | sk-reuseport | socket-filter | sock-ops | sk-skb | sk-msg (default xdp; deprecated --mode tc-* aliases imply tc)",
		},
		&cli.BoolFlag{
			Name: "verbose", Aliases: []string{"v"},
			Usage: "verbose output to stderr",
		},
		&cli.IntFlag{
			Name:  "snaplen",
			Value: 0,
			Usage: fmt.Sprintf("force the per-packet capture length (0..%d; 0 = use the DSL capture clause's value, falling back to the host default of %d bytes)", program.MaxCapLen, program.DefaultCapLen),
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
			Usage: "total ringbuf capacity in MiB (power of two, at most 2048); in sharded modes split evenly across the possible CPUs, with at least 64 KiB per shard and each share rounded down to a power of two",
		},
		&cli.BoolFlag{
			Name:  "legacy-timestamp",
			Usage: "timestamp each packet with the userland time.Now() taken when the reader reads its record, instead of the kernel bpf_ktime_get_ns() taken at capture; no effect with --raw-dump",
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
			Usage: "stop the whole capture once total output bytes reach N (pcap-ng packet-block bytes; per-file headers excluded, batch-granular); 0 (the default) means no limit. Works with or without --split-by-tag; the shards are merged and the process exits 0 as with -c. To limit the output of one tag instead, give its set entries a cap: set add ... max-bytes=N",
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
			Usage: "set BPF_RB_NO_WAKEUP on every ringbuf submit, so the kernel never wakes the reader; each fast-reader shard then polls every 1 ms, even when idle, instead of being woken each time its backlog crosses another quarter of its ring and waiting at most 50 ms otherwise. requires --fast-reader",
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
			Usage: "use NIC receive timestamps with --mode xdp (bpf_xdp_metadata_rx_timestamp, Linux 6.8+). Fall back to bpf_ktime_get_ns if the kfunc is unavailable or the NIC gives no time for a packet",
		},
		&cli.BoolFlag{
			Name:  "tc-vlan-reinsert",
			Usage: "at tc, put the outer VLAN tag the kernel moved into skb metadata back into the DSL filter's bytes, so the filter matches the frame as on the wire (eth/vlan[tci==100]/... works; eth/ipv4/tcp no longer matches tagged frames). Captured bytes are unchanged. Refused with a filter at a static --func whose context is read with bpf_probe_read_kernel. Default off",
		},
		&cli.BoolFlag{
			Name:  "observer-prefetch",
			Usage: "force the fentry/fexit filter to probe_read the full 512-byte scratch instead of only the prefix the expression needs. Costs observer CPU per packet, but loads the first 512 bytes of the packet into the CPU cache, which can speed up the observed XDP program. Off by default: the filter then copies the prefix the compiler computed for the expression",
		},
		&cli.IntFlag{
			Name:  "latency-sample-period",
			Value: 0,
			Usage: "if >0, sample every Nth ringbuf record's BPF-submit→reader-read latency per shard and report the samples when the capture ends: a percentile summary on stderr, plus the samples in --latency-sample-output if set. Takes effect only with --raw-dump and --fast-reader together",
		},
		&cli.StringFlag{
			Name:  "latency-sample-output",
			Value: "",
			Usage: "with --latency-sample-period, also write every latency sample to this file, one integer (ns) per line; the summary (p50/p90/p99/p99.9/p99.99/max) is printed to stderr either way",
		},
		&cli.StringFlag{
			Name: "record", Value: string(record.ModeFilter),
			Usage: "at an injected hook, write decision state as each packet's pcapng comment: filter (the arguments and members --arg-filter and --set keys read), entry (site, status, key and value bytes where the hook has them; only site and info at a generic or dispatch hook) or none. The default records only at hooks inject-run generated (which carry its bpf-ninja:hook BTF tag); an explicit value records at every --func target",
		},
		&cli.IntFlag{
			Name: "record-max", Value: record.DefaultMaxBytes,
			Usage: fmt.Sprintf("with --record entry, record at most N bytes each of the key and the value (0..%d)", record.MaxBytesLimit),
		},
		&cli.BoolFlag{
			Name:  "record-ident",
			Usage: "add the kernel addresses that identify the packet's buffer to each packet's pcapng comment, to match it with the records of another tool: data_hard_start at XDP, skb and head (skb->head) at the hooks that get an sk_buff. The file then holds raw kernel addresses. With --stat, requires -w PATH. Unavailable with --mode xdp or --raw-dump",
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
		Commands:              []*cli.Command{newConvertCommand(), newSetCommand(), newMergeCommand(), newInjectRunCommand(), newStatCommand(), newRegionvalCommand()},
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
		return runDSLHelp(cmd)
	}

	if cmd.Bool("cbpf") && !program.CBPFEnabled {
		return program.ErrCBPFUnavailable
	}

	stopProfile, err := startCPUProfile(cmd.String("cpuprofile"))
	defer stopProfile()
	if err != nil {
		return err
	}

	opts, err := parseRunOptions(cmd)
	if err != nil {
		return err
	}

	if scope := cmd.String("dump-asm"); scope != "" {
		return runDumpAsm(cmd, scope, opts)
	}

	if opts.isXDPNative {
		if err := opts.rec.unsupported("--mode xdp"); err != nil {
			return err
		}
		return runXDPNative(cmd)
	}

	startedAt := bootNow()
	boundaryID := followBoundaryID(cmd, opts.modes)
	infos, err := findTargets(cmd)
	if err != nil {
		return err
	}
	defer func() {
		for _, in := range infos {
			_ = in.Program.Close()
		}
	}()
	if err := expandSite(cmd, infos, opts.stat); err != nil {
		return err
	}

	if err := validateListingFlags(cmd); err != nil {
		return err
	}

	// --list-progs: show reachable programs (tail calls +
	// CPUMAP/DEVMAP/DEVMAP_HASH redirect targets, followed
	// transitively) for each target, then exit
	if cmd.Bool("list-progs") {
		return listProgs(cmd, infos)
	}

	// --list-funcs: print all BTF functions with loaded availability and exit.
	// (When combined with --list-progs, the funcs are printed per reachable
	// node in the list-progs handler above, which returns first.)
	if cmd.Bool("list-funcs") {
		return listFuncs(cmd, infos)
	}

	// Resolve the concrete (program, func) attach pairs: each --func
	// selects matching BTF functions in every target program. Unavailable
	// functions fail a single selection or are skipped in multi-selections;
	// without --func each program contributes its entry function.
	targets, diagnostics, err := resolveAttachTargets(cmd, infos, opts.stat)
	if err != nil {
		return err
	}

	// --list-params: show filterable parameters per attach pair, then exit.
	// Params were resolved once from each program's cached BTF during
	// ResolveTargets.
	if cmd.Bool("list-params") {
		return listParams(cmd, targets)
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
	filters, err := resolveArgFilters(cmd, targets, sets, opts.stat)
	if err != nil {
		return err
	}
	observer := &observerRun{cmd: cmd, opts: opts, infos: infos, targets: targets, diagnostics: diagnostics, sets: sets, filters: filters,
		startedAt: startedAt, boundaryID: boundaryID}

	// --arg-echo: emit the function's integer args instead of capturing
	// packets. Single-target diagnostic — with multiple attach pairs the
	// interleaved output would be ambiguous, so require exactly one; set
	// references are not supported on this path in v1.
	if cmd.Bool("arg-echo") {
		return observer.argEcho()
	}
	if opts.stat != nil {
		return observer.stat()
	}
	return observer.capture()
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
		IsFexit:               isFexit,
		CollapseNonZeroAction: h.CollapseNonZeroAction,
		LinkType:              h.LinkType,
		HookName:              string(h.Kind),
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

// resolveFilterSyntax returns whether to use the DSL path (default)
// or the legacy cBPF path (--cbpf).
func resolveFilterSyntax(cmd *cli.Command) bool {
	useCBPF := cmd.Bool("cbpf")
	if useCBPF {
		fmt.Fprintln(os.Stderr, "warning: --cbpf selects the legacy cBPF path; prefer the default DSL.")
	}
	return !useCBPF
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
func runCaptureLoop(cmd *cli.Command, probe *program.Probe, cfg output.Config, label string, sets []*setmap.Set, following *followManager, counters *statPrinter) (retErr error) {
	ctl := &captureControl{counters: counters, quiesce: probe.Quiesce, blockTag: probe.BlockTag, outputErr: newOutputFailure()}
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
		quiesceErr := probe.Quiesce()
		var statErr error
		if counters != nil {
			statErr = counters.finish(ctl.follow, quiesceErr)
		}
		kernel, statsErr := probe.ExportStats()
		retErr = errors.Join(retErr, quiesceErr, statsErr, probe.Close())
		fmt.Fprintln(os.Stderr, captureReport(kernel, statsErr, retErr, ctl))
		retErr = errors.Join(retErr, statErr)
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
	split := newSplitShards(basePath, cfg, len(inners), caps, fin, ctl)
	defer func() {
		// With the finalizer active its registry is the ground truth for
		// not-yet-closed writers: it excludes what finalize already
		// closed, but still covers a tag whose stop sign was raised and
		// then the process was signalled before its close+merge cycle.
		if fin != nil {
			retErr = errors.Join(retErr, fin.closeAll())
			return
		}
		for _, m := range split.shardWriters {
			for _, e := range m {
				if e.w != nil {
					retErr = errors.Join(retErr, e.w.Close())
				}
			}
		}
	}()

	return pumpShards(cmd, inners, label, split.writeShard, caps, sets, fin, ctl)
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
		seedCapLimits(sets, caps, exitWhenCapped)
	}

	reader, err := ctl.startShardReader(fastReader, inners, sink)
	if err != nil {
		return err
	}

	stop := ctl.stopBeforeDrain(reader.stop, reader.err, failure)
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

	fmt.Fprintf(os.Stderr, "capturing (%s, %s, %d shards via %s)...\n", label, mode, len(inners), reader.label)

	// Poll only when something can actually end the capture early or
	// needs a periodic decision (per-entry caps need the ~1s snapshot
	// to refresh limits and park capped entries).
	needSnapshot := exitWhenCapped || fin != nil || (caps != nil && caps.perTag)
	needPoll := count > 0 || caps != nil || needSnapshot
	wait := captureWait{sig: sig, reader: reader, failure: failure}
	if ctl.counters != nil {
		// A count output failure stops the run, but healthy shards still merge.
		ctl.counters.wait(wait)
	} else if needPoll {
		// Same 10 ms poll as -c; the set-map iteration costs syscalls,
		// so one shared ~1s lifecycle tick handles the limit refresh,
		// the state transitions, the exit decision, and the finalizer
		// (see capLifecycle.tick for the ordering contract).
		limits := captureLimits{count: count, captured: &captured, caps: caps, snapshot: needSnapshot,
			lifecycle: newCapLifecycle(caps, fin, sets, cmd.String("write"), exitWhenCapped)}
		for it := 0; !wait.ended() && !limits.reached(it); it++ {
			time.Sleep(10 * time.Millisecond)
		}
	} else {
		wait.block()
	}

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
	writers, err := openRawDumpWriters(basePath, offset, cmd.Int("in-memory-buffer"), len(inners))
	if err != nil {
		return err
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
	reader, err := ctl.startRawShardReader(fastReader, inners, rawSink)
	if err != nil {
		return err
	}

	stop := ctl.stopBeforeDrain(reader.stop, reader.err, failure)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sig)

	fmt.Fprintf(os.Stderr, "capturing (%s, sharded raw-dump, %d shards via %s, wall_offset_ns=%d)...\n",
		label, len(inners), reader.label, offset)

	wait := captureWait{sig: sig, reader: reader, failure: failure}
	if count > 0 {
		for !wait.ended() && captured.Load() < count {
			time.Sleep(10 * time.Millisecond)
		}
	} else {
		wait.block()
	}

	stop()
	var total uint64
	for i := range shardCounts {
		total += uint64(shardCounts[i].n)
	}
	ctl.written.Store(total)
	// Close writers eagerly so flushAll() runs before we print the
	// durability summary; the deferred Close becomes a no-op for
	// nil'd slots.
	anomalies, closeErr := closeRawDumpWriters(writers)
	retErr = closeErr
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

// openRawDumpWriters opens one raw-dump writer per shard, in memory when
// inMemMiB is set. On a failure it closes the writers that did open.
func openRawDumpWriters(basePath string, offset uint64, inMemMiB, shards int) ([]output.Sink, error) {
	writers := make([]output.Sink, shards)
	// Parallelise writer init: each in-memory writer mmaps and
	// MAP_POPULATE-prefaults its buffer (page-allocation blocks for
	// the full buffer size), so sequential init across all shards
	// would visibly delay capture start.
	var initWg sync.WaitGroup
	initErrs := make([]error, shards)
	for i := range shards {
		initWg.Add(1)
		go func(i int) {
			defer initWg.Done()
			path := fmt.Sprintf("%s.W%d.cpu%d.raw", basePath, offset, i)
			var w output.Sink
			var err error
			if inMemMiB > 0 {
				w, err = output.NewInMemoryRawDumpWriter(path, offset, inMemMiB*1024*1024)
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
			return nil, fmt.Errorf("opening raw-dump writer %d: %w", i, err)
		}
	}
	return writers, nil
}

// closeRawDumpWriters closes every open raw-dump writer and clears its
// slot. It returns the write-path anomalies the writers counted and the
// close errors, joined.
func closeRawDumpWriters(writers []output.Sink) (anomalies output.WriteAnomalies, retErr error) {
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
	return anomalies, retErr
}

// reportLatencySamples drains capture.LatencySamples (filled by the
// fast-reader's per-shard goroutines). It always prints a percentile
// summary to stderr; a non-empty path also gets every sample, one int64
// ns per line, all shards concatenated.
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
	useDSL := resolveFilterSyntax(cmd)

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
	cfg := outputConfigFor(xdpHook, false)
	cfg.SessionComment = output.SessionComment(captureClock(), nil)
	return runCaptureLoop(cmd, probe, cfg, fmt.Sprintf("xdp-native on %s", ifaceName), sets, nil, nil)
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
	if cmd.String("netns") != "" {
		return fmt.Errorf("--mode xdp does not accept --netns (it attaches to a netdev, not a netns)")
	}
	if cmd.String("sockmap") != "" {
		return fmt.Errorf("--mode xdp does not accept --sockmap (it attaches to a netdev, not a sockmap)")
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
	netnsPath := cmd.String("netns")
	sockmapRef := cmd.String("sockmap")

	selectors := 0
	for _, set := range []bool{ifaceName != "", len(progIDs) > 0, cgroupPath != "", netnsPath != "", sockmapRef != ""} {
		if set {
			selectors++
		}
	}
	if selectors > 1 {
		return nil, fmt.Errorf("specify only one of -i, -p, --cgroup, --netns, or --sockmap")
	}
	if selectors == 0 {
		return nil, fmt.Errorf("specify -i <interface>, -p <prog-id>, --cgroup <path>, --netns <path>, or --sockmap <id|path>")
	}
	if len(progNames) > 0 && ifaceName == "" {
		return nil, fmt.Errorf("--prog-name requires -i <interface> (names resolve against the interface's reachable program tree)")
	}

	if cgroupPath != "" {
		return attach.FindCgroupSKBPrograms(cgroupPath)
	}
	if netnsPath != "" {
		return attach.FindNetnsPrograms(netnsPath)
	}
	if sockmapRef != "" {
		return attach.FindSockmapPrograms(sockmapRef)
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

	for _, id := range progIDs {
		if id <= 0 || id > math.MaxUint32 {
			return nil, fmt.Errorf("invalid prog-id %d: must be between 1 and %d", id, uint64(math.MaxUint32))
		}
	}
	var infos []*attach.ProgInfo
	seen := map[uint32]bool{}
	for _, id := range progIDs {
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
func validateImplicitEntryParams(cmd *cli.Command, targets []attach.Target, stat *statRequest) error {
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
	case stat != nil && (slices.ContainsFunc(stat.columns, func(c statColumn) bool { return c.arg != "" }) ||
		slices.ContainsFunc(stat.tables, func(t statTableRequest) bool { return strings.HasPrefix(t.by, "arg:") })):
		option = "--stat"
	default:
		return nil
	}
	for _, target := range targets {
		if option == "--stat" {
			if !target.HasStatParams() {
				return fmt.Errorf("--stat with arg: requires --func or an entry function with parameters, entry %q (program id=%d) has none", target.FuncName, target.ProgID)
			}
			continue
		}
		if len(target.Params) == 0 {
			return fmt.Errorf("%s requires --func or an entry function with filterable parameters; entry %q (program id=%d) has none", option, target.FuncName, target.ProgID)
		}
	}
	return nil
}
