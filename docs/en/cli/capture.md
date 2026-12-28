# Choose the capture point and the target

This page covers where bpf-ninja captures packets (the capture point) and which program it observes (the target).
For the required environment, see [Requirements for capturing packets](../getting-started.md#requirements-for-capturing-packets).

- Find a command in [Common capture recipes](../examples/capture-recipes.md).
- Run the [automated checks in isolated namespaces](../examples/netns-capture.md) to verify captures and output.
- Follow the [manual walkthrough](../handtest.md) to build a test XDP program and observe entry and exit.

In the examples, `eth0`, the program IDs and the function names are placeholders.
Look up the real values with `--list-progs` and `--list-funcs`.

## Try the smallest example

```sh
sudo bpf-ninja -i eth0 -c 10 -w first.pcap 'eth/ipv4/tcp[dport==443]'
```

This command captures 10 packets bound for TCP port 443 at the entry of the XDP program attached to interface `eth0` and writes them to `first.pcap`.
Without `-w`, bpf-ninja writes pcap-ng to standard output.

## Choose the capture point

The top of Figure [-@fig:capture-points] shows one path an incoming packet can take.
In that path, start the filter at Ethernet for XDP and tc, or at IP for netfilter and cgroup-skb.
The next section lists all 11 supported hook kinds.

In the lower half, program A passes control to B with a tail call.
On its own, bpf-ninja observes program entry (`entry`), program exit (`exit`) or a `__noinline` subfunction (`--func`).
A tail call skips B's fentry probe.
Use [inject-run](../inject-run.md) at load time to observe the start of B, map operations or calls to helpers and kfuncs.

![Incoming packet path and observation points. Circles mark probes on existing functions and squares mark hooks added by inject-run.](../../figures/svg/capture-points-en.svg){#fig:capture-points width=155mm}

| Flag | Where it attaches | When to use it |
|---|---|---|
| `--mode entry` (default) | Entry of an existing program (fentry) | See the packet as the program receives it |
| `--mode exit` | Exit of an existing program (fexit) | See the return value (`where action == ...`) or the packet after the program rewrote it |
| `--mode entry EXPR --mode exit EXPR` | Both entry and exit | Capture only the packets that match both conditions. See [Capture packets that match at entry and exit](gated-capture.md) |
| `--mode xdp` | bpf-ninja itself becomes the XDP program of the interface | Capture on an interface that has no XDP program |

entry and exit need an already running target program that has BTF.
They attach through a BPF trampoline and leave the target program unchanged.
entry sees only the packet.
exit also sees the verdict, such as `XDP_PASS`, `TC_ACT_OK` or `SK_PASS`; [The action atom](../dsl-usage.md#the-action-atom) lists the names for each hook.

`--mode xdp` needs no BTF.
bpf-ninja detects the hook kind from the target program's type across all 11 supported hook kinds (15 `ebpf.ProgramType`s): `xdp`, `tc`, `cgroup-skb`, `netfilter`, `lwt`, `flow-dissector`, `sk-reuseport`, `socket-filter`, `sock-ops`, `sk-skb`, and `sk-msg`.
`--mode tc-entry` and `--mode tc-exit` are deprecated aliases.
They print a warning and behave as `entry` and `exit`.

## Specify the target

| Flag | Meaning |
|---|---|
| `-i IFACE`, `--interface IFACE` | The XDP program attached to the interface |
| `-p ID`, `--prog-id ID` | A program ID (any supported hook kind). You can give it more than once |
| `--cgroup PATH` | The `cgroup-skb` or `sock-ops` programs attached to a cgroup v2 path (`BPF_PROG_QUERY` over ingress + egress + sock-ops). If both kinds are attached to the same cgroup, select one with `-p ID` |
| `--netns PATH` | The `flow-dissector` program(s) attached to a network namespace path (e.g. `/proc/self/ns/net` or `/var/run/netns/foo`) |
| `--sockmap ID\|PATH` | The `sk-skb` or `sk-msg` program(s) attached to a `SOCKMAP` or `SOCKHASH` (numeric map ID or pinned bpffs path). If both kinds are attached to the same map, select one with `-p ID` |
| `-i IFACE --prog-name NAME` | Select a program reachable from the interface by name. You can give it more than once |
| `--func NAME` | Target a `__noinline` subfunction instead of the entry function. You can give it more than once |

Give exactly one of `-i`, `-p`, `--cgroup`, `--netns`, and `--sockmap`.
Flags that take several values, such as `-p`, `--prog-name` and `--func`, do not accept comma-separated values. Repeat the flag for each value, as in `-p 1610 -p 1611`.

### Supported hook kinds and link types

| Hook kind | `ebpf.ProgramType`(s) | Selector(s) | Link type | DSL root |
|---|---|---|---|---|
| `xdp` | `XDP` | `-i`, `-p` | `LINKTYPE_ETHERNET` (1) | `eth/...` |
| `tc` | `SchedCLS`, `SchedACT` | `-p` | `LINKTYPE_ETHERNET` (1) | `eth/...` |
| `cgroup-skb` | `CGroupSKB` | `--cgroup`, `-p` | `LINKTYPE_RAW` (101) | `ipv4/...` / `ipv6/...` |
| `netfilter` | `Netfilter` | `-p` | `LINKTYPE_RAW` (101) | `ipv4/...` / `ipv6/...` |
| `lwt` | `LWTIn`, `LWTOut`, `LWTXmit`, `LWTSeg6Local` | `-p` | `LINKTYPE_RAW` (101) | `ipv4/...` / `ipv6/...` |
| `flow-dissector` | `FlowDissector` | `--netns`, `-p` | `LINKTYPE_RAW` (101) | `ipv4/...` / `ipv6/...` |
| `sk-reuseport` | `SkReuseport` | `-p` | `LINKTYPE_RAW` (101) | `ipv4/...` / `ipv6/...` |
| `socket-filter` | `SocketFilter` | `-p` | `LINKTYPE_ETHERNET` (1) | `eth/...` |
| `sock-ops` | `SockOps` | `--cgroup`, `-p` | `LINKTYPE_RAW` (101) | `ipv4/...` / `ipv6/...` |
| `sk-skb` | `SkSKB` | `--sockmap`, `-p` | `LINKTYPE_USER0` (147) | `where ...` (payload only) |
| `sk-msg` | `SkMsg` | `--sockmap`, `-p` | `LINKTYPE_USER0` (147) | `where ...` (payload only) |

For runnable minimal examples of all 11 hook kinds, see [hook capture examples](../../../examples/hooks/README.md).

Each hook kind has its own caveats.

- Specify a tc, netfilter, lwt, sk-reuseport, or socket-filter target with `-p ID` (check IDs with `bpftool prog show`).
- In tc, the kernel moves the outer VLAN tag into skb metadata before it runs the program. For how to write filters on the tag, and for `--tc-vlan-reinsert`, see [VLAN tags in tc](../dsl-usage.md#vlan-tags-in-tc).
- At L3-start targets (`cgroup-skb`, `netfilter`, `lwt`, `flow-dissector`, `sk-reuseport`, `sock-ops`), the packet starts at the network header (L3) and has no Ethernet header. Start the filter expression with `ipv4/...` or `ipv6/...`. An expression that starts with `eth/...` prints a warning and reads the wrong offsets. The pcap-ng link type is `LINKTYPE_RAW` (101), and Wireshark and tcpdump tell IPv4 from IPv6 by the leading version field.
- A netfilter target needs Linux 6.4 or later. For netfilter exit verdicts, filter with `where action == NF_DROP` or `where action == NF_ACCEPT`.
- Entry programs for `socket-filter`, `sock-ops`, and `sk-skb` stream parsers return byte lengths or callback-specific non-zero integers. `bpf-ninja` collapses non-zero returns to `1` (`SKF_PASS`, `SOCK_OPS_NONZERO`, `SK_PASS`) in `where action == ...` filters and pcap-ng verdict interfaces (`CollapseNonZeroAction`). Exit captures therefore emit at most two verdict interfaces. When `--func` targets a subfunction, raw return values are preserved without collapsing.
- `sk-skb` and `sk-msg` operate on L7 stream payload bytes with no L2/L3 header. Pcap-ng uses `LINKTYPE_USER0` (`DLT_USER0`, 147), DSL filters omit packet-layer chains (e.g. `where action == SK_PASS`), and `--cbpf` is rejected.

```bash
# cgroup-skb / sock-ops: the packet starts at the IP header
sudo bpf-ninja --cgroup /sys/fs/cgroup/my-service "ipv4/tcp[dport==443]" | tcpdump -n -r -
sudo bpf-ninja --cgroup /sys/fs/cgroup/my-service --mode exit "ipv4/tcp where action == SK_DROP"

# flow-dissector via --netns
sudo bpf-ninja --netns /var/run/netns/ns1 --mode exit "ipv4/icmp where action == BPF_OK"

# sk-skb / sk-msg via --sockmap (numeric map ID or pinned bpffs path)
sudo bpf-ninja --sockmap /sys/fs/bpf/my_sockmap --mode exit "where action == SK_PASS" -w payload.pcapng
```

### Target a freplace program

You can also give an attached freplace program (`BPF_PROG_TYPE_EXT`) with `-p <EXT_ID>`.
`-p <dispatcher_ID> --list-progs` shows the freplace children.
bpf-ninja picks how to read the packet, and which action names to use, from the type of the replaced program.
It probes the EXT itself and looks up BTF there.
bpf-ninja rejects an EXT that is not attached.

```bash
sudo bpf-ninja -p <EXT_ID> --mode entry 'eth/ipv4' --mode exit 'eth/ipv4' --emit both -w ext.pcap
sudo bpf-ninja -p <EXT_ID> --list-params
```

- When the entry of the EXT has integer arguments after ctx, such as `orig_ret`, you can use `--arg-filter`, `--list-params` and `--arg-echo` without `--func`.
- bpf-ninja rejects a probe on a replaced stub, and the error names the EXT ID to use instead.
- In a program that has freplace links, probes on its other global subfunctions are also rejected by default. `--allow-dispatcher-slot` lifts this, but such a probe can make a later freplace fail with `EBUSY`.
- The list of links is a snapshot taken when bpf-ninja reads it. If attachments change meanwhile, the kernel can return an attach error; in that case, read the list again.

## Start and stop

These flags set the output, the packet count at which to stop, and the amount of detail printed.

| Flag | Meaning |
|---|---|
| `-w PATH`, `--write PATH` | Write pcap-ng to PATH. Without it, bpf-ninja writes one pcap-ng stream to standard output. Shards and the merged file are explained in [Output formats, shards, merge and size limits](output.md) |
| `-c N`, `--count N` | Stop after capturing N packets. 0 means no limit and is the default |
| `--record-ident` | Add the kernel addresses of the packet's buffer to each packet's comment, to match it with the records of another tool. See [Identify the buffer of a packet](output.md#identify-the-buffer-of-a-packet---record-ident) |
| `-v`, `--verbose` | Print more detail, such as the attached targets, to stderr |

Send packets after bpf-ninja prints `capturing (...)...`.
When you stop with Ctrl-C or `-c N`, bpf-ninja prints a summary and writes the final pcap.
Packets that do not match the filter do not count, so a test that checks for non-matches has to be stopped by hand.
For what to check after a stop, see [Output formats, shards, merge and size limits](output.md#what-to-check-after-a-stop).

## Attach directly to an interface with `--mode xdp`

Normally bpf-ninja is an observer that attaches fentry/fexit to an existing program, such as an XDP or tc program.
With `--mode xdp`, bpf-ninja itself attaches to the interface as an XDP program.

```bash
# Capture only TCP/443 and pass everything else (XDP_PASS)
sudo bpf-ninja --mode xdp -i eth0 "eth/ipv4/tcp[dport==443]"

# Capture all UDP
sudo bpf-ninja --mode xdp -i eth0 "eth/ipv4/udp"

# Use tcpdump syntax with --cbpf (needs a build with enable_libpcap)
sudo bpf-ninja --cbpf --mode xdp -i eth0 "tcp port 443"
```

- Matching packets are written to the per-CPU ringbuf.
- The return value is `XDP_PASS` by default.
  With `--bench-drop`, bpf-ninja returns `XDP_DROP` for every packet, matching or not. Use it only in an isolated benchmark environment.
- bpf-ninja does not start on an interface that already has an XDP program.
  It stops with the error `error: interface eth0 already has XDP program (id=42, mode=driver); use --mode entry to observe it via fentry, or detach the existing program first`.
- `-i` is required.
  `-p`, `--prog-name`, `--cgroup`, `--netns`, `--sockmap`, `--func`, `--arg-filter`, `--site`, `--hooks-json` and `--list-*` cannot be combined with it.
- `--rx-hwts` (the NIC hardware timestamp) works only with `--mode xdp`.
  Where the kfunc is not available, bpf-ninja prints a warning and falls back to the software time.
  When it uses the kfunc, bpf-ninja loads its XDP program bound to the target interface.
- [`--record`](../inject-hook-capture.md) cannot be used.
- In the metadata of each record that `--raw-dump` writes, the `mode` field is 2, while entry is 0 and exit is 1. The fields are listed in [Read the RawSample layout](../capture-datapath.md#read-the-rawsample-layout).

`--mode xdp` can load both DSL and `--cbpf` filters.
The filter runs directly on the packet, so reads at variable offsets are bounds-checked against the end of the packet.

IPv4 and IPv6 can each carry either IP version, as in `eth/ipv4/ipv6/tcp` and `eth/ipv6/ipv4/tcp`.
The outer protocol or next-header field selects the inner version (4 for IPv4, 41 for IPv6).
Repeats such as `ipv4{1,2}` and `ipv6{1,2}` use the same checks.
You can also use the optional words of gre, alternation, quantifiers, the capture clause, and the where clause.
IPv6 extension header values are kept on the stack, so `--mode xdp` passes the received frame through unchanged.

## Attach to several programs and functions

You can give both `-p` and `--func` more than once.
Each `--func` attaches to every given program that has the function in its BTF and in its loaded `func_info`.
Without `--func`, bpf-ninja attaches to the entry function of each program.

| Situation | Behavior |
|---|---|
| The function name is missing from the BTF of some programs | Those programs are skipped without a warning |
| The function name is in the BTF of no program | Error |
| With several function names or several programs, a target has a BTF FUNC but is missing from `func_info`, or is an external declaration | It is skipped with a warning that gives the reason, and the count is printed to stderr |
| With one program and one function name, the function cannot be used | Fails with a detailed explanation |
| Every target was skipped | Fails and prints a link to the troubleshooting page |

To narrow down the problem, see [Investigate subprog errors](../troubleshooting.md#investigate-fentryfexit-subprog-errors).

- All attach points write to one shared ringbuf, so the output goes to one pcap in time order.
- `--arg-filter` is resolved against the BTF of each function. It works even when the same parameter name sits at different positions in different functions.
  If any function lacks the parameter or its position cannot be verified, the capture fails before attaching to any target.
- Targets of different hook kinds (such as XDP and tc) cannot be mixed. Start one bpf-ninja per hook kind.

For example, in the UPF of a mobile core, the uplink (UL) and downlink (DL) capture points sit in different programs.
Packets reach them through a multi-stage dispatcher: cpu_dispatch → CPUMAP → per-direction handler.
A `__noinline` subfunction is copied into each program that calls it, so the DL function exists in both the IPv4 handler (id 1610) and the IPv6 handler (id 1611).
Even so, one function name attaches to both, and a single run covers UL as well.

```bash
# List the program IDs from the dispatcher down to the last program
sudo bpf-ninja -i ens2f0 --list-progs

# Attach to UL and DL (v4 and v6) in one run. upf_capture_point_dl matches
# 1610 and 1611; upf_capture_point_ul matches only 1614
sudo bpf-ninja -p 1610 -p 1611 -p 1614 \
  --func upf_capture_point_ul --func upf_capture_point_dl \
  --arg-filter "imsi=999990000000001" -w all.pcap
```

### Find the reachable programs with `--list-progs`

`--list-progs` lists the programs reachable from a starting program.
The start is the XDP program of `-i`, the ID of `-p`, the `cgroup-skb`/`sock-ops` programs of `--cgroup`, the `flow-dissector` program of `--netns`, or the `sk-skb`/`sk-msg` programs of `--sockmap`.
It follows three kinds of edges.

- freplace: an attached EXT program that replaces a function.
- tail call: the target of an entry in the `PROG_ARRAY` that `bpf_tail_call` uses.
- redirect: an XDP program attached to an entry of a `CPUMAP`, `DEVMAP` or `DEVMAP_HASH`, which is where `bpf_redirect_map()` sends the packet.

It repeats this for each program it reaches, so it lists even a multi-stage setup down to the last program ID.
Add `--list-maps` to also show each function's calls and map use.
For details, see [List the map calls](../inject-run.md).

### Select by name with `--prog-name`

```bash
sudo bpf-ninja -i ens2f0 --prog-name upf_dl_v4 --prog-name upf_dl_v6 \
  --func upf_capture_point_dl --arg-filter "imsi=999990000000001" -w dl.pcap
```

- `--prog-name` resolves names in the reachable tree of `-i`. `-i` is required.
- It cannot be used with `--mode xdp`. Specify tc programs with `-p`.
- The kernel truncates program names to 15 characters, so a longer name is resolved by prefix.
- If several programs match the same name, bpf-ninja reports the name as ambiguous; use `-p <id>` instead.

### Print the lists as JSON with `--json`

With `--json`, bpf-ninja writes the results of `--list-progs`, `--list-funcs` and `--list-params` to stdout as JSON.
When you pass `--list-progs` and `--list-funcs` together, each program in the reachable tree also lists its BTF functions.
With `--stat`, `--json` prints the counts as [JSON Lines](stat.md#print-json-lines).
In an entry or exit capture, `--json` without one of these flags is an error.

```bash
# The reachable tree as JSON
sudo bpf-ninja -i ens2f0 --list-progs --json | jq '.[].reachable[].name'

# The reachable tree and the BTF functions of each program as JSON
sudo bpf-ninja -i ens2f0 --list-progs --list-funcs --json | jq '.[].reachable[] | {name, funcs}'
```

## Prepare a subfunction to attach to

`--func` attaches fentry or fexit to a `__noinline` subfunction of the target program instead of its entry function.
The subfunction must take the program context, such as `struct xdp_md *ctx`, as its first argument.
Both global and static `__noinline` subfunctions work.

```c
/* Global: always kept in BTF */
__attribute__((noinline))
int classify_packet(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    if (data + 1 > data_end) return 1;
    return 2;
}

/* Static: also works, but the body must be non-trivial */
static __attribute__((noinline))
int parse_headers(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    if (data + 1 > data_end) return -1;
    return 2;
}
```

- Give the subfunction a non-trivial body, for example one that reads `ctx->data`.
  `clang -O2` folds a trivial body such as `return 2;` into a constant and removes the bpf2bpf call.
- In a static function, an unused parameter can shift the positions of later arguments.
  See [Check that arguments stay in registers](../arg-member-filter.md#check-that-arguments-stay-in-registers).
- For how bpf-ninja reads the context in a static subfunction, see [Target a static function](#target-a-static-function).

## Read the return value at exit with `--func`

`--mode exit --func NAME` locates the return value from the BTF prototype of each target function.
Even when you give several functions with different numbers of arguments, the DSL `action` and the pcap metadata use the actual return value of each function.

- Supported prototypes have a context pointer first, 1 to 5 arguments that are scalars or pointers (each 8 bytes or smaller), and a 32-bit integer or enum return value.
- A void, pointer or 64-bit return value, or an aggregate argument, is an error rather than a truncated value.
- The pcap-ng interface name is the raw 32-bit value, as in `return:0x00000002`.
  A helper function can return the same number as a hook verdict, but that number is not necessarily the caller's final XDP or tc verdict.
- The DSL compares constants such as `action == XDP_PASS` as numbers, so the comparison checks whether that function's return value equals the constant.
- At an exit without `--func`, the interface name is the verdict name of the hook, as in `xdp:DROP`.

## Target a static function

When you select a static function with `--func`, the kernel may reject direct reads of the context.
For static functions in any of the 11 supported hook kinds, if the kernel rejects the direct-read probe as a scalar context, bpf-ninja uses a read helper that tolerates failures.
A static function that accepts direct reads is read directly.

### Check argument positions

When `--arg-filter`, `--arg-echo` or `--record` reads arguments, bpf-ninja checks the function's BTF prototype.
A static function must declare two to five parameters, and an instruction must read the last argument register. No path to that instruction may write the register before first reading it.
In a global function too, a vector, or a struct or integer of more than 8 bytes, passed by value is an error.

If the check fails when the capture starts, bpf-ninja attaches to no target. See [Check that arguments stay in registers](../arg-member-filter.md#check-that-arguments-stay-in-registers) for the remedies.
Hooks tagged by `inject-run` skip this check.

### Check that the callers pass the context

The read helper accepts any pointer as the context.
So before it takes this path, bpf-ninja examines the translated instructions of the target and checks that every call passes the program context as the first argument.
It checks that each function in the chain of direct calls has a BTF context argument and passes the same context on to the first argument of the target function.
At each call site, the context must stay in a register or in an 8-byte stack slot.

The check rejects these cases:

- A caller that does not pass the context, or a function that has no context argument.
- The target function is used as a function pointer, or there is an indirect jump.
- A callee may overwrite the saved context.
- The saved context overlaps or lies above a stack buffer passed to a helper or kfunc. Before it is reloaded, there is a call or a write through a non-stack pointer.
- The context is saved before a call to a helper or kfunc that receives both a stack pointer and a value that may be a function pointer. Such a call is passed a callback that may write to the frame.
- Stack arguments are stored through r11, the register that Linux 7.2 and later use for the sixth and later arguments.
- The kernel's output leaves the destination of a BPF call ambiguous, for example when its offset exceeds 16 bits.
- On a host other than x86-64, the translated instructions hide the helper IDs. You can avoid this by granting CAP_SYSLOG and keeping `kernel.kptr_restrict` below 2.

When the check rejects a target, capture at a caller or at a global function.
In a capture with several targets, a rejected target is skipped with a warning and the other targets stay attached. If none can be attached, the capture fails.
The check does not account for an extension that later replaces a function the entry calls. Installing such an extension needs the same privilege as replacing the program itself.

Hooks that `inject-run` tagged with `bpf-ninja:hook` skip this check.
Their first argument is the saved program context, and its integrity depends on the [stack floor](../inject-reference.md#stack-floor) chosen at injection.
The tag is the loader's claim that the function is generated; bpf-ninja does not verify a tag that another loader added.

### How this path reads the packet

For static `sk_buff`-based hooks (`tc`, `cgroup-skb`, `lwt`, `socket-filter`, `sk-skb`), bpf-ninja reads `data`, `len`, and `data_len` with `bpf_probe_read_kernel` at BTF offsets.
For static wrapper hooks (`netfilter`, `sk-reuseport`, `sock-ops`, `flow-dissector`, `sk-msg`), it reads the wrapper context fields with `bpf_probe_read_kernel` at BTF offsets first.
For `sk_buff` hooks, the captured range is limited to the `len - data_len` bytes of the linear head and excludes fragments.
If a read fails, or if L3 reconstruction fails on `sk-reuseport` or `sock-ops`, the packet is not captured.

In `tc` and `socket-filter`, a filter with `--tc-vlan-reinsert` on this path is rejected with `--tc-vlan-reinsert is not supported at static tc function "NAME"`.
For the other hooks, that flag has no effect.

Exit and gated captures on these paths also need `bpf_get_func_ret`, available in upstream Linux 5.17 and later, to get the action.
The kernel may have discarded the BTF prototype, so bpf-ninja does not guess the position of the return value from the number of arguments.

- [Capture packets that match at entry and exit](gated-capture.md)
- [Capture packets at a generated hook](../inject-hook-capture.md)
- [Filter on arguments and members](../arg-member-filter.md)
- [Output formats, shards, merge and size limits](output.md)
- [All CLI commands and flags](generated/commands.md)
