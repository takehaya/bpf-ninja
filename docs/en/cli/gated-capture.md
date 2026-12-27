# Capture packets that match at entry and exit

When you pass both `--mode entry` and `--mode exit`, bpf-ninja attaches to the entry and the exit of the same program at once.
Only packets that match both conditions are written.
This is called a gated capture.
Use it to check the packet before processing together with the verdict at exit, for example for a packet the program dropped after decapsulating it.
To choose the capture point and the target, see [Choose the capture point and the target](capture.md).

## Try the smallest example

```bash
# If XDP drops the inner TCP packet, record it before and after decapsulation
sudo bpf-ninja -i eth0 \
  --mode entry "eth/ipv4/udp[dport==6081]" \
  --mode exit  "eth/ipv4/tcp where action == XDP_DROP" \
  -w both.pcapng

# Skip the TCP check at exit and record only the entry copy for drops
sudo bpf-ninja -i eth0 --mode entry "eth/ipv4/udp[dport==6081]" \
  --mode exit "eth where action == XDP_DROP" --emit entry
```

## Write the expressions

Write the entry and exit expressions for the packet as it appears at each point.

- After each `--mode`, give one quoted expression.
  If you give no expression, both are unconditional.
  If the number of expressions does not match the number of `--mode` flags, it is an error.
- With a single `--mode`, the positional arguments joined by spaces form the expression.
- The entry expression is evaluated on the packet as the program received it.
- The exit expression is evaluated on the packet after the program has finished with it, and on the verdict (`where action == ...`).
  Write it for the layout after any decapsulation or rewriting.
  In the first example, the XDP program removes the outer Ethernet, IPv4, UDP and tunnel headers.
  The inner Ethernet header comes first at exit.

## Choose the records to emit

`--emit` selects which packet snapshots are written for a packet that matched both conditions.

| Value | Records written |
|---|---|
| `both` (default) | Once the verdict is known, bpf-ninja writes the entry record followed by the exit record. Both carry the same ID and verdict |
| `entry` | Only the packet at entry |
| `exit` | Only the packet at exit. The entry probe records only that the entry filter matched without copying packet bytes, so this is the lightest |

- `--emit` works only with two `--mode` flags.
- `-c` counts the records written. With `--emit both` one packet produces two records, so `-c 10` means 5 pairs.

## Check the combinations that cannot be used

A gated capture is unavailable or prints a warning with the following combinations and environments.

- It can target only one function. It cannot be combined with multiple `--func` flags or with several programs.
- It cannot be combined with `--mode xdp`, `--split-by-tag`, `--arg-echo`, `--record` or `--dump-asm`.
- You cannot give the same `--mode` twice.
- On a PREEMPT_RT kernel, bpf-ninja prints a warning at startup, and records of a pair can be lost.
- An empty entry expression holds every packet, so bpf-ninja prints a warning. With `--emit exit` there is no warning.

For a program that uses tail calls (such as the inline decapsulation in Cilium or Katran), kernels 7.0 up to and including 7.2.5 reject the second attach.
A failed attach can corrupt the trampoline and panic the machine, so bpf-ninja does not attempt it; it prints an explanation and stops.
The problem is CVE-2026-92485; it is fixed in 7.2.6 and 7.3-rc1.
bpf-ninja also stops when it cannot read the kernel version.
On an affected kernel, use one `--mode` at a time or use a fixed kernel.

On the same kernels, even a capture with one `--mode` may not attach to a function of a program that uses tail calls.
It does not attach when another tracing program (fentry or fexit) is already attached to that function.
A second attach to such a function can also corrupt the trampoline and panic the machine.
With one target function, bpf-ninja prints an explanation and stops; with several, it skips that function with a `tail_call_guard_refused` warning.
On an affected kernel, detach the other tool's tracing program from that function or use a fixed kernel.

## How images are held and lost

Figure [-@fig:gated-capture-hold] follows one packet through the first command.
At entry, bpf-ninja holds a copy if the UDP destination port is 6081.
If the exit hook sees the inner TCP packet and the verdict is `XDP_DROP`, bpf-ninja writes both snapshots to the ring buffer.
If the verdict is `XDP_PASS`, it writes neither snapshot.

![The records before and after decapsulation share an ID (42 in this example) and a verdict](../../figures/svg/gated-capture-hold-en.svg){#fig:gated-capture-hold width=155mm}

For each entry match, bpf-ninja copies the packet into a per-CPU hold slot in the kernel's `ninja_gated_hold` eBPF Map.
With `--emit exit`, it saves only the metadata and skips the packet copy.

If the target program re-enters the same function through the transmit path (for example via `bpf_clone_redirect`), each nesting depth uses its own hold slot.
Outer and inner runs are therefore paired independently.
Each CPU has 10 hold levels.
Because the kernel allows at most 9 nested transmit runs below the outer run, 10 levels hold all normal re-entrant runs.

At exit, bpf-ninja checks the invocation number and the hook's packet identifier to verify that the saved entry belongs to the same invocation.
XDP uses `xdp_buff->data_hard_start`, and `sk_buff` hooks (`tc`, `cgroup-skb`, `lwt`, `socket-filter`, `sk-skb`, `netfilter`, `sk-reuseport`) use the `sk_buff` pointer.
`flow-dissector` uses `ctx->data`, while `sock-ops` and `sk-msg` use the context pointer.
By default, the identifier stays in the kernel. On XDP and `sk_buff` hooks, `--record-ident` also writes it to each packet comment.

### Check hold loss counters in the exit summary

When a capture stops, bpf-ninja prints a one-line `capture status=...` summary to stderr.
Entry matches that could not be held or paired at exit are recorded in four `hold_*` counters on that line.

| Counter | When it increments |
|---|---|
| `hold_depth_overflow` | Nesting on one CPU exceeded 10 levels, so the entry packet was not held |
| `hold_overwrite` | A skipped exit probe, such as when another attach rewrote the trampoline, left a slot occupied and a later entry overwrote it |
| `hold_unpaired` | A held entry was not consumed by the exit of the same run (consumed by another exit or still unconsumed when capture stopped) |
| `hold_depth_resync` | A skipped exit probe left the per-CPU nesting depth stale, and a later entry reset the depth count to 0 |

When any of these counters is 1 or more, the final `capture status` becomes `incomplete`.
Records from different runs are never paired wrongly.
For every field in `capture status`, see [Capture completion and loss counters](../../capture-lifecycle.md).

### Unpaired entry records when the ring buffer is full

With `--emit both`, bpf-ninja reserves the entry record and exit record separately in the ring buffer once both filters match at exit.
When the ring buffer is full, the entry record can be written while reservation for the exit record fails (`ringbuf_reserve_fail` increments).
Treat any entry record that has no matching exit record with the same `epb_packetid` as a lost pair, and do not use it as evidence of an exit verdict.

## Check the output format

To match entry records to exit records, use an output that preserves `epb_packetid`.
The pcap-ng interfaces are the per-verdict interfaces of exit mode (`xdp:DROP`, `xdp:PASS` and so on), plus `<hook>:entry` (`xdp:entry`, `tc:entry`, etc.) for entry records.

The `epb_packetid` value is `cpu << 48 | seq`, where `cpu` is the CPU number and `seq` counts packets that matched the entry condition on that CPU.
Entry and exit records of the same run carry the same value, and it contains no kernel address.

| Output | `epb_packetid` preservation |
|---|---|
| Stream to standard output | Each record carries an `epb_packetid` option |
| Per-CPU shards (`path.pcap.cpuN` for `-w path.pcap`) | Each record carries an `epb_packetid` option |
| Raw dump (`--raw-dump`) | 32-byte metadata stores packet id at offset 20 and original packet length at offset 28 |
| Merged `path.pcap` at stop | Each record keeps the `epb_packetid` option of its shard |
| `convert` pcap-ng | `epb_packetid` is not included |

The `bpf-ninja merge` command accepts only `--split-by-tag` shards. Gated captures cannot use that flag.
For raw-dump conversion, see [Convert and merge saved output](../examples/offline-output.md); for every metadata field, see [Read the RawSample layout](../capture-datapath.md#read-the-rawsample-layout).
The implementation details are in [Capture data path](../capture-datapath.md).
