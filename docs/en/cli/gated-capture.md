# Capture packets that match at entry and exit

When you give both `--mode entry` and `--mode exit`, bpf-ninja attaches to the entry and the exit of the same program at once.
Only packets that match both conditions are written.
This is called a gated capture.
Use it when you want to check the image at entry together with the verdict at exit, for example a packet that the program dropped after decapsulating it.
For how to choose the capture point and the target, see [Choose the capture point and the target](capture.md).

## Try the smallest example

```bash
# Capture packets dropped after decap, both before and after decap
sudo bpf-ninja -i eth0 \
  --mode entry "eth/ipv4/udp[dport==6081]" \
  --mode exit  "eth/ipv4/tcp where action == XDP_DROP" \
  -w both.pcapng

# Same conditions, but only the image before decap
sudo bpf-ninja -i eth0 --mode entry "eth/ipv4/udp[dport==6081]" \
  --mode exit "eth where action == XDP_DROP" --emit entry
```

## Write the expressions

Write the entry and exit expressions for the packet as it is at each point.

- After each `--mode`, give one quoted expression.
  If you give no expression at all, both are unconditional.
  If the number of expressions does not match the number of `--mode` flags, it is an error.
- With a single `--mode`, the positional arguments joined with spaces form the expression.
- The entry expression is evaluated on the packet as the program received it.
- The exit expression is evaluated on the packet after the program finished with it, and on the verdict (`where action == ...`).
  Write it for the layout after any decapsulation or rewriting.
  In the example above the program removes the outer Ethernet, IPv4 and UDP headers together with the tunnel header after them, so at exit the inner Ethernet header comes first.

## Choose the records to emit

`--emit` selects which images of a packet that matched both conditions are written.

| Value | Records written |
|---|---|
| `both` (default) | The entry and exit images as one pair. They carry the same id and the same verdict, because the entry record is written only after the verdict at exit is known |
| `entry` | Only the entry image |
| `exit` | Only the exit image. The entry stage only leaves a mark, so this is the lightest |

- `--emit` can be used only with two `--mode` flags.
- `-c` counts the records written. With `--emit both` one packet produces two records, so `-c 10` means 5 pairs.

## Check the combinations that cannot be used

With the following combinations and environments, a gated capture cannot be used, or a warning is printed.

- It can target only one function. It cannot be combined with several `--func` flags or with several programs.
- It cannot be combined with `--mode xdp`, `--split-by-tag`, `--arg-echo`, `--record` or `--dump-asm`.
- The same `--mode` cannot be given twice.
- On a PREEMPT_RT kernel, bpf-ninja prints a warning at startup. Records of a pair can be lost.
- An empty entry expression holds every packet, so bpf-ninja prints a warning. With `--emit exit` there is no warning.
- For a program that uses tail calls (such as the inline decapsulation of Cilium or Katran), kernels 7.0 up to and including 7.2.5 reject the second attach.
  After the failed attach the trampoline can be corrupted and the machine can panic, so bpf-ninja does not try the attach; it prints an explanation and stops. The problem is CVE-2026-92485 and is fixed in 7.2.6 and 7.3-rc1.
  bpf-ninja also stops when it cannot read the kernel version.
  On an affected kernel, use one `--mode` at a time or use a fixed kernel.

## How images are held and lost

The image at entry is held in the kernel until the verdict at exit is known.
Runs that could not be held are counted and show up in the capture status.

- The packet image at entry is held in a per-CPU scratch area (the hold) until the verdict at exit.
  It is written to the ring only when both conditions are met at exit.
  Except with `--emit exit`, this copy happens for every packet that matches the entry condition.
- If the target program re-enters the same function, for example through `bpf_clone_redirect`, each nesting depth uses its own area.
  The outer and inner runs are each written as their own pair.
- Each CPU has 10 levels of scratch area, which covers the transmit nesting limit the kernel allows.
  Re-entry through `bpf_clone_redirect` goes through a transmit, and the kernel allows at most 9 nested runs below the outer one, so 10 levels hold them all.
  A deeper run is not held and is counted in `hold_depth_overflow`.
- If another attach rewrites the trampoline and a probe is skipped, the run is counted in `hold_overwrite` or `hold_unpaired`.
  If the depth count goes wrong, the next run counts again from the start and is counted in `hold_depth_resync`.
- When any of these happens, the final `capture status` is `incomplete`. Records are never paired wrongly.
- When the ring is full, an entry record can be written while no room can be reserved for its exit record.
  Treat an entry record without a matching exit record as lost, and do not use it as evidence of a verdict.
- Inside the kernel, the hook's packet identity confirms that the held image belongs to the same run.
  XDP uses `xdp_buff->data_hard_start`, tc and cgroup-skb use the address of the `sk_buff`, and netfilter uses `bpf_nf_ctx->skb`.
  This value never leaves the kernel.

For what the counters mean, see [Capture completion and loss counters](../../capture-lifecycle.md).

## Check the output format

To match entry records with exit records, use an output that keeps `epb_packetid`.

- The pcap-ng interfaces are the per-verdict interfaces of exit mode (`xdp:DROP`, `xdp:PASS` and so on), plus `<hook>:entry` for the entry records, such as `xdp:entry` or `tc:entry`.
- In the stream to standard output and in the per-CPU shards (`path.pcap.cpuN` for `-w path.pcap`), each record carries an `epb_packetid` option.
  Its value is `cpu << 48 | seq`, where `cpu` is the CPU number and `seq` counts the packets that matched the entry condition on that CPU. The entry and exit records of the same run carry the same value.
  It contains no kernel address.
- The record metadata of raw-dump (`--raw-dump`) is 32 bytes, with the packet id at offset 20 and the original packet length at offset 28.
  For the raw-dump format and its conversion, see [Convert saved output](../examples/offline-output.md).
  Every field of the metadata is listed in [Read the RawSample layout](../capture-datapath.md#read-the-rawsample-layout).
- The `path.pcap` merged at stop, a pcap-ng produced by `merge`, and a pcap-ng produced from raw-dump by `convert` have no `epb_packetid`.
  When you need to match entry and exit, use the stream to standard output, the per-CPU shards or raw-dump.

The implementation details are in [Capture data path](../capture-datapath.md).
