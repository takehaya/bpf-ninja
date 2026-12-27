# Output formats, shards, merge and size limits

<a id="output-and-capture-completion"></a>`-w` sets where bpf-ninja saves the pcap-ng output.
During the capture, bpf-ninja writes to per-CPU shards and, after the stop, merges them into one file.
`--split-by-tag` writes a separate file for each tag, and with `--finalize-on-del`, when a file appears, you know its tag is complete.
Use a new output directory for each run so you do not mistake an old file for a new one.

## What to check after a stop

1. Request a stop with Ctrl-C or SIGTERM, then wait for the process to exit.
2. Check the exit code, `capture status`, and the loss counters.
3. Check that you can read the final pcap.

`complete` means the targets have been drained and the output is finished.
It does not guarantee that every packet on the wire was captured or that fsync makes the file durable.
When loss counters are reported, do not judge success by the exit code alone.
The details of this contract are in [capture lifecycle](../../capture-lifecycle.md).
The [automated checks](../examples/netns-capture.md) stop the capture and verify the resulting pcap.

## Per-CPU shards and the merged file

The ringbuf is split into per-CPU shards, and user space also writes one file per shard.
Each shard writes its own file, so writers share no lock.
The output of `-w path.pcap` looks like this.

```
path.pcap         ← pcap-ng of all shards merged in time order (use this)
path.pcap.cpu0    ← packets CPU 0 received (kept)
path.pcap.cpu1    ← packets CPU 1 received (kept)
...
path.pcap.cpuN    ← N is the highest CPU number in /sys/devices/system/cpu/possible
```

- When you stop the capture (Ctrl-C or `-c`), bpf-ninja merges all shards in time order and writes `path.pcap`.
- During the merge, bpf-ninja prints `merging N shard(s) into path.pcap ...`, and when the merge finishes, it prints `merged into path.pcap (per-CPU .cpuN kept)`.
- The `.cpuN` files are kept, so you can read them one by one or merge them yourself with `mergecap`.

```bash
# Read all CPUs in time order
tcpdump -r path.pcap

# Read only what CPU 12 received
tcpdump -r path.pcap.cpu12

# Merge them yourself (same content as path.pcap)
mergecap -w merged.pcap path.pcap.cpu*
```

Without `-w`, bpf-ninja combines the output of all CPUs into one pcap-ng stream on stdout.
`sudo bpf-ninja ... | tcpdump -r -` shows the packets from all CPUs.
stdout is for interactive checks. Use `-w` at high rates.

## What the file says about the capture

Every pcap-ng file that bpf-ninja captures has a comment in its section header.
Wireshark shows it in Statistics > Capture File Properties, and `capinfos` prints it.

```
bpf-ninja capture
clock=monotonic wall_offset_ns=1798324662360022550
program id=42 hook=xdp name=xdp_entry func=xdp_entry
```

- `clock` is the clock of the packet timestamps.

  | Value | Meaning |
  |---|---|
  | `monotonic` | `bpf_ktime_get_ns` (`CLOCK_MONOTONIC`) plus `wall_offset_ns`. This is the default |
  | `reader` | The wall clock when user space read the record (`--legacy-timestamp`) |
  | `rx-hwts` | With `--rx-hwts`, the NIC receive time or, for each packet without one, `bpf_ktime_get_ns` with no wall offset. Both clocks can occur in one file |

- `wall_offset_ns` is the difference between the wall clock and `CLOCK_MONOTONIC`, measured once at the start. Subtract it from a timestamp to get the exact kernel time, for example to put the packets in one order with the records of another tool that also uses `CLOCK_MONOTONIC`.
- Each `program` line is one function that bpf-ninja attached to at the start: the program ID, the hook, the entry function of the program, and the observed function. In a [`--record`](../inject-hook-capture.md) capture, `site_id` is the number in the name of its pcap-ng interface.
- Programs that a capture attaches to only later, because a tail call or a freplace leads to them, are not listed. `--mode xdp` observes no program, so it has no `program` line.
- If the list is longer than a pcap-ng option can hold, `programs_omitted` gives the number of programs left out.

The merged file has the same comment, unless the merged files come from different runs. Then it has none, because no single offset is right for all packets.
`convert` writes no comment: the offset of a raw file is in its name, `W<offset>`, and in its header.

## Identify the buffer of a packet (`--record-ident`)

`--record-ident` adds the kernel addresses of the packet's buffer to the comment of every packet.
Use it to match the packets with the records of another tool that writes the same addresses, such as [Retis](https://github.com/retis-org/retis).

| Hook kind | Comment |
|---|---|
| `xdp` | `data_hard_start=0x...`, the start of the packet's buffer |
| `tc`, `cgroup-skb`, `netfilter`, `lwt`, `sk-reuseport`, `socket-filter`, `sk-skb` | `skb=0x... head=0x...`, the address of the `sk_buff` and its `skb->head` |

- These are raw kernel addresses. They help an attacker to get around the kernel's address randomization, so the flag is off by default. Do not publish a file that has them.
- The kernel uses the same buffer again for later packets. Match by address and time together, not by address alone.
- When a driver turns an XDP packet into an `sk_buff` without copying it, `data_hard_start` is equal to `skb->head`. If the driver copies the packet, the two differ.
- It cannot be combined with `--mode xdp`, `--raw-dump`, `--arg-echo` or `--dump-asm`, or with a flow-dissector, sock-ops or sk-msg target.

## raw-dump and `convert`

- `--raw-dump -w session` writes `session.W<offset>.cpu<N>.raw` and does not merge the files automatically.
- After the stop, convert them to pcap-ng with `bpf-ninja convert -r 'session.W*.cpu*.raw' -o session.pcapng`.
- `-r` and `--read` are the same flag and accept an input `.raw` file or a glob pattern. You can repeat the flag to pass several, and bpf-ninja reads each file only once. If a pattern matches no files, bpf-ninja treats it as a literal file path. The flag is required.
- `-o` and `--output` set the path for the output pcap-ng. Without it, the output goes to stdout.
- `convert` writes the input files one after another. If you pass files from several CPUs, the output packets are grouped by CPU and are not in time order overall.
- `convert` accepts only `.raw` files. It cannot take the `.cpuN` pcap-ng shards as input.

See [offline output processing](../examples/offline-output.md) for conversion and data recovery steps.

## Split the pcap by tag (`--split-by-tag`)

bpf-ninja uses the set value (the tag) to sort matching packets into one file per tag.
Add `--split-by-tag` to `-w out.pcap`, and packets with tag=1 go to `out.1.pcap` while those with tag=2 go to `out.2.pcap`.
The tag goes before the file name extension.

The following example gives each GTP-U TEID its own tag.

```bash
PIN=/sys/fs/bpf/tunnels
sudo bpf-ninja set create $PIN --key "teid:u32"
sudo bpf-ninja set add    $PIN teid=0x1000 tag=1
sudo bpf-ninja set add    $PIN teid=0x2000 tag=2

sudo bpf-ninja -i eth0 --mode xdp --set "tunnels=$PIN" \
  --split-by-tag -w out.pcap \
  'eth/ipv4/udp/gtp[teid in @tunnels]'
```

### Files during and after the capture

- During the capture, bpf-ninja creates a live file for each combination of shard and tag, such as `out.cpu0.1.pcap` and `out.cpu1.2.pcap`.
- bpf-ninja flushes the live files every second, so you can read them with `cp`, tcpdump, or Wireshark during the capture.
  However, the periodic flush is not a completion signal. When you need a final result, wait for the merged file produced by a normal exit or by finalization.
- On a normal exit, bpf-ninja merges the files for each tag in time order into `out.1.pcap`, `out.2.pcap`, and so on. The live files are kept.
- If the process is killed, nothing is merged. You can combine the remaining files later with `bpf-ninja merge`.

```bash
bpf-ninja merge --base out.pcap          # combine out.cpuN.<tag>.pcap into out.<tag>.pcap
bpf-ninja merge --base out.pcap --fexit  # for shards captured with --mode exit
```

- `--base` and `-b` are the same flag and set the path you passed to `-w` for the capture. The flag is required.
- Add `--fexit` for shards captured with `--mode exit`. It keeps the per-verdict pcap-ng interfaces in the merged file.
- `merge` merges the shards for each tag in time order. It does not delete the original shards.

### Limits

- `-w` is required. stdout is a single stream and cannot be split into files.
- It cannot be combined with `--raw-dump`, `--null-output`, or a [gated capture](gated-capture.md), which uses two `--mode` flags.
- Packets that match no set entry are not captured and do not go into any file.
- With a filter that uses no set, every packet has tag 0 and goes to `out.0.pcap`.
- With a filter that refers to several sets, bpf-ninja uses the tag of the last matching set in the order of the expression.
- If you make the tag 8 bytes, for example with `--value "tag:u64"`, the lower 32 bits decide the file.
- bpf-ninja opens a live file for each combination of CPU and tag, so many distinct tags use many file descriptors.
  With many tags, raise `ulimit -n`.
  bpf-ninja opens each file when the first packet of its tag arrives. If you reach the limit, it reports an error and suggests raising `ulimit -n` or using fewer tags.

### When a write fails

- If a write, flush or close fails, the process exits with a non-zero exit code. It never writes a merged file from incomplete shards and reports success.
- The original shards are kept for investigation and data recovery.
- If the shards are intact and only creating the merged file failed, you can retry the merge with `bpf-ninja merge --base` after the capture stops. Under `--finalize-on-del`, the capture also retries a failed merge on the next sweep.
- `merge` continues when a shard is missing, but it reports an error if an existing shard is corrupt or truncated.
- A tag whose write, flush or close failed under `--finalize-on-del` gets neither a completion signal nor `state=finalized`, even on a retry.
- Here, completion covers flushing and closing the buffers, and renaming the merged file. It does not include an fsync against power loss.

## Finish the output of a tag with set del (`--finalize-on-del`)

When one long-running process handles several capture jobs, deleting an entry can signal the end of its tag.
With `--finalize-on-del`, after a tag's entries are deleted from every set and the remaining ringbuf is read, bpf-ninja flushes and closes that tag's live files.
It then merges them into `out.<tag>.pcap` without stopping the process.
The merge writes to a temporary file and then renames it, so when `out.<tag>.pcap` appears, you know it is complete.
The caller runs `set del`, waits for the file to appear (with inotify or stat), and collects it.

```bash
sudo bpf-ninja -i eth0 --mode xdp --set "tunnels=$PIN" \
  --split-by-tag --finalize-on-del -w out.pcap \
  'eth/ipv4/udp/gtp[teid in @tunnels]'

# From another shell: delete the entry and wait for the file
sudo bpf-ninja set del $PIN teid=0x1000
timeout 30s sh -c 'until [ -f out.1.pcap ]; do sleep 0.1; done'
# A timeout is a failure; check the capture's stderr and process state
```

### How completion is decided

Completion requires BPF processing and output processing to finish, not a period of silence.

1. bpf-ninja stops the tag whose deletion it detected, using a map private to the capture.
2. It waits for a kernel grace period so that running BPF code can finish.
3. It records the producer position of each ring.
4. It merges after every shard has been read up to that position and the writers have finished writing.

- Even if the output of other tags lags behind, bpf-ninja never declares a tag complete while it still has unprocessed records.
- The time to completion is not fixed. If finalization fails, do not treat that as a normal completion; check stderr and the exit status.

### Notes

- It requires `--split-by-tag` and `--set`. Tag 0 (packets that match no set) is not covered.
- A tag is used up once its stop has begun and cannot be reused in the same capture.
  If you add an entry with the same tag again, bpf-ninja discards its records and prints a warning to stderr once. `out.<tag>.pcap` is not updated.
- bpf-ninja can hold up to 65,536 stopped tags. When that limit is reached or synchronization fails, bpf-ninja reports an error.
- Even for a tag that received no packets, deleting the entry produces an empty (header-only) `out.<tag>.pcap`. You can treat it as the completion signal in the same way.
  However, the capture polls the set maps about once a second. If you delete an entry within about one second of adding it, the entry can disappear before a poll sees it, so the deletion is not detected.
- The live files are kept after the merge.

## Per-entry output limit (`set add ... max-bytes=N`)

For each entry (tag), the set map keeps the output-byte limit.
When you pass `max-bytes=N` to `set add`, writing stops for that tag alone once its output (the total across all shards) reaches N bytes.
Other tags keep capturing.
For a new entry, omitting `max-bytes` or setting it to 0 means no limit. When updating an existing entry with the same tag, omitting `max-bytes` keeps the current limit.

```bash
sudo bpf-ninja set add $PIN teid=0x1000 tag=1 max-bytes=104857600
sudo bpf-ninja set add $PIN teid=0x2000 tag=2 max-bytes=10485760
sudo bpf-ninja set add $PIN teid=0x3000 tag=3      # no limit

sudo bpf-ninja -i eth0 --mode xdp --set "tunnels=$PIN" \
  --split-by-tag --exit-when-capped -w out.pcap \
  'eth/ipv4/udp/gtp[teid in @tunnels]'
```

### How bytes are counted

- The count is the size of the pcap-ng packet blocks. It does not include the fixed header of each file.
- The limit is checked per ringbuf batch, so a shard can overshoot by up to one batch.
- A record carries only the tag, so the limit applies per tag. Entries with the same tag share one limit.
- If entries with the same tag have different limits, the largest applies. If any entry has no limit (0), the tag has no limit.
- The limit works only with `--split-by-tag`. Without that flag, bpf-ninja warns at startup when an entry has a limit.

### Changes and state

- You can change the limit during a capture by overwriting the entry with `set add`; the change takes effect in about one second.
  However, a tag that has reached its limit does not resume even if you raise the limit later.
- When you update an existing entry with `set add` and omit `max-bytes=`, the current limit stays. To remove the limit, pass `max-bytes=0`.
- An update that changes the tag starts a new job: the state and limit come from that `set add`.
- The live files of a tag that reached its limit are closed and their file descriptors released.
  The file for the CPU that detected the limit closes at once; files for other CPUs close the next time they handle a packet of that tag.
- The capture process and `set add` read and write the map value without synchronization, so the later write wins.
  If a race loses a state write, the sweep that runs about every second repairs it.
  In rare cases, a race loses a limit change made by `set add`; if the change does not take effect, run the command again.

### `--exit-when-capped`

- When every limited entry has reached its limit, the process exits with 0.
  Entries without a limit and tag 0 do not count.
- The usual merge runs before exit, so the caller can collect the finished `out.<tag>.pcap`.
- If every limited entry is already capped or finalized at startup, all limited entries are settled. The process exits with 0 immediately, even if entries without a limit remain.
- If no entry has a limit yet, bpf-ninja warns and waits until one is added.
  If the map value is a single integer, which cannot hold a limit, it warns that it will not exit automatically.
- This requires `--split-by-tag` and `--set`.

### Combine with `--finalize-on-del`

- When a tag reaches its limit, the entry's `state` changes to `capped`, and matching stops in the kernel as well.
- bpf-ninja then moves to finalization: it merges `out.<tag>.pcap` and finally sets the state to `state=finalized`.
- An exit through `--exit-when-capped` waits for this finalization. So when the process exits with 0, the merged files and `state=finalized` are in place for every limited tag. A few seconds pass between reaching the limit and the exit.
- The entries themselves are not deleted, so `set list` shows each key's job progress.
- Without `--finalize-on-del`, bpf-ninja does not change the state; it only drops records over the limit in user space.

### State left in the pinned map

- The state lives in the pinned map and persists across processes.
- A capped or finalized entry does not match in the next capture either, so running the same command again captures nothing for that tag.
- To reuse the same key for a new job, assign a different tag with `set add ... tag=<new number>`. The same tag cannot be reactivated.
- If an external tool creates a pinned map with a struct value, it must begin with `tag` and contain only `state` (u8) and `max_bytes` (u64) as additional fields. Otherwise opening it fails with an error. A map whose value is a single integer opens as-is.

## Process-wide limit (`--max-bytes`)

- `--max-bytes N` stops the whole capture once total output reaches N bytes. Bytes are counted the same way as for the per-entry limit.
- It works without `--split-by-tag`.
- When the capture stops at the limit, it merges the shards and exits with 0, as with `-c`.
- Give a value of 0 or more. 0 (the default) means no limit.
- It cannot be combined with `--raw-dump` or `--null-output`.
