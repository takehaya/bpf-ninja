# Output and capture completion

`-w` sets where pcap-ng is saved.
During the capture, bpf-ninja writes to per-CPU shards, and after the stop it merges them into one file.
`--split-by-tag` writes a separate file per tag, and with `--finalize-on-del` the appearance of a file tells you that a tag is complete.
Use a new output directory for each run, so that you do not mistake an old file for a new one.

## What to check after a stop

1. Request the stop with Ctrl-C or SIGTERM, and wait for the process to exit.
2. Check the exit code, `capture status` and the loss counters.
3. Check that the final pcap can be read.

`complete` means that the targets have been drained and the output is finished.
It does not guarantee that every packet on the wire was captured, or that the file is durable through fsync.
When loss counters are reported, do not judge success from the exit code alone.
The details of this contract are in [capture lifecycle](../../capture-lifecycle.md).
You can try the steps from the stop to checking the pcap in the [capture recipe](../examples/capture-recipes.md).

## Per-CPU shards and the merged file

The ringbuf is split into per-CPU shards, and user space also writes one file per shard.
The output of `-w path.pcap` looks like this.

```
path.pcap         ← 全 shard を時刻順に合算した pcap-ng (そのまま使う)
path.pcap.cpu0    ← CPU 0 が受けた packet (残る)
path.pcap.cpu1    ← CPU 1 が受けた packet (残る)
...
path.pcap.cpuN    ← N は /sys/devices/system/cpu/possible の最大 CPU 番号
```

`path.pcap` is the pcap-ng of all shards merged in time order, ready to use. Each `path.pcap.cpuN` holds the packets that CPU N received and is kept after the merge; N goes up to the highest CPU number in `/sys/devices/system/cpu/possible`.

- When you stop (Ctrl-C or `-c`), bpf-ninja merges all shards in time order and writes `path.pcap`.
- During the merge it prints `merging N shard(s) into path.pcap ...`, and when it is done, `merged into path.pcap (per-CPU .cpuN kept)`.
- The `.cpuN` files are kept, so you can read them one by one or merge them yourself with `mergecap`.

```bash
# 全 CPU 分を時刻順に読む
tcpdump -r path.pcap

# CPU 12 が受けた分だけ読む
tcpdump -r path.pcap.cpu12

# 自分で合算する (path.pcap と同じ内容)
mergecap -w merged.pcap path.pcap.cpu*
```

The commands read all CPUs in time order, read only what CPU 12 received, and merge the shards yourself (with the same content as `path.pcap`).

Without `-w`, the output of all CPUs is combined into one pcap-ng stream on stdout.
`sudo bpf-ninja ... | tcpdump -r -` shows the packets of all CPUs.
stdout is meant for interactive checks. Use `-w` at high rates.

## raw-dump and `convert`

- `--raw-dump -w session` writes `session.W<offset>.cpu<N>.raw`. It does not merge the files automatically.
- After the stop, convert them to pcap-ng with `bpf-ninja convert -r 'session.W*.cpu*.raw' -o session.pcapng`.
- `-r` and `--read` are the same flag and take an input `.raw` file or a glob pattern. You can repeat the flag to give several, and the same file is read only once. A pattern that matches no file is opened as a file name. The flag is required.
- `-o` and `--output` give the path of the output pcap-ng. Without it, the output goes to stdout.
- `convert` writes the input files one after another. If you pass the files of several CPUs, the output packets are grouped by CPU and are not in time order overall.
- `convert` accepts only `.raw` files. The `.cpuN` pcap-ng shards cannot be its input.

The steps for conversion and data recovery are in [offline output processing](../examples/offline-output.md).

## Split the pcap by tag (`--split-by-tag`)

bpf-ninja uses the set value (the tag) to sort matching packets into a file per tag.
Add `--split-by-tag` to `-w out.pcap`, and packets with tag=1 go to `out.1.pcap` and those with tag=2 to `out.2.pcap`.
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
- Live files are flushed every second, so you can read them with `cp`, tcpdump or Wireshark during the capture.
  The periodic flush is not a completion signal, though. When you need a final result, wait for the merged file from a normal exit or from finalization.
- On a normal exit, bpf-ninja merges the files of each tag in time order into `out.1.pcap`, `out.2.pcap` and so on. The live files are kept.
- If the process is killed, nothing is merged. You can combine the remaining files later with `bpf-ninja merge`.

```bash
sudo bpf-ninja merge --base out.pcap          # out.cpuN.<tag>.pcap を out.<tag>.pcap にまとめる
sudo bpf-ninja merge --base out.pcap --fexit  # --mode exit で取った場合
```

The first command combines `out.cpuN.<tag>.pcap` into `out.<tag>.pcap`; the second is for shards captured with `--mode exit`.

- `--base` and `-b` are the same flag and take the path you gave to `-w` for the capture. The flag is required.
- Add `--fexit` for shards captured with `--mode exit`. It keeps the per-verdict pcap-ng interfaces in the merged file.
- `merge` merges the shards of each tag in time order. It does not delete the original shards.

### Limits

- `-w` is required. stdout is a single stream and cannot be split into files.
- It cannot be combined with `--raw-dump`, `--null-output` or a gated capture (two `--mode` flags).
- Packets that match no set entry are not captured and go into no file.
- With a filter that uses no set, every packet has tag 0 and goes to `out.0.pcap`.
- With a filter that refers to several sets, the tag of the last matching set in the order of the expression is used.
- If you make the tag 8 bytes, for example with `--value "tag:u64"`, the lower 32 bits decide the file.
- A live file is opened for each combination of CPU and tag, so many distinct tags use many file descriptors.
  With many tags, raise `ulimit -n`.
  A file is opened when the first packet of its tag arrives, so reaching the limit causes an error at that moment, with a message that tells you to raise `ulimit -n` or use fewer tags.

### When a write fails

- If a write, a flush or a close fails, the process exits with a non-zero exit code. It never writes a merged file from incomplete shards and reports success.
- The original shards are kept for investigation and data recovery.
- If the shards are intact and only creating the merged file failed, you can retry the merge.
- `merge` continues when a shard is missing, but reports an error if an existing shard is corrupt or truncated.
- A tag whose merge failed under `--finalize-on-del` does not get a completion signal or `state=finalized`, even on a retry.
- Completion here covers flushing and closing the buffers and renaming the merged file. It does not include an fsync against power loss.

## Finish the output of a tag with set del (`--finalize-on-del`)

When one long-running process handles several capture jobs, deleting an entry can signal the end of its tag.
With `--finalize-on-del`, once the entries of a tag have been deleted from every set and the rest of the ringbuf has been read, bpf-ninja flushes and closes the live files of that tag.
It then merges them into `out.<tag>.pcap` without stopping the process.
The merge writes to a temporary file and then renames it, so when `out.<tag>.pcap` appears you know it is complete.
The caller runs `set del`, waits for the file to appear (with inotify or stat), and collects the file.

```bash
sudo bpf-ninja -i eth0 --mode xdp --set "tunnels=$PIN" \
  --split-by-tag --finalize-on-del -w out.pcap \
  'eth/ipv4/udp/gtp[teid in @tunnels]'

# 別のシェルから: entry を消してファイルを待つ
sudo bpf-ninja set del $PIN teid=0x1000
timeout 30s sh -c 'until [ -f out.1.pcap ]; do sleep 0.1; done'
# timeout したら失敗。capture の stderr とプロセスの状態を確認する
```

The second part runs in another shell: it deletes the entry and waits for the file. A timeout is a failure; check the stderr of the capture and the state of the process.

### How completion is decided

Completion is based on the completion of BPF processing and output processing, not on a period of silence.

1. bpf-ninja stops the tag whose deletion it detected, through a map private to the capture.
2. It waits for a kernel grace period, so that running BPF code finishes.
3. It records the producer position of each ring.
4. It merges after every shard has been read up to that position and the writers have finished writing.

- Even when the output of other tags lags behind, a tag is never declared complete while it still has unprocessed records.
- The time to completion is not fixed. If it fails, do not treat it as a normal completion; check stderr and the exit status.

### Notes

- It needs `--split-by-tag` and `--set`. Tag 0 (packets that match no set) is not covered.
- A tag whose stop has begun is used up and cannot be reused in the same capture.
  If you add an entry with the same tag again, its records are discarded and a warning is printed to stderr once. `out.<tag>.pcap` is not updated.
- Up to 65,536 stopped tags can be held. When the limit is reached or the synchronization fails, bpf-ninja reports an error.
- Even for a tag that received no packets, deleting the entry produces an empty (header-only) `out.<tag>.pcap`. You can treat it as the completion signal in the same way.
  However, if you delete an entry within about one second of adding it, it disappears before the capture sees it and is not detected.
- The live files are kept after the merge.

## Per-entry output limit (`set add ... max-bytes=N`)

The limit on output bytes is kept per entry (tag) in the set map.
When you give `max-bytes=N` to `set add`, writing stops for that tag alone once its output (the total over all shards) reaches N bytes.
Other tags keep capturing.
Omitting `max-bytes` or setting it to 0 means no limit.

```bash
sudo bpf-ninja set add $PIN teid=0x1000 tag=1 max-bytes=104857600
sudo bpf-ninja set add $PIN teid=0x2000 tag=2 max-bytes=10485760
sudo bpf-ninja set add $PIN teid=0x3000 tag=3      # 上限なし

sudo bpf-ninja -i eth0 --mode xdp --set "tunnels=$PIN" \
  --split-by-tag --exit-when-capped -w out.pcap \
  'eth/ipv4/udp/gtp[teid in @tunnels]'
```

The entry with tag 3 has no limit.

### How bytes are counted

- The count is the size of the pcap-ng packet blocks. The fixed header of each file is not included.
- The limit is checked per ringbuf batch, so each shard can go over by up to one batch.
- A record carries only the tag, so the limit works per tag. Several entries with the same tag share one limit.
- If entries with the same tag have different limits, the largest is used. If any entry has no limit (0), the tag has no limit.
- The limit works only with `--split-by-tag`. Without it, bpf-ninja prints a warning at startup if an entry has a limit.

### Changes and state

- You can change the limit during a capture by overwriting the entry with `set add`; the change takes effect in about one second.
  A tag that has reached its limit does not resume, though, even if you raise the limit later.
- When you update an existing entry with `set add` and omit `max-bytes=`, the current limit is kept. To remove the limit, give `max-bytes=0`.
- An update that changes the tag is treated as a new job, and the state and the limit start from what that `set add` gives.
- The live files of a tag that reached its limit are closed and their file descriptors released.
  The file of the CPU that detected the limit is closed at once; the files of other CPUs are closed the next time they handle a packet of that tag.
- The capture process and `set add` read and write the map value without synchronization (the later write wins).
  If a race loses a state write, the sweep that runs about every second repairs it.
  In rare cases a race loses a limit change made by `set add`. If it does not take effect, run it again.

### `--exit-when-capped`

- When every entry that has a limit has reached it, the process exits with 0.
  Entries without a limit and tag 0 are not counted.
- The usual merge runs before the exit, so the caller can collect the finished `out.<tag>.pcap`.
- If every entry with a limit is already capped or finalized at startup, there is nothing to capture and the process exits with 0 at once.
- If no entry has a limit yet, bpf-ninja prints a warning and waits until one is added.
  If the map value is a single integer, which cannot hold a limit, it warns that it will not exit automatically.
- It needs `--split-by-tag` and `--set`.

### Combine with `--finalize-on-del`

- When a tag reaches its limit, the `state` of its entry is changed to `capped`, and matching stops in the kernel too.
- bpf-ninja then goes on to finalization: it merges `out.<tag>.pcap` and finally changes the state to `state=finalized`.
- An exit through `--exit-when-capped` waits for this finalization. When the process exits with 0, the merged files and `state=finalized` of every tag with a limit are therefore in place. It takes a few seconds from reaching the limit to the exit.
- The entries themselves are not deleted, so `set list` shows the progress of the job for each key.
- Without `--finalize-on-del`, bpf-ninja does not change the state; it only discards records over the limit in user space.

### State left in the pinned map

- The state is stored in the pinned map and persists across processes.
- A capped or finalized entry does not match in the next capture either, so running the same command again captures no packets for that tag.
- To reuse the same key for a new job, give it a different tag with `set add ... tag=<new number>`. There is no way to reactivate the same tag.
- If the value of a pinned map created by an external tool is a struct, it must start with `tag` and may only also hold `state` (u8) and `max_bytes` (u64); otherwise opening it is an error. A map whose value is a single integer opens as it is.

## Process-wide limit (`--max-bytes`)

- `--max-bytes N` stops the whole capture once the total output reaches N bytes. Bytes are counted as for the per-entry limit.
- It works without `--split-by-tag`.
- When the capture stops at the limit, it merges the shards and exits with 0, as with `-c`.
- Give a value of 0 or more. 0 (the default) means no limit.
- It cannot be combined with `--raw-dump` or `--null-output`.

[Back to the DSL usage guide](../dsl-usage.md)
