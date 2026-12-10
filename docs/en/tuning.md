# Reduce losses and tune throughput

This page explains how to measure where a capture drops packets and how to change the settings to match.
Before you change a setting, measure the current values under the same load and with the same output.
Change one setting at a time.

## Measure first

The `capture status` line printed at the end shows where records were lost.
The meaning of each field is in [Capture completion and loss counters](../capture-lifecycle.md).

| Field that grew | Where records were lost | What to try first |
|---|---|---|
| `ringbuf_reserve_fail` | The ring was full and the kernel could not place the record | `--ringbuf-size`, `--snaplen`, the reader settings |
| Fields that start with `hold_` | Lost while held in a gated capture | [How images are held and lost](cli/gated-capture.md#how-images-are-held-and-lost) |
| `persistence_unconfirmed` | Saving of the records that were read could not be confirmed | Output errors on stderr, the output storage, `--raw-dump` |
| `affinity_failures` | A reader could not be pinned to a CPU | `--rx-cores` and the set of permitted CPUs |

The totals do not count packets dropped by the filter and do not include drops in the NIC.
Record the NIC statistics and the number of packets the target program processed as well.
Entry and exit observers do not change the target program, but they use CPU for every packet.
Also measure the throughput of the target without bpf-ninja attached.

## Find the cause with diagnostic flags

The following flags show which stage takes the time, without changing the form of the output.

### Remove the output cost with `--null-output`

`--null-output` only counts the records read from the ring and writes no pcap-ng.
The records it reads go into `null_discard` in `capture status`.
Comparing it with a run that writes with `-w` shows the cost of the writer and the storage.
The filter and the reader still do their work.
It cannot be combined with `--split-by-tag` or `--max-bytes`.

### Profile the CPU of bpf-ninja with `--cpuprofile`

`--cpuprofile FILE` writes the Go CPU profile of bpf-ninja, from the start to the end of the capture, to FILE.
With `go tool pprof` you can see whether the CPU goes to the reader, the formatting, or the writer.
It does not include the CPU used by the probe in the kernel or by the target program.

### Measure the read delay with `--latency-sample-period`

`--latency-sample-period N` samples one record in every N per shard and records the delay from the time the probe stamped on the record to the time the reader read it.
It measures only when `--raw-dump` and `--fast-reader` are given together.
With any other combination, no samples are reported.

At the end, it prints one line to stderr: `latency-sample n=... (ns): p50=... p90=... p99=... p99.9=... p99.99=... max=...`.
With `--latency-sample-output FILE`, it also writes every sample to FILE, one integer in ns per line.
When there are no samples, it prints `latency-sample: no samples collected`.

## What each setting changes and costs

### Change the saved length and the ring size

- `--snaplen N` sets the saved length per packet to N bytes. When set to 0, it uses the length from the DSL `capture` clause, or 1500 bytes if there is none. A shorter length means less packet copying and lower ring occupancy. Keep it long enough for the headers and payload that later analysis needs.
- `--ringbuf-size N` sets the capacity of the whole ring in MiB, as a power of 2 from 1 to 2048. The default is 64. In modes that split the ring into shards, it is divided evenly across the possible CPUs. Each shard gets at least 64 KiB, and its share is rounded down to a power of 2. A larger ring absorbs short bursts but does not help when the reader cannot keep up on average. It uses kernel memory equal to its capacity.

### Make the reader faster

- `--fast-reader` uses a reader that reads in batches with mmap and atomics, instead of the per-record API of cilium/ebpf. It works with both pcap-ng and `--raw-dump`.
- `--no-wakeup` puts `BPF_RB_NO_WAKEUP` on every submit, so the kernel never wakes the reader. By default, a submit wakes the reader only when it takes the unread backlog across a multiple of a quarter of the ring, and otherwise the reader waits at most 50 ms. With `--no-wakeup`, each shard wakes every 1 ms to read, even when nothing arrives, so in a capture with few matches the reader uses more CPU. It needs `--fast-reader`.
- `--busy-poll` makes the reader keep reading instead of waiting in `epoll_wait`. It uses one core per shard. It needs `--fast-reader`; pair it with `--no-wakeup` so the kernel does not wake a reader that is already spinning.
- `--no-cpu-affinity` disables the default pinning of the reader for shard N to CPU N. That pinning lets the CPU read the cache lines the BPF producer has just written. It also turns off the placement that `--rx-cores` sets. Use it to compare the effect of pinning.

### Give the readers dedicated cores

`--rx-cores N` assigns the readers of all shards in order across permitted CPUs with an ID of N or greater. When CPUs `N..2N-1` are permitted, shards `0..N-1` land on `N..2N-1`. All shards are still read.
It needs `--fast-reader`.
Set the NIC's RX affinity separately.

[ADR 0002](adr/0002-split-core-capture-optimal-width.md) reports a measurement from a capture on the same host as an XDP datapath that spreads packets over all cores with cpumap.
The datapath was limited to cores `0..N-1` and RSS to N queues, and the readers were placed on `N..2N-1` with `--rx-cores N --busy-poll --no-wakeup`.
On a host with 64 logical CPUs, N=16 captured the most, about 19% more than without the separation.
In a shared setup without dedicated cores for the readers, `--busy-poll` alone made the readers use every core, and the captured rate fell from 1.30 Mpps to 0.70 Mpps.
Limiting the datapath also reduces its own forwarding capacity, so choose the smallest N with which the datapath can handle the total traffic.

### Lighten the output path

- `--raw-dump` writes ring records unchanged to per-CPU `.raw` files and leaves formatting into pcap-ng to a later `bpf-ninja convert`. The steps are in [Convert saved output](examples/offline-output.md). When the reader or the target program is the bottleneck, the effect is small.
- `--in-memory-buffer N` allocates N MiB of memory per `--raw-dump` shard at startup, accumulates records there, and writes them out at the end. This avoids `write(2)` calls and page faults during the capture. When the buffer fills, it flushes once to disk, resets the buffer and continues capturing, so only that flush is slower. The memory used is N MiB times the number of shards. It needs `--raw-dump`.

### Change how the probe reads

- `--observer-prefetch` makes the entry and exit filters always read the first 512 bytes of the packet rather than only the length the expression needs. Filter evaluation uses more CPU. In exchange, the first 512 bytes of the packet are loaded into the CPU cache.
- `--legacy-timestamp` sets the timestamp of each pcap-ng packet to the userspace time at which the reader read the record, instead of the time the probe stamped with `bpf_ktime_get_ns()`. The time is off by the read delay. It does not affect `--raw-dump` files.

### Restore the Go runtime setting

At startup, bpf-ninja adds `asyncpreemptoff=1` to the environment variable `GODEBUG` and re-executes itself.
When the reader goroutines spin without pause, handling the SIGURG signals Go uses to switch goroutines costs CPU.
If `GODEBUG` already contains `asyncpreemptoff=1`, bpf-ninja does not re-execute.
With `--no-async-preempt-off`, it skips the re-execution and keeps Go's default behavior.
Use it to compare with the default re-execution that sets `asyncpreemptoff=1`.

### Use benchmark-only settings

`--bench-drop` works only with `--mode xdp` and returns `XDP_DROP` for every packet, whether it matches or not.
In other modes, bpf-ninja ignores the flag.
With the default `XDP_PASS`, the kernel creates an skb for each packet, so removing that work lets you measure the upper limit of the capture alone.
Packets are dropped, so use it only in an isolated benchmark environment.

## Related documents

- [Capture data path](capture-datapath.md) explains how the ring, the reader, and the writer are implemented.
- [ADR 0001](adr/0001-fast-reader-zero-copy-flush.md) records the measurement behind a proposal to remove copies from the fast reader's flush, and why it was not adopted.
- [All CLI commands and flags](cli/generated/commands.md) lists the default value of every flag.
