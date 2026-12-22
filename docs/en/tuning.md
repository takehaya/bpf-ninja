# Reduce losses and tune throughput

<div class="guide-body">

A short burst and sustained overload call for different settings.
If the reader catches up after a burst, a larger ring can absorb the peak, as shown in Figure [-@fig:tuning-load].
If input keeps outpacing the reader, extra space only delays the moment the ring fills.

![Ring backlog under light load, a burst and sustained overload. The dashed line marks capacity in each schematic plot.](../figures/svg/tuning-load-en.svg){#fig:tuning-load width=140mm}

The final `capture status` line reports totals, so it cannot tell you which curve describes the run.
Measure a baseline with the same traffic pattern and output destination, then change one setting at a time.

## Measure first

Check which counters increased in the final `capture status` line.
The meaning of each field is in [Capture completion and loss counters](../capture-lifecycle.md).

| Field that grew | What it indicates | What to try first |
|---|---|---|
| `ringbuf_reserve_fail` | The ring was full and the kernel could not place the record | `--ringbuf-size`, `--snaplen`, the reader settings |
| Fields that start with `hold_` | Trouble holding records or tracking nesting depth during gated capture | [How images are held and lost](cli/gated-capture.md#how-images-are-held-and-lost) |
| `persistence_unconfirmed` | Saving of the records that were read could not be confirmed | Output errors on stderr, the output storage, `--raw-dump` |
| `affinity_failures` | A reader could not be pinned to a CPU | `--rx-cores` and the set of permitted CPUs |

The totals do not count packets dropped by the filter and do not include drops in the NIC.
Record the NIC statistics and the number of packets the target program processed as well.
Entry and exit observers do not change the target program, but they use CPU for every packet.
Also measure the throughput of the target without bpf-ninja attached.

## Find the cause with diagnostic flags

If `ringbuf_reserve_fail` rises, compare against a run with output disabled under the same load.
If fewer reservations fail with `--null-output`, check the writer and storage.
Otherwise, check reader placement and the capture length per packet.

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

- `--snaplen N` sets the saved length per packet to N bytes (`0..65535`; gated captures may hit a lower per-CPU hold map limit). When set to 0, it uses the length from the DSL `capture` clause, or 1500 bytes if there is none. A shorter length means less packet copying and lower ring occupancy. Keep it long enough for the headers and payload that later analysis needs.
- `--ringbuf-size N` sets the total ring capacity in MiB as a power of 2 from 1 to 2048, defaulting to 64. In sharded modes, the capacity is split evenly across possible CPUs, with each shard rounded down to a power of 2 of at least 64 KiB. A larger ring absorbs short bursts, but it cannot fix a reader that falls behind on average. The ring allocates kernel memory equal to its capacity.

### Make the reader faster

- `--fast-reader` uses a reader that reads in batches with mmap and atomics, instead of the per-record API of cilium/ebpf. It works with both pcap-ng and `--raw-dump`.
- `--no-wakeup` puts `BPF_RB_NO_WAKEUP` on every submit, so the kernel never wakes the reader. By default, a submit wakes the reader only when unread data crosses a quarter-ring multiple; otherwise the reader waits up to 50 ms before polling. With `--no-wakeup`, each shard polls every 1 ms even when idle, so low-match captures use more reader CPU. It requires `--fast-reader`.
- `--busy-poll` makes the reader keep reading instead of waiting in `epoll_wait`. It uses one core per shard. It needs `--fast-reader`; pair it with `--no-wakeup` so the kernel does not wake a reader that is already spinning.
- `--no-cpu-affinity` disables the default pinning of the reader for shard N to CPU N. That pinning lets the CPU read the cache lines the BPF producer has just written. It also turns off the placement that `--rx-cores` sets. Use it to compare the effect of pinning.

### Run XDP and readers on separate CPUs

<a id="give-the-readers-dedicated-cores"></a>If XDP and the readers compete for CPU time, move the readers to other CPUs.
In Figure [-@fig:tuning-split-core], XDP runs on CPUs 0 and 1 of a host with four logical CPUs.
The left side shows the default placement. The right side shows `--fast-reader --rx-cores 2`.

![XDP and readers sharing CPUs (left) and readers 0 and 1 moving to CPUs 2 and 3 (right)](../figures/svg/tuning-split-core.svg){#fig:tuning-split-core width=140mm}

The small indigo blocks represent unread records in the ring.
Reader 0 drains the ring for CPU 0 in both layouts.
On the right, readers 0 and 2 share CPU 2, and readers 1 and 3 share CPU 3. All four shards are still read.

In `--rx-cores N`, N is the lowest CPU ID eligible for readers.
This flag requires `--fast-reader`. It assigns readers in turn to permitted CPUs with IDs of N or greater, wrapping back to the first eligible CPU.
Configure NIC RX affinity and XDP placement separately.
If XDP distributes packets through a `cpumap`, exclude the reader CPUs from its destinations.

[ADR 0002](adr/0002-split-core-capture-optimal-width.md) describes a test on a host with 64 logical CPUs. It restricted XDP to CPUs `0..N-1` and RSS to N queues.
With `--rx-cores N --busy-poll --no-wakeup`, the readers for shards `0..N-1` ran on CPUs `N..2N-1`.
In this test, N=16 captured the most, about 19% more than without the separation.

In a shared setup without dedicated cores for the readers, `--busy-poll` alone made the readers use every core, and the captured rate fell from 1.30 Mpps to 0.70 Mpps.
Reducing the number of CPUs available to XDP also reduces forwarding capacity. When choosing N, check that XDP can still handle the full traffic load.

### Lighten the output path

- `--raw-dump` writes ring records unchanged to per-CPU `.raw` files and leaves formatting into pcap-ng to a later `bpf-ninja convert`. The steps are in [Convert and merge saved output](examples/offline-output.md). When the reader or the target program is the bottleneck, the effect is small.
- `--in-memory-buffer N` allocates N MiB per `--raw-dump` shard at startup, buffering records until exit to avoid `write(2)` calls and page faults during capture. When a buffer fills, it flushes once to disk, resets, and continues capturing, so only that flush is slower. Total memory is N MiB times the shard count. It requires `--raw-dump`.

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

</div>
