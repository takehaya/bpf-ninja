# 0002 Optimal core width for split-core capture

- Status: Adopted
- Date: 2026-07-07

## Background

The target XDP program spreads packets over every core with a cpumap.
When capture runs on the same host, the readers and the data path compete for CPU, so capture throughput levels off.
In a `--null-output` profile of the live path only, `EpollWait` accounted for 74.8%.
This is the price a reader pays to yield its core to the data path sharing it, and it cannot be cut on shared cores.

Removing epoll with `--busy-poll`, a pure spin, made the readers occupy every core and starve the data path, dropping throughput from 1.30 to 0.70 Mpps.
Whether this run and the unsplit row of the table, about 1.35 Mpps, came from the same session was not recorded.

The only way to end the contention is to give the readers dedicated cores.
That means narrowing the data path's cpumap width to free up cores.
RSS, IRQ affinity, and taskset cannot free them.
A cpumap starts a kthread for each redirect target CPU, so while the cpumap covers all 64 cores, every core carries a kthread.
Narrowing this width requires a setting on the target data path (`PGWU_XDP_DISPATCH_CPUS` in this case); neither bpf-ninja alone nor OS settings can replace it.

## Measurements

The target data path was confined to the N cores `0..N-1`, RSS was narrowed to N queues, and the readers were pinned to `N..2N-1` with `--rx-cores N --busy-poll --no-wakeup`.
Captured pps was measured while varying N. Each measurement ran with 128B packets under high load, with its own burst and an effective 11 to 12-second window, on 64 logical CPUs and an Intel E810.

| N | Readers | Idle cores | Captured |
|---|---|---|---|
| 8 | 8 | 48 | 1.46 Mpps |
| 16 | 16 | 32 | 1.60 Mpps |
| 24 | 24 | 16 | 1.48 Mpps |
| 32 | 32 | 0 | 1.36 Mpps |
| No split (64 shared) | 64 (shared) | 0 | about 1.35 Mpps |

The curve peaks at N=16.

## Decision and reasons

The default practice is to set N to about 1/4 of the target host's cores and put the same number of readers on dedicated cores.
On this 64-core machine, N is 16.

Throughput falls at both ends for different reasons.
With a small N of 8, there are only 8 readers, which cannot drain the shards, so the readers become the limit.
In this case the target data path drops nothing, with no NIC drops, even on 8 cores, so the number of readers is the bottleneck.

With a large N of 32, the readers spread over 32 cores and no core is left idle.
The busy-poll spin then takes away the room softirqs and the scheduler need, so the contention returns.
N=16 is the balance point: enough readers to drain the shards, and 32 idle cores that leave the system some slack.

Compared with about 1.35 Mpps without a split, N=16 gives 1.60 Mpps, an improvement of about 19%.

## Limits (trade-off with data path capacity)

Confining the data path reduces its own forwarding capacity.
This measurement holds at an offered load of 3 to 4 Mpps, assuming the target data path handles it on 16 cores without drops.
If the total traffic exceeds what N host cores can handle, tighter confinement makes the target data path drop packets.

Larger total traffic requires a larger N, leaving fewer dedicated reader cores and less idle slack, so the capture limit moves toward the roughly 1.35 Mpps of no split.
The optimal N is therefore not fixed. Set it to the smallest number of cores on which the target data path handles the total traffic, and give the rest to the readers and idle slack.

## References

- Isolating the bottleneck: [Performance tuning](../tuning.md) and [ADR 0001](0001-fast-reader-zero-copy-flush.md); the ring and reader architecture: [Capture data path](../capture-datapath.md)
- The fix for the attach hang under high load (a premise of this measurement): [Why attach hangs under heavy traffic, and the fix](../attach-under-load-rcu-finding.md)
