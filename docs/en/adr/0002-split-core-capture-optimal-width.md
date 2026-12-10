# 0002 Optimal core width for split-core capture

- Status: Adopted
- Date: 2026-07-07

## Background

When capture runs on the same host as a data path that spreads packets over every core with a cpumap (the target XDP program), capture throughput levels off because the readers and the data path compete for CPU.
In a profile (`--null-output`, live path only), `EpollWait` took 74.8%.
This does not mean epoll is expensive: it is the cost a reader must pay to give its core up to the data path that shares it, and it cannot be cut on shared cores.
Removing epoll with `--busy-poll` (a pure spin) made the readers occupy every core and starve the data path, and throughput dropped from 1.30 to 0.70 Mpps.
Whether this run and the unsplit row of the table (about 1.35 Mpps) came from the same session was not recorded.

The only way to end the contention is to give the readers dedicated cores.
That requires narrowing the data path's cpumap width to free cores.
RSS, IRQ affinity and taskset cannot free them.
A cpumap starts a kthread for each redirect target CPU, so as long as the cpumap covers all 64 cores, every core carries a kthread.
The means to narrow this width is a setting of the target data path (`PGWU_XDP_DISPATCH_CPUS` in this case); neither bpf-ninja alone nor OS settings can replace it.

## Measurements

The target data path was confined to the N cores `0..N-1`, RSS was narrowed to N queues, and the readers were pinned to `N..2N-1` with `--rx-cores N --busy-poll --no-wakeup`.
Captured pps was measured while varying N. Each measurement ran with 128B packets under high load, with its own burst and an effective 11〜12-second window, on 64 logical CPUs and an Intel E810.

| N | Readers | Idle cores | Captured |
|---|---|---|---|
| 8 | 8 | 48 | 1.46 Mpps |
| **16** | 16 | 32 | **1.60 Mpps** |
| 24 | 24 | 16 | 1.48 Mpps |
| 32 | 32 | 0 | 1.36 Mpps |
| No split (64 shared) | 64 (shared) | 0 | about 1.35 Mpps |

The curve is a peak at N=16.

## Decision and reasons

The default practice is to set N to about 1/4 of the target host's cores (16 on this 64-core machine), and to put the same number of readers on dedicated cores.

Throughput falls at the two ends for different reasons.
With a small N (=8) there are only 8 readers, which cannot drain the shards, so the readers become the limit.
The target data path drops nothing (no NIC drops) even on 8 cores in this case, so the number of readers is the bottleneck.
With a large N (=32) the readers spread over 32 cores, but no core is left idle, and the busy-poll spin takes away the room that softirqs and the scheduler need, so the contention comes back.
N=16 is the balance point: enough readers to drain the shards, and 32 idle cores that leave the system some slack.

Against about 1.35 Mpps without a split, N=16 gives 1.60 Mpps, an improvement of about 19%.

## Limits (trade-off with data path capacity)

Confining the data path reduces its own forwarding capacity.
This measurement holds at an offered load of 3〜4 Mpps, on the premise that the target data path handles it on 16 cores without drops.
If the total traffic exceeds what N cores of the host can handle, a tighter confinement makes the target data path drop packets.
The larger the total traffic, the larger N has to be, which leaves fewer dedicated reader cores and less idle slack, and the capture limit moves towards the roughly 1.35 Mpps of no split.
The optimal N is therefore not a fixed value: set it to the smallest number of cores on which the target data path handles the total traffic, and give the rest to the readers and to idle slack.

## References

- The contention and `EpollWait` profile, and isolating the bottleneck: [../capture-datapath.md](../capture-datapath.md)
- The fix for the attach hang under high load (a premise of this measurement): [../attach-under-load-rcu-finding.md](../attach-under-load-rcu-finding.md)
