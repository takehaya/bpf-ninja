# Why attach hangs under heavy traffic, and the fix

This page records a past investigation. It preserves the kernel, hardware, and load conditions of the time; it is not a re-measurement on the current version.
[Overall structure and module map](architecture/README.md) · [ADR index](adr/README.md)

On a heavily loaded XDP data path, bpf-ninja sometimes captured not a single packet.
This record describes how the cause was found, the mechanism, the fix, and the measurements after the fix.

The measurement environment was a host with 64 logical CPUs, a custom build of kernel 6.15.0-rc6, and an Intel E810 NIC.
The target was an XDP program that spreads packets over every core with a cpumap, driven at high pps by a traffic generator.

## Symptom

Traffic was raised step by step; at each step bpf-ninja was started and captured pcap for a few seconds.
The results were:

| Offered (total traffic) | Captured |
|---|---|
| 19 kpps | almost 100% |
| 95 kpps | almost 100% |
| 284 kpps | almost 100% |
| 662 kpps | almost 100% |
| 1.14 Mpps | almost 100% |
| 1.42 Mpps | 0 |
| 1.70 Mpps | 0 |

Past a certain rate, capture did not lose part of the traffic; it dropped to exactly zero.
It stayed at zero even when `--arg-filter` narrowed the target to 0.1% of the traffic, and when `--fast-reader` or `--rx-cores` moved the readers to other cores.

This behavior does not fit a capture-throughput limit.
Exceeding the limit would lose the excess and still capture the rest.
A cliff from 100% to 0 points to something breaking discretely, not to a continuous quantity saturating.

## Isolating the cause

There were two clues.

First, `--arg-echo` (the argument diagnostic mode) worked under the same load.
arg-echo does not use capture's per-CPU shard ringbufs; it creates one dedicated ringbuf.
So the fentry attach and the filter evaluation were alive, and the fault had to lie somewhere on the shard ringbuf path.

Second, under heavy load the run sometimes did not even print the `capturing ...` line that should appear right after startup.
The capture loop was never reached.
So this was a setup problem, not a capture problem, somewhere between creating the maps and attaching.

bpf-ninja was then started under heavy load (1.7 Mpps), and the kernel stack at the time of the hang was taken from `/proc/<pid>/task/*/stack`.

```
[<0>] __wait_rcu_gp+0x18f/0x1a0
[<0>] synchronize_rcu_normal.part.0+0x47/0x70
[<0>] synchronize_rcu+0xef/0x110
[<0>] map_update_elem+0x30d/0x350
[<0>] __sys_bpf+0xf5d/0x2710
```

It was waiting in `synchronize_rcu` inside `map_update_elem`.
The hang was in a map update.

## Mechanism

In bpf-ninja's [capture data path](capture-datapath.md), `createShardedRingbuf` creates one ringbuf per CPU and stores them all in one `ARRAY_OF_MAPS` outer map.
The BPF side looks up the outer map with its own CPU number and writes to that CPU's shard.

Storing into the outer map was the problem.
For element updates of ARRAY_OF_MAPS and HASH_OF_MAPS only, the kernel calls `synchronize_rcu()` before the syscall returns, via `maybe_wait_bpf_programs()` in `kernel/bpf/syscall.c`.
This does not protect freeing the inner map; reference counts and RCU callbacks do that separately.
It guarantees user space that once the update returns, no BPF program using the old inner map is still running.
That makes the typical map-in-map use safe: swap in a new inner map, then collect the contents of the old one.

BPF programs run inside an RCU read-side critical section.
The guarantee therefore comes from waiting for one RCU grace period, until every reader running at the swap has left.
In the implementation, that means until every CPU has passed through a quiescent state.
Every update therefore waits one grace period, unconditionally.

### How sequential Puts accumulate the wait

Without load, a grace period ends in under a millisecond, and 64 of them go unnoticed.
However, a grace period does not close until every CPU reaches a quiescent state.
A single CPU that keeps softirqs running under NAPI polling leaves little room for a quiescent state and stretches the whole wait.
In this environment, under XDP load, each wait stretched to about 1.5 seconds. That figure comes from the setup time after the fix, where the 64 waits collapse into about one grace period.

The old implementation inserted the 64 inner maps one after another, so setup waited for 64 grace periods in series.
At 1.5 seconds each, that is about 96 seconds in total; in real use, where SIGINT arrives after a few seconds, the program appears hung forever.

This is also why capture looked like zero.
The SIGINT handler is registered when the capture loop starts (right after the `capturing ...` line), so a SIGINT during setup ends the process with the default action.
No summary line is printed either, so from the outside it looks as if the program started and captured not a single packet.

The cliff in the table above follows from this mechanism.
The position of the cliff (between 1.14 Mpps and 1.42 Mpps in this configuration) is not a capture-capacity limit. It is the load threshold above which grace periods no longer let setup finish within the measurement window.
In fact, moving the target XDP program onto fewer cores, easing the softirq saturation, pushed the cliff beyond 1.42 Mpps.
And when attach completed without load and the same 1.70 Mpps was then applied, 21 million packets were captured in 15 seconds.
The read path had been able to handle this rate all along.

## The fix

Creating the inner maps was already parallel, to cut syscall cost.
Only the Put into the outer map was sequential.
The fix makes the Put parallel too.

```go
// before the fix: sequential Puts, each waiting for synchronize_rcu
for i, inner := range inners {
    if err := outer.Put(uint32(i), inner); err != nil { ... }
}

// after the fix: parallel Puts; the grace periods merge, so the wait is in effect one
for i, inner := range inners {
    go func(i int, inner *ebpf.Map) { putErrs[i] = outer.Put(uint32(i), inner) }(i, inner)
}
```

`synchronize_rcu` calls issued in parallel can share the same grace period, so the 64 waits collapse into roughly one.

## Measurements after the fix

With 1.70 Mpps flowing continuously, the fixed version was cold-started.
This is a different run from the one above that attached before the load.

| | Before the fix | After the fix |
|---|---|---|
| Time to complete setup | over 25 seconds (did not complete) | 1.5 seconds |
| Captured | 0 | 19.5M packets (about 13 seconds, effectively 1.5 Mpps) |

The cliff is gone, and even when started under load, capture begins within seconds.

## Remaining limits

This fix repairs setup only.
Two other limits found during the measurements are recorded here.

The limit of the pcap write path: at 1.42 Mpps offered, `--null-output` read about 1.2 Mpps or more, but writing pcap-ng with `-w` levelled off at around 1.1 Mpps.
The bottleneck is on the write side, not the read side.
The cause has not been broken down: file system, page cache, serialization.
For capture at high rates, `--raw-dump` (writing raw bytes and converting offline) is the practical workaround.

Readers starved when the producer cores saturated: near line rate (78 Mpps in this environment), capture dropped to zero even when attached beforehand.
The frame length and the link speed of that run were not recorded.
By default, shard readers are pinned to the same CPUs as the producers.
When a CPU saturates with softirqs, the user-space reader on it cannot run (see [ADR 0002](adr/0002-split-core-capture-optimal-width.md) for moving readers onto dedicated cores).

This is a different problem from the attach hang, and it remains unfixed.
It does not appear in deployments where the cores carrying the target traffic have headroom. That is the intended use case: targeting a few flows.

## Reproduction and diagnosis

When you suspect the same kind of symptom (zero capture only under heavy load, or a start that never returns), check in this order:

1. See whether the `capturing ...` line appears. If it does not, the program is stuck in setup.
2. While it hangs, inspect the kernel stacks and look for one that contains `synchronize_rcu`:

```sh
sudo cat /proc/<pid>/task/*/stack
```

3. Attach without load, then apply the load, and compare whether capture works. If it does, the mechanism is the one in this record.
