# Capture completion and loss counters

This page explains how to read the `capture status` line printed at the end, and what happens when a capture stops.
For the kinds of output file and when to use each, see [Output and capture completion](en/cli/output.md).

## Read the final status

When the stop and the merge are done, bpf-ninja prints the totals of the whole capture in one line, `capture status=...`.
Here is an example.

```
capture status=complete selected=120 exported=120 ringbuf_reserve_fail=0 lookup_miss=0 copy_fail=0 hold_overwrite=0 hold_unpaired=0 hold_depth_overflow=0 hold_depth_resync=0 consumed=120 written=120 intentional_limit=0 null_discard=0 malformed=0 persistence_unconfirmed=0 drained_at_stop=3 affinity_failures=0 filtered_or_parse_rejected=unmeasured
```

`status` has one of four values.

| Value | Meaning |
| --- | --- |
| `complete` | Every exported record was read and handed to a writer that succeeded. No producer loss was measured, and the final flush, close and merge succeeded |
| `limited` | Records were omitted on purpose because of a count, byte or tag limit |
| `discarded` | Records were sent to the null output |
| `incomplete` | There was unexpected loss, a malformed record, a record whose saving could not be confirmed, a capture or saving error, or a follow gap. It takes precedence over the other values |

- When the producer counters in the kernel cannot be read, bpf-ninja prints `unknown`, not 0, for the nine fields from `selected` to `hold_depth_resync`.
- Loss in the ring is diagnostic information and does not by itself make the exit code non-zero. I/O, metadata and synchronization errors give a non-zero exit code.
- When the reader did not start, bpf-ninja prints only `capture status=incomplete transport=unavailable (reader did not start)`.

## What each field means

| Field | Unit and meaning |
| --- | --- |
| `selected` | Export attempts after the filter, the set lookup and the tag gate. It is the sum of the four producer outcomes below. The four fields that start with `hold_` are not included. They count entry images that were not held or did not pair with the exit of their own run, so no export was attempted for them, and resyncs of the nesting depth |
| `exported` | Records submitted to the ring |
| `ringbuf_reserve_fail` | Records lost because reserve returned NULL |
| `lookup_miss` | Records for which the ring map of the CPU was not found |
| `copy_fail` | Records discarded after reserve because the helper that copies the packet failed |
| `hold_overwrite` | In a gated capture, runs that matched the entry condition but whose hold was overwritten before the exit ran. This happens when a trampoline rewrite skips a probe |
| `hold_unpaired` | In a gated capture, images held at entry that the exit of the same run did not use. Either the exit of another run used them, or no exit used them before the capture ended |
| `hold_depth_overflow` | In a gated capture, runs that matched the entry condition but nested deeper on one CPU than the number of hold levels (10), and so were not held |
| `hold_depth_resync` | In a gated capture, how many times a per-CPU nesting depth left stale by a skipped fexit was counted again from the start. A hold overwritten at that point is counted in `hold_overwrite` |
| `consumed` | Ring records read from all shards, excluding records marked as discarded |
| `written` | Records in successful writer calls. The final status also depends on the results of flush, close and merge |
| `intentional_limit` | Records read but omitted because of a count, byte or tag limit |
| `null_discard` | Records sent to the null output on purpose |
| `malformed` | Records read with invalid metadata or caplen. They are also a capture error |
| `persistence_unconfirmed` | Records read that are accounted for by none of a successful write, a limit, the null output or a malformed record |
| `drained_at_stop` | Records read by the final drain after the producer barrier. They are also counted in `consumed`. Batches already being written are not included |
| `affinity_failures` | How many times pinning a reader to a CPU failed in this capture |
| `filtered_or_parse_rejected` | Always `unmeasured`. Packets dropped by the filter or the parser are not counted |
| `follow_attached` | Follower observers attached during the capture to programs loaded after the start. The four fields that start with `follow_` are printed only by a capture that [follows a generated hook](en/inject-hook-capture.md#follow-a-hook-across-reloads) |
| `follow_held` | Observers attached to a later program while `inject-run` kept the loader stopped. In this case the observer was attached before the program ran |
| `follow_gaps` | `FOLLOW GAP` reports. Each means that the hook of a program loaded after the start ran, or may have run, without this capture's observer |
| `follow_gap_ms` | The time from load to observer attach, summed over the gaps, in milliseconds. For a program that is not observed, the time from load to the report is used |

## What the totals cover

- The totals count observer events, not packets on the network. When you attach to several functions, one packet produces several events.
- They cover only the attached hooks and the per-CPU shards created at startup for the possible CPUs.
- Packets dropped by the filter or the parser are not counted separately. `filtered_or_parse_rejected=unmeasured` states this explicitly.
- The snapshot and capture limits still apply: the 512-byte scratch the tracing filter can read, the iteration limit each protocol sets with [`<SELF>_MAX_DEPTH`](en/dsl-vocab-authoring.md#5-const-declarations-whose-names-carry-meaning), and the DSL capture length or snaplen.
- `complete` does not promise the whole payload on the wire, all network traffic, durability through fsync, or recovery from a killed process.
- A tag ack confirms that the records committed up to the barrier were saved. Producer-side losses stay in the totals of the whole capture.
- `-c` (`--count`, the packet count limit) is an exact maximum across concurrent shards. A byte limit is checked at batch boundaries, so it can be exceeded by the concurrent batches.
- A failed batch may have partly reached a writer, so its bytes are not treated as confirmed records. When the status is `incomplete`, the `written` count alone is no evidence that the records were saved.

## Order of the stop

The stop proceeds in this order.

1. Detach every observer.
2. Wait for running non-sleepable BPF invocations to finish.
3. Record the producer position of each ring.
4. Stop the readers after the records up to that position have reached the sink.
5. Flush and close the writers.
6. The CLI merges the files and then releases the maps.

- `stop` and the probe's `Close` give the same result no matter how many times they are called.
- With a count or byte limit, records in the drained backlog may be omitted on purpose.
- An output error stays an error after the stop finishes. The drain does not clear it.

Completion means that write, flush, close and the rename to the final file succeeded.
It does not include `fsync` durability against power loss.
If a broken shard is left over or the output failed, neither the final file nor the ack succeeds.
Completion does not change the fact that packet selection, parse limits and intended output limits define the scope of the capture.

## What happens when a tag's output is finished

When [`--finalize-on-del`](en/cli/output.md#finish-the-output-of-a-tag-with-set-del---finalize-on-del) finishes the output of a tag, bpf-ninja does the following in addition to the stop order.

- Before waiting for BPF invocations, it inserts a tombstone that only this capture uses. Even if the same entry is added to the set again concurrently, the tag does not restart.
- After the kernel barrier, every shard acknowledges that it has processed up to the recorded producer position. A shard acknowledges only after the writer registration and the batch write have returned.
- The coordinator polls for the acks, so a slow sink does not block it. A shard that makes no progress delays completion, but its backlog is not lost.
- Tombstones are kept until the capture ends. The limit is 65,536 tags. If allocating or updating a tombstone fails, no ack is given.

The kernel barrier updates an existing slot of a map-in-map with the same inner map.
Linux's `maybe_wait_bpf_programs` waits for an RCU grace period on map-in-map updates, so when the syscall returns, the BPF invocations that started before it have finished.
The code is in the [Linux implementation](https://github.com/torvalds/linux/blob/v6.1/kernel/bpf/syscall.c#L156-L165).
This relies on the tracing and XDP programs that bpf-ninja loads being non-sleepable. Before adding a sleepable observer, this method must be reviewed.

## Reproduce the cost comparison

You can reproduce the cost comparison of export accounting and the read window locally with this command.

```bash
sudo go test ./internal/program -run '^$' \
  -bench 'Benchmark(ExportAccounting|TracingReadWindow)$' -benchtime=10000x -count=5
```

The results include the syscall time and the amortized ring drain time.
They are comparison measurements, not a measurement of NIC throughput or a performance guarantee.
