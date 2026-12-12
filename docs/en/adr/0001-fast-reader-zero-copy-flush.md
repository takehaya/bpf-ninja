# 0001 Zero-copy flush in the fast reader

- Status: Rejected
- Date: 2026-07-07

## Background

When we isolated the capture throughput limit at high rates, the bottleneck turned out to be neither storage, nor serialization, nor `write(2)`.
The test ran at about 1.6 to 1.8 Mpps on 64 logical CPUs with an Intel E810.
Throughput did not change with `--null-output`, and matched writing pcap-ng to disk with `-w`.
The bottleneck was the per-record processing in the user-space reader.

That per-record processing contained a copy that looked removable.
`batchBuilder.add` in `internal/capture/capture.go` copies each packet's payload into a per-shard arena (`b.arena = append(b.arena, pkt.Data...)`).
The hypothesis was that removing this copy and writing pcap directly from the mmapped ring would lower the per-record cost.

## Why the copy exists

The copy is deliberate. It came in with commit #43, "copy packet payload into a per-shard arena to stop batch aliasing".
`fastrb.Reader.ReadBatch` in the fast reader advances the consumer position in a single step at the end of the loop that walks the records.
The caller, `RunShardsFast`, runs `flush` (the pcap write) after `ReadBatch` returns.

The consumer position therefore advances before the flush; once it advances, the kernel treats the slot as free, and the producer (BPF) can overwrite it.
If `add` kept `Packet.Data` as a reference into the ring instead of copying it, the data would already be overwritten at flush time.
That is why the payload is saved to the arena.

## What was implemented

Zero copy was achieved by committing the consumer position late:

- `fastrb.Reader` gained `ReadBatchPeek`, which walks up to N records without advancing the position, and `Commit`, which publishes the position.
- `RunShardsFast` became a loop of `ReadBatchPeek` (into the batch as ring references, without copying), then `flush`, then `Commit`.
- N was fixed at the existing batch width of 256 records. This keeps the slots the producer sees as unconsumed within one batch, so the producer is not starved during a flush.
- Burst tolerance drops with a slow sink, so the mode was made opt-in as `--zero-copy`, which requires `--fast-reader`.

Correctness was confirmed.
A pcap taken with `--zero-copy` read back correctly, with 0 corruption, and the existing aliasing regression test stayed green.

## Measurements

`--fast-reader` (arena copy) and `--fast-reader --zero-copy` were measured alternately under the same load, over an effective 12-second window.
The burst length and how the window was cut were not recorded.
The table gives the observed range, or the single observed value.
The number of runs and the per-run values were not recorded.

| Packet length | fast-reader (arena copy) | fast-reader --zero-copy |
|---|---|---|
| 128B | 1.21 to 1.25 Mpps | 1.26 Mpps |
| 64B | 1.22 to 1.24 Mpps | 1.16 Mpps |

The difference was about the size of the measurement noise, with no significant improvement.
At 64B, throughput was slightly lower.

## Decision and reasons

Zero copy is not adopted.

The per-record payload copy was not the bottleneck.
Copying 128B stays within the L1 cache and takes only a few ns, disappearing among the other fixed per-record work.
That work includes reading each field in `ParseRawSample`, calling `time.Unix`, appending the `Packet` value, and running the batch and flush loops.
Per-record processing was correctly identified as the bottleneck, but the copy was a small share of it.
Smaller packets mean less to copy, and the change helped no more at 64B than at 128B.

For the few percent it might gain, `--zero-copy` does not justify its complexity: a two-step peek/commit API, plus the side effect of tying ring release to sink speed.

## Next steps

To raise per-record throughput further, measure these instead of the copy:

- Make the fixed per-record work lighter: move the field reads in `ParseRawSample` and the `time.Unix` conversion to batch granularity, reduce copies of the `Packet` value, and so on.
- Split drain from parse and write into a pipeline: drain the mmap on the producer core, parse and write on another core, and hand data over through an SPSC queue. The argument in [ADR 0002](0002-split-core-capture-optimal-width.md) for moving the reader to another core applies here.

## References

- The diagnostic flags for isolating the bottleneck: [Performance tuning](../tuning.md#find-the-cause-with-diagnostic-flags)
- The map-in-map setup: [Capture data path](../capture-datapath.md)
- The commit that added the copy: #43 "copy packet payload into a per-shard arena to stop batch aliasing"
