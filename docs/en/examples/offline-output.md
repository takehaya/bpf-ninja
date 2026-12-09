# Convert saved output

Run these commands after the capture has exited normally.
You can also copy the shards of a process that has exited to a working directory and run the commands there.
Use different paths for input and output, and do not overwrite earlier output.
No root privileges are needed, only permission to read the input and to write to the output location.

## Convert raw-dump to pcap-ng

Run this in the directory that holds the output of `--raw-dump -w session`.
Do not mix in the output of another run that used the same basename.

```sh
ls session.W*.cpu*.raw
bpf-ninja convert -r 'session.W*.cpu*.raw' -o converted.pcapng
tcpdump -n -r converted.pcapng
```

- `convert` prints the number of records it processed to stderr.
- `convert` writes the input files in order. With files from several CPUs, the packets in the output are grouped by CPU and are not in time order overall.
- The first 16 bytes of a raw file are its magic, which tells the format. `--raw-dump` writes the V3 format, which starts with `XNINJA-RAW-V3` and keeps the original packet length in the 32-byte metadata of each record.
- The V2 format, whose metadata is 28 bytes, can also be read. V2 does not carry the original packet length, so the original length is set to the captured length.
- The V1 format, whose metadata is 20 bytes, cannot be read. `convert` fails with an error that gives `converting` and the input path, followed by `raw dump is format V1 (20-byte record metadata); this build reads V2 and V3 — convert it with bpf-ninja 0.25 or earlier`.
- The pcap-ng `.cpuN` shards are not raw, so they cannot be passed to `convert`. Passing one gives an error that contains `magic mismatch`.

## Merge tag shards

Use this when a capture with `--split-by-tag -w out.pcap` has stopped and `out.cpuN.TAG.pcap` files remain.
The original shards are kept after the merge.

```sh
bpf-ninja merge --base out.pcap
# For shards captured in exit mode
bpf-ninja merge --base out.pcap --fexit
tcpdump -n -r out.7.pcap
```

- `out.7.pcap` is an example of the output for tag=7.
- A corrupt or truncated shard is an error.
- The merge may succeed even when some shards are missing. The exit code alone does not tell you that every packet is there.
- The output of merge, convert and the automatic merge at stop keeps no `epb_packetid`. To match entry with exit, keep the original shards or the raw files.

Both commands exit by themselves and do not delete the original data.
After you have checked the result, clean up only the output this work created.
The [isolated recipe](capture-recipes.md) also checks the conversion with 3 ICMP packets.

[Output guide](../cli/output.md)
