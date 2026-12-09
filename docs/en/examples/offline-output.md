# Convert saved output

Run these commands after the capture has exited normally.
You can also copy the shards of a process that has exited to a working directory and run them there.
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
- The input is the raw V3 format. The V2 format written by 0.26 to 0.32 can also be read, but V2 does not carry the original packet length, so the original length is set to the captured length.
- Raw files in the V1 format are rejected. Convert V1 with bpf-ninja 0.25 or earlier.
- The pcap-ng `.cpuN` shards are not raw, so they cannot be passed to `convert`.

## Merge tag shards

Use this when a capture with `--split-by-tag -w out.pcap` has stopped and `out.cpuN.TAG.pcap` files remain.
The original shards are kept after the merge.

```sh
bpf-ninja merge --base out.pcap
# exit mode の shard の場合
bpf-ninja merge --base out.pcap --fexit
tcpdump -n -r out.7.pcap
```

Add `--fexit` for shards captured in exit mode.

- `out.7.pcap` is an example of the output for tag=7.
- A corrupt or truncated shard is an error.
- The merge may succeed even when some shards are missing. The exit code alone does not tell you that every packet is there.
- The output of merge and convert keeps no `epb_packetid`. To match entry with exit, keep the original shards or the raw files.

Both commands exit by themselves and do not delete the original data.
After you have checked the result, clean up only the output this work created.
The [isolated recipe](capture-recipes.md) also checks the conversion with 3 ICMP packets.

[Output guide](../cli/output.md)
