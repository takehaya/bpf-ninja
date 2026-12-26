# Convert and merge saved output

<a id="convert-saved-output"></a>Use `convert` to turn raw dumps into pcap-ng files and `merge` to combine shards by tag.
Wait for the capture to exit normally before running either command.
You can also copy the shards from an exited process to a working directory and run them there.
Use different paths for input and output, and do not overwrite earlier output.
You do not need root privileges, only permission to read the input and write to the output location.

## Convert raw-dump to pcap-ng

Run this in the directory that holds the output of `--raw-dump -w session`.
Do not mix in output from another run that used the same basename.

```sh
ls session.W*.cpu*.raw
bpf-ninja convert -r 'session.W*.cpu*.raw' -o converted.pcapng
tcpdump -n -r converted.pcapng
```

- `convert` prints the number of processed records to stderr.
- `convert` writes the input files in order. With files from several CPUs, the packets in the output are grouped by CPU and are not in time order overall.
- The first 16 bytes of a raw file, its magic, identify the format. `--raw-dump` writes the V3 format, which starts with `XNINJA-RAW-V3` and keeps the original packet length in the 32-byte metadata of each record.
- `convert` can also read the V2 format, whose metadata is 28 bytes. V2 does not carry the original packet length, so the original length is set to the captured length.
- `convert` cannot read the V1 format, whose metadata is 20 bytes. It fails with an error that reports `converting` and the input path, then `raw dump is format V1 (20-byte record metadata); this build reads V2 and V3 — convert it with bpf-ninja 0.25 or earlier`.
- The pcap-ng `.cpuN` shards are not raw, so they cannot be passed to `convert`. Passing one produces an error containing `magic mismatch`.

## Merge tag shards

Use this when a capture with `--split-by-tag -w out.pcap` has stopped and `out.cpuN.TAG.pcap` files remain.
The merge keeps the original shards.

```sh
bpf-ninja merge --base out.pcap
# For shards captured in exit mode
bpf-ninja merge --base out.pcap --fexit
tcpdump -n -r out.7.pcap
```

- `out.7.pcap` shows the output for tag=7.
- A corrupt or truncated shard is an error.
- The merge can succeed even when some shards are missing. The exit code alone does not tell you whether every packet is there.
- The merged file keeps the `epb_packetid` and the comment of every packet. The output of `convert` has no `epb_packetid`, so keep the raw files if you need to match entry with exit.

Both commands exit on their own and do not delete the original data.
After you check the result, clean up only the output this work created.
The [automated checks](netns-capture.md) also check the conversion with 3 ICMP packets.
