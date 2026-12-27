# Common capture recipes

Replace `eth0` with a test interface running an XDP program with BTF.
By default, bpf-ninja captures packets at program entry.
To observe another program or function, [choose the capture point and the target](../cli/capture.md).
If you have no program to observe yet, [run the automated checks in isolated namespaces](netns-capture.md).
When saving every packet is too much or you only need counts and breakdowns, see [Common counting recipes](stat-recipes.md).

The `-c` flag counts matching records.
Press Ctrl-C to stop early.
Use a fresh output directory for each run.

## Display 10 packets destined for TCP port 443

On an interface receiving IPv4 traffic to TCP port 443, pipe the capture to `tcpdump`.

```sh
sudo bpf-ninja -i eth0 -c 10 \
  'eth/ipv4/tcp[dport==443]' \
  | tcpdump -n -r -
```

The command exits after printing 10 packets with destinations ending in `.443`.

## Capture only initial TCP SYN packets

Capture 10 connection-start packets to TCP port 443 that have `SYN` set and `ACK` clear.

```sh
sudo bpf-ninja -i eth0 -c 10 \
  'eth/ipv4/tcp[dport==443] where tcp.flags & (SYN | ACK) == SYN' \
  | tcpdump -n -r -
```

Only lines with `Flags [S]` appear, stopping after 10 packets. Check `--dsl-help tcp` or [All bundled protocols](../cli/generated/protocols.md) for the available constant names.

## Save traffic from one source IP address to pcap-ng

Replace `192.0.2.2` with the IPv4 address of the sender you want to inspect.

```sh
sudo bpf-ninja -i eth0 -c 10 -w source.pcapng \
  'eth/ipv4[src==192.0.2.2]'
tcpdump -n -r source.pcapng
```

After the capture finishes, check that every packet in `source.pcapng` has the specified source address.

## Find TCP packets dropped by XDP

Check the return value at program exit. This example assumes that the IPv4 and TCP headers are still present at exit.

```sh
sudo bpf-ninja -i eth0 --mode exit -c 10 -w drops.pcapng \
  'eth/ipv4/tcp where action == XDP_DROP'
```

Only TCP packets for which the program returned `XDP_DROP` appear in `drops.pcapng`.

## Compare the same packet at entry and exit

Select a single target function. Capture packets destined for TCP port 443 at entry that the function drops at exit.

```sh
sudo bpf-ninja -i eth0 \
  --mode entry 'eth/ipv4/tcp[dport==443]' \
  --mode exit 'eth where action == XDP_DROP' \
  --emit both -c 10 -w both.pcapng
```

With `--emit both`, each packet produces two records, so `-c 10` captures five pairs.
See the [entry and exit filtering guide](../cli/gated-capture.md) for restrictions.

## Inspect packets reaching a specific subprogram

Use `--list-funcs` to find the name of an eligible `__noinline` function and substitute it for `classify_packet`.

```sh
sudo bpf-ninja -i eth0 --list-funcs
sudo bpf-ninja -i eth0 --func classify_packet -c 10 -w function.pcapng
```

The file `function.pcapng` contains packets captured at subprogram entry.
[Part 2 of the manual walkthrough](../handtest.md#part-2-subfunction-probes-with---func) builds a program with this function.

## Filter on TCP inside VXLAN or GTP-U

Choose the command for your tunnel type.
The GTP-U example selects only TEID `4096`.

```sh
sudo bpf-ninja -i eth0 -c 10 -w vxlan.pcapng \
  'eth/ipv4/udp/vxlan/eth/ipv4/tcp[dport==443] capture headers+64'
```

```sh
sudo bpf-ninja -i eth0 -c 10 -w gtpu.pcapng \
  'eth/ipv4@outer/udp/gtp[teid==4096]/ipv4@inner/tcp[dport==443]'
```

Both commands save packets whose inner TCP destination port is 443.
See the [tunnel filter examples](tunnel-filters.md) for header order and capture length.

## Record a raw dump and convert it to pcap-ng

Capture three ICMP echo requests. Once the capture exits, convert the raw files from that run.

```sh
sudo bpf-ninja -i eth0 -c 3 --raw-dump -w raw \
  'eth/ipv4/icmp[type==ECHO_REQUEST]'
bpf-ninja convert -r 'raw.W*.cpu*.raw' -o raw.pcapng
tcpdump -n -r raw.pcapng
```

You should see three echo requests in `tcpdump`.
See [converting and merging output](offline-output.md) for the ordering of records from multiple CPUs.

## Try ICMP on an interface without an XDP program

The following commands use `--mode xdp` to attach bpf-ninja itself.
Replace `eth0` with a dedicated test interface that has no XDP program attached.

```sh
sudo bpf-ninja --mode xdp -i eth0 -c 3 -w match.pcapng \
  'eth/ipv4/icmp[type==ECHO_REQUEST]'
```

Send pings to the interface from another host. Capture stops after three echo requests.
Next, send only the same pings and stop the following command with Ctrl-C.

```sh
sudo bpf-ninja --mode xdp -i eth0 -w nomatch.pcapng \
  'eth/ipv4/tcp[dport==80]'
```

Expect zero matches if no packets arrive for TCP port 80.
With a libpcap build, you can also capture three ICMP packets using tcpdump syntax.

```sh
sudo bpf-ninja --cbpf --mode xdp -i eth0 -c 3 -w legacy.pcapng 'icmp'
```

## Update a set during capture

Use a test interface without an XDP program and an unused pin path on a mounted bpffs.
Replace `eth0` with the name of that interface.
In terminal 1, add ICMP type 8 and start capturing.

```sh
PIN=/sys/fs/bpf/types
sudo bpf-ninja set create "$PIN" --key 'type:u8'
sudo bpf-ninja set add "$PIN" type=8 tag=7
sudo bpf-ninja --mode xdp -i eth0 --set "types=$PIN" \
  -w set.pcapng 'eth/ipv4/icmp[type in @types]'
```

In terminal 2, run the commands one at a time.
Send three echo requests before deletion, three after deletion and three after adding the entry back.

```sh
PIN=/sys/fs/bpf/types
sudo bpf-ninja set del "$PIN" type=8
sudo bpf-ninja set add "$PIN" type=8 tag=7
```

Press Ctrl-C in terminal 1. Expect six records, since the three requests sent while the entry was absent did not match.
After capture exits, reuse the set to split output by tag.

```sh
sudo bpf-ninja --mode xdp -i eth0 --set "types=$PIN" \
  --split-by-tag --finalize-on-del -w tag.pcap 'eth/ipv4/icmp[type in @types]'
```

Send echo requests and repeat `set del` in terminal 2 during capture to finalize `tag.7.pcap`.
See [runtime sets](runtime-sets.md) for checking completion and removing the pin.

If shards remain after capture exits, merge them by tag.

```sh
bpf-ninja merge --base tag.pcap
```

## Run the automated checks

<a id="capture-icmp-in-an-isolated-environment"></a>To run six ICMP checks in a disposable VM, see [Test captures in isolated network namespaces](netns-capture.md).

- <a id="requirements"></a>[Requirements](netns-capture.md#requirements)
- <a id="run"></a>[Run](netns-capture.md#run)
- <a id="expected-results"></a>[Expected results](netns-capture.md#expected-results)
- <a id="stop-and-clean-up"></a>[Stop and clean up](netns-capture.md#stop-and-clean-up)
