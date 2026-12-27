# Common counting recipes

Packet capture saves packets that match a filter before and after a BPF program runs so you can inspect them.
Saving packets does not fit every situation.
`--stat` keeps the same filter and counts matching calls and bytes in a kernel BPF map instead.

| Situation | What is hard with capture alone | What counting gives |
|---|---|---|
| Matching traffic is heavy or the observation is long | Every matching packet is copied to user space and the file keeps growing. If the reader falls behind, packets are missing from the file and its packet count is too low ([loss counters](../../capture-lifecycle.md)) | Only a counter in the kernel is updated, and no packet is copied. A slow reader does not lose counts |
| The question is how many were dropped or which port is busiest | You must aggregate the saved capture file afterwards | `by` splits the counts by verdict or port while the program runs |
| You do not yet know where to look | Capturing broadly from the start collects unrelated packets too | Count first to find the verdict or port that stands out, then capture only that traffic with the same filter |

In the other direction, counts do not show packet contents.
Use [capture](capture-recipes.md) when you need headers, payload or packet order, and add `-w` to `--stat` when you want both at once.

Every output on this page comes from `doc0` running [stat_demo.c](../../../scripts/test/stat_demo.c).
Replace `doc0` with an interface that runs an XDP program with BTF.
`--stat` cannot be combined with `--mode xdp`, so the interface needs an XDP program (or select a target with `-p`).
See [Count calls and bytes](../cli/stat.md) for the `RMISS`, `NOPKT` and `GAPS` columns and the `stat status` line.

## Count matching packets and bytes

Print the matching call count and summed packet bytes for ICMP echo requests at program entry once per second.

```sh
sudo bpf-ninja -i doc0 --stat '(calls, bytes)' 'eth/ipv4/icmp[type==ECHO_REQUEST]'
```

```text
POINT  PROG  FUNC       STATE     CALLS  DELTA  bytes  DELTA  RMISS  DELTA  NOPKT  DELTA
1      6     stat_demo  nofollow      5      -    490      -      0      -      0      -

POINT  PROG  FUNC       STATE     CALLS  DELTA  bytes  DELTA  RMISS  DELTA  NOPKT  DELTA
1      6     stat_demo  nofollow      5      0    490      0      0      0      0      0
```

Five 98-byte pings give `CALLS` `5` and `bytes` `490`.
Press Ctrl-C to print the final table; stderr reports `stat status=complete recursion_misses=0` when no calls were missed.

## Count packets passed or dropped

Combine `--mode exit` with `by action` to split calls and bytes by the program verdict.
`--interval 0` prints one table when the run stops.

```sh
sudo bpf-ninja -i doc0 --mode exit --stat '(calls, bytes) by action' --interval 0 'eth/ipv4'
```

```text
POINT  PROG  FUNC       STATE           action  CALLS  DELTA  bytes  DELTA  RMISS  DELTA  NOPKT  DELTA
1      6     stat_demo  nofollow         (all)     10      -    725      -      0      -      0      -
1      6     stat_demo  nofollow  XDP_PASS (2)      8      -    631      -      -      -      -      -
1      6     stat_demo  nofollow  XDP_DROP (1)      2      -     94      -      -      -      -      -
1      6     stat_demo  nofollow         other      0      -      0      -      -      -      -      -
```

`(all)` shows the total across keys, followed by `XDP_PASS` (8 packets, 631 bytes) and `XDP_DROP` (2 packets, 94 bytes).

## Find which destination port gets the most packets

Use `by udp.dport` to rank UDP destination ports by matching call count.

```sh
sudo bpf-ninja -i doc0 --stat 'calls by udp.dport' --interval 0 'eth/ipv4/udp'
```

```text
POINT  PROG  FUNC       STATE     udp.dport  CALLS  DELTA  RMISS  DELTA  NOPKT  DELTA
1      6     stat_demo  nofollow      (all)      5      -      0      -      0      -
1      6     stat_demo  nofollow         53      3      -      -      -      -      -
1      6     stat_demo  nofollow       5000      2      -      -      -      -      -
1      6     stat_demo  nofollow      other      0      -      -      -      -      -
```

Port 53 received 3 packets and port 5000 received 2 packets.
See [Split the counts by a key](../cli/stat.md#split-the-counts-by-a-key) for `--top` and `max_entries`.

## Count first to narrow down what to capture

Once `by action` above shows 2 `XDP_DROP` packets, group only the dropped UDP traffic at exit by destination port.

```sh
sudo bpf-ninja -i doc0 --mode exit --stat 'calls by udp.dport' \
  'eth/ipv4/udp where action == XDP_DROP'
```

```text
POINT  PROG  FUNC       STATE     udp.dport  CALLS  DELTA  RMISS  DELTA  NOPKT  DELTA
1      6     stat_demo  nofollow      (all)      2      2      0      0      0      0
1      6     stat_demo  nofollow       5000      2      2      -      -      -      -
1      6     stat_demo  nofollow      other      0      0      -      -      -      -
```

Now that port 5000 stands out as the dropped destination, add `[dport==5000]` to capture only those packets.

```sh
sudo bpf-ninja -i doc0 --mode exit -c 2 -w drop5000.pcapng \
  'eth/ipv4/udp[dport==5000] where action == XDP_DROP'
tcpdump -n -r drop5000.pcapng
```

```text
reading from file drop5000.pcapng, link-type EN10MB (Ethernet), snapshot length 262144
23:42:02.658441 IP 192.0.2.2.52648 > 192.0.2.1.5000: UDP, length 5
23:42:02.662126 IP 192.0.2.2.46372 > 192.0.2.1.5000: UDP, length 5
```

You inspect the 2 dropped packets without saving the passing traffic.

## Inspect packet sizes

`hist(pkt_len())` groups packet lengths into power-of-two ranges.

```sh
sudo bpf-ninja -i doc0 --stat 'hist(pkt_len())' --interval 0 'eth/ipv4/icmp[type==ECHO_REQUEST]'
```

```text
POINT  PROG  FUNC       STATE     CALLS  DELTA  RMISS  DELTA  NOPKT  DELTA
1      6     stat_demo  nofollow      5      -      0      -      0      -
hist_pkt_len  POINT 1
RANGE    TOTAL  DELTA
64..127  5      -
```

Only non-empty ranges appear; all five 98-byte frames fall into `64..127`.

## Count and save matching packets together

Add `-w` to count and save the packets that match the same filter.

```sh
sudo bpf-ninja -i doc0 --stat '(calls, bytes)' --interval 0 -w hits.pcapng \
  'eth/ipv4/icmp[type==ECHO_REQUEST]'
```

```text
POINT  PROG  FUNC       STATE     CALLS  DELTA  bytes  DELTA  RMISS  DELTA  NOPKT  DELTA
1      6     stat_demo  nofollow      5      -    490      -      0      -      0      -
```

The counters are updated first, so calls still count when the ring buffer is full.
Check both `stat status=complete` and `capture status=complete` on stderr after stopping.

## Feed another tool with JSON Lines

Add `--json` to write one JSON object per line on stdout instead of text tables.

```sh
sudo bpf-ninja -i doc0 --stat '(calls, bytes)' --interval 0 --json \
  'eth/ipv4/icmp[type==ECHO_REQUEST]'
```

```json
{"type":"stat","stat":1,"time":"2026-12-27T14:06:07Z","point":1,"slot":0,"prog_id":6,"func":"stat_demo","mode":"entry","state":"nofollow","calls":{"total":5},"values":[{"name":"bytes","form":"sum","expr":"pkt_len()","total":490,"missing":{"total":0}}],"no_packet":{"total":0},"recursion_misses":{"total":0}}
{"type":"status","status":"complete","recursion_misses":0}
```

Read `calls.total` and `values` from `stat` lines, and verify that the final `status` line reports `complete`.

## Count map lookup hits and misses from load time

On Linux x86-64, add `stat` entries to an [inject-run](../inject-run.md) rule to count map lookup hits and misses from the moment the program loads.
`inject-run` instruments only the process it starts, not child processes spawned by `bash -c` ([child processes](../inject-operations.md#child-processes-and-mode-differences)).
Counters also close when `inject-run` exits, so start the loader directly and keep it alive, such as `ip -batch -` waiting on stdin.

```sh
cat > rules.json <<'EOF'
[{"program": "stat_demo", "auto": true, "maps": ["ports"], "ops": ["lookup:any"], "hook_prefix": "ninja",
  "stat": [{"func": "ninja_*", "count": "(calls, bytes)"}]}]
EOF
sudo bpf-ninja inject-run --config rules.json --hooks-json hooks.json -- ip -batch -
# Feed this line to ip -batch - on stdin and keep stdin open:
# link set dev doc0 xdp obj stat_demo.o sec xdp
```

In another terminal, run `bpf-ninja stat` to list the active counters.

```sh
sudo bpf-ninja stat
```

```text
PID  COMMAND  PROGRAM    FUNC                       COUNT  LOADED  CALLS     STATE
81   ip       stat_demo  ninja_ports       (calls, bytes)       1      3  counting
81   ip       stat_demo  ninja_ports_miss  (calls, bytes)       1      2  counting
```

`ninja_ports` counts 3 lookup hits (port 53) and `ninja_ports_miss` counts 2 misses (port 5000).
See [Count from load time with inject-run](../cli/stat.md#count-from-load-time-with-inject-run) for `stat '*'`, `stat add` and `stat del`.

## Run the automated checks

[docs-stat.sh](../../../scripts/test/docs-stat.sh) creates temporary namespaces in a disposable Linux VM, compiles [stat_demo.c](../../../scripts/test/stat_demo.c) and checks the commands and counts on this page.
It requires root, kernel BTF, a mounted bpffs, clang with BPF and libbpf headers, iproute2, ping, tcpdump, GNU timeout, nsenter, taskset and python3.
No libpcap build is needed, so the default binary works (platforms other than x86-64 skip only the `inject-run` case).

```sh
make build
sudo bash scripts/test/docs-stat.sh
```

The script prints `Documentation stat examples passed` after verifying every count and `complete` status.
