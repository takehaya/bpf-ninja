# Release history

What changed for users in each release since 0.33.0, newest first.
For earlier releases and the full list of commits, see [GitHub Releases](https://github.com/takehaya/bpf-ninja/releases).

## 0.40.0 (2027-01-02)

- More tunnels can be written as a filter. They are `geneve/nsh`, `geneve/mpls`, `nsh/nsh`, MPLS in IP (`ipv4/mpls`, `ipv6/mpls`, `srv6/mpls`, `ah/mpls`), MPLS in UDP (`udp/mpls`, port 6635) and GRE in UDP (`udp/gre`, port 4754). They were errors since 0.38.0.
- A filter can read the packet quoted in more ICMP errors. For example, `eth/ipv4/icmp[type == TIME_EXCEEDED]/ipv4[dst == 192.0.2.1]` selects the replies to traceroute probes sent to 192.0.2.1. See [Packets quoted in ICMP errors](dsl-usage.md#packets-quoted-in-icmp-errors).
- After a group such as `(vxlan|geneve)`, the next layer can be one that some members check and others do not, as in `udp/(vxlan|geneve)/eth`.
- Filters that read several repeated layers or options load on Linux 6.18 and later. The kernel used to refuse some of them with `BPF program is too large`.
- In XDP native mode, filters that can skip layers in the middle, such as `eth/nsh/mpls*/ipv4?/ipv6`, load on Linux 6.1 to 6.15.

Changed behavior:

- `geneve/eth` matches only Geneve packets whose protocol type says Ethernet (0x6558). It used to match Geneve packets that carry IPv4, IPv6, NSH or MPLS too. Packets from a sender that leaves the field 0 no longer match.
- For the ICMP error types read now, a packet matches `eth/ipv4/icmp` or `eth/ipv6/icmp6` only when it holds at least 8 bytes from the start of the ICMP message. Shorter ones used to match.

[All changes in 0.40.0](https://github.com/takehaya/bpf-ninja/releases/tag/v0.40.0)

## 0.39.0 (2026-12-30)

- A filter can read the IP packet inside an ESP tunnel that does not encrypt (NULL encryption), as in `eth/ipv4/esp[spi == 0x1001]/ipv4/tcp`. `esp/ipv4` and `esp/ipv6` were errors in 0.38.0. Select the tunnel by its SPI, because without it some encrypted packets match by chance. See [ESP without encryption](dsl-usage.md#esp-without-encryption).

[All changes in 0.39.0](https://github.com/takehaya/bpf-ninja/releases/tag/v0.39.0)

## 0.38.0 (2026-12-29)

- Filters for an IP packet inside another IP packet no longer match other traffic. `eth/ipv4/ipv6`, `eth/ipv6/ipv4` and `eth/ipv6/srv6/ipv6` checked only the IP version of the inner header, so some TCP packets matched, for example those with source port 24576 for `eth/ipv4/ipv6`. They now check the protocol number of the outer header. Captures and counts taken with one of these filters may include such packets.
- A filter with an optional layer right behind a repeated one, such as `eth/vlan*/mpls?`, now loads on Linux 6.1 to 6.15.

Changed behavior:

- A filter can chain two protocols only when Kunai defines the inner one under the outer one. Earlier versions accepted some undefined pairs, which matched nothing or matched by chance. The error lists the protocols that can come before the inner one.
  - VXLAN carries Ethernet, so write `vxlan/eth/ipv4` instead of `vxlan/ipv4`.
  - `esp/ipv4`, `esp/ipv6` and `geneve/nsh` are errors too, although such packets exist. Kunai has no definition for them yet.
- `icmp/ipv4` reads the packet quoted in an ICMP error only for types 3 and 5, and `icmp6/ipv6` only for type 2. For other types the filter does not match.
- Your own `.p4` definition needs one constant for each protocol that can come before it. `KUNAI_<CHILD>_<PARENT>_NO_CHECK = true` accepts the pair as before. See [Add a new protocol in P4](dsl-vocab-authoring.md).

[All changes in 0.38.0](https://github.com/takehaya/bpf-ninja/releases/tag/v0.38.0)

## 0.37.0 (2026-12-29)

- Kunai has a new protocol, `quic`. A filter can read the version and the connection ID lengths of a long header, as in `eth/ipv4/udp/quic[form == LONG, long.version == 1]`. The layer recognizes QUIC by UDP port 443 only, so other traffic on that port can match.
- `quic` can no longer be a label. Write `eth/ipv4/udp@q where q.dport == 443` instead of `eth/ipv4/udp@quic where quic.dport == 443`.
- For your own `.p4` definitions:
  - A filter now reads a header at the right place when a part of varying length comes before it. Earlier versions read the wrong bytes without an error. The bundled protocols were not affected.
  - Some definitions that used to load are now refused, and the error says what to change. For example, the parser must extract the protocol's own header on every path that does not end in `reject`.

[All changes in 0.37.0](https://github.com/takehaya/bpf-ninja/releases/tag/v0.37.0)

## 0.36.3 (2026-12-28)

- Some filters now give the right verdict on Linux before 6.6.15. Earlier versions could miss packets that match, and accept packets that do not when the condition was inside `not (...)`, without an error. Captures and counts taken on those kernels with one of these filters may be wrong:
  - an index of 2 or more into the IPv6 or GTP extension headers, such as `ipv6.exts[2].next_header == 60`, and `any()` or `all()` over them
  - two IPv4 or Geneve options in one filter, such as `ipv4.options.ROUTER_ALERT.exists and ipv4.options.RR.exists`
  - a repeated header with a minimum, such as `mpls{4,8}`

[All changes in 0.36.3](https://github.com/takehaya/bpf-ninja/releases/tag/v0.36.3)

## 0.36.2 (2026-12-28)

The commands work as they did in 0.36.1. This release adds documentation.

- [Common counting recipes](examples/stat-recipes.md) shows commands that count calls and bytes without saving packets, each with its output.
- Chapter 2 of the usage guide explains when to capture packets and when to count them.

[All changes in 0.36.2](https://github.com/takehaya/bpf-ninja/releases/tag/v0.36.2)

## 0.36.1 (2026-12-27)

- `inject-run` tells you why a counter that never attached has no counts.
- `stat del` and `stat add --replace` still report which counters changed, and that the counts are incomplete, when the output cannot be written.
- `--stat` errors say how to fix the command. For example, an expression that uses a packet field without a filter now gets a filter you can use as is.

[All changes in 0.36.1](https://github.com/takehaya/bpf-ninja/releases/tag/v0.36.1)

## 0.36.0 (2026-12-27)

- `--stat` counts calls and bytes in a BPF map without saving packets. `inject-run` can count from the moment a program is loaded. See [Count calls and bytes](cli/stat.md).
- Filters know 18 more protocols: AH, BFD, BGP, DHCP, DNS, IS-IS, LACP, LLC, LLDP, OSPF, PIM, PPPoED, PPPoES, RARP, SNAP, STP, VRRP and WireGuard. See [All bundled protocols](cli/generated/protocols.md).
- Filters accept `pkt_len()` for the packet length and named constants such as `icmp[type == ECHO_REQUEST]`.
- A pcapng file records the clock and the observed programs, and `merge` keeps the packet options that pair entry with exit.

Changed behavior:

- A filter that ends at `ipv6` or `gtp` no longer matches a packet whose extension headers are truncated or malformed.
- bpf-ninja refuses a tracing load that can panic Linux 6.19 to 7.2.5 when the target performs tail calls (CVE-2026-92485). It also refuses functions with an `__int128` parameter on x86 kernels that handle them incorrectly.
- `--arg-filter`, `--arg-echo` and `--record` refuse a function whose argument positions cannot be verified. Earlier versions could read the wrong argument of a static function without a warning.

[All changes in 0.36.0](https://github.com/takehaya/bpf-ninja/releases/tag/v0.36.0)

## 0.35.0 (2026-12-16)

- Capture and `inject-run` support more program types: flow dissector, LWT, sk_reuseport, socket filter, sock_ops, sk_skb and sk_msg. See [Choose the capture point and the target](cli/capture.md).
- `--netns` selects the flow dissector of a network namespace, and `--sockmap` selects the programs attached to a sockmap.

Changed behavior:

- A filter refuses a decimal number with a leading zero, such as `tcp.dport == 010`, which used to mean 8. Write octal numbers with `0o`.

[All changes in 0.35.0](https://github.com/takehaya/bpf-ninja/releases/tag/v0.35.0)

## 0.34.2 (2026-12-08)

- `merge` keeps the interface of every verdict in files captured at program exit.
- `merge` reports a damaged pcapng block as an error. Some damaged files used to crash it.

[All changes in 0.34.2](https://github.com/takehaya/bpf-ninja/releases/tag/v0.34.2)

## 0.34.1 (2026-12-02)

- `inject-run --validate-regions` no longer waits past its time limit for the output of a validator.

[All changes in 0.34.1](https://github.com/takehaya/bpf-ninja/releases/tag/v0.34.1)

## 0.34.0 (2026-12-01)

- `inject-run --validate-regions` runs a second, independent check on each rewritten program before loading it. If the check fails, the original program is loaded by default. See [Diagnostics, checks and limits](inject-operations.md).

[All changes in 0.34.0](https://github.com/takehaya/bpf-ninja/releases/tag/v0.34.0)

## 0.33.1 (2026-11-24)

Changed behavior:

- `--ringbuf-size` accepts only powers of two from 1 to 2048 (MiB). Larger values used to wrap to a small buffer without a message, and 0 or a negative value used to select the default.

[All changes in 0.33.1](https://github.com/takehaya/bpf-ninja/releases/tag/v0.33.1)

## 0.33.0 (2026-11-22)

- `inject-run` can hook calls to helpers and kernel functions. It lists every call of a program and writes a rule that is ready to use. See [Add hooks at load time with inject-run](inject-run.md).
- `inject-run` supports cgroup_skb, netfilter and device-bound XDP programs.
- A capture at a generated hook follows the hook to programs loaded later, and saves the values that `--arg-filter` tested as packet comments. See [Capture packets at a generated hook](inject-hook-capture.md).
- `--arg-filter` can compare struct members behind a pointer argument, such as `q->imsi`.
- Filters know PFCP, SCTP, ARP, NSH, ERSPAN and IGMP.

Changed behavior:

- Rules that contain `stack_lowest_offset` or `frame_rounding` are refused. Remove these keys; `inject-run` now derives the values.
- `inject-run` stops the loader only when it loads a program or BTF. `--stop-every-syscall` restores the earlier behavior.
- A pcapng file records the original length of a packet that `--snaplen` cut short.

[All changes in 0.33.0](https://github.com/takehaya/bpf-ninja/releases/tag/v0.33.0)
