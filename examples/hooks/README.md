# Hook Capture Examples

Minimal, BTF-enabled eBPF programs and runnable verification scripts for each
hook family supported by `bpf-ninja`.

Every hook example uses pure Kunai DSL filters, so it works with both the
default static binary (`make build`) and the libpcap build (`make build-libpcap`).

## Available Hooks

| Hook | Directory | Program Types | Target Selector(s) | Link Type |
|---|---|---|---|---|
| `xdp` | `xdp/` | `xdp` | `-i <iface>`, `-p <id>` | `LINKTYPE_ETHERNET` (1) |
| `tc` | `tc/` | `sched_cls`, `sched_act` | `-p <id>` | `LINKTYPE_ETHERNET` (1) |
| `cgroup-skb` | `cgroup-skb/` | `cgroup_skb` | `--cgroup <path>`, `-p <id>` | `LINKTYPE_RAW` (101) |
| `netfilter` | `netfilter/` | `netfilter` | `-p <id>` | `LINKTYPE_RAW` (101) |
| `lwt` | `lwt/` | `lwt_in`, `lwt_out`, `lwt_xmit`, `lwt_seg6local` | `-p <id>` | `LINKTYPE_RAW` (101) |
| `flow-dissector` | `flow-dissector/` | `flow_dissector` | `--netns <path>`, `-p <id>` | `LINKTYPE_RAW` (101) |
| `sk-reuseport` | `sk-reuseport/` | `sk_reuseport` | `-p <id>` | `LINKTYPE_RAW` (101) |
| `socket-filter` | `socket-filter/` | `socket` | `-p <id>` | `LINKTYPE_ETHERNET` (1) |
| `sock-ops` | `sock-ops/` | `sockops` | `--cgroup <path>`, `-p <id>` | `LINKTYPE_RAW` (101) |
| `sk-skb` | `sk-skb/` | `sk_skb` | `--sockmap <id\|path>`, `-p <id>` | `LINKTYPE_USER0` (147) |
| `sk-msg` | `sk-msg/` | `sk_msg` | `--sockmap <id\|path>`, `-p <id>` | `LINKTYPE_USER0` (147) |

## Quick Start

Build `bpf-ninja` from the repository root, build the hook programs, and run
the verification harness as root:

```sh
make build
./examples/hooks/build.sh
sudo ./examples/hooks/verify.sh lwt
```

Run `./examples/hooks/verify.sh` with no arguments to verify all hooks in this
directory.

## LWT Notes

- LWT programs see `skb->data` pointing at the L3 (IP) header, so Kunai filters
  root at `ipv4/...` or `ipv6/...` and pcap-ng output uses `LINKTYPE_RAW` (101).
- `lwt_xmit` programs that call `bpf_lwt_push_encap(..., BPF_LWT_ENCAP_ETH, ...)`
  prepend an Ethernet header before exit; `fexit` observers still default to L3
  framing.

## Flow Dissector Notes

- Flow dissector programs receive `struct bpf_flow_dissector *` at `fentry`/`fexit`,
  where `ctx->skb` can be `NULL` in skb-less dissection (`eth_get_headlen`, XDP,
  `BPF_PROG_TEST_RUN`). `bpf-ninja` reads `[ctx->data, ctx->data_end)` directly
  and falls back to `data_end - data` for `orig_len` when `ctx->skb == NULL`.
- Live netns `skb_flow_dissect` invocations pass L3 (IP) headers at `ctx->data`,
  so Kunai filters root at `ipv4/...` or `ipv6/...` and pcap-ng output uses
  `LINKTYPE_RAW` (101).
- `--netns <path>` (for example `/proc/self/ns/net` or `/var/run/netns/<name>`)
  discovers the attached `flow_dissector` program automatically via
  `BPF_PROG_QUERY`.

## SK_REUSEPORT Notes

- `SK_REUSEPORT` programs receive `struct sk_reuseport_kern *` at `fentry`/`fexit`,
  where `skb->data` starts at the L4 (UDP/TCP) header. `bpf-ninja` shifts the
  packet window back to `skb->head + skb->network_header` so Kunai filters root
  at `ipv4/...` or `ipv6/...` and pcap-ng output uses `LINKTYPE_RAW` (101).
- During `SO_REUSEPORT` listener close / socket migration (`reuseport_migrate_sock`),
  the kernel invokes `SK_REUSEPORT` with `ctx->skb == NULL`; `bpf-ninja` skips
  those invocations cleanly.

## SOCKET_FILTER Notes

- `SOCKET_FILTER` programs return `0` to drop a packet or a non-zero byte length
  to keep that many bytes. `bpf-ninja` normalizes non-zero return values to
  `SKF_PASS` (`1`) in both Kunai filters (`where action == SKF_PASS`) and
  pcap-ng verdict interfaces (at most two IDBs: `socket-filter:SKF_DROP` and
  `socket-filter:SKF_PASS`).
- On `AF_PACKET` `SOCK_RAW` sockets, `skb->data` starts at the L2 Ethernet
  header, so Kunai filters root at `eth/...` and pcap-ng uses
  `LINKTYPE_ETHERNET` (1).

## SOCK_OPS Notes

- `SOCK_OPS` programs receive `struct bpf_sock_ops_kern *` at `fentry`/`fexit`.
  Packetless callbacks (`STATE_CB`, `RTT_CB`, etc.) have `ctx->skb == NULL` and
  `ctx->syn_skb == NULL`, and pre-IP TX callbacks (`HDR_OPT_LEN_CB`,
  `WRITE_HDR_OPT_CB`) run before `skb->network_header` is set; both are skipped
  cleanly without leaking gated hold depth.
- Packet-carrying callbacks (`PARSE_HDR_OPT_CB`, etc.) expose `skb->data` at
  the TCP (L4) header; `bpf-ninja` shifts the packet window back to
  `skb->head + skb->network_header` so Kunai filters root at `ipv4/...` or
  `ipv6/...` and pcap-ng uses `LINKTYPE_RAW` (101).
- `SOCK_OPS` return values are callback-specific rather than packet pass/drop
  verdicts. `bpf-ninja` normalizes returns to `SOCK_OPS_ZERO` (`0`) and
  `SOCK_OPS_NONZERO` (`1`) in Kunai filters (`where action == SOCK_OPS_NONZERO`)
  and pcap-ng interfaces (`sock-ops:SOCK_OPS_ZERO`, `sock-ops:SOCK_OPS_NONZERO`).
- `--cgroup <path>` discovers `sock-ops` programs alongside `cgroup-skb`
  programs (returning an error suggesting `-p <id>` if both are attached to the
  same cgroup).

## SK_SKB Notes

- `SK_SKB` (`stream_parser` / `stream_verdict`) programs operate on L7 stream
  payload bytes at `skb->data` (no L2/L3 header), so pcap-ng output uses
  `LINKTYPE_USER0` (`DLT_USER0`, 147) and Kunai filters omit packet-layer chains
  (e.g. `where action == SK_PASS`). `--cbpf` is rejected on `DLT_USER0` hooks.
- Stream parser programs return a byte length (`skb->len`), which `bpf-ninja`
  collapses to `SK_PASS` (`1`) alongside `SK_DROP` (`0`) so pcap-ng output uses
  at most two verdict interfaces (`sk-skb:SK_DROP`, `sk-skb:SK_PASS`).
- On loopback TCP, payloads may arrive in paged skb fragments until the program
  calls `bpf_skb_pull_data(skb, skb->len)`.

## SK_MSG Notes

- `SK_MSG` programs receive `struct sk_msg *` at `fentry`/`fexit` with L7
  payload bytes in `[msg->data, msg->data_end)` and total length in
  `msg->sg.size`. Pcap-ng output uses `LINKTYPE_USER0` (`DLT_USER0`, 147).
- Before `bpf_msg_pull_data`, `msg->data == msg->data_end` (`caplen == 0` with
  `orig_len == msg->sg.size`); `fentry` still emits the record, and `fexit`
  after `bpf_msg_pull_data` captures the full pulled payload bytes.
- `--sockmap <id|pinned-path>` discovers `sk-skb` or `sk-msg` programs attached
  to a `SOCKMAP` or `SOCKHASH` via `BPF_PROG_QUERY` (returning an error
  suggesting `-p <id>` if both `sk-skb` and `sk-msg` are attached to the same
  map).
