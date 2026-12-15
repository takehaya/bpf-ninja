# Hook Capture Examples

Minimal, BTF-enabled eBPF programs and runnable verification scripts for each
hook family supported by `bpf-ninja`.

Every hook example uses pure Kunai DSL filters, so it works with both the
default static binary (`make build`) and the libpcap build (`make build-libpcap`).

## Available Hooks

| Hook | Directory | Program Types | Link Type |
|---|---|---|---|
| `lwt` | `lwt/` | `lwt_in`, `lwt_out`, `lwt_xmit`, `lwt_seg6local` | `LINKTYPE_RAW` (101) |
| `flow-dissector` | `flow-dissector/` | `flow_dissector` | `LINKTYPE_RAW` (101) |
| `sk-reuseport` | `sk-reuseport/` | `sk_reuseport` | `LINKTYPE_RAW` (101) |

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

## SK_REUSEPORT Notes

- `SK_REUSEPORT` programs receive `struct sk_reuseport_kern *` at `fentry`/`fexit`,
  where `skb->data` starts at the L4 (UDP/TCP) header. `bpf-ninja` shifts the
  packet window back to `skb->head + skb->network_header` so Kunai filters root
  at `ipv4/...` or `ipv6/...` and pcap-ng output uses `LINKTYPE_RAW` (101).
- During `SO_REUSEPORT` listener close / socket migration (`reuseport_migrate_sock`),
  the kernel invokes `SK_REUSEPORT` with `ctx->skb == NULL`; `bpf-ninja` skips
  those invocations cleanly.
