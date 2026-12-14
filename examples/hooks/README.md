# Hook Capture Examples

Minimal, BTF-enabled eBPF programs and runnable verification scripts for each
hook family supported by `bpf-ninja`.

Every hook example uses pure Kunai DSL filters, so it works with both the
default static binary (`make build`) and the libpcap build (`make build-libpcap`).

## Available Hooks

| Hook | Directory | Program Types | Link Type |
|---|---|---|---|
| `lwt` | `lwt/` | `lwt_in`, `lwt_out`, `lwt_xmit`, `lwt_seg6local` | `LINKTYPE_RAW` (101) |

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
