# Kunai capabilities and limits

<div class="guide-body">

Kunai matches packets by following headers from the outside in and comparing field values.
For example, `eth/ipv4/tcp[dport==443] capture headers+64` saves the headers and up to 64 more bytes when the TCP destination port is 443.

## Writing a filter

| Task | Example | Limit |
|---|---|---|
| Match several values | `tcp[dport in [80, 443]]` | Use `in` inside brackets. In `where`, join comparisons with `or`. |
| Write values and flags by name | `icmp[type == ECHO_REQUEST]` or `where tcp.flags & (SYN \| ACK) == SYN` | A single comparison can mix only fields with the same constant table. Bit-slices take integers. |
| Choose between protocols | `eth/(ipv4\|ipv6)/tcp` | Choose from 2 to 4 alternatives. You cannot apply `+` or `?` to the group. |
| Repeat a header | `mpls+` or `ipv4{1,4}` | The generator supports up to 32 repetitions for fixed-length layers and 8 for layers with a parser machine. The protocol sets the default when you omit the upper bound. |
| Find an SRv6 address | `any(srv6.segments.addr == fc00::1)` | The comparison covers at most the first eight segments. With nine or more, `all` returns false. |
| Select a capture range | `capture headers+64` or `capture absolute 256` | You cannot list individual fields and save only their values. |

## How far a filter can read

Entry and exit filters can read the first 512 bytes of a packet.
In `--mode xdp`, a chain of fixed-length layers can read beyond that point.
Every mode limits variable-length walks to 512 bytes, even if you save more bytes.

The [tunnel examples](examples/tunnel-filters.md) show how to inspect fields with `--dsl-help` and try a filter with `--dump-asm filter`.
If the expression passes type checking but fails during code generation, check the [limits and unsupported expressions](dsl-limits.md).

## What Lean checks

Lean defines typing and packet verdicts and proves that some expressions are equivalent.
Tests compare generated BPF verdicts with Lean on selected packets.
The proofs do not cover the full code generator or acceptance by the kernel verifier.

- [What is proved and what is checked](dsl-semantics.md#154-what-is-proved-and-what-is-checked)
- [Kunai decision log (D-NNN)](spec/lean-decisions.md)

</div>
