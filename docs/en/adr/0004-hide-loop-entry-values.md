# 0004 Hide loop-entry values with packet bytes

- Status: Adopted
- Date: 2027-01-01

## Background

A filter that compiled was refused by the kernel: `BPF program is too large. Processed 1000001 insn`.
The filter was `eth/mpls@l1+/ipv6/udp/geneve/ipv4[rr.length == 3, router_alert.length == 4]` with the values `geneve.options.GWLB.flags_len`, `ipv6.exts[7]._opts` and `l1.s`.
It has several walks in a row and 932 instructions.
Kernels 6.1, 6.6, 6.12 and 6.15 loaded it after 3,751 to 8,876 processed instructions.
Kernels 6.18, 7.0, 7.1, 7.2 and 7.3-rc4 gave up at the limit of one million.

Before each `bpf_loop` call, `emitLoopCall` in `pkg/kunai/codegen/bpfloop.go` makes every main-frame slot that the callback writes unknown to the verifier.
Kernels before 6.7, and 6.6.y before 6.6.15, verify the callback for a single iteration and need this for a correct verdict.
The code negated each slot twice, because those kernels track no bounds across `BPF_NEG`.

Linux 6.17 computes the bounds of `BPF_NEG` (commit `aced132599b3`, `bpf: Add range tracking for BPF_NEG`).
From then on the double negation hides nothing.
The verifier log of `eth/ipv4 where not (ipv4.options.RR.pointer == (ipv4.options.ROUTER_ALERT.value + 0))` shows it on a slot that holds -1 for an absent option:

```
6.15  109: (79) r3 = *(u64 *)(r10 -240)  ; R3_w=-1        7.1  109: ...  ; R3=-1
      110: (87) r3 = -r3                 ; R3_w=scalar()       110: ...  ; R3=1
      111: (87) r3 = -r3                 ; R3_w=scalar()       111: ...  ; R3=-1
```

The verifier prunes a `bpf_loop` call only when every slot of the new state lies within the range of an earlier one.
On 6.15 the slots enter the loop unknown, so the first return from the callback is already covered, and the callback is entered 2 times.
On 7.1 the slots enter as -1, -1 and 34.
The first return holds a range that -1 does not cover.
Each slot then is either still the constant or a range, and every mix of the two is a state of its own.
The callback is entered 98 times.

The ranges left behind differ by path, so the next walk starts from several states.
Each walk multiplies the work of the one before it.

As a control, the hiding was removed altogether.
The small filter above then needs 9,645 processed instructions on 6.15 where it needed 1,132, and 6.15 refuses the filter above as well.
On 7.1 the count stays the same, 12,216 against 12,240.

## Decision and reasons

`emitLoopCall` XORs every slot twice with the first 8 bytes of the packet window.
The callers have just stored the window's start and end in the ctx, so the sequence reads them from there:

```
r1 = *(u64 *)(r10 + ctx.start)
r3 = *(u64 *)(r10 + ctx.end)
r2 = r1
r2 += 8
if r2 > r3 goto short
r1 = *(u64 *)(r1 + 0)                ; packet bytes: no verifier knows them
goto hide
short:
r3 = 0
lock *(u64 *)(r10 + slot0) += r3     ; a window shorter than 8 bytes
r1 = *(u64 *)(r10 + slot0)
hide:
r3 = *(u64 *)(r10 + slot)            ; every slot
r3 ^= r1
r3 ^= r1                             ; value unchanged, now unknown
*(u64 *)(r10 + slot) = r3
```

The verifier cannot know what a packet holds, on any kernel.
XOR with an unknown value gives an unknown value, and the verifier does not fold the pair; the option walk's callbacks rely on the same property ([accumulator](../dsl-multi-option-accumulator.md)).

A window shorter than 8 bytes has no such bytes to read.
There an atomic add of 0 to the first slot gives the unknown value: no kernel of the matrix tracks what an atomic instruction leaves in a stack slot.
The bundled protocols start with a 14-byte Ethernet header, so only a vocabulary of your own reaches a loop in fewer than 8 bytes.

Three details matter:

- Every slot ends up as a stored register. The atomic add leaves raw bytes in the slot, and the verifier widens only spilled registers between iterations.
- The add is the form without `BPF_FETCH`. With it, the register would keep the known value.
- The unknown value lives in R1, which the arguments of the call overwrite. A stored register shares its verifier id with the slot, and before 6.15 a stale copy in R5 kept later iterations from matching the first.

## Measurements

### Verifier work

The measure is processed, as in [ADR 0003](0003-mask-bpf-loop-cursor.md).
The filters are `verifierProbes` in `pkg/kunai/dsltest/verifier_stats_test.go`.
W1 is new: `eth/mpls+/ipv6/udp/geneve/ipv4[rr.length == 3, router_alert.length == 4]`, the refused filter without its values.

Before and after the change, on the ci-kernels images; 7.1, 7.2 and 7.3-rc4 gave the same values:

| filter | 6.15 | 6.18 | 7.0 | 7.1 and later |
|---|---|---|---|---|
| S1 | 2320 > 2442 | 9091 > 2442 | 27956 > 5352 | 11968 > 2648 |
| S4 | 1168 > 1208 | 4319 > 1208 | 13721 > 2630 | 5570 > 1296 |
| S6 | 4513 > 4593 | 14912 > 4747 | 20396 > 5380 | 16742 > 4779 |
| P1 | 1510 > 1554 | 7013 > 1554 | 9753 > 1870 | 7942 > 1570 |
| C1 | 3824 > 3974 | 7641 > 3862 | 7884 > 4002 | 7796 > 3982 |
| C2 | 2481 > 2541 | 6177 > 2529 | 6405 > 2585 | 6177 > 2577 |
| W1 | 7515 > 7635 | 24345 > 2356 | 32054 > 2574 | 27836 > 2386 |

On 6.1, 6.6 and 6.12 the counts move as on 6.15: no probe changes by more than 8 percent.

The refused filter with its three values now loads on every kernel of the matrix.
It needs 6,921 processed instructions on 6.1, 8,444 on 6.6, 3,970 on 6.12, 9,095 on 6.15, 3,285 on 6.18, 3,573 on 7.0 and 3,325 on 7.1 and later.

Of the filters in the specification vectors, 1,102 compile, and 501 of them start a loop.
On 7.1 their processed counts add up to 1,906,483 before the change and 1,085,922 after: the 501 need fewer instructions, the other 601 the same.
On 6.15 the sum goes from 1,059,072 to 1,078,962: the 501 need more, by 320 instructions at most and by 17 percent at most.
A program grows by 10 instructions for each loop it starts.

### Run time

One XDP program per filter ran one matching packet 2,000,000 times with `BPF_PROG_TEST_RUN`, in a KVM guest with kernel 6.6 on a Core i9-12900K.
The table gives nanoseconds per packet, the median of 30 runs; no run was more than 2 ns from its median.
Guests with kernels 6.1 and 7.1 gave the same picture.

| filter | before | atomic add at every loop | packet bytes |
|---|---|---|---|
| `eth/ipv4/tcp` (no loop) | 12 | 11 | 12 |
| `eth/ipv4/tcp where tcp.options.MSS.exists` | 32 | 34 | 32 |
| S1 | 37 | 47 | 37 |
| `eth/mpls+/ipv6/udp` | 15 | 23 | 15 |
| W1 | 30 | 43 | 31 |
| the refused filter | 34 | 54 | 35 |

## Trade-offs

Forms that were measured and not adopted:

- An atomic add of 0 at every loop, with the XOR pairs for the further slots, needs slightly less verifier work and no bounds check. It costs 2 to 20 ns per packet, as the table shows.
- An atomic add on every slot gives the same verifier work as that form, with one locked instruction per slot.
- An atomic add without loading and storing the slot again leaves raw bytes in it. 6.15 then needs 4,190 instructions for a filter that needed 1,132.
- Two 32-bit stores per slot need 27,824 instructions for the refused filter on 7.1.
- Keeping the unknown value in R5 needs 7,325 instructions for the refused filter on 6.12, where R1 needs 3,751.

## How to measure again

`TestVerifierStats` covers W1 on every kernel of the matrix; [ADR 0003](0003-mask-bpf-loop-cursor.md#how-to-measure-again) describes how to run it and how to refresh `verifierBaseline`.
`TestLoopStateHiddenBeforeCall` in `pkg/kunai/codegen` pins the instruction sequence.

## Open questions

6.17 itself was not measured; that the growth starts there follows from the kernel source.

The path for a window shorter than 8 bytes rests on a property a later kernel may change, as 6.17 did for `BPF_NEG`: it may track atomics on the stack.
A vocabulary whose loops start that early then loads with more verifier work on that kernel; the verdicts stay right there.
