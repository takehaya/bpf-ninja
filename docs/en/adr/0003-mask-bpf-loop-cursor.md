# 0003 Mask the bpf_loop callback cursor before writing it back

- Status: Adopted
- Date: 2026-10-15

## Background

On Linux 7.0 and later, loading a filter that reads TCP options became slow.
In a kernel 6.18 guest, dsltest's `TestSpecVectorsGenerated` took 46 seconds, and in 7.0 to 7.3-rc4 guests it took 170 to 200 seconds.
On an Ubuntu 26.04 host, it exceeded the 5-minute timeout.
The slowest vector went from about 30 ms to about 340 ms per load.
Only filters with an option walk slowed down; simple filters loaded in the same time.

The cause is commit `f597664454bd`, `bpf: bpf_scc_visit instance and backedges accumulation for bpf_loop()`, which arrived with kernel 7.0.
The commit first appeared in v7.0 and is not in 6.19.
It is a safety fix; its `Fixes:` tag lists 96c6aa4c63af and c9e31900b54c.

Before this commit, the verifier held incomplete precision information for checkpoints inside a bpf_loop callback and could accept unsafe programs.
From 7.0 on, it treats the callback as a loop and propagates precision along the back edges of the state graph.

kunai's option walk is a bpf_loop callback that iterates while writing the cursor back to ctx.
The cursor range it writes back, and its constant offsets from other registers, vary by option kind and iteration.
From 7.0 on, the verifier marks the cursor's slot as precise, so it compares these differences exactly and no longer merges the states.
In the verifier log, `mark_precise` calls on the cursor's slot for P2 rose from 128 to 1004.

The 6.18 speed was a by-product of incomplete precision propagation, so it is not a baseline to return to.

## Measurements

For each filter, the comparison used two measures: processed, the number of instructions the verifier processed, and peak_states, the maximum number of states it held at once.
Verification time varies widely between kernel builds; even the comparison filters were about 3 times slower on 7.1 and 7.2 alone, so time is not used to compare across kernels.

The measured filters are defined in `verifierProbes` in `pkg/kunai/dsltest/verifier_stats_test.go`.
The main ones are:

- S1 is `eth/ipv4/tcp where ipv4.options.valid and (tcp.options.valid and ((tcp.options.MSS.value == 1460) and (tcp.options.WS.shift == 7)))`, which walks both the IPv4 and TCP options.
- S4 is `eth/ipv4/tcp[mss.value == 1460, ws.shift == 7] where tcp.dport == 80`, which uses the [TCP option bit accumulator](../dsl-multi-option-accumulator.md).
- P2 is `eth/ipv4/tcp where tcp.options.valid`, which has only the TCP option walk.
- C1 is `eth/ipv6{1,5}/tcp`, C2 is `eth/vlan?/ipv6/tcp where ipv6.exts[ipv6.hop_limit].next_header == 6`, and C3 is `eth/(ipv4|ipv6)/tcp`: comparison filters that do not read TCP options.
- The others are S2 `eth/ipv4/tcp[options.valid] where (tcp.options.MSS.value == 1460) and (tcp.options.WS.shift == 7)`, S3 `eth/ipv4/tcp[options.valid, mss.value == 1460, ws.shift == 7]`, S5 `eth/ipv4/(tcp[mss.value == 1460, ws.shift == 7]|udp) where tcp.options.valid`, S6 `eth/vlan?/ipv4/tcp where all((tcp.options.SACK.blocks.right == 200) or (vlan.tci == 5))`, P1 `eth/ipv4/tcp[mss.value == 1460]` and P3 `eth/ipv4/tcp where ipv4.options.valid`.

Before the mask, processed was as follows; 7.1, 7.2, and 7.3-rc4 gave the same values.

| filter | 6.12 | 6.15 | 6.18 | 7.0 | 7.1 and later |
|---|---|---|---|---|---|
| S1 | 14202 | 14189 | 14141 | 55841 | 23520 |
| S4 | 6880 | 6864 | 6825 | 27693 | 11212 |
| P2 | 3825 | 3847 | 3819 | 6777 | 5252 |
| C1 | 14046 | 14041 | 12350 | 12915 | 12350 |
| C2 | 9335 | 9312 | 7424 | 7892 | 7424 |
| C3 | 1701 | 1738 | 1428 | 1458 | 1394 |

S1's peak_states went from 409 on 6.18 to 6063 on 7.0 and 2257 on 7.1 and later.
From 6.18 to 7.0 and later, the comparison filters C1 to C3 barely changed.

## Decision and reasons

Before writing the cursor back to ctx, the callback ANDs a copy of the cursor with `0x3ff` and writes that copy.
The helper is `storeCallbackCursor` in `pkg/kunai/codegen/bpfloop.go`, and all 6 write-back sites use it.

At each of these sites, the code checks that the cursor is at most ScratchBufSize (512) immediately before the write-back.
ANDing a value of at most 512 with `0x3ff` leaves it unchanged, so run-time behavior does not change.
To the verifier, the AND result has no register id, no constant-offset relation, and no lower bound.
The written-back slot therefore has the same shape regardless of option kind or iteration, and the states merge.
`0x1ff` cannot be used: when a packet fills the scratch exactly, the cursor is legitimately 512, and `0x1ff` would wrap it to 0.

The mask applies to a copy taken in R0, not to R3 itself, because at some sites an instruction that reads the cursor's lower bound follows the write-back.
For example, the IPv6 extension header walk has a minimum-length check right after the write-back.
The chain callback also checks the cursor's lower bound immediately after the write-back, before folding in a negative offset.
Masking R3 directly turns branches that could not be taken statically into live branches, which adds one state per iteration.

On 7.1 and later, the form that masks R3 itself at all 6 sites raised C2 from 7424 to 8364 and C3 from 1394 to 1800.
On 6.18 it gave the same 8364 and 1800, against 7424 and 1428.
At all 6 sites, R0 is always overwritten after the write-back and before it is read.

After the mask, processed is:

| filter | 6.12 | 6.15 | 6.18 | 7.0 | 7.1 and later |
|---|---|---|---|---|---|
| S1 | 14202 → 9066 | 14189 → 9089 | 14141 → 9051 | 55841 → 27916 | 23520 → 11928 |
| S4 | 6880 → 4294 | 6864 → 4294 | 6825 → 4303 | 27693 → 13705 | 11212 → 5554 |
| P2 | 3825 → 2543 | 3847 → 2557 | 3819 → 2537 | 6777 → 3177 | 5252 → 2620 |
| C1 | 14046 → 9872 | 14041 → 9867 | 12350 → 8383 | 12915 → 8483 | 12350 → 8323 |
| C2 | 9335 → 9175 | 9312 → 9152 | 7424 → 7540 | 7892 → 7832 | 7424 → 7608 |
| C3 | 1701 → 2139 | 1738 → 2194 | 1428 → 1794 | 1458 → 1814 | 1394 → 1794 |

The TCP option filters roughly halved on 7.0, and on 7.1 and later they dropped below their original 6.18 values.
S1's peak_states fell from 6063 to 3290 on 7.0 and from 2257 to 1286 on 7.1 and later.

6.1 and 6.6 do not have commit f597664454bd and barely change: filters that grow do so by at most 3.5%, and on 6.6 S2 fell from 7599 to 3085.
The spec vectors passed on all 9 kernels of the CI matrix: 6.1, 6.6, 6.12, 6.15, 6.18, 7.0, 7.1, 7.2 and 7.3-rc4.

## Trade-offs

C3 grows by 356 to 456 instructions, or 24 to 29%, on 6.12 and later.
The growth comes from the mask in the IPv6 extension header walk and was unchanged by the copy form that keeps R3.
Removing this mask also eliminates the reduction of about 30 to 34% in C1.
C3 is a light filter to begin with, and the growth is about a tenth of what C1 saves, so it was accepted.

Another form masks R3 itself before the write-back at 3 of the 6 sites, and writes a masked copy at the other 3. It was not adopted.
On 6.12 to 6.18 and 7.1+, it cut processed by 0.3 to 1.5% over the copy form on option filters S1 to S6 and P1 to P3.
C1 to C3 were the same as with the copy form.
The growth that was measured is that of C2 with the form that masks R3 itself at all 6 sites.
The copy form was kept at all 6 sites so that no site needs its own argument about what reads R3 after the write-back.

## How to measure again

When `TestVerifierStats` runs as root, it prints one `VSTAT` line per filter and, at the end, a `VSTAT-BASELINE` line in the same form as a line of `verifierBaseline`.
On a local kernel, run:

```sh
sudo go test -count=1 -v -run TestVerifierStats ./pkg/kunai/dsltest
```

`scripts/test/privileged.py --kernel` runs it with `KUNAI_VERIFIER_STRICT=1`.
In that mode, a filter fails if its processed exceeds 1.5 times its value in `verifierBaseline`; a kernel or filter without a baseline value also fails.
The kernel key is the first two numbers of the release, so 7.3-rc4 and 7.3 use the same row.
Without `KUNAI_VERIFIER_STRICT=1`, as in the command above, the test only logs the comparison with the baseline and does not fail.

When a codegen change moves processed as intended, collect the `VSTAT-BASELINE` lines from the CI log or from `verifier_stats_kernel_*.log` in the `verifier-matrix-kernel-*` artifacts, and replace the matching rows of `verifierBaseline`.
Compare only processed and the state counts across kernels.

## How the counts changed across 6.x kernels

Between 6.1 and 6.12 as well, processed for the TCP option filters grew step by step.
The table shows `TestVerifierStats` run on intermediate images of ghcr.io/cilium/ci-kernels with the mask in place.
The values in parentheses are the actual image releases; most tags point to stable point releases.

| filter | 6.1 | 6.6 (6.6.155) | 6.7 (6.7.4) | 6.8-rc4 | 6.8 (6.8.10) | 6.9 (6.9.0) | 6.10 (6.10.13) | 6.11 (6.11.1) | 6.12 (6.12.107) |
|---|---|---|---|---|---|---|---|---|---|
| S1 | 2563 | 6621 | 3867 | 3864 | 6620 | 6212 | 9066 | 9102 | 9066 |
| P1 | 1540 | 3316 | 2019 | 2018 | 3315 | 4063 | 6834 | 6887 | 7002 |
| P2 | 997 | 1544 | 1125 | 1124 | 1543 | 1543 | 2543 | 2563 | 2543 |
| P3 | 962 | 1634 | 1262 | 1261 | 1633 | 1562 | 1543 | 1543 | 1543 |
| C1 | 11112 | 18177 | 16952 | 16951 | 18176 | 19439 | 19439 | 9872 | 9872 |

### Increases in 6.8 and 6.10

The TCP option filters grew by a factor of 1.4 to 1.7 from 6.8-rc4 to 6.8, attributed to commit `e9a8e5a587ca`, `bpf: check bpf_func_state->callback_depth when pruning states`.
Both the 6.8-rc4 to 6.8 difference and the 6.7.4 to 6.6.155 difference match the presence or absence of this commit.

The commit fixes a safety bug that merged bpf_loop callback states with states that had a different number of remaining iterations.
It was backported to 6.6.22 and 6.7.10, so 6.6.155 is close to 6.8, while the earlier 6.7.4 is lower.
It is a safety fix, so this growth is accepted.

From 6.9 to 6.10, only the TCP option filters grew again, by a factor of 1.5 to 1.7. The IPv4 option filter P3 and comparison filter C1 did not change.
Among v6.10 commits changing callback instruction tracking, the candidate whose mechanism fits is `138cc42c05d1`, `bpf/verifier: improve XOR and OR range computation`.
From this commit on, XOR with a non-constant register no longer yields an unknown result; the verifier computes the range from the tnum.
At callback entry, the cursor is XORed twice with a 1-byte salt to erase its range history, leaving knowledge of bit 8 and above intact.

So the salt and bound check were both set to 8 bytes, and the filters were measured.
P2 fell back from 2543 to 1572 on 6.12, about the same as on 6.9.
P1 and S6, which read a single option kind, grew by a factor of about 1.7 on 6.12 and shrank on 6.15 and later.
S1 to S5, which read several options, grew by a factor of about 1.6 from 6.12 to 6.18 and about 1.5 on 7.1 and later.
S1 fell only on 7.0, from 27916 to 23705.

The filters that grew are heavier than those that shrank, so the change was not adopted.
No bisect was done, so 138cc42c05d1 is not established as the cause.

### Reduction in 6.11 and measuring intermediate kernels

C1 roughly halved from 6.10 to 6.11.
This is attributed to `98d7ca374ba4`, `bpf: Track delta between "linked" registers`, which tracks constant offsets between linked registers, though not yet confirmed.

To measure an intermediate kernel in CI, add its tag to the bpf_load_test matrix, then run the following command without `KUNAI_VERIFIER_STRICT` instead of `privileged.py`:

```sh
vimto -sudo -kernel :TAG -- go test -count=1 -v -run TestVerifierStats ./pkg/kunai/dsltest
```

`privileged.py --kernel` accepts only known kernels and fails any kernel without a baseline.

## Open questions

We have not pinned down why part of the growth went away on 7.1.
The candidates whose mechanism fits are among the commits in v7.1 but not v7.0.
Each was confirmed present, but no bisect was done.

- 2cb27158adb3: poisons dead stack slots
- 7ca5f68cda07, be23266b4a08: track stack liveness in 4-byte units
- 6762e3a0bce5: func_instances per (callsite, depth)
- f1606dd0ac49, b254c6d816e5: prune statically dead branches

On 2026-10-08, a patch that fixes the pruning regression in bpf_loop callbacks was posted upstream.
Its subject is `bpf: Fix state pruning regression in bpf_loop() callbacks`, and it is #14273 in kernel-patches/bpf and series 1181930 in patchwork.
The patch lists f597664454bd in Fixes and removes the code in `clean_live_states()` that skips states whose read marks are not complete.
The patch description says it fixes a bug where callback states waiting for an SCC back edge do not clean dead stack slots, so pruning stops working.

The commit in Fixes, f597664454bd, landed in 7.0, so the patch cannot explain the growth on 6.x.
As of 2026-10-16, it is not in torvalds/linux.
On a kernel with this patch, we will measure the effect of the mask again.
