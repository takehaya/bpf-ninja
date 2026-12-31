# ADRs (architecture decision records)

This directory records the architectural decisions of bpf-ninja.
It keeps both the decisions that were adopted and the options that were considered and rejected in one ledger.

We record adopted decisions so you can later trace why the code has the structure it does.
We record rejected options because they leave no trace in the code or in the commit history.
Without a record, someone (your future self included) would later walk the same path, take the same measurements, and reach the same conclusion.
The records prevent that repeated exploration.

For Kunai, see the [semantics decision log (D-NNN)](../spec/lean-decisions.md) for the rationale and [capabilities and limits](../dsl-support.md) for current behavior.

## What to write

Each record starts with a `Status:` line. Its value is one of:

- Adopted: the code is implemented according to this decision.
- Rejected: considered but not adopted.
- Superseded: adopted once, then replaced by a later decision. Note the number of the record that replaced it.

The body describes the change that was considered, its motivation, and the measured numbers with their conditions.
It also records the decision, its reasons, the trade-offs, and other directions that may matter later.
Decide by measurement, not by guesswork.

## Record measurements

When a measurement drives a decision, record the following so the same conditions can be compared later:

1. The claim under test, and what it does not yet cover.
2. The compiler tag or commit, the kernel, the hook, the hardware, the driver, and the traffic.
3. The baseline, the number of repetitions, the time window, the units, how values are aggregated, how spread is defined, and whether capture and export were on.
4. Cross-references among the publishable data, the scripts that were run, the results, and the PR or commit.
5. Which results can be recomputed from the saved data, and which need the real hardware.
6. Whether the result still applies to the current implementation, has not been re-verified, or has been replaced by another result.

If a condition was not recorded, say so; do not fill in numbers by estimate.
Keep hypotheses separate from measured results, and do not overwrite past results with new values.

## Naming

`NNNN-short-subject.md` (a sequence number plus kebab case).
Numbers follow the order in which records are added; gaps are allowed.

## Index

- [0001 Zero-copy flush in the fast reader](./0001-fast-reader-zero-copy-flush.md) (rejected): we tried removing the per-record payload copy, and throughput did not improve.
- [0002 Optimal core width for split-core capture](./0002-split-core-capture-optimal-width.md) (adopted): moving the readers onto dedicated cores removes contention, and capture peaks at about 1/4 of the cores.
- [0003 Masking the bpf_loop callback cursor](./0003-mask-bpf-loop-cursor.md) (adopted): from kernel 7.0, `TestSpecVectorsGenerated`, which loads filters with the TCP option walk, took about 4 times as long. We mask a copy of the cursor and write it back to let the states merge.
- [0004 Hiding loop-entry values with packet bytes](./0004-hide-loop-entry-values.md) (adopted): since Linux 6.17 the verifier sees through the double negation that hid the values a `bpf_loop` starts from. A filter with several walks was refused after a million instructions. XORing each value twice with packet bytes hides it again.

## Other decision records

[The Lean D-NNN log](../spec/lean-decisions.md) is a separate ledger for open points in the semantics.
Its numbers and statuses are not merged with these.
[Overall structure and module map](../architecture/README.md) shows how the records relate to the implementation.
