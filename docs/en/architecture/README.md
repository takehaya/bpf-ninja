# Find your way around the structure and the code

This page describes the current implementation in the order in which data flows through it. It also lists, for each subject, the code that implements it and the documents that describe it.

## The overall structure

In a capture, `cmd/bpf-ninja` finds the target. `internal/program` then compiles the filter and attaches the program.
In Figure [-@fig:arch-capture-overview], arrows show calls and generation, and labeled arrows show data flow.

![Overall structure of the capture path](../../figures/svg/arch-capture-overview.svg){#fig:arch-capture-overview width=150mm}

`internal/program` compiles the filter with `pkg/kunai` to match what the hook kind can do. It attaches the generated tracing program to a function of the target program with fentry or fexit.
With `--mode xdp`, bpf-ninja attaches its program to the netdev as an XDP program.
`internal/capture` reads the records that the program writes to the ringbuf. `internal/output` writes pcapng to a file when you give `-w`, and to standard output otherwise.

In inject-run, observation hooks are added to the programs that the loader itself loads. The capture described above then attaches to those hooks.
In Figure [-@fig:arch-inject-overview], arrows show calls, generation and attaches; labeled arrows show data flow; and dotted lines show what the user does.

![Overall structure of inject-run and how a capture works with it](../../figures/svg/arch-inject-overview.svg){#fig:arch-inject-overview width=150mm}

`pkg/syscallhook` starts the loader under ptrace and uses a seccomp filter to stop it only at the `BPF_PROG_LOAD` and `BPF_BTF_LOAD` commands of `bpf(2)`.
For a program that matches a rule, `pkg/inject` adds the observation hooks, and the program is loaded inside the loader's process.
`pkg/inject` uses `internal/ctxflow` to prove where the context comes from, `internal/hookabi` for the BTF decl tags of the hooks, and the generated output of `tools/helpergen` for the table of callees.
`pkg/injectcheck` checks the replacement instruction sequences just before the load.
With `--validate-regions`, `tools/regionval`, whose core has a soundness proof in Dafny, checks them as well.
Programs that match no rule are loaded unchanged.
If the injection or a check fails, the original program is loaded unless `--fail-closed` is given.
With `--hooks-json`, `cmd/bpf-ninja` writes the `prog_id` and the hook names to the file given to `--hooks-json`; pass them to `-p` and `--func`.

When a capture starts, it attaches observers only to the programs the user named.
After that, it follows new programs of the same kind (XDP, tc, cgroup-skb or netfilter) that have the same hook, using the notifications from inject-run and watching program IDs.
It does not add a follower to a program that already has another tracing link.
The capture holds `/run/bpf-ninja/follow.lock` until its attaches finish, and waits at most one second to acquire it.
Captures in different mount namespaces do not share this lock.
inject-run keeps the loader stopped until the captures it notified through `internal/follow` have finished. It holds that load for at most one second, counting all captures together, so the observers can attach before the loader uses the new program. After that the load continues, and the capture reports the attach as late.
[Capturing packets at a generated hook](../inject-hook-capture.md) describes what the capture does.

Three pages describe the internals of inject-run:

- [How pkg/inject rewrites a program](../internals/inject-pipeline-and-abi.md) covers finding and selecting sites, inserting instructions, the hook ABI and stack slots.
- [How pkg/syscallhook intercepts a load](../internals/syscallhook-supervisor.md) covers ptrace and seccomp, the steps of one `BPF_PROG_LOAD`, the paths taken on failure, the hooks file and the follow hold.
- [How a rewrite is checked](../internals/injection-verification.md) covers the equivalence claim, `pkg/injectcheck`, `tools/regionval`, the Dafny proof and what is trusted without proof.

## Find the code from the CLI to the output

| Subject | Code | Description and contract |
|---|---|---|
| Arguments and target discovery | [cmd/bpf-ninja](../../../cmd/bpf-ninja/), [internal/attach](../../../internal/attach/) | [capture guide](../cli/capture.md), [supported hooks](../cli/capture.md#specify-the-target) |
| Map use per function and whether a site can be injected | [listmaps.go](../../../cmd/bpf-ninja/listmaps.go), [mapuse.go](../../../internal/attach/mapuse.go) | [from listing the map calls to capturing](../inject-run.md) |
| Observation hook injection before the load | [pkg/inject](../../../pkg/inject/) | [rewrite steps and hook ABI](../internals/inject-pipeline-and-abi.md), [observing map operations](../inject-run.md), [hook kinds and the hooks file](../inject-reference.md), [library API that observes a u32 value](../typed-injection.md) |
| Proof of the context | [internal/ctxflow](../../../internal/ctxflow/) | [rewrite steps and hook ABI](../internals/inject-pipeline-and-abi.md) |
| BTF decl tags of the hooks | [internal/hookabi](../../../internal/hookabi/) | [hook ABI and decl tags](../internals/inject-pipeline-and-abi.md) |
| Generating the helper table | [tools/helpergen](../../../tools/helpergen/) | [callee table and tools/helpergen](../internals/inject-pipeline-and-abi.md) |
| Starting an unmodified loader and injecting at load time | [inject-run CLI](../../../cmd/bpf-ninja/inject_run.go), [pkg/syscallhook](../../../pkg/syscallhook/) | [intercepting a load](../internals/syscallhook-supervisor.md), [syscall stops, checks and limits](../inject-operations.md), [inject-run reference](../inject-reference.md) |
| Coordinating loads with captures | [internal/follow](../../../internal/follow/) | [holding a load until the capture attaches](../internals/syscallhook-supervisor.md) |
| Independent check just before the load | [pkg/injectcheck](../../../pkg/injectcheck/), [cmd/inject-check](../../../cmd/inject-check/) | [how a rewrite is checked](../internals/injection-verification.md), [pkg/injectcheck README](../../../pkg/injectcheck/README.md) |
| Region validator and Dafny proof | [tools/regionval](../../../tools/regionval/), [dafny](../../../tools/regionval/dafny/) | [how a rewrite is checked](../internals/injection-verification.md), [regionval README](../../../tools/regionval/README.md) |
| What each hook kind can do, and the packet layout | [internal/hook](../../../internal/hook/), [host adapters](../../../pkg/kunai/host/) | [host ABI](../host-abi-reference.md) |
| From syntax to typed IR | [parser](../../../pkg/kunai/parser/), [resolve](../../../pkg/kunai/resolve/), [ir](../../../pkg/kunai/ir/) | [grammar](../dsl-grammar.md), [type rules](../dsl-types.md) |
| Protocol definitions and loading them | [protocols](../../../pkg/kunai/protocols/), [vocab](../../../pkg/kunai/vocab/) | [writing a vocabulary](../dsl-vocab-authoring.md), [vocabulary loader and tests](../internals/kunai-vocab-and-testing.md) |
| eBPF instructions and the host ABI | [codegen](../../../pkg/kunai/codegen/), [internal/program](../../../internal/program/) | [compiler pipeline](../dsl-internals.md), [host ABI](../host-abi-reference.md), [option accumulator](../dsl-multi-option-accumulator.md) |
| Ringbuf and reader | [internal/capture](../../../internal/capture/) | [capture data path](../capture-datapath.md) |
| Writers, merge and completion | [internal/output](../../../internal/output/), [CLI lifecycle](../../../cmd/bpf-ninja/) | [capture lifecycle](../../capture-lifecycle.md) |
| Regression tests and the formal model | [dsltest](../../../pkg/kunai/dsltest/), [Lean](../../../spec/lean/) | [vocabulary loader and tests](../internals/kunai-vocab-and-testing.md#3-use-the-test-infrastructure), [privileged tests](../../privileged-tests.md), [Lean README](../../../spec/lean/README.md) |

## Articles and specifications

[Why the vocabulary uses P4-16](../kunai-overview-article.md) explains how protocol knowledge came to be written this way.
The compiler internals are in [the compiler pipeline](../dsl-internals.md), [the host ABI](../host-abi-reference.md) and [the vocabulary loader and tests](../internals/kunai-vocab-and-testing.md).
For the expressions that are supported, read the grammar and the type rules; for what works, check the implementation and the regression tests of the same version.
ABI constants, the library API and build steps have their authoritative text next to the code they describe.
Cross-cutting documents do not copy them elsewhere.

## Design decisions

The [ADR index](../adr/README.md) records decisions that were accepted, rejected or superseded.
Numbers and locations stay fixed. When a decision is superseded, its conclusion is not rewritten; a reference to the decision that replaces it is added.

| Record | Status | Read it with this in mind |
|---|---|---|
| [0001 zero-copy flush](../adr/0001-fast-reader-zero-copy-flush.md) | Rejected | A decision for the reader ownership and the measurement conditions of its time |
| [0002 split-core width](../adr/0002-split-core-capture-optimal-width.md) | Accepted | Measured with 64 logical CPUs, an E810, 128B packets and cpumap load; not the best value for every environment |
| [0003 callback cursor mask](../adr/0003-mask-bpf-loop-cursor.md) | Accepted | A decision for the kernel and the verifier problem it describes |

The `D-NNN` entries of [Lean Decisions](../../../spec/lean/DECISIONS.md) are a separate log that tracks open points of the semantics and differences between Go and Lean.
Statuses in the Lean log, such as proposed or approved, keep their meaning in that log.
They are not converted to ADR statuses, and the numbers are not merged.
Lean models the DSL and the parser machine; it does not prove eBPF instruction semantics, codegen correctness or the verifier as a whole.

## Keep the documents in step with changes

- When you change the behavior of the CLI, update the usage pages and the regression tests that cover it.
- When you change an ABI or an output contract, check the definition next to the code and the matching parts of the cross-cutting documents.
- When you change the reason for a design, record how it relates to the existing ADRs.
- When a measurement supports a decision, record the items that [the ADR index](../adr/README.md) asks for.

[Introduction to the Kunai filter DSL](../dsl-introduction.md) · [Repository README](../../../README.md)
