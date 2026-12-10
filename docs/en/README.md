# bpf-ninja documentation

bpf-ninja extracts the packets that a running BPF program handles and writes them as pcap-ng.
It attaches fentry and fexit to XDP, tc, cgroup-skb and netfilter programs without changing the target program. It records the packets the program received and the packets it finished processing together with its verdict.
You select packets with Kunai, a filter DSL.
Conditions can also refer to the headers inside a tunnel.
On an interface that has no XDP program, bpf-ninja itself becomes the XDP program.
The experimental `inject-run` feature, available on Linux x86-64 only, adds hooks to programs as a loader loads them, so that you can observe their map, helper and kernel-function calls.

## Choose where to start

For each goal, the table names the page to read first and the pages to read next.

| Goal | Read first | Read next |
|---|---|---|
| Check the requirements and capture your first packets | [Quick start and requirements](getting-started.md) | [Capture ICMP in an isolated environment](examples/capture-recipes.md) |
| Capture the packets of a running program | [Choose the capture point and the target](cli/capture.md) | [Output and capture completion](cli/output.md), [Capture completion and loss counters](../capture-lifecycle.md) |
| Write filter expressions | [Introduction to the Kunai filter DSL](dsl-introduction.md) | [bpf-ninja DSL usage guide](dsl-usage.md), [Check a filter without loading it](examples/inspect-filter.md) |
| Filter on function arguments and struct members | [Filter on arguments and members](arg-member-filter.md) | [Create and update set maps](cli/sets.md) |
| Observe map, helper and kernel-function calls | [Add hooks at load time with inject-run](inject-run.md) | [Observe program entry and helper and kernel-function calls](inject-call-and-capture.md), [Attach your own observer](inject-observers.md) |
| Look up the exact definition of a flag, an expression or a protocol | [All CLI commands and flags](cli/generated/commands.md) | [inject-run reference](inject-reference.md), [grammar](dsl-grammar.md), [type rules](dsl-types.md), [all bundled protocols](cli/generated/protocols.md) |
| Investigate a capture that does not start or records too few packets | [Narrow down capture problems](troubleshooting.md) | [Performance tuning](tuning.md) |
| Check the behavior on a real machine | [Manual tests](handtest.md) | [Privileged tests](../privileged-tests.md) |
| Read the implementation | [A guide to reading the implementation](architecture/README.md) | [Capture data path](capture-datapath.md), [compilation pipeline](dsl-internals.md) |
| Read the records of design decisions and measurements | [ADR index](adr/README.md) | [eBPF Workshop 2026 publication](../publications/ebpf_workshop_2026/README.md) |

The Japanese documentation starts at [bpf-ninja ドキュメント](../ja/README.md).
