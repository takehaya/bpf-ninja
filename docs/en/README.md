<div class="docs-home">
<div class="docs-hero">

<div class="mascot-story">

[<img src="../../docs/icons/mascot/bpf-ninja-mascot-transparent-512.png" width="240" alt="">Icon trivia](icon-trivia.md)

</div>

# bpf-ninja <span>documentation</span>

Capture packets before and after a running BPF program processes them, and save its verdict in pcap-ng.
When saving every packet is too much or you only need numbers, `--stat` counts matching calls and bytes in the kernel.
Works across 11 network and tunnel hook kinds without changing the target program.

[Quick start](getting-started.md)
[CLI reference](cli/generated/commands.md)

</div>

## Choose where to start

<div class="guide-grid">

- <i class="fa fa-exchange" aria-hidden="true"></i> [Common capture recipes](examples/capture-recipes.md)\
  Find a command to filter by source address, port or XDP verdict.
- <i class="fa fa-bar-chart" aria-hidden="true"></i> [Common counting recipes](examples/stat-recipes.md)\
  Count matching packets and bytes or group by verdict and port with `--stat`, without saving packets.
- <i class="fa fa-filter" aria-hidden="true"></i> [Write a filter](dsl-introduction.md)\
  Use Kunai to match ports or headers inside a tunnel.
- <i class="fa fa-code-fork" aria-hidden="true"></i> [Trace calls](inject-run.md)\
  Observe map operations and function calls with inject-run, an experimental feature for Linux x86-64.
- <i class="fa fa-wrench" aria-hidden="true"></i> [Troubleshoot a capture](troubleshooting.md)\
  Find out why a capture fails to start or records fewer packets than expected.

</div>

## Examples and reference

### Packet capture and counting

- [Test captures in isolated network namespaces](examples/netns-capture.md)
- [Test XDP capture manually](handtest.md)
- [Choose the capture point and the target](cli/capture.md)
- [Count calls and bytes](cli/stat.md)
- [Common counting recipes](examples/stat-recipes.md)
- [Capture packets that match at entry and exit](cli/gated-capture.md)

### Output and performance

- [Output formats, shards, merge and size limits](cli/output.md)
- [Convert and merge saved output](examples/offline-output.md)
- [Capture completion and loss counters](../capture-lifecycle.md)
- [Reduce losses and tune throughput](tuning.md)

### Filters

- [Filter syntax and examples](dsl-usage.md)
- [Check a filter without loading it](examples/inspect-filter.md)
- [Filters for tunnels and stacked headers](examples/tunnel-filters.md)
- [Bundled protocols](cli/generated/protocols.md)

### Function arguments and sets

- [Filter on arguments and struct members](arg-member-filter.md)
- [Create and update set maps](cli/sets.md)
- [Update a set during a capture](examples/runtime-sets.md)

### Kunai specification

- [Kunai capabilities and limits](dsl-support.md)
- [Grammar](dsl-grammar.md)
- [Type rules](dsl-types.md)
- [Formal semantics and Lean proofs](dsl-semantics.md)

### inject-run

- [Observe program entry and function calls](inject-call-and-capture.md)
- [Attach your own observer](inject-observers.md)
- [Command and rule reference](inject-reference.md)

## Implementation and testing

### Architecture

- [Guide to the implementation](architecture/README.md)
- [Capture data path](capture-datapath.md)
- [Kunai Go library API](../../pkg/kunai/README.md)
- [Compilation pipeline](dsl-internals.md)

### Tests and design decisions

- [Privileged tests](../privileged-tests.md)
- [Architecture decision records](adr/README.md)
- [eBPF Workshop 2026 publication](../publications/ebpf_workshop_2026/README.md)

</div>

[日本語ドキュメント](../ja/README.md)
