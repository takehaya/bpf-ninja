<div class="docs-home">
<div class="docs-hero">

<img src="../../docs/icons/mascot/bpf-ninja-mascot-transparent-512.png" width="240" alt="">

# bpf-ninja <span>documentation</span>

Capture packets before and after a running BPF program processes them, and save its verdict in pcap-ng.
Works with XDP, tc, cgroup-skb and netfilter without changing the program.

[Quick start](getting-started.md)
[CLI reference](cli/generated/commands.md)

</div>

## Choose where to start

<div class="guide-grid">

- <i class="fa fa-exchange" aria-hidden="true"></i> [Capture packets](cli/capture.md)\
  Choose a program and capture packets at entry, at exit or at both points.
- <i class="fa fa-filter" aria-hidden="true"></i> [Write a filter](dsl-introduction.md)\
  Use Kunai to match ports or headers inside a tunnel.
- <i class="fa fa-code-fork" aria-hidden="true"></i> [Trace calls](inject-run.md)\
  Observe map operations and function calls with inject-run, an experimental feature for Linux x86-64.
- <i class="fa fa-wrench" aria-hidden="true"></i> [Troubleshoot a capture](troubleshooting.md)\
  Find out why a capture fails to start or records fewer packets than expected.

</div>

## Examples and reference

### Packet capture

- [Capture ICMP in an isolated network namespace](examples/capture-recipes.md)
- [Output formats and shutdown](cli/output.md)
- [Capture completion and loss counters](../capture-lifecycle.md)
- [Performance tuning](tuning.md)

### Filters

- [Filter syntax and examples](dsl-usage.md)
- [Check a filter without loading it](examples/inspect-filter.md)
- [Filter on arguments and struct members](arg-member-filter.md)
- [Create and update set maps](cli/sets.md)

### Kunai specification

- [Grammar](dsl-grammar.md)
- [Type rules](dsl-types.md)
- [Bundled protocols](cli/generated/protocols.md)

### inject-run

- [Observe program entry and function calls](inject-call-and-capture.md)
- [Attach your own observer](inject-observers.md)
- [Command and rule reference](inject-reference.md)

## Implementation and testing

### Architecture

- [Guide to the implementation](architecture/README.md)
- [Capture data path](capture-datapath.md)
- [Compilation pipeline](dsl-internals.md)

### Tests and design decisions

- [Manual tests](handtest.md)
- [Privileged tests](../privileged-tests.md)
- [Architecture decision records](adr/README.md)
- [eBPF Workshop 2026 publication](../publications/ebpf_workshop_2026/README.md)

</div>

[日本語ドキュメント](../ja/README.md)
