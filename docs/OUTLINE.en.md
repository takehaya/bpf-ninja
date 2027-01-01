# bpf-ninja documentation outline

<!--
This outline has the same parts, chapters and entries, in the same order, as
docs/OUTLINE.md: the n-th entry here is the English page of the n-th entry
there. An entry may name a file that does not exist yet; the site then shows
a page that links to the Japanese page.
-->

[Introduction](docs/en/README.md)

## Part 1: Usage

### 1. Installation and basic use

- [Quick start and requirements](docs/en/getting-started.md) | Build the binary, check a filter offline and find capture requirements
- [Test captures in isolated network namespaces](docs/en/examples/netns-capture.md) | Run six checks on ICMP traffic, filters and output in a disposable VM
- [Test XDP capture manually](docs/en/handtest.md) | Build a test program to check entry and exit, subprograms, tail calls and argument filters
- [All CLI commands and flags](docs/en/cli/generated/commands.md) | Generated reference of commands and flags
- [Release history](docs/en/releases.md) | New features and changed behavior in each release

### 2. Packet capture and counting

Packet capture saves the packets that match a filter, before and after a BPF program runs, so that you can read their contents. [Choose the capture point and the target](en/cli/capture.md) covers where to capture, and [Output formats, shards, merge and size limits](en/cli/output.md) covers the files.

Saving packets does not fit every situation. With heavy traffic the file keeps growing, and packets go missing when the reader falls behind. To learn how many packets were dropped, or which port is busiest, you still have to aggregate the file afterwards.

Use `--stat` in those cases. It counts matching calls and bytes in the kernel without saving packets. Add `-w` to save them as well. See [Count calls and bytes](en/cli/stat.md) for the options and [Common counting recipes](en/examples/stat-recipes.md) for examples by goal.

- [Choose the capture point and the target](docs/en/cli/capture.md) | Choose a mode and identify target programs and functions for each hook
- [Count calls and bytes](docs/en/cli/stat.md) | Count matching calls and bytes in a BPF map with `--stat`, and read the table, the row states and the JSON Lines
- [Capture packets that match at entry and exit](docs/en/cli/gated-capture.md) | Compare the same packet before and after processing and select records with `--emit`
- [Filtering on arguments and struct members](docs/en/arg-member-filter.md) | Comparing integer arguments and pointer members with `--arg-filter` and `--arg-echo`
- [Create and update set maps](docs/en/cli/sets.md) | Create a map for `@set`, add or remove keys and change its capacity
- [Output formats, shards, merge and size limits](docs/en/cli/output.md) | Choose pcap-ng or raw output, split by tag and limit output size
- [Capture completion and loss counters](docs/capture-lifecycle.md) | Reading `capture status` and what happens when a capture stops

### 3. Bytecode injection (inject-run) <!-- page: part1-ch4 -->

- [Add hooks at load time with inject-run](docs/en/inject-run.md) | Listing the calls, writing rules, adding hooks and loading
- [Observing program entry and calls](docs/en/inject-call-and-capture.md) | Program entry, tail calls, call hooks, and how to read `ret` and `arg`
- [Capture packets at a generated hook](docs/en/inject-hook-capture.md) | Capturing at a hook, `--site`, `--record`, and following reloaded programs
- [Attaching your own observer](docs/en/inject-observers.md) | Counting with fentry observers, adding CPU IDs and measuring elapsed time
- [Map types from a loader ELF](docs/en/inject-map-types.md) | Supplying types for maps that have no BTF
- [Diagnostics, checks and limits](docs/en/inject-operations.md) | Diagnostics on stderr, behavior on failure, checks, syscall stops, limits and kernel requirements
- [inject-run reference](docs/en/inject-reference.md) | Command line, rule keys, stack floor, hook names, hooks file, lookups file and map listing

### 4. Example recipes, operation and troubleshooting <!-- page: part1-ch5 -->

- [Common capture recipes](docs/en/examples/capture-recipes.md) | Filter by port, source address or XDP verdict, then display or save the results
- [Common counting recipes](docs/en/examples/stat-recipes.md) | Count packets and bytes, group by XDP verdict or port, inspect sizes and print JSON
- [Filters for tunnels and stacked headers](docs/en/examples/tunnel-filters.md) | Check inner VXLAN and GTP-U headers and capture traffic with VLAN or MPLS headers
- [Update a set during a capture](docs/en/examples/runtime-sets.md) | Change the ICMP filter during capture and finalize files by tag
- [Check a filter without loading it](docs/en/examples/inspect-filter.md) | Inspect the syntax and generated instructions with `--dsl-help` and `--dump-asm`
- [Convert and merge saved output](docs/en/examples/offline-output.md) | Convert raw dumps to pcap-ng with `convert` and combine per-tag shards with `merge`
- [Reduce losses and tune throughput](docs/en/tuning.md) | Locate losses and tune reader and output settings
- [Narrow down capture problems](docs/en/troubleshooting.md) | Diagnose startup failures, empty captures and incomplete output
- [Functions missing from a loaded program](docs/en/attach-troubleshooting.md) | Diagnose `Subprog` errors and check availability across several targets

## Part 2: Kunai

- [Introduction to the Kunai filter DSL](docs/en/dsl-introduction.md) | What the DSL is for, a short tour of the syntax, what it compiles to, and what to read next

### 1. Writing filters <!-- page: part1-ch3 -->

- [Writing filter expressions with examples](docs/en/dsl-usage.md) | Syntax of packet filter expressions, with examples
- [All bundled protocols](docs/en/cli/generated/protocols.md) | Generated list of the bundled `.p4` protocol definitions
- [Writing a custom protocol (p4lite vocabulary)](docs/en/dsl-vocab-authoring.md) | How to add a `.p4` protocol definition

### 2. Grammar and semantics

- [Kunai capabilities and limits](docs/en/dsl-support.md) | Headers, operators, capture limits and the scope of Lean verification
- [Filter and p4lite grammar](docs/en/dsl-grammar.md) | Grammar of filter expressions and of the p4lite vocabulary
- [Type rules, operations and errors](docs/en/dsl-types.md) | The type system, literals, operation rules, fit checks, type errors and implementation coverage
- [Formal semantics of the Kunai DSL](docs/en/dsl-semantics.md) | Abstract syntax, typing rules, operational semantics, the parser machine semantics and the link to the implementation

### 3. Using Kunai from Go

- [Kunai Go library API](pkg/kunai/README.md) | The API for using `pkg/kunai` as a Go library
- [Kunai host ABI reference](docs/en/host-abi-reference.md) | What a host passes to the compiler and gets back, and the register and stack contract

### 4. Compiler internals and testing <!-- page: part3-ch2 -->

- [Compiler overview](docs/en/dsl-internals.md) | From a filter expression to BPF instructions, with links to each stage
- [Lexing and parsing](docs/en/dsl-parser.md) | Tokens, operator precedence and the syntax tree
- [Name resolution and IR](docs/en/dsl-resolver.md) | Labels, type checks and field references
- [Code generation](docs/en/dsl-codegen.md) | Registers, stack layout and bounds checks
- [Conditions and short-circuit evaluation](docs/en/dsl-conditions.md) | Brackets, `where`, `any` and `all`
- [Variable-length headers](docs/en/dsl-walk.md) | Repetition, `bpf_loop` and parser states
- [Code generation limits and capture length](docs/en/dsl-limits.md) | Supported forms and resource limits, `MaxCapLen` and `FilterMinPrefix`
- [The vocabulary loader and the test infrastructure](docs/en/internals/kunai-vocab-and-testing.md) | Loading `.p4` files, p4lite and p4c-check, dsltest and the spec vectors
- [Why the vocabulary uses P4-16](docs/en/kunai-overview-article.md) | Why a subset of P4-16 was chosen to describe protocols
- [Accumulator for several TCP options](docs/en/dsl-multi-option-accumulator.md) | Evaluating conditions on several TCP options in a single pass
- [Kunai filter benchmark methodology](docs/en/dsl-benchmark.md) | How the cost of filter evaluation is measured and reproduced

## Part 3: Internal docs

### 1. Architecture and data path

- [Overall structure and module map](docs/en/architecture/README.md) | How capture and inject-run are built, and which code does what
- [Capture data path and ringbuf output](docs/en/capture-datapath.md) | Implementation details from the kernel through the ringbuf to the writers
- [Helpers that generated observers may call](docs/en/observer-helpers.md) | The helpers allowed in the tracing programs of capture and `--arg-echo`, and what the check covers

### 2. Bytecode injection, validation and tests <!-- page: part3-ch3 -->

- [How pkg/inject rewrites a program](docs/en/internals/inject-pipeline-and-abi.md) | Finding and selecting sites, inserting instructions, hook kinds and ABI, stack slots and the call table
- [Library API that observes a u32 value](docs/en/typed-injection.md) | The request of `inject.Transform`, what the caller certifies, the inserted instructions, the output and the refusals
- [How pkg/syscallhook intercepts a load](docs/en/internals/syscallhook-supervisor.md) | ptrace and seccomp stops, the steps of one BPF_PROG_LOAD, fallbacks, the hooks file and the follow hold
- [How a rewrite is checked](docs/en/internals/injection-verification.md) | The equivalence claim, pkg/injectcheck, the region validator, the Dafny proof and what is trusted
- [Independent checker (pkg/injectcheck)](pkg/injectcheck/README.md) | How transformed programs are checked independently, and the certificate format

## Part 4: ADRs, investigations and research

### 1. ADRs (records of design decisions)

- [ADR index and process](docs/en/adr/README.md) | List of design decision records and their rules
- [ADR 0001: zero-copy flush in the fast reader](docs/en/adr/0001-fast-reader-zero-copy-flush.md) | A zero-copy flush for the reader, and why it was rejected
- [ADR 0002: optimal split-core width](docs/en/adr/0002-split-core-capture-optimal-width.md) | The decision on the parallel width of split-core capture
- [ADR 0003: masking the bpf_loop cursor](docs/en/adr/0003-mask-bpf-loop-cursor.md) | Masking the `bpf_loop` cursor to satisfy the verifier
- [ADR 0004: hiding loop-entry values](docs/en/adr/0004-hide-loop-entry-values.md) | Hiding the values a `bpf_loop` starts from to satisfy the verifier
- [Kunai semantics decision log (D-NNN)](docs/en/spec/lean-decisions.md) | Decisions on semantics, and differences between the Lean spec and the Go implementation

### 2. Investigating high load

- [Why attach hangs under heavy traffic, and the fix](docs/en/attach-under-load-rcu-finding.md) | Notes on attach behavior under heavy load and on RCU

### 3. Research material and talks

- [eBPF Workshop 2026 publication](docs/publications/ebpf_workshop_2026/README.md) | The fixed version of the published paper and its reproduction artifacts

### 4. Trivia

- [The stories behind the icons and mascot](docs/en/icon-trivia.md) | Aubergine's fishing line, the two hooks in the bpf-ninja logo and the sweet that inspired Kunai's colors
