# Read the Kunai vocabulary loader and test infrastructure

This page describes the internals of the loader that turns a `.p4` vocabulary into `ProtocolSpec`s, and the test infrastructure that checks the Kunai compiler.
It is for developers who change the loader, developers who add a new kind of declaration to the vocabulary, and anyone who checks a compiler change with tests.
The conventions for people who write `.p4` files, and how to deal with their errors, are in [`dsl-vocab-authoring.md`](../dsl-vocab-authoring.md) and are not repeated here.
How the compiler uses the `ProtocolSpec`s that the loader builds is in [Read the Kunai compiler pipeline](../dsl-internals.md).

## 1. Overview

The vocabulary passes two stages of checks to become `ProtocolSpec`s, which the resolver and codegen read.
CI also runs a check with a real P4 compiler and a comparison with the Lean specification.
Figure [-@fig:kunai-vocab-load] shows the path from a `.p4` file to a `ProtocolSpec`, and what reads the result.

![The path that loads a .p4 vocabulary, and where the result is used](../../figures/svg/kunai-vocab-load.svg){#fig:kunai-vocab-load width=140mm}

| Part of the figure | Content |
|---|---|
| 1 `p4lite.Parse` | The first stage of checks. Checks the syntax as a subset of P4-16 and returns a `*p4lite.File`. |
| 2 build and check the spec | The part of the second stage done per file. `loadFile` checks the naming conventions, the shape of the parser machine and the capacities, and builds the `ProtocolSpec`. |
| 2 checks across files | The part of the second stage done after all files are read. `vocab.Load` looks for duplicate protocol names, the fields that annotations refer to, and dispatch collisions. |
| `map[string]*vocab.ProtocolSpec` | The result of `vocab.Load`. `dslvocab.Bundled` keeps the result for the bundled vocabulary. |
| `resolve`, `codegen` | Read the specs when compiling a filter. |
| `WriteProtocolCatalogue`, `WriteProtocolHelp` | Produce the output of `--dsl-help` and `protocols.md`. |
| `vocab2lean` | Produces `VocabData.lean` of the Lean specification, through `make lean-vocab`. |
| `make p4c-check` | Reads the `.p4` files without the loader and checks with `p4test --parse-only` that they are valid P4-16. |

| Mechanism | Location | Section |
|---|---|---|
| p4lite syntax checks | `pkg/kunai/vocab/p4lite` | §2.3 |
| Loader order and checks | `pkg/kunai/vocab/loader.go` | §2.1, §2.4 |
| Building the parser machine | `pkg/kunai/vocab/parser_machine.go` | §2.5 |
| Reading annotations | `pkg/kunai/vocab/header_annotations.go`, `loader.go` | §2.6 |
| Stack capacity checks | `pkg/kunai/vocab/model.go` | §2.7 |
| Files generated from `.p4` | `spec/lean/gen/vocab2lean`, `TestDocumentation` in `cmd/bpf-ninja` | §2.8 |
| Relation to P4-16 and `make p4c-check` | `scripts/p4c-check.sh`, `docker/p4c-check`, `.github/workflows/p4c-check.yml` | §2.9 |
| Tests that run without root | `pkg/kunai/...` | §3.1 |
| Tests that run packets | `pkg/kunai/dsltest` | §3.2 |
| Instruction golden files | `pkg/kunai/dsltest/golden_test.go` | §3.3 |
| Lean spec vectors | `spec/lean`, `pkg/kunai/dsltest/spec_vectors_test.go` | §3.4, §3.5 |
| Verifier work | `pkg/kunai/dsltest/verifier_stats_test.go` | §3.6 |
| Load tests on a kernel | `internal/program`, `scripts/test/privileged.py` | §3.7 |

## 2. Load the vocabulary

This section describes how `vocab.Load` reads `.p4` files, checks them and builds `ProtocolSpec`s.

### 2.1 The order of Load and loadFile

`vocab.Load(fsys, root)` reads only the `.p4` files directly under `root`, in name order.
It does not read subdirectories.
`dslvocab.Bundled` reads the bundled vocabulary by passing `protocols.FS`.

`Load` first collects into `knownProtos` the file names without their extension, lowercased.
This set is used to decide whether the parent named in a const is a real protocol.
It then calls `loadFile` for each file.

`loadFile` works in this order:

1. `p4lite.Parse` reads the file as syntax.
2. It takes the protocol name from the file name, and `findPrimaryHeader` looks for the primary header `<name>_h`. Duplicate header names are refused here too.
3. `classifyConsts` classifies the consts. §2.4 describes this.
4. `buildParseStateMachine` turns the parser block into a state machine. §2.5 describes this.
5. `buildFlagTriggers` pairs `OPT_TRIGGER_<NAME>` with `OPT_LEN_<NAME>`.
6. `readHeaderAnnotations`, `readParserOptionSegment`, `readParserOptionRegion` and `readParserParamLayouts` read the annotations.
7. `loadStackCounts` decides how the number of elements of each stack is found, calling `readParserParamCounts` for `@kunai_stack_count` and `deriveStackCountsFromCounters` otherwise.
8. It assembles the `ProtocolSpec`, and `resolveStackLayouts` decides the positions of stacks that are only declared.
9. `validateLoadedSpec` checks the assembled spec.
10. `computeSelfValidating` and `computeRequires` compute and store whether the protocol validates itself and which primary fields that self-validation checks. The resolver uses the former to choose `DispatchSelfValidating`, and codegen uses the latter to check whether an optional layer is present.

After reading all files, `Load` runs the checks across files:

- It refuses two files with the same protocol name.
- `resolveHeaderWritebackTargets` checks the fields that `@kunai_writeback` writes back to.
- `validateDispatchRequiredMasks` checks the fields and masks of `@kunai_dispatch_require` against the parent header.
- `checkDispatchCollisions` checks that no two children claim the same value of the same parent field.

The assembled `ProtocolSpec` is defined in `vocab/model.go`.
The resolver and codegen mostly read these fields:

| Field | Content |
|---|---|
| `Name`, `HeaderName`, `Fields` | The protocol name, the name of the primary header, and the primary fields in order. |
| `Consts` | The classified dispatch consts. `SelectDispatchConst` looks them up by parent name. |
| `MaxDepth`, `ChainEnd` | `<SELF>_MAX_DEPTH` and `<SELF>_CHAIN_END_<FIELD>`. `ChainDepth` returns `DefaultMaxDepth` when `MaxDepth` is 0. |
| `FlagTriggers`, `FlagsByteOffset` | The optional fields that flags decide, in order, and the position of the flags byte. |
| `ParseStateMachine` | The state machine of the parser block. nil for a trivial parser block. |
| `HeaderAnnotations`, `StackLayouts`, `StackCounts` | The values read from annotations, and how the positions and element counts of stacks are found. |
| `OptionSegment`, `OptionRegionFault` | The name of the second part of a path that refers to an option, and how failures inside the region are handled. |
| `File`, `Source` | The whole p4lite AST, and the file path used in errors. |

`HasVariableLayout` is true for protocols with a parser machine or flag triggers, and codegen uses it to decide whether a child's dispatch is read from the layer-entry slot.

### 2.2 Tell the two stages of checks apart

The vocabulary is checked in two stages: the syntax check by p4lite, and the shape and meaning check by the loader.

| Stage | Function | What it checks | Example errors |
|---|---|---|---|
| First | `p4lite.Parse` | Whether the file is written in the subset of P4-16: declarations, statements, how selects and integers are written, and the range of widths. | `p4lite does not support "action"`, `expected 'state' or 'ParserCounter' in parser body` |
| Second | `vocab.Load` | Whether what is written has a shape that the loader and codegen can handle: naming conventions, the shape of the parser machine, capacities, and collisions across files. | `missing primary header`, `parser blocks declared; MVP supports at most one`, `the parser can push N entries onto X but it holds M` |

Some files pass the first stage and are refused in the second.
A file with two parser blocks, or one that extracts a header not aligned to a byte boundary, can be read by p4lite but is refused by the loader.
`vocab.Load` calls `p4lite.Parse` internally, so errors from the first stage are returned unchanged as well.

p4lite is designed so that everything it accepts is also valid P4-16.
For the bundled `.p4` files, `make p4c-check` in §2.9 checks this in CI.

### 2.3 The syntax that p4lite accepts

p4lite is a hand-written recursive-descent parser in `pkg/kunai/vocab/p4lite`.
`lexer.go` splits the input into tokens, `parser.go` builds a `File`, and `types.go` defines the types.

| Position | What it accepts |
|---|---|
| Top level | `header`, `const`, `extern`, `parser`, and annotations of the form `@name[k=v, ...]` |
| Header fields | `bit<N> name;`, with N from 1 to 2048. |
| const | `const bit<N> X = <int>;` with N from 1 to 64, or `const bool X = true;` or `false`. The value must fit the width. |
| extern | `extern <Name> { ... }`; the body is skipped by matching braces only. |
| Parser parameters | `packet_in pkt`, `out H name`, `out H[N] name`; each parameter can have annotations before it. |
| Parser body | `state`s, and counter declarations with `ParserCounter() name;`. |
| State statements | `obj.extract(x)`, `obj.extract(x.next)`, `obj.advance(...)`, `counter.set(...)`, `counter.decrement(...)` |
| Transitions | `accept`, `reject`, a state name, `select(...) { ... }` |
| Select keys | A field path, `pkt.lookahead<bit<N>>()`, `counter.is_zero()` |
| Select cases | Integers, names of consts in the same file, `_`, `true` and `false`, tuples of these, `default` |
| Integers | Decimal and hexadecimal with `0x`. `010` is decimal 10. |

`advance` accepts only three forms:
an integer literal; the field form `((bit<N>)(hdr.<F> - K)) << S` or `((bit<N>)(hdr.<F> & MASK)) << S`; and the lookahead form `((bit<N>)pkt.lookahead<bit<M>>()[hi:lo]) << S`.
`set` accepts the field form and also `(bit<N>)(hdr.<F> + K)`.
`decrement` accepts an integer, `<aux>.<field>`, and `(bit<N>)pkt.lookahead<bit<M>>()[hi:lo]`.

Annotations must have the structured form `@name[k=v, ...]`, and each value is an integer, an identifier or `proto.field`.
The positional form `@name(...)` is refused.
extern declarations cannot have annotations.

p4lite refuses the following:

- `action`, `table`, `control` and `apply`: `rejectedKeywords` in the lexer reports `p4lite does not support`.
- Declarations such as `struct`, `header_union`, `enum`, `typedef`, `type` and `package`: at top level they give the error `expected 'header', 'const', 'extern', 'parser', or '@annotation' at top level`.
- `const` and variable declarations, assignments, and `verify` inside a parser.
- Masks and ranges in select cases, `0b` and `0o` integers, and integers with a width.
- Fields of type `bool`, `int<N>` or `varbit<N>`.

`resolveConstMatches` replaces the const names in select cases with their values after the whole file has been read.
A replaced arm is the same as an arm written with the integer directly.
`p4lite/conformance_test.go` pins the range of p4lite by listing forms that P4-16 allows but p4lite refuses.

### 2.4 Classify consts

A const's name decides its meaning, and `classifyConsts` classifies the consts.
It first refuses consts with the same name.
It then calls `classifyConst` for each const, which splits them by whether the name starts with `KUNAI_`.

A const starting with `KUNAI_` is a dispatch from layer to layer.
`classifyKunaiConst` classifies it as follows.

| Name | Class | Condition |
|---|---|---|
| `KUNAI_<SELF>_<PARENT>_NO_CHECK` | `DispatchNoCheck` | Must be `bool` with the value `true`. |
| `KUNAI_<SELF>_<PARENT>_<FIELD>` | `DispatchField` | Must be `bit<N>`, and `<PARENT>` must be a protocol in `knownProtos`. |

If `<PARENT>` is not a protocol, the error tells you to remove `KUNAI_`.
A base Field dispatch const can have `@kunai_dispatch_require`.

For a const not starting with `KUNAI_`, `classifyBareConst` checks, in this order:

1. If the name does not start with `<SELF>_`, it is refused.
2. `<SELF>_MAX_DEPTH` is recorded by `setMaxDepth`. It must be `bit<N>`, with a value from 1 to `maxDepthCap`, 64.
3. `<SELF>_OPT_FLAGS_BYTE_OFFSET`, `<SELF>_OPT_TRIGGER_<NAME>` and `<SELF>_OPT_LEN_<NAME>` are recorded as flag trigger values.
4. A name starting with `<SELF>_HDRLEN_` is an error that tells you to write it with `pkt.advance`.
5. `<SELF>_CHAIN_END_<FIELD>` is recorded by `setChainEnd`. A protocol can have only one.
6. `<SELF>_<PARENT>_NO_CHECK` is an error that tells you to add `KUNAI_`.
7. A name containing `SANITY` is an error that tells you to write the check as self-validation in the parser block.
8. `<SELF>_<PARENT>_<FIELD>` is checked by `checkValueOnlyConst`. If `<PARENT>` is a real protocol, it is an error that tells you to add `KUNAI_`; otherwise it is accepted as a select value.
9. Anything else is a `does not match` error.

`CHAIN_END` is checked before `<PARENT>_<FIELD>`, so `<SELF>_CHAIN_END_<X>` is not read as a Field dispatch.
Consts accepted as select values do not go into `Consts`; p4lite folds them into the select arms.

After classification, `mergeAltDispatchConsts` moves `KUNAI_<SELF>_<PARENT>_<FIELD>_ALT` and `..._ALT_<NAME>` into `AltValues` of the base const.
Numbered forms such as `_ALT2` are refused.
`checkOneFieldDispatchPerParent` checks that a child does not have two Field dispatches to the same parent.

### 2.5 Turn the parser block into a state machine

`buildParseStateMachine` turns the parser block into a `vocab.ParseStateMachine`.
For a file without a parser block it returns nil.

1. It refuses two or more parser blocks.
2. `resolveParserParams` splits the out parameters into headers and stacks.
3. `indexStates` numbers the states and makes `start` the entry. There can be at most `parserMachineMaxStates`, 16 states.
4. `resolveCounters` collects the `ParserCounter` declarations.
5. `buildState` turns the statements and transitions of each state into a `ParseState`. A select has at most `parserMachineMaxKeys`, 3 keys, and a lookahead key is 8, 16 or 24 bits. A state can push at most once.
6. `validateStateGraph` checks the shape of the transitions.
7. If `isTrivialMachine` is true, it returns nil. That is the shape in which the only state, `start`, extracts the primary header and accepts; codegen handles it on the fixed-length path.
8. `assignStateOffsets` decides the position of each state from the start of the layer. A state that can be reached at two different positions is refused.
9. `computeAuxLayouts` decides the positions and gating of the aux headers, and `resolveOwnedStacks` decides the owners of stacks inside options.

`vocab.IsMultiStateLoopEntry` and `vocab.MultiStateLoopAbsorbedStates` tell codegen the entry of a TLV walk and the states to absorb into its callback.
The loader does not read extern declarations.
The `ParserCounter` declaration is there so that p4c can resolve the name in `make p4c-check`.

### 2.6 Read annotations

The constants in `header_annotations.go` and `dispatchRequiredMask` in `loader.go` name the annotations that the loader gives meaning to.

| Annotation | Placed on | Read by |
|---|---|---|
| `@kunai_variable_tail` | header | `readHeaderAnnotations` and `lowerKunaiVariableTail` |
| `@kunai_writeback` | header | `readHeaderAnnotations` and `lowerKunaiWriteback` |
| `@kunai_option_segment` | parser | `readParserOptionSegment` |
| `@kunai_option_region` | parser | `readParserOptionRegion` |
| `@kunai_layout` | parser parameter | `readParserParamLayouts` |
| `@kunai_stack_count` | parser parameter | `readParserParamCounts` |
| `@kunai_dispatch_require` | base Field dispatch const | `dispatchRequiredMask` |

Annotations with unknown names are skipped; unknown keys in a known annotation are refused by `requireKnownKeys`.
The meaning of each key is in [`dsl-vocab-authoring.md` §8](../dsl-vocab-authoring.md).

`loadStackCounts` finds the number of elements of a stack in one of two ways.
It calls `readParserParamCounts` to read `@kunai_stack_count`, and otherwise `deriveStackCountsFromCounters` derives it from the shape of the parser machine.
The latter finds a walk that pushes an element and decrements the counter once per element in the same state, and takes the field that sets the counter, plus the added value, as the number of elements.
The bundled srv6.p4 gets `last_entry + 1` as its number of elements this way.

### 2.7 Check stack capacities

`validateLoadedSpec` runs these checks on the assembled spec.

| Function | Check |
|---|---|
| `validateOptionRegion` | The region whose failures are skipped is counted in bytes, and its length is decided in the entry state. |
| `validateStackCapacity` | Each stack can hold the number of elements that the parser can push. |
| `validateDeclareOnlyStacks` | A top-level stack that is never pushed has `@kunai_layout`. |
| Inline check in `validateLoadedSpec` (via `FindField`) | The field of `<SELF>_CHAIN_END_<FIELD>` is in the primary header. |
| `validateLayoutExclusivity` | A protocol does not use both flag triggers and a non-trivial parser block. |

`validateStackCapacity` compares `StackPushBound` with the capacity of each stack.
`StackPushBound` counts 1 for each state that pushes onto the stack, plus `MAX_DEPTH` if the machine has a transition that loops back.
If the capacity is too small, the error is `the parser can push N entries onto X but it holds M`.
With one pushing state, a transition that loops back, and no `MAX_DEPTH` declared, the default 8 is added, so a capacity of 9 is needed.
Stacks inside a region whose length is declared, whose element count comes from a header field, are exempt from this check because elements beyond the capacity are truncated.

### 2.8 Keep the generated files in step

Two files are generated from the `.p4` files, and CI checks that both match them.

| File | Generated by | Checked in CI by |
|---|---|---|
| `spec/lean/Kunai/VocabData.lean` | `make lean-vocab`, which runs `spec/lean/gen/vocab2lean`. | `.github/workflows/lean-spec.yml` |
| `docs/{ja,en}/cli/generated/protocols.md` | `make docs-update` | `TestDocumentation` in `cmd/bpf-ninja`; `make docs-check` runs only this test. |

`vocab2lean` writes the Lean vocabulary from the output of the loader, so the Lean specification cannot drift from the `.p4` files.

### 2.9 Check the relation to P4-16

p4lite is a strict subset of P4-16 that accepts only the declarations a vocabulary needs.
The main differences:

| Area | P4-16 | p4lite |
|---|---|---|
| Top-level declarations | header, struct, header_union, enum, error, match_kind, typedef, type, extern, action, table, control, parser, package, instantiation, const | header, const, extern, parser |
| Header field types | `bool`, `bit<N>`, `int<N>`, `varbit<N>`, type aliases, header stacks and more | `bit<N>` only. |
| const types and values | Any type and expression | `bit<N>` and `bool`, integer literals only. |
| Parser parameters | `in`, `out`, `inout`, directionless | `packet_in` and `out` only. |
| Declarations inside a parser | const, variables, instantiations, value_set | `ParserCounter() name;` only. |
| Statements | Assignments, method calls, blocks, conditionals and more | Fixed forms of `extract`, `advance`, `set` and `decrement` only. |
| Select cases | Integers, `default`, `_`, masks, ranges, names, tuples | Integers, const names, `_`, `true` and `false`, tuples, `default`. |
| Integers | Decimal, hexadecimal, octal, binary, with a width | Decimal and hexadecimal. |
| Annotations | `@name` and `@name(...)` on any declaration | `@name[k=v, ...]` only. |

`make p4c-check` checks that the bundled `.p4` files can be read by a real P4 compiler.
`scripts/p4c-check.sh` builds the `docker/p4c-check` image and runs it.
The image is based on `p4lang/p4c` with a pinned p4c version, and `check.sh` passes each file, copied with `#include <core.p4>` prepended, to `p4test --parse-only --Werror`.
A file that passes leaves a mark in `.p4c-cache` keyed by the hash of its contents and is skipped the next time.

In CI, `.github/workflows/p4c-check.yml` runs the same check when the `.p4` files, `pkg/kunai/vocab`, `docker/p4c-check`, `scripts/p4c-check.sh` or the workflow itself change.
The docker layers and the `.p4c-cache` marks are kept in the GitHub Actions cache.

## 3. Use the test infrastructure

This section describes the kinds of tests that check the Kunai compiler and how each one works.

### 3.1 Tests that run without root

`go test ./pkg/kunai/...` runs without root.
Tests that run packets need root and are skipped; tests that check only compilation run.

| Test | Location | What it checks |
|---|---|---|
| Unit tests of each package | `lexer`, `parser`, `resolve`, `codegen`, `vocab`, `vocab/p4lite` | The behavior and errors of each stage. The `vocab` tests read the whole bundled vocabulary. |
| `TestGolden` | `dsltest/golden_test.go` | That the generated instructions match the golden files. §3.3 describes this. |
| `TestSpecVectors`, `TestSpecVectorsGenerated` | `dsltest/spec_vectors_test.go` | Without root, only the compile expectation and the capture length. |
| `TestSpecASTRoundTrip` | `dsltest/spec_ast_json_test.go` | That Lean's printer, the Go parser and the JSON encoding agree. |
| `TestNotImplementedBoundaries`, `TestDocMarkedDSLExamples` | `pkg/kunai/notimpl_inventory_test.go` | The documented limits, and the verdicts of the documented examples. |
| `TestZeroCapsIsHostAgnostic` | `pkg/kunai/compile_test.go` | That a filter compiled with zero-value `Capabilities` does not touch the host's registers and stack. |

`TestDocMarkedDSLExamples` compiles the lines in code blocks of `docs/ja/dsl-*.md` that end in `# compile できる` or `# ErrNotImplemented`.
It looks only at files whose names start with `dsl-`, so renaming a file drops its examples from the test.

### 3.2 Run packets with the dsltest runner

`pkg/kunai/dsltest` wraps a compiled filter in an XDP test program and runs packets through it with `BPF_PROG_TEST_RUN`.
It needs root and skips the tests otherwise.
It does not depend on bpf-ninja's internal packages, so it can be used on its own as a test helper for Kunai.

| Function | Use |
|---|---|
| `New(t, expr)` | Compiles with the bundled vocabulary and zero-value `Capabilities`, and loads the result. |
| `NewOn(t, expr, Target)` | Compiles with `Target.Caps` and presents `Target.Action` as the observed return value. |
| `NewWithVocab(t, expr, v)` | Compiles with a vocabulary that the test built. |
| `NewFromOutput(t, expr, out, action)` | Loads an `Output` that is already compiled. |
| `NewFromOutputStackFilled` | Fills kunai's stack area with a given value before running the filter. |
| `Runner.Match(t, pkt)` | Returns whether the filter accepted the packet. |
| `Runner.MatchKey(t, pkt)` | Like `Match`, and also returns the 16 bytes that the filter wrote to the set key area. |

`buildXDPWrapper` in `runner.go` builds the wrapper.
It copies the head of the packet with `bpf_xdp_load_bytes` into a per-CPU map of `ScratchBufSize` bytes, sets up R0 and R1, and runs the filter.
After the map value there is a 16-byte area that imitates the tracing arguments, and a pointer to it is stored at -48 on the stack.
The host's `FexitFetcher` can therefore read the action the same way as in bpf-ninja's fexit.
Before the filter, the 16 bytes of the set key area from -40 are cleared.
The result is the XDP return value; `XDP_PASS` means accepted.

The functions in `builders.go` build packets with gopacket.
`Build` lays out Ethernet, VLAN, MPLS, IP, IPv4 and TCP options, L4 and payload according to `PacketOpts`, and `BuildGTPU`, `BuildSRv6`, `BuildGRE` and others build frames for each protocol.

### 3.3 Watch instruction changes with golden files

`TestGolden` compares the output of codegen with `dsltest/testdata/golden`.
It covers every expression among the spec vectors that is expected to compile, plus the expressions listed in `goldenCurated`.

- `manifest.tsv` holds the hash of the output for each expression.
- For the expressions in `goldenCurated`, the full instruction listing is also kept, in files such as `F01.asm`. Reviews mostly read these listings.
- Each expression is compiled twice, and the test fails if the results differ. This also checks that label numbers depend only on the expression.
- `hostRegsKept` checks that `Main` does not write R6 to R9 and calls no bpf2bpf functions.

For a change that is meant to change the instructions, regenerate the golden files with `make golden-update` and check the list of expressions that changed.
`make golden-diff GOLDEN_BASE=main` shows the instruction differences of all expressions against the given base.
For a change that is not meant to change the instructions, check that the golden files stay the same.

### 3.4 Compare with the spec vectors generated from Lean

`spec/lean` is a specification that states the syntax and semantics of Kunai as Lean 4 functions.
`make lean-gen` produces two JSON files from the Lean evaluator.

| File | Content |
|---|---|
| `dsltest/testdata/spec_vectors.json` | Golden vectors whose expected verdicts are proven inside Lean. |
| `dsltest/testdata/spec_vectors_gen.json` | Vectors made by truncating golden packets or flipping their bytes; the Lean evaluator computes their verdicts. |

A vector has a host kind, an expression, a packet, an action, sets, the expected verdict and `goStatus`.
`TestSpecVectors` and `TestSpecVectorsGenerated` check each vector as follows.

| `goStatus` and expectation | What is checked |
|---|---|
| `mismatch` | A documented difference; the result is only recorded, not judged. |
| `notImplemented` | That `Compile` returns `ErrNotImplemented`. |
| Expectation `illTyped` | That `Compile` returns an error other than `ErrNotImplemented`. |
| Anything else | That it compiles and, with root, that the verdict on the packet matches Lean. |

`specHostCaps` maps the host kinds to `Capabilities`, in step with the hosts in `Kunai/Host.lean`.
For vectors that declare sets, `specSetSlots` assigns the key slots with the same rules as bpf-ninja and checks the keys that the filter wrote against the elements of the vector.
With root, each vector runs twice: once with kunai's stack filled with 0 and once with -1.
A filter that reads a slot before writing it is caught because the two results differ.
`checkCaptureBound` also checks, for vectors with only `headers`, `headers+N` or `absolute N`, that the smaller of `MaxCapLen` and the packet length matches what Lean expects.

In CI, `.github/workflows/lean-spec.yml` compares the output of `vocab2lean` with `VocabData.lean`, and the two JSON files regenerated from Lean with the committed ones.
How to add vectors is in [`spec/lean/README.md`](../../../spec/lean/README.md), and the record of specification decisions is in [`spec/lean/DECISIONS.md`](../../../spec/lean/DECISIONS.md).

### 3.5 What the Lean model does not cover

The Lean specification covers the syntax and semantics of expressions, and the p4lite parser machine that reads aux headers.
As `spec/lean/README.md` says, it does not cover the meaning of eBPF instructions, the correctness of codegen, or the verifier.
Comparing against spec vectors therefore checks, for chosen packets, that the generated instructions reach the same verdict as Lean.
It is not a proof that they agree on every packet.

The implementation also has limits that the specification does not.
The 512-byte `ScratchBufSize` cut-off is one; the vector `srv6-past-scratch-window` records it with `goStatus` `mismatch`.
`notImplemented` vectors are forms that have a meaning in the specification but that Go does not generate.

Whether the verifier accepts a filter is checked separately from the Lean comparison, by tests that load it on a kernel.

### 3.6 Watch the verifier's work

`TestVerifierStats` in `dsltest/verifier_stats_test.go` loads the filters of `verifierProbes` and records how many instructions the verifier processed.
Without root it returns without doing anything.

- For each filter, it writes the number of processed instructions and the number of states in a `VSTAT` line.
- At the end, it writes a `VSTAT-BASELINE` line in the same form as a line of `verifierBaseline`. To update the baseline, paste this line.
- If the environment variable `KUNAI_VERIFIER_STRICT` is 1, it fails filters whose processed instruction count exceeds the baseline times `verifierHeadroom`, 1.5, and kernel and filter combinations without a baseline.
- Otherwise it records the same results without failing.

`scripts/test/privileged.py` sets `KUNAI_VERIFIER_STRICT=1` when it runs the tests on a kernel image with `--kernel`.
On the kernel of a developer's host, the test does not fail even if the numbers differ from the baseline.
Only the processed instruction count decides failure.
Verification time varies greatly with the kernel build, so comparisons across kernels also use the processed instruction count and the number of states.
The baseline is kept per major and minor kernel version, and `kernelKey` builds that key from the version string.

### 3.7 Test loads on a kernel

Load tests that include bpf-ninja's wrapper are in `internal/program`, and their names start with `TestBpf`.
`dslEntryExprs` in `internal/program/load_dsl_test.go` is the list of expressions that must pass the verifier.
`make test-bpf` runs `scripts/test/privileged.py` as root and runs the tests on the host kernel.
`privileged.py --kernel <version>` runs the tests in a vimto VM.
In that case, in `internal/program` and elsewhere, only tests whose names start with `TestBpf` are selected.
In CI, `.github/workflows/bpf_load_test.yaml` runs `privileged.py --kernel` for each kernel listed in `matrix.kernel`.

## Related documents

- [`dsl-vocab-authoring.md`](../dsl-vocab-authoring.md) gives the conventions, error handling and test steps for people who write `.p4` files.
- [Read the Kunai compiler pipeline](../dsl-internals.md) describes the compiler that uses `ProtocolSpec`s.
- [`dsl-grammar.md`](../dsl-grammar.md) gives the grammar of filter expressions and of p4lite.
- [`spec/lean/README.md`](../../../spec/lean/README.md) describes the structure of the Lean specification and how to add vectors.
- [privileged tests](../../privileged-tests.md) describes how to run the tests that need root.
