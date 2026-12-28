# Read the Kunai vocabulary loader and test infrastructure

This page covers the loader internals that turn a `.p4` vocabulary into `ProtocolSpec`s, and the test infrastructure that checks the Kunai compiler.
It is for developers who change the loader, developers who add a new kind of declaration to the vocabulary, and anyone who checks a compiler change with tests.
The conventions for writing `.p4` files, and how to handle their errors, live in [Add a new protocol in P4: vocabulary authoring guide](../dsl-vocab-authoring.md) and are not repeated here.
How the compiler uses the `ProtocolSpec`s that the loader builds is covered in [Read the Kunai compiler pipeline](../dsl-internals.md).

## 1. Overview

The vocabulary goes through two stages of checks before it becomes `ProtocolSpec`s, which the resolver and codegen read.
CI also runs a check with a real P4 compiler and a comparison against the Lean specification.
Figure [-@fig:kunai-vocab-load] shows the path from a `.p4` file to a `ProtocolSpec`, and what reads the result.

![The path that loads a .p4 vocabulary, and where the result is used](../../figures/svg/kunai-vocab-load.svg){#fig:kunai-vocab-load width=140mm}

| Part of the figure | Content |
|---|---|
| 1 `p4lite.Parse` | The first stage of checks. Checks the syntax as a subset of P4-16 and returns a `*p4lite.File`. |
| 2 build and check the spec | The per-file part of the second stage. `loadFile` checks the naming conventions, the shape of the parser machine, and the capacities, then builds the `ProtocolSpec`. |
| 2 checks across files | The part of the second stage that runs after all files are read. `vocab.Load` looks for duplicate protocol names, the fields that annotations refer to, and dispatch collisions. |
| `map[string]*vocab.ProtocolSpec` | The result of `vocab.Load`. `dslvocab.Bundled` holds the result for the bundled vocabulary. |
| `resolve`, `codegen` | Read the specs while compiling a filter. |
| `WriteProtocolCatalogue`, `WriteProtocolHelp` | Produce the output for `--dsl-help` and `protocols.md`. |
| `vocab2lean` | Produces `VocabData.lean` for the Lean specification, through `make lean-vocab`. |
| `make p4c-check` | Reads the `.p4` files without the loader and uses `p4test --parse-only` to check that they are valid P4-16. |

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

This section describes how `vocab.Load` reads `.p4` files, checks them, and builds `ProtocolSpec`s.

### 2.1 The order of Load and loadFile

`vocab.Load(fsys, root)` reads only the `.p4` files directly under `root`, in name order.
It does not read subdirectories.
`dslvocab.Bundled` reads the bundled vocabulary by passing `protocols.FS`.

`Load` first collects the file names, without their extension and lowercased, into `knownProtos`.
This set decides whether the parent named in a const is a real protocol.
`Load` then calls `loadFile` for each file.

`loadFile` works in this order:

1. `p4lite.Parse` parses the file.
2. It takes the protocol name from the file name, and `findPrimaryHeader` looks for the primary header `<name>_h`. Duplicate header names are also refused here.
3. `classifyConsts` classifies the consts. §2.4 describes this.
4. `buildParseStateMachine` turns the parser block into a state machine. §2.5 describes this.
5. `buildFlagTriggers` pairs `OPT_TRIGGER_<NAME>` with `OPT_LEN_<NAME>`.
6. `readHeaderAnnotations`, `readParserOptionSegment`, `readParserOptionRegion`, and `readParserParamLayouts` read the annotations.
7. `readParserParamCounts` reads the element counts that `@kunai_stack_count` declares.
8. It assembles the `ProtocolSpec`, `resolvePushedStackCounts` settles the element counts of the stacks the parser pushes onto, and `resolveStackLayouts` decides the positions of stacks that are only declared.
9. `validateLoadedSpec` checks the assembled spec.

After reading all files, `Load` runs the steps that need more than one file:

- It refuses two files with the same protocol name.
- `resolveHeaderWritebackTargets` checks the fields that `@kunai_writeback` writes back to.
- `computeRequires` records the primary fields whose values the parser constrains.
  `ProtocolSpec.SelectDispatch` first looks for a constant naming the parent.
  Only a declared `NO_CHECK` from a different protocol can use these fields for `DispatchSelfValidating`.
  Codegen probes them before consuming an optional layer.
- `resolveDispatchExprs` validates `const bool KUNAI_<SELF>_<PARENT> = <expr>;` expressions against the parent header and lowers them to DNF clauses.
- `checkDispatchCollisions` checks that no two children can match the same packet on shared constrained parent fields.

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
| First | `p4lite.Parse` | Whether the file stays within the P4-16 subset: declarations, statements, how selects and integers are written, and the range of widths. | `p4lite does not support "action"`, `expected 'state' or 'ParserCounter' in parser body` |
| Second | `vocab.Load` | Whether what is written has a shape the loader and codegen can handle: naming conventions, the shape of the parser machine, capacities, and collisions across files. | `missing primary header`, `parser blocks declared; MVP supports at most one`, `the parser can push N entries onto X but it holds M` |

Some files pass the first stage but are refused in the second.
A file with two parser blocks, or one that extracts a header not aligned to a byte boundary, can be read by p4lite yet refused by the loader.
`vocab.Load` calls `p4lite.Parse` internally, so errors from the first stage are returned unchanged as well.

p4lite is designed so that everything it accepts is also valid P4-16.
For the bundled `.p4` files, `make p4c-check` in §2.9 verifies this in CI.

### 2.3 The syntax that p4lite accepts

p4lite is a hand-written recursive-descent parser in `pkg/kunai/vocab/p4lite`.
`lexer.go` splits the input into tokens, `parser.go` builds a `File`, and `types.go` defines the types.

| Position | What it accepts |
|---|---|
| Top level | `header`, `enum`, `const`, `extern`, `parser`, and annotations of the form `@name[k=v, ...]` |
| Header fields | `bit<N> name;`, with N from 1 to 2048. The name of an enum declared above is a type too. |
| enum | `enum bit<N> E { A = <int>, ... }` with N from 1 to 64. A member's value must fit the width. |
| const | `const bit<N> X = <int>;` with N from 1 to 64, `const bool X = true;` / `false;` / `<boolean expr>;`, or `const tuple<T1, ...> X = { v1, ... };` (where each `T` is `bool`, `bit<N>`, or a declared `enum`). Values must fit their width. |
| extern | `extern <Name> { ... }`; the body is skipped by matching braces only. |
| Parser parameters | `packet_in pkt`, `out H name`, `out H[N] name`; each parameter can have annotations before it. |
| Parser body | `state`s, and counter declarations with `ParserCounter() name;`. |
| State statements | `obj.extract(x)`, `obj.extract(x.next)`, `obj.advance(...)`, `counter.set(...)`, `counter.decrement(...)` |
| Transitions | `accept`, `reject`, a state name, `select(...) { ... }` |
| Select keys | A field path, `pkt.lookahead<bit<N>>()`, `counter.is_zero()` |
| Select cases | Integers, names of consts in the same file, enum members of the form `E.A`, `_`, `true` and `false`, tuples of these, `default` |
| Integers | Decimal and hexadecimal with `0x`. `010` is decimal 10. |

`advance` accepts only three forms:
an integer literal; the field form `((bit<N>)(hdr.<F> - K)) << S` or `((bit<N>)(hdr.<F> & MASK)) << S`; and the lookahead form `((bit<N>)pkt.lookahead<bit<M>>()[hi:lo]) << S`.
`set` accepts the field form and also `(bit<N>)(hdr.<F> + K)`.
`decrement` accepts an integer, `<aux>.<field>`, and `(bit<N>)pkt.lookahead<bit<M>>()[hi:lo]`.

Annotations must use the structured form `@name[k=v, ...]`, and each value is an integer, an identifier, or `proto.field`.
The positional form `@name(...)` is refused.
extern declarations cannot carry annotations.

p4lite refuses the following:

- `action`, `table`, `control`, and `apply`: `rejectedKeywords` in the lexer reports `p4lite does not support`.
- Declarations such as `struct`, `header_union`, `typedef`, `type`, and `package`: at top level they give the error `expected 'header', 'enum', 'const', 'extern', 'parser', or '@annotation' at top level`.
- The valueless `enum E { A, B }`: the error starts with `only a serializable`. Annotations on an enum are refused too.
- `const` and variable declarations, assignments, and `verify` inside a parser.
- Masks and ranges in select cases, `0b` and `0o` integers, and integers with a width.
- Fields of type `bool`, `int<N>`, or `varbit<N>`.

`resolveConstMatches` replaces the const names in select cases with their values after the whole file has been read.
A replaced arm is the same as an arm written with the integer directly.
`p4lite/conformance_test.go` pins the range of p4lite by listing forms that P4-16 allows but p4lite refuses.

### 2.4 Classify consts

A const's name decides its meaning, and `classifyConsts` sorts them out.
It first refuses consts that share a name.
It then calls `classifyConst` on each const, which splits them by whether the name starts with `KUNAI_`.

A const that starts with `KUNAI_` is a dispatch from one layer to the next.
`classifyKunaiConst` sorts it as follows.

| Name | Class | Condition |
|---|---|---|
| `KUNAI_<SELF>_<PARENT>_NO_CHECK` | `DispatchNoCheck` | Must be a `bool` literal with the value `true`. |
| `KUNAI_<SELF>_<PARENT>_<FIELD>` | `DispatchField` | Must be `bit<N>`, and `<PARENT>` must be a protocol in `knownProtos`. |
| `KUNAI_<SELF>_<PARENT>` | `DispatchField` | Must be a `bool` expression, and `<PARENT>` must be a protocol in `knownProtos`. Pass 2 `resolveDispatchExprs` lowers it to DNF clauses. |

If `<PARENT>` is not a protocol, the error tells you to remove `KUNAI_`.
The former `@kunai_dispatch_require` annotation has been removed and triggers a migration error pointing to `const bool KUNAI_<SELF>_<PARENT> = ...;`.

For a const that does not start with `KUNAI_`, `classifyBareConst` checks the following, in order:

1. If the name does not start with `<SELF>_`, it refuses the const.
2. `setMaxDepth` records `<SELF>_MAX_DEPTH`. It must be `bit<N>` with a value from 1 to `maxDepthCap`, 64.
3. It records `<SELF>_OPT_FLAGS_BYTE_OFFSET`, `<SELF>_OPT_TRIGGER_<NAME>` and `<SELF>_OPT_LEN_<NAME>` as flag trigger values.
4. A name that starts with `<SELF>_HDRLEN_` raises an error that tells you to write it with `pkt.advance`.
5. `setChainEnd` records `<SELF>_CHAIN_END_<FIELD>`. A protocol can have only one.
6. `<SELF>_<PARENT>_NO_CHECK` raises an error that tells you to add `KUNAI_`.
7. A name that contains `SANITY` raises an error that tells you to write the check as self-validation in the parser block.
8. `checkValueOnlyConst` checks `<SELF>_<PARENT>_<FIELD>`. If `<PARENT>` is a real protocol, it raises an error that tells you to add `KUNAI_`; otherwise it accepts the const as a select value.
9. Anything else is a `does not match` error.

`CHAIN_END` is checked before `<PARENT>_<FIELD>`, so the loader does not read `<SELF>_CHAIN_END_<X>` as a Field dispatch.
Consts that are accepted as select values do not go into `Consts`; p4lite folds them into the select arms.

After classification, `mergeAltDispatchConsts` moves `KUNAI_<SELF>_<PARENT>_<FIELD>_ALT` and `..._ALT_<NAME>` into the `AltValues` of the base const.
Numbered forms such as `_ALT2` are refused.
`checkOneFieldDispatchPerParent` checks that a child does not have two Field dispatches to the same parent.

### 2.5 Turn the parser block into a state machine

`buildParseStateMachine` turns the parser block into a `vocab.ParseStateMachine`.
For a file with no parser block, it returns nil.

1. It refuses two or more parser blocks.
2. `resolveParserParams` splits the out parameters into headers and stacks.
3. `indexStates` numbers the states and makes `start` the entry. A machine can have at most `parserMachineMaxStates`, 16 states.
4. `resolveCounters` collects the `ParserCounter` declarations.
5. `walkOrder` puts the entry state first and every other state behind the ones that lead to it. The order of the declarations does not matter. `buildState` then turns the statements and transitions of each state into a `ParseState`.
6. `validateStateGraph` checks the shape of the transitions.
7. If `isTrivialMachine` is true, it returns nil. This is the shape where the only state, `start`, extracts the primary header and accepts; codegen handles it on the fixed-length path.
8. `resolveHeaderPositions` decides how far each header lies behind the cursor, and where each state and extract starts in the layer.
9. `computeAuxLayouts` gives each aux header a constant offset and a gating. An aux that they cannot describe is marked `Recorded`, so that the filter records its position during the walk. `resolveOwnedStacks` decides who owns the stacks inside options.

`buildState` accepts at most `parserMachineMaxKeys`, 3 select keys. Each lookahead key is 8, 16 or 24 bits, and a state can push at most once.

`resolveHeaderPositions` follows every path. A distance that a variable-length skip changes, or that differs between two paths, is `UnknownDist`. Codegen reads the same result for select keys, advances and counters. `resolveStackBases` gives each header stack the offset of entry 0 in the same way. `resolvePositionReads` lists the headers whose position the walk itself must keep.

`vocab.IsMultiStateLoopEntry` and `vocab.MultiStateLoopAbsorbedStates` tell codegen the entry of a TLV walk and the states to absorb into its callback.
The loader does not read extern declarations.
The `ParserCounter` declaration exists so that p4c can resolve the name in `make p4c-check`.

### 2.6 Read annotations

The constants in `header_annotations.go` name the annotations that carry meaning for the loader.

| Annotation | Placed on | Read by |
|---|---|---|
| `@kunai_variable_tail` | header | `readHeaderAnnotations` and `lowerKunaiVariableTail` |
| `@kunai_writeback` | header | `readHeaderAnnotations` and `lowerKunaiWriteback` |
| `@kunai_option_segment` | parser | `readParserOptionSegment` |
| `@kunai_option_region` | parser | `readParserOptionRegion` |
| `@kunai_layout` | parser parameter | `readParserParamLayouts` |
| `@kunai_stack_count` | parser parameter | `readParserParamCounts` |

Annotations with unknown names are skipped; `requireKnownKeys` refuses unknown keys in a known annotation.
Each key's meaning is documented in [vocabulary authoring guide §8](../dsl-vocab-authoring.md#8-kunai_-annotations).

The element count of a stack that is only declared is the one `@kunai_stack_count` gives.
For a stack the parser pushes onto, the filter counts the pushes at run time.
The exception is a parser that pushes exactly as many elements as a primary field says, which `countedPushWalk` recognizes.
`resolvePushedStackCounts` then takes that field and the added value as the number of elements, and refuses a `@kunai_stack_count` that says something else.
The bundled srv6.p4 gets `last_entry + 1` as its element count this way.

### 2.7 Check stack capacities

`validateLoadedSpec` runs these checks on the assembled spec.

| Function | Check |
|---|---|
| `validateExits` | The parser can end without a reject, and only after the bytes of the primary header. |
| `validateOptionRegion` | The region whose failures are skipped is counted in bytes, and the entry state decides its length. |
| `validateStackCapacity` | Each stack can hold as many elements as the parser can push. |
| `validateDeclareOnlyStacks` | A top-level stack that is never pushed has `@kunai_layout`. |
| Inline check in `validateLoadedSpec` (via `FindField`) | The field of `<SELF>_CHAIN_END_<FIELD>` is in the primary header. |
| `validateLayoutExclusivity` | A protocol does not use both flag triggers and a non-trivial parser block. |

`validateStackCapacity` compares `StackPushBound` with each stack's capacity.
`StackPushBound` counts 1 for each state that pushes onto the stack, plus `MAX_DEPTH` if the machine has a transition that loops back.
If the capacity is too small, the error is `the parser can push N entries onto X but it holds M`.
With one pushing state, a transition that loops back, and no `MAX_DEPTH` declared, the check adds the default 8, so a capacity of 9 is needed.
Stacks inside a region with a declared length, whose element count comes from a header field, are exempt from this check because elements beyond the capacity are truncated.

### 2.8 Keep the generated files in step

Two files are generated from the `.p4` files, and CI checks that both match them.

| File | Generated by | Checked in CI by |
|---|---|---|
| `spec/lean/Kunai/VocabData.lean` | `make lean-vocab`, which runs `spec/lean/gen/vocab2lean`. | `.github/workflows/lean-spec.yml` |
| `docs/{ja,en}/cli/generated/protocols.md` | `make docs-update` | `TestDocumentation` in `cmd/bpf-ninja`; `make docs-check` runs only this test. |

`vocab2lean` writes the Lean vocabulary from the loader's output, so the Lean specification cannot drift from the `.p4` files.

### 2.9 Check the relation to P4-16

p4lite is a strict subset of P4-16 that accepts only the declarations a vocabulary needs.
The main differences are:

| Area | P4-16 | p4lite |
|---|---|---|
| Top-level declarations | header, struct, header_union, enum, error, match_kind, typedef, type, extern, action, table, control, parser, package, instantiation, const | header, enum (`enum bit<N>` only), const, extern, parser |
| Header field types | `bool`, `bit<N>`, `int<N>`, `varbit<N>`, type aliases, header stacks and more | `bit<N>` and the name of an `enum bit<N>` only. |
| const types and values | Any type and expression | `bit<N>` and `bool`, integer literals only. |
| Parser parameters | `in`, `out`, `inout`, directionless | `packet_in` and `out` only. |
| Declarations inside a parser | const, variables, instantiations, value_set | `ParserCounter() name;` only. |
| Statements | Assignments, method calls, blocks, conditionals and more | Fixed forms of `extract`, `advance`, `set` and `decrement` only. |
| Select cases | Integers, `default`, `_`, masks, ranges, names, tuples | Integers, const names, `_`, `true` and `false`, tuples, `default`. |
| Integers | Decimal, hexadecimal, octal, binary, with a width | Decimal and hexadecimal. |
| Annotations | `@name` and `@name(...)` on any declaration | `@name[k=v, ...]` only. |

`make p4c-check` checks that a real P4 compiler can read the bundled `.p4` files.
`scripts/p4c-check.sh` builds the `docker/p4c-check` image and runs it.
The image is based on `p4lang/p4c` with a pinned p4c version, and `check.sh` copies each file, prepends `#include <core.p4>`, and passes it to `p4test --parse-only --Werror`.
The check records successful runs in `.p4c-cache`. It skips a file only if the file, the compiler binary and the wrapper script are unchanged.

In CI, `.github/workflows/p4c-check.yml` runs the same check when the `.p4` files, `pkg/kunai/vocab`, `docker/p4c-check`, `scripts/p4c-check.sh` or the workflow itself change.
The GitHub Actions cache keeps the docker layers and the `.p4c-cache` marks.

## 3. Use the test infrastructure

This section describes the kinds of tests that check the Kunai compiler and how each kind works.

### 3.1 Tests that run without root

`go test ./pkg/kunai/...` runs without root.
Tests that run packets need root and are skipped; tests that check only compilation still run.
You can also run the `.p4` syntax check alongside them.

```sh
go test ./pkg/kunai/...
make p4c-check
```

| Test | Location | What it checks |
|---|---|---|
| Unit tests of each package | `lexer`, `parser`, `resolve`, `codegen`, `vocab`, `vocab/p4lite` | The behavior and errors of each stage. The `vocab` tests read the whole bundled vocabulary. |
| `TestGolden` | `dsltest/golden_test.go` | That the generated instructions match the golden files. §3.3 describes this. |
| `TestSpecVectors`, `TestSpecVectorsGenerated` | `dsltest/spec_vectors_test.go` | Without root, only the compile expectation and the capture length are checked. |
| `TestSpecASTRoundTrip` | `dsltest/spec_ast_json_test.go` | That Lean's printer, the Go parser and the JSON encoding agree. |
| `TestNotImplementedBoundaries`, `TestDocMarkedDSLExamples` | `pkg/kunai/notimpl_inventory_test.go` | The documented limits and the verdicts of the documented examples. |
| `TestZeroCapsIsHostAgnostic` | `pkg/kunai/compile_test.go` | That a filter compiled with zero-value `Capabilities` does not touch the host's registers and stack. |

`TestDocMarkedDSLExamples` compiles the lines in code blocks of `docs/ja/dsl-*.md` that end in `# compile できる` or `# ErrNotImplemented`.
It looks only at files whose names start with `dsl-`, so renaming a file removes its examples from the test.

### 3.2 Run packets with the dsltest runner

`pkg/kunai/dsltest` wraps a compiled filter in an XDP test program and runs packets through it with `BPF_PROG_TEST_RUN`.
It needs root and skips the tests otherwise.
It does not depend on bpf-ninja's internal packages, so it can be used on its own as a test helper for Kunai.

| Function | Use |
|---|---|
| `New(t, expr)` | Compiles with the bundled vocabulary and zero-value `Capabilities`, and loads the result. |
| `NewOn(t, expr, Target)` | Compiles with `Target.Caps` and presents `Target.Action` as the observed return value. |
| `NewWithVocab(t, expr, v)` | Compiles with a vocabulary built by the test. |
| `NewFromOutput(t, expr, out, action)` | Loads an already compiled `Output`. |
| `NewFromOutputStackFilled` | Fills kunai's stack area with a given value before running the filter. |
| `Runner.Match(t, pkt)` | Reports whether the filter accepted the packet. |
| `Runner.MatchKey(t, pkt)` | Like `Match`, but also returns the 16 bytes the filter wrote to the set key area. |

`buildXDPWrapper` in `runner.go` builds the wrapper.
It copies the head of the packet with `bpf_xdp_load_bytes` into a per-CPU map of `ScratchBufSize` bytes, sets up R0 and R1, and runs the filter.
After the map value comes a 16-byte area that imitates the tracing arguments, and a pointer to it is stored at -48 on the stack.
The host's `FexitFetcher` can therefore read the action in the same way as in bpf-ninja's fexit.
Before the filter runs, the wrapper clears the 16 bytes of the set key area starting at -40.
The result is the XDP return value; `XDP_PASS` means accepted.

The functions in `builders.go` build packets with gopacket.
`Build` lays out Ethernet, VLAN, MPLS, IP, IPv4 and TCP options, L4 and payload according to `PacketOpts`; `BuildGTPU`, `BuildSRv6`, `BuildGRE` and others build frames for each protocol.

### 3.3 Watch instruction changes with golden files

`TestGolden` compares codegen output with `dsltest/testdata/golden`.
It covers every expression in the spec vectors that is expected to compile, plus the expressions listed in `goldenCurated`.

- `manifest.tsv` holds the hash of the output for each expression.
- For the expressions in `goldenCurated`, it also keeps the full instruction listing in files such as `F01.asm`. Reviews mostly read these listings.
- Each expression is compiled twice, and the test fails if the results differ. This also checks that label numbers depend only on the expression.
- `hostRegsKept` checks that `Main` does not write R6 to R9 and calls no bpf2bpf functions.

For a change meant to change the instructions, regenerate the golden files with `make golden-update` and check the list of expressions that changed.
`make golden-diff GOLDEN_BASE=main` shows the instruction differences of all expressions against the given base.
For a change not meant to change the instructions, check that the golden files stay the same.

```sh
make golden-update
make golden-diff GOLDEN_BASE=main
```

### 3.4 Compare with the spec vectors generated from Lean

`spec/lean` is a specification that defines the syntax and semantics of Kunai as Lean 4 functions.
`make lean-gen` produces two JSON files from the Lean evaluator.

```sh
make lean-gen
```

| File | Content |
|---|---|
| `dsltest/testdata/spec_vectors.json` | Golden vectors whose expected verdicts are proven in Lean. |
| `dsltest/testdata/spec_vectors_gen.json` | Vectors made by truncating golden packets or flipping their bytes; the Lean evaluator computes their verdicts. |

A vector has a host kind, an expression, a packet, an action, sets, the expected verdict and `goStatus`.
`TestSpecVectors` and `TestSpecVectorsGenerated` check each vector as follows.

| `goStatus` and expectation | What is checked |
|---|---|
| `notImplemented` | That `Compile` returns `ErrNotImplemented`. |
| `ok` with `illTyped` | That `Compile` returns an error other than `ErrNotImplemented`. |
| `ok` with `accept` or `reject` | The filter compiles and, with root, the packet verdict matches Lean. |

The test fails on any `goStatus` other than `ok` or `notImplemented`.
The `srv6-past-scratch-window` vector checks the [SRv6 read limit](../dsl-semantics.md#testing-the-read-limit-with-srv6).
Both Lean and BPF reject the read past byte 512.

`specHostCaps` maps the host kinds to `Capabilities`, matching the hosts in `Kunai/Host.lean`.
For vectors that declare sets, `specSetSlots` assigns the key slots by the same rules as bpf-ninja and checks the keys the filter wrote against the vector's elements.

With root, each vector runs twice: once with kunai's stack filled with 0 and once with -1.
This catches a filter that reads a slot before writing it, because the two results differ.
For vectors with only `headers`, `headers+N` or `absolute N`, `checkCaptureBound` also checks that the smaller of `MaxCapLen` and the packet length matches what Lean expects.

In CI, `.github/workflows/lean-spec.yml` compares the output of `vocab2lean` with `VocabData.lean`, and compares the two JSON files regenerated from Lean with the committed ones.
See [Lean formal specification README](../../../spec/lean/README.md) for how to add vectors, and [Lean Decisions](../spec/lean-decisions.md) for the record of specification decisions.

### 3.5 What the Lean model does not cover

The Lean specification covers the syntax and semantics of expressions and the p4lite parser machine that reads aux headers.
As `spec/lean/README.md` says, it does not cover the meaning of eBPF instructions, the correctness of codegen, or the verifier.
A comparison against spec vectors therefore checks that, for chosen packets, the generated instructions reach the same verdict as Lean.
It is not a proof that they agree on every packet.

`notImplemented` vectors are forms that have meaning in the specification but that Go does not generate.

Tests that load a filter on a kernel check whether the verifier accepts it, separately from the Lean comparison.

### 3.6 Watch the verifier's work

`TestVerifierStats` in `dsltest/verifier_stats_test.go` loads the filters of `verifierProbes` and records how many instructions the verifier processed.
Without root, it returns without doing anything.

- For each filter, it writes the number of processed instructions and the number of states in a `VSTAT` line.
- At the end, it writes a `VSTAT-BASELINE` line in the same form as a `verifierBaseline` line. To update the baseline, paste this line.
- If the environment variable `KUNAI_VERIFIER_STRICT` is 1, it fails filters whose processed instruction count exceeds the baseline multiplied by `verifierHeadroom`, 1.5. It also fails kernel and filter combinations without a baseline.
- Otherwise it records the same results without failing.

`scripts/test/privileged.py` sets `KUNAI_VERIFIER_STRICT=1` when it runs the tests on a kernel image with `--kernel`.
On a developer's host kernel, the test does not fail even if the numbers differ from the baseline.
Only the processed instruction count decides failure.
Verification time varies greatly with the kernel build, so comparisons across kernels also use the processed instruction count and the number of states.
The baseline is kept per major and minor kernel version, and `kernelKey` builds that key from the version string.

### 3.7 Test loads on a kernel

The load tests that include bpf-ninja's wrapper are in `internal/program`, and their names start with `TestBpf`.
`dslEntryExprs` in `internal/program/load_dsl_test.go` is the list of expressions that must pass the verifier.
`make test-bpf` invokes `scripts/test/privileged.py` as root, which runs the tests on the host kernel.
`privileged.py --kernel <version>` runs the tests in a vimto VM.
In that case, the test run selects only tests whose names start with `TestBpf`, in `internal/program` and elsewhere.
In CI, `.github/workflows/bpf_load_test.yaml` runs `privileged.py --kernel` for each kernel listed in `matrix.kernel`.

```sh
make test-bpf
python3 scripts/test/privileged.py --kernel <version>
```

## Related documents

- [Add a new protocol in P4: vocabulary authoring guide](../dsl-vocab-authoring.md) covers the conventions, error handling, and test steps for anyone writing `.p4` files.
- [Read the Kunai compiler pipeline](../dsl-internals.md) describes the compiler that uses `ProtocolSpec`s.
- [DSL grammar](../dsl-grammar.md) documents the grammar of filter expressions and p4lite.
- [Lean formal specification README](../../../spec/lean/README.md) explains the structure of the Lean specification and how to add vectors.
- [privileged tests](../../privileged-tests.md) explains how to run the tests that need root.
