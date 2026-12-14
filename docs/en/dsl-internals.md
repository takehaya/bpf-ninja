# Read the Kunai compiler pipeline

<div class="guide-body">

Kunai parses a filter into a syntax tree, resolves it against the protocol definitions and generates BPF instructions.
For an example of when a search through SRv6 addresses stops, see [`any` and `all` in §5.5](dsl-conditions.md#55-expand-any-and-all).

## 1. The overall flow

![The four stages through which kunai.Compile turns an expression into codegen.Output](../figures/svg/kunai-compile-pipeline.svg){#fig:kunai-compile-pipeline width=140mm}

<div class="compiler-index">

- [§2 Lexing and parsing](dsl-parser.md#2-lexing-and-parsing)\
  Tokens, operator precedence and the syntax tree
- [§3 Name resolution and IR](dsl-resolver.md#3-resolve-names-and-build-the-ir)\
  Labels, type checks and field references
- [§4 Code generation](dsl-codegen.md#4-the-skeleton-of-code-generation)\
  Registers, stack layout and bounds checks
- [§5 Conditions and short-circuit evaluation](dsl-conditions.md#5-lower-conditions-to-instructions)\
  Brackets, `where`, `any` and `all`
- [§6 Variable-length headers](dsl-walk.md#6-walk-variable-length-layers)\
  Repetition, `bpf_loop` and parser states
- [§7 Code generation limits](dsl-limits.md#7-limits-and-forms-that-are-not-generated)\
  Supported forms and resource limits
- [§8 Capture length](dsl-limits.md#8-estimate-the-capture-length)\
  `MaxCapLen` and `FilterMinPrefix`

</div>

### 1.1 Follow the four stages of Compile

The entry point is `Compile` in `pkg/kunai/compile.go`.
`Compile` reads the bundled vocabulary with `dslvocab.Bundled` and passes it to `CompileWithVocab`.
`CompileWithVocab` calls three functions in order and returns the error of any stage unchanged.
Figure [-@fig:kunai-compile-pipeline] shows the four stages, including loading the vocabulary, and the values that flow between them.

| Step | Call | Returns |
|---:|---|---|
| 1 | `dslvocab.Bundled()` | A `map[string]*vocab.ProtocolSpec`: the `.p4` files of `protocols.FS` read with `vocab.Load`. |
| 2 | `parser.Parse(expr, "", reservedLabels(caps))` | An `*ast.Filter`. Names are still strings. |
| 3 | `resolve.ResolveWithOptions(f, v, caps.Lang.Action, resolve.Options{PacketStartsAtL3: caps.Host.PacketStartsAtL3})` | An `*ir.Program`. Each layer is bound to a `*vocab.ProtocolSpec`. |
| 4 | `codegen.Gen(prog, caps)` | A `codegen.Output`, with `Main`, `Callbacks`, `Capture`, `Extractions`, `Warnings` and `WireFrame`. |

The boxes on the right of the figure show the values each stage takes from `caps`.

`reservedLabels(caps)` determines which names the parser refuses as `@label`.
If `caps.Lex.ReservedLabels` is not nil, it uses that.
Otherwise it builds the set from the keys of `caps.Lang.Action`, and returns nil if `Action` is nil too.
A nil set means no names are reserved.

`dslvocab.Bundled` reads `protocols.FS` with `vocab.Load` and stores the result with `sync.Once`.
`protocols.FS` comes from the `//go:embed *.p4` directive in `pkg/kunai/protocols/embed.go`.
`CompileWithVocab` accepts any vocabulary, so tests can also compile against synthetic `.p4` files.

### 1.2 What each package does

The packages under `pkg/kunai` split the work as the table below shows.

| Package | Main entry points | Role |
|---|---|---|
| `lexer` | `New`, `Lexer.Next`, `Lexer.NextValue` | Splits the expression into tokens. |
| `parser` | `Parse` | Builds an `ast.Filter` by recursive descent. Does no semantic checks. |
| `ast` | Type definitions only | Defines `Filter`, `Layer`, `Predicate`, `WhereExpr`, `CaptureClause` and `Value`. |
| `vocab`, `vocab/p4lite` | `vocab.Load`, `p4lite.Parse` | Reads `.p4` files and builds `ProtocolSpec`s. |
| `dslvocab` | `Bundled` | Makes the bundled vocabulary load only once. |
| `protocols` | `FS` | Embeds the bundled `.p4` files. |
| `resolve` | `Resolve`, `ResolveWithOptions` | Binds the AST to the vocabulary, checks types and builds the IR. |
| `ir` | Types and walkers | Defines `Program`, `LayerInstance`, `Condition` and `FieldRef`, and functions such as `WalkConditionFieldRefs`. |
| `codegen` | `Gen` | Turns the IR into cilium/ebpf `asm.Instructions`. |
| `host/xdp`, `host/tc`, `host/cgroupskb`, `host/netfilter` | `FexitCapabilities` and others | Return the `codegen.Capabilities` of each host. |
| `dsltest` | `New`, `NewOn`, `Runner.Match` | Wraps the generated instructions in an XDP test program and runs it. |

The internals of the vocabulary loader, `make p4c-check`, `dsltest` and the test infrastructure are described in [The vocabulary loader and the test infrastructure](internals/kunai-vocab-and-testing.md).


## Related documents

- The [host ABI reference](host-abi-reference.md) describes `Capabilities`, `Output`, and the register and stack conventions from the host side.
- [The vocabulary loader and the test infrastructure](internals/kunai-vocab-and-testing.md) describes loading `.p4` files, p4lite, `make p4c-check` and `dsltest`.
- [Add a new protocol in P4: vocabulary authoring guide](dsl-vocab-authoring.md) gives the conventions for people who write `.p4` files.
- [Kunai DSL types and operations](dsl-types.md) gives the type rules and the semantics.
- [Generate filters on several TCP options with a bit accumulator and forget](dsl-multi-option-accumulator.md) describes how several TCP options are evaluated in one walk.
- [Why the vocabulary uses P4-16](kunai-overview-article.md) explains how the project chose to write protocol knowledge.
- The package doc of [`codegen.go`](../../pkg/kunai/codegen/codegen.go) is the authoritative source for the register and label conventions.
- [Kunai capabilities and limits](dsl-support.md), [writing filters](dsl-usage.md) and [grammar](dsl-grammar.md)

</div>
