# Read the Kunai compiler pipeline

This page follows the code in `pkg/kunai` to describe how a Kunai filter expression becomes BPF instructions.
Developers who change the compiler, and the people who review those changes, use it to find what each stage does and where its code lives.
The [host ABI reference](host-abi-reference.md) covers what a host passes in and gets back; [The vocabulary loader and the test infrastructure](internals/kunai-vocab-and-testing.md) covers the vocabulary loader and the test infrastructure.
For how to write expressions, see the [Writing filter expressions with examples](dsl-usage.md), and for the grammar, see [DSL grammar](dsl-grammar.md). For types and meaning, see [Kunai DSL types and operations](dsl-types.md); for writing `.p4` files, see [Add a new protocol in P4: vocabulary authoring guide](dsl-vocab-authoring.md).

## 1. The overall flow

This section shows, in order, which functions an expression passes through and what each package does.

### 1.1 Follow the four stages of Compile

The entry point is `Compile` in `pkg/kunai/compile.go`.
`Compile` reads the bundled vocabulary with `dslvocab.Bundled` and passes it to `CompileWithVocab`.
`CompileWithVocab` calls three functions in order and returns the error of any stage unchanged.
Figure [-@fig:kunai-compile-pipeline] shows the four stages, including loading the vocabulary, and the values that flow between them.

![The four stages through which kunai.Compile turns an expression into codegen.Output](../figures/svg/kunai-compile-pipeline.svg){#fig:kunai-compile-pipeline width=140mm}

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

## 2. Lexing and parsing

This section describes how `lexer` and `parser` turn an expression into an AST.
The parser keeps protocol and field names as strings; the resolver checks whether they exist.

### 2.1 Token kinds

The token kinds are defined as `TokenKind` in `lexer/token.go`.
A `Token` has `Kind`, `Text`, `Int`, `IntHi`, `Value` and `Pos`.

| Group | `TokenKind` |
|---|---|
| End, identifiers, numbers | `TokEOF`, `TokIdent`, `TokInt`, `TokValue`, `TokWide` |
| Keywords | `TokWhere`, `TokCapture`, `TokAll`, `TokAny`, `TokHeaders`, `TokAnd`, `TokOr`, `TokNot`, `TokIn`, `TokHas`, `TokAction`, `TokTrue`, `TokFalse` |
| Symbols | `TokSlash`, `TokAt`, `TokLBracket`, `TokRBracket`, `TokLParen`, `TokRParen`, `TokLBrace`, `TokRBrace`, `TokComma`, `TokDot`, `TokPipe`, `TokQuestion`, `TokPlus`, `TokStar`, `TokMinus`, `TokPercent`, `TokAmp`, `TokCaret`, `TokShl`, `TokShr`, `TokColon`, `TokEq` |
| Comparisons | `TokEqEq`, `TokNeq`, `TokLt`, `TokLe`, `TokGt`, `TokGe` |

The `keywords` table decides the keywords: an identifier whose spelling appears in the table gets the matching kind.
`absolute` is not in the table and is read as `TokIdent`.
Only the capture clause parser treats `absolute` specially, by looking at the integer that follows.

`TokInt` is decimal, hexadecimal with `0x`, or octal with `0o`; a value that does not fit in 64 bits is an error.
`parseUint` also refuses a decimal number with a leading zero, such as `010`.
`TokWide` is a single token of the form `int<128>(n)`, with the low 64 bits in `Int` and the high bits in `IntHi`.
`TokValue` is a literal read in value mode, with the classified `*ast.Value` in `Value`.

### 2.2 The two reading modes

The lexer has two modes: `Lexer.Next` reads structure, and `Lexer.NextValue` reads values.
This keeps the `/` in `10.0.0.0/8` and the `:` in IPv6 addresses from being mistaken for layer separators or bit-slice separators.

`NextValue` treats everything up to whitespace, `]`, `,`, `)` or `}` as a single value.
A value may contain letters, digits, `.`, `:`, `/`, `_`, `-` and `%`.
`classifyValue` classifies that string in this order:

1. If it contains `..`, it is a range.
2. If it contains `/`, it is a CIDR.
3. If it has three `.` characters and no `:`, it is IPv4.
4. If it contains `:`, it is a MAC if `isMACShape` is true and IPv6 otherwise.
5. If it has the shape of an integer, it is an integer; if it has the shape of an identifier, it is an identifier.

The parser calls `advanceValue` to switch to `NextValue` when it reads the right-hand side of a comparison inside brackets and when it reads the value list of `in [...]`.
After that value, the parser reads the next token with `Next` again.

The parser reads network literals in the where clause differently, inside `parseWherePrimary`.
The parser stores in `preCurSnap` a `Snapshot` of the position where it began reading the previous token.
`tryNetworkLiteral` returns to that position with `Restore`, reads again with `NextValue`, and accepts the result as a literal if it is IPv4, IPv6, MAC or CIDR.

Before that re-read, `Next` has already read the first digits of the literal with `readInt`. Digits that do not form an integer, such as the `08` of `08:00:27:00:00:01`, do not cause an error there when `atNetworkLiteral` finds a network literal at that position.
Otherwise, the parser goes back, reads again with `Next`, and continues with an integer, `int<128>(n)` or a field path.

### 2.3 Build the layer chain and the quantifiers

`parser/layer.go` reads the layer chain.
`parseLayerChain` collects the `parseLayerItem`s separated by `/`, and `parseLayerItem` reads a `parseLayerAtom` and a quantifier.

- `parseProtoLeaf` reads `proto`, `@label` and the list of bracket predicates. If a label is in `reservedLabels`, `parseProtoLeaf` rejects it with `label %q collides with a reserved action symbol`.
- `parseLayerAltGroup` reads `(a|b|...)`. It requires at least two alternatives and caps nesting at `maxAltDepth`, 16.
- `parseQuantifier` turns `?`, `+` and `*` into `QuantOpt`, `QuantPlus` and `QuantStar`.
- `parseQuantRange` turns `{n}`, `{n,m}` and `{n,}` into `QuantRange`. `{n}` sets `RangeMax` to n, and `{n,}` sets `RangeMax` to -1.
- Two quantifiers in a row are an error: `cannot chain quantifiers`.

### 2.4 Read bracket predicates

`parsePredicateList` in `parser/predicate.go` reads the contents of the brackets, split at `,`.
`parsePredicate` reads a field path, then decides the predicate kind from the next token.

| Form | `PredKind` | How the value is read |
|---|---|---|
| `field op value` | `PredCmp` | Reads one value with `advanceValue`. |
| `field in [v1, v2, ...]` | `PredIn` | `parseValueList` reads the list in value mode. |
| `field in @name` | `PredInSet` | The identifier after `@` is the set name. |
| `field has FLAG` | `PredHas` | Reads an identifier. |
| `options.valid` | `PredValid` | Takes no value. |

`tryParseIndexExpr` reads the subscripts of a field path.
If a subscript starts with an integer, it is a static index or a `[lo:hi]` bit-slice; if it starts with an identifier, it is a dynamic index `[proto.field]`.

### 2.5 Precedence in the where clause

`parseWhereExpr` in `parser/where.go` reads the where clause by precedence climbing.
There are six levels; a higher number binds tighter.

| Level | Constant | Operators |
|---|---|---|
| 1 | `precOr` | `or` |
| 2 | `precAnd` | `and` |
| 3 | `precNot` | The extent of the operand of `not` |
| 4 | `precCmp` | `==`, `!=`, `<`, `<=`, `>`, `>=` |
| 5 | `precAdd` | `+`, `-`, `\|`, `^` |
| 6 | `precMul` | `*`, `/`, `%`, `&`, `<<`, `>>` |

`not` reads its operand at `precNot`, so `not tcp.dport == 80` negates the whole comparison.
`whereValue` holds intermediate values and distinguishes arithmetic expressions, booleans and network literals.
`combineWhere` builds the next node from the operator and the kinds of the operands:

- `and` and `or` convert both sides to booleans and become `WAnd` or `WOr`. An integer operand becomes a `!= 0` comparison.
- A comparison with a network literal on one side becomes `WAtomLiteralCmp`. Only `==` and `!=` are allowed, and the other side must be a single field path.
- A comparison with a boolean on one side becomes `WAtomBoolEq`, and only `==` and `!=` are allowed.
- Any other comparison is `WAtomArith`; arithmetic and bit operations become `ast.ArithExpr`.

Two integer comparisons in a row are an error: `chained comparison not supported`.
`in` is not allowed in the where clause; the error tells you to use it inside brackets.
`(` can nest up to `maxParenDepth`, 32, and `parseWhereExpr` can recurse up to four times that depth.

`parseWherePrimary` reads the basic terms.
It tries, in order: `(`, `not`, `true` and `false`, `action == NAME`, `any(...)` and `all(...)`, a negative integer, a network literal, an integer, `int<128>(n)`, and a field path.
A field path that ends in `.exists` becomes `WAtomBoolExists`, and `<layer>.<option segment>.valid` becomes `WAtomBoolValid`.

### 2.6 Read the capture clause

`parser/capture.go` parses capture clauses, and if you write several, they all go into `Filter.Captures`.
Each clause can have its own `where` after it.

| Form | `CaptureKind` |
|---|---|
| `capture all` | `CapAll` |
| `capture headers` | `CapHeaders` |
| `capture headers+N` | `CapHeadersPlus` |
| `capture absolute N` | `CapAbsolute` |
| `capture <label or protocol>`, with or without `+N` | `CapToLayer` |
| `capture f1, f2` | `CapFields` |

The parser reads `absolute` as a label name when you write `capture absolute+0`.
For `CapFields`, the parser sets `Unsupported`, and codegen refuses it with `ErrNotImplemented`.

## 3. Resolve names and build the IR

This section describes how `resolve` binds the AST to the vocabulary and builds an IR that codegen can use directly.
The type rules themselves live in [Kunai DSL types and operations](dsl-types.md); this section shows which function does what.

### 3.1 The resolver entry points and Options

`resolve.Resolve(f, vocab, allowedActions)` calls `ResolveWithOptions` with an empty `Options`.
`CompileWithVocab`, which `Compile` calls, calls `ResolveWithOptions` directly and passes `caps.Lang.Action` as `allowedActions`.

| Argument | Meaning |
|---|---|
| `allowedActions` | The names that `where action == NAME` may use. If nil, every action atom is an error. |
| `Options.StrictArithLint` | Promotes suspected overflows to errors; by default they are not reported. `Compile` does not use it. |
| `Options.PacketStartsAtL3` | Declares that packets on this host start at L3, which changes the direction of the warning about the chain root. |

### 3.2 The order of work in resolveFilter

`resolveFilter` takes these steps in order:

1. Starting with the first, it resolves the layers with `resolveLayer`, passing each layer the previous one as its parent.
2. `checkChainShape` rejects chain shapes the type rules exclude, such as a leading alternation or optional layer, or an alternative that has no dispatch from its parent.
3. It checks that the labels on one protocol do not exceed `MaxLabelInstancesPerProto`, which is 2.
4. `resolveWhere` resolves the where clause, and `resolveCapture` resolves each capture clause.
5. It assembles the `ir.Program`, and `addChainRootWarning` adds a chain-root warning.
6. `checkRuntimeParents` checks that every layer that can act as a parent at run time has a dispatch.
7. `dropEmptyLayers` removes `{0,0}` layers and reselects the dispatch of the layers that follow.
8. `addUnreachableChainWarning` and `addShadowedAlternativeWarning` add warnings.
9. `markRuntimeOffsetLayers` assigns `LayerPos` and sets `NeedsRuntimeOffset` on layers whose run-time position must be saved.
10. `markCascadeParents` also sets `NeedsRuntimeOffset` on optional layers whose presence must be checked when deciding a dispatch.

Warnings go into `Program.Warnings`, and codegen copies them to `Output.Warnings`.

### 3.3 Bind layers to the vocabulary and select the dispatch

`resolveLayer` looks up the `ProtocolSpec` with `r.vocab[al.ProtoName]` and reports `unknown protocol` if there is none.
It then resolves the bracket predicates with `resolveBracketPredicate` and selects the dispatch when there is a parent.

A dispatch is the check made when moving from a parent layer to a child layer.
`selectDispatch` calls the child's `SelectDispatchConst(parentName)` to find a const that names the parent.
`SelectDispatchConst` prefers a Field dispatch over a NoCheck dispatch.
If there is no const and the child's `IsSelfValidating` is true, it synthesizes `DispatchSelfValidating`.
If none applies, the error is `no dispatch constant for`.

| `vocab.DispatchType` | Meaning | Instructions at the boundary |
|---|---|---|
| `DispatchField` | Checks that a field of the parent equals the const value. | A load of the parent field and a comparison. |
| `DispatchNoCheck` | Takes the next layer as given, with no check. | None. |
| `DispatchSelfValidating` | The select of the child's parser block validates it. | None for a required layer. For an optional layer, `emitSelfValidationProbe` checks the validating field first. |

When the parent is an alternation, `selectAltParentDispatch` collects each alternative's const.
If the kind, field, value, width, `AltValues`, and `RequiredMask` all agree, one check is enough and `IsAltDiverged` is false.
If they do not agree, it sets `IsAltDiverged`, and codegen chooses the check by the number of the alternative that matched.
In that case, if any alternative has a dispatch other than a Field dispatch, the error is `alternation alts disagree on dispatch`.

`flattenAltMembers` flattens nested alternations.
An inner alternation with a quantifier is not flattened, and `checkChainShape` refuses it.
If an alternative of an alternation has `in @set`, `resolveAlternation` reports an error.

### 3.4 Register labels and automatic numbers

`resolveLayer` sets `Index` to the layer's position among the layers of the same protocol.
If the layer has `@label`, it registers the layer under that name in `labels`.
A label that equals a protocol name is an error, and so is a duplicate label.
Every layer, with or without a label, is also registered under the `autoKey` `<proto>#<Index>`.
This table becomes `Program.LabelTable`.

The lexer does not accept `#`, so an expression cannot use `<proto>#<Index>`.
`lookupByQualifier` resolves the head of a field path in the where clause.
If the name is in `labels`, it returns that layer. If it is a protocol name, it returns the layer only when the chain has exactly one layer of that protocol and its quantifier does not repeat.
If there are two or more, or the layer may repeat, the error tells you to add a label.

### 3.5 Resolve field references and check types

`resolveQualifiedField` turns a field path in the where clause into an `ir.FieldRef`.
It strips a trailing bit-slice with `detachTrailingSlice` before resolving and restores it with `attachSlice`.
A path has 2 to 5 parts separated by `.`, and its shape decides how it is resolved:

| Path | Resolved by | Target |
|---|---|---|
| `<layer>.<field>` | `resolvePrimaryField` | A field of the primary header. |
| `<layer>.<aux>.<field>` | `resolveAuxField` | A field of a single aux header. |
| `<layer>.<aux>[i].<field>` | `resolveAuxStackField` | An element of an aux header stack. The index is a static integer or a field of the same layer. |
| `<layer>.<aux>.<field>` written inside `any` or `all` | `resolveAuxStackIterField` | A stack element without an index, which is iterated over. |
| `<layer>.<option segment>.<NAME>.<field>` | `resolveOptionField` | A field of an option that the TLV walk found. If `<field>` is `exists`, it tests for presence. |
| `<layer>.<option segment>.<NAME>.<stack>[i].<field>` | `resolveOptionStackField` | An element of a stack inside an option. |

The default `<option segment>` is `options`; `@kunai_option_segment` overrides it.
`<NAME>` is lowercased and matched against the out parameters of the parser block.

A `FieldRef` has `Layer`, the primary `Field`, `Aux` for an aux field, and the bit-slice `Slice`.
An `AuxRef` holds the out parameter name, header name, position from the layer start, size, gating, and field bit positions. It also holds `StackIndex` for the stack index and `OwnerOption` for a stack inside an option.

The type checks are in `resolve/typing.go`.
`checkLiteralWidthShape` checks that a network literal fits the width of the field, and `checkBracketIntFit` checks that an integer value fits that width.
`checkArithCondition` checks the widths of arithmetic expressions. `tryDesugarMultiLDXSliceCmp` rewrites a comparison of a slice too wide for one load into an `and` or `or` chain of comparisons, one per load width.
`lintArithCondition` turns suspected overflows into errors when `Options.StrictArithLint` is set.
The type error messages are collected in `resolve/typing_errors.go`, and `typing_errors_test.go` checks them against the list in [Kunai DSL types and operations §8](dsl-types.md#8-type-errors).

The parser and the resolver set `Unsupported` on forms that are grammatically correct but cannot be generated.
`resolveBracketPredicate` fills in the message for `has` predicates, and `resolveCapture` for captures that take a list of fields.
`checkUnsupported`, `genPredicate` and `computeCapture` in codegen wrap that message in `ErrNotImplemented` and return it.

### 3.6 An example of the IR

The IR is defined in `pkg/kunai/ir/ir.go`.
A `Program` has `Layers`, `Where`, `Captures`, `LabelTable`, `Warnings` and `Pos`.
A `LayerInstance` has `Spec`, `Label`, `Index`, `LayerPos`, `Predicates`, the quantifier fields `Quant`, `RangeMin` and `RangeMax`, `Dispatch`, `Alternation`, `Unsupported`, `NeedsRuntimeOffset` and `Pos`.
An alternation layer has no `Spec`; its alternatives are listed in `Alternation`.

Take this expression as an example:

```
eth/ipv4@outer/udp/gtp/ipv4@inner/tcp[dport==443] where outer.dst == inner.src
```

The main points of the IR that the resolver builds are:

```
Program
├─ Layers
│   [0] eth   Index=0 LayerPos=0 Dispatch=nil
│   [1] ipv4  Index=0 LayerPos=1 Label="outer" Dispatch=DispatchField(KUNAI_IPV4_ETH_ETHERTYPE)
│   [2] udp   Index=0 LayerPos=2 Dispatch=DispatchField(KUNAI_UDP_IPV4_PROTOCOL)
│   [3] gtp   Index=0 LayerPos=3 Dispatch=DispatchField(KUNAI_GTP_UDP_DPORT)
│   [4] ipv4  Index=1 LayerPos=4 Label="inner" Dispatch=DispatchSelfValidating
│             NeedsRuntimeOffset=true
│   [5] tcp   Index=0 LayerPos=5 Dispatch=DispatchField(KUNAI_TCP_IPV4_PROTOCOL)
│             Predicates=[PredCmp dport == 443]
├─ Where  WAtomArith  ArithL=FieldRef{Layer=[1], Field=dst}  Op=CmpEq
│                     ArithR=FieldRef{Layer=[4], Field=src}
└─ LabelTable  outer, inner, eth#0, ipv4#0, ipv4#1, udp#0, gtp#0, tcp#0
```

gtp has no const that names ipv4, so the inner ipv4 gets `DispatchSelfValidating` through `transition select(hdr.version)` in its parser block.
The outer ipv4 and gtp have parser machines, so their lengths are known only at run time.
The inner ipv4, which the where clause reads, therefore has `NeedsRuntimeOffset` set, and codegen saves the start of this layer in a stack slot.
The position of the outer ipv4 is known statically, so it is not marked.

### 3.7 Error types and typical messages

This section lists the error types each stage returns, how positions are attached, and the messages users see most often.
Errors from loading `.p4` files are in [vocabulary authoring guide §9](dsl-vocab-authoring.md#9-what-the-loader-and-the-codegen-reject).

| Type | Returned by | Position |
|---|---|---|
| `*lexer.SyntaxError` | lexer, parser | Has `File`, `Pos`, `Message`, and `Hint`. `parser.SyntaxError` is an alias of the same type. |
| `*resolve.ResolveError` | resolver | An alias of `lexer.SyntaxError`, carrying the position in the same form. |
| `*codegen.PositionedError` | codegen | Has `Pos` and `Wrapped`; `Unwrap` returns the inner error. |
| `codegen.ErrNotImplemented` | codegen | A form that is well typed but that the generator does not handle. It is wrapped with a reason. |
| `codegen.ErrVlanInMetadata` | codegen | A type error on hosts that keep the VLAN tag in metadata, when an outer vlan or qinq layer is required. It does not wrap `ErrNotImplemented`. |

A position is the line and column of `ast.Position`, and `Error` puts it at the front, as in `1:29: ...`.
`SyntaxError.Error` does not include `Hint`, so the caller prints it separately.

codegen attaches positions with `withPos`.
`withPos` does nothing if the error chain already has a `PositionedError`.
So the outer position from `genLayer` or `genCondition` does not overwrite the position attached to each predicate, and the innermost position remains.
A `PositionedError` whose `Pos` has line 0 prints only the message.
Callers can recognize implementation limits with `errors.Is(err, codegen.ErrNotImplemented)`.

Typical messages from the resolver:

| Gist of the message | Meaning |
|---|---|
| `unknown protocol "foo"` | The protocol name is not in the vocabulary. |
| `no dispatch constant for "foo" under "udp"` | There is no Field or NoCheck const from the parent to the child, and the child does not validate itself. If the parent is an alternation, the message says `under alternative "..."`. |
| `repeated foo needs a dispatch constant under itself` | A quantifier that can repeat two or more times has no dispatch to itself. |
| `alternation alts disagree on dispatch for "tcp" and at least one alt uses ... dispatch` | The dispatches of the alternatives do not agree, and one of them is not a Field dispatch. |
| `label "x" collides with protocol name`, `duplicate label "x"` | The label equals a protocol name, or is used twice. |
| `protocol "ipv4" has 3 labeled instances; MVP supports up to 2` | One protocol has too many labels. |
| `unknown label or protocol "x"`, `protocol "x" is ambiguous` | The head of a field path in the where clause does not identify one layer. |
| `` `action == X` is not available on this host `` | The host does not pass `Lang.Action`. |

Typical messages from the parser:

| Gist of the message | Meaning |
|---|---|
| `'in' is only valid in bracket predicates` | `in` was written in the where clause. |
| `chained comparison not supported; use 'and' to combine` | Integer comparisons were chained. |
| `ordered comparison < not allowed for network literals` | An ordered comparison was used with a network literal. |
| `label "X" collides with a reserved action symbol` | The label equals an action name of the host. |

The next table lists typical messages codegen returns with `ErrNotImplemented`.
The limit values are in the table in §7.1.

| Gist of the message | Meaning |
|---|---|
| `alternation with N alts exceeds MVP cap 4` | The alternatives exceed `altCountCap`. |
| `{1,9} on "ipv4" unrolls to 9 parser machines, more than the 8 supported` | The repetition of a layer with a parser machine exceeds `staticMachineChainCap`. |
| `chain "vlan" max iterations N exceeds verifier-safe cap 32` | The repetition of a fixed-length layer exceeds `bpfLoopChainCap`. |
| `parser machine P self-loop depth N exceeds cap M`, `multi-state self-loop depth N exceeds cap M` | The iterations of a parser machine loop exceed the limit. |
| `callback "..." has N branch instructions (threshold 64)` | The branches of a bpf_loop callback exceed `callbackBranchThreshold`. |
| `select key ... is N bits; MVP supports up to 8` | A select key field of a parser machine is wider than 8 bits. |
| `variable-trail select with N keys exceeds stash slots` | The select keys to stash exceed the three `stashKeySlots`. |
| `variable-trail scale N is not a power of two` | The scale of a variable-length tail is not a power of two. |
| `... end N bytes past the 512-byte BPF stack` | A slot of the stack plan does not fit in the BPF stack. |
| `field-list capture is not yet implemented`, `'has' predicate not yet implemented` | A form with `Unsupported` set. |
| `` `in @x` needs a host that supports set matching `` | The host does not pass `Lang.SetSlots`. |

The list of type errors is in [Kunai DSL types and operations §8](dsl-types.md#8-type-errors).

## 4. The skeleton of code generation

This section describes the order of work in `codegen.Gen`, the instructions generated for one layer, and the register and stack conventions.

### 4.1 The order of work in codegen.Gen

`Gen` proceeds in this order:

1. `checkHostLayerSupport` rejects layers that can never match under the host's `HostLayout`, reporting `ErrVlanInMetadata`. Because this is a type error, it is reported before any generation limit.
2. `checkUnsupported` rejects layers with `Unsupported` set and quantifiers that are not supported.
3. `computeCapture` computes the `CaptureInfo` and joins the `where` clause of each capture to the main where clause with `and`. §8 describes this.
4. `foldBooleanConstants` folds constants in the where clause. If the result is constant false, it returns only `R2 = 0` and `Ja filter_result`.
5. `Mov R4, 0` sets the layer position to 0.
6. `collectQueriedOptions` collects the options and stack elements that the where clause, the captures, and the bracket predicates read. Inside it, `planStack` builds the stack plan. §4.4 describes this.
7. `buildAccPlan` decides whether equality comparisons of two or more options in one TLV layer can be folded into a single accumulation of bits. [Generate filters on several TCP options with a bit accumulator and forget](dsl-multi-option-accumulator.md) describes how.
8. For each layer, it calls `genLayer` and collects the instructions and callbacks.
9. If there is an accumulation plan, it emits `emitAccMaskCheck` and then the rest of the where clause with `genCondition`.
10. At the end, it places the accept path, `Mov R2, 1` followed by `Ja filter_result`, and the reject path, `Mov R2, 0` at `dsl_reject`.
11. It assembles the `Output` and uses `Instructions().SymbolOffsets()` to check that no label is placed twice.

`labeler` assigns labels of the form `dsl_<prefix>_<n>`.
The numbers are scoped to a single `Gen` call, so the same expression always produces the same instructions.

### 4.2 Build the instructions of one layer

`genLayer` calls `genLayerInner` and attaches the layer position to any error.
`genLayerInner` chooses the generating function based on the shape of the layer.

| Shape of the layer | Function |
|---|---|
| Alternation | `genAlternation` |
| No quantifier, with a parser machine | `genParserMachine` |
| No quantifier, no parser machine | `genStaticLayer` |
| `?`, with a parser machine | `genOptionalMachineLayer` |
| `?`, no parser machine | `genStaticChain`, as `{0,1}` |
| `{n,1}`, that is `{0,1}` or `{1,1}` written as a range, with a parser machine | `genParserMachine` for `{1,1}`, `genOptionalMachineLayer` for `{0,1}` |
| Repeating quantifier, with a parser machine | `genStaticMachineChain` |
| `{n,m}` with m at most `staticChainCap` | `genStaticChain` |
| Any other `{n,m}`, `+`, `*` | `genBpfLoopChain` |

`genStaticLayer` emits instructions in this order:

1. `emitBounds` emits a check that jumps to `dsl_reject` if `R0 + R4 + hs > R1`. `hs` is the size of the primary header in bytes.
2. For every layer except the first, `genParentDispatch` emits the dispatch from the parent.
3. `dispatchJoin` places the join point for the path where the preceding optional layer was absent.
4. `emitPredicates` emits the bracket predicates in order.
5. `emitStaticLayerTail` emits the save of the layer position, `Add R4, hs`, and the advance over the optional fields selected by flags.

A dispatch instruction reads a parent field after the position has already moved past the parent.
R4 points at the start of the child layer, so the parent field is read at the negative offset `fieldOff - parentHS`.
If the length of the parent is known only at run time, the start of the parent is read from the layer-entry slot that the parent saved.
An alternation places each alternative's dispatch as a guard and moves on to the next alternative if it fails.
If a layer reads the number of the matched alternative, each alternative writes its number to the matched-member slot of the stack plan.

### 4.3 Keep the register roles

The package doc of `codegen/codegen.go` describes the register conventions.
The [host ABI reference](host-abi-reference.md#6-keep-registers-intact-at-the-filter-boundary) lists the conventions as the host sees them; this section shows how the generator applies them.

| Register | Role in the main instructions |
|---|---|
| R0 | Start of scratch. Reloaded from ctx after a bpf_loop call. |
| R1 | End of scratch, the upper limit for bounds checks. Reloaded from ctx after a bpf_loop call. |
| R2 | Holds the result, 1 or 0, at the end. Along the way, it also holds predicate constants. |
| R3 | Work register. Used for field loads and comparisons. |
| R4 | `offsetBase`: the position where the current layer starts within scratch. |
| R5 | Work register. Acts as `matchedAltReg` when reading the number of an alternative in an alternation. |
| R6 to R9 | Neither read nor written. The main instructions call no bpf2bpf functions, and the only helper they call is `bpf_loop`. |
| R10 | Stack. Follows the layout in §4.4. |

A bpf_loop callback runs in its own frame, where the registers mean different things.

| Register | Role in a callback |
|---|---|
| R1 | The iteration number passed by bpf_loop. Becomes a work register after it is read. |
| R2 | Pointer to ctx, which points at `R10 - 208` in the main frame. |
| R3 | The cursor, read from `offset` in ctx. |
| R4 | The start of scratch, read from `scratchStart` in ctx. |
| R5 | The end of scratch, read from `scratchEnd` in ctx. |
| R0 | Work register; holds the callback's return value at the end. |
| R6, R7 | Sometimes used, but only inside the callback. The BPF calling convention preserves the caller's values. |

To read a slot of the main frame from a callback, `mainStackOffsetFromCb(slot)` converts it to an offset from R2.

### 4.4 Check the stack layout

kunai uses the stack from `KunaiStackTop` at -56 down to the bottom of the BPF stack at -512.
The host uses the area above that.
kunai touches the host's area only through the `ActionFetcher` instructions that the host passes and the slots that `SetSlotResolver` returns.
The offsets in the table below are relative to R10, and each slot occupies 8 bytes starting at its offset.

| offset | Constant | Content |
|---|---|---|
| -56 to -176 | `arithStackBase`, `maxArithDepth`, `arithStackSlot` | 16 slots that save the left-hand side of arithmetic. The slot for depth d is `-56 - 8*d`. |
| -208 | `bpfLoopCtxOffsetSlot`, `bpfLoopCtxBaseOffset` | `offset` of the bpf_loop ctx. R2 + 0 from a callback. |
| -200 | `bpfLoopCtxScratchStartSlot` | `scratchStart` of ctx. R2 + 8 from a callback. |
| -192 | `bpfLoopCtxScratchEndSlot` | `scratchEnd` of ctx. R2 + 16 from a callback. |
| -184 | `bpfLoopCtxLayerEntrySlot` | `layerEntry` of ctx, also called the layer-entry slot. R2 + 24 from a callback. |
| -216, -224 | `parserCounterSlotsBase`, `parserCounterMaxSlots` | Two ParserCounter slots. |
| -232 to -512 | `stackPlanTop`, `bpfStackBottom` | The stack plan, with 36 slots. |

`arithStackBase` in `codegen/where.go` describes how the arithmetic slots are used.
The 128-bit path uses the five slots 0 to 4 as `arith128ReservedSlots`, and `Bool == Bool` stores the value of its left-hand side starting at slot 15 and moving downward.
A parser machine stashes select keys in `stashKeySlots` in `parser_select.go`, at offsets -56, -64, and -72.
These offsets are also arithmetic slots 0 to 2, but the two uses do not overlap in time. The parser machines run inside the layer instructions, while arithmetic belongs to the where clause that `genCondition` emits after all layers.

The layer-entry slot holds the start of a layer whose length is known only at run time.
`emitStaticLayerTail` and a parser machine's entry code write R4, which holds the start of that layer, into the slot.
The next layer's dispatch reads the parent's start from the slot, then writes its own start.
To avoid overwriting the slot before it is read, `emitState` in `parser_state.go` writes it after the dispatch.

The stack plan packs slots downward from `stackPlanTop`; how many it packs depends on the expression.
`planStack` places five kinds of slot, in this order:

1. The entry slots of layers with `NeedsRuntimeOffset`. One per `LayerPos`; the alternatives of an alternation share that slot.
2. The dynamic aux slots of each layer. They hold the positions of options found by the walk or the number of elements pushed. The demand collected by `collectQueriedOptions` decides how many there are.
3. The matched-member slots of alternations whose matched alternative is read.
4. The option-validity slots of layers that `.options.valid` reads.
5. The write-back slots of layers of protocols that declare `@kunai_writeback`.

Only the slots that are needed take space, so the number of layers is not limited as such.
If the total exceeds 36 slots, `stackPlanner.take` returns `ErrNotImplemented`.

### 4.5 Write instructions that pass the verifier

The generator emits instructions in forms that let the verifier prove the ranges.
These patterns recur:

- Constants are embedded byte-reversed. LDX reads the packet's network-order bytes as little-endian, so if `byteSwap` reverses the constant's bytes beforehand, `==` and `!=` compare without a byte swap at run time. `tcp[dport==443]` becomes `JNE R3, 0xBB01`.
- Ordered comparisons first convert the value to a number with `asm.HostTo(asm.BE, ...)`, then compare.
- `foldOffsetIntoScalar` folds a negative offset into a non-negative scalar before adding it to a pointer, because the verifier refuses loads from a pointer advanced by a constant negative offset.
- `boundedScalarLoad` compares the scalar with `ScratchBufSize - size` before the pointer comparison. When scratch is a map value, the verifier does not narrow the scalar's upper bound from the pointer comparison.
- A dynamic index is compared with the stack capacity, `JGE R3, Capacity`, right after the load.
- An instruction that only carries a label is `Mov R3, R3`. For a label where paths join after a bpf_loop call, the helper clobbers R3, so the generator uses `Mov R0, R0`.
- The generator masks the cursor that a bpf_loop callback writes back to ctx. §6.3 covers this.
- `assertCallbackComplexity` counts a callback's branches and stops compilation when they exceed `callbackBranchThreshold`.

## 5. Lower conditions to instructions

This section explains how the generator emits bracket predicates, the where clause, `any` and `all`, and action atoms.

### 5.1 Generate bracket predicates

`genPredicate` in `codegen/predicate.go` generates bracket predicates.
A predicate is part of a layer's check; if the predicate fails, the generated code jumps to `dsl_reject`.
`genPredicate` first emits a check that a static stack index does not exceed the number of extracted elements, then selects a function based on `PredKind`.

| Predicate | Function | How it is generated |
|---|---|---|
| Comparison with an integer | `emitIntPredicate` | `==` and `!=` compare with the byte-reversed constant. Ordered comparisons convert the value to a number before comparing. |
| IPv4 | `emitIPv4Predicate` | Reads 4 bytes once and compares. For ordered comparisons, `emitOrderedWireCmp` converts the value to host order first. |
| IPv4 CIDR | `emitIPv4CIDRPredicate` | ANDs the value with the byte-reversed mask and compares it with the byte-reversed prefix. |
| IPv6 | `emitIPv6Predicate` | Reads 8 bytes twice and compares. An ordered comparison compares the low 8 bytes when the high 8 bytes do not decide. |
| IPv6 CIDR | `emitIPv6CIDRPredicate` | Emits a mask and a comparison for each 8-byte half. |
| MAC | `emitMACPredicate` | Compares in two parts, 4 bytes and 2 bytes. Ordered comparisons use the same split. |
| `in [...]` | `emitInPredicate` | The generated code reads integers, ranges, IPv4, and CIDRs once, then follows with a list of comparisons. For IPv6 and MAC, `emitInAddrList` reads once per element. |
| `in @set` | `emitInSetPredicate` | Only writes the field to the host's slot and does not affect the decision. See the [host ABI reference](host-abi-reference.md#53-receive-set-keys-through-extractions). |
| `options.valid` | Inside `genPredicate` | Rejects if the option-validity slot is 0. |

The comparison for `ipv4[src==10.0.0.0/8]` is `And R3, 0xff`, followed by a comparison with a register holding 10.
Both are byte-reversed values.

For a layer with a parser machine, `splitPredicates` divides the predicates into those evaluated before the walk and those evaluated after.
Predicates that read options the walk finds are evaluated once the positions are known, so they belong after the walk.

### 5.2 Short-circuit the where clause

`genCondition` in `codegen/where.go` generates the where clause.
Each node is emitted to fall through to the next instruction when true and jump to its failure label when false.

- `genAnd` emits the left side then the right, both with the same failure label.
- `genOr` makes the left side's failure label the entry of the right side and skips the right side with `Ja` when the left side is true.
- `genNot` emits the inner node with its own success label, then jumps to the failure label when the inner node is true.

Labels are numbered, as in `dsl_or_right_<n>`, so the same shape can appear any number of times without collisions.
An atom that reads a field from a layer that may be absent first checks that the layer is present and is false if it is not.

### 5.3 Save intermediate arithmetic results

Arithmetic evaluates the tree bottom-up and leaves the result in R3.
A binary operation evaluates the left-hand side, saves it in `arithStackSlot(depth)`, evaluates the right-hand side, then reads the left-hand side back into R5 and computes.
Depth is limited to `maxArithDepth`, 16; deeper nesting is `ErrNotImplemented`.
`Bool == Bool` uses one level per nesting, so arithmetic inside it has that many fewer levels.
128-bit values are handled as two 64-bit halves, and `genArithCompare128` and related functions carry the high and low halves through the stack.

### 5.4 Read fields from run-time positions

The where clause finds the start of a layer with `layerAnchorFor`, then reads the field.

| Anchor | When used | How it reads |
|---|---|---|
| `absAnchor` | The layer's position is known statically | Adds the static prefix length to R0 and reads. |
| `slotAnchor` | The layer has `NeedsRuntimeOffset` set | Reads the start position from the entry slot, adds it to R0, and reads. |
| `r4Anchor` | Predicates during layer processing | Reads relative to R4. |

An expression without variable-length layers reads everything through `absAnchor` and uses no slots.

The walk reads fields of the options it finds through `genArithFieldLoad` and `emitScalarFieldLoad`.
`dynamicOffsetSlotFor` returns the slot holding the option's position; the read loads the slot value into R3 and makes the atom false if it is `dynamicAuxSentinel`, -1.
Otherwise, it adds the field offset to that position and reads with `boundedScalarLoad`.
`emitDynamicAuxSentinelInit` sets the slot to -1 at parser-machine entry, and the walk overwrites it with the position when it finds the option.

### 5.5 Expand any and all

`any(...)` and `all(...)` evaluate the inner condition for each element of an aux header stack.
The resolver's `findQuantTarget` selects the target stack and stores it in `Condition.QuantTarget`.
There are two ways to generate this code, and `useBpfLoopAuxWalk` in `where_auxloop.go` picks one by shape.

| Method | Function | Shapes it is chosen for |
|---|---|---|
| Static expansion | `genQuantUnroll` | Every shape that does not meet the bpf_loop condition below. |
| bpf_loop | `genQuantBpfLoop` | The stack capacity exceeds `staticAuxCap`, 2, and the inner condition is a single `==` between an iterated element's field and a network literal. The field is byte-aligned, the element count is readable at run time, and the stack is not counted by pushes. |

Static expansion copies the inner condition once per capacity slot and sets the element index of each copy with `rebindIterator`.
For a stack whose number of elements can be read at run time, `emitCountGuard` compares the index with that number before each copy and skips any copy out of range.
For a stack counted by pushes, the number of copies is reduced to `StackPushBound`.
`any` jumps to the success label on the copy where the inner condition is true, and `all` jumps to the failure label on the copy where it is false.

The bpf_loop method calls the callback once per capacity slot.
It uses the ctx `offset` field as the result flag, which the main instructions set to 0 before the call.
The callback sets the flag to 1 on a matching element for `any`, and on a non-matching element for `all`.
After the call, `any` jumps to the failure label if the flag is 0, and `all` jumps to it if the flag is not 0.

A capacity above `bpfLoopChainCap`, 32, is `ErrNotImplemented`.
For a stack inside an option, the main instructions check the option's position; if the option is absent, they leave the flag at 0 and skip the loop.

`all` is false when the number of elements the header declares exceeds the stack capacity.
`truncatedStackGuard` emits this comparison.
For a stack in a layer that may be absent, `withQuantLayerGuard` checks once that the layer is present; if it is not, both `any` and `all` are false.

The following two expressions use bpf_loop and static expansion, respectively.

```
eth/ipv6/srv6/ipv6 where any(srv6.segments.addr == fc00::1)  # compiles
eth/ipv6/srv6/ipv6 where any(srv6.segments.addr[0:16] == 0xfc00)  # compiles
```

### 5.6 Read action atoms

`genActionAtom` generates `action == NAME`.
It reads the action value into R3 with the instructions that the host's `ActionFetcher.EmitFetch(R3)` emits, then compares it with `Lang.Action[NAME]` using `JNE.Imm32`.
The comparison is 32 bits wide, so negative values such as `TC_ACT_UNSPEC`, -1, also match the low 32 bits of R3.
The [host ABI reference](host-abi-reference.md#22-pass-actions-and-sets-with-langcaps) describes which instructions a host returns.

## 6. Walk variable-length layers

This section describes how repeating layers and layers whose length depends on their contents are generated.
There are two ways to write variable-length structures.
Headers of the same shape that follow one another on the outside, such as VLAN and MPLS, are separate layers repeated with a quantifier.
Elements inside a single header, such as SRv6 segments and TCP options, are read as aux headers by the protocol's parser block.

### 6.1 Expand a chain of fixed-length layers statically

For `{n,m}` on a fixed-length layer with m at most `staticChainCap`, 4, `genStaticChain` in `chain.go` emits the instructions for m iterations.
`?` takes the same path, as `{0,1}`.

- If n is 1 or more, the first iteration is the same as an ordinary layer. If n is 0, `emitPeekedIterZero` peeks at the parent's dispatch and skips the whole chain if the peek fails.
- From the second iteration on, it peeks at the dispatch from the previous header to itself. A repeating protocol therefore needs a `KUNAI_<SELF>_<SELF>_*` const.
- A failure before n headers are found is a reject. A failed peek after n headers ends the chain and continues at `dsl_chain_done_<index>`.
- A protocol with `<SELF>_CHAIN_END_<FIELD>`, such as MPLS, ends the chain at the end-of-stack bit. If the chain has not ended when the limit is reached, `chainEndRequire` rejects.

### 6.2 Run a chain with bpf_loop

`genBpfLoopChain` in `bpfloop.go` generates `+`, `*`, `{n,}` and `{n,m}` with m above 4 on fixed-length layers.
The first iteration goes into the main instructions, and the remaining iterations become a bpf2bpf callback invoked with `bpf_loop`.

1. It emits the first iteration with `genStaticLayer`, or with `emitPeekedIterZero` if that iteration is optional.
2. If the first header already marks the end, it ends the chain without calling the loop. If n is 2 or more, that case is a reject.
3. It writes R4, R4, R0 and R1 to `offset`, `layerEntry`, `scratchStart` and `scratchEnd` in ctx.
4. It calls `bpf_loop(maxIter - 1, &callback, &ctx, 0)`. `maxIter` is the iteration limit `chainMaxIter` returns; for an open upper bound it uses the protocol's `MAX_DEPTH`.
5. After the call, it reloads R4, R0 and R1 from ctx and rejects if R4 exceeds `ScratchBufSize`.
6. If n is 2 or more, it checks that the number of bytes advanced, divided by the header size, is large enough.
7. If the last header does not mark the end, `chainEndRequire` rejects.

`genBpfLoopCallback` builds the callback.
On entry it reads R3, R4 and R5 from ctx, peeks at the dispatch to itself, and returns 1 to end the loop if the peek fails.
A bounds check or predicate that fails after the dispatch passes is not the end of the chain but a rejection of the packet.
To reject, the callback writes -1 to `offset` in ctx and then returns 1.
`JGT R4, ScratchBufSize` in the main instructions is an unsigned comparison, so it treats -1 as a reject.

The first instruction of the callback carries the BTF of `chainCallbackFunc` through `btf.WithFuncMetadata`.
The host places the callbacks after its own last `Return` and puts `MainFilterFuncBTF` on the first instruction of main.

A `maxIter` above `bpfLoopChainCap`, 32, is `ErrNotImplemented`.
A callback can advance only by a fixed size, so repeating a variable-length layer without a parser machine is also `ErrNotImplemented`.

### 6.3 Mask the cursor that a callback writes back

When a callback writes the cursor back to ctx, it goes through `storeCallbackCursor` in `bpfloop.go`.
The function ANDs a copy of the cursor with `callbackCursorMask`, `0x3ff`, then writes the copy.
Everywhere the cursor is written back, it has already been checked to be at most `ScratchBufSize`, so the value does not change.
To the verifier, the ANDed value has no register ID, no constant difference from other registers, and no lower bound.
States that differ only in the kind of option or the number of iterations therefore merge, and the verifier's work does not grow.

The reasoning behind the decision and the measurements are in [ADR 0003](adr/0003-mask-bpf-loop-cursor.md).
On every kernel in CI, `TestVerifierStats` in `pkg/kunai/dsltest` tracks the verifier's work.

### 6.4 Lower a parser machine to instructions

Unless the parser block is a single state that extracts the primary header and accepts, the loader builds a `vocab.ParseStateMachine`.
`genParserMachine` in `parser_state.go` emits one basic block per state.

| Transition | Instructions |
|---|---|
| `accept` | `Ja` to the layer's done landing. |
| `reject` | `Ja` to `dsl_reject`. |
| Direct transition to another state | `Ja` to that state's label. |
| `transition select` | A sequence that reads the key, compares it with each case, and branches. `selectAddr` in `parser_select.go` decides how the key is read. |
| Transition back to the same state | `emitSelfLoop` turns it into a bpf_loop callback. |
| Loop back through several states | `emitMultiStateSelfLoop` turns it into a bpf_loop callback. |

The entry state emits instructions in this order:

1. The dispatch from the parent, emitted with `emitEntryDispatch`.
2. A write of R4 to the layer-entry slot.
3. A write to the write-back slot if there is `@kunai_writeback`, and to the entry slot if there is `NeedsRuntimeOffset`.
4. `emitDynamicAuxSentinelInit` sets the option position slots to -1 and the push-count and accumulator slots to 0. The same call sets the option-validity slot to 1.
5. `emitCounterSlotInit` sets the ParserCounter slots to 0.
6. The body of the state.

For an optional layer, the initialization in step 4 and the 0 written to the write-back slot are emitted before the dispatch.
As a result, instructions that read the slots see defined values even on the path where the layer is absent.

A state that transitions back to itself runs its first iteration as the state body in the main instructions.
When the transition points back to itself, control goes to the entry of the loop, and `emitSelfLoop` calls bpf_loop with the remaining iterations as a callback.
The iteration limit is the protocol's `MAX_DEPTH`; above `bpfLoopChainCap`, the result is `ErrNotImplemented`.
IPv6 extension headers and GTP extension headers follow this shape.

To repeat a layer with a parser machine, `genStaticMachineChain` lays out one machine per instance.
An open upper bound is replaced by `MAX_DEPTH` instances, and the limit is `staticMachineChainCap`, 8.

Each instance after the first checks the dispatch to itself from the start position the previous instance left in the layer-entry slot.
If the check fails, the chain ends, and the slot keeps the value of the last instance that matched.
Each instance's option walk has its own bpf_loop, so bpf_loop calls are never nested.

The machine ends with a done landing, and all paths join there.
For walks that count elements, as in SRv6, `emitAuxWalkTailReanchor` resets R4 to the position of the next header after the done landing.

### 6.5 The eight vocabulary mechanisms from the generator's side

The vocabulary provides eight mechanisms for declaring variable-length structures.
The table below gives the declaration for each mechanism and the function that generates it.
For how to write the declarations, see [vocabulary authoring guide §7](dsl-vocab-authoring.md#7-choose-a-mechanism-for-a-variable-length-structure).

| Mechanism | Declaration | Bundled example | Generator entry point |
|---|---|---|---|
| 1 | `pkt.advance(((bit<N>)(hdr.<F> - K)) << S)` in a state | nsh | `emitVariableTrail` in `parser_trail.go` |
| 2 | `<SELF>_CHAIN_END_<FIELD>` and `<SELF>_MAX_DEPTH` | mpls | `chainEndCheck` and `chainEndRequire` in `bpfloop.go` |
| 3 | A parser block whose state transitions to itself | ipv6, gtp extension headers | `emitSelfLoop` in `parser_loop.go` |
| 4 | An `out h_t[N] name` stack and a state that pushes onto it | srv6 segments | `emitStackEntryAddress` and `emitAuxWalkTailReanchor` in `codegen.go` |
| 5 | `out h_t name` gated by a select | gtp opt | `emitAuxGating` in `codegen.go` |
| 6 | `<SELF>_OPT_FLAGS_BYTE_OFFSET`, `<SELF>_OPT_TRIGGER_<NAME>`, `<SELF>_OPT_LEN_<NAME>` | gre | `emitFlagTriggers` in `codegen.go` |
| 7 | A multi-state loop that branches on the lookahead kind and comes back | tcp options | `emitMultiStateSelfLoop` in `parser_loop.go` |
| 8 | A loop that counts what remains with `ParserCounter` | ipv4 and geneve options, srv6 segments | `parser_counter.go` and `parser_loop.go` |

#### Mechanism 1: a trailer after the primary header

`emitVariableTrail` in `parser_trail.go` lowers a `pkt.advance` whose length comes from a primary field.
The loader computes the field's byte position, mask, shift, scale, and subtrahend; the generator then subtracts the subtrahend from `((byte & mask) >> shift) * scale` and adds the result to R4.
If the value is below the subtrahend, it fails and compares the new R4 with both `ScratchBufSize` and the end of scratch.
`emitVariableTrailInline` emits the same computation inline, while `emitVariableTrailCallback` emits it inside a callback.
The contents of the trailer cannot be read as fields.

#### Mechanism 2: the end of a chain of the same header

`<SELF>_CHAIN_END_<FIELD>` ends the chain when a field in the extracted header equals the value.
`chainEndCheck` emits the end check in both static expansion and bpf_loop callbacks, and `chainEndRequire` rejects if the chain has not ended at the quantifier's limit.
`<SELF>_MAX_DEPTH` is the iteration limit for open quantifiers.

#### Mechanism 3: a state that loops back to itself

The first iteration lives in the main instructions, and `emitSelfLoop` builds the callback for the remaining iterations.
The callback emits the state body and its transitions; on a transition back to itself it returns 0 to continue, and otherwise it returns 1 to end.
After the loop, control jumps to the done landing.

#### Mechanism 4: a stack of aux headers

`emitStaticStackEntryAddress` finds the position of a stack element for a static index, and `emitStackEntryAddress` does the same for a run-time index.
The code compares a run-time index with both the stack capacity and the number of elements before using it.
SRv6 segments count the elements with `pc.set((bit<8>)(hdr.last_entry + 1))`, and `consume_seg` pushes them one by one.
The loader's `deriveStackCountsFromCounters` derives the element count from this shape, so `any` and `all` use `last_entry + 1` as the number of elements.
After the walk, `emitAuxWalkTailReanchor` resets R4 to `layer_entry + 8 + (last_entry + 1) * 16`.
In an SRH with TLVs, the end of the segment list is not the start of the next header, so the layers after it cannot be reached.

#### Mechanism 5: a single aux header gated by flags

The loader's `computeAuxLayouts` derives the select conditions that lead to the state extracting the aux, and records them as `AuxGating`.
`emitAuxGating` reads the primary flags and checks this condition before reading the field, and makes the atom false if the condition does not hold.
`gtp.opt.exists` checks exactly this condition.

#### Mechanism 6: optional fields selected by flags

`emitFlagTriggers` reads the flags byte into R5 once, after advancing past the primary header.
For each trigger it tests the bit, and if the bit is set, checks bounds and advances R4 by the `OPT_LEN_<NAME>` bytes.
The loader's `validateLayoutExclusivity` does not allow a protocol to use both this mechanism and a non-trivial parser block.

#### Mechanism 7: a walk over TLV options

The entry state branches on the lookahead kind, and each sibling state extracts an option and returns to the entry.
`vocab.IsMultiStateLoopEntry` finds this shape, and `vocab.MultiStateLoopAbsorbedStates` absorbs the siblings into the callback of the entry.
`emitMultiStateSelfLoop` calls bpf_loop, and `emitMultiStateCallback` builds the callback.

There is no inline first iteration, so the iteration limit is `MAX_DEPTH + 1`; above `parserTLVLoopCap`, 64, it is `ErrNotImplemented`.
The entry of the bundled tcp.p4 branches on the pair of `pc.is_zero()` and the lookahead, so the counter handling of Mechanism 8 applies as well.

The callback places `emitDynamicAuxSlotPrelude` before branching on the kind.
This prelude reads the kind byte and, if it matches the kind of an option that is read, writes the current cursor to that option's dynamic aux slot.
The value written to a slot depends only on the kind byte, so the verifier does not track, per iteration, which case was taken and which slot was written.
For equality comparisons of two or more options, `emitAccPrelude` collects the result bits in one slot instead of the prelude.

When the callback finds an invalid length during the walk, it writes the reject value and ends.
For a walk over a region whose length the header declares, the landing `<layer>_malformed_<state>` receives the reject.
This landing resets R4 to the entry of the walk, resets the option slots to -1, sets the option-validity slot to 0, and advances by the declared length.
The check of the declared length itself stays before the walk, and a failure there is a reject.

#### Mechanism 8: a region counted by ParserCounter

`ParserCounter` is a remaining count declared by the parser block.
`parser_counter.go` lowers counter operations as follows.

| Operation | Instructions |
|---|---|
| Entry of the machine | `emitCounterSlotInit` sets the counter slot to 0. |
| `pc.set(...)` | `emitCounterSetValue` computes the value from primary bytes and writes it to the slot. |
| `pc.decrement(N)` | Reads the slot, fails if it is below N, subtracts N, and writes the result back. There are also forms that subtract an aux field or a lookahead byte. |
| `select(pc.is_zero())` | Branches on whether the slot is 0. |

The entry's select key is either `pc.is_zero()` alone or `pc.is_zero()` together with the lookahead.
`emitMultiStateDispatch` routes the first to `emitMultiStateCounterDispatch` and the second to `emitMultiStateCounterKindDispatch`.

For a walk keyed on the counter, `canFallbackToBulkAdvance` is true when the expression reads none of that layer's options.
`emitCounterDrivenBulkAdvance` then advances R4 by the length computed with the same expression as `pc.set`, without calling bpf_loop.
The replacement is not made for layers that `.options.valid` reads or for layers with regions whose failures are rejects, because both need the result of the walk.
The SRv6 walk, which counts elements, is an exception: it is replaced, and `emitAuxWalkTailReanchor` sets R4.

Of the two expressions below, the first calls no bpf_loop, and the second uses bpf_loop for the walk over the TCP options.

```
eth/ipv4/tcp[dport==443]  # compiles
eth/ipv4/tcp where tcp.options.MSS.value == 1460  # compiles
```

### 6.6 Iteration limits

The constants below set the limits on walks and expansions.

| Constant | Value | Location | Meaning |
|---|---|---|---|
| `staticChainCap` | 4 | `codegen/chain.go` | The largest m in `{n,m}` for which a fixed-length layer is expanded statically. |
| `staticMachineChainCap` | 8 | `codegen/chain.go` | The largest number of instances when a layer with a parser machine is expanded. |
| `bpfLoopChainCap` | 32 | `codegen/bpfloop.go` | The iteration limit of a bpf_loop chain, the depth of a single-state self-loop, and the capacity of `any` and `all` with bpf_loop. |
| `parserTLVLoopCap` | 64 | `codegen/parser_loop.go` | The iteration limit of a multi-state loop, compared with `MAX_DEPTH + 1`. |
| `staticAuxCap` | 2 | `codegen/where_auxloop.go` | The largest capacity for which `any` and `all` are always expanded statically. |
| `DefaultMaxDepth` | 8 | `vocab/model.go` | The iteration limit for protocols that do not declare `<SELF>_MAX_DEPTH`. |
| `maxDepthCap` | 64 | `vocab/loader.go` | The largest `<SELF>_MAX_DEPTH` the loader accepts. |

The loader accepts a `MAX_DEPTH` of up to 64, but the generator refuses values above these limits, depending on where each value is used.

## 7. Limits and forms that are not generated

This section lists the forms that are well typed but that the generator does not handle, along with the resource limits.
`ErrNotImplemented` is documented in `codegen/codegen.go`; the user-facing lists are this section and §3.7.

### 7.1 Limits and ErrNotImplemented

| Area | Limits and forms that are not generated |
|---|---|
| Predicates | `has` predicates are not generated. You can write them with bit operations, such as `flags & 0x12 == 0x12`. |
| Predicates | Bracket predicates that read options found by the walk, or elements of a stack counted by pushes, are not generated where they would be evaluated before the recording. Move them to the where clause to have them evaluated. |
| Predicates | `in @set` is generated only when the host passes `Lang.SetSlots`. |
| Options | An expression that reads two or more options of one TLV layer is generated only when every read is `<option>.<field> == <const>`. Each read must be inside brackets or in a top-level `and` of the where clause. At most `accMaxAtoms`, 16, equalities can be folded. |
| where | Arithmetic nests at most `maxArithDepth`, 16 levels. `Bool == Bool` uses one level per nesting, and `Bool == Bool` itself nests at most 11 levels. |
| where | `in` can be used only inside brackets. In the where clause, write a chain of `or`. |
| capture | Captures that take a list of fields are not generated. |
| Alternation | From 2 to `altCountCap`, 4, alternatives. Alternations with a quantifier are not generated. |
| Alternation | Cannot be the first layer. Cannot follow an optional layer whose dispatches do not agree. |
| Repetition | A fixed-length layer repeats at most `bpfLoopChainCap`, 32 times. A layer with a parser machine repeats at most `staticMachineChainCap`, 8 instances. |
| Repetition | A variable-length layer without a parser machine cannot repeat. Neither can a layer with a parser machine that has a chain-end rule. |
| Parser machine | The depth of a single-state self-loop is at most 32, and a multi-state loop iterates at most 64 times. |
| Parser machine | A select key field is at most 8 bits, and at most 3 keys are stashed. The scale of a variable-length tail must be a power of two. |
| Callback | A bpf_loop callback has at most `callbackBranchThreshold`, 64, branches. |
| Stack | The slots for run-time positions, option positions, alternative numbers and similar state total at most 36. |
| Layer position | A layer that follows a layer of varying length whose end position cannot be known is not generated. |
| Labels | One protocol has at most `MaxLabelInstancesPerProto`, 2, labels. This is a resolver error. |
| scratch | Variable-length walks, and reads after them, stop at `ScratchBufSize`, 512 bytes. Packets that go beyond it are rejected. |

The `ScratchBufSize` cut-off has no counterpart in the specification; the spec vector `srv6-past-scratch-window` records it as a known difference.
The user-facing description is in the [Writing filter expressions with examples](dsl-usage.md).

The expressions below sit at the boundaries of the table above.

```
eth/ipv4{1,8}/tcp  # compiles
eth/ipv4{1,9}/tcp  # ErrNotImplemented
eth/mpls{1,32}/ipv4  # compiles
eth/vlan{1,40}/ipv4  # ErrNotImplemented
eth/(ipv4|ipv6|vlan|mpls)  # compiles
eth/(ipv4|ipv6|vlan|mpls|arp)  # ErrNotImplemented
eth/ipv4/tcp[flags has SYN]  # ErrNotImplemented
eth/ipv4/tcp capture tcp.flags, ipv4.dst  # ErrNotImplemented
```

### 7.2 Pin ErrNotImplemented with tests

Several tests pin down the boundaries of `ErrNotImplemented`.

- `TestNotImplementedBoundaries` in `pkg/kunai/notimpl_inventory_test.go` checks each documented limit with an expression just beyond it next to one just inside it.
- `TestDocMarkedDSLExamples` in the same file compiles the expressions in code blocks of `docs/ja/dsl-*.md` whose lines end in `# compile できる` ("# compiles") or `# ErrNotImplemented`, and checks that each behaves as marked.
- For the vectors that the Lean spec generates, any whose `goStatus` is `notImplemented` checks that Go returns `ErrNotImplemented`.

For the test infrastructure, see [The vocabulary loader and the test infrastructure](internals/kunai-vocab-and-testing.md#3-use-the-test-infrastructure).

## 8. Estimate the capture length

This section describes how the two values of `CaptureInfo` are computed at compile time.
`computeCapture` in `codegen/capture.go` computes both.
For how a host uses them, see the [host ABI reference](host-abi-reference.md#52-read-captureinfo).

### 8.1 Compute MaxCapLen

`MaxCapLen` is the length the host copies from the packet.
Without a capture clause it stays 0, and the host uses its own default.
With capture clauses, `captureLength` computes each clause's length, and the largest becomes `MaxCapLen`.

| Clause | Length |
|---|---|
| `CapAll` | 0, which becomes the host's default. |
| `CapHeaders`, `CapHeadersPlus` | The combined header length of all layers, computed by `prefixHeaderSizeUpper`, plus N. |
| `CapToLayer` | The length up to the target layer, plus the target layer's header length times the number of instances it can match, plus N. |
| `CapAbsolute` | N. |

The length counts only the fixed part of each header.
For an alternation whose alternatives differ in length, it uses the longest alternative; for a layer with a quantifier, it uses the largest number of instances that can match.
Options and extension headers that the walk reads are not counted, so a frame that has them is cut in the middle of the last header.
`eth/ipv4/tcp capture headers` is 54 bytes, and `eth/vlan+/ipv4/udp capture headers` is 74 bytes, counting vlan as `MAX_DEPTH`, 8 instances. vlan declares no `MAX_DEPTH`, so the default `DefaultMaxDepth`, 8, applies.

Each capture clause's `where` is joined to the main where clause with `and` and becomes a filter condition.

### 8.2 Compute FilterMinPrefix

`FilterMinPrefix` is the length of the packet head that the filter reads to make its decision.
A tracing host copies that many bytes of the packet to scratch.
`inferFilterMinPrefix` computes it; 0 means the analysis gave up.

It returns 0 if any layer is one of these kinds:

- A layer with `NeedsRuntimeOffset` set, or one with a quantifier.
- A layer with a parser machine or flag triggers. For an alternation, this includes the case where any of its alternatives is one.

Otherwise it returns the larger of two values. One is the header length across all layers, counting the longest alternative of each alternation. The other is the end of the fields read by the where clause and bracket predicates, computed by `inferMinCapLenFromWhere`.
`eth/vlan[tci==100]` gives 18 bytes, and `eth/ipv4/tcp`, which includes ipv4 with its parser machine, gives 0.
`inferFilterMinPrefix` recovers from a panic during the analysis, returns 0, and writes the reason to standard error.

`FilterMinPrefix` is independent of `MaxCapLen`.
The length derived from the where clause does not feed into `MaxCapLen`, so an expression without a capture clause copies the packet up to the default length.

## Related documents

- The [host ABI reference](host-abi-reference.md) describes `Capabilities`, `Output`, and the register and stack conventions from the host side.
- [The vocabulary loader and the test infrastructure](internals/kunai-vocab-and-testing.md) describes loading `.p4` files, p4lite, `make p4c-check` and `dsltest`.
- [Add a new protocol in P4: vocabulary authoring guide](dsl-vocab-authoring.md) gives the conventions for people who write `.p4` files.
- [Kunai DSL types and operations](dsl-types.md) gives the type rules and the semantics.
- [Generate filters on several TCP options with a bit accumulator and forget](dsl-multi-option-accumulator.md) describes how several TCP options are evaluated in one walk.
- [Why the vocabulary uses P4-16](kunai-overview-article.md) explains how the project chose to write protocol knowledge.
- The package doc of [`codegen.go`](../../pkg/kunai/codegen/codegen.go) is the authoritative source for the register and label conventions.
