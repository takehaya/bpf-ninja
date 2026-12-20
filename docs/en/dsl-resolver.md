# 3. Resolve names and build the IR

<div class="guide-body">

[Back to the compiler overview](dsl-internals.md)

This section describes how `resolve` binds the AST to the vocabulary and builds an IR that codegen can use directly.
The type rules themselves live in [Kunai DSL types and operations](dsl-types.md); this section shows which function does what.

## 3.1 The resolver entry points and Options

`resolve.Resolve(f, vocab, allowedActions)` calls `ResolveWithOptions` with an empty `Options`.
`CompileWithVocab`, which `Compile` calls, calls `ResolveWithOptions` directly and passes `caps.Lang.Action` as `allowedActions`.

| Argument | Meaning |
|---|---|
| `allowedActions` | The names that `where action == NAME` may use. If nil, every action atom is an error. |
| `Options.StrictArithLint` | Promotes suspected overflows to errors; by default they are not reported. `Compile` does not use it. |
| `Options.PacketStartsAtL3` | Declares that packets on this host start at L3, which changes the direction of the warning about the chain root. |

## 3.2 The order of work in resolveFilter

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

## 3.3 Bind layers to the vocabulary and select the dispatch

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

## 3.4 Register labels and automatic numbers

`resolveLayer` sets `Index` to the layer's position among the layers of the same protocol.
If the layer has `@label`, it registers the layer under that name in `labels`.
A label that equals a protocol name is an error, and so is a duplicate label.
Every layer, with or without a label, is also registered under the `autoKey` `<proto>#<Index>`.
This table becomes `Program.LabelTable`.

The lexer does not accept `#`, so an expression cannot use `<proto>#<Index>`.
`lookupByQualifier` resolves the head of a field path in the where clause.
If the name is in `labels`, it returns that layer. If it is a protocol name, it returns the layer only when the chain has exactly one layer of that protocol and its quantifier does not repeat.
If there are two or more, or the layer may repeat, the error tells you to add a label.

## 3.5 Resolve field references and check types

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

Named constants are replaced by integers before the type checks.
The table of constants is in `vocab.Field.Enum`, and `vocab.FieldFromP4` attaches the same table to a primary, aux, stack or option field.

`namedConstValue` replaces a bracket value. It puts a new integer `ast.Value` in the IR and does not rewrite the identifier in the AST.
In the where clause the unit is one comparison: `resolveArith` collects the qualified fields and the unqualified names in a `constScope`, and `bindNamedConsts` fills in the values.
The fields of the comparison must have no bit-slice and the same table of constants. The rules are in [Kunai DSL types and operations §4.8](dsl-types.md#48-named-constants).

The parser and the resolver set `Unsupported` on forms that are grammatically correct but cannot be generated.
`resolveCapture` fills in the message for captures that take a list of fields.
`checkUnsupported`, `genPredicate` and `computeCapture` in codegen wrap that message in `ErrNotImplemented` and return it.

## 3.6 An example of the IR

The IR is defined in `pkg/kunai/ir/ir.go`.
A `Program` has `Layers`, `Where`, `Captures`, `LabelTable`, `Warnings` and `Pos`.
A `LayerInstance` has `Spec`, `Label`, `Index`, `LayerPos`, `Predicates`, the quantifier fields `Quant`, `RangeMin` and `RangeMax`, `Dispatch`, `Alternation`, `Unsupported`, `NeedsRuntimeOffset` and `Pos`.
An alternation layer has no `Spec`; its alternatives are listed in `Alternation`.

Take this expression as an example:

```
eth/ipv4@outer/udp/gtp/ipv4@inner/tcp[dport==443] where outer.dst == inner.src
```

The numbers in Figure [-@fig:kunai-resolve] are indices into `Program.Layers`.
The resolver binds `outer` to layer 1 and `inner` to layer 4.

![Layer indices distinguish the outer destination from the inner source](../figures/svg/kunai-resolve-en.svg){#fig:kunai-resolve width=140mm}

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

## 3.7 Error types and typical messages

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
| `tcp.flags has no named constant "X" (enum tcp_flags_t declares: ...)` | The field's enum does not have that name. The declared names follow. |
| `tcp.dport has no named constants, so "X" is not a predicate value for it` | In a bracket, a name was written as the value of a field whose type is not an enum. |
| `"dport" is not a field reference (a field in a where clause is qualified: ...), and tcp.sport has no named constants it could stand for` | In a comparison of the where clause, a name without a qualifier stands next to a field whose type is not an enum. The usual cause is a field written without its qualifier: write `tcp.dport`. |
| `named constant "X" cannot be used with the bit-slice tcp.flags[0:4]` | A bit-slice was compared with a named constant. Write the integer. |
| `named constant "X" is ambiguous: tcp.flags and icmp.type ...` | One comparison of the where clause has fields with different tables of constants. |

Typical messages from the parser:

| Gist of the message | Meaning |
|---|---|
| `'in' is only valid in bracket predicates` | `in` was written in the where clause. |
| `chained comparison not supported; use 'and' to combine` | Integer comparisons were chained. |
| `ordered comparison < not allowed for network literals` | An ordered comparison was used with a network literal. |
| `label "X" collides with a reserved action symbol` | The label equals an action name of the host. |

The next table lists typical messages codegen returns with `ErrNotImplemented`.
The limit values are in the table in [§7.1](dsl-limits.md#71-limits-and-errnotimplemented).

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
| `field-list capture is not yet implemented` | A form with `Unsupported` set. |
| `` `in @x` needs a host that supports set matching `` | The host does not pass `Lang.SetSlots`. |

The list of type errors is in [Kunai DSL types and operations §8](dsl-types.md#8-type-errors).

</div>
