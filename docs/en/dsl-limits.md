# Code generation limits and capture length

<div class="guide-body">

[Back to the compiler overview](dsl-internals.md)

## 7. Limits and forms that are not generated

This section lists the forms that are well typed but that the generator does not handle, along with the resource limits.
`ErrNotImplemented` is documented in `codegen/codegen.go`; the user-facing lists are this section and [§3.7](dsl-resolver.md#37-error-types-and-typical-messages).

### 7.1 Limits and ErrNotImplemented

| Area | Limits and forms that are not generated |
|---|---|
| Predicates | Bracket predicates that read options found by the walk, or elements of a stack counted by pushes, are not generated where they would be evaluated before the recording. Move them to the where clause to have them evaluated. |
| Predicates | `in @set` is generated only when the host passes `Lang.SetSlots`. |
| Options | This row and the next concern walks that skip an unknown option by its length byte: TCP, but not IPv4 or Geneve. An expression that reads two or more options of one such layer is generated only when every read is `<option>.<field> == <const>`. Each read must be inside brackets or in a top-level `and` of the where clause. At most `accMaxAtoms`, 16, equalities can be folded. |
| Options | When such a layer repeats and the expression reads two or more of its options, its brackets cannot hold an option predicate. The folded check runs once, after the chain. Read one option only, or write the layers out, as in `foo[...]/foo[...]`. |
| where | Arithmetic nests at most `maxArithDepth`, 16 levels. `Bool == Bool` uses one level per nesting, and `Bool == Bool` itself nests at most 11 levels. |
| where | `in` can be used only inside brackets. In the where clause, write a chain of `or`. |
| capture | Captures that take a list of fields are not generated. |
| Alternation | From 2 to `altCountCap`, 4, alternatives. Alternations with a quantifier are not generated. |
| Alternation | Cannot be the first layer. Cannot follow an optional layer whose dispatches do not agree. |
| Alternation | A chain-end self edge requires a fixed-length header. Other alternatives may have variable lengths, as in `eth/ipv4/udp/(geneve\|mpls)/mpls+`. |
| Alternation | After an alternation and optional layers, a layer that these parents dispatch differently is not generated, as in `eth/(vlan\|mpls)/ipv4?/mpls`. The exception is when the first optional layer continues a member's chain-end protocol, as in `eth/(vlan\|mpls)/mpls?/ipv4`. |
| Repetition | A layer repeats at most `ChainCap`, 32 times (a resolver error). A layer with a parser machine repeats at most `staticMachineChainCap`, 8 instances. |
| Repetition | A variable-length layer without a parser machine cannot repeat. Neither can a layer with a parser machine that has a chain-end rule. |
| Parser machine | The depth of a single-state self-loop is at most 32, and a multi-state loop iterates at most 64 times. |
| Parser machine | A select key field is at most 8 bits, and at most 3 keys are stashed. The scale of a variable-length tail must be a power of two. |
| Callback | A bpf_loop callback has at most `callbackBranchThreshold`, 64, branches. |
| Stack | The slots for run-time positions, option positions, alternative numbers and similar state total at most 36. |
| Layer position | A layer that follows a layer of varying length whose end position cannot be known is not generated. |
| Labels | One protocol has at most `MaxLabelInstancesPerProto`, 2, labels. This is a resolver error. |
| scratch | Variable-length walks, and reads after them, stop at `ScratchBufSize`, 512 bytes. Packets that go beyond it are rejected. |

The [BPF comparison tests](dsl-semantics.md#testing-the-read-limit-with-srv6) set Lean's `Host.filterBytes` to `codegen.ScratchBufSize`.
The user-facing description is in the [Writing filter expressions with examples](dsl-usage.md).

The expressions below sit at the boundaries of the table above.

```
eth/ipv4{1,8}/tcp  # compiles
eth/ipv4{1,9}/tcp  # ErrNotImplemented
eth/mpls{1,32}/ipv4  # compiles
eth/(vlan|mpls)/mpls*/ipv4  # compiles
eth/(vlan|mpls)/ipv4?/mpls  # ErrNotImplemented
eth/(ipv4|ipv6|vlan|mpls)  # compiles
eth/(ipv4|ipv6|vlan|mpls|arp)  # ErrNotImplemented
eth/ipv4/tcp capture tcp.flags, ipv4.dst  # ErrNotImplemented
```

### 7.2 Pin ErrNotImplemented with tests

Several tests pin down the boundaries of `ErrNotImplemented`.

- `TestNotImplementedBoundaries` in `pkg/kunai/notimpl_inventory_test.go` checks each documented limit with an expression just beyond it next to one just inside it.
- `TestDocMarkedDSLExamples` in the same file compiles the expressions in code blocks of `docs/ja/dsl-*.md` whose lines end in `# compile できる` ("# compiles") or `# ErrNotImplemented`, and checks that each behaves as marked.
- For the vectors that the Lean spec generates, any whose `goStatus` is `notImplemented` checks that Go returns `ErrNotImplemented`.

For the test infrastructure, see [The vocabulary loader and the test infrastructure](internals/kunai-vocab-and-testing.md#3-use-the-test-infrastructure).

## 8. Estimate the capture length

This section describes how the values of `CaptureInfo` are computed at compile time.
`computeCapture` in `codegen/capture.go` computes them.
For how a host uses them, see the [host ABI reference](host-abi-reference.md#52-read-captureinfo).

### 8.1 Compute MaxCapLen

`MaxCapLen` is the length the host copies from the packet.
Without a capture clause it stays 0, and the host uses its own default.
With capture clauses, `captureLength` computes each clause's length, and the largest becomes `MaxCapLen`.
A `capture all` clause among them sets `CaptureAll`, and the host then uses its default length unless `MaxCapLen` is longer.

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

</div>
