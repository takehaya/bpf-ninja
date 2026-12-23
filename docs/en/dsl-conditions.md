# 5. Lower conditions to instructions

<div class="guide-body">

[Back to the compiler overview](dsl-internals.md)

This section explains how the generator emits bracket predicates, the where clause, `any` and `all`, and action atoms.

## 5.1 Generate bracket predicates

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

## 5.2 Short-circuit the where clause

`genCondition` in `codegen/where.go` generates the where clause.
Each node is emitted to fall through to the next instruction when true and jump to its failure label when false.

- `genAnd` emits the left side then the right, both with the same failure label.
- `genOr` makes the left side's failure label the entry of the right side and skips the right side with `Ja` when the left side is true.
- `genNot` emits the inner node with its own success label, then jumps to the failure label when the inner node is true.

Labels are numbered, as in `dsl_or_right_<n>`, so the same shape can appear any number of times without collisions.
An atom that reads a field from a layer that may be absent first checks that the layer is present and is false if it is not.

## 5.3 Save intermediate arithmetic results

Arithmetic evaluates the tree bottom-up and leaves the result in R3.
A binary operation evaluates the left-hand side, saves it in `arithStackSlot(depth)`, evaluates the right-hand side, then reads the left-hand side back into R5 and computes.
Depth is limited to `maxArithDepth`, 16; deeper nesting is `ErrNotImplemented`.
`Bool == Bool` uses one level per nesting, so arithmetic inside it has that many fewer levels.
128-bit values are handled as two 64-bit halves, and `genArithCompare128` and related functions carry the high and low halves through the stack.

## 5.4 Read fields from run-time positions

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

## 5.5 Expand any and all

Only the second of the three addresses in Figure [-@fig:kunai-quantifiers] matches `fc00::1`.
`any` returns true at the first match and `all` returns false at the first miss.
Neither needs to compare the third address.

![For this SRv6 list, any stops at the second segment and all at the first](../figures/svg/kunai-quantifiers-en.svg){#fig:kunai-quantifiers width=140mm}

`any(...)` and `all(...)` evaluate the inner condition for each element of an aux header stack.
The resolver's `findQuantTarget` selects the target stack and stores it in `Condition.QuantTarget`.
There are two ways to generate this code, and `useBpfLoopAuxWalk` in `where_auxloop.go` picks one by shape.

| Method | Function | Shapes it is chosen for |
|---|---|---|
| Static expansion | `genQuantUnroll` | Every shape that does not meet the bpf_loop condition below. |
| bpf_loop | `genQuantBpfLoop` | The stack capacity exceeds `staticAuxCap`, 2, and is at most `bpfLoopChainCap`, 32, and the inner condition is a single `==` between an iterated element's field and a network literal. The field is byte-aligned, the element count is readable at run time, and the stack is not counted by pushes. |

Static expansion copies the inner condition up to `quantUnrollBound` (the smaller of capacity and the maximum representable runtime element count) and sets the element index of each copy with `rebindIterator`.
For a stack whose number of elements can be read at run time, `emitCountGuard` compares the index with that number before each copy and skips any copy out of range.
The copy count is clamped to `StackPushBound` for push-counted stacks, and to the maximum count representable by the 1-byte length or header count field for owner- and header-counted stacks.
`any` jumps to the success label on the copy where the inner condition is true, and `all` jumps to the failure label on the copy where it is false.

The bpf_loop method passes the stack capacity as the upper bound on the iteration count.
It uses the ctx `offset` field as the result flag, which the main instructions set to 0 before the call.
The callback sets the flag to 1 on a matching element for `any`, and on a non-matching element for `all`.
It sets 2 for an element or a stack's count byte past the packet, and the main instructions then reject the packet.
An option length byte past the packet gives an empty stack.
After the call, `any` jumps to the failure label if the flag is 0, and `all` jumps to it if the flag is 1.

A stack with a capacity above `bpfLoopChainCap`, 32, uses static expansion, bounded by the maximum representable runtime element count.
For a stack inside an option, the main instructions check the option's position; if the option is absent, they leave the flag at 0 and skip the loop.

`all` is false when the number of elements the header declares exceeds the stack capacity.
`truncatedStackGuard` emits this comparison.
For a stack in a layer that may be absent, `withQuantLayerGuard` checks once that the layer is present; if it is not, both `any` and `all` are false.

The following two expressions use bpf_loop and static expansion, respectively.

```
eth/ipv6/srv6/ipv6 where any(srv6.segments.addr == fc00::1)  # compiles
eth/ipv6/srv6/ipv6 where any(srv6.segments.addr[0:16] == 0xfc00)  # compiles
```

## 5.6 Read action atoms

`genActionAtom` generates `action == NAME`.
It reads the action value into R3 with the instructions that the host's `ActionFetcher.EmitFetch(R3)` emits, then compares it with `Lang.Action[NAME]` using `JNE.Imm32`.
The comparison is 32 bits wide, so negative values such as `TC_ACT_UNSPEC`, -1, also match the low 32 bits of R3.
The [host ABI reference](host-abi-reference.md#22-pass-actions-and-sets-with-langcaps) describes which instructions a host returns.

</div>
