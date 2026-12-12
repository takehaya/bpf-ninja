# Generate filters on several TCP options with a bit accumulator and forget

This page describes a codegen implementation. For how the verifier problem was resolved, read this page together with [ADR 0003](adr/0003-mask-bpf-loop-cursor.md).
[Architecture overview](architecture/README.md) · [ADR index](adr/README.md)

This page covers how filters that query several options from the same TLV list (the TCP options) are lowered to eBPF, such as
`eth/ipv4/tcp where tcp.options.MSS.value == 1460 and tcp.options.WS.shift == 7`
and `eth/ipv4/tcp[mss.value == 1460, ws.shift == 7]`.
This lowering is a codegen technique built on Mechanism 7, the TLV option walk described in [Read the Kunai compiler pipeline §6.5](dsl-internals.md#65-the-eight-vocabulary-mechanisms-from-the-generators-side).

In short, several options are folded into one bit accumulator and evaluated in a single
bpf_loop. The verifier rejects the straightforward version, so the loop forces the verifier to
forget the cursor and the accumulator on every iteration. This forget lets the loop converge.

## 1. The problem

TCP options are variable-length TLVs, a sequence of kind, length, and payload, so the parser machine walks them in a
self-loop using `bpf_loop`. The straightforward implementation works like this:

- For each queried option, record its offset in the packet in a dedicated stack
  slot.
- After the loop, take the offset from each slot, read the field, and compare.

This passes for one kind of option, but with two or more the verifier
exceeds its budget of 1M instructions and rejects the program with `processed 1000001 insns`. With N recording
slots, the verifier tracks every combination of which value sits in which slot.
Combined with the non-converging cursor described below, the number of states explodes.

## 2. The core of the solution: a bit accumulator

Instead of recording N positions, fold the evaluation results into bits in a single slot.

- Inside the loop, evaluate each option in place, at the live cursor.
- When `option.field == const` holds, OR the bit assigned to that atom into the
  accumulator slot.
- After the loop, the `where` decision is a single `(acc & mask) == mask` check.
  The mask is the OR of all atom bits. If even one option is missing, its bit stays 0
  and the AND does not hold.

Now there is only one recording slot, so the state explosion caused by N slots is gone.

An atom is one equality `<option>.<field> == <const>`. `MSS.value == 1460`
is one atom; adding `MSS.length == 4` makes two atoms. The same MSS with a different field is
a separate atom.

## 3. Why the loop does not converge, and forget

The accumulator alone is not enough. `bpf_loop` stops exploring once the state at the head of the current iteration is contained in the previous iteration's head state, the RANGE_WITHIN relation. That is convergence.
Live variable scalars at the head prevent it.

- The cursor is the byte offset within the options area and advances by a run-time length on every iteration. As a result, the lower bound smin that the verifier tracks creeps upward and is no longer contained in the previous state. The loop does not converge, and the verifier explores the callback again for every state.
- The accumulator ORs in bits inside the loop, so the verifier tracks the exact history of
  bit combinations. With D kinds of option, it branches into 2^D paths.

Forget, an identity transformation built on XOR, collapses both.

```
forget(x, width):
    salt = read(scratch[0], width)   # a value unknown to the verifier in width bits
    x ^= salt
    x ^= salt                        # x ^ s ^ s == x (the run-time value is unchanged)
```

At run time, `x` does not change, because it is XORed twice with the same salt. The verifier, however,
does not fold `s ^ s == 0`, so the bits of `x` become unknown and the range history is lost.
At the head of the next iteration, `x` is always in the same unknown state, so the loop converges.

The width of the salt, `width`, must cover every bit that can change.

- For the cursor, which fits in 9 bits (0..511), `byte` is used in practice: wiping the low 8 bits collapses the creeping lower bound enough for convergence. On Linux 6.10 and later, knowledge of bit 8 survives, but switching to an 8-byte salt made multi-option filters heavier, as [ADR 0003](adr/0003-mask-bpf-loop-cursor.md) records.
- For the accumulator, which has one bit flag per atom, `u64` is required. With `byte`, only the low 8 bits
  are forgotten, and the 9th and higher bits keep their history and branch into 2^(N-8) paths. This
  is what caps a `byte` salt at about 8 atoms.

## 4. Pseudocode of the final form

```
compile(where = AND of "opt.field == const"):
    atoms = [(MSS, value, 1460, bit0), (WS, shift, 7, bit1), ...]
    mask  = (1<<bit0) | (1<<bit1) | ...

    acc = 0
    cursor = options_start

    bpf_loop(MAX_DEPTH):                       # evaluate every option in one loop
        cursor = forget(cursor, byte)          # make the cursor converge each iteration
        kind = packet[cursor]
        for atom in atoms:                     # evaluate every atom inline
            if kind == atom.option_kind:
                acc &= ~(1 << atom.bit)        # if the same option appears again, the last one decides
                if packet[cursor + atom.field_off] == atom.cmpval:
                    acc |= (1 << atom.bit)
        acc = forget(acc, u64)                 # make acc converge each iteration (the key to one loop)
        cursor += option_length(packet, cursor)

    if never:                                  # a leaf had a constant that does not fit the field
        mask |= NEVER_BIT                      # require a bit nobody sets, so it always rejects
    if (acc & mask) != mask:                   # pass only when every option matched
        reject
    if not where(rest):                        # the where terms that were not folded
        reject                                 # (atoms of an absent layer are false, D-003)
```

The point is to forget both variable scalars the loop carries: the cursor and acc.
With both collapsed, the head state is the same on every iteration, and it converges in one iteration
however many options are stacked. If only the cursor is forgotten and acc is not, acc branches into 2^D paths and the verifier gets stuck.

## 5. Exemption from the branch-count guard

codegen also has a tripwire that statically counts the branch instructions of a callback;
`callback_lint.go` sets its threshold to 64. Its purpose is to catch, at compile time, regressions of the
class where scalar IDs grow with branches × MAX_DEPTH.

Packing the dispatch of every option into one callback exceeds 64 at about 5 kinds of
option. An accumulator callback that converges through forget, however, does not grow by branches × MAX_DEPTH,
so the guard's premise does not apply. The guard is therefore waived for the accumulator only;
`emitMultiStateCallback` handles this. In its place, kernel-matrix tests check directly that the load
succeeds. §7 lists them.

## 6. Limits and parameters

`accMaxAtoms = 16` in `acc.go` is the maximum number of atoms the accumulator folds. This is a policy value, not a technical wall. TCP allows at most 14 atoms, counting every field of every option, so in practice everything you can write for TCP passes. Repeating `==` on the same field can exceed the limit; the filter is then refused with an error that reports the number of equalities.

The structural limit is about 31, because `emitAccMaskCheck` builds the `(acc & mask) == mask` check after `where` with a 32-bit immediate. Reaching 32 bits or more would require putting the mask in a register.

### Eligibility and plan construction

The accumulator is used when one layer has a length-byte TLV walk and reads two or more distinct options. `accCandidates` counts each alternation member as a layer when deciding this. If two or more such layers exist, the filter is refused with the name and position of each. In the bundled vocabulary only TCP qualifies, so two such layers occur only when tcp appears twice in an alternation.

An alternation takes the first member whose parent dispatch matched and does not try the rest, so the second and later tcp never match. The refusal gives the same explanation as the resolver's warning, `ir.AlternationShadowText`. It lists every member of the same protocol, including a leading tcp that reads only one kind of option, and recommends keeping only one. The `or` in `where` that the warning recommends cannot be used here, because the walk cannot fold terms that read options under an `or`.

On top of that, every option read in that layer must have the form `<option>.<field> == <const>`; `buildAccPlan` decides this. A read may come through `predToAtom`, which converts a bracket predicate, or through `eqLeafToAtom`, which converts a term of the outermost AND of `where`. Folded bracket predicates go into `accPlan.folded`, and `splitPredicates` skips them. `emitAccMaskCheck` checks `<layer>.options.valid` for the same layer after the mask.

The remaining terms of `where` are collected in `accPlan.rest` and emitted after the mask check as an ordinary where condition. These are atoms that read no option, `options.valid` of another layer, and subtrees containing `or` or `not`. Terms on a layer that may be absent get the usual absence guard.

If any of `rest`, a capture condition, or a capture field reads an option of the target layer, a position slot is needed, so no plan is made. The same holds when a bracket predicate reads an option with `!=`, an ordered comparison, `in`, `.exists`, or the like.

### Absent layers and edge cases

A bracket predicate is not evaluated when its layer is absent; this is rule [D-003](spec/lean-decisions.md). A mask check after the chain, however, treats the folded conditions as false. When the layer may be absent and `where` has no atom for it, the mask check moves to the done landing right after the walk. `accPlan.inLayer` marks this placement.

A layer may be absent when its min is 0 or when it is an alternation member. Paths without the layer do not go through this check. If `where` has an atom of the same layer, [D-003](spec/lean-decisions.md) requires the verdict to be false when the layer is absent. Because the accumulator stays at 0 when the walk does not run, the mask check after the chain rejects an absent layer and gives the right verdict. When the layer is always present, the check also goes after the chain, as `accLayerAlwaysPresent` decides.

- A repeating layer would need the accumulator reset to 0 for each instance, so it is refused.
- When the same option appears twice or more, the last value decides. This matches the specification's `latestView` and the path that uses position slots. When the kind matches, the atom's bit is cleared before the next comparison.
- A constant is compared as a value that fits the field's width. If a leaf uses `int<128>(n)` to write a value outside that width, it is false for every packet. The plan then becomes `never`, and the mask check always rejects. A constant with the high bit of a 32-bit field set is compared through a register.
- Filters that read a single kind of option take a separate path. When no plan can be made, `emitStateBody` refuses two or more options with `ErrNotImplemented` and appends the reason `buildAccPlan` returned, `predCtx.accWhy`. Only when there is no reason does it print a general description of the forms that can be folded.
- The target layer must be a TLV walk with a length-byte advance, that is, the TCP options. The TCP region counter is included. Other counter-driven walks, the Geneve and IPv4 options, stay on the native path; `buildAccPlan` makes this choice.

Several TCP options inside an alternation are supported as well, for example `eth/ipv4/(tcp|udp) where tcp.options.MSS.value == .. and ..`. `genAlternation` passes the plan to the matching alternation member and zero-initializes the acc slot before the alternation. When `where` has a tcp atom, the walk does not run on the non-matching udp branch, so acc stays 0 and the mask check rejects. When only brackets are folded, the check runs inside the tcp member, so the udp path does not go through it.

## 7. Related files and tests

- `pkg/kunai/codegen/acc.go`: `buildAccPlan`, `accMaxAtoms`, `emitAccMaskCheck`. `buildAccPlan` decides which bracket and `where` terms enter the accumulator, sorts them into `never`, `folded`, and `rest`, and returns the refusal reasons.
- `pkg/kunai/codegen/parser_loop.go`: `emitMultiStateCallback`, which performs the cursor forget and the branch-guard exemption, and `emitAccPrelude`, which performs atom evaluation and the accumulator forget.
- `internal/program/tcp_accumulator_load_test.go`: `TestBpfTCPAccumulator{XDP,TC}` checks on the vimto matrix that 2, 3, 4, 8, and 14 atoms load on every kernel from 6.1 to 7.3-rc4.
- `pkg/kunai/dsltest/acc_correctness_test.go`: checks that forget does not break the run-time verdict. The filter matches when everything matches and rejects when an option is missing or differs.
- `TestBracketTwoOptionAccumulator` in `pkg/kunai/dsltest/option_bracket_test.go`: checks a filter with folded bracket `==` predicates, once with the stack filled with 0x00 and once with 0xff.
- `TestCompileBracketOptionsFoldIntoAccumulator` in `pkg/kunai/compile_test.go`: checks that the folded form has no slot reads after the walk, along with the number of mask bits and the refusal reasons.
