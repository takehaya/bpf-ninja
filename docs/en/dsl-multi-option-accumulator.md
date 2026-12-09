# Code generation for filters on several TCP options (bit accumulator and forget)

What this page is: an explanation of a codegen implementation. Read it together with ADR 0003 for the decision about the verifier.
[Architecture overview](architecture/README.md) · [ADR index](adr/README.md)

This page covers how filters that query several options from the same TLV list (the TCP options) are lowered to eBPF, such as
`eth/ipv4/tcp where tcp.options.MSS.value == 1460 and tcp.options.WS.shift == 7`
and `eth/ipv4/tcp[mss.value == 1460, ws.shift == 7]`. It is a codegen technique built on top of Mechanism 7
(the TLV option walk, `dsl-internals.md` §6.5).

In short: several options are folded into one bit accumulator and evaluated in a single
bpf_loop. The straightforward version is rejected by the verifier, so the loop makes the verifier
forget the cursor and the accumulator on every iteration, which lets it converge.

## 1. The problem

TCP options are variable-length TLVs (a sequence of kind, length and payload), so they are walked by the
self-loop of a parser machine, that is, with `bpf_loop`. The straightforward implementation:

- For each queried option, record the offset of that option in the packet in a dedicated stack
  slot.
- After the loop, take the offset from each slot, read the field and compare.

This passes for one kind of option, but with two or more the verifier
exceeds its budget of 1M instructions (`processed 1000001 insns`) and rejects the program. With N recording
slots, the verifier tracks the combinations of which value is in which slot,
and together with the cursor that does not converge (described below), the states explode.

## 2. The core of the solution: a bit accumulator

Instead of recording N positions, fold the bits of the evaluation results into one slot.

- Inside the loop, evaluate each option in place, at the live cursor.
- When `option.field == const` holds, OR the bit assigned to that atom into the
  accumulator slot.
- After the loop, the `where` decision is a single `(acc & mask) == mask`
  (mask is the OR of the bits of all atoms). If even one option is missing, its bit stays 0
  and the AND does not hold.

There is now one distinct recording slot, so the explosion that came from N slots is gone.

Terms: an atom is one equality `<option>.<field> == <const>`. `MSS.value == 1460`
is one atom; adding `MSS.length == 4` makes two atoms (the same MSS with a different field is
a separate atom).

## 3. Why the loop does not converge, and forget

The accumulator alone is not enough. `bpf_loop` stops exploring when it can decide that the state at
the head of this iteration is contained in that of the previous iteration (RANGE_WITHIN), that is, when it converges.
Variable scalars that are live at the head prevent this.

- The cursor, the byte offset within the options area, advances by a run-time length on every iteration,
  so the lower bound (smin) of the range the verifier tracks creeps up and is not contained in the previous
  state. It does not converge, and the callback is explored again for each state.
- The accumulator ORs in bits inside the loop, so the verifier tracks the history of
  bit combinations precisely. With D kinds of option, it branches into 2^D paths.

Both are collapsed with forget. The following is an identity transformation that uses XOR.

```
forget(x, width):
    salt = read(scratch[0], width)   # a value unknown to the verifier in width bits
    x ^= salt
    x ^= salt                        # x ^ s ^ s == x (the run-time value is unchanged)
```

At run time, `x` does not change (XOR twice with the same salt). But the verifier
does not fold `s ^ s == 0`, so the bits of `x` become unknown and the range history is lost.
At the head of the next iteration, `x` is in exactly the same unknown state every time, and the loop converges.

The width of the salt (`width`) must cover every bit that can change.

- For the cursor (0..511, 9 bits), `byte` is enough.
- For the accumulator (one bit flag per atom), `u64` is required. With `byte`, only the low 8 bits
  are forgotten, and the 9th and later bits keep their history and branch into 2^(N-8) paths. This
  is what caps a `byte` salt at about 8 atoms.

## 4. The final form (pseudocode)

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

The point is to forget both variable scalars that the loop carries (cursor and acc).
With both collapsed, the head state is the same on every iteration, and it converges to one iteration
however many options are stacked. If only the cursor is forgotten and acc is not, acc branches into 2^D paths and the verifier gets stuck.

## 5. Exemption from the branch-count guard

codegen also has a tripwire that statically counts the branch instructions of a callback
(`callback_lint.go`, threshold 64). It is there to catch, at compile time, regressions of the
class in which scalar IDs grow with branches × MAX_DEPTH.

Packing the dispatch of every option into one callback exceeds 64 with about 5 kinds of
option. But an accumulator callback that converges through forget does not grow by × MAX_DEPTH,
so the premise of this guard does not apply. The guard is therefore waived only for the accumulator
(`emitMultiStateCallback`). Instead, the load is proven directly by tests on the
kernel matrix (see below).

## 6. Limits and parameters

- `accMaxAtoms = 16` (`acc.go`) is the largest number of atoms the accumulator folds. It is a policy value,
  not a technical wall. TCP allows at most 14 atoms (every field of every option),
  so in practice everything you can write for TCP passes. Repeating `==` on the same field can
  exceed the limit; the filter is then refused with a message that gives the number of equalities.
- The hard limit is about 31, because `(acc & mask) == mask` after `where` is built with a 32-bit
  immediate (`emitAccMaskCheck`). Going to 32 or more bits would need a change that puts the mask in a
  register.
- The conditions for using it are as follows. There must be exactly one layer that has a length-byte TLV walk and reads
  two or more distinct options (`accCandidates`). If there are two or more such layers, the filter is refused
  with the name and position of each. In the bundled vocabulary, only TCP qualifies,
  so two such layers occur only when tcp is written twice in an alternation.
  An alternation takes the first member whose parent dispatch matched and does not try the rest,
  so the second and later tcp never match. The reason given for the refusal is the same explanation as the resolver's warning
  (`ir.AlternationShadowText`): it lists every member of the same protocol, including a leading tcp
  that reads only one kind of option, and recommends keeping just one. The `or` in `where` that the warning
  recommends cannot be used here, because the walk cannot fold terms that read options under an `or`.
  On top of that, every option read of that layer must be `<option>.<field> == <const>`
  (`buildAccPlan`). A read may be a bracket predicate (`predToAtom`) or a term of
  the outermost AND of `where` (`eqLeafToAtom`). Folded bracket
  predicates go into `accPlan.folded`, and `splitPredicates` skips them.
  `<layer>.options.valid` of the same layer is checked by `emitAccMaskCheck` after the mask.
  The remaining terms of `where` (atoms that read no option, `options.valid` of another layer,
  and subtrees containing `or` or `not`) are collected in `accPlan.rest` and emitted after the mask check as an ordinary
  where condition. Terms on a layer that may be absent get the usual absence guard.
  If `rest`, a capture condition or a capture field reads an option of the target layer,
  a position slot is needed, so no plan is made. The same holds when a bracket predicate reads an
  option with `!=`, an ordered comparison, `in`, `.exists` or the like.
  A bracket predicate is not evaluated when its layer is absent (D-003), but a
  mask check after the chain treats the folded conditions as false. So when the layer may be absent (its min is 0,
  or it is an alternation member) and `where` has no atom of the same layer, the mask
  check is placed right after the layer's walk (at the done landing) instead of after the chain
  (`accPlan.inLayer`). Paths without the layer do not go through this check. If `where` has an atom of the same layer,
  the absence of the layer makes the verdict false, so the check is placed after the chain.
  When the layer is always present (`accLayerAlwaysPresent`), the check is also placed after the chain.
  A repeating layer would need the accumulator reset to 0 for each instance, so it is refused.
  When the same option appears twice or more, the value of the last one decides, matching the specification (`latestView`) and the
  position-slot path. When the kind matches, the atom's bit is cleared before
  comparing again.
  A constant is compared as a value that fits the width of the field. A leaf that writes, with `int<128>(n)`, a value
  that does not fit the field is false for every packet, so the plan becomes `never` and the mask check
  always rejects. A constant with the high bit of a 32-bit field set is compared through a register.
  Filters on a single option take a separate path. When no plan can be made, the
  refusal of two or more options in `emitStateBody` becomes `ErrNotImplemented` with the reason
  that `buildAccPlan` returned (`predCtx.accWhy`). Only when there is no reason
  does it print a general description of the forms that can be folded.
  The target layer must be a TLV walk with a length-byte advance (TCP options). The TCP region counter is included; other counter-driven
  walks (Geneve and IPv4 options) stay on the native path (`buildAccPlan` gates this).
- Several TCP options inside an alternation are supported as well
  (`eth/ipv4/(tcp|udp) where tcp.options.MSS.value == .. and ..`). The plan is passed to
  the matching alternation member, and the acc slot is zero-initialized before the alternation
  (`genAlternation`). When `where` has a tcp atom, the walk does not run on the non-matching branch (udp),
  acc stays 0, and the mask check rejects. When only brackets are folded, the
  check runs inside the tcp member, so the udp path does not go through it.

## 7. Related files and tests

- `pkg/kunai/codegen/acc.go`: `buildAccPlan` (decides which bracket and `where` terms
  go into the accumulator, sorts them into `never`, `folded` and `rest`, and gives refusal reasons),
  `accMaxAtoms`, `emitAccMaskCheck`.
- `pkg/kunai/codegen/parser_loop.go`: `emitMultiStateCallback` (cursor forget and the
  exemption from the branch guard), `emitAccPrelude` (atom evaluation and acc forget).
- `internal/program/tcp_accumulator_load_test.go`: `TestBpfTCPAccumulator{XDP,TC}`
  checks that 2, 3, 4, 8 and 14 atoms load on every kernel from 6.1 to 7.3-rc4 (vimto matrix).
- `pkg/kunai/dsltest/acc_correctness_test.go`: checks that forget does not break the run-time
  verdict (match when everything matches, reject when an option is missing or differs).
- `TestBracketTwoOptionAccumulator` in `pkg/kunai/dsltest/option_bracket_test.go`:
  checks a filter with folded bracket `==` predicates, with the stack filled with 0x00 and with 0xff.
- `TestCompileBracketOptionsFoldIntoAccumulator` in `pkg/kunai/compile_test.go`:
  checks that the folded form has no slot reads after the walk, the number of mask bits, and the refusal reasons.
