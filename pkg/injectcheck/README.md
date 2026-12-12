# Independent validation of injected instructions

[日本語](README.ja.md)

`pkg/injectcheck` independently validates instruction streams rewritten by `pkg/inject`.
`pkg/inject` also uses its target-binding types in production code.
`cmd/inject-check` is a development tool built separately so that its dependency closure excludes the transformer.
`inject-run` also uses this package to check the assembled substituted stream immediately before resuming `BPF_PROG_LOAD`; see [load-stream check](../../docs/en/inject-operations.md#scope-of-the-load-stream-check).

`Check` independently compares the originals, resolves control-flow edges, derives insertion regions, and validates every inserted instruction.
It does not reuse the transformer's relocation or liveness decisions.
The trusted `Premises.Targets` input supplies the plan's site/result-to-hook binding because instruction shapes alone do not identify intent.

```go
plannedSiteTargets, err := inject.BuildLookupTargets(transformed, result.Hooks)
if err != nil {
    if errors.Is(err, inject.ErrCheckerNotApplicable) {
        // Apply the caller's policy for a stream the checker cannot pair.
    }
    return err
}
counts, err := injectcheck.Check(original, transformed, injectcheck.Certificate{
    Original: originalIndices,
    Hooks: hookRanges,
}, injectcheck.Premises{
    Frames: verifierFloors,
    Targets: plannedSiteTargets,
})
```

## Certificate and premises

The certificate supplies correspondence data.
`Original[i]` is the decoded index of original instruction i in the transformed stream, and `Hooks` holds half-open ranges of inserted function bodies.
Both are untrusted hints, and `Check` verifies their contents independently.
An `LDIMM64` counts as one decoded instruction and two raw slots for relocation.
`Label` before transformation and `FromLabels` afterwards extract hints from preserved metadata; `Check` verifies their contents independently.

The separate premises are trusted caller inputs.
`Frames` gives each function start and its trusted stack floor.
When present, entries must contain both fields, start at original instruction zero, and cover the whole original stream in increasing order.
`inject-run` fills it from the verifier's per-subprogram accounting of a trial load, with deeper direct text accesses taking precedence.
`LowestOffset` remains the library API's single-floor fallback when `Frames` is empty.

`Targets` binds `{Site, When, Hook, Ctx}` in plan terms: original instruction index, `hit`/`miss`/`any`/`error`, decoded start index of the hook, and optional callee-frame context source.
`Ctx` names one of the following:

- R6-R9, or an aligned slot within the audited frame.
- For a site in a synchronous callback, `{param, arg}`: the register holding `callback_ctx`, R2 or R4, and that pointer's offset in the entry frame.
- For a site with context passed down from the entry, `pass`, a list of `{start, reg, saved}`. The site's function comes first, followed by each caller passing the context, identified by decoded original start index and the entry register R1-R5 stored into its context slot.

The checker verifies that the prelude copies the named source; it does not prove that the source semantically contains the context.
For map calls, omission selects the existing entry-frame path; the older P4 tail-call insertion shape (see the table below) may instead initialize a callee frame directly from helper R1.
For a lookup, `any` requires the hook on both the hit and miss paths.

## Lookup arguments and applicability

For a lookup site, `Args` lists what the planned hook takes starting from R1: `ctx`, then `site`, `key`, `value`, and `map` as present. `SitePC` gives the immediate of `site`.
Only five lists are valid: two typed lists with or without `site`, two typed miss lists without `value` with or without `site`, and generic `ctx, site, key, value, map`.
Each lookup hook call must pass those roles in order, with no argument register set beyond the last one. `inject.BuildLookupTargets` fills them from the plan.

In a wrapper, every role is bound exactly, with `value` bound to the helper's R0.
At an unwrapped site, `value` is bound less tightly: it may be the helper's R0 or any stack pointer below the site's map slot, not necessarily the planned copy.
A wrapped site needs `Args`; without them, other sites keep only the provenance rules below.
The caller must use `inject.BuildLookupTargets` or derive the same data from the plan, never from transformed call references.

`BuildLookupTargets` returns `inject.ErrCheckerNotApplicable` for an indirect `callx`, whose target it cannot pair.
`inject-run` loads that substituted stream without validation by default and refuses it only with `--fail-closed`.
With `--validate-regions`, `inject-run` treats it as a checker rejection, loading the original program or refusing with `--fail-closed`.
The checker checks its range and direct RFP accesses, but cannot establish the alias audit from the instruction projection.
An indirect jump, `BPF_JA|BPF_X`, in either stream is rejected with `indirect_jump`, because its targets live in a map outside both streams.

## Checked shapes

The pattern names used in comments have the following meanings.
They describe insertion shapes, while "original program" refers to the program being rewritten.

| Name | Shape | What is checked |
| --- | --- | --- |
| P1 | Entry context spill, optionally an entry/dispatch hook and R1 restore | Exact slot, dispatch arguments, hook destination and restore |
| P1b | Context load at the entry of a synchronous callback holding a site | Exact load through the plan-named register at the offset from the entry floor and `arg`, and exact store. Function edges enter it, branches skip it, and the premise is re-derived from original references |
| P1c | Callee-frame context initialization before a map helper; context store at the entry of a function the context is passed through, and the load before each call to it | For initialization: exact plan-named R6-R9 store, or audited-slot load through R0 and context store. For a pass-through function: exact store of the premise register into its context slot, entered by function edges and skipped by branches. Unless `saved`, exact load from the caller's context slot before every original call, where branches land. Premise is re-derived from the original |
| P2 | Lookup/per-CPU lookup spill and conditional observer postlude | One result guard, at most two alternative calls, planned result-arm targets, R1 context and generic/dispatch R3-R5 provenance/order, value-copy pairs, full-width R0 restoration on every path |
| P3 | Map update/delete spill and observer postlude | Helper argument spills, optional signed result guard, planned result target, R1 context and generic/dispatch R3-R5 provenance/order, one call, full-width R0 restoration |
| P4 | Tail-call prelude and failure postlude | Unchanged helper arguments and target, planned hook, R1 context, dispatch R4/R5 provenance, local or entry-frame context initialization |
| P5 | Queue/stack push/pop/peek spill and observer postlude | Helper-specific spills, planned result target, R1 context and generic/dispatch R3-R5 provenance/order, one hook, full-width R0 restoration |
| P6 | A u32 hook after `ldxw R2, [R0+offset]` | Exact six-instruction save/call/restore region, u32 hook body, R1/R3–R5 dead at the original continuation |
| P8 | A lookup site whose helper moved into a wrapper function (`Certificate.Wrappers`) | Exact prelude loading planned ctx into R4, and one site per wrapper. Wrapper body equals the one built from each result arm's planned target and `Args`, hit or miss first |
| P7 | Observer function | No-op return, u32 XOR return, or permitted context/pointer reads followed by zero return; no stores or calls |

### Stack slots and arguments

The stack layout is independent of the transformer's implementation.
For the function that owns an instruction, let `f` be its frame floor rounded down to 8 bytes.
Relative to `f`, context is at `f-8`, key or tail index at `f-16`, helper result at `f-24`, and map at `f-32`. Update value is at `f-40`, or `f-32` without a map spill.
The `f-24` slot intentionally holds update R4/push R3 flags before the postlude reloads them and overwrites it with R0.
The u32 region instead saves R0 at `f-8` and R2 at `f-16`, overlapping the entry context and key slots.

Helper hook calls require the saved context in R1.
Generic and dispatch map calls also check helper-specific R3-R5 roles, including constant zero for NULL roles; dispatch tail calls check R3-R5.
Without `Args`, R2, holding the site id or info word, stays unchecked at every site-tagged hook, and typed and static non-generic key/value roles are not accepted.
With `Args`, a lookup hook's roles and site immediate are checked.
Update, delete, push, pop, peek, tail-call and u32 hooks have no `Args`, so their site id or info word stays unchecked.

Mixed u32/helper streams do not establish that a later observer receives the original context.
A u32 region stores R0 in the same slot from which a later helper hook may reload R1.
All inserted stores must fit below `f` and within the 512-byte frame.
P1c may read only the premise-named aligned slot at or above its owning frame's floor.

### Original instructions and wrappers

Each original instruction must occur exactly once and in order, with the same opcode, registers, offset, constant, and non-edge reference.
Diagnostics name differing fields.
Branch, BPF-call and callback targets must relocate to the corresponding original instruction or its helper prelude.
Backward edges to original entry skip the one-time entry spill.

Hooks cannot overlap originals, split a contiguous insertion region, or receive fall-through.
Inserted code preserves R6–R10 and the original stack; map-value copies use paired loads through R1 from R0 and stores into reserved space.

A wrapper is accepted because it is the original helper call in a callee.
The prelude writes only R4, which a lookup does not read and which is unreadable after a helper.
Rather than matching an allowed template, the wrapper must equal one exact body built from the site's targets.
It copies R4, R2 and, when a planned hook takes the map, R1 into its own R6, R7 and R9.
It then runs the original helper with its original arguments and copies R0 to R8.

On each result arm, it calls the planned hook with the planned `Args` from those registers and the planned site immediate, or does nothing on an unnamed arm.
It then returns R8 in R0.
It never names R10, so the caller's stack is untouched, and the BPF calling convention keeps the caller's R6-R9.
This is the one case where an original instruction leaves its position: `Original[i]` locates the wrapper call, and the checker compares the helper in the wrapper with original instruction i.
`Certificate.Wrappers` is a hint like `Hooks`; a wrapper no site calls, or two sites call, is rejected.

## Calling convention and scope

Helper postludes assume verifier-valid original BPF: after a helper, no executable path reads R1–R5 before redefining them.
Tail-call failure also leaves R0 unreadable under the `RET_VOID` convention.

The inserted code preserves readable original values and branch conditions, including an ordinary helper's full-width R0 on every postlude path.
Changing unreadable scratch registers cannot make an infeasible original path executable.
Syntactic liveness can include those infeasible paths and is not a rejection condition for helper postludes.
On tail-call success, unchanged helper arguments transfer control before the postlude.

A u32 load does not invalidate caller-saved registers, so its hook still requires R1/R3–R5 to be dead according to a fixed point on the original CFG.
Known helpers use their argument counts, original BPF callees use their live-in registers, and unknown helpers, kfuncs and variadic helpers read all R1–R5.
This conservative analysis can reject safe u32 sites.
Helper postludes have a 4096-step path budget; exhaustion rejects the pair.

### Callback context

An entry context spill initializes only the entry frame, bounded by function-referenced subprogram/callback entries.
A callee-frame site must initialize its context slot in the helper prelude from the register or slot named by its trusted target premise.

A callback site's function must start with `ldx r0, [param + entry_floor - 8 - arg]; stx [floor - 8], r0`, with function references landing on the load and branches after the store.
For such a function, the checker re-derives the premise from the original stream.
It checks that the site is reachable from function start without a call, the function is never called directly, and every reference is reachable from instruction 0.
Each reference must load into R2 with the same `bpf_loop` or `bpf_for_each_map_elem` as its next call.
R3 must be formed as `arg` by straight-line code with no branch entering and nothing else writing R3, including atomics and legacy packet loads.

For callbacks, the site and function start must share the same frame floor, and no floor may start inside the entry or after a callback's start.
`arg` may not lie below the entry floor, and entry sites may not name a context source.
The program must also have no u32 region, which saves R0 in a context slot.
That the function is static and that the entry slot holds the context rest on the transformer's proof and the stack floors.
Those floors must cover the callback's writes into the entry frame through `callback_ctx`.
Unreferenced exception callbacks are outside this frame-identification premise.

### Pass-through context

A site with a `pass` premise has no context initialization in its prelude; each function in the list must start with `stx [floor - 8], reg`.
Unless the function is `saved`, every original call to it must be preceded by `ldx reg, [caller_floor - 8]`, where the caller is the entry or another function in a `pass` list.
The checker re-derives the premise: the site is reachable from the first function's start, and each function is called directly and never referenced as a callback.
It also checks that no path reads `reg` before writing it.

This last check uses the checker's own liveness, not the transformer's analysis.
A helper reads its argument registers, an unknown helper or kfunc reads R1-R5, a legacy packet load reads every register, and a subprogram call reads what the callee reads.
A `saved` function's register is its own context parameter, which rests on the transformer's proof like `Reg` and `Slot`.
The site, call, and caller must share the same frame floor; no floor may start after such a function's start or inside the entry when it passes context. The program must have no u32 region.

### Metadata, call targets, and scope limits

Acceptance covers the compared projection: decoded instruction fields, references, resolved edges and the checked insertion rules.
In-memory originals must also retain identical CO-RE, kconfig, kfunc and ksym metadata pointers at every correspondence; none is permitted in inserted regions, including hooks.
This checks identity, not relocation meaning, and assumes the shared metadata objects are not mutated during checking or loading.
The implementation reads the private metadata keys of the pinned cilium/ebpf version because that library has no public iterator for them; tests parse an ELF fixture for each kind.

Nil metadata keys carry no load-time meaning and are ignored by both the checker and the instruction encoder; unexpected metadata layouts return a typed `MetadataUnsupported` rejection.
Associated maps are refused in both streams even if the associations are identical.
The check runs before map association and uses a shared, unchanged external symbol/FD binding table.
Numeric FDs are identifiers in that namespace, not transferable live maps.

A call target is a target whose `Args` is a call-hook list.
It is accepted only after a kernel-function call, or after a helper outside map helpers, tail call, and callback helpers.
Callback-running or callback-registering helpers have ids 164, 170, 180, 181, and 209.
A call-hook list is `ctx, site, ret` or `ctx, site, arg, ret`, where `ret` is the callee's R0.
`arg` is the callee's argument register named in `arg_reg`, one of R1 to R5, saved in the key slot before the call.
`arg_reg` is set only when the list contains `arg`, and for a helper it must be a register the helper reads.

For kernel functions, the no-callback, no-lock, and returns-once premises are enforced by the transformer's deny-list, because the checker sees a BTF id but not the function's name.
The safety of an accepted call hook does not rest on the kernel refusing the load.
It rests on the P7 hook-body check, which ensures the body only loads, and on postlude checks that restore R0 and keep R6-R9 and the stack above the floor.

Acceptance is conditional on valid original and transformed BPF, the calling convention, trusted per-function floors, and trusted plan-derived targets.
The checker does not establish kernel acceptance, BTF/CO-RE meaning, JIT correctness, observer noninterference, observation arguments beyond the listed checks, concurrency, time or randomness.
It does not load, attach or pin BPF.

## JSON and error classification

```sh
go build -o inject-check ./cmd/inject-check
./inject-check pair.json
```

The writer and reader share the tagged `injectcheck.Pair` type, and readers accept format versions 2 through 7.

- Format 3 keeps format 2's decoded `asm.OpCode` representation and adds an optional callee context source in target field `ctx`.
- Format 4 adds per-function floors in `premises.frames`.
- Format 5 adds `param` and `arg` to `ctx`.
- Format 6 adds `certificate.wrappers` and the target fields `args` and `site_pc`.
- Format 7 adds `pass` to `ctx`.

An instruction's `opcode` is the `asm.OpCode` value from cilium/ebpf v0.22.0, the version `go.mod` requires; it does not map one-to-one to the kernel's opcode byte.
The required, case-sensitive top-level keys are `format`, `original`, `transformed`, `certificate` and `premises`.
`certificate.original`, `premises.lowest_offset` and `premises.targets` are also required; format 4 may also provide `premises.frames` entries with both `start` and `lowest_offset`, beginning at zero.
`certificate.hooks` and `certificate.wrappers` may be empty or omitted, and `premises.targets` may be empty only when there are no inserted calls.

Span fields are `start` and `end`; target fields are `site`, `when`, `hook` and optional `ctx`, `args` and `site_pc`.
`ctx` contains one of: `reg` from 6 through 9, `slot` as an aligned negative frame offset, or `pass` as a list of `{start, reg, saved}`.
It can also contain `param` of 2 or 4 with `arg` as a negative entry-frame offset.
Instruction fields are `opcode`, `dst`, `src`, `offset`, `constant`, `symbol` and `reference`.
`PseudoMapValue` offsets remain in the upper 32 bits of `constant`, with its pseudo kind in `src`.

Unknown fields and noncanonical case spellings are input errors.
Duplicate keys, including case variants, are rejected at every nesting level, even inside optional evidence objects.
The optional top-level artefact keys `request`, `result` and `reason` are explicitly allowed and do not affect validation.

### Serialization limits and error classification

Marshal `Pair` with `injectcheck.Instructions` fields, never plain `asm.Instructions`, which silently drops metadata.
The instruction encoder refuses associated maps and all four load-time metadata kinds instead of discarding their identity.
A producer saving an explicit projection must first check the in-memory metadata identities and record that the JSON replay covers only the projection.
The local census harness follows this rule; its JSON cannot replay metadata identity checks.

The CLI emits `accepted`, `kind`, `counts`, `premises` and `reason`; `counts.sites` is the number of checked sites and is partial on rejection.
The verdict echoes the trusted premises, including targets.
`errors.As` distinguishes the following API errors; both expose a stable `Kind` and human-readable `Detail`.

| Outcome | Type | CLI exit | Examples |
| --- | --- | --- | --- |
| Accepted | nil | 0 | All checked rules hold |
| Input error | `*InputError` | 2 | Malformed JSON, missing or null required fields, empty original or mapping, mapping length or order errors, invalid or overlapping hook ranges, or absent, malformed, or duplicate target plans. Unplanned call target positions: first instruction of a callback or pass-through function, adjacent to another call, at a callback helper, or passing a register the callee does not read. Floor outside [-512,0], invalid original register or CFG, or unsupported format |
| Rejected transformation | `*Rejection` | 1 | Changed instruction/reference/edge; unplanned call or missing planned call; unsafe inserted store, branch, register effect or hook; metadata change; associated map |

Decode/file/usage errors go to stderr; structural input errors found by validation also receive a JSON verdict.
The kinds distinguish an empty original, an empty mapping, a length mismatch and an invalid floor.

## Tests and local corpus evidence

Run the unit tests with:

```sh
go test ./pkg/injectcheck ./pkg/inject ./cmd/inject-check
```

`TestPairCorpus` builds the CLI and compares its full verdict against the API and expected `{accepted, kind}` for the committed format 2 corpus.
That corpus covers seven accepted configurations and eleven mutations, which is the scope of the committed CLI/API agreement evidence.

`TestTranslationValidationSubprogramContextPairCorpus` round-trips accepted register and slot premises through `injectcheck.FormatVersion`.
It rejects a different register, a different slot, and a missing matching initialization.
`TestTranslationValidationEquivalence` compares checked site counts and certificate hook names against the plan, including entry-only hooks, and reports site-bearing and zero-site fixtures separately.
The dependency test rejects a direct or transitive dependency on `pkg/inject` from the checker or CLI.

Privileged `TestBpf*` fixtures use only load and `BPF_PROG_TEST_RUN` and are registered in `scripts/test/privileged.py`.
Run them as root in a suitable test VM with:

```sh
go test ./pkg/injectcheck -run '^TestBpf' -v
```

They cover map identity and the verifier premise for lookup, delete and tail-call postludes.

The local-only census requires `BPF_NINJA_VALIDATE_OBJECTS`, `BPF_NINJA_VALIDATE_CENSUS` and `BPF_NINJA_VALIDATE_OUTPUT`.
The census results must contain `<object>--<program>/plain/load.json` with a `Bound` from the external stack-audit tool; this repository does not produce that audit.

Missing bounds produce `INPUT_REFUSED` rows for all four forms (`typed`, `static`, `raw-typed`, and `raw-static`) and are excluded from acceptance counts.
Raw-form counts and plans are computed independently; a typed refusal produces an explicit `RAW_NOT_RUN` row.
Four forms repeat each program, so rows are not independent samples.
