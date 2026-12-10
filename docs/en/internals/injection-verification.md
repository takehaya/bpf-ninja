# How a rewrite is checked

This page explains what `inject-run` claims about a rewritten program, and which check establishes which part of that claim.
There are three checks:
`pkg/injectcheck`, which runs on every rewrite without an indirect call `callx`; `tools/regionval`, which runs with `--validate-regions`; and the kernel verifier at load time.
The core of the `tools/regionval` decision is written in Dafny and proven sound.
Use this page when you change the checks or read their results, to see where the boundaries lie between what is proven, the Go code that runs, and what is trusted without proof.
The user-facing description is in [Diagnostics, checks and limits](../inject-operations.md).

## The structure of the checks

This section first summarizes how the claim and the checks relate.
Figure [-@fig:inject-verification-structure] shows the input and output of the rewrite, what each of the three checks reads, and which parts are proven and which are trusted.

![The structure of the checks on a rewrite. Grey parts are trusted without proof; double lines mark the parts proven in Dafny](../../figures/svg/inject-verification-structure.svg){#fig:inject-verification-structure width=140mm}

1. The claim is that the rewritten program the kernel accepted has, under the premises, the same return value, the same effect on the packet and the same effect on maps as the original program, for the same input and state.
2. `pkg/injectcheck` checks that the original instructions remain unchanged and in order, that branches are relocated correctly, and that the inserted instructions match known shapes and do not disturb the original state on any path. It is Go code without a proof.
3. `tools/regionval` splits the inserted instructions into windows, and for each window checks by symbolic execution the obligations that preserve the original behavior. The verdict comes from Go code translated from the Dafny function `Checker.Validate`, and `Soundness.Soundness` proves that verdict sound.
4. `SegmentPreservation` in `dafny/sim` proves the step from windows to the whole execution. This proof does not run at run time; CI verifies it.
5. The kernel verifier checks the rewritten program by the kernel's own rules.
6. Beyond the proofs and checks listed here, the claim rests on trusting the premises, the inputs of the checks, and the code outside the proofs.

| Check | When it runs | What it reads | Proof | When it refuses |
|---|---|---|---|---|
| `pkg/injectcheck` | Right before the `BPF_PROG_LOAD` of every rewrite without `callx` | The original instructions, the instructions read back from the tracee, the certificate, the floors, the plan's targets | None | The original program is loaded. With `--fail-closed`, `EPERM` |
| `tools/regionval` | With `--validate-regions`, only for rewrites that are sent to the kernel | The capture file | `Soundness.Soundness` for the window verdict, `SegmentPreservation` for the whole execution | Same as a `pkg/injectcheck` refusal |
| The kernel verifier | At the `BPF_PROG_LOAD` of the rewrite | The rewritten instructions and BTF | None | A retry with fewer sites; if nothing loads, the original program is loaded |

## What the claim says

This section states the claim and its premises, from both the code and the proofs.

### The claim

`SegmentPreservation` shows that, for the original program P and the rewritten program P', given the same admissible input and the same oracle responses, both runs terminate and give the same observation.
The observation is `SimModel.Observation`, a tuple of four parts:

- How the run ends: it returns a value `v`, or moves to a prog array and index with `bpf_tail_call`.
- All memory local to the segment, including the packet, metadata and context. A segment is one run of the program up to its return or its tail call.
- The final state of the maps, computed from the history of the run.
- The sequence of events caused by the original instructions, including helper calls and map loads and stores.

The oracle is a function that decides, from the history so far, the values that helpers, kfuncs and shared memory return.
The state of observers attached to the hooks is not part of the observation.

### The premises

The premises are kept in three places:

1. The hypotheses of the theorem. `SimPremises` names them and `SimTheorem.Hyp` collects them.
2. Premises outside the theorem, stated by [premise.go](../../../pkg/inject/premise.go) and `denyReason` in `pkg/inject`.
3. What is trusted as input to the checks. This is covered in [What is trusted without proof](#what-is-trusted-without-proof) below.

The hypotheses of the theorem are:

| Name | Contents |
|---|---|
| `E0Shape` | P has a shape the verifier accepts. This includes register numbers, branches that stay inside their function, and fall-through that does not cross a function boundary |
| `E0`, `A1b` | Admissible runs of P terminate and do not read unreadable stack bytes |
| `A1a` | P's stack accesses, including helper footprints and writes, lie above the floor of their frame |
| `A3b` | The argument registers that a helper reads fit the checker's table. A kfunc reads `r1` to `r5`, and a lookup does not read `r4` |
| `A5` | An observer changes only its own state |
| `A8` | A lookup's response does not depend on the frame depth or on whether it runs inside a wrapper |
| `S0` | P's callbacks are only those of `bpf_loop` and `bpf_for_each_map_elem`; other helpers that take a callback, and `bpf_tail_call`, do not appear as ordinary helper calls |
| `Loadable` | P' fits within the kernel's instruction limit of 1000000 |
| `Structure`, `AllValidated` | The structural conditions, and that every window is validated. The checks establish these |

The premises outside the theorem narrow the range over which `inject-run` states the claim:

- `helperPremise` puts outside the premises the helpers that return code addresses or branch records, those that return perf counters, those that call or register a subprogram of the same program as a callback, and those that take a lock the verifier tracks. `bpf_loop` and `bpf_for_each_map_elem` fall under this too.
- `denyReason` puts outside the premises the kernel functions for locks and critical sections, the functions that register callbacks, `bpf_throw`, iterators and others. Kernel functions whose prototype takes a callback are outside as well.
- `PremiseCalls` finds whether the original program calls any of these, and lists their names in `outside_premise` in the hooks file. The claim does not hold for that load.
- `NotReviewed` finds calls of kernel functions that have no review record in `reviewedKfuncs`, and lists them in `not_reviewed`. No claim is stated for that load.

Neither field changes where hooks are placed.
Some premises cannot be detected from the shape of the instructions, such as a program that outputs its own code addresses.
The theorem's `S0` allows the callbacks of `bpf_loop` and `bpf_for_each_map_elem`, but `helperPremise` puts these two outside the premises too.
The range over which `inject-run` states the claim is therefore narrower than the range the theorem covers.
The list of premises is in [Diagnostics, checks and limits](../inject-operations.md).

## Inputs of pkg/injectcheck

`Check` in `pkg/injectcheck` takes two instruction sequences, untrusted hints, and trusted inputs.
The code is in [pkg/injectcheck](../../../pkg/injectcheck/), and its [README](../../../pkg/injectcheck/README.md), in English and Japanese, gives the details of the formats.

```go
func Check(in, out asm.Instructions, c Certificate, premises Premises) (Counts, error)
```

| Argument | Trust | Contents |
|---|---|---|
| `in` | Checked | The original instructions |
| `out` | Checked | The rewritten instructions. `inject-run` passes the bytes read back from the tracee, decoded |
| `Certificate.Original` | Untrusted hint | Where original instruction i is in `out` |
| `Certificate.Hooks`, `Certificate.Wrappers` | Untrusted hint | The ranges of the bodies of the inserted functions |
| `Premises.Frames`, `Premises.LowestOffset` | Trusted input | The stack floor of each function |
| `Premises.Targets` | Trusted input | The `SiteTarget` list built from the plan |

The shape of the instructions alone does not say which site should call which hook.
This mapping is therefore taken as trusted input, in the form of `SiteTarget` values built from the plan:

| Field | Contents |
|---|---|
| `Site` | The original instruction index. -1 for the entry hook |
| `When` | The result on which the hook is called: `hit`, `miss`, `any` or `error` |
| `Hook` | The start index of the hook body |
| `Ctx` | Where the context is held in the callee's frame: a register, a slot, a callback `{param, arg}`, or a `pass` list for a passed-down context |
| `Args` | The roles the hook receives, in order from `r1` |
| `SitePC` | The immediate of the `site` argument |
| `ArgReg` | The register of the call hook's `arg` |

`inject-run` builds these in `loadCheckInputs`:

1. Before the transform, `injectcheck.Label` labels the original instructions; after the transform, `injectcheck.FromLabels` extracts `Original`. The labels are metadata that move with the instructions.
2. The ranges of hooks and wrappers come from the function metadata of the rewritten instructions.
3. `inject.BuildLookupTargets` builds `Targets` from the hooks and sites of the plan, not from the call targets in the transformed code.
4. `Frames` comes from the floors obtained by the trial load.

`checkLoad` decodes the bytes read back from the tracee with `asm.AppendInstructions`, wraps them in a format 7 `Pair`, and calls `Validate`.

## What pkg/injectcheck checks

This section lists the stages of `Check` in order and what each one checks.
The stages are in `checker.run` in [check.go](../../../pkg/injectcheck/check.go), and the check stops at the first error.

| Step | Stage | What it checks |
|---:|---|---|
| 1 | `checkInputs` | The original instructions and the certificate are non-empty and their lengths agree. Neither instruction sequence has an indirect jump. Floors lie in [-512, 0], and `Frames` starts at instruction 0 in increasing order. Registers are at most `r10`, and no map is associated |
| 2 | `claimOwners` | `Original` is increasing, and the hook and wrapper ranges do not overlap anything else. Hook bodies are checked with `checkHook` |
| 3 | `bindTargets` | Builds the targets and checks where the call targets are placed |
| 4 | `checkInserted` | Inserted instructions carry no load-time metadata, and no instruction falls through into a hook or wrapper |
| 5 | `findGaps` | Groups the inserted instructions into gaps, one per following original instruction. A hook never splits a gap |
| 6 | `contextPremises` | Derives the callback and pass-down premises again from the original instructions, and checks that the floors agree |
| 7 | `claimContextCode` | Takes from the gaps, in the shape the premises require, the stores at the start of pass-down functions, the loads before their calls, and the loads and stores at the start of callbacks |
| 8 | `claimPreludes` | Takes from the end of the gaps the one-instruction prelude of wrapper sites and the preludes of helper sites. A helper site's prelude must match one of the allowed spill shapes exactly |
| 9 | `liveness` | Computes register liveness on the original CFG |
| 10 | `compareOriginals` | Every original instruction remains unchanged apart from branch offsets. Branches land on the prelude of the original target or on the start of a function, and no direct stack access lies below the floor. The identity of CO-RE, kconfig, kfunc and ksym metadata is unchanged too |
| 11 | `checkRegions` | Checks the entry region and the postlude after each original instruction |
| 12 | `checkUsed` | Every target in the plan is called |

`compareOriginals` compares the opcode, registers, offset, immediate, and references other than branches.
When original instruction i has moved into a wrapper, it compares the helper call inside the wrapper with the original instruction.

### Named insertion shapes

The insertion shapes the check accepts have names.
The README and the code comments use them, and apart from P6 they also correspond to the window kinds of `tools/regionval`.

| Name | Shape | `pkg/injectcheck` | `tools/regionval` |
|---|---|---|---|
| P1 | The entry context spill, the arguments of the entry hook and of dispatch, and the restore of `r1` | `checkEntry` | `prologue-P1` |
| P1b | The context load and store at the start of a synchronous callback | `callbackFrames`, `claimCallbackPrologues` | `prologue-P1b` |
| P1c | Initializing the context in a callee's frame, and the store at the start of a function that receives the context passed down and the load before its call | `prelude.withCtx`, `passFrames`, `claimPassStores`, `claimPassLoads` | `site`, `prologue-P9`, `passload-P9` |
| P2 | The lookup spill, and the postlude that branches on the result | `checkBefore`, `checkAfter` | `site` |
| P3 | The update and delete spill and postlude | `checkBefore`, `checkAfter` | `site` |
| P4 | The tail call spill, and the postlude on failure | `prelude.tailCallVariants`, `checkAfter` | `site-P4` |
| P5 | The push, pop and peek spill and postlude | `checkBefore`, `checkAfter` | `site` |
| P6 | The u32 hook after `ldxw r2, [r0+off]` | `checkU32` | None |
| P7 | The hook body | `checkHook` | `hook-P7` |
| P8 | A wrapper that the lookup helper was moved into | `checkWrapperPrelude`, `checkWrapper` | `site-P8` |

The hooks for `Calls` are handled as call targets.
`checkCallTarget` checks that a call target comes right after a call of a helper other than the map helpers and `bpf_tail_call`, or of a kernel function. It also checks that the target does not come right after a helper that takes a callback, that there is no call right before or after it, and that it is not at the start of a function.
P6 is the shape of `Transform`, the library API that `inject-run` does not use.

### Effects of inserted instructions on each path

`checkAfter` walks every path of a site's postlude symbolically.
The code is in [effects.go](../../../pkg/injectcheck/effects.go).
The state names the value held by each register and stack slot, and tells apart the helper result, the context and the entry values.

- `checkSaveRestore` checks the shape that saves `r0` to the result slot at the start of the postlude and restores it at the end. A tail call is the exception: under the `RET_VOID` convention `r0` cannot be read.
- `checkStructure` checks the number of branches and calls. A lookup has one branch on the result and one or two hook calls. Other helpers have one call and at most one branch. The postludes of tail calls and call targets have no branch.
- A store is either the save to the result slot or one of the pair that copies a lookup value, and must fit below the floor.
- A load targets `r0` to `r5`, and a load into `r0` is allowed only as the final restore.
- ALU instructions write only `r1` to `r5`, and only mov, and, lsh, or, and adding to the frame pointer to point below the floor are allowed.
- Branches go forward and land inside the postlude, and a guard only compares `r0` with 0: a lookup uses 64-bit `==` or `!=`, other helpers use 32-bit `s>=`.
- Each path makes at most one hook call, with `r1` holding the saved context. When there are `Args`, the argument registers match the roles in the plan, and the registers after the last argument are unset.
- At the end of each path, if the plan places a hook on the arm for that result, the hook has been called, and `r0` holds the helper result again.
- The walk takes at most 4096 steps over all paths together; beyond that the check refuses.

### What relies on the calling convention

The check assumes that the original program is BPF that passes the verifier.
After a helper call, the original program does not read `r1` to `r5` before writing them.
A postlude that changes these registers therefore does not change the original behavior.
A u32 site is not a helper call, so P6 requires, from liveness on the original CFG, that `r1` and `r3` to `r5` are not read.
The safety of a call target's hook does not rely on the kernel refusing the load.
It relies on the hook body doing nothing but loads, and on the postlude restoring `r0` and keeping `r6` to `r9` and the stack above the floor.
The premise that a kernel function takes no callback, takes no lock, and returns exactly once is guaranteed by the deny-list in `pkg/inject`, which matches kernel functions by name.
The check cannot enforce this premise itself, because it sees only the BTF id of a kernel function, not its name.

## What pkg/injectcheck shares with the transform

`pkg/injectcheck` is independent of the transform, but they share a few things.
`pkg/injectcheck` does not import `pkg/inject`.
A dependency test rejects any direct or indirect dependency on `pkg/inject` from the checker and from `cmd/inject-check`.

They share:

- `CallbackCall` from `internal/ctxflow`. The check uses it to derive the premises of a callback site again from the original instructions. `pkg/inject` finds callback sites with `Prove` from the same package.
- Types such as `SiteTarget`. `pkg/injectcheck` defines them, and `BuildLookupTargets` in `pkg/inject` produces the values.
- The contents of `Premises.Targets`. They are built from the plan, so an error in the plan is not caught by the check.
- The floors in `Premises.Frames`. They come from the same trial load as the transform uses.
- The labels behind the certificate. The certificate, however, is an untrusted hint, and `Check` verifies every correspondence.

They do not share:

- The computation that relocates branches and references. `Check` resolves the targets in both the original and the rewritten code on its own.
- The slot layout. [constants.go](../../../pkg/injectcheck/constants.go) defines it independently.
- Liveness, and `helperReads`, the table of argument counts per helper. The check also derives the pass-down premises again with its own liveness.

## Certificate and JSON format

The input of `pkg/injectcheck` can be saved as a JSON file.
This section describes that format and the development CLI.

A `Pair` is JSON with five required fields: `format`, `original`, `transformed`, `certificate` and `premises`.
The current `FormatVersion` is 7, and the reader accepts 2 to 7.
Instructions are `injectcheck.Instructions`, with the fields `opcode`, `dst`, `src`, `offset`, `constant`, `symbol` and `reference`.
Unknown fields, and duplicate keys that differ only in case, are input errors.
The encoder does not write instructions that have an associated map or load-time metadata.
JSON carries no metadata, so the metadata identity check cannot be reproduced from JSON.
`cmd/inject-check` is a CLI built without `pkg/inject`; it reads a `Pair` and prints a verdict.

```sh
go build -o inject-check ./cmd/inject-check
./inject-check pair.json
```

Given `pkg/injectcheck/testdata/characterization/wrapper.json`, it prints this verdict and exits with 0:

```json
{"accepted":true,"kind":"","counts":{"instructions":13,"sites":1,"hooks":1},"premises":{"lowest_offset":0,"frames":[{"start":0,"lowest_offset":0},{"start":4,"lowest_offset":-496}],"targets":[{"site":10,"when":"hit","hook":5,"ctx":{"reg":6},"args":["ctx","site","key","value"],"site_pc":11}]},"reason":""}
```

There are two kinds of error.
`*Rejection` means that a well-formed rewrite broke a rule; the CLI exits with 1.
`*InputError` means that the input must be fixed; the CLI exits with 2.
Both carry a stable `Kind`, whose values, such as `original_changed`, `edge_target` and `result_save_restore`, identify the kind of refusal.

## When pkg/injectcheck does not apply

This section lists the inputs on which the check gives no verdict, and what `inject-run` does with them.

- For a rewrite that contains an indirect call, `callx`, `BuildLookupTargets` returns `ErrCheckerNotApplicable`. By default the rewrite loads unchecked; with `--fail-closed` it is refused; with `--validate-regions` the original program is loaded.
- `inject-run` does not rewrite programs that contain an indirect jump, because the targets of the jump table lie outside the instructions.
- Instructions with an associated map are refused. The check runs on the instructions before maps are associated.
- When the instructions cannot be read back or decoded, this is treated like a check refusal.

## What tools/regionval checks

The region validator takes a capture file and reports, for each load, whether it is validated.
The code is in [tools/regionval](../../../tools/regionval/), and its [README](../../../tools/regionval/README.md) lists the rules.
The regionval packages import no other package of the module; `TestIndependentOfTheRewriter` checks this.

### Build the capture file

`inject-run` builds a format 1 capture file with `regionCapture`.

| Field | Contents | Trust |
|---|---|---|
| `original_insns_hex`, `transformed_insns_hex` | The original instructions, and the rewritten instructions read back from the tracee | Checked |
| `original_func_info_hex`, `transformed_func_info_hex` | Both func_info sections | Used by the structural checks |
| `transformed_btf_hex` | The BTF of the rewrite. Function names and hook argument names are read from it | Trusted |
| `floors` | The floor of each function that the rewrite used | Trusted |
| `hints.certificate.original` | The positions of the original instructions | Untrusted hint, checked by the `kappa` stage |

### Split the instructions into windows

`Analyze` runs the structural checks and splits the rewritten instructions T into windows.
The code is in [layout.go](../../../tools/regionval/layout.go).
When any stage fails, the load is not validated, and `structure.failed_stage` holds the name of the stage.

| Stage | What it checks |
|---|---|
| `decode` | Both instruction sequences decode |
| `funcs` | func_info and BTF give the function boundaries of both programs, and the original functions remain in order. A function whose name is not in the original is an inserted function |
| `floors` | Floors are not duplicated and lie in [-512, 0]. Each floor is rounded down to a multiple of 8 before use |
| `kappa` | The original instructions appear in T in order, with the same opcode, registers, offset and immediate. A helper call moved into a wrapper appears as `call W`, and W contains exactly one original call |
| `edges` | Original branches and function references land on their relocated targets |
| `windows` | The inserted instructions between original instructions can be split into windows |
| `calls` | Calls of inserted functions go to the start of a function and come from allowed places. Each inserted instruction belongs to exactly one window |

Figure [-@fig:regionval-windows] shows how T is split into windows, and how the inserted instructions between adjacent helper calls are divided.

![Splitting T into windows, and dividing the instructions between adjacent calls](../../figures/svg/regionval-windows.svg){#fig:regionval-windows width=130mm}

`windowKind` decides the kind of each window, and the kind decides which obligations are checked.

| `core_kind` | Window |
|---|---|
| `site` | A helper or kfunc call, with the inserted instructions before and after it |
| `site-P4` | The instructions before and after a `bpf_tail_call`. There is no `r0` obligation |
| `site-P8` | The instructions before `call W`, and `call W` itself. The body of W is included as a second frame |
| `prologue-P1` | The prologue at program entry |
| `prologue-P1b` | The prologue of a callback |
| `prologue-P9` | The prologue of a function that receives the context from its caller |
| `passload-P9` | The instructions that pass the context before a call of such a function |
| `hook-P7` | The body of an inserted hook |

The inserted instructions between two adjacent helper calls are both the postlude of the first call and the prelude of the next.
The inserted instructions before a call at the start of a function are likewise both prologue and prelude.
Nothing in T marks the boundary, so `splitShared` tries boundaries b from back to front.
A boundary b is kept when:

- Every branch to original instruction i lands on b. If such a branch exists, only that position is tried.
- At a lookup site, the hook call that `RB` binds stays inside the lookup's window.
- The Dafny core validates both windows that the boundary changes.

When three or more calls are adjacent, the runs of inserted instructions between them form a chain: they are cut from the first run to the last, and if that fails, from the last to the first.
When no boundary is kept, the `windows` stage fails.
The choice of boundary is outside the proof, but the whole-execution theorem holds for any split that meets the conditions.

### Run each window symbolically

Two cores judge each window.
The verdict is the Dafny core's; the Go core supplies the rule names and reasons.

The Go core is in [core](../../../tools/regionval/core/).
`Explore` walks every syntactic path through the window, whether or not the branch conditions can hold.
Values are symbolic terms, and terms are compared by structure.
Two terms for the same value written differently compare unequal, so in that case the check errs on the side of not validating.
There are at most 1024 paths, and a path has at most 4096 instructions.
At the end of each path, [oblig.go](../../../tools/regionval/core/oblig.go) checks these obligations:

| Rule | Obligation |
|---|---|
| `C1` | A store goes to `r10 + c` and lies below the floor |
| `C2` | At window exit, `r6` to `r10` hold their entry values |
| `C3` | At window exit, the stack above the floor holds its entry values |
| `C4` | Branches go forward and land inside the window or right after it |
| `C5` | Calls go only to hooks, wrappers and the window's original helper, and each path calls at most one hook |
| `C6` | Every instruction is in the list of allowed instructions |
| `site` | Every path runs the original helper call exactly once |
| `R15` | At the helper call, `r1` to `r5` hold their entry values |
| `R0` | At the exit of site and wrapper windows, `r0` is the helper's result |
| `P1` | The entry prologue leaves `r1` at its entry value |
| `P1b` | A callback prologue writes no register other than `r0` |
| `P9` | A pass-down prologue saves one of `r1` to `r5` below the floor exactly once and writes no register. The load before a call writes only that register, and that register is not live at the callee's entry in the original program |
| `P7` | A hook body has no store and no call, loads only into `r0` to `r5`, and returns 0 |
| `P8` | The instructions before `call W` write only `r4` and have no store. W has no store, does not use `r10`, runs the original helper call exactly once and returns its result |
| `RB` | At a lookup site, the hook argument named `key` is the helper's key and `value` is the helper's result |
| `HS` | The hit hook is called only on paths where the result is not NULL, and the miss hook only on paths where it is NULL |
| `model`, `limit` | Paths the symbolic machine cannot handle, and the limits on paths and steps |

The Dafny core is in [dafny/src](../../../tools/regionval/dafny/src/).
`Checker.Validate` takes the bytes of a window and a `Spec` for the window kind, and returns `Validated` or `NotValidated` with a reason.
`SiteSpec`, `TailSiteSpec`, `WrapSiteSpec`, `EntryPrologueSpec`, `CallbackPrologueSpec`, `PassPrologueSpec`, `PassLoadSpec` and `HookBodySpec` in `Api.dfy` are the `Spec` for each kind.
`Validate` in `dafny/contract` first checks the conditions that `Checker.Validate` does not look at, and picks the `Spec` that fits the kind.
These conditions are that every call in the window goes to a hook, to W, or to the helper at the center, that the center of `site-P4` is `bpf_tail_call`, the `P9` register and `S10` liveness, and the rules on register writes.
The Dafny core limits a window to 10 branches, and requires that every instruction before `call W` writes only `r4`.
A window that only the Go core validated is not validated, and its rule is `dafny`.

`merge` in `result.go` combines the verdicts of the two cores into one result.
A window's `validated` is the Dafny core's verdict, `go_validated` is the Go core's verdict, and `disagree` says that the two differ.
A load's `validated` is true only when the structural checks pass and every window is validated.
For the `xsk_def_prog` capture, the result is:

```json
{"load":"xdp-tools--xdp-tools--xsk_def_xdp_prog_5.3.o--xsk_def_prog.json","validated":true,"structure":{"kappa_ok":true,"edges_ok":true,"ok":true},"windows":[{"kind":"prologue","core_kind":"prologue-P1","func":"xsk_def_prog","start":0,"end":1,"validated":true,"reason":"","paths":1,"go_validated":true,"disagree":false},{"kind":"site","core_kind":"site","func":"xsk_def_prog","start":10,"end":29,"validated":true,"reason":"","paths":2,"go_validated":true,"disagree":false},{"kind":"hook","core_kind":"hook-P7","func":"ninja_any","start":39,"end":41,"validated":true,"reason":"","paths":1,"go_validated":true,"disagree":false}],"counts":{"windows":3,"validated":3,"not_validated":0,"disagree":0,"by_kind":{"hook":1,"prologue":1,"site":1}},"time_ms":1,"time_us":1438}
```

In `testdata/export/planted/PL-R0-a.json`, which plants a rewrite that does not restore `r0`, the site window is not validated: `rule` is `R0` and `dafny_reason` is `insn 14: r0 not restored to the helper result`.

### Run the region validator from inject-run

With `--validate-regions`, `inject-run` validates only those rewrites, among the ones the check accepted, that it sends to the kernel.
The trial loads of the retry with fewer sites are not validated, but the final load of the rewrite that the retry kept is.

1. `validateRegions` writes the capture file to a directory with mode 0700 made by `os.MkdirTemp`.
2. It runs the image of the running process, `/proc/self/exe`, with `regionval --no-async-preempt-off` and the path of the file as arguments. `--no-async-preempt-off` stops the child from re-executing itself to set `GODEBUG`.
3. A run longer than 5 seconds, a non-zero exit, or unreadable output is a validation failure. If a descendant keeps the output open, the wait ends 1 second after the validator exits.
4. If `validated` in the result is true, it returns the number of windows; if false, it returns an error with the failed stage, or with the kind, position, rule and reason of the first window that was not validated.
5. `validateSubstituted` reads the tracee's instructions again, and refuses if they differ from the checked bytes.

The refusal is a `checkerRejection`, the same as a checker refusal, and the `cause` in `refused` in the hooks file is `checker`.

## Read the Dafny proofs

This section describes the two Dafny theorems and how they relate to the Go code.
The proof files are in `dafny/src` and `dafny/sim`.

### The window soundness theorem

`Soundness.Soundness` shows that if `Checker.Validate(raw, sp)` returns `Validated`, then for any entry registers, any stack, any oracle values and enough fuel, the run of the window satisfies `ObligationsHold`.
When `sp` is a wrapper site, the run is `RunWrap`, which includes the body of W as a second frame.
`Obligations.dfy` states the obligations:

- `EventOk` says that stores lie below the floor and no more than 512 bytes below `r10`, that helper arguments are the entry values, and that the wrapper's helper is the original call.
- `FinalOk` says that the helper runs exactly once, that at most one hook runs, that `r6` to `r10`, the registers not declared otherwise, and the stack above the floor are preserved, and that `r0` is the helper's result.
- `BindOk` says that the `RB` and `HS` bindings hold at the hook call.

The proof keeps `Sim`, the relation saying that a symbolic state represents a concrete state, through `StepSim` one instruction at a time, and shows with `ExecSound` that a concrete run follows one of the enumerated paths.
Path conditions are not used, so every syntactic path has been checked.
A run that reaches an instruction that does not decode counts as leaving the window and fails the obligations, so such a window is not validated.

### From windows to the whole execution

`SimMain.SegmentPreservation` shows that P' ends with the same observation as P under these hypotheses:

- Every window is validated with the `Spec` for its kind. This is `SimRewrite.AllValidated`.
- P' is P with the inserted instructions of a split D placed in it. This is `SimPremises.Structure`, and it corresponds to the stages of the structural checks.
- The hypotheses in the table in [The premises](#the-premises) above hold.

The proof keeps `SimTheorem.Corr`, the relation in which a finite number of steps of P' follow one step of P, with `SimInit` and `SimStep`.
For the windows it uses the conclusion of `Soundness.Soundness`.
`Witness.dfy` to `Witness5.dfy` build small examples that satisfy every hypothesis, showing that the hypotheses of the theorem are not contradictory.
`Model.dfy` defines what the runs of P and P' mean; it is a specification trusted without proof.
The kernel premises that are not propositions about runs are built into the meaning that `Model.dfy` defines.

### Map the proofs to the Go code that runs

This Go code is what actually runs:

| Step | Code | Relation to the proofs |
|---:|---|---|
| 1 | The structural checks and window split in `layout.go` | Outside the proof. The theorem takes the split as a hypothesis |
| 2 | The Go core, `core.Check` | Not used for the verdict. A bug in it cannot make a window validated |
| 3 | `Validate` in `dafny/contract` | Outside the proof. It handles the conditions outside `Checker.Validate` and the choice of `Spec` |
| 4 | `dafny/regionvaldafny` | Only converts between Go values and Dafny runtime values |
| 5 | `Checker.Validate` in `dafny/gen-go` | Go produced from `dafny/src` by `dafny translate go`: the translation of the proven Dafny function |
| 6 | `merge` in `result.go` | Outside the proof. It takes the verdict from the Dafny core |

The proof is about the Dafny function `Checker.Validate`.
What runs in Go is its translation, so the translation is trusted to preserve meaning, and the Dafny Go runtime is trusted to be correct.
`make dafny-check-gen` checks that the committed `gen-go` matches a fresh translation, but not that the translation is correct.
The `dafny/sim` proofs are not translated to Go and do not run at run time.

There are two symbolic interpreters, the Go core and the Dafny core, and two concrete interpreters, the Dafny concrete semantics and `interp`. Tests check them against each other:

- `dafny/xcheck` requires the two cores to agree on hand-written windows and on every window in `testdata`, and compares the Dafny concrete semantics with `interp` on random inputs.
- `interp` is a concrete interpreter written independently from RFC 9669. It runs random windows and the windows in `testdata` both symbolically and concretely, and requires the paths, registers, stack and number of unknown values to agree.
- Both comparisons follow the same list of instructions, so neither checks that the list itself agrees with the kernel.

In CI, the `regionval` workflow runs `check-trust`, `dafny-verify`, `dafny-check-gen`, the Go tests and lint on changes to `tools/regionval` or to `go.mod` and `go.sum`.
The `regionval-sim` workflow runs `make verify-sim` on changes to `dafny/` or the Makefile.
`check-trust` rejects `assume`, attributes that are not allowed, `replaceable` and `abstract` modules, and files that are not in its list.

## What is trusted without proof

This section lists what the claim assumes to be correct without a proof or a check.
If any of these is wrong, a validated or accepted verdict can be wrong.

| Category | What is trusted |
|---|---|
| Inputs of the checks | The floors built from the verifier's stack report in the trial load. The names of the original functions read from the capture's BTF. The hook argument names `key` and `value`, and the size of the type `value` points to. The plan's targets in `pkg/injectcheck` |
| The original program | It is BPF that passes the verifier, and after a helper call it does not read `r1` to `r5` before writing them. It meets the premises of the theorem |
| Specifications | The instruction semantics and decoder in `Semantics.dfy` and `Bits.dfy`, the obligations in `Obligations.dfy`, the meaning of runs in `Model.dfy`, and the `Spec` for each kind in `Api.dfy`. Whether a `Spec` is sufficient for its kind is outside the proof |
| The calling convention | A helper puts its result in `r0`, leaves `r1` to `r5` undefined, keeps `r6` to `r10`, and writes only to the stack above the floor. A lookup does not read `r4`. Calls of hooks and wrappers keep the caller's `r6` to `r10` and stack |
| The kfunc at a site's center | A kfunc call at the center of a site behaves like a helper call and resolves to the same kernel function as in the original |
| The helper argument table | The table in `core/helperargs_gen.go`. `tools/helpergen` generates it from Linux 7.0.13, and tests compare it with `helperReads` in `pkg/injectcheck` |
| Code outside the proofs | The wire decoder, the instruction classification, the func_info and BTF parsers, the window split and the choice of kind, `dafny/contract`, `copyBlock`, which checks the shape of value copies, `rbKept`, the combination of verdicts in `result.go`, and the conversion in `regionvaldafny`. All of `pkg/injectcheck` falls in this category |
| Translation and tools | The `dafny translate go` translation, `DafnyRuntimeGo` v4.11.0, Dafny 4.11.0 with its bundled Z3 4.12.1, and the Go toolchain |
| Run-time environment | That the checked bytes are the bytes the kernel reads. `inject-run` reads them again after the validator, but does not check writes by sibling threads after that, nor the function records |
| The kernel | That the verifier and the JIT are correct. This includes the verifier treating both programs the same way with respect to fast-call patterns and hidden arguments |

Dafny verification passes `smt.case_split=0` and `/normalizeDeclarationOrder:0` to Z3 and Boogie.
Both change only how the search proceeds, not what counts as a proof.

## Properties and the checks that establish them

This table lists, for each property that the claim rests on, what establishes it, when that runs, and what happens on failure.
A load that `pkg/injectcheck` or the region validator refuses loads the original program, or is refused with `EPERM` with `--fail-closed`.

| Property | Established by | When | On failure |
|---|---|---|---|
| The reserved slots lie below the original stack accesses | The trial load and `FrameFloors`, `checkStackBounds` | Before and during the transform | Sites in functions without a floor are skipped. If the entry has no floor, the transform is refused |
| Call chains fit the kernel's stack limit and function count limit | `stackLimitsBroken`, `funcCount` | During the transform | Sites are dropped; if that is not possible, the transform is refused |
| The tail call reachability mark is not lost | `introducesTailCallReachabilityLoss` and the probe | During the transform | Sites that would lose the mark are skipped |
| The original instructions remain unchanged and in order | `compareOriginals`, `kappa` | Right before the load | Check refusal |
| Original branches and function references land correctly | `checkEdge`, `edges` | Right before the load | Check refusal |
| Load-time metadata is unchanged, and inserted instructions carry none | `compareMetadata`, `noLoadMetadata` | Right before the load | Check refusal |
| Inserted instructions consist only of known shapes and allowed instructions | `checkBefore`, `checkAfter`, `checkHook`, `C6` | Right before the load | Check refusal |
| Inserted stores fit below the floor | The store rules in `checkAfter`, `C1` | Right before the load | Check refusal |
| At window exit, `r6` to `r10` and the stack above the floor hold their entry values | `checkAfter`, `C2`, `C3`, `Soundness.Soundness` | Right before the load | Check refusal |
| Helper arguments are the entry values, and the helper runs exactly once | Prelude shape matching, `R15`, `site` | Right before the load | Check refusal |
| `r0` returns to the helper's result on every path | `checkSaveRestore`, `ResultPath`, `R0` | Right before the load | Check refusal |
| The planned hook is called once, on the planned result | Target matching, `HS`, `C5` | Right before the load | Check refusal |
| A hook receives the planned arguments | `plannedArgs`, `RB` | Right before the load | Check refusal |
| Context initialization follows the premises, and the premises can be derived from the original instructions | `contextPremises`, `P1b`, `P9`, `S10` | Right before the load | Check refusal |
| A wrapper calls the original helper once with the same arguments and returns its result | `checkWrapper`, `P8` | Right before the load | Check refusal |
| The checked instructions are the loaded instructions | Read-back and re-read | Right before the load, and after the validator | Check refusal. Later changes are not detected |
| If every window is validated, the whole run gives the same observation | `SegmentPreservation` | CI | CI fails when the theorem does not verify |
| No call falls outside the premises | `PremiseCalls`, `NotReviewed` | After the transform | Not refused. The names are listed in `outside_premise` and `not_reviewed` in the hooks file |
| The kernel's rules are met | The kernel verifier | At load | Goes on to the miss-first layout, a trial with the supervisor's own log, or the retry with fewer sites |

## Related pages

- [How pkg/inject rewrites a program](inject-pipeline-and-abi.md) covers the rewrite being checked.
- [How pkg/syscallhook intercepts a load](syscallhook-supervisor.md) covers the order in which the checks are called.
- [The pkg/injectcheck README](../../../pkg/injectcheck/README.md) gives the details of the check's shapes and the JSON format.
- [The tools/regionval README](../../../tools/regionval/README.md) lists the region validator's rules, the allowed instructions, and what is trusted.
- [Diagnostics, checks and limits](../inject-operations.md) covers the results of the checks from the user's side.
