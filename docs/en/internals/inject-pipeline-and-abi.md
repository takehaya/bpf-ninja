# How pkg/inject rewrites a program

This page traces how `pkg/inject` adds observation hooks to a BPF program's instructions, from finding the sites to laying out the instructions.
Use it when you change `pkg/inject` and need to know where each stage lives in the code and what a change affects.
To write rules, see [Add hooks at load time with inject-run](../inject-run.md), and to capture at a hook, see [Observing program entry and calls](../inject-call-and-capture.md).
See [How pkg/syscallhook intercepts a load](syscallhook-supervisor.md) for the interception, and [How a rewrite is checked](injection-verification.md) for the verification.

## The pipeline

The table lists the functions a single transform calls, in order.
`inject-run` calls `TransformLookupRawGuarded`, and a library user with an ELF file calls `TransformLookup`.
Both run the stages below in `lookupTransform.run` and stop at the first stage that refuses.
The code is in [lookup_transform.go](../../../pkg/inject/lookup_transform.go).

| Step | Stage | What it does |
|---:|---|---|
| 1 | `discover` | `checkExtInfo` checks the function and line metadata, `discoverSites` lists the sites, and each site gets the floor of its frame |
| 2 | `checkRequest` | Refuses options that cannot be combined and requests whose entry function has no floor, and names the entry hook and the tail-call hook |
| 3 | `selectGroups` | Groups the sites by hook. `selectCalls` groups the `Calls` sites separately |
| 4 | `fitSiteFrames` | Moves a group whose spill slots do not fit in the frame into a wrapper, skips it, or refuses it |
| 5 | `selectTailCalls` | Chooses the `bpf_tail_call` sites that get a hook |
| 6 | `checkHookNames` | Refuses duplicate generated names and names that collide with the program's own, and `checkStackBounds` checks that no direct stack access lies below the floor |
| 7 | `prepareEmitter` | Takes the context type from the BTF of the entry function |
| 8 | `spliceWithinBranchRange` | Runs the first splice. When a branch offset goes out of range, it drops call sites and splices again |
| 9 | `guardTailCallReachability` | Runs the kernel probe when the rewrite would make the kernel lose track of a reachable tail call |
| 10 | `fitStackLimits` | Drops sites so that call chains stay within the stack limit |
| 11 | `fitFuncLimit` | Drops groups so that the number of functions stays within the kernel limit of 256 |
| 12 | `finish` | Collects the remaining sites and hooks into the plan |

The splice is a pure function and leaves the original instructions untouched.
Each stage that drops sites splices again from the original instructions.
Each refusal is an error wrapping `ErrRefused`, and the input stays unchanged.

## One lookup, before and after

This example compares the instructions of an XDP program with one lookup, before and after the transform.
The program has this function:

```c
SEC("xdp") int ingress(struct xdp_md *ctx) {
    u32 key = ctx->data;
    struct session *a = lookup(&sessions, &key);
    if (!a) return 1;
    return 2;
}
```

Given `Site: inject.LookupSelector{MapName: "sessions"}`, `HookName: "ninja"`, and `Stack: inject.StackAudit{LowestOffset: -4}`, `TransformLookup` produces the instructions below.
The listing is `asm.Instructions` printed as is.

```text
ingress:
	  ; u32 key = ctx->data;
	 0: StXMemDW dst: rfp src: r1 off: -16 imm: 0
	  ; u32 key = ctx->data;
	 1: LdXMemW dst: r1 src: r1 off: 0 imm: 0
	  ; u32 key = ctx->data;
	 2: StXMemW dst: rfp src: r1 off: -4 imm: 0
	 3: MovReg dst: r2 src: rfp
	 4: AddImm dst: r2 imm: -4
	  ; struct session *a = lookup(&sessions, &key);
	 5: LoadMapPtr dst: r1 fd: 0 <sessions>
	 7: StXMemDW dst: rfp src: r2 off: -24 imm: 0
	 8: Call FnMapLookupElem
	 9: StXMemDW dst: rfp src: r0 off: -32 imm: 0
	10: JEqImm dst: r0 off: 4 imm: 0
	11: LdXMemDW dst: r1 src: rfp off: -16 imm: 0
	12: LdXMemDW dst: r2 src: rfp off: -24 imm: 0
	13: MovReg dst: r3 src: r0
	14: Call -1 <ninja>
	15: LdXMemDW dst: r0 src: rfp off: -32 imm: 0
	16: MovReg dst: r1 src: r0
	17: MovImm32 dst: r0 imm: 1
	18: JEqImm dst: r1 off: 1 imm: 0
	19: MovImm32 dst: r0 imm: 2
	  ; }
	20: Exit
ninja:
	  ; generated lookup observation hook ninja
	21: LdXMemW dst: r0 src: r1 off: 0 imm: 0
	22: JEqImm dst: r2 off: 1 imm: 0
	23: LdXMemB dst: r0 src: r2 off: 0 imm: 0
	24: JEqImm dst: r3 off: 1 imm: 0
	25: LdXMemB dst: r0 src: r3 off: 0 imm: 0
	26: MovImm dst: r0 imm: 0
	27: Exit
```

The inserted instructions are:

- 0 is the entry context spill. The floor of -4 rounds down to -8, the nearest multiple of 8, and `r1` is saved below it at -16.
- 7 is the prelude. It saves the helper's key from `r2` to the key slot at -24.
- 9 to 15 are the postlude. It saves `r0` to the result slot at -32, skips the hook when `r0` is 0, calls the hook, and finally restores `r0`.
- 21 to 27 are the generated hook. It goes right after the entry function.

The original instructions stay in order, and in this example no branch offset changes.
Before the transform, the lookup is at raw slot 6, which is the site's `SitePC`.

## Find the sites

The functions in this section list the calls a transform can target.
Discovery loads no BPF and needs no stack audit.

### List the map calls

In a `RawProgram`, which represents the input of one `BPF_PROG_LOAD`, `DiscoverMapCallsRaw` lists the map helper calls in instruction order.
It covers lookup, per-CPU lookup, update, delete, push, pop and peek; `LookupSite.Op` tells them apart.
`DiscoverLookupsRaw` returns only the lookups.
`DiscoverMapCalls` and `DiscoverLookups`, which take an ELF file, call the same code.

The fields of `RawProgram` are:

| Field | Contents |
|---|---|
| `Instructions` | The instructions, flattened and with CO-RE relocations applied |
| `Type` | The program type. The 15 network and tunnel types in `lookupContext` (`pkg/inject/lookup.go`) are accepted |
| `BTF` | The BTF that `prog_btf_fd` refers to |
| `FuncInfo`, `LineInfo` | The kernel's wire-format records of 8 and 16 bytes. Offsets count raw slots |
| `Maps` | A `RawMap` for each fd in the immediate of a map load, keyed by that fd. It holds the name, type, key and value sizes, flags and BTF types |
| `Kernel`, `Modules` | The kernel BTF, and the module BTF for each fd_array offset of a kfunc call. They are used to look up kfunc names and argument types |

`prepareRawLookup` takes the function and line metadata from `FuncInfo` and `LineInfo` and reattaches it to the instructions; it refuses instructions that use a register above `r10`.
`discoverSites` then works out each site's properties in this order:

1. `discoverBlockStarts` finds where each basic block starts: the start of a function, the target of a branch or call, and the instruction after a jump.
2. `readOnlyPointers` tracks the registers across the entry function and subprograms that may point to a value of a `BPF_F_RDONLY_PROG` map.
3. `ctxflow.Prove` proves where each function holds the context.
4. For each instruction, the map comes from an `ld_imm64` map reference loaded into `r1` in the same block, and the code sets the site's `CtxSource`, `Reason` and `Generic`.

`CtxSource` records where the hook gets its context:

| Value | Meaning |
|---|---|
| `entry` | A site in the entry function. The hook reads the entry context spill |
| `r6` to `r9` | The callee-saved register that holds the context at the site |
| `fp-N` | The 8-byte stack slot that holds the context at the site |
| Of the form `callback:r2:fp-104` | A site in a callback of `bpf_loop` or `bpf_for_each_map_elem`. It names the register in which the callback receives the pointer and the offset that pointer has in the entry frame |
| Of the form `pass:r5@120,saved-r1@40` | A site in a function that receives the context passed down from the entry. It lists, for each function from the site's function towards the entry, the register and the start index |

A site with a non-empty `Reason` records why it cannot get a hook.
`Generic` marks a site that `auto` sends to a generic hook even though it has a `Reason`.
Such sites include calls whose `r1` is not a direct map reference in the same block and map-in-map lookups. They also include lookups in XSK maps, sockmaps, and sockhashes, plus updates and deletes in sockmaps and sockhashes.

### List helper and kernel function calls

`DiscoverCallSitesRaw` lists calls to helpers other than map helpers, to kernel functions, and to `bpf_tail_call`, then labels and fingerprints them together with the map calls.
The returned `CallDiscovery` has these fields:

| Field | Contents |
|---|---|
| `Sites` | The `HookCall` sites. When a site's callee has a row in the callee table, the site carries the `Reason` and `CtxSource` the transform would give it |
| `TailCalls` | The `bpf_tail_call` sites |
| `Callees` | For each callee: its name, kind, result kind, site list, and the reason it cannot get a hook |
| `Funcs` | The BTF functions and the range of raw slots each one covers |
| `Labels` | The site labels from `SiteLabels`, of the form `NAME@FUNC:LINE`, or `NAME@FUNC+SLOT` when line information is missing |
| `Fingerprint` | The value of `ListingFingerprint`: a SHA-256 over the instructions with map fds set to 0, the map names and types, the sites, and the function ranges |

`callReason` assigns a reason to a call site whose previous or next instruction is a call, and to a call site at the start of a function.
In those positions the checker cannot distinguish inserted instructions from original ones.

## Select the sites

The transform request, `LookupRequest`, decides which sites get a hook.
This section describes the request fields and how sites are grouped by hook.
`inject-run` builds a `LookupRequestRaw` from a rule and converts it to a `LookupRequest` with `Request`.

### The fields of LookupRequest

The request has these fields:

| Field | Contents |
|---|---|
| `Site` | A `LookupSelector`. `MapName`, `FuncName` and `Line` narrow down the lookups; by default exactly one must match. `SitePCs` names raw slots, and `AllMatches` selects every match |
| `Auto` | Selects every supported site. `HookName` becomes a prefix |
| `Maps` | Limits `Auto` to the named maps. A name that matches no site is refused |
| `SkipUnmatchedMaps` | Records a `Maps` name that matches nothing as skipped instead of refusing it |
| `Lookups` | Which lookup results call the hook: `hit`, `miss`, `any` or `none`. Empty means `hit` |
| `MissFirst` | Lays out the lookup guard so a miss falls through |
| `Updates`, `Deletes`, `Pushes`, `Pops`, `Peeks` | Which results of the other map calls call the hook: `error` or `any`. They need `Auto` |
| `Entry` | Calls `HOOK_entry` at program entry |
| `TailCalls` | Calls `HOOK_tail_call` after a failed `bpf_tail_call` |
| `Calls` | The names of the helpers and kernel functions that get a hook. Cannot be combined with `Dispatch` |
| `Kernel`, `Modules` | The BTF used to look up kfunc names and types. On the raw path they are copied from `RawProgram` |
| `Dispatch` | Sends every site to the single hook named `HookName`. Cannot be combined with `CopyReadOnly` |
| `CopyReadOnly` | Copies the value of a `BPF_F_RDONLY_PROG` map to the stack and passes the copy to a typed hook |
| `StaticUntrusted` | Makes static the hooks that would be untrusted |
| `HookName` | The hook name or prefix: a C identifier of at most 127 bytes |
| `Stack` | A `StackAudit`, described in [Choose the stack floor and spill slots](#choose-the-stack-floor-and-spill-slots) below |
| `Drop` | A map from `SitePC` to a reason. The named sites are recorded as skipped. For a lookup named explicitly with `map`, this is a refusal |

The ELF path also needs `ELFSHA256` and `ProgramName`.
`TransformLookup` copies the ELF bytes and verifies their SHA-256 before parsing them.
`ValidateRaw` runs only the checks that do not depend on the program: hook name and suffix lengths, option combinations, and `CheckLookupStack`. `inject-run` calls it when it reads its configuration.

### Group by map and operation with auto

`selectAutoLookups` puts the sites into one group per map identity and operation pair.
Sites that use a generic hook form one generic group per operation.
Sites with a `Reason` and sites whose frame has no floor are recorded as skipped.

`autoHookName` names the hooks.
The base name is `PREFIX_MAP`, where each character of the map name outside `[A-Za-z0-9_]` becomes `_`.
When that name is empty, not a valid identifier, or already taken, the name is `PREFIX_<n>`, where n is the number of maps named so far.
Operations other than lookup add `_update`, `_delete`, `_push`, `_pop`, or `_peek`, and a miss hook adds `_miss`.
A group whose name is longer than 127 bytes is skipped.

`skipReadOnlyCallbacks` removes callback sites that may pass read-only memory from the set of sites that share a typed hook.
If such a site stayed, the whole shared hook would become untrusted.

### Select one site with a map rule

A request without `Auto` goes through `selectSiteLookups`.
It selects the sites that match `MapName` and satisfy all of `FuncName`, `Line`, and `SitePCs`.
Without `SitePCs` or `AllMatches`, exactly one site must match.
The request is refused when a selected site has a `Reason` or when the map identity differs between the selected sites.
The group's hook name is `HookName` itself, and when misses are observed, `HookName_miss` is generated too.

### Select the call sites

`selectCalls` makes one `PREFIX_<name>` group for each callee in `Calls`.
It handles each site on its own: a site that cannot get a hook is skipped without affecting the others.
When the callee's row in the callee table has an argument, `fitCallArg` decides the size and type of the argument.

For a callee that takes the size in a register, the hook gets `arg` only when every site passes the same constant, set in the same block.
For a kernel function that does not take the size in a register, the size comes from the argument type in the prototype.
When no size can be decided, the hook gets only the result, and the reason goes into `ArgReason`.

## Insert the instructions

`spliceLookupCalls` builds the instructions from the selected groups.
The code is in [lookup_splice.go](../../../pkg/inject/lookup_splice.go) and [lookup.go](../../../pkg/inject/lookup.go).

`lookupEmitter.splice` generates a hook for each group and a `siteCall` for each site.
`spliceRewrite` then builds the output in this order:

1. `planSiteCode` prepares each site's postlude and the entry hook call that follows the entry context spill.
2. `planCtxPasses` prepares context reads at the start of a callback. It also prepares stores at the start of a function that receives the context, and loads before each call to it.
3. `layout` decides where each original instruction goes in the output.
4. `emit` writes the entry context spill, the entry hook call, the original instructions, and the inserted instructions in that order, and puts the hooks right before the second function. When there is only one function, the hooks go at the end.

`relocate` fixes up the branches and calls of the original instructions:

- A branch to a helper lands on that site's prelude.
- A backward branch to original instruction 0 skips the entry context spill, which runs only once.
- A function reference lands on the instructions inserted at the start of that function.
- An instruction that calls the program's entry is refused.

The shape of the inserted instructions depends on the kind of site:

| Site | Prelude | Postlude |
|---|---|---|
| lookup | Saves `r2` to the key slot. Generic and dispatch sites also save `r1` to the map slot | Saves `r0` to the result slot, tests the result, calls the hook for that result, and restores `r0` |
| update | Saves `r2` to the key slot, the flags in `r4` to the result slot, and the value pointer in `r3` | Reads the flags, saves `r0`, builds the status or `info`, calls the hook, and restores `r0`. For `CallError` it branches on the sign of `w0`, not `r0`. On 6.1 the kernel replaces the helper with the map's own `int`-returning operation, leaving the upper half of `r0` zero on error |
| delete, push, pop, peek | Saves `r2` to the key slot. Push also saves the flags in `r3` to the result slot | Same shape as update. For operations without flags, the status is just the result |
| tail call | Saves the index in `r3` to the key slot. Dispatch also saves `r2` to the map slot, and functions other than the entry also save `r1` to the context slot | Calls the hook with the context, site, and index. `r0` to `r5` cannot be read, so nothing is restored |
| call | For a hook with an argument, saves the argument register to the key slot | Saves `r0`, calls the hook with the context, site, argument, and result, and restores `r0`. There is no branch |
| entry | None | Calls the hook after the entry context spill and reloads `r1` from the context slot |

The instructions that initialize the context slot depend on the site's `CtxSource`.
For a register it is `*(u64 *)(r10 + ctx) = rN`; for a stack slot the value is copied through `r0`.
At a callback site, the start of the callback reads the entry's context slot through the pointer.
When the context is passed down, the start of the function saves the register to the context slot. Before each call, the caller loads the register from its own context slot.

On the raw path, `TransformLookupRaw` returns the transformed instructions together with a BTF that has the hook types added.
`rawBTFBuilder` keeps the original type IDs, and `btf.MarshalExtInfos` builds the new func_info and line_info.
`BTFBytes`, `FuncInfo`, and `LineInfo` in `LookupResultRaw` must be used together, because the BTF string table is rebuilt.

## Hook kinds and arguments

This table lists the kinds of generated hook and their prototypes.
The prototypes use the XDP form. `ctx` is `struct __sk_buff *` for tc, cgroup_skb, LWT, flow_dissector, socket_filter, and sk_skb, `struct bpf_nf_ctx *` for netfilter, `struct sk_reuseport_md *` for sk_reuseport, `struct bpf_sock_ops *` for sock_ops, and `struct sk_msg_md *` for sk_msg.

| `HookKind` | Name | Prototype | Called |
|---|---|---|---|
| `lookup` | `HOOK` | `int HOOK(struct xdp_md *ctx, const KEY *key, const VALUE *value)` | On a lookup hit for a `map` rule |
| `lookup` | `HOOK_miss` | `int HOOK_miss(struct xdp_md *ctx, const KEY *key)` | On a lookup miss for a `map` rule |
| `lookup` | `PREFIX_MAP` | `int PREFIX_MAP(struct xdp_md *ctx, u32 site, const KEY *key, const VALUE *value)` | On a lookup hit with `Auto` |
| `lookup` | `PREFIX_MAP_miss` | `int PREFIX_MAP_miss(struct xdp_md *ctx, u32 site, const KEY *key)` | On a lookup miss with `Auto` |
| `update` | `PREFIX_MAP_update` | `int PREFIX_MAP_update(struct xdp_md *ctx, u32 site, const KEY *key, const VALUE *value, u64 status)` | After an update |
| `delete` | `PREFIX_MAP_delete` | `int PREFIX_MAP_delete(struct xdp_md *ctx, u32 site, const KEY *key, u64 status)` | After a delete |
| `push`, `pop`, `peek` | `PREFIX_MAP_push` and so on | `int PREFIX_MAP_push(struct xdp_md *ctx, u32 site, const VALUE *value, u64 status)` | After a push, pop or peek |
| Each operation | `PREFIX_any`, `PREFIX_any_update` and so on | `int PREFIX_any(struct xdp_md *ctx, u64 info, const void *key, const void *value, const void *map)` | At sites whose map is known only at run time, and for maps of generic types |
| Each operation | `HookName` | Same as the generic hook | At every site with `Dispatch` |
| `entry` | `HOOK_entry` | `int HOOK_entry(struct xdp_md *ctx)` | At program entry |
| `tail_call` | `HOOK_tail_call` | `int HOOK_tail_call(struct xdp_md *ctx, u32 site, u32 index)` | After a failed `bpf_tail_call` |
| `call` | `PREFIX_<name>` | `(ctx, u32 site, u64 ret)` or `(ctx, u32 site, const void *ret)`, with `arg` before `ret` when the hook has an argument | After a call listed in `Calls` |

In `status`, the low 32 bits hold the helper's result; for update and push, the high 32 bits hold the flags.
A generic or dispatch hook's `info` has these bits:

| Bits | Contents |
|---|---|
| 0 to 31 | The site's `SitePC`. For the entry call of a dispatch hook it is `DispatchEntrySite` |
| 32 to 35 | 0 for lookup, entry and tail call; otherwise 1 to 5, from `InfoOpUpdate` to `InfoOpPeek` |
| 36 to 43 | The low 8 bits of the flags of update and push |
| 48 to 63 | The low 16 bits of the helper's result. Read as signed, they give the error value |

At a lookup, a dispatch hook gets the same arguments as the generic hook: the site, the key, the value and the map.
After a failed tail call, `key` points to the spilled index register, a `u64` whose low 32 bits the helper used, `value` is NULL, and `map` is the prog array.
At the entry call, `info` is `DispatchEntrySite` and every pointer is NULL.

`LookupHook` is the plan for a single hook. It holds `Kind`, `When`, `MapName`, `Sites`, and several flags.
`SiteArg` means the hook takes a `site` argument, `Generic` means it is a generic hook, and `Dispatch` means the request was a dispatch request.
`Untrusted`, `Static`, `Copied` and `ReadOnly` record the hook's form, described in the next sections.
For a call hook, `Call`, `ArgReg`, `ArgType`, `ArgSize`, `RetPtr`, `RetSize`, `RetSigned`, `RetType` and `ArgReason` describe the callee and the argument.

## Hook ABI and decl tags

The BTF of a generated hook carries decl tags that tell the capture how to read the arguments.
The conventions live in [internal/hookabi](../../../internal/hookabi/hookabi.go): `inject-run` writes them, and the capture reads them.

| Tag | Hooks that carry it | Meaning |
|---|---|---|
| `bpf-ninja:hook` | Every generated hook | Marks the function as a generated hook. Hooks made by the library API `Transform` do not carry it |
| `bpf-ninja:key_size=N`, `bpf-ninja:value_size=N` | Untrusted per-map hooks | The size of the key and value in bytes. Generic and dispatch hooks do not carry them |
| `bpf-ninja:arg_size=N` | Call hooks that take an untrusted `arg` | The size of the argument in bytes |
| `bpf-ninja:ret_size=N` | Call hooks of kernel functions that return an integer narrower than 8 bytes | Only the low N bytes of `ret` are the result |
| `bpf-ninja:ret_signed` | Call hooks for signed helper results and narrow signed kernel function results | Read `ret` as signed, using 8 bytes if there is no size tag |
| `bpf-ninja:ret_type=NAME` | Call hooks whose pointer result has a known type | The name of the kernel struct or union that `ret` points to |

A size tag appears only when every byte of the type is plain data in the sense of `hookabi.Plain`.
Integers, enums, arrays of them, structs and unions count as plain data; pointers and structs whose name starts with `bpf_` do not.
The key struct of an LPM trie, `bpf_fib_lookup` and `bpf_ct_opts` count as plain data too.
A side of a map with no BTF is passed as a `struct { u8 bytes[N]; }` of that size, and receives the size tag as well.

These tags are func decl tags that the verifier does not interpret.
The only tag the verifier interprets is `arg:untrusted` on an argument.
`internal/attach`, `internal/record` and `internal/recordbuild` read the tags.

## Typed, untrusted and static hooks

A hook takes one of three forms, depending on the map and the arguments.
The verifier checks a memory argument of a global function for both writes and reads, even when the pointer is `const`.
A value the program cannot write, or cannot read, therefore cannot reach a typed hook.

| Form | Function | Body | When |
|---|---|---|---|
| typed | Global, with typed `const KEY *` and `const VALUE *` | Reads the first field of the context with `ctxRead`, tests each pointer for NULL, reads one byte through it, and returns 0. `ctxRead` reads 8 bytes of `bpf_nf_ctx`, for which the verifier allows only 8-byte reads, and 4 bytes of the other contexts | The default |
| untrusted | Global, with `const void *` tagged `arg:untrusted` | Reads the context, reads one byte through each pointer, and returns 0. An untrusted pointer is not nullable, so comparing it with zero is a pointer comparison forbidden to loaders without `CAP_PERFMON`. Instead, the loads handle faults and read zero from a NULL pointer | Lookup hooks that meet the conditions below, generic hooks, dispatch hooks, call hooks with an untyped argument, and call hooks whose result is a pointer |
| static | Static, with the original prototype | Only `r0 = 0` and `exit` | Used instead of a hook that would be untrusted, with `StaticUntrusted` |

`checkLookupMap` decides which maps a typed lookup hook can take.
The map must be a hash, array, per-CPU hash, per-CPU array, LRU hash, LRU per-CPU hash, LPM trie, devmap, or devmap hash. Other kinds can return special objects, such as the inner map of a map-in-map.

`checkMapField` requires a key or value type with BTF to have a nonzero size equal to the map's key or value size. It refuses `struct xdp_md`, `struct __sk_buff`, `struct bpf_nf_ctx` and `struct bpf_dynptr`, which have a special pointer ABI as arguments of a global function.
An LPM trie hook receives the key of the query, not the matched prefix.

A lookup hook becomes untrusted when:

- The map has `BPF_F_RDONLY_PROG` or `BPF_F_WRONLY_PROG`. Devmaps and devmap hashes fall here, because the kernel sets `BPF_F_RDONLY_PROG` on them at creation.
- The value's BTF has a field that only helpers and kfuncs may touch, such as `bpf_spin_lock`, `bpf_timer` or a kptr. `specialField` walks nested structs, unions, arrays, and typedefs to find one. It matches `bpf_spin_lock`, `bpf_res_spin_lock`, `bpf_timer`, `bpf_wq`, `bpf_task_work`, `bpf_list_head`, `bpf_list_node`, `bpf_rb_root`, `bpf_rb_node`, `bpf_refcount`, and pointers tagged `kptr`, `kptr_untrusted`, `kptr_ref`, `percpu_kptr` or `uptr`.
- The key or value may point to a value of a read-only map. `readOnlyPointers` decides this.

Miss, update, delete, push, pop and peek hooks stay typed, because their key and value normally point to the program's own memory.
They become untrusted or static only when they may point to a value of a read-only map.
With `CopyReadOnly`, a hit lookup hook on a `BPF_F_RDONLY_PROG` map stays typed and receives a stack copy of the value. Miss-only hooks emit no copy, and any site with a read-only argument keeps the group untrusted or static.

`inject-run` calls `chooseHookForm` to decide the form of each hook that would be untrusted, per load.
When the rule sets `static_untrusted`, that form is used; otherwise a probe runs once and checks whether the kernel accepts `arg:untrusted` on a global function.
The details are in [How pkg/syscallhook intercepts a load](syscallhook-supervisor.md#handle-one-bpf_prog_load).

## Choose the stack floor and spill slots

The stack slots reserved for the hooks sit below the floor of each function.
Figure [-@fig:inject-frame-layout] compares two layouts for a lookup in the entry function whose hook takes the map.
The inline version uses four slots.
With `HOOK__siteN`, the caller needs only the context slot and the wrapper saves the values in registers.

![Stack slots for an inline lookup and the corresponding registers in a wrapper](../../figures/svg/inject-frame-layout.svg){#fig:inject-frame-layout width=140mm}

`StackAudit` carries the floors. Its fields are:

| Field | Contents |
|---|---|
| `LowestOffset` | The floor for the whole program, used by the library API. It lies in [-512, 0] |
| `Frames` | The floor for each function, by name. `inject-run` fills it from the trial load |
| `Source` | Where the floors come from. `inject-run` sets it to `verifier` |
| `FrameRounding` | The unit the kernel rounds frame sizes to. 16 is the JIT rule on Linux 6.9 and later; 0 and 32 mean the 32-byte rule |

For `inject-run`, `FrameFloors` decides the floor for each function.
It takes the deeper of the verifier's reported stack depth and the deepest offset an instruction accesses directly. This keeps the verifier's removal of fastcall spills from making a floor shallower than the original instructions.
On kernels older than Linux 6.8, a function with an inexact instruction scan gets no floor, because those kernels omit variable-offset accesses from the depth.

`lookupSlots` places the slots below f, the floor rounded down to a multiple of 8:

| Slot | Offset | Used by |
|---|---|---|
| context | f-8 | Every site. The entry context spill initializes it in the entry function; in a callee, it is initialized at the site or at the start of the function |
| key | f-16 | The key for lookup, update and delete, the value for push, pop and peek, the index of a tail call, and the argument of a call hook |
| result | f-24 | Saves `r0` across the hook call. For update and push, it holds the flags before the helper |
| map | f-32 | `r1` at generic and dispatch sites. The value pointer of a typed update and the prog array of a dispatch tail call |
| fifth | f-40 | The value pointer of a generic or dispatch update |
| value copy | Below f-32 | The value of a `CopyReadOnly` lookup. Its size is rounded up to a multiple of 8 |

Sites run one at a time, so all sites in a frame share the slots.
The frame that holds the slots also calls the hook, so the slots must fit within the site frame limit.
`siteFrameLimit` sets the limit: 480 bytes under the 32-byte rule and 512 bytes under the 16-byte rule.
`inject-run` picks the rule with `RunningKernelFrameRounding`, based on the `uname` release and `net.core.bpf_jit_enable`.
It picks 16 only on 6.9 and later with the JIT enabled, and 32 when it cannot read either.

### Move a lookup whose slots do not fit into a wrapper

`wrapSites` moves a lookup site whose slots exceed the limit into a wrapper function.
The wrapper is named `HOOK__siteN`, where N is the site's `SitePC`.
A site moves only when all of the following hold:

- The operation is a lookup, and `FrameRounding` is 16. Under the 32-byte rule, the wrapper would count as 32 bytes as well.
- The value does not need to be copied.
- The site is neither in a callback nor in a function that receives the context passed down.
- For a site in the entry frame, the context slot fits within the frame limit.

The transform replaces the site's helper call with `call HOOK__siteN`, preceded by one instruction that loads the context into `r4`.
`lookupWrapper` builds the wrapper as a static function.

It copies the context from `r4` to `r6` and the key to `r7`.
When the hook takes the map, it also copies `r1` to `r9`.
It then calls the original helper and saves the result in `r8`.
After calling the hook for the result, it moves `r8` back to `r0` and returns.
The wrapper uses no stack, so under the 16-byte rule it counts as 0 bytes and adds one frame to the call chain.

### Stay within the call chain and function count limits

`stackLimitsBroken` checks that the call chains of the transformed program stay within the limits of the kernel's `check_max_stack_depth`.
Three limits apply:

- A non-entry function that makes a tail call must have fewer than 256 bytes of caller frames on entry.
- A chain's frames total at most 512 bytes.
- A chain has at most 8 functions, including the entry.

The depths come from the instructions, using the rounding rule chosen for each function.
When a chain that the transform deepened exceeds a limit, the transform drops sites in this order:

1. All `Calls` sites.
2. With `Auto`, sites in functions that receive the context passed down, then callback sites.
3. With `Auto`, groups that use slots below the context, key and result slots, then all map groups. The entry hook and the tail-call hook stay.

If the limits are still broken, the transform is refused.
When the number of functions exceeds 256, the transform drops groups from the end of the `RetryRank` order.

## Hit-first and miss-first layouts

The branch that tests the lookup result has two layouts.
Figure [-@fig:inject-site-layout] shows both, for a site with a typed hook, under `Auto` with `Lookups` set to `any`.

![The instruction layout of a lookup site: hit first on the left, miss first on the right](../../figures/svg/inject-site-layout.svg){#fig:inject-site-layout width=140mm}

`lookupRegion` builds the postlude.
In the default layout, the hit arm follows `if r0 == 0` and the miss arm is at the branch target.
With `MissFirst`, the miss arm follows `if r0 != 0` and the hit arm is at the branch target.
A site that observes only hits, laid out miss first, gets `if r0 != 0 goto +1` followed by a `goto` that skips the hit arm.
A site that observes only misses always uses the miss-first layout, whatever `MissFirst` says.

The verifier explores the fall-through path first and pushes the branch target as a pending state.
In the default layout, where the program continues after the hit, each site adds one pending branch per loop iteration.
`inject-run` rewrites with `MissFirst` only when the rewritten load is refused with `jumps is too complex`.

## Update the callee table and tools/helpergen

A table decides which callees you can name in `Calls`.
This section describes that table and the tool that generates it.
The code is in [calltable.go](../../../pkg/inject/calltable.go), [helpers_gen.go](../../../pkg/inject/helpers_gen.go) and [callees.go](../../../pkg/inject/callees.go).

`callTable` holds the callee rows added alongside kernel tests.
It holds helpers that take only the result, such as `bpf_ktime_get_ns`, and helpers that also take an argument, such as `bpf_skb_load_bytes` and `bpf_fib_lookup`. It also holds kernel functions such as `bpf_xdp_ct_lookup` and the XDP receive metadata functions.
For a helper without a row, `helperCall` builds a row for a hook that takes only the result.
It builds no row for:

- An id outside the helper table, or id 0.
- Map helpers and `bpf_tail_call`. The rule keys `maps`, `ops` and `tail_calls` observe these.
- A helper for which `denyReason` returns a reason.
- A helper that returns nothing.
- A helper that returns a pointer and is not in `pointerResults`.

`kfuncRow` builds the kernel function rows.
A function for which `denyReason` returns a reason, a function that takes a callback, a function that returns nothing, and a function whose prototype cannot be read get no row.
`RetryRank` orders the hooks by trust level; the load retries and the function count limit drop hooks in that order.

`helperTable`, the table of helper ids, names and result kinds, is generated from a Linux source tree by [tools/helpergen](../../../tools/helpergen/main.go).
`helpergen` also generates the table of argument counts per helper in `tools/regionval/core/helperargs_gen.go`.
The generation rules are:

- Ids and names come from `___BPF_FUNC_MAPPER` in `include/uapi/linux/bpf.h`.
- Result kinds and argument counts come from every `struct bpf_func_proto` initializer, linked to an id through `case BPF_FUNC_x: return &proto;`.
- Ids that cannot be linked, and helpers that read more registers than their prototype declares, are filled in from `overrides.txt` and `argoverrides.txt`.

To compare the tables with a kernel tree, run:

```sh
make helpergen-check KSRC=<linux source tree>
```

## Share the context proof with the capture

A proof establishes that the context a hook receives is the program's context.
This section describes the proof and where it is used.
The proof is in [internal/ctxflow](../../../internal/ctxflow/).

`ctxflow.Prove` returns a `Proof` for each BTF function.
`Proven` records that the context is proven at the function's entry, and `States` records where the context is held at each instruction.
A global function is proven on its own, from the context argument in its BTF; a static function is proven only when every direct caller passes the context.

`Callback` records that a synchronous callback reaches the context through the entry frame.
`Pass` is the chain of functions through which the context can be passed down from the entry.
The proof fails on stack arguments, indirect jumps, invalid calls, and control transfers out of a function.

Three places use `ctxflow`:

| User | Function | Purpose |
|---|---|---|
| `pkg/inject` | `Prove`, `HeldAt` | Decides the site's `CtxSource` |
| `pkg/injectcheck` | `CallbackCall` | Derives the premises of a callback site again from the original instructions |
| `internal/program` | `CallsRefusal` | When the capture attaches to a user's static function, checks that every call passes the context in `r1` |

The capture does not repeat this proof for a generated hook with the `bpf-ninja:hook` tag. Its first argument comes from the context slot placed below the verifier's floor.
The details are in [Capture data path and ringbuf output](../capture-datapath.md#read-the-context-of-a-static-function-with-helpers).

## Keep the transform from losing tail call reachability

Adding hook calls can produce a shape in which the kernel loses track of a reachable tail call.
This section describes how the code handles that case.
The code is in [tailcall_guard.go](../../../pkg/inject/tailcall_guard.go).

`losesTailCallReachability` mimics the walk in the kernel's `check_max_stack_depth_subprog` and decides whether any reachable function loses the mark recording that it reaches a tail call.
The walk replaces the local mark when it enters a callee, and does not restore it when it returns.
`introducesTailCallReachabilityLoss` compares the lost marks per function and returns true only when the transform causes a loss that the original program did not have.

When the transform causes such a loss, `guardTailCallReachability` calls the probe passed to `TransformLookupRawGuarded`.
In `inject-run` the probe is `probeTailCallReachability` in `pkg/syscallhook`.
It runs a small program of the same shape with `BPF_PROG_TEST_RUN` and checks that a tail call from a subprogram does not fall through.
When the probe fails, the transform drops the call sites and, under `Auto`, also the callback sites and the sites in functions that receive the passed-down context.
It then keeps, one at a time, only the groups that cause no loss, and restores the tail-call hook only if it causes no loss either.
When nothing is left, the transform is refused.

## The library API that observes a u32 value

`pkg/inject` has another transform, `Transform`.
`Transform` is a library API that neither `inject-run` nor any other command calls.

`Transform` inserts a call to `int HOOK(u32 site, u32 value)` at one site in an XDP program taken from an ELF file.
The site is a load, `R2 = *(u32 *)(R0 + Offset)`, and the next instruction must redefine `r1`. The inserted call puts the site in `r1`, and that redefinition shows that the old value of `r1` is not used after the site.

The transform saves `r0` and `r2` to two slots below the floor, passes the site in `r1`, calls the hook, and restores both registers.
The caller must ensure that nothing reads `r1`, `r3`, `r4` or `r5` after the site.
The generated hook body is `w0 = w1`, `w0 ^= w2`, `exit`, and it carries no `bpf-ninja:hook` tag.
`pkg/injectcheck` checks this shape as [P6](injection-verification.md#named-insertion-shapes).
The API is described in [Observe a u32 value with the library API](../typed-injection.md).

## Refusals and limits

This section lists the main inputs the transform refuses.
Every refusal wraps `ErrRefused` and leaves the input unchanged.

- The transform refuses a program with no BTF function metadata at the start of the entry function, or with a function that has no line information.
- It refuses program types outside the 15 supported network and tunnel types in `lookupContext`.
- The BTF of the entry function must have exactly one argument, and that argument must point to the context of the program type.
- It refuses a program with a direct stack access below the floor.
- When a branch offset no longer fits in an int16, the transform drops call sites and tries again, then refuses if it still does not fit.
- It refuses an instruction that calls the program's entry, an unknown reference, or a reference to an already resolved function.
- It refuses a request with `TailCalls` for a program without `bpf_tail_call`, or a transform left with no hook to generate.
- `inject-run` excludes programs with an indirect jump, `BPF_JA|BPF_X`, before the trial load.
- `BuildLookupTargets` returns `ErrCheckerNotApplicable` for instructions with an indirect call, `callx`, because the checker cannot match the targets.

## Related pages

- [How pkg/syscallhook intercepts a load](syscallhook-supervisor.md) covers the supervisor that calls this transform.
- [How a rewrite is checked](injection-verification.md) explains how the transform's result is checked.
- [Overall structure and module map](../architecture/README.md) maps inject-run as a whole onto the code.
- [Add hooks at load time with inject-run](../inject-run.md) and [Diagnostics, checks and limits](../inject-operations.md) cover the user-facing workflow.
