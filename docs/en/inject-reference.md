# inject-run reference

This page covers the command line, rule keys, stack floor, and hook names of `inject-run`.
It also describes the hooks file, the lookups file, and the map listing of a loaded program.
For the steps, see [Add hooks at load time with inject-run](inject-run.md); for diagnostics and limits, see [Diagnose failures and check the validation and limits](inject-operations.md).

## Command line

Put the flags of `inject-run` before `--` and the target's command and arguments after it.
A flag before the name `inject-run` is refused, as in `bpf-ninja -v inject-run`.

```text
bpf-ninja inject-run [--config FILE] [--fail-closed] [--hooks-json FILE] [--lookups-json FILE [--lookups-kinds KINDS]] [--stop-every-syscall] [--validate-regions] [--func HOOK[@PROGRAM] --stat SPEC [--arg-filter EXPR] [--filter DSL]] -- TARGET [ARGS...]
bpf-ninja inject-run --lookups-json FILE [--lookups-kinds KINDS] --stat SPEC [--stop-every-syscall] -- TARGET [ARGS...]
```

| Flag | Meaning |
|---|---|
| `--config FILE` | The rule file (JSON). Without it, the environment variable `BPF_NINJA_INJECT_CONFIG` holds the JSON itself. |
| `--fail-closed` | Refuse a matched load with `EPERM` when its transformation, its check or the substituted kernel load fails, or when the checker cannot be applied. Without it, a load that fails the check loads the original program instead, and a transformed program that the checker cannot be applied to loads unchecked. |
| `--hooks-json FILE` | Write the programs that got hooks, and their hooks, to FILE. See [Hooks file](#hooks-file). |
| `--lookups-json FILE` | Write every supported network or tunnel program (15 `ebpf.ProgramType`s across 11 hook kinds) the target loads, with its calls and a ready rule. Rules are then optional. See [Lookups file](#lookups-file). |
| `--lookups-kinds KINDS` | With `--lookups-json`: the comma-separated kinds to list and to name in each rule, from `lookups`, `map_calls`, `helpers`, `kfuncs`, `tail_calls` and `entry`. The default is all of them. `lookups` alone writes a `hook` rule for the maps with lookups. |
| `--stop-every-syscall` | Stop the target at the entry and exit of every syscall, not only at program and BTF loads. See [Choose how the target stops on syscalls](inject-operations.md#choose-how-the-target-stops-on-syscalls). |
| `--func HOOK[@PROGRAM] --stat SPEC` | [Count hook calls from load time](cli/stat.md#count-from-load-time-with-inject-run). Repeat `--func` to select more hooks and `--stat` for separate tables. Use `*` on either side. List with `bpf-ninja stat` and read a table with `bpf-ninja stat HOOK@PROGRAM`. |
| `--lookups-json FILE --stat SPEC` | Without input rules or `--func`, add one `{"func":"*","count":"SPEC"}` entry per `--stat` to each generated rule. This run only lists calls. |
| `--arg-filter EXPR`, `--filter DSL` | With `--func` and `--stat`, match hook arguments and packets respectively. |
| `--validate-regions` | Check each rewrite that the checker accepted with the region validator before it loads. See [Check rewrites with the region validator](inject-operations.md#check-rewrites-with-the-region-validator). |

- `--config` takes precedence over `BPF_NINJA_INJECT_CONFIG`.
  Without either, `--lookups-json` is required.
- The target inherits stdin, stdout and stderr.
  `inject-run` writes diagnostics to stderr with the prefix `inject-run:` and final counter totals with the prefix `stat:`.
- The exit status is the target's, or 128 plus the signal number if a signal killed the target.
  A nonzero target status also prints `target exited with status N`.
- `inject-run` exits with status 1 and prints an `error: ...` line when its configuration is invalid, when `inject-run` itself fails, or when SIGINT or SIGTERM stops it. It does the same if writing the hooks or lookups file fails after the target succeeds.
- Every `bpf(2)` command other than `BPF_BTF_LOAD` and a matched `BPF_PROG_LOAD` passes through unchanged.
- `inject-run` needs ptrace, the target's BPF operations, and the right to open BTF objects by ID in the `inject-run` process itself.
  The tests run as root.

## Rule keys

The configuration is a JSON array of rules.
Before the target starts, `inject-run` refuses unknown keys, trailing data after the array, an empty array, two different rules for the same `program`, and files over 1 MiB.
At the same point it checks the rules against the table below, which catches most errors.
Some errors, such as a selector that matches no call, can prevent injection at load time.
A counter error at load time leaves the injection in place.
A rule whose `program` never loads produces no diagnostic at all.

| Key | Type | Default | Meaning | Constraints |
|---|---|---|---|---|
| `program` | string | Required | The program to rewrite: its kernel program name or its entry function name. | Kernel program names have at most 15 characters; a function name can be longer. One rule per program. Identical rules for one program, such as the ready rules of a program loaded twice, count as one. |
| `hook_prefix` | string | `hook_prefix` or `hook` is required | The prefix of the hook names. The lookup hook of a `map` rule and the one hook of a `dispatch` rule carry no suffix; the miss hook of a `map` rule ends in `_miss`. A rule written with `hook_prefix` states every kind: a missing or empty `maps`, `ops` or `calls` hooks nothing of that kind. A `map` rule names its one site itself and observes its lookup without `ops`, as with `hook`. | The same as for `hook`. When `hook` is given too, both must be equal. |
| `hook` | string | `hook_prefix` or `hook` is required | The hook name. With `auto`, `entry`, `tail_calls`, `calls` or `ops`, the prefix of the hook names. With `dispatch`, the name of the one hook. In a rule written with `hook`, `maps` and `ops` keep the defaults below. | A C identifier. It must leave room for the longest suffix within 127 bytes; see [Hook names and arguments](#hook-names-and-arguments). |
| `map` | string | None | Observe lookups on this map, given by its exact kernel map name. | Not with `auto`. A rule needs one of `map`, `auto`, `entry`, `tail_calls` and `calls`. |
| `func` | string | None | With `map`: only the lookups in this BTF function. | Needs `map`. |
| `line` | integer | None | With `map`: only the lookups on this source line. | Needs `map`. |
| `all_matches` | bool | false | With `map`: take every matching lookup instead of requiring exactly one. | Needs `map`. Not with `site_pcs`. |
| `site_pcs` | integer array | None | With `map`: take the lookups at these load-time instruction indexes. | Needs `map`. Not with `all_matches`. Each PC must be a lookup that matches the other filters and must appear only once. |
| `auto` | bool | false | Hook every supported call of the observed ops. The observed ops are lookups by default, or the ops that `ops` lists. Each map and op gets one hook. | Not with `map`, `func`, `line`, `all_matches` or `site_pcs`. |
| `maps` | string array | Every map; none with `hook_prefix` | With `auto`: only the calls on these maps, given by their exact kernel names. Calls on other maps run unchanged. | Needs `auto`. Names must be unique. In a rule written with `hook`, each name must match a call the rule observes. In a rule written with `hook_prefix`, a name without such a call gets no hook and is listed in `skipped_maps` with the reason. |
| `ops` | string array | `["lookup"]`; none with `hook_prefix` | The calls and results that call a hook; see the table in [Choose the maps and operations to observe](inject-run.md#choose-the-maps-and-operations-to-observe). | Needs `map` or `auto`. Ops other than `lookup` need `auto`. Each op appears once, so `lookup:hit` together with `lookup:miss` is refused; use `lookup:any` instead. |
| `entry` | bool | false | Add `HOOK_entry(ctx)` at program start. | |
| `tail_calls` | bool | false | Add `HOOK_tail_call(ctx, site, index)` after each failed tail call. | The program must call `bpf_tail_call`. |
| `calls` | string array | None | Add `HOOK_<name>` after every call of each named helper or kernel function; see [Observe helper and kernel-function calls](inject-call-and-capture.md#observe-helper-and-kernel-function-calls). | The kernel names of helpers and kernel functions, each once, except those that section refuses. Not with `dispatch`. |
| `dispatch` | bool | false | Send every site to one hook, named by `hook`. | Not with `copy_read_only`, `map_btf` or `calls`. |
| `copy_read_only` | bool | false | Copy the value of a `BPF_F_RDONLY_PROG` map to the stack and pass the copy to a typed hook. | Not with `dispatch`. The copy needs stack below the slots. |
| `static_untrusted` | bool | false (decided by the probe) | Make the hooks that would take `arg:untrusted` pointers static, without probing. | |
| `map_btf` | object | None | Key and value types for a map created without BTF. | See [Supply map types from a loader ELF](inject-map-types.md). |
| `sites` | object | None | `{"build": FINGERPRINT, "only": [...]}` or `{"build": FINGERPRINT, "except": [...]}`: keep or remove sites by label or `pc`, bound to the listing's `build`; see [Choose sites from the listing](inject-run.md#choose-sites-from-the-listing). | Needs `hook_prefix`. Exactly one of `only` and `except`. Not with `map`, `func`, `line`, `all_matches` or `site_pcs`. |
| `stat` | Array of objects | None | [Count generated hooks](cli/stat.md#count-from-load-time-with-inject-run). Each entry takes a whole hook name pattern in `func` (only `*` is special) and one `--stat` expression in `count`. | Optional `filter` (string) and `arg_filter` (string array) must agree, including array order, wherever `func` patterns overlap. Each match adds a table in array order. |

## Stack floor

`inject-run` places each hook's spill slots below the deepest stack byte accounted to the function that owns the site.
It obtains that per-function floor by loading the original program once with verifier statistics enabled, reading the loaded function order, and closing the trial file descriptor immediately.

Figure [-@fig:stack-floor] expands the last 80 B of the 512 B stack.
With three 8 B slots and 32 B rounding, the hook call takes 32 B, leaving 456 B for the original function.
The JIT on Linux 6.9 and later counts an empty hook frame as 0 B, leaving 488 B for the function.

![Three spill slots and the space needed for the hook call, with offsets from R10](../figures/svg/stack-floor-en.svg){#fig:stack-floor width=155mm}

The verifier's accounting includes stack aliases, helper buffers, variable offsets, and writes through a caller's frame pointer.
If a direct instruction reaches deeper than the verifier reported, as can happen after fast-call spill removal, the direct access wins.
The trial uses the original load attributes and adds one verification pass, which can take seconds for a large program.

### Functions without a stack floor before Linux 6.8

Linux before 6.8 does not include every variable-offset access in the depth it reports.
On those kernels, a function gets no floor when its instruction scan is not exact.
The scan is exact only while every stack access is a constant offset from `R10` or from a register copied from it.
It is not exact when such a copy is used at a variable offset, stored to memory, returned, or still held in any register at a jump.

Nor is it exact when the copy is passed to a BPF function, a kfunc or a helper.
The exceptions are the key of the map lookup, update and delete helpers, the value of the map update helper, and the buffer of `bpf_xdp_load_bytes`.
A function without a floor has the `skip_reason` `kernel before 6.8 does not count variable-offset stack accesses and the text scan is not exact`, and the stderr floor line shows it as `NAME skipped (REASON)`.
What happens to the program depends on where that function is:

- If the entry function has no floor, no rule can rewrite the program. The transformation fails with `entry function "NAME" has no usable stack floor`.
- `auto` skips each site in another function without a floor, with the reason `stack floor unavailable for this function`, and hooks the rest.
  A site whose context is passed through such a function is skipped with `ctx pass: stack floor unavailable for NAME`.
  If no site is left and the rule adds no `entry` or `tail_calls` hook, the transformation fails with `no supported lookup sites (N skipped)`.
- An explicit rule that selects one of those sites fails the transformation with `lookup at PC: stack floor unavailable for this function`, or with the `ctx pass` reason.
- Under any rule, `tail_calls` skips a tail call in a function without a floor.

A failed transformation prints `program "P": injection skipped: inject: refused: ...`.
[When the kernel refuses a rewrite](inject-run.md#when-the-kernel-refuses-a-rewrite) describes which rules load the original program and which refuse the load when the trial load or the analysis fails.

### Where stack floors are recorded

The `stack` block in `--lookups-json` and `--hooks-json` records the kernel release and every function's verifier and direct-text depths.
It also records the selected floor, its source, and the reserved slots for each function.
Each hook site also records its `frame` and `floor`.
The same floors appear on stderr in a compact line before the transformation.
There is no manual override.
Rules containing `stack_lowest_offset` are refused with an error that tells you to remove it.

### Frame rounding and slot boundaries

The transform rounds each floor down to 8 bytes and puts that frame's spill slots below it.
The frame that holds them also calls the hook.
Kernels with 32-byte frame rounding, such as 6.1-era kernels and the interpreter, count that call as 32 bytes of the 512-byte stack, so the slots stay within 480 bytes.
On Linux 6.9 or newer with `net.core.bpf_jit_enable` set to `1` or `2`, `inject-run` uses 16-byte JIT rounding and a zero-byte empty hook frame.
That lets the site frame use all 512 bytes.

If `uname` or the sysctl cannot be read, or the state is not recognized, it keeps the 32-byte rule.
There is no rule override.
Rules containing the retired `frame_rounding` field are refused with an error that tells you to remove it.
The deepest floor that still leaves room depends on the rule:

| Rule has | Slots | 32-byte / unknown | Linux 6.9+ JIT |
|---|---:|---:|---:|
| `map`, `auto` or `calls` | 3 | -456 | -488 |
| `tail_calls`, with or without `entry`, and no lookups | 2 | -464 | -496 |
| Only `entry` (`dispatch` allowed) | 1 | -472 | -504 |
| `dispatch` with `map`, `auto` or `tail_calls` | 4 | -448 | -480 |
| An `update` op | 4 | -448 | -480 |
| An `update` op and `dispatch` | 5 | -440 | -472 |

The transform checks the remaining limits, which depend on the program.
A generic hook takes a fourth slot, with the bound -448, or a fifth at an update, with -440.
`copy_read_only` puts the value copy below the fourth slot, so a copied value needs a bound of at least -448 plus its size rounded up to 8 bytes.
`auto` skips a site that does not fit, and an explicit `map` rule fails.
The refusal names the function and the slots or bytes that do not fit.

### Moving lookup sites that do not fit into a static wrapper

Under the 6.9+ JIT rule, a lookup site that does not fit is not refused when it needs no stack of its own.
The transform moves its helper into a small static function, `HOOK__siteN` for the site at slot N.
That function keeps ctx, the key, the result and the map in its own R6 to R9, calls the helper and the hook, and returns the helper's result.
It uses no stack, so it counts as zero bytes and adds one frame to the kernel's limit of 8 frames on one call chain.

The site loads ctx into R4 from the entry frame's spill slot, or from the register or slot that holds it in a subprogram.
An entry-frame site therefore still needs that one slot, so `-504` is the deepest entry floor.
The 32-byte rule charges the function 32 bytes, so this form is not used there.
Only `lookup` sites take this form; a copied read-only value still needs stack.
Each site that takes this form records the function in its `wrapper` field.

## Hook names and arguments

`MAP` in a hook name is the map name, with characters outside `[A-Za-z0-9_]` replaced by `_`.
If that name is empty, invalid, taken or too long, `inject-run` names the hook `HOOK_<index>` instead.
`site` is the call's load-time instruction index.
`status` holds the helper's result in the low 32 bits and the update or push flags above them; `--arg-filter` reads them as `status.ret` and `status.flags`.
`ctx` is `struct xdp_md *` in XDP, `struct __sk_buff *` in tc, cgroup_skb, LWT, flow_dissector, socket_filter, and sk_skb, `struct bpf_nf_ctx *` in netfilter, `struct sk_reuseport_md *` in sk_reuseport, `struct bpf_sock_ops *` in sock_ops, and `struct sk_msg_md *` in sk_msg.

| Rule | Hook | Arguments |
|---|---|---|
| `map` | `HOOK` | `(ctx, const KEY *key, const VALUE *value)` |
| `map` with `lookup:miss` or `lookup:any` | `HOOK_miss` | `(ctx, const KEY *key)` |
| `auto` lookup | `HOOK_MAP` | `(ctx, u32 site, const KEY *key, const VALUE *value)` |
| `auto` lookup miss | `HOOK_MAP_miss` | `(ctx, u32 site, const KEY *key)` |
| `update` | `HOOK_MAP_update` | `(ctx, u32 site, const KEY *key, const VALUE *value, u64 status)` |
| `delete` | `HOOK_MAP_delete` | `(ctx, u32 site, const KEY *key, u64 status)` |
| `push`, `pop`, `peek` | `HOOK_MAP_push`, `HOOK_MAP_pop`, `HOOK_MAP_peek` | `(ctx, u32 site, const VALUE *value, u64 status)` |
| A call on a map known only at run time (map-in-map or an indirect map pointer), or a lookup on an XSK map, sockmap or sockhash | `HOOK_any`, `HOOK_any_update`, `HOOK_any_delete`, `HOOK_any_push`, `HOOK_any_pop`, `HOOK_any_peek` | `(ctx, u64 info, const void *key, const void *value, const void *map)` |
| `entry` | `HOOK_entry` | `(ctx)` |
| `tail_calls` | `HOOK_tail_call` | `(ctx, u32 site, u32 index)` |
| `calls` | `HOOK_<name>`, such as `HOOK_bpf_fib_lookup` | `(ctx, u32 site, u64 ret)` or `(ctx, u32 site, const void *ret)`, with `arg` before `ret` for some callees; see [Observe helper and kernel-function calls](inject-call-and-capture.md#observe-helper-and-kernel-function-calls) |
| `dispatch` | `HOOK` | As `HOOK_any`, for every site |

- A typed hook with `untrusted: true` in the [hooks file](#hooks-file) takes `const void *key` and `const void *value` instead of typed pointers. When the bytes are plain data, their sizes are in BTF decl tags. Member filters such as `value->action` need `untrusted: false`. A sized pointer reads as `struct { u8 bytes[N]; }`, so `value->bytes[0]` selects its first byte, as on a static hook of a map without BTF.
- A devmap or devmap hash lookup gets the same typed hook as a lookup on a `BPF_F_RDONLY_PROG` map, because the kernel makes those maps read-only to programs. The hook is untrusted, static with `static_untrusted`, or gets a copy with `copy_read_only`. The value is the target ifindex, followed by the attached program's ID when the value is 8 bytes.
- An update or delete on a sockmap or sockhash goes to `HOOK_any_update` or `HOOK_any_delete`, because its value is a socket.
- A `HOOK_any` hook gets a NULL `value` on a lookup miss or a delete, and a NULL `key` on a push, pop or peek.

The longest suffix a rule appends limits the length of `hook`:

| The rule has | Longest suffix | `hook` length |
|---|---|---|
| `dispatch` (with any other keys), or `map` without misses | None | Up to 127 bytes |
| `auto` | `_0` | Up to 125 |
| `map` with `lookup:miss` or `lookup:any` | `_miss` | Up to 122 |
| `entry`, or `pop` with `auto` | `_entry`, `_0_pop` | Up to 121 |
| `push`, `peek`, `lookup:miss` or `lookup:any` with `auto` | `_0_push`, `_0_peek`, `_0_miss` | Up to 120 |
| `update` or `delete` | `_0_update`, `_0_delete` | Up to 118 |
| `tail_calls` | `_tail_call` | Up to 117 |

`calls` names do not count toward this limit; a callee whose hook name would be longer than 127 bytes is skipped.
[How pkg/inject rewrites a program](internals/inject-pipeline-and-abi.md#hook-kinds-and-arguments) describes the full hook ABI, including the bits of `info`.

## Hooks file

`--hooks-json FILE` lists the programs that got hooks, and their hooks, so a tracer knows what to attach to.
`inject-run` creates the file with an empty `programs` list before the target starts, and stops before launch if the path cannot be written.
After each load with hooks, `inject-run` rewrites the whole file through a temporary file and a rename.
This happens before the target receives the new program fd, so every program the target can attach or run is already listed.

`inject-run` also compares each generated hook with that load's `func_info`.
If the verifier removed a hook as unreachable, the file marks the hook so that a later attach refusal does not look like an attach failure.
If a rewrite fails, `inject-run` reports it on stderr and keeps running the target.

```json
{
  "version": 3,
  "programs": [
    {
      "program": "entry",
      "func": "entry",
      "type": "XDP",
      "prog_id": 8,
      "build": "sha256:88cc580b465df233df46acce75e98334a89bd256c1deccee048ffd5cb8827d85",
      "tag": "6865ec94df438983",
      "ctx_type": "xdp_md",
      "hook_form": {"form": "global", "reason": "probe_arg_untrusted_supported"},
      "hooks": [
        {"name": "ninja_seen_peek", "kind": "typed", "when": "error", "map": "seen", "sites": [{"kind": "peek", "pc": 11, "map": "seen", "func": "entry", "file": "prog.c", "line": 33, "label": "seen/peek@entry:33", "ctx_source": "entry", "frame": "entry", "floor": -24}], "untrusted": false, "copied": false, "static": false, "read_only": false, "site_param": true}
      ],
      "skipped": [],
      "stack": {"source": "verifier", "kernel": "7.0.13", "frame_rounding": 16, "functions": [{"name": "entry", "verified_depth": 24, "text_depth": 24, "text_exact": false, "floor": -24, "source": "verifier", "slots": {"ctx": -32, "key": -40, "result": -48, "map": -56, "value": -64}, "deepest_text_access": {"pc": 6, "file": "prog.c", "line": 30, "offset": -20}}]}
    }
  ]
}
```

### Main fields

| Field | Meaning |
|---|---|
| `version` | 3. It changes only when a field changes meaning or is removed; new fields can appear. Capture `--site` reads only version 3. A version 2 file has no `site_param` and must be written again. |
| `programs` | One entry per load with hooks, in load order. A program loaded twice appears twice. Loads that fell back to the original program or were refused are not listed. |
| `refused` | Loads a rule matched that ended without hooks, each with `program`, `func`, `reason`, `cause`, and `outcome`. Each such `BPF_PROG_LOAD` appears once, so repeated refused loads appear twice; absent when there is none. See below the table for `cause` and `outcome` values. |
| `program`, `func` | The kernel program name and the entry function. |
| `type` | Any of the 15 supported `ebpf.ProgramType`s (`XDP`, `SchedCLS`, `SchedACT`, `CGroupSKB`, `Netfilter`, `LWTIn`, `LWTOut`, `LWTXmit`, `LWTSeg6Local`, `FlowDissector`, `SkReuseport`, `SocketFilter`, `SockOps`, `SkSKB`, `SkMsg`). |
| `prog_id` | The loaded program's kernel ID, for `-p` or `BPF_PROG_GET_FD_BY_ID`. 0 if `inject-run` could not query it; the diagnostic says why. |
| `tag` | The loaded program's kernel tag in hex, as `bpftool prog` shows it. Capture `--site` compares it with the program it attaches to. Absent when `prog_id` is 0. |
| `build` | The listing fingerprint of the original program, as the [lookups file](#lookups-file) gives it for the same load. Absent if the listing failed. |
| `ctx_type` | The struct the hooks' `ctx` points to: `xdp_md`, `__sk_buff`, `bpf_nf_ctx`, `sk_reuseport_md`, `bpf_sock_ops`, or `sk_msg_md`. |
| `hook_form.form` | `global` or `static`: the choice for hooks that would take untrusted pointers, given even if the program has none. |
| `hook_form.reason` | `probe_arg_untrusted_supported`, `probe_arg_untrusted_unsupported`, `probe_inconclusive` or `config_static_untrusted_true`. |
| `hooks[].name` | The function to attach to. |
| `hooks[].kind` | `typed` (one map's hook; its key and value carry the map's types unless `untrusted` is set), `generic` (a `HOOK_any` hook), `entry`, `tail_call`, `call` or `dispatch`. |
| `hooks[].when` | The results that call it: `hit`, `miss` or `any` for lookups; `error` or `any` for other map calls; `any` for a call hook. A dispatch hook's `when` is its lookups'; its other map-call sites carry their own. |
| `hooks[].map` | The map of a `typed` hook. Generic and dispatch hooks give the map on each site. |
| `hooks[].call` | The callee of a `call` hook, such as `bpf_fib_lookup`. |
| `hooks[].arg_reg`, `arg_type`, `arg_size` | The `arg` parameter of a `call` hook: the callee's argument register (1 to 5), the struct name of what `arg` points to, and its size in bytes. `arg_type` is absent when `arg` is plain bytes; all three are absent when the hook has no `arg`. With `untrusted: true`, `arg_type` names the callee's struct, such as `bpf_ct_opts`, while the hook's `arg` is `const void *`, which a capture reads as bytes. |
| `hooks[].ret` | `scalar` (`u64 ret`) or `pointer` (`const void *ret`) on a `call` hook. |
| `hooks[].ret_type` | On a `pointer` call hook, the kernel struct or union `ret` points to, such as `nf_conn`; a capture reads `ret->member` through it. Absent when `ret` is untyped and compared with NULL only. |
| `hooks[].arg_reason` | Why a `call` hook for a callee in the call table has no `arg` in this program. Either its sites use more than one argument size, or the size is not a constant set in the call's basic block. Absent otherwise. |
| `hooks[].ret_size` | On the `scalar` call hook of a kernel function whose integer result is narrower than 8 bytes: the result's width in bytes. Only the low `ret_size` bytes of `ret` are the result. |
| `hooks[].ret_signed` | `true` for a signed helper result or a signed kernel function result narrower than 8 bytes. Absent otherwise. |
| `stack` | The trial load's verifier accounting, and the exact per-function floors this injection used. |
| `hooks[].sites` | Calls that invoke the hook, in instruction order, with `kind`, `pc`, `map`, `call`, `func`, `file`, `line`, `ctx_source`, `frame`, `floor`, `label`, and `wrapper`. A dispatch hook lists the entry call first as `pc` 4294967295. See below the table for field details. |
| `hooks[].untrusted` | The hook takes `arg:untrusted` pointers: its key and value are `const void *`. |
| `hooks[].copied` | The value is a stack copy. |
| `hooks[].static` | The hook is static; read every argument as a `u64`. |
| `hooks[].read_only` | A typed lookup hook on a `BPF_F_RDONLY_PROG` map. |
| `hooks[].site_param` | `true` when the hook has a `u32 site` parameter, which capture `--site` filters on: a `call` or `tail_call` hook, and a `typed` hook of an `auto` rule. Absent for `entry`, `generic` and `dispatch` hooks, which pass the site in `info`, and for the `typed` hook of a `map` rule without `auto`. |
| `hooks[].dead_in_this_load` | `true` when this generated hook is absent from the loaded program's `func_info`. Do not try to attach to it in this load. |
| `hooks[].dead_cause` | Why a dead hook was marked. Currently it says that the verifier removed the generated hook as unreachable in this load. |
| `hooks[].sites[].dead_in_this_load`, `dead_cause` | A site is dead only when every generated hook that reports that site is absent. For example, an absent miss hook does not make a site dead while its hit hook remains. |
| `skipped` | Sites that did not get hooks, with their site fields and a `reason`. This covers unhooked `auto` map calls, failed `calls` sites (`call:`), sites excluded by `sites` (`not selected by the rule's sites`), and sites dropped by [retry](inject-operations.md#retry-a-refused-rewrite-with-fewer-sites) (`load:`). The requested sites of a retried load are those in `hooks` plus those dropped. |
| `skipped_maps` | The `maps` names of a `hook_prefix` rule that match no call the rule observes, each with `map` and `reason`. Absent when there is none. |
| `skipped_calls` | The `calls` names of a rule that are neither a helper nor a kernel function of the load, each with `name` and `reason`. A known name that the program does not call is not listed. Absent when there is none. |
| `kernel_added_calls` | Rule `calls` names that the kernel may also call from instructions added after the rewrite, each with `name` and `reason`. Kernel-added calls have no `pc` or hook; absent when there is none. See below the table for the `bpf_skb_pull_data` case. |
| `outside_premise` | `calls NAME, ...` listing original-program calls ruled out by [the equivalence claim's premise](inject-operations.md#equivalence-claim-and-its-premise), including named helpers, kernel functions, and callback-taking kernel functions. The claim does not hold for this load, though other hooks work as usual. An unnamed kernel function appears as `a kernel function that could not be named` because it may be one of them. Absent when none is called. |
| `not_reviewed` | `calls NAME, ...` listing unreviewed kernel functions called by the original program, in call order. The equivalence claim covers only loads without this field, though hooks are placed as usual. Absent when all called kernel functions are reviewed or none are called; see below the table for formats. |
| `dead_check_error` | Present when one or more hook comparisons failed. The affected hooks, and any site they may report, stay unmarked; hooks and sites confirmed absent independently can still be marked. Do not draw conclusions from an unmarked result. |

Treat a marked site as having no live observation point in this load, not as an attach failure.
The marks describe this program load only; a configuration change can make the same generated hook live on the next load.

### Cause and outcome in refused

- `sites` means the rule's [`sites`](inject-run.md#choose-sites-from-the-listing) refused the load, and `selector` means more than one rule matched the load.
- `stack` means the [stack audit](#stack-floor) was unavailable, `analysis` means the stack analysis cannot handle the program, and `verifier` means the verifier refused the trial load of the original program.
- `checker` means the [load-stream check](inject-operations.md#scope-of-the-load-stream-check) refused the rewrite, and `retry` means the kernel refused the rewrite and the [retry](inject-operations.md#retry-a-refused-rewrite-with-fewer-sites) loaded none.
- `loader_log` means the rewrite passes with `inject-run`'s own log but not with the loader's log buffer, and `transform` means the load could not be rewritten.
- `outcome` is `original_loaded`, `original_refused` (the kernel refused the original program too), or `load_refused` (`inject-run` refused it under `--fail-closed` or for a `map` rule without a stack audit).

### Site and auxiliary field details

Details of `hooks[].sites`, `kernel_added_calls`, and `not_reviewed` in the hooks file:

| Field | Details |
|---|---|
| `hooks[].sites` basics | `kind` is `lookup`, `update`, `delete`, `push`, `pop`, `peek`, `tail_call`, `call`, or `entry`. `pc` is the `site` argument or the low 32 bits of `info`, and `call` is the callee of a `call` site. `label` is the site's [lookups file](#lookups-file) label, and `wrapper` is the function from [Stack floor](#stack-floor). |
| `hooks[].sites` frame and location | `ctx_source` is `entry`, `r6` through `r9`, or an aligned frame slot such as `fp-80`. `frame` owns the stack slots, and `floor` is the value used for them; `map` and other location fields appear where known. |
| `kernel_added_calls` | The only case is `bpf_skb_pull_data` in a tc, `lwt_xmit`, or `sk_skb` program that may write packet data directly. The verifier prepends `bpf_skb_pull_data(skb, 0)`, which runs on cloned skbs such as a TCP segment kept for retransmission. The program's own calls keep their hooks, but the call hook misses the kernel-added call. |
| `not_reviewed` | An unnamed call appears as `a kernel function that could not be named`, and a receive-metadata function as `bpf_xdp_metadata_rx_hash (the device's driver supplies the implementation)`. A reviewed function defined elsewhere appears as `NAME (in MODULE)`, or `NAME (in a module not named)` when the module name could not be read. |
| Overlap of `outside_premise` and `not_reviewed` | A kernel function such as `bpf_rcu_read_lock` or an unnamed call can appear in both `outside_premise` and `not_reviewed`. Neither field can be read before a load, so the [lookups file](#lookups-file) omits both. |

## Lookups file

`--lookups-json FILE` lists every supported network or tunnel program (15 `ebpf.ProgramType`s across 11 hook kinds) the target loads with BTF, whether or not a rule selects it.
Use it to write the rules for a run that injects; see [List the calls and load the ready rule](inject-run.md#list-the-calls-and-load-the-ready-rule).
The listing runs before any transformation and does not change the load.

`inject-run` leaves out programs without BTF or `func_info`, and programs whose calls it cannot list, and reports them in the diagnostic.
It writes the file like the hooks file: the file exists before the target starts and is rewritten after each listed load.

This program looks up `sessions`, reads the clock twice, reads the NUMA node and takes a spin lock. It has no line info, so the labels give instruction slots.

```json
{
  "version": 4,
  "programs": [
    {
      "program": "xdp_ingress",
      "func": "xdp_ingress",
      "type": "XDP",
      "ctx_type": "xdp_md",
      "build": "sha256:4b0be69f3c9ac833a3909e5143b404cc6323dec2d7a024a829fc36c6645e5580",
      "maps": [{"name": "sessions", "type": "Hash", "sites": [6], "ops": ["lookup"]}],
      "lookups": [{"kind": "lookup", "pc": 6, "map": "sessions", "func": "xdp_ingress", "label": "sessions@xdp_ingress+6", "ctx_source": "entry"}],
      "calls": [{"kind": "lookup", "pc": 6, "map": "sessions", "func": "xdp_ingress", "label": "sessions@xdp_ingress+6", "ctx_source": "entry"}],
      "callees": [
        {"name": "bpf_ktime_get_ns", "kind": "helper", "ret": "scalar", "typed": false, "sites": [8, 12]},
        {"name": "bpf_get_numa_node_id", "kind": "helper", "ret": "scalar", "typed": false, "sites": [10]},
        {"name": "bpf_spin_lock", "kind": "helper", "ret": "void", "typed": false, "sites": [14],
         "reason": "takes or releases a lock or a critical section"}
      ],
      "call_sites": [
        {"kind": "call", "pc": 8, "call": "bpf_ktime_get_ns", "func": "xdp_ingress", "label": "bpf_ktime_get_ns@xdp_ingress+8", "ctx_source": "entry"},
        {"kind": "call", "pc": 10, "call": "bpf_get_numa_node_id", "func": "xdp_ingress", "label": "bpf_get_numa_node_id@xdp_ingress+10", "ctx_source": "entry"},
        {"kind": "call", "pc": 12, "call": "bpf_ktime_get_ns", "func": "xdp_ingress", "label": "bpf_ktime_get_ns@xdp_ingress+12", "ctx_source": "entry"},
        {"kind": "call", "pc": 14, "call": "bpf_spin_lock", "func": "xdp_ingress", "label": "bpf_spin_lock@xdp_ingress+14",
         "reason": "takes or releases a lock or a critical section"}
      ],
      "rule": {"program": "xdp_ingress", "auto": true, "maps": ["sessions"], "entry": true,
        "calls": ["bpf_ktime_get_ns", "bpf_get_numa_node_id"], "ops": ["lookup:any"], "hook_prefix": "ninja"}
    }
  ]
}
```

Under `inject-run`, each program also has a `stack` block, as in the hooks file, and each site its `frame` and `floor`.

### Main fields

| Field | Meaning |
|---|---|
| `version` | 4. It changes only when a field changes meaning or is removed; new fields can appear. `--list-maps --lookups-json` reads versions 1 to 4. |
| `build` | The listing fingerprint as a SHA-256 hash. It covers the loader's instructions (map fds zeroed, map-value offsets kept), each map reference's name and type, every labeled site, and BTF functions with instruction ranges. A rebuild, another kernel, a loader with per-load relocation differences, or another bpf-ninja version changes it. |
| `maps` | Every map the program references. Maps with lookups come first, in the order of their first lookup, with each lookup's `pc` in `sites`. The others follow by name. `ops` lists the ops called on each map. |
| `lookups` | The lookup calls, with the fields of a hooks-file site. |
| `calls` | Every lookup, per-CPU lookup, update, delete, push, pop and peek call, with the op as `kind`. |
| `callees` | Every helper and kernel function the program calls, other than map helpers and `bpf_tail_call`. Each entry has `kind`, `module`, `ret`, `ret_type`, `sites`, `typed`, and `reason`; callees without `reason` may be named in `calls`. See below the table for field details. |
| `call_sites` | The calls of `callees`, with `kind` `call` and the callee in `call`. A site of a callee that may be named in `calls` has the `reason` a rule naming it would see. |
| `tail_calls` | The `bpf_tail_call` sites. |
| `label` on every site | Site name: `NAME@FUNC:LINE`, or `NAME@FUNC+SLOT` without line info, where SLOT counts instructions from the function start. NAME is the map for lookups (`(any)` if known only at run time), `MAP/OP` such as `flows/update` for other map calls, the callee, or `tail_call`. Duplicate labels get `#1`, `#2`, and so on in `pc` order, so the bare label names them all. |
| `reason` on a lookup or call | `auto` would skip the site; with `"generic": true` as well, `auto` sends it to the generic hook instead. A site without a reason passed discovery and has a usable frame floor; whether its slots fit is decided only when `auto` selects (see [Map listing of a running program](#map-listing-of-a-running-program)). |
| `ctx_source` on a lookup or call | The proven source used to initialize the site's frame: `entry`, `r6` through `r9`, or an aligned slot such as `fp-80`. Omitted when no source was proven. |
| `frame`, `floor` on a lookup or call | The function frame that owns the site, and the floor used to place its spill slots. |
| `stack` | The trial load's verifier accounting. A function with `skip_reason` gets no hooks, and if it is the entry function, the whole program gets none (see [Stack floor](#stack-floor)). See below the table for `dead` and audit failure behavior. |
| `rule` | A ready rule written with `hook_prefix`, whose `program` is the entry function name. With `--lookups-kinds lookups` alone, it is a `hook` rule instead. See below the table for its contents and unmatched selectors. |

### Detailed field behavior

Details of `callees`, `stack`, and `rule` in the lookups file:

| Field | Details |
|---|---|
| `callees` basics | `kind` is `helper` or `kfunc`, and `module` is the fd-array offset of a module's kernel function. `ret` is `scalar`, `pointer`, or `void`, `ret_type` is the target struct or union when known, and `sites` holds each call's `pc`. |
| `callees[].typed` | True when the callee has an `arg` row with an integer result and all sites agree on one constant size. Computed over all sites before `sites` or stack limits; other callees get a result-only hook or a `const void *arg` with a pointer result. |
| `callees[].reason` | Present on unhooked callees, such as a callback, a lock, or a call that does not return or returns nothing. Other reasons are a verifier-rewritten call, an untested pointer kind, or a kernel function missing from kernel BTF. |
| `stack` `dead` and missing functions | `dead` marks a function omitted by the verifier. When `source` is `verifier`, lookups or calls in a `skip_reason`, `dead`, or absent function get `stack floor unavailable for this function` with no `generic`. `auto` skips them even where the generic hook could take them. |
| `stack` audit failure | On an offloaded program, indirect jump, failed trial load, or analysis error, `source` is `unavailable`, `error` names the cause, and every lookup and call gets `stack audit unavailable` with no `generic`. The load ends per [When the kernel refuses a rewrite](inject-run.md#when-the-kernel-refuses-a-rewrite), and `refused` records `cause` as `stack`, `analysis`, or `verifier`. |
| `rule` contents | Lists every named map with a listed op, each op as `op:any`, callees without `reason` in `calls`, `entry`, and `tail_calls` if the program calls `bpf_tail_call`. It never sets `dispatch` and is omitted when it would name nothing. |
| `rule` unmatched selectors and edits | For unmatched selectors, see [Limits](inject-operations.md#limits); a rule matching nothing prints nothing. Delete names to observe less; a missing or empty list hooks nothing of its kind. |

### Filtering output kinds

`--lookups-kinds` picks the kinds that `callees`, `call_sites`, `tail_calls` and `rule` cover: `lookups` (lookup ops), `map_calls` (the other map ops), `helpers`, `kfuncs`, `tail_calls` and `entry`.
`maps`, `lookups` and `calls` are always written.
With `--lookups-kinds lookups` alone, `rule` is the `hook` rule that hooks the lookups on every named map, and `callees`, `call_sites` and `tail_calls` are left out.

A program loaded twice is listed twice.

## Map listing of a running program

`bpf-ninja -p ID --list-progs --list-maps` shows the functions of a loaded program, the functions each one calls, and every map it uses, with the op and the source line.
With `--lookups-json`, it also reads the file `inject-run` wrote for the same load and marks, for each call, whether `auto` skips it before checking stack capacity.

```sh
# Terminal 1: run the loader while writing the call listing
sudo bpf-ninja inject-run --lookups-json lookups.json -- ./loader

# Terminal 2: list the loaded program's maps using the program ID printed by loader
PROG_ID=<program ID printed by loader>
sudo bpf-ninja -p "$PROG_ID" --list-progs --list-maps --lookups-json lookups.json
```

```text
prog 2  entry
├─ func entry  (calls: classify, global_sub)
│  ├─ map stats   Array         lookup     prog.c:29  ✓ injectable  (inlined, pc 7)
│  ├─ map flows   Hash          delete     prog.c:33  ✓ injectable  (pc 18)
│  └─ map jmp     ProgramArray  tail_call  prog.c:35  → prog 3
├─ func classify
│  ├─ map flows   Hash          lookup     prog.c:11  ✗ function has no context parameter  (pc 33)
│  └─ map flows   Hash          update     prog.c:14  ✗ context is not held in a callee-saved register or an 8-byte slot at the site  (pc 45)
├─ func global_sub
│  └─ map routes  LPMTrie       lookup     prog.c:21  ✗ a caller does not pass the context (entry@42)  (pc 56)
└─ prog 3  next_stage  (tail call: jmp[0])
   └─ func next_stage
      └─ map flows  Hash  update  prog.c:45  ✓ injectable  (pc 11)
```

The lines and markers mean:

| Output | Meaning |
|---|---|
| `map` line | Gives the map's name and type, the op, and the source line of the call, or of the map load when the op is unknown. |
| `✓ injectable` | Marks a call that `auto` does not skip at discovery or for a missing floor, adding `(generic hook)` when it goes to the generic hook. Without `--lookups-json`, there is no status column and no `pc`. |
| `✗` and `?` | `✗` gives the reason `auto` skips a call, such as `✗ stack floor unavailable for this function` or `✗ stack audit unavailable` when the trial load failed. `? not in the lookups file` means no load-time call matched. |
| `(inlined, pc N)` | `inlined` marks an array lookup the verifier inlined, and `pc` is the load-time index used by the lookups and hooks files. |
| `→ prog N` | Shows the program reached by a tail call or redirect, with or without `--lookups-json`. A reached program's line names the maps and keys that reach it, such as `(tail call: jmp[0-1], alt[7])`. |

The status reports discovery and the frame floors of the trial load only. It does not check stack capacity, such as whether a site's spill slots or the entry's context slot fit below the floor, so `✓ injectable` is not a promise. The final selection is `auto`'s, which can still skip a site for stack capacity in the hooks file's `skipped`, or refuse the whole program and log `injection skipped` on stderr.

The listing reads the translated instructions the kernel keeps, so it needs root.
In those instructions the verifier has replaced the map helpers with calls to the map's own functions, and the kernel symbols of those functions give the op.
Without access to kernel addresses (`kptr_restrict`), the op shows as `ref`.

Each use is matched, in order, to the load-time call with the same op, map, function, file and line.
The program is found by its entry function; for a program loaded more than once, the last load is used.
With `--json`, each program gets a `maps` list of functions with their `calls`, `callbacks` and `uses`.
A use's `pc` there indexes the translated instructions, and its `site` and `reason` come from the lookups file.

```sh
sudo bpf-ninja -p "$PROG_ID" --list-progs --list-maps --json
```
