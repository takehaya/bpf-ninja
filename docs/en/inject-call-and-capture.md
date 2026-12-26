# Observe program entry and helper and kernel-function calls

The `entry`, `tail_calls` and `calls` keys in an `inject-run` rule place hooks at sites other than map calls.
bpf-ninja's capture attaches to these hooks too and selects packets by the hook's arguments; [Capture packets at a generated hook](inject-hook-capture.md) describes how it works.
This page covers these tasks:

| Goal | Section |
|---|---|
| Observe program entry, including runs entered through a tail call | [Observe program entry and failed tail calls](#observe-program-entry-and-failed-tail-calls) |
| See the results of helpers and kernel functions, such as a route lookup's result or a clock value | [Observe helper and kernel-function calls](#observe-helper-and-kernel-function-calls) |
| Read the values of XDP receive metadata | [Read XDP receive metadata](#read-xdp-receive-metadata) |
| Read behind a returned pointer, such as a conntrack entry | [Read fields behind a pointer result](#read-fields-behind-a-pointer-result) |
| Save the packets that reach a hook, and select them by the hook's arguments | [Capture packets at a generated hook](inject-hook-capture.md) |

For rule-file basics and loading with hooks, see [Add hooks at load time with inject-run](inject-run.md).
`$PROG_ID` in the examples is the `prog_id` from the file that `inject-run --hooks-json` wrote.

## Observe program entry and failed tail calls

An fentry on a program does not fire when `bpf_tail_call` enters the program.
An entry hook does see those runs.

```json
[{"program": "next_stage", "entry": true, "hook": "obs"}]
```

- `"entry": true` adds `HOOK_entry(ctx)`. The hook runs at the start of every run, including a run entered through a tail call.
- `"tail_calls": true` adds `HOOK_tail_call(ctx, u32 site, u32 index)`. This hook runs after a `bpf_tail_call` fails anywhere in the program.
- A successful tail call does not return, so it calls no hook.
- A program with `tail_calls` must call `bpf_tail_call`.
- Both keys work with a lookup rule or on their own.
- A program that calls `bpf_tail_call` loads with hooks only when the BPF JIT is enabled.

## Observe helper and kernel-function calls

```json
[{"program": "xdp_ingress", "calls": ["bpf_fib_lookup", "bpf_ktime_get_ns", "bpf_xdp_ct_lookup"],
  "hook": "obs"}]
```

`calls` names the helpers and kernel functions whose calls you want to observe.
Kernel functions are also called kfuncs.
Each named callee that the program calls gets one hook, `HOOK_<name>`, which runs right after every call to it.
The hook receives the call's result as `ret`.
For a callee with a memory argument, the hook also receives that argument as `arg`, in the state the call left it.

| Callee | Hook arguments | `arg` | `ret` |
|---|---|---|---|
| `bpf_ktime_get_ns`, `bpf_jiffies64`, `bpf_get_prandom_u32`, `bpf_get_smp_processor_id`, `bpf_get_hash_recalc`, `bpf_get_socket_cookie` in tc, `bpf_xdp_get_buff_len` in XDP | `(ctx, u32 site, u64 ret)` | None | The value |
| `bpf_skb_load_bytes` in tc, `bpf_xdp_load_bytes` in XDP | `(ctx, u32 site, const struct { u8 bytes[N]; } *arg, u64 ret)` | The destination buffer after the call. R3 points to it, and its size is the constant N in R4 | The result code |
| `bpf_sk_lookup_tcp`, `bpf_sk_lookup_udp`, `bpf_skc_lookup_tcp` | `(ctx, u32 site, const void *arg, const void *ret)` | The tuple R2 points to, which the lookup only reads | The socket pointer, typed `struct sock`, or `struct sock_common` for `bpf_skc_lookup_tcp` |
| `bpf_probe_read_kernel` | `(ctx, u32 site, const struct { u8 bytes[N]; } *arg, u64 ret)` | The destination buffer after the call. R1 points to it, and its size is the constant N in R2 | The result code |
| `bpf_fib_lookup` | `(ctx, u32 site, const struct bpf_fib_lookup *arg, u64 ret)` | The lookup parameters R2 points to, after the lookup has filled them in | The lookup's result code |
| `bpf_xdp_ct_lookup`, `bpf_skb_ct_lookup` | `(ctx, u32 site, const void *arg, const void *ret)` | The options R4 points to, with the error the lookup set, passed as `arg_size` untyped bytes | The connection pointer, typed `struct nf_conn` |
| Any other helper with an integer result, such as `bpf_get_numa_node_id` or `bpf_redirect` | `(ctx, u32 site, u64 ret)` | None | The value |
| `bpf_sk_fullsock`, `bpf_tcp_sock`, `bpf_ringbuf_reserve`, `bpf_this_cpu_ptr`, `bpf_kptr_xchg`, `bpf_get_listener_sock`, the `bpf_skc_to_*` casts, `bpf_sk_storage_get`, `bpf_cgrp_storage_get`, `bpf_task_storage_get`, `bpf_per_cpu_ptr`, `bpf_dynptr_data`, `bpf_get_current_task_btf`, `bpf_task_pt_regs` | `(ctx, u32 site, const void *ret)` | None | The pointer. It is typed for the socket kinds and the BTF-ID kinds. `bpf_task_storage_get` works in tc from kernel 6.18 |
| Any other kernel function with an integer or enum result, such as `bpf_dynptr_from_xdp` | `(ctx, u32 site, u64 ret)` | None | The value. A result narrower than 8 bytes fills only the low bytes |
| Any other kernel function with a pointer result, `void *` included, such as `bpf_dynptr_slice` or `bpf_task_from_pid` | `(ctx, u32 site, const void *ret)` | None | The pointer. It is typed when the prototype returns a pointer to a struct or union |

`calls` works on its own and with `map`, `auto`, `entry` and `tail_calls`.
It does not combine with `dispatch`.
`ops`, `maps`, `func`, `line`, `all_matches`, `site_pcs` and `copy_read_only` select map calls and do not apply to `calls`.

The word "calls" means something else in two other places.
`calls` in the [lookups file](inject-reference.md#lookups-file) lists the map helper calls.
`calls` in [`--list-maps`](inject-reference.md#map-listing-of-a-running-program) lists the BPF functions that a function calls.

### Check which names you can use

Beyond the callees listed in the table, `calls` accepts every helper and every kernel function by its kernel name.
The kernel functions are those of the running kernel and those of a module whose BTF the program passes in its fd array.
These callees cannot be hooked:

| Callee that cannot be hooked | Examples or reason |
|---|---|
| Callees that run or register a callback | For a kernel function, any function with a parameter that points to a function prototype. |
| Locks, critical sections, non-returning, or void callees | Callees that take or release a lock or critical section, do not return, or return nothing. |
| Iterator kernel functions | `bpf_iter_*_new`, `_next` and `_destroy`. |
| Kernel functions allowed while a lock is held | Verifier-allowed functions such as `bpf_list_*` and `bpf_rbtree_*`. |
| Allocation, cast, inlined, or refused calls | Allocation functions such as `bpf_obj_new_impl`, the casts `bpf_cast_to_kern_ctx` and `bpf_rdonly_cast`, and calls the verifier inlines or refuses. |
| Stack and branch readers | `bpf_get_stack`, `bpf_get_stackid`, `bpf_get_task_stack`, `bpf_get_branch_snapshot`, `bpf_get_func_ip` and `bpf_read_branch_records`. These read native code addresses or branch records, which the inserted code may change. |
| Perf event counter readers | `bpf_perf_event_read`, `bpf_perf_event_read_value` and `bpf_perf_prog_read_value`. Their counters count the inserted code too. |
| Map helpers and `bpf_tail_call` | Observed through `ops` and `tail_calls` instead. |
| Pointer-returning helpers not in the table | `bpf_get_local_storage`, `bpf_inode_storage_get` and `bpf_sock_from_file`. A helper's pointer kind is enabled only when a kernel test covers it. |

Wrong or unresolved names are handled as follows:

- A name that cannot be hooked is refused with `Calls name "NAME" cannot be hooked: REASON`.
- An empty name, or a name given twice, is a configuration error.
- A name that is neither a helper nor a kernel function of the load has no site, and the hooks file lists it in `skipped_calls`. See [List the calls and load the ready rule](inject-run.md#list-the-calls-and-load-the-ready-rule).
- A name that the program never calls adds no hook.

The `callees` list of the [lookups file](inject-reference.md#lookups-file) gives every callee of a program.
A callee that cannot be hooked has a `reason`.

### Check which calls get no hook

A call site that cannot be hooked runs unchanged and is listed in `skipped` in the hooks file with the reason.
The program's other call sites keep their hooks.
The reason starts with `call:` for these sites:

- a call right before or right after another call;
- a call that is the first instruction of its function;
- a call of a kernel function that cannot be named;
- a call whose hook slots do not fit below its function's stack floor;
- a call whose hook would take the program past the kernel's limit of 256 functions.

Calls in a function with no context or no stack floor are skipped too.
Their reason is the one a map call receives there, without the `call:` prefix.

When a limit is reached, hooks are dropped in a fixed order.
When the rewrite would break a kernel call-chain stack limit, every call hook is dropped first, under every rule.
At the limit of 256 functions, call hooks are dropped one callee at a time until the program fits.
They are dropped from the end of the order in [Retry a refused rewrite with fewer sites](inject-operations.md#retry-a-refused-rewrite-with-fewer-sites).
When no call hook is left and the program is still too large, `auto` skips map sites the same way.
The reason is `the program would have N functions, more than the kernel's 256`, and a rule without `auto` is refused.

Several other cases also skip or fail:

| Case | Behavior and reason |
|---|---|
| Callee whose hook name exceeds 127 bytes | Skipped with `hook name "H" is longer than 127 bytes`. |
| Call that the kernel refuses to hook | Dropped by the [retry](inject-operations.md#retry-a-refused-rewrite-with-fewer-sites) with a reason starting with `load:`. A call inside a `bpf_preempt_disable` region on kernels 6.10 to 6.14 is an example. |
| Program that takes a spin lock | Keeps its call hooks. While a lock is held, the kernel accepts only `bpf_spin_unlock` and a few kfuncs, none of which can be hooked, so no hooked call lies inside a locked region. |
| No call site and no other hook left | The transformation fails with `no call site is instrumented (N skipped)`. |

The kernel may add its own call to a callee to the program at load time.
The one such call is `bpf_skb_pull_data` in a tc program that may write packet data directly, and no hook can follow it.
The stderr injection line includes `; call "bpf_skb_pull_data" (not hookable, added by the kernel at load: ...)`, and the hooks file lists the call in [`kernel_added_calls`](inject-reference.md#hooks-file).
The program's own calls to `bpf_skb_pull_data` get hooks.
When nothing else is left to hook, the load is refused, no `kernel_added_calls` entry is written, and the refusal `no call site is instrumented` names the added call.

`inject-run` reads the running kernel's BTF once to name kfunc calls, label their sites and type their arguments.
It reads it when there are rules or when `--lookups-json` is given.
A kernel function from a module, such as conntrack, is named through the module's BTF, which the program passes in its fd array.

| Diagnostic | Meaning |
|---|---|
| `kernel BTF unavailable: kernel-function calls are not hooked: ERR` | The kernel BTF cannot be read. Each kernel-function call is skipped as one that cannot be named |
| `module BTF at fd_array offset N unavailable: its kernel-function calls are not hooked: ERR` | The module's BTF cannot be read. Each call to that module's kernel functions is skipped as one that cannot be named |
| `module BTF at fd_array offset N has no name: its kernel-function calls are reported as not reviewed: ERR` | Only the module's name cannot be read. The calls are hooked, and [`not_reviewed`](inject-reference.md#hooks-file) lists them |

### Read `ret` and `arg`

A capture can use `ret` and `arg` in `--arg-filter`, `--arg-echo` and `--record`.
In `--arg-filter`, `=` and `==` are equivalent.

```sh
sudo bpf-ninja -p "$PROG_ID" --func ninja_bpf_fib_lookup --arg-filter 'ret!=0' -w fib.pcapng
sudo bpf-ninja -p "$PROG_ID" --func ninja_bpf_fib_lookup --arg-filter 'arg->ifindex=4' --arg-echo
sudo bpf-ninja -p "$PROG_ID" --func ninja_bpf_xdp_ct_lookup --arg-filter 'ret=null' -w miss.pcapng
```

#### Integer and pointer `ret`

When a kernel function's integer result is narrower than 8 bytes, it fills only the low bytes of `ret`; the bytes above are not part of the result.
The hooks file reports the width as `ret_size`, and a capture records only those bytes.
A filter compares only those bytes, sign-extended when the result is signed.
To select a failing `int` result, use `--arg-filter 'ret==-22'`; for an unsigned result, write an unsigned number of the same width.

For a helper, `--arg-filter`, `--arg-echo` and `--stat` use the sign of the helper's declared result.
For example, `--arg-filter 'ret<0'` selects errors from `bpf_fib_lookup` and leaves out positive result codes.
The hooks file marks signed results with `ret_signed`, even when there is no `ret_size`.

Results from `bpf_ktime_get_ns` and `bpf_get_socket_cookie` are unsigned.
An 8-byte kernel function result also compares as unsigned.
Capture comments print all 8-byte results as signed decimals, so a high bit set in an unsigned result can make it look negative.

A pointer `ret` compares with `null`, and a typed `ret` also compares through `ret->FIELD`.
The address a pointer holds is never recorded.
`--record entry` leaves `ret` out, while `--record filter` writes `ret=null` or `ret!=null` and the fields that the condition names.

#### `arg` types and recording

`arg->member` selects a member of a typed `arg`.
When `arg` cannot be typed, and on every hook whose `ret` is a pointer, `arg` is `const void *`.
When all its bytes are plain data, such an `arg` carries its size in the BTF decl tag `bpf-ninja:arg_size=N`, and a capture reads it byte by byte as `arg->bytes[i]`.
The socket lookups, whose `arg` is a `struct bpf_sock_tuple`, get no tag.
On kernels without `arg:untrusted`, and in a rule with `static_untrusted`, such a hook is static and keeps the typed prototype.

For the conntrack lookups, `struct bpf_ct_opts` holds `error`, a little-endian `s32`, in bytes 4 to 7.
`--arg-filter 'arg->bytes[4]==254'` selects the lookups that set `error` to -2.
That value is `-ENOENT`, whose low byte is 0xfe.

`--record entry` writes `site`, `ret` as a decimal, and the members of `arg`, as in `site=560 ret=0 arg->family=2 ... arg->ifindex=4`.
A sized `const void *arg` is written in hex, as in `arg=0200...`, and an `arg` without a size tag is left out.
`--record filter` also writes an integer `ret` as a decimal.

#### When a callee gets no `arg`

A callee with a row in the table may still get no `arg`.
This happens when `arg` needs more than one size in a single program, or when the size is not a constant set in the call's basic block.
It also happens when the size falls outside 1 to 512.
Such a callee is not skipped; all its sites fall back to the hook that a callee without a row gets, under the same name.
The hook takes `(ctx, u32 site, u64 ret)` or `(ctx, u32 site, const void *ret)`, depending on its result.

The hooks file then gives no `arg_reg`, `arg_type` or `arg_size` for the hook, and `arg_reason` explains why.
For example, `bpf_xdp_load_bytes is called with more than one argument size in this program (14 and 20)`.
stderr reports the same reason once per program and hook.

## Read XDP receive metadata

`bpf_xdp_metadata_rx_timestamp`, `bpf_xdp_metadata_rx_hash` and `bpf_xdp_metadata_rx_vlan_tag` return a status and write the value through a pointer.
Their hooks therefore take `(ctx, u32 site, const T *arg, u64 ret)`.
`ret` is the `int` status.
`arg` is the value buffer after the call, typed by the kernel prototype.

| Kernel function | `arg` register | `arg` type | Content |
|---|---|---|---|
| `bpf_xdp_metadata_rx_timestamp` | R2 | `u64` | The timestamp |
| `bpf_xdp_metadata_rx_hash` | R2 | `u32` | The hash |
| `bpf_xdp_metadata_rx_vlan_tag` | R3 | `u16` | The VLAN tag control information in host byte order; the low 12 bits are the VLAN ID |

A capture reads the value as `arg[0]` in `--arg-filter`, `--arg-echo` and `--record`.
The hash's `rss_type` and the VLAN protocol are not captured.

```sh
sudo bpf-ninja -p "$PROG_ID" --func ninja_bpf_xdp_metadata_rx_timestamp --arg-filter 'ret==0' --arg-echo 'arg[0]'
```

`--arg-filter` compares all 16 bits and has no mask.
`arg[0]==100` matches VLAN 100 only with priority 0 and DEI 0.
With priority 3, the TCI is 0x6064, which is 24676 in decimal.
To select a VLAN ID at any priority, print the TCI and take the ID out of it:

```sh
sudo bpf-ninja -p "$PROG_ID" --func ninja_bpf_xdp_metadata_rx_vlan_tag --arg-filter 'ret==0' --arg-echo 'arg[0]' 2>&1 |
  awk 'match($0, /arg\[0\]=[0-9]+/) { tci = substr($0, RSTART + 7, RLENGTH - 7); if (tci % 4096 == 100) print }'
```

- These kernel functions write the buffer only when they return 0. After a failed call, where `ret` is not 0, `arg[0]` holds what the program's buffer held before the call, not a value from the kernel. Read it together with the condition `ret==0`.
- The program must be loaded bound to its device. These kernel functions require `prog_ifindex` with `BPF_F_XDP_DEV_BOUND_ONLY`. The trial load stays bound to the same device.
- A program loaded for hardware offload gets no hooks. Such a load sets `prog_ifindex` without that flag.
- When the value buffer is not on the program's own stack, `arg` is an untyped `const void *`, read as `arg->bytes[i]`.

## Read fields behind a pointer result

When the type of a callee's pointer result is known, the hook's decl tag `bpf-ninja:ret_type=NAME` and the hooks file's `ret_type` name the kernel struct or union it points to.
For `bpf_xdp_ct_lookup`, that is `nf_conn`.
A capture at the hook then reads the fields behind the pointer with `ret->FIELD`.

```sh
sudo bpf-ninja -p "$PROG_ID" --func ninja_bpf_xdp_ct_lookup --list-params --members
sudo bpf-ninja -p "$PROG_ID" --func ninja_bpf_xdp_ct_lookup --arg-filter 'ret->status==14' --record filter -w ct.pcapng
```

- A NULL `ret`, such as the result of a lookup that missed, makes a member condition false.
- Without `ret_type`, `ret` can only be compared with NULL.
- A call hook that takes only `ctx`, `site` and `ret` receives no `arg`. Only the callees with an `arg` in the tables on this page get one.

[Filtering on arguments and struct members](arg-member-filter.md) lists the typed callees and the rules of these reads.

## Observe a helper call in the example

`prog.c` in [Walk through an example](inject-run.md#walk-through-an-example) calls no helper or kernel function other than the map helpers.
So its listing has no `callees`, and its ready rule has no `calls`.
For a program that does call them, the same three steps apply.

The listing below shows example `--lookups-json` output for a sample target program, `xdp_ingress`.
The program looks up `sessions`, reads the clock twice, reads the NUMA node and takes a spin lock.
It has no line info, so the labels give instruction slots.

```json
"callees": [
  {"name": "bpf_ktime_get_ns", "kind": "helper", "ret": "scalar", "typed": false, "sites": [8, 12]},
  {"name": "bpf_get_numa_node_id", "kind": "helper", "ret": "scalar", "typed": false, "sites": [10]},
  {"name": "bpf_spin_lock", "kind": "helper", "ret": "void", "typed": false, "sites": [14],
   "reason": "takes or releases a lock or a critical section"}
],
"call_sites": [
  {"kind": "call", "pc": 8, "call": "bpf_ktime_get_ns", "func": "xdp_ingress", "label": "bpf_ktime_get_ns@xdp_ingress+8", "ctx_source": "entry"},
  ...
],
"rule": {"program": "xdp_ingress", "auto": true, "maps": ["sessions"], "entry": true,
  "calls": ["bpf_ktime_get_ns", "bpf_get_numa_node_id"], "ops": ["lookup:any"], "hook_prefix": "ninja"}
```

- The ready rule names the two callees without a `reason`. The spin lock gets no hook.
- Loaded with this rule, each named callee gets one hook, which runs right after every call to it. `ninja_bpf_ktime_get_ns(ctx, u32 site, u64 ret)` sees the clock value in `ret`, and `site` is the call's `pc`.
- A capture at this hook works as at a map hook. With `--site`, it captures at one call only.

```sh
sudo bpf-ninja -p "$PROG_ID" --func ninja_bpf_ktime_get_ns --arg-echo -c 5 'site' 'ret'
sudo bpf-ninja -p "$PROG_ID" --hooks-json hooks.json --site 'bpf_ktime_get_ns@xdp_ingress+12' -w clock.pcap
```

## Capture packets at the hook

A capture selects a call hook with `--func` as it selects a map hook, and selects packets by `ret` and `arg`.
[Capture packets at a generated hook](inject-hook-capture.md) describes a capture at a hook, capturing at one call with `--site`, recording with `--record`, and following reloaded programs.
