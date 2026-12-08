# Add hooks at load time with inject-run

`bpf-ninja inject-run` starts a BPF loader under ptrace and rewrites selected XDP, tc, cgroup_skb and netfilter programs as the loader loads them.
It adds hook functions at map calls, at program entry, after failed tail calls and after selected helper and kernel-function calls.
You then capture packets at a hook with `--func`, or attach your own fentry observer.
Use it to see what a program does with its maps and calls, such as which key a lookup used, which update failed or what a route lookup returned, without changing the loader, its source or its object files.
The loader can be a Go program that calls `bpf(2)` directly or a C loader.
`inject-run` is experimental and runs on Linux x86-64 only.
Each substituted instruction stream that the checker can pair is checked by `pkg/injectcheck` before its `BPF_PROG_LOAD` runs; see the [`callx` exception](#load-stream-check).
[inject-walkthrough.md](inject-walkthrough.md) runs every step below on an example program.

## Quick start

Run as root.

```sh
# 1. List the programs the loader loads, with every map, helper, kernel-function and tail call. Nothing is rewritten.
bpf-ninja inject-run --lookups-json lookups.json -- ./loader

# 2. Take the ready rules, delete the names you do not want, and load with hooks.
jq '[.programs[].rule | values]' lookups.json > rules.json
bpf-ninja inject-run --config rules.json --hooks-json hooks.json -- ./loader

# 3. In another terminal, while the loader runs, capture the packets that reach a hook.
PROG_ID=$(jq '.programs[0].prog_id' hooks.json)
HOOK=$(jq -r '.programs[0].hooks[0].name' hooks.json)
bpf-ninja -p "$PROG_ID" --func "$HOOK" -c 10 -w hook.pcap
```

Each step is explained under [Common tasks](#common-tasks): listing and loading, choosing sites, what happens when the kernel refuses a rewrite, and capturing.
A ready rule selects its program by the entry function's name, which may not match in the cases [Limits](#limits) names; a rule that matches no load hooks nothing and prints nothing, and the hooks file then lists no program.

## Common tasks

### List the calls and load the ready rule

`--lookups-json` lists every program the loader loads, with its calls and a ready rule, and changes nothing; see [Lookups file](#lookups-file).

- The ready rule uses `auto` with the hook prefix `ninja`, so a lookup on the map `sessions` gets the hook `ninja_sessions`.
  It names every named map with a call, each op the program calls as `op:any`, the entry, every callee that can be hooked and, when the program has one, the tail calls.
- To observe less, delete names from `maps`, `ops` or `calls`, or delete `entry` or `tail_calls`.
  In a rule written with `hook_prefix`, a missing or empty list hooks nothing of its kind, so deleting a name never adds a hook.
  [`sites`](#choose-sites-from-the-listing) narrows further, to single calls.
- At each matched load, `inject-run` first takes each function's stack floor from a trial verifier load; see [Stack floor](#stack-floor).
- stderr reports each injection, for example `inject-run: program "xdp_ingress": injected hook "ninja_sessions" (lookup map "sessions", site pc 6), tracee fd 9`.
  After the hooks, the line lists each site the rule skipped and why, and the [hooks file](#hooks-file) lists the same.
- A `calls` name that is neither a helper nor a kernel function of the load, such as a misspelt one, has no site.
  The injection line includes `; skipped call "NAME" (Calls name "NAME" is neither a helper nor a kernel function of this load)`, and the hooks file lists it in `skipped_calls`.
  When nothing else is left to hook, the load is not rewritten: `no call site is instrumented (N skipped); Calls names that are neither a helper nor a kernel function of this load: "NAME"`.
- If `inject-run` cannot rewrite a load, it logs `injection skipped` with the cause and lets the original program load; see [When the kernel refuses a rewrite](#when-the-kernel-refuses-a-rewrite).

### Choose sites from the listing

Deleting names narrows a rule per map or callee.
To keep only some calls of one callee, copy their labels or `pc` values from the [lookups file](#lookups-file) into `sites`.
In this example `route()` is an inlined function that calls `bpf_fib_lookup` on line 41 of `fwd.c`, and the program calls it twice; it also reads the clock twice:

```json
"build": "sha256:5d0c9e0f41aa...",
"call_sites": [
  {"kind": "call", "pc": 20, "call": "bpf_ktime_get_ns", "func": "xdp_fwd_main", "file": "fwd.c", "line": 30, "label": "bpf_ktime_get_ns@xdp_fwd_main:30"},
  {"kind": "call", "pc": 61, "call": "bpf_fib_lookup", "func": "xdp_fwd_main", "file": "fwd.c", "line": 41, "label": "bpf_fib_lookup@xdp_fwd_main:41#1"},
  {"kind": "call", "pc": 97, "call": "bpf_fib_lookup", "func": "xdp_fwd_main", "file": "fwd.c", "line": 41, "label": "bpf_fib_lookup@xdp_fwd_main:41#2"},
  {"kind": "call", "pc": 130, "call": "bpf_ktime_get_ns", "func": "xdp_fwd_main", "file": "fwd.c", "line": 77, "label": "bpf_ktime_get_ns@xdp_fwd_main:77"}
]
```

Both copies of the inlined call have the same base label, `bpf_fib_lookup@xdp_fwd_main:41`, so each gets a suffix.
To hook only the second lookup and only the second clock read, add to the ready rule:

```json
"sites": {"build": "sha256:5d0c9e0f41aa...", "only": ["bpf_fib_lookup@xdp_fwd_main:41#2", 130]}
```

- An entry is a label as listed, or the site's `pc` as a JSON number. A label without its `#N` suffix names every copy: `"except": ["bpf_fib_lookup@xdp_fwd_main:41"]` removes both lookups.
- `only` narrows per hook: a callee, one op of one map (its lookups, its updates, and so on) or the tail call with a selected site keeps only its selected sites, and every other one keeps all its sites, so selecting an update of a map leaves that map's lookups alone. Here the maps, the entry and the other callees keep their hooks, `bpf_fib_lookup` is hooked at pc 97 and `bpf_ktime_get_ns` at pc 130.
  So deleting the last `only` entry of a hook restores all its sites. An empty `only` or `except` list and an empty label are refused.
- `except` removes the sites it names and keeps the rest.
- A site left out is listed in `skipped` with the reason `not selected by the rule's sites`. `sites` never adds a hook that the rule without it would not place.
- `build` is the listing's fingerprint: a hash of the instructions as the loader passes them, the maps they reference, the listed sites and the function ranges. A rebuilt program has another fingerprint. So can the same object on another kernel, where the loader's relocations change the instructions, or listed by another version of bpf-ninja, which may find other sites. The selection may then not mean the same calls. For a load with another fingerprint, `inject-run` loads the program without hooks, logs `program "xdp_fwd_main": injection skipped: rule sites were listed from build sha256:5d0c... but this load is build sha256:9b77...; list again with --lookups-json and copy the sites from the new file`, and lists the load in the hooks file's `refused`. With `--fail-closed` the load is refused.
- An entry that names no site of the program, such as a label of another program, is refused the same way: `rule sites: "L" names no site of this program`.
- `sites` needs a rule written with `hook_prefix`, takes `only` or `except` but not both, and does not combine with `map`, `func`, `line`, `all_matches` or `site_pcs`.
- When the compiler merges calls from several source lines into one instruction, they are one site with one label, and they cannot be selected apart.

To capture at one site, see [Capture packets at a hook](#capture-packets-at-a-hook).

### When the kernel refuses a rewrite

If the kernel refuses the rewritten program, `inject-run` drops sites with trial loads until a rewrite loads; see [Refused rewrites](#refused-rewrites).
A dropped site is listed in `skipped` with a reason that starts with `load:`, and the program's other sites keep their hooks.

When no rewrite loads, or the load cannot be rewritten at all, the original program loads without hooks and the loader's other programs are still matched.
These loads are refused with `EPERM` instead:

- every such load under `--fail-closed`;
- a load of a rule that names its one site with `map`, when the kernel cannot give the [stack audit](#stack-floor): the program is offloaded, the trial load of the original failed with no verdict on the program (`ENOSPC`, `EFAULT`, `ENOMEM`, `EAGAIN` or `EBUSY` whatever the log, a log with only the statistics, or an empty log with an errno other than `EACCES` or `EINVAL`), or the kernel gave no functions of the loaded trial (it gives no `func_info` to a loader without `CAP_BPF` or `CAP_SYS_ADMIN`).
  For a trial without a verdict, the line `stack depth unavailable` of the log says `trial PROG_LOAD ended without a verdict on the program with ERRNO`.
  Under every other rule (`auto`, or `calls`, `entry` or `tail_calls` without `auto`) the original loads.
  A program the verifier refuses (a reason in the trial's log with any other errno, or `EACCES` or `EINVAL` with an empty log), one the stack analysis cannot take, or one with an [indirect jump](#load-stream-check), loads unchanged under every rule, `map` included, and the loader sees the kernel's own error and log.
  So does a load whose audit failed on the loader's side (its memory or a descriptor of it could not be read or written; a query the kernel answers is not such a failure), as a trial that fails other than by the kernel's refusal does in [Refused rewrites](#refused-rewrites); its `cause` is `stack`.

The hooks file lists each of these loads in `refused`, with its `cause` and `outcome`.

### Capture packets at a hook

A hook takes the program's `ctx` as its first argument, so bpf-ninja's own capture attaches to it like to any other function:

```sh
bpf-ninja -p "$PROG_ID" --func ninja_sessions -w sessions.pcap
bpf-ninja -p "$PROG_ID" --func ninja_sessions --list-params --members
bpf-ninja -p "$PROG_ID" --func ninja_sessions --arg-filter 'value->action==2' -w action2.pcap
```

- The capture sees a packet only when the program calls the hook, so your rule sets what gets captured.
- `--site LABEL|PC --hooks-json hooks.json` captures at one site, for example `bpf-ninja -p "$PROG_ID" --hooks-json hooks.json --site 'bpf_fib_lookup@xdp_fwd_main:41#2' -w fib.pcap`.
  It reads the entry of `-p` in the [hooks file](#hooks-file), checks that its `tag` is the loaded program's, and attaches to the hooks that report the site with `--arg-filter site==PC`, ANDed with your own `--arg-filter`.
  It needs one `-p` and no `--func`. `--dump-asm` and `--mode xdp` refuse `--site` and `--hooks-json`.
  The `pc` names the site in this load only, so a `--site` capture does not follow the hook to reloaded programs, as with `--no-follow`.
- `--site` refuses with `--site: FILE has no program with prog_id N`, `--site: FILE lists prog_id N with tag X but the loaded program has tag Y; the file is from another load`, or `--site: no site "L" in program N`.
  A label without its suffix that names several copies is refused with `--site: "L" names N sites; give one of L#1 L#2 ...`, because the argument filters are ANDed and cannot say `site==A || site==B`; one that names one hooked copy, such as `bpf_fib_lookup@xdp_fwd_main:41` under the rule of [Choose sites from the listing](#choose-sites-from-the-listing), is refused with `--site: "L" names one site; give L#N`.
  A hook without a `site` parameter (no `site_param` in the hooks file) is refused with `--site: hook "H" is a KIND hook, which has no site parameter; capture it with --func H`.
  A hooks file of an older version (2, 1, or one without `version`, read as 0) is refused with `--site: FILE is a version N hooks file, written by an older build without site_param; write it again with this build's inject-run --hooks-json`, and one of a newer version with `--site: FILE: unsupported version N`.
- `--arg-filter` can select members of the key and value, `site` and `status` where the hook has them, and a call hook's `arg` and `ret`, with the fields behind a typed pointer result (see [Read fields behind a pointer result](#read-fields-behind-a-pointer-result)). `status.ret` and `status.flags` select one half of `status`.
- At a hook that `inject-run` generated, the capture writes decision state as each packet's pcapng comment. `--record` picks it:
  - `filter` (the default) records the arguments and members that `--arg-filter` and `--set` keys read, and records nothing without them;
  - `entry` records whichever of `site`, `status`, the key and the value the hook has, the key and value cut to `--record-max` bytes (default 256); at a generic or dispatch hook it records only `site` and `info`;
  - `none` turns recording off.
- At a static XDP, tc, cgroup_skb or netfilter hook, the capture reads the context with `bpf_probe_read_kernel` when the kernel rejects direct reads.
  This is a fallback: a static function that accepts direct reads keeps them.
  It first checks that every call of the static function passes the program context as its first argument; [arg-member-filter.md](arg-member-filter.md) lists what that check refuses.
  The hooks inject-run generates, tagged `bpf-ninja:hook`, skip that repeated check: their first argument is the saved program context.
  At a tc, cgroup_skb or netfilter hook on this path, it captures only the linear packet head.
  At a tc hook it refuses a filter with `--tc-vlan-reinsert`; cgroup_skb and netfilter packets have no Ethernet header, so the flag has no effect there.

[The walkthrough](inject-walkthrough.md#6-capture-the-packets-at-a-hook) shows filters, set lookups and recorded state with real output.

### Follow a hook across reloads

A loader that reloads its datapath loads new programs, and the capture's observers are attached to the old ones.
A capture at a generated hook therefore follows the hook to programs of the same kind (XDP, tc, cgroup-skb or netfilter) loaded after the startup boundary that carry a hook with the same function name.
At startup, the capture attaches only to the programs named by the user; other existing programs are neither attached nor reported.

It learns of a new program in two ways:

- From `inject-run`. The capture subscribes to every `inject-run` in its network namespace, at start and every two seconds after. `inject-run` announces each successfully rewritten program with hooks and keeps the loader stopped until the subscribed captures have attached, so that program cannot run before it is observed.
  Without `--fail-closed`, a matched load that falls back to the original program has no generated hook and is not announced; use `--fail-closed` when every matched load must either carry the hook or be refused.
  `inject-run` waits at most one second per load for all captures together; after that the load continues and the capture reports the attach as late.
  The wait runs on `inject-run`'s single tracing thread.
  Another target thread keeps running until it reaches a stop the supervisor handles (a program or BTF load, a signal, or any system call under `--stop-every-syscall`) and then waits until the held load is released; a wave of loads can therefore accumulate one hold per load.
  After a timeout, `inject-run` closes the connection and the capture reconnects on its two-second scan.
  The next load after reconnection waits up to one second for the capture again.
- By polling program IDs every 20 ms. This finds programs of an `inject-run` the capture cannot reach: one in another network namespace, or one whose 32 sockets were all taken.
  When no `inject-run` is reachable at start, the capture says so: `following N generated hook(s) by polling: no inject-run is reachable in this network namespace, ...`.

- It follows every later program of the same kind as the capture's targets with the hook, from any `inject-run` session and for any interface; the packet filter and `--arg-filter` narrow what is written.
  A program of another kind with a hook of that name is neither followed nor reported.
- A later program joins the pcapng interface, counters and rings of the first `-p` target with that hook name.
  `--arg-filter`, `--set` and `--record` are resolved again against the new program's own BTF.
- Following applies to hooks tagged `bpf-ninja:hook`, in a capture with a single `--mode`. A function that only has the hook's name is not followed, and neither is a gated (entry + exit) capture.
- `--no-follow` restricts the capture to the programs named at start. A capture with `--site` does not follow either.

A follower is attached only when every tracing link already on the program belongs to the same capture.
An incomplete link-list read is treated as another observer.
Before reading the links, the capture takes an exclusive advisory lock on `/run/bpf-ninja/follow.lock` and keeps it through all of that capture's attaches to the program.
Following requires a writable `/run/bpf-ninja` directory.
It waits at most one second for the lock; failure to acquire it leaves the program unattached and reports `observed_by_other`.
Captures in different mount namespaces do not share this lock.
Other tools can ignore an advisory lock, but a tracing link they have already attached still prevents a follower.

Two captures that follow hooks of the same program exclude each other on each new instance, whether they follow the same hook or different hooks.
Only the first capture to arrive attaches; the other reports `observed_by_other`, ends `incomplete`, and does not take over if the winner exits.
Use one capture to follow all hooks of one program.

Polling cannot stop the loader, so a program found that way may run before its observer is attached.
Polling also cannot see a program that is loaded and removed between two polls; only the supervisor's hold covers such a short-lived program.
The capture reports each such program, and each program it cannot observe, on stderr and in its status line, and ends with status `incomplete`:

```
warning: FOLLOW GAP: prog=412 func=ninja_sessions reason=late unobserved_ms=23
```

| `reason` | Meaning |
|---|---|
| `late` | The observer was attached `unobserved_ms` after the program was loaded, and the loader was not held for it: the program was found by polling, or `inject-run` stopped waiting. Calls of the hook in that time are not in the capture. |
| `attach_failed` | The program could not be read, its observer could not be loaded or attached, or the follower lock could not be set up; the line before it gives the error. An unreadable program is retried without stopping the scan of later IDs. If a retry attaches the observer, the capture reports a `late` gap with the time since the load. If the program vanishes first or remains unreadable when the capture exits, it is reported once with `func=unknown`. |
| `filter_unresolved` | An `--arg-filter` or `--set` key names a parameter or member the new program's hook does not have. The program is not observed. |
| `layout_changed` | The `--record` layout of the new program's hook decodes differently from that of the first target, whose interface it would join. The program is not observed. |
| `observed_by_other` | Another capture or tool has a tracing link on the program, the link list could not be read completely, or the follower lock could not be acquired within one second. This capture attaches nothing to the program. |

For a program that is not observed, `unobserved_ms` is the time from its load to the report, or from the first failed read when its load time could not be read.
A gap never stops the capture or the loader, and the exit code stays 0.
An observer that cannot be attached never refuses a load either, with or without `--fail-closed`: that flag is about the rewrite, and the capture is a separate process.
A capture whose startup attaches succeeded and whose later programs were all held ends with status `complete` and `follow_gaps=0`.
The status line of a capture that follows a hook ends with `follow_attached`, `follow_held`, `follow_gaps` and `follow_gap_ms` ([Capture completion](../capture-lifecycle.md)).
`follow_attached` is the number of follower observers currently attached, so it shows their growth across reloads.

An observer keeps its target program loaded.
The capture therefore keeps every program it has observed, including programs the target replaced, until the capture exits.
Maps referenced only by those programs stay loaded as well.
Restart a long capture after many reloads to detach its observers and allow the old programs and maps to be freed.
When following is active, filter recording has 1,024 snapshot keys for followers; `--no-follow` does not reserve them.
Each key costs `8 × recorded fields × possible CPUs` bytes of per-CPU map value storage, plus kernel map overhead.
With the maximum 32 fields, the follower reserve costs 256 KiB per possible CPU (4 MiB for 16 CPUs or 48 MiB for 192 CPUs); one field costs 8 KiB per possible CPU.
If the capture follows enough programs to exhaust them, the next attach fails, an `attach_failed` gap is reported, and the status is `incomplete`.

[scripts/test/follow](../../scripts/test/follow/README.md) replaces a program during traffic and checks held, polling, unresolved-filter and two-capture contention cases.

### Attach your own observer

`inject-run` does not attach observers.
Open the program by the `prog_id` in the [hooks file](#hooks-file) and attach an fentry program to a hook by name.
Read the arguments with `bpf_get_func_arg` and pointed-to memory with `bpf_probe_read_kernel`.
[inject-observers.md](inject-observers.md) has counting, CPU-tagging and timing examples, and what each [call hook](inject-observers.md#observe-helper-and-kernel-function-calls) passes.

### Choose the maps and operations to observe

```json
[{"program": "xdp_ingress", "auto": true, "maps": ["sessions"], "ops": ["lookup:any", "update"],
  "hook": "obs"}]
```

`auto` instruments every supported call of the observed ops, with one hook per map and op: lookups by default, or exactly the ops that `ops` lists.
`maps` limits it to the named maps; calls on other maps run unchanged.
`ops` picks the calls and results that call a hook:

| Op | The hook runs |
|---|---|
| `lookup` or `lookup:hit` (the default) | after a lookup that found an entry |
| `lookup:miss` | after a lookup that found nothing; the `_miss` hook gets only the key |
| `lookup:any` | after every lookup |
| `update` or `update:error` | after a `bpf_map_update_elem` that failed |
| `update:any` | after every update |
| `delete`, `push`, `pop`, `peek` | as for `update`, with `:error` (the default) or `:any` |

An entry in `ops` names an op and, after the colon, the results that call its hook.
Each op appears once, so use `lookup:any`, not `lookup:hit` together with `lookup:miss`.

- A rule with `ops` observes only the ops it lists, so `"ops": ["update"]` leaves the lookups alone.
- `bpf_map_lookup_percpu_elem` counts as a lookup.
- Every op except `lookup` needs `auto`.
- `push`, `pop` and `peek` work on queues, stacks and bloom filters.
  On a queue or stack, a pop or peek hook sees the value the helper wrote; a bloom-filter peek hook sees the value tested.

`auto` skips a site it cannot instrument, leaves it unchanged, and lists it with the reason in the diagnostic and in the `skipped` list of the [hooks file](#hooks-file).
It skips these sites:

- a function without a context parameter, a caller that does not pass the context, or a site where no callee-saved register or aligned stack slot still holds it, unless the context can be passed down to the function (see [Limits](#limits)); the reason then ends with `; ctx pass:` and why not, for example a function that is not static, is used as a callback, reads every argument register before writing it, or has a caller that cannot pass the context either;
- a site whose context would be passed through a function without an audited stack floor, or whose context slot does not fit below it;
- a callback, unless its context can be proved through its caller (see [Limits](#limits)), for example a timer callback, a callback passed to another helper or a kfunc, a callback that is not static, a callback passed by a function other than the entry, a NULL or non-stack `callback_ctx`, a `callback_ctx` below the entry's stack floor, different `callback_ctx` values at different calls, an atomic, a legacy packet load or a branch between the function pointer or `callback_ctx` and the helper call, or a callback that is also called directly;
- a callback site whose key or value may be read-only memory, when it shares a hook with sites outside callbacks that would otherwise stay typed;
- a call on a map that `maps` does not name (`map not selected by Maps`);
- a call on a map kind that has no hook;
- a site whose hook name would be longer than 127 bytes;
- a site whose spill slots do not fit below its function's stack floor, unless a [wrapper](#stack-floor) can hold them;
- sites that would make the rewritten program break a kernel call-chain stack limit.
  After the call hooks, which every rule drops first, `auto` drops the sites whose context is passed down, then the sites in callbacks, then the sites that need slots below the three base ones (see [Stack floor](#stack-floor); the generic hook, update hooks and copied read-only values), and then, if the program still breaks the limit, every map-call site.
  With `dispatch` every map-call site needs a slot below the three base ones, so that step drops them all.

`auto` keeps the `entry` and `tail_calls` hooks.
If nothing is left to instrument, the injection fails.
A map call whose op the rule does not observe is left alone and does not appear in `skipped`.

### Observe one lookup

```json
[{"program": "xdp_ingress", "map": "sessions", "func": "xdp_ingress", "line": 42,
  "hook": "lookup_hook"}]
```

The rule must match exactly one supported lookup; if it matches several, the injection fails.
The compiler can inline one lookup into several places with the same source line.
To take them all, add `"all_matches": true`.
To take some of them, list their load-time instruction indexes in `"site_pcs": [293, 1942]`.
The [lookups file](#lookups-file) and [`--list-maps --lookups-json`](#map-listing-of-a-running-program) show those indexes.
This hook has no `site` argument: `lookup_hook(ctx, key, value)`.

### Observe program entry and failed tail calls

An fentry on a program does not fire when the program is entered through `bpf_tail_call`.
`"entry": true` adds `HOOK_entry(ctx)`, which runs at the start of every run, tail-call entry included.
`"tail_calls": true` adds `HOOK_tail_call(ctx, u32 site, u32 index)`, which runs after a `bpf_tail_call` fails anywhere in the program.
A successful tail call does not return, so it calls no hook.
Both keys work with a lookup rule or on their own.

```json
[{"program": "next_stage", "entry": true, "hook": "obs"}]
```

A program that calls `bpf_tail_call` loads with hooks only when the BPF JIT is enabled.

### Observe helper and kernel-function calls

```json
[{"program": "xdp_ingress", "calls": ["bpf_fib_lookup", "bpf_ktime_get_ns", "bpf_xdp_ct_lookup"],
  "hook": "obs"}]
```

`calls` names helpers and kernel functions (kfuncs) whose results the program uses.
Each named callee that the program calls gets one hook, `HOOK_<name>`, which runs after every call of it.
The hook receives the call's result as `ret` and, for a callee with a memory argument, that argument as the callee left it:

| Callee | Hook | `arg` | `ret` |
|---|---|---|---|
| `bpf_ktime_get_ns`, `bpf_jiffies64`, `bpf_get_prandom_u32`, `bpf_get_smp_processor_id`, `bpf_get_hash_recalc`, `bpf_get_socket_cookie` (tc), `bpf_xdp_get_buff_len` (XDP) | `(ctx, u32 site, u64 ret)` | none | the value |
| `bpf_skb_load_bytes` (tc), `bpf_xdp_load_bytes` (XDP) | `(ctx, u32 site, const struct { u8 bytes[N]; } *arg, u64 ret)` | the destination buffer (R3) of the constant size N in R4, as the call left it | the result code |
| `bpf_sk_lookup_tcp`, `bpf_sk_lookup_udp`, `bpf_skc_lookup_tcp` | `(ctx, u32 site, const void *arg, const void *ret)` | the tuple (R2), which the lookup only reads | the socket pointer, typed `struct sock` (`struct sock_common` for `bpf_skc_lookup_tcp`); see [fields behind a pointer result](#read-fields-behind-a-pointer-result) |
| `bpf_probe_read_kernel` | `(ctx, u32 site, const struct { u8 bytes[N]; } *arg, u64 ret)` | the destination buffer (R1) of the constant size N in R2, as the call left it | the result code |
| `bpf_fib_lookup` | `(ctx, u32 site, const struct bpf_fib_lookup *arg, u64 ret)` | the lookup parameters (R2), after the lookup has filled them in | the lookup result code |
| `bpf_xdp_ct_lookup`, `bpf_skb_ct_lookup` | `(ctx, u32 site, const void *arg, const void *ret)` | the options (R4), with the error the lookup set, as `arg_size` untyped bytes (see below) | the connection pointer, typed `struct nf_conn` |
| any other helper with an integer result, such as `bpf_get_numa_node_id` or `bpf_redirect` | `(ctx, u32 site, u64 ret)` | none | the value |
| `bpf_sk_fullsock`, `bpf_tcp_sock`, `bpf_ringbuf_reserve`, `bpf_this_cpu_ptr`, `bpf_kptr_xchg`, `bpf_get_listener_sock`, the `bpf_skc_to_*` casts, `bpf_sk_storage_get`, `bpf_cgrp_storage_get`, `bpf_task_storage_get` (tc from kernel 6.18), `bpf_per_cpu_ptr`, `bpf_dynptr_data`, `bpf_get_current_task_btf`, `bpf_task_pt_regs` | `(ctx, u32 site, const void *ret)` | none | the pointer, typed for the socket kinds and the BTF-id kinds (see below) |
| any other kernel function with an integer or enum result, such as `bpf_dynptr_from_xdp` | `(ctx, u32 site, u64 ret)` | none | the value; a result narrower than 8 bytes fills only the low bytes (see below) |
| any other kernel function with a pointer result, `void *` included, such as `bpf_dynptr_slice` or `bpf_task_from_pid` | `(ctx, u32 site, const void *ret)` | none | the pointer, typed when the prototype returns a pointer to a struct or union |

- Besides the callees with a row above, `calls` accepts every helper, and every kernel function of the running kernel or of a module whose BTF the program passes in its fd array, by its kernel name, except:
  - callees that run or register a callback (for a kernel function, any parameter that points to a function prototype), take or release a lock or a critical section, do not return, or return nothing;
  - iterator kernel functions (`bpf_iter_*_new`, `_next`, `_destroy`), the kernel functions the verifier lets run with a lock held (`bpf_list_*`, `bpf_rbtree_*` and others), allocation (`bpf_obj_new_impl` and its relatives), the casts `bpf_cast_to_kern_ctx` and `bpf_rdonly_cast`, and the calls the verifier inlines or refuses;
  - `bpf_get_stack`, `bpf_get_stackid`, `bpf_get_task_stack`, `bpf_get_branch_snapshot`, `bpf_get_func_ip` and `bpf_read_branch_records`, which read native code addresses or branch records that the inserted code may change, and `bpf_perf_event_read`, `bpf_perf_event_read_value` and `bpf_perf_prog_read_value`, whose counters count the inserted code too;
  - the map helpers and `bpf_tail_call`, which `ops` and `tail_calls` observe;
  - helpers with a pointer result other than those in the table (`bpf_get_local_storage`, `bpf_inode_storage_get` and `bpf_sock_from_file`): each helper's pointer kind is enabled only with a kernel test.
- Such a name is refused with `Calls name "NAME" cannot be hooked: REASON`. An empty name or a name given twice is a configuration error.
- A name that is neither a helper nor a kernel function of the load has no site and is listed in `skipped_calls`; see [List the calls and load the ready rule](#list-the-calls-and-load-the-ready-rule).
- The kernel may add its own call of a callee to the program at load, where no hook can follow it. For `bpf_skb_pull_data` in a tc program that may write packet data directly, the injection line includes `; call "bpf_skb_pull_data" (not hookable, added by the kernel at load: ...)` and the hooks file lists it in [`kernel_added_calls`](#hooks-file). When nothing else is left to hook, the load is refused and no `kernel_added_calls` entry is written; the refusal `no call site is instrumented` names the added call.
- A kernel function's integer result narrower than 8 bytes fills only the low bytes of `ret`; the bytes above it are not part of the result. The hooks file gives the width as `ret_size`, and a capture records only those bytes.
  A filter compares only those bytes, sign-extended when the result is signed, so a failing `int` result is `--arg-filter 'ret==-22'`; an unsigned result takes an unsigned number of its width.
  An 8-byte result, a helper's or a `long` kernel function's, compares unsigned: `ret<=-1` matches every call. A capture writes a narrow signed result as a signed decimal (`ret=-22`), and every 8-byte result as a signed 64-bit decimal too (`ret=-1`), although a filter compares it unsigned.
- A name the program never calls adds no hook. The [lookups file](#lookups-file) lists every callee of a program in `callees`; a callee that cannot be hooked has a `reason`.
- `calls` works on its own and with `map`, `auto`, `entry` and `tail_calls`, but not with `dispatch`.
- `ops`, `maps`, `func`, `line`, `all_matches`, `site_pcs` and `copy_read_only` select map calls and do not apply to `calls`.
- A call site that cannot be hooked runs unchanged and is listed in `skipped`. The reason starts with `call:` for a call right before or after another call, a call that is the first instruction of its function, a kernel-function call that cannot be named or that has no hook, a hook whose slots do not fit below its function's stack floor, and a hook that would take the program past the kernel's 256 functions. A call in a function without a context or without a stack floor gets the reason a map call gets there, without the prefix.
  The program's other call sites keep their hooks.
- When the rewrite would break a kernel call-chain stack limit, every call hook is dropped first, under every rule.
  At the 256-function limit the call hooks go one callee at a time, from the end of the order in [Refused rewrites](#refused-rewrites), until the program fits.
  When no call hook is left and the program is still too large, `auto` skips map sites the same way with `the program would have N functions, more than the kernel's 256`, and a rule without `auto` is refused.
- A callee whose hook name would be longer than 127 bytes is skipped with `hook name "H" is longer than 127 bytes`.
- A callee with a row whose `arg` would need more than one size in one program, or a size that is not a constant set in the call's basic block or is outside 1 to 512, is not skipped: all its sites fall back to the hook a callee without a row gets, `(ctx, u32 site, u64 ret)` or `(ctx, u32 site, const void *ret)` by its result, under the same name.
  The hooks file then gives no `arg_reg`, `arg_type` or `arg_size` for it, and `arg_reason` says why, such as `bpf_xdp_load_bytes is called with more than one argument size in this program (14 and 20)`; stderr gives the same reason once per program and hook.
- A call the kernel refuses to hook, such as one inside a `bpf_preempt_disable` region on kernels 6.10 to 6.14, is dropped by the [retry](#refused-rewrites) with a reason that starts with `load:`.
- A program that takes a spin lock keeps its call hooks: with a lock held the kernel accepts only `bpf_spin_unlock` and a few kfuncs, none of which can be hooked, so no hooked call lies inside a locked region.
- If no call site and no other hook is left, the transformation fails with `no call site is instrumented (N skipped)`.
- When `arg` cannot be typed, and on every hook whose `ret` is a pointer, `arg` is `const void *`, as on other untrusted hooks. Its size is in the `bpf-ninja:arg_size=N` decl tag when every byte of it is plain data; an `arg` that holds a pointer or a `bpf_*` field, such as `struct bpf_sock_tuple`, gets no tag. On kernels without `arg:untrusted`, or with `static_untrusted`, such a hook is static and keeps the typed prototype.
  A capture reads such an `arg` by its bytes, `arg->bytes[i]`. For the conntrack lookups, `struct bpf_ct_opts` holds `error`, a little-endian `s32`, at bytes 4 to 7, so `--arg-filter 'arg->bytes[4]==254'` selects the lookups that set `error` to -2 (`-ENOENT`, whose low byte is 0xfe), and `--record entry` writes the whole `arg` in hex.
- `inject-run` reads the running kernel's BTF once, when there are rules or `--lookups-json` is given, to name kfunc calls, label their sites and type their arguments.
  A kernel function from a module, such as conntrack on most distribution kernels, is named through the module's BTF, which the program passes in its fd array.
  If either cannot be read, `inject-run` logs `kernel BTF unavailable: kernel-function calls are not hooked: ERR` or `module BTF at fd_array offset N unavailable: its kernel-function calls are not hooked: ERR`, and each such call is skipped as one that cannot be named.
  If only the module's name cannot be read, it logs `module BTF at fd_array offset N has no name: its kernel-function calls are reported as not reviewed: ERR`; the calls are hooked, and [`not_reviewed`](#hooks-file) lists them.

#### XDP receive metadata

`bpf_xdp_metadata_rx_timestamp`, `bpf_xdp_metadata_rx_hash` and `bpf_xdp_metadata_rx_vlan_tag` return a status and write the value through a pointer, so their hooks take `(ctx, u32 site, const T *arg, u64 ret)`: `arg` is a value buffer after the call, typed by the kernel prototype: the timestamp (R2, `u64`), the hash (R2, `u32`), or the VLAN tag control information (R3, `u16`, in host byte order), whose low 12 bits are the VLAN id; `ret` is the `int` status.
`--arg-filter` compares all 16 bits and has no mask, so `arg[0]==100` matches VLAN 100 only with priority 0 and DEI 0: priority 3 makes the TCI 0x6064 (24676).
To select a VLAN id at any priority, echo the TCI and mask the id out:

```sh
sudo bpf-ninja -p <ID> --func obs_bpf_xdp_metadata_rx_vlan_tag --arg-filter 'ret==0' --arg-echo 'arg[0]' 2>&1 |
  awk 'match($0, /arg\[0\]=[0-9]+/) { tci = substr($0, RSTART + 7, RLENGTH - 7); if (tci % 4096 == 100) print }'
```
A capture reads the value as `arg[0]` in `--arg-filter`, `--arg-echo` and `--record`, such as `--arg-filter 'ret==0' --arg-echo 'arg[0]'`; the hash's `rss_type` and the VLAN protocol are not captured.
These kernel functions write the buffer only when they return 0: after a failed call (`ret` not 0), `arg[0]` holds what the program's buffer held before the call, not a value from the kernel, so read it under `ret==0`.
The program must be loaded bound to its device (`prog_ifindex` with `BPF_F_XDP_DEV_BOUND_ONLY`, as these kernel functions require); its trial load stays bound to the same device. A program loaded for hardware offload (`prog_ifindex` without that flag) still gets no hooks. A value buffer that is not on the program's own stack makes `arg` the untyped `const void *` described above, read as `arg->bytes[N]`.

#### Read fields behind a pointer result

When a callee's pointer result has a known type, the hook's decl tag `bpf-ninja:ret_type=NAME` and the hooks file's `ret_type` name the kernel struct or union it points to, such as `nf_conn` for `bpf_xdp_ct_lookup`.
A capture at the hook then reads fields behind it with `ret->FIELD`:

```sh
sudo bpf-ninja -p <ID> --func obs_bpf_xdp_ct_lookup --list-params --members
sudo bpf-ninja -p <ID> --func obs_bpf_xdp_ct_lookup --arg-filter 'ret->status==14' --record filter -w ct.pcapng
```

A NULL `ret`, such as a lookup that missed, makes a member condition false.
Without `ret_type`, `ret` is compared with NULL only.
[arg-member-filter.md](arg-member-filter.md#read-fields-behind-a-call-hooks-pointer-result) lists the typed callees and the rules of these reads.

The word "calls" also appears elsewhere with another meaning: `calls` in the [lookups file](#lookups-file) lists map helper calls, and `calls` in [`--list-maps`](#map-listing-of-a-running-program) lists the BPF functions a function calls.

### See every site through one hook

`"dispatch": true` sends every instrumented site, including the entry call and failed tail calls, to one hook named `hook`.
One observer attach then sees them all.
This matters on kernels 7.0 to 7.2.5, where a program that tail-calls accepts only one tracing attach.
The hook has the generic signature: `hook(ctx, u64 info, const void *key, const void *value, const void *map)`.
The low 32 bits of `info` are the site; [lookup-site-injection.md](lookup-site-injection.md#one-dispatch-hook) gives the other bits and what each caller passes.
`dispatch` needs one more stack slot and does not combine with `copy_read_only` or `map_btf`.

### Load on kernels without `arg:untrusted`

Some hooks take `arg:untrusted` pointers:

- a lookup hook on a `BPF_F_RDONLY_PROG` or `BPF_F_WRONLY_PROG` map;
- a lookup hook on a map whose value holds a `bpf_spin_lock`, `bpf_timer`, kptr or similar field;
- a hook whose key or value may point into a read-only map's value;
- a hook with a site in a callback whose key, or an update's value, is not the callback's own stack;
- the generic `HOOK_any` hooks and the dispatch hook.

Kernels that do not know the tag reject such a hook in its global form.
By default, `inject-run` loads a minimal probe program once per run to test the tag.
If the kernel accepts it, these hooks stay global.
If the verifier rejects it as an unsupported tag or an unsized `UNKNOWN` reference, these hooks become static.
The probe tests the ABI rather than the kernel version, so it also handles backports.
If the probe fails for another reason, such as permissions or resources, `inject-run` logs it and keeps the global form.
If the kernel then rejects the hooks, the load falls back as described in [Diagnostics and failures](#diagnostics-and-failures).
`"static_untrusted": true` makes these hooks static without probing.
The choice affects only these hooks; ordinary typed hooks stay global.

An observer at a static hook reads every argument, `ctx` included, as a `u64` address and reads memory with `bpf_probe_read_kernel`.
`"copy_read_only": true` keeps typed hooks for `BPF_F_RDONLY_PROG` maps instead: the hook gets a pointer to a stack copy of the value.
Write-only maps and the generic hook still follow the global or static choice.
The [hooks file](#hooks-file) reports the choice in `hook_form` and the form of each hook in `untrusted`, `copied` and `static`.
[lookup-site-injection.md](lookup-site-injection.md#supported-sites-and-trust-boundary) explains the verifier rules behind these forms.

### Map types from a loader ELF

Some loaders create maps without BTF, even though their ELF has the key and value types.
Without types, the hook passes the key and value as opaque bytes, and member filters such as `value->identity` fail.
`map_btf` takes the types from the ELF for one explicit `map` rule:

```json
[{"program": "ingress", "map": "sessions", "hook": "observe",
  "map_btf": {"elf": "/path/to/loader-generated.o", "sha256": "REPLACE_WITH_64_HEXADECIMAL_DIGITS"}}]
```

```sh
sha256sum /path/to/loader-generated.o
# --fail-closed: without it, a failed supplementation loads the original program without hooks
bpf-ninja inject-run --fail-closed --config rules.json --hooks-json hooks.json -- ./loader

# In another terminal, while the loader runs
PROG_ID=$(jq '.programs[0].prog_id' hooks.json)
bpf-ninja -p "$PROG_ID" --func observe --list-params --members
bpf-ninja -p "$PROG_ID" --func observe --arg-filter 'value->identity==7' -w selected.pcapng
```

The rule:

- needs `map` with a kernel name of at most 15 bytes, and cannot use `auto` or `dispatch`;
- observes lookups only; other ops are refused;
- works on Hash, Array, PerCPUHash, PerCPUArray, LRUHash, LRUCPUHash and LPMTrie maps;
- needs both key and value types, even with `ops: ["lookup:miss"]`.

`map_btf` takes `elf` and `sha256`, both required, and the optional `key_type` and `value_type`.
`null` or no `map_btf` supplies nothing; `{}` and unknown fields inside it are errors.
The digest is 64 hexadecimal digits in either case; a malformed digest fails the configuration check.

At each matching load, the supervisor reads `elf` from its own filesystem, relative to its working directory.
The file must be a regular file of at most 64 MiB.
The supervisor reads and hashes it on every load, without a cache, and parses the same bytes it hashed.
It checks the file only at those loads: nothing reads it when `inject-run` starts, so a missing or wrong file shows up as a failed injection, not as a configuration error.
`inject-run` refuses the injection, and the normal [failure policy](#diagnostics-and-failures) applies, unless all of these hold:

- exactly one referenced live map has the name, and it has no BTF at all, not even an anonymous byte-array value type;
- exactly one ELF map definition has the name after truncation to 15 bytes;
- the map type, key size, value size and flags are equal;
- the ELF has the program's byte order and its digest matches;
- each type exists, is unique and has the map's key or value size;
- each type is plain data, through typedefs and qualifiers, with no special fields such as spin locks, timers or kptrs, and is not `xdp_md`, `__sk_buff`, `bpf_nf_ctx` or `bpf_dynptr`.

`map_btf` changes only the hook's BTF.
The emitted instructions, pointer trust and value copies stay the same.
`inject-run` never loads the ELF's instructions or maps, and leaves the live map, its contents and its BTF alone.

For a legacy map definition that declares sizes instead of types, `key_type` and `value_type` name exact BTF types in the same ELF, such as `"key_type": "u32", "value_type": "record"`:

- A name fills only a side the ELF declares by size.
  If the ELF already types that side, the name must resolve to the same type.
- An omitted side uses the map definition's own type, so a legacy map with neither type needs both names.
- Only full names match: `record` matches `record`, not `record___old`.
  Give struct names without `struct `.
- `inject-run` ignores forward declarations and other unsized entries.
  Typedefs of the same type count as one layout.
  Distinct layouts with the same name, such as a struct and a union, are ambiguous.
- A name missing from the ELF is an error; nothing is inferred or created.

The checks compare names and sizes, not meaning.
Two types of the same size pass even when their members differ in order or byte order, or when the loader relocated the layout.
Choose an ELF and types that describe the live map, including CO-RE or loader adjustments; the digest pins that choice.
[日本語の説明](../ja/inject-map-types.md) covers the same configuration.

## Reference

### Command line

```text
bpf-ninja inject-run [--config FILE] [--fail-closed] [--hooks-json FILE] [--lookups-json FILE [--lookups-kinds KINDS]] [--stop-every-syscall] [--validate-regions] -- TARGET [ARGS...]
```

| Flag | Meaning |
|---|---|
| `--config FILE` | Rules file (JSON). Without it, the environment variable `BPF_NINJA_INJECT_CONFIG` holds the JSON itself. |
| `--fail-closed` | Refuse a matched load with `EPERM` when transformation, checking, or the substituted kernel load fails, or when the checker is not applicable. By default a failed check loads the original program, while a checker-inapplicable transformed program loads without validation. |
| `--hooks-json FILE` | Write the injected programs and their hooks to FILE. See [Hooks file](#hooks-file). |
| `--lookups-json FILE` | Write every XDP, tc, cgroup_skb and netfilter program the target loads, with its map, helper, kernel-function and tail calls and a ready rule. Rules are then optional. See [Lookups file](#lookups-file). |
| `--lookups-kinds KINDS` | With `--lookups-json`: the comma-separated kinds to list and name in each rule, from `lookups`, `map_calls`, `helpers`, `kfuncs`, `tail_calls` and `entry`. The default is all. `lookups` alone writes a `hook` rule for the maps with lookups. |
| `--stop-every-syscall` | Stop the target at the entry and exit of every syscall instead of only at program and BTF loads. See [Syscall stops](#syscall-stops). |
| `--validate-regions` | Validate each rewrite the checker accepted with the region validator before it loads. See [Region validator](#region-validator). |

- Flags before `--` belong to `inject-run`; the command and arguments after it belong to the target.
- `--config` takes precedence over `BPF_NINJA_INJECT_CONFIG`.
  Without either, `--lookups-json` is required.
- The target inherits stdin, stdout and stderr.
  `inject-run` writes its diagnostics to stderr, prefixed with `inject-run:`.
- The exit status is the target's, or 128 plus the signal number if a signal killed it.
  A nonzero target status also prints `target exited with status N`.
- `inject-run` exits with status 1 and an `error: ...` line when its configuration is invalid, when it fails, when SIGINT or SIGTERM stops it, or when writing the hooks or lookups file fails although the target succeeded.
- Every `bpf(2)` command other than `BPF_BTF_LOAD` and a matched `BPF_PROG_LOAD` passes through unchanged.
- `inject-run` needs ptrace, the target's BPF operations, and opening BTF objects by ID in the supervisor.
  The tests run as root.

### Rule keys

The configuration is a JSON array of rules.
`inject-run` rejects unknown keys, trailing data, an empty array, two different rules for the same `program`, and files over 1 MiB before the target starts.
It catches most errors against the table below at that point too.
The rest, such as a selector that matches nothing, show up only when the program loads, and that load's injection fails.
A rule whose `program` never loads produces no diagnostic at all.

| Key | Type | Default | Meaning | Constraints |
|---|---|---|---|---|
| `program` | string | required | The program to rewrite: its kernel name or its entry function name. | Kernel names have at most 15 characters; a function name can be longer. One rule per program; identical rules for one program, as the ready rules of a program loaded twice, count as one. |
| `hook_prefix` | string | `hook_prefix` or `hook` is required | The prefix of the hook names; the lookup hook of a `map` rule and the one hook of a `dispatch` rule carry no suffix. A rule written with `hook_prefix` states every kind: a missing or empty `maps`, `ops` or `calls` hooks nothing of that kind. A `map` rule names its one site itself and observes its lookup without `ops`, as with `hook`. | As `hook`. With `hook`, both must be equal. |
| `hook` | string | `hook_prefix` or `hook` is required | The hook name. With `auto`, `entry`, `tail_calls`, `calls` or `ops`, the prefix of the hook names. With `dispatch`, the name of the one hook. In a rule written with `hook`, `maps` and `ops` keep the defaults below. | A C identifier. It must leave room for the longest suffix within 127 bytes; see [Hook names](#hook-names). |
| `map` | string | none | Observe lookups on this map, by exact kernel map name. | Not with `auto`. A rule needs one of `map`, `auto`, `entry`, `tail_calls` or `calls`. |
| `func` | string | none | With `map`: only lookups in this BTF function. | Needs `map`. |
| `line` | integer | none | With `map`: only lookups on this source line. | Needs `map`. |
| `all_matches` | bool | false | With `map`: take every matching lookup instead of requiring exactly one. | Needs `map`. Not with `site_pcs`. |
| `site_pcs` | integer array | none | With `map`: take the lookups at these load-time instruction indexes. | Needs `map`. Not with `all_matches`. Each PC must be a lookup that matches the other filters, and must appear once. |
| `auto` | bool | false | Instrument every supported call of the observed ops (lookups by default, or the ops that `ops` lists), with one hook per map and op. | Not with `map`, `func`, `line`, `all_matches` or `site_pcs`. |
| `maps` | string array | every map; none with `hook_prefix` | With `auto`: only calls on these maps, by exact kernel name. Calls on other maps run unchanged. | Needs `auto`. Names must be unique. With `hook`, each must match a call the rule observes; with `hook_prefix`, a name without such a call gets no hook and is listed in `skipped_maps` with the reason. |
| `ops` | string array | `["lookup"]`; none with `hook_prefix` | The calls and results that call a hook; see the [ops table](#choose-the-maps-and-operations-to-observe). | Needs `map` or `auto`. Ops other than `lookup` need `auto`. Each op appears once, so `lookup:hit` and `lookup:miss` together are refused; use `lookup:any`. |
| `entry` | bool | false | Add `HOOK_entry(ctx)` at program start. | |
| `tail_calls` | bool | false | Add `HOOK_tail_call(ctx, site, index)` after each failed tail call. | The program must call `bpf_tail_call`. |
| `calls` | string array | none | Add `HOOK_<name>` after every call of each named helper or kernel function; see [Observe helper and kernel-function calls](#observe-helper-and-kernel-function-calls). | Kernel names of helpers and kernel functions, each once, except those that section refuses. Not with `dispatch`. |
| `dispatch` | bool | false | Send every site to one hook named `hook`. | Not with `copy_read_only`, `map_btf` or `calls`. |
| `copy_read_only` | bool | false | Pass a stack copy of a `BPF_F_RDONLY_PROG` map's value to a typed hook. | Not with `dispatch`. The copy needs stack below the slots. |
| `static_untrusted` | bool | false (probe) | Make hooks that would take `arg:untrusted` pointers static, without probing. | |
| `map_btf` | object | none | Key and value types for a map created without BTF. | See [Map types from a loader ELF](#map-types-from-a-loader-elf). |
| `sites` | object | none | `{"build": FINGERPRINT, "only": [...]}` or `{"build": FINGERPRINT, "except": [...]}`: keep or remove sites by label or `pc`, bound to the listing's `build`; see [Choose sites from the listing](#choose-sites-from-the-listing). | Needs `hook_prefix`. Exactly one of `only` and `except`. Not with `map`, `func`, `line`, `all_matches` or `site_pcs`. |

### Stack floor

`inject-run` places each hook's spill slots below the deepest stack byte accounted to the function that owns the site.
It obtains that per-function floor by loading the original program once with verifier statistics enabled, reading the loaded function order, and closing the trial file descriptor immediately.
The verifier's accounting includes stack aliases, helper buffers, variable offsets, and writes through a caller's frame pointer.
If a direct instruction reaches deeper than the verifier reported, as can happen after fast-call spill removal, the direct access wins.
The trial uses the original load attributes and adds one verification pass, which can take seconds for a large program.

Linux before 6.8 does not include every variable-offset access in its reported depth.
On those kernels, a function gets no floor when its instruction scan is not exact.
The scan is exact only while every stack access is a constant offset from `R10` or from a register copied from it.
It is not exact when such a copy is used at a variable offset, stored to memory, returned, or still held in any register at a jump.
It is also not exact when the copy is passed to a BPF function, a kfunc, or a helper.
The exceptions are the key of the map lookup, update and delete helpers, the value of the map update helper, and the buffer of `bpf_xdp_load_bytes`.
A function without a floor has the `skip_reason` `kernel before 6.8 does not count variable-offset stack accesses and the text scan is not exact`, and the stderr floor line shows it as `NAME skipped (REASON)`.
What happens to the program depends on where that function is:

- If the entry function has no floor, no rule can rewrite the program: the transformation fails with `entry function "NAME" has no usable stack floor`.
- `auto` skips each site in another function without a floor, with the reason `stack floor unavailable for this function`, and instruments the rest.
  A site whose context is passed through such a function is skipped with `ctx pass: stack floor unavailable for NAME`.
  If no site is left and the rule adds no `entry` or `tail_calls` hook, the transformation fails with `no supported lookup sites (N skipped)`.
- An explicit rule that selects one of those sites fails the transformation with `lookup at PC: stack floor unavailable for this function`, or with the `ctx pass` reason.
- Under any rule, `tail_calls` skips a tail call in a function without a floor.

A failed transformation prints `program "P": injection skipped: inject: refused: ...`.
When the trial load or the analysis fails, which rules load the original and which refuse the load is described in [When the kernel refuses a rewrite](#when-the-kernel-refuses-a-rewrite).

The `stack` block in `--lookups-json` and `--hooks-json` records the kernel release, every function's verifier and direct-text depths, the selected floor, source, and reserved slots.
Each hook site also records its `frame` and `floor`.
stderr prints the same floors in a compact line before transformation.
There is no manual override.
Rules containing `stack_lowest_offset` are rejected with an error that tells you to remove it.

The transform rounds each floor down to 8 bytes and puts that frame's spill slots below it.
The frame that holds them also calls the hook.
Kernels that round frames to 32 bytes (6.1-era kernels and the interpreter) count that call as 32 bytes of the 512-byte stack, so the transform keeps the slots within 480 bytes there.
On Linux 6.9 or newer with `net.core.bpf_jit_enable` set to `1` or `2`, `inject-run` uses the JIT's 16-byte rounding and zero-byte empty hook frame, allowing the site frame to use all 512 bytes.
If `uname` or the sysctl cannot be read, or the state is not recognized, it keeps the 32-byte rule.
There is no rule override.
Rules containing the retired `frame_rounding` field are rejected with an error that tells you to remove it.
The deepest floor that still leaves room depends on the rule:

| Rule has | Slots | 32-byte / unknown | Linux 6.9+ JIT |
|---|---:|---:|---:|
| `map`, `auto` or `calls` | 3 | -456 | -488 |
| `tail_calls`, with or without `entry`, and no lookups | 2 | -464 | -496 |
| only `entry` (also with `dispatch`) | 1 | -472 | -504 |
| `dispatch` with `map`, `auto` or `tail_calls` | 4 | -448 | -480 |
| an `update` op | 4 | -448 | -480 |
| an `update` op and `dispatch` | 5 | -440 | -472 |

The transform checks the rest, which depends on the program.
A generic hook takes a fourth slot (bound -448), or a fifth at an update (-440).
`copy_read_only` puts the value copy below the fourth slot, so a copied value needs a bound of at least -448 plus its size rounded up to 8 bytes.
`auto` skips a site that does not fit, and an explicit `map` rule fails.
The refusal names the function and the slots or bytes that do not fit.

A lookup site that does not fit is not refused under the 6.9+ JIT rule when it needs no stack of its own:
the transform moves its helper into a small static function, `HOOK__siteN` for the site at slot N.
That function keeps ctx, the key, the result and the map in its own R6-R9, calls the helper and the hook, and returns the helper's result.
It uses no stack, so it counts as zero bytes and adds one frame to the 8-frame limit.
The site loads ctx into R4 from the entry frame's spill slot, or from the register or slot that holds it in a subprogram.
An entry-frame site therefore still needs that one slot, so `-504` is the deepest entry floor.
The 32-byte rule charges the function 32 bytes, so it does not apply there.
Only `lookup` sites take this form; a copied read-only value still needs stack.
Each hook site records the function in its `wrapper` field.

### Hook names

`MAP` in a hook name is the map name, with characters outside `[A-Za-z0-9_]` replaced by `_`.
If that name is empty, invalid, taken or too long, `inject-run` names the hook `HOOK_<index>` instead.
`site` is the call's load-time instruction index.
`status` holds the helper's result in the low 32 bits and the update or push flags above them; `--arg-filter` reads them as `status.ret` and `status.flags`.
`ctx` is `struct xdp_md *` in XDP, `struct __sk_buff *` in tc and cgroup_skb, and `struct bpf_nf_ctx *` in netfilter.

| Rule | Hook | Arguments |
|---|---|---|
| `map` | `HOOK` | `(ctx, const KEY *key, const VALUE *value)` |
| `map`, `lookup:miss` or `lookup:any` | `HOOK_miss` | `(ctx, const KEY *key)` |
| `auto` lookup | `HOOK_MAP` | `(ctx, u32 site, const KEY *key, const VALUE *value)` |
| `auto` lookup miss | `HOOK_MAP_miss` | `(ctx, u32 site, const KEY *key)` |
| `update` | `HOOK_MAP_update` | `(ctx, u32 site, const KEY *key, const VALUE *value, u64 status)` |
| `delete` | `HOOK_MAP_delete` | `(ctx, u32 site, const KEY *key, u64 status)` |
| `push`, `pop`, `peek` | `HOOK_MAP_push`, `HOOK_MAP_pop`, `HOOK_MAP_peek` | `(ctx, u32 site, const VALUE *value, u64 status)` |
| a call on a map known only at run time (map-in-map or an indirect map pointer), or a lookup on an XSK map, sockmap or sockhash | `HOOK_any`, `HOOK_any_update`, `HOOK_any_delete`, `HOOK_any_push`, `HOOK_any_pop`, `HOOK_any_peek` | `(ctx, u64 info, const void *key, const void *value, const void *map)` |
| `entry` | `HOOK_entry` | `(ctx)` |
| `tail_calls` | `HOOK_tail_call` | `(ctx, u32 site, u32 index)` |
| `calls` | `HOOK_<name>`, such as `HOOK_bpf_fib_lookup` | `(ctx, u32 site, u64 ret)` or `(ctx, u32 site, const void *ret)`, with `arg` before `ret` for some callees; see [Observe helper and kernel-function calls](#observe-helper-and-kernel-function-calls) |
| `dispatch` | `HOOK` | as `HOOK_any`, for every site |

- A typed hook with `untrusted: true` in the [hooks file](#hooks-file) takes `const void *key` and `const void *value` instead of typed pointers, with their sizes in BTF decl tags when the bytes are plain data. Member filters such as `value->action` need `untrusted: false`; a sized pointer reads as `struct { u8 bytes[N]; }`, so `value->bytes[0]` selects its first byte, as on a static hook of a map without BTF.
- A devmap or devmap hash lookup gets a typed hook like a `BPF_F_RDONLY_PROG` map's, since the kernel makes those maps read-only to programs: untrusted, static with `static_untrusted`, or copied with `copy_read_only`. Its value is the target ifindex, followed by the attached program's ID when the value is 8 bytes.
- An update or delete on a sockmap or sockhash goes to `HOOK_any_update` or `HOOK_any_delete`, since its value is a socket.
- A `HOOK_any` hook gets a NULL `value` on a lookup miss or a delete, and a push, pop or peek on it gets a NULL `key`.

The longest suffix a rule appends limits the length of `hook`:

| The rule has | Longest suffix | `hook` length |
|---|---|---|
| `dispatch` (with any other keys), or `map` without misses | none | up to 127 bytes |
| `auto` | `_0` | up to 125 |
| `map` with `lookup:miss` or `lookup:any` | `_miss` | up to 122 |
| `entry`, or `pop` with `auto` | `_entry`, `_0_pop` | up to 121 |
| `push`, `peek`, `lookup:miss` or `lookup:any` with `auto` | `_0_push`, `_0_peek`, `_0_miss` | up to 120 |
| `update` or `delete` | `_0_update`, `_0_delete` | up to 118 |
| `tail_calls` | `_tail_call` | up to 117 |

A `calls` name does not count: a callee whose hook name would be longer than 127 bytes is skipped.
[lookup-site-injection.md](lookup-site-injection.md#automatic-selection) describes the full hook ABI, including the `info` bits.

### Hooks file

`--hooks-json FILE` lists the injected programs and their hooks, so a tracer knows what to attach to.
The file exists, with an empty `programs` list, before the target starts; an unwritable path stops `inject-run` before launch.
After each injected load, `inject-run` rewrites the whole file through a temporary file and a rename.
This happens before the target receives the new program fd, so every program the target can attach or run is already listed.
It also compares each generated hook with that load's `func_info`.
If the verifier removed a hook because it is unreachable, the file marks the hook instead of presenting a later attach refusal as an attach failure.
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

| Field | Meaning |
|---|---|
| `version` | 3. It changes only when a field changes meaning or is removed; new fields can appear. `--site` reads only version 3: a version 2 file lacks `site_param` and must be written again. |
| `programs` | One entry per injected load, in load order; a program loaded twice appears twice. Loads that fell back or were refused are not listed. |
| `refused` | The loads a rule matched that ended without hooks, each with `program`, `func`, `reason`, `cause` and `outcome`. `cause` is `sites` (the rule's [`sites`](#choose-sites-from-the-listing) refused the load), `stack` (the [stack audit](#stack-floor) was unavailable), `analysis` (the stack analysis cannot take the program), `verifier` (the verifier refused the trial load of the original program), `checker` (the [load-stream check](#load-stream-check) refused the rewrite), `retry` (the kernel refused the rewrite and the [retry](#refused-rewrites) loaded none), `loader_log` (the rewrite passes with a log of `inject-run`'s own but not with the loader's log buffer), `selector` (more than one rule matches the load) or `transform` (the load could not be rewritten). `outcome` is what happened to the load: `original_loaded`, `original_refused` (the kernel refused the original program as well) or `load_refused` (`inject-run` refused it: with `--fail-closed`, or for a `map` rule whose stack audit the kernel cannot give). Each such `BPF_PROG_LOAD` appears once, so a loader that repeats a refused load appears twice. Absent when there is none. |
| `program`, `func` | The kernel program name and the entry function. |
| `type` | `XDP`, `SchedCLS`, `SchedACT`, `CGroupSKB` or `Netfilter`. |
| `prog_id` | The loaded program's kernel ID, for `-p` or `BPF_PROG_GET_FD_BY_ID`. 0 if `inject-run` could not query it; the diagnostic says why. |
| `tag` | The loaded program's kernel tag in hex, as `bpftool prog` shows it. Capture `--site` compares it with the program it attaches to. Absent when `prog_id` is 0. |
| `build` | The listing fingerprint of the original program, as the [lookups file](#lookups-file) gives it for the same load. Absent if the listing failed. |
| `ctx_type` | The struct the hooks' `ctx` points to: `xdp_md`, `__sk_buff` or `bpf_nf_ctx`. |
| `hook_form.form` | `global` or `static`: the choice for hooks that would take untrusted pointers, even if the program has none. |
| `hook_form.reason` | `probe_arg_untrusted_supported`, `probe_arg_untrusted_unsupported`, `probe_inconclusive` or `config_static_untrusted_true`. |
| `hooks[].name` | The function to attach to. |
| `hooks[].kind` | `typed` (one map's hook; its key and value carry the map's types unless `untrusted` is set), `generic` (a `HOOK_any` hook), `entry`, `tail_call`, `call` or `dispatch`. |
| `hooks[].when` | The results that call it: `hit`, `miss` or `any` for lookups; `error` or `any` for other map calls; `any` for a call hook. A dispatch hook's `when` is its lookups'; its other map-call sites carry their own. |
| `hooks[].map` | The map of a `typed` hook. Generic and dispatch hooks give the map on each site. |
| `hooks[].call` | The callee of a `call` hook, such as `bpf_fib_lookup`. |
| `hooks[].arg_reg`, `arg_type`, `arg_size` | The `arg` parameter of a `call` hook: the callee's argument register (1 to 5), the struct name of what `arg` points to, and its size in bytes. `arg_type` is absent when `arg` is plain bytes; all three are absent when the hook has no `arg`. With `untrusted: true`, `arg_type` names the callee's struct, such as `bpf_ct_opts`, while the hook's `arg` is `const void *`, which a capture reads as bytes. |
| `hooks[].ret` | `scalar` (`u64 ret`) or `pointer` (`const void *ret`) on a `call` hook. |
| `hooks[].ret_type` | On a `pointer` call hook, the kernel struct or union `ret` points to, such as `nf_conn`; a capture reads `ret->member` through it. Absent when `ret` is untyped and compared with NULL only. |
| `hooks[].arg_reason` | On a `call` hook of a callee with a row in the call table that has no `arg` in this program: why, either more than one argument size among its sites or a size that is not a constant set in the call's basic block. Absent otherwise. |
| `hooks[].ret_size` | On a `scalar` call hook of a kernel function whose integer result is narrower than 8 bytes: the result's width in bytes. Only the low `ret_size` bytes of `ret` are the result. |
| `hooks[].ret_signed` | `true` when that narrow result is signed. Absent otherwise. |
| `stack` | The trial load's verifier accounting and the exact per-function floors used by this injection. |
| `hooks[].sites` | The calls that call the hook, in instruction order: `kind` (`lookup`, `update`, `delete`, `push`, `pop`, `peek`, `tail_call`, `call` or `entry`), `pc` (the `site` argument, or the low 32 bits of `info`), and `map`, `call` (the callee of a `call` site), `func`, `file`, `line`, `ctx_source`, `frame` and `floor` where known, `label`, the site's label in the [lookups file](#lookups-file), and `wrapper` (see [Stack floor](#stack-floor)). `ctx_source` is `entry`, `r6` through `r9`, or an aligned frame slot such as `fp-80`. `frame` owns the stack slots and `floor` is the value used for them. A dispatch hook lists the entry call first, as `pc` 4294967295. |
| `hooks[].untrusted` | The hook takes `arg:untrusted` pointers: its key and value are `const void *`. |
| `hooks[].copied` | The value is a stack copy. |
| `hooks[].static` | The hook is static; read every argument as a `u64`. |
| `hooks[].read_only` | A typed lookup hook on a `BPF_F_RDONLY_PROG` map. |
| `hooks[].site_param` | `true` when the hook has a `u32 site` parameter, which capture `--site` filters on: a `call` or `tail_call` hook, and a `typed` hook of an `auto` rule. Absent for `entry`, `generic` and `dispatch` hooks, which pass the site in `info`, and for the `typed` hook of a `map` rule without `auto`. |
| `hooks[].dead_in_this_load` | `true` when this generated hook is absent from the loaded program's `func_info`. Do not try to attach to it in this load. |
| `hooks[].dead_cause` | Why a dead hook was marked. Currently this says that the verifier removed the generated hook as unreachable in this load. |
| `hooks[].sites[].dead_in_this_load`, `dead_cause` | A site is dead only when every generated hook that reports that site is absent. For example, an absent miss hook does not make a site dead while its hit hook remains. |
| `skipped` | Map calls that `auto` did not instrument, call sites of `calls` that could not be hooked (reason starting with `call:`), sites a rule's `sites` left out (`not selected by the rule's sites`), and sites the [retry](#refused-rewrites) dropped (reason starting with `load:`), with the site fields and a `reason`. The requested sites of a retried load are those of `hooks` plus those dropped. |
| `skipped_maps` | The `maps` names of a `hook_prefix` rule that match no call the rule observes, each with `map` and `reason`. Absent when there is none. |
| `skipped_calls` | The `calls` names of a rule that are neither a helper nor a kernel function of the load, each with `name` and `reason`. A known name the program does not call is not listed. Absent when there is none. |
| `kernel_added_calls` | The `calls` names of a rule that the kernel may also call from instructions it adds to the program at load, after the rewrite, each with `name` and `reason`. Such a call has no `pc` and no hook, so the rule's call hook, which runs at the program's own call sites, does not see every call of it. The one such call is `bpf_skb_pull_data` in a tc program that may write packet data directly: the verifier puts `bpf_skb_pull_data(skb, 0)` in front of such a program, and it runs when the skb is cloned, for example a TCP segment that the local sender keeps for retransmission. The program's own calls of the callee keep their hooks. Absent when there is none. |
| `outside_premise` | `calls NAME, ...`: the calls of the original program that [the equivalence claim's premise](#equivalence-claim) rules out: the helpers and kernel functions it names, and the kernel functions that take a callback. The claim does not hold for this load. Hooks at its other calls work as usual. A kernel-function call that could not be named is listed as `a kernel function that could not be named`, because it may be one of them. Absent when the program calls none. |
| `not_reviewed` | `calls NAME, ...`: the kernel functions the original program calls whose implementation has not been checked against the premise, in call order; a call that could not be named is listed as `a kernel function that could not be named`. A receive-metadata function is listed as, for example, `bpf_xdp_metadata_rx_hash (the device's driver supplies the implementation)`, and a checked function defined elsewhere than where it was checked as `NAME (in MODULE)`, or as `NAME (in a module not named)` when the module's name could not be read. The claim is stated only for loads without this field. Hooks are placed as for any other load. Absent when every kernel function the program calls has been checked, or it calls none. A kernel function can be in both fields, such as `bpf_rcu_read_lock` or a call that could not be named. Neither field can be read before a load: the [lookups file](#lookups-file) does not have them. |
| `dead_check_error` | Present when one or more hook comparisons failed. Affected hooks, and any site they may report, remain unmarked; independently confirmed absent hooks and sites can still be marked. Consumers must not guess from an unmarked result. |

Treat a marked site as having no live observation point in this load, not as an attach failure.
The marks describe this program load only; a configuration change can make the same generated hook live on the next load.

### Lookups file

`--lookups-json FILE` lists every XDP, tc, cgroup_skb and netfilter program the target loads with BTF, whether or not a rule selects it.
Use it to write the rules for a run that injects; see [List the calls and load the ready rule](#list-the-calls-and-load-the-ready-rule).
The listing runs before any transform and does not change the load.
`inject-run` leaves out programs without BTF or `func_info`, or whose calls it cannot list, and reports them in the diagnostic.
It writes the file like the hooks file: the file exists before the target starts and is rewritten after each listed load.

This program looks up `sessions`, reads the clock twice, reads the NUMA node and takes a spin lock; it has no line info, so the labels give instruction slots:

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

Under `inject-run` each program also has a `stack` block, as in the hooks file, and each site its `frame` and `floor`.

| Field | Meaning |
|---|---|
| `version` | 4. It changes only when a field changes meaning or is removed; new fields can appear. `--list-maps --lookups-json` reads versions 1 to 4. |
| `build` | The listing fingerprint: a SHA-256 over the instructions as the loader passed them (map fds zeroed, map-value offsets kept), the name and type of each map reference, every site with its label, and the BTF functions with their instruction ranges. A rebuilt program, another kernel, a loader that relocates differently per load, or a listing by another version of bpf-ninja gives another fingerprint. |
| `maps` | Every map the program references. Maps with lookups come first, in the order of their first lookup, with each lookup's `pc` in `sites`. The others follow by name. `ops` lists the ops called on each map. |
| `lookups` | The lookup calls, with the fields of a hooks-file site. |
| `calls` | Every lookup, per-CPU lookup, update, delete, push, pop and peek call, with the op as `kind`. |
| `callees` | Every helper and kernel function the program calls, other than the map helpers and `bpf_tail_call`: `kind` is `helper` or `kfunc`, `module` the fd-array offset of a module's kernel function, `ret` the result (`scalar`, `pointer` or `void`), `ret_type` the struct or union a pointer result points to when it is known, and `sites` the `pc` of each call. A callee without a `reason` may be named in `calls`. `typed` is true when its hook takes a typed `arg` in this program: a row with `arg` and an integer result, whose sites agree on one constant size. It is computed over every site, before a rule's `sites` or stack limits. The others get the result-only hook, or a `const void *arg` with a pointer result. Any other callee has a `reason` that says why it is never hooked, such as a callback, a lock, a call that does not return or returns nothing, a call the verifier rewrites, a pointer kind without a kernel test, or a kernel function whose prototype is not in the kernel BTF at hand. |
| `call_sites` | The calls of `callees`, with `kind` `call` and the callee in `call`. A site of a callee that may be named has the `reason` a rule naming it would see. |
| `tail_calls` | The `bpf_tail_call` sites. |
| `label` on every site | A name for the site: `NAME@FUNC:LINE`, or `NAME@FUNC+SLOT` without line info, where SLOT counts instruction slots from the function's first instruction. NAME is the map of a lookup (`(any)` for a map known only at run time), `MAP/OP` for another map call, such as `flows/update`, the callee of a call, or `tail_call`. When several sites share a label, every one of them gets `#1`, `#2`, ... in `pc` order, so the label without the suffix names them all. |
| `reason` on a lookup or call | `auto` would skip it, unless it also has `"generic": true`, which means `auto` sends it to the generic hook. A site without a reason passed discovery and has a usable frame floor; whether its slots fit is decided only when `auto` selects (see [Map listing of a running program](#map-listing-of-a-running-program)). |
| `ctx_source` on a lookup or call | The proven source used to initialize the site's frame: `entry`, `r6` through `r9`, or an aligned slot such as `fp-80`. It is omitted when no source was proven. |
| `frame`, `floor` on a lookup or call | The function frame that owns the site and the floor used to place its spill slots. |
| `stack` | The trial load's verifier accounting. A function with `skip_reason` is not instrumented, and when it is the entry function the whole program is not; see [Stack floor](#stack-floor). `dead` means the verifier omitted that function from this load. When `source` is `verifier`, every lookup or call in a function with either mark, or missing from `functions`, has the reason `stack floor unavailable for this function` and no `generic`: `auto` skips it, even where the generic hook could take it. When the stack audit failed (an offloaded program, an indirect jump, a failed trial load or an error of the analysis), `source` is `unavailable` and `error` gives the cause, and every lookup and call has the reason `stack audit unavailable` and no `generic`, whatever the cause; the load then ends as [When the kernel refuses a rewrite](#when-the-kernel-refuses-a-rewrite) says, and the hooks file's `refused` gives its `cause` (`stack`, `analysis` or `verifier`). |
| `rule` | A ready rule written with `hook_prefix`, whose `program` is the entry function name (see [Limits](#limits) for when such a selector does not match; a rule that matches nothing prints nothing). It names every named map with a call of a listed op, each such op as `op:any`, the callees without a `reason` in `calls`, `entry`, and `tail_calls` when the program calls `bpf_tail_call`. It never sets `dispatch`. Absent when it would name nothing. Delete names to observe less; a missing or empty list hooks nothing of its kind. |

`--lookups-kinds` picks the kinds that `callees`, `call_sites`, `tail_calls` and `rule` cover: `lookups` (lookup ops), `map_calls` (the other map ops), `helpers`, `kfuncs`, `tail_calls` and `entry`.
`maps`, `lookups` and `calls` are always written.
With `--lookups-kinds lookups` alone, `rule` is the `hook` rule that instruments the lookups on every named map, and the new arrays are left out.

A program loaded twice is listed twice.

### Map listing of a running program

`bpf-ninja -p ID --list-progs --list-maps` shows the functions of a loaded program, the functions each one calls, and every map it uses, with the op and source line.
With `--lookups-json`, it also reads the file `inject-run` wrote for the same load and marks, for each call, whether `auto` skips it before checking stack capacity:

```sh
bpf-ninja inject-run --lookups-json lookups.json -- ./loader &
bpf-ninja -p "$PROG_ID" --list-progs --list-maps --lookups-json lookups.json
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

- Each `map` line gives the map's name and type, the op, and the source line of the call, or of the map load when the op is unknown.
- `✓ injectable` marks a call `auto` does not skip at discovery or for a missing floor, with `(generic hook)` when it goes to the generic hook.
  `✗` gives the reason `auto` skips it, such as `✗ stack floor unavailable for this function` for a call in a function the trial load gives no usable floor, or `✗ stack audit unavailable` when the trial load failed, and `? not in the lookups file` means no load-time call matched.
  Without `--lookups-json` there is no status column and no `pc`.
- The status reports discovery and the frame floors of the trial load. It does not check stack capacity, such as whether a site's spill slots or the entry's context slot fit below the floor, so `✓ injectable` is not a promise.
  The final selection is `auto`'s, which can still skip a site for stack capacity, listed in the hooks file's `skipped`, or refuse the whole program, logged as `injection skipped`.
- In parentheses, `inlined` marks an array lookup the verifier inlined, and `pc` is the load-time index the lookups and hooks files use.
- A tail call or redirect shows the program it reaches (`→ prog 3`), with or without `--lookups-json`.
  A reached program's line names the maps and keys that reach it, such as `(tail call: jmp[0-1], alt[7])`.

The listing reads the translated instructions the kernel keeps, so it needs root.
There the verifier has replaced map helpers with calls to the map's own functions, whose kernel symbols give the op.
Without access to kernel addresses (`kptr_restrict`), the op shows as `ref`.
Each use is matched, in order, to the load-time call with the same op, map, function, file and line.
The program is found by its entry function; a program loaded more than once uses its last load.
With `--json`, each program gets a `maps` list of functions with their `calls`, `callbacks` and `uses`.
A use's `pc` there indexes the translated instructions, and its `site` and `reason` come from the lookups file.

## Diagnostics and failures

By default `inject-run` fails open for transformation, metadata, BTF-load, substituted kernel-load, and checker failures: a rejected transform loads unchanged.
If the checker is not applicable, the substituted program loads without validation by default.
Diagnostics go to stderr:

| Diagnostic | Meaning |
|---|---|
| `program "P": untrusted hook form F (REASON)` | The hook form chosen for a matched load. |
| `program "P": checker accepted sites=N hooks=N floor=N` | The assembled substituted stream passed the load-stream checker. |
| `program "P": checker not applicable: REASON; load not validated` | The checker cannot pair this stream. The substituted load proceeds unchecked by default; `--fail-closed` returns `EPERM`; with `--validate-regions` the load ends as after a checker rejection. |
| `program "P": injection skipped: checker rejected the transform: ERR; probe was not installed; attempted ...` | The stream could not be read or decoded, or the checker rejected it. The original program is retried by default; `--fail-closed` returns `EPERM`. |
| `program "P": region validator validated windows=N time=Tus` | Follows the checker line with `--validate-regions`: the [region validator](#region-validator) validated the N windows of the rewrite in T microseconds. |
| `program "P": injection skipped: region validator rejected the transform: ERR; probe was not installed; attempted ...` | The region validator did not validate the rewrite, failed or timed out, the checker could not be applied to the rewrite, or the instructions changed in the tracee while they were validated; ERR names the failed stage, or the window with its rule and reason, or the other cause. The load ends as after a checker rejection. |
| `program "P": injected hook "H" (...), tracee fd N` | The rewritten program loaded. The line names each hook with its map and site PCs, then each skipped site, `maps` name and `calls` name and why. After a [jump sequence limit](#jump-sequence-limit) retry it ends with `, lookup branches miss-first`. |
| `program "P": hook "H" observes only the result of C: REASON` | Follows the injected line for each call hook whose callee has a row with `arg` but gets the result-only hook in this program; REASON is the hook's `arg_reason` in the [hooks file](#hooks-file). |
| `program "P": outside the theorem's premise: calls NAME, ...` | Follows the injected line for a load with `outside_premise` in the [hooks file](#hooks-file). |
| `program "P": kernel functions without a review record: calls NAME, ...` | Follows the injected line for a load with `not_reviewed`. |
| `site pc N (map M) is dead in this load: CAUSE` | The verifier removed every hook of this site in the load just listed; see `dead_in_this_load` in the [hooks file](#hooks-file). |
| `program "P": stack depth unavailable: ERR` | The [stack audit](#stack-floor) failed; the load ends as [When the kernel refuses a rewrite](#when-the-kernel-refuses-a-rewrite) says. |
| `program "P": ...: verifier jump sequence limit: ...; retrying with lookup misses first` | The verifier refused the rewritten program with `The sequence of N jumps is too complex`; see [Jump sequence limit](#jump-sequence-limit). |
| `program "P": ERR with the loader's verifier log; trying the rewrite with a log of its own` | The kernel answered `ENOSPC` to the rewritten program while writing the loader's verifier log, which it also does when only the log does not fit. `inject-run` loads the rewrite once more with a log buffer of its own to tell the two apart. |
| `program "P": transformed PROG_LOAD: ERR; retrying with fewer sites` | The kernel refused the rewritten program; see [Refused rewrites](#refused-rewrites). After the trial of the row above, the line starts with `trial PROG_LOAD:` instead. |
| `program "P": N sites requested, K kept after T trial loads (budget 24, U used before); dropped pc A: REASON; ...` | The retry's result: the hooked sites the retry may drop (not a lookup the rule selects with `map`, nor the dispatch entry), the sites the loaded rewrite hooks, and each dropped site with its reason. |
| `program "P": N sites requested, no rewrite loaded after T trial loads (budget 24, U used before); the original program loads` | The retry found no rewrite the kernel accepts, or the one it kept was refused when loaded. The original program loads; with `--fail-closed` the line ends with `the load is refused (--fail-closed)` instead. |
| `program "P": injection skipped: ERR[; attempted ...]` | A read, metadata, transform or BTF-load error, or no rewrite loaded, not even after the retry. After a rejection the line names the hooks it attempted. |
| `bpf command N: injection skipped: ERR` | `inject-run` could not read or accept the arguments of a `BPF_BTF_LOAD` or `BPF_PROG_LOAD` call, for example a matched load without BTF, or two rules match the same load (`ambiguous program selectors`). |
| `global arg:untrusted probe inconclusive: ERR` | The probe failed for a reason other than the tag. The global form is kept. |
| `program "P": lookup discovery skipped: ERR` or `failed: ERR` | `--lookups-json` could not list this program. |
| `program "P": cannot query program ID: ERR` | The hooks file lists the program with `prog_id` 0. Captures are not told about the load. |
| `capture pid N follows [HOOKS]`, `capture pid N disconnected` | A capture that follows these hooks subscribed to this run's loads, or went away. |
| `program "P" (id=N): held the load T for H of C following captures` | The load was announced to C captures that follow one of its hooks; H confirmed their observers before the loader resumed. `T` uses Go duration syntax, such as `42ms` or `1.001s`. |
| `capture pid N did not confirm its observers on program id=M within 1s; ...` | The load continued at the deadline and the connection was closed. If the capture reconnects, the next load waits up to one second for it again. |
| `refused a capture: ERR`, `refused capture pid N: ERR` | The peer does not run as root, or speaks another protocol version. |
| `captures cannot follow this run's loads: ERR` | All 32 sockets are taken by other `inject-run` processes in this network namespace. Captures then find this run's programs by polling. |
| `program "P": map "M" types from ELF sha256 ...: key "K", value "V"` | `map_btf` supplied these types. |

When no rewrite loads, `inject-run` retries the original syscall with its original arguments.
It also retries the original syscall after a checker read, decode, or validation failure.
It does not retry with another hook form; the only other rewrites it tries are the one in [Jump sequence limit](#jump-sequence-limit) and those with fewer sites in [Refused rewrites](#refused-rewrites).
The loader's verifier log buffer can still hold the log of the attempted load.
After an inconclusive probe, a rejection with `EINVAL`, `EOPNOTSUPP` or `EACCES` of a program with untrusted hooks adds a hint.
The hint always suggests `"static_untrusted": true`; for a read-only map's lookup hook it also offers `"copy_read_only": true` as an alternative.
A target that exits successfully has not necessarily been injected; check the diagnostic or the hooks file.

### Jump sequence limit

The verifier keeps at most 8192 branches pending on one path.
The rewrite tests each lookup's result before its hooks, which keeps one more branch pending until the verifier returns to it.
By default the hit follows that test and the miss waits, which costs nothing where the program goes on after a miss, but leaves one more pending branch per site, and per loop iteration, where the program goes on after a hit.
A program close to the limit, such as LoxiLB's `tc_packet_func_fw`, then fails with `The sequence of 8193 jumps is too complex`.

When the rewritten load of a program with hit or `any` lookup hooks fails, `inject-run` loads it once more with a verifier log of its own, without touching the loader's log, to read why.
If the reason is this limit, it rewrites the program with every lookup's miss following the test and the hit waiting, and loads that; the loader's log buffer then holds that load's log.
The miss-first layout has the opposite cost, so it is only the fallback.
A refused load binds no map, so the earlier attempts leave nothing behind.
If the second layout fails as well, the load continues as any refused rewrite does; see [Refused rewrites](#refused-rewrites).

### Refused rewrites

When the kernel refuses the rewritten program, `inject-run` looks for a smaller rewrite that loads, with trial loads that carry a verifier log of their own and close the program they loaded.
It is a bounded heuristic, not a search for the one site at fault: a kernel may refuse two sites together and accept each alone.

1. The sites it may drop are those the refused rewrite hooked, except a lookup the rule selects explicitly with `map`: lookups first, then the other map calls, tail calls, callees with a typed row, result-only hooks of helpers (scalar, then pointer) and of kernel functions (scalar, then pointer), by pc within each kind.
   The entry hook is never dropped.
2. The base, the rewrite without any of those sites, is loaded first. If the kernel refuses it, the original program loads, or with `--fail-closed` the load fails with `EPERM`.
   When the base hooks nothing, as for a rule without `entry` and without a `map` lookup, the base is the original program: it is not loaded and does not count against the budget, and the search starts from it.
3. Otherwise it keeps the longest prefix of the sites that loads with the sites kept so far (by bisection), drops the next site, tries the other sites of that site's hook together and then each alone, and then tries the kept sites plus the rest, until no site is left.
4. A site is dropped only after a trial in which it was the one site added to sites that loaded. Its reason is `load: refused in this combination (the kept sites plus this one): MESSAGE`, with the verifier's last message, or the errno where no log was read. It says nothing about the site on its own. A trial whose rewrite the transform itself refuses, for example because it would pass the kernel's 256 functions, counts as refused.
5. Every trial, and the repeated load of [Jump sequence limit](#jump-sequence-limit), count against a budget of 24 verifications per program load. The miss-first rewrite of that section and the final load of the kept rewrite do not, so a refused load takes at most 26 verifications beyond the first rewrite. When the budget is used up, the sites not kept by then are dropped with `load: not kept: the budget of 24 trial loads was used up`.
6. The last rewrite a trial accepted is loaded exactly as it was tried: the same sites, instructions and metadata, never a combination no trial loaded. If the kernel still refuses it, the original program loads, or the load fails with `EPERM` under `--fail-closed`.
   A trial that fails other than by the kernel's refusal, for example because the load-time checker refuses its rewrite, ends the retry the same way, even when an earlier trial passed.
   When the loader asked for a verifier log and the rewrite failed with `ENOSPC`, the kernel may have put that errno in place of the verifier's refusal, so the rewrite is loaded once more with a log of `inject-run`'s own, counted in the budget. If that load is refused, the retry runs on its refusal. If it passes, the loader's log buffer is too small for the rewrite: the original program loads with the loader's log (the `refused` cause `loader_log`), and on 6.4 and later the kernel may refuse that load with `ENOSPC` as well. A log the loader asks for only in the common attribute of Linux 7.3 is not read.

`--fail-closed` refuses the load only when no rewrite loads; dropped sites are accepted as skipped sites are.
stderr names the requested and the kept sites and each dropped site with its reason, and the hooks file lists the dropped sites in `skipped`.

With `--fail-closed`:

- a matched program that cannot be injected gets `EPERM`;
- so does a `BPF_BTF_LOAD` or `BPF_PROG_LOAD` call whose arguments `inject-run` cannot read, since it cannot tell whether the call matches;
- unmatched programs still load unchanged.

### Load-stream check

`inject-run` labels the original decoded instructions, derives hook ranges and plan-based site targets after transformation, and marshals the result.
After allocating the substituted `bpf_attr` and instruction buffer in the tracee, it reads back the exact byte range named by `attr.insns` and `insn_cnt`.
It decodes and checks that byte range immediately before resuming the stopped thread for `BPF_PROG_LOAD`.
No option is needed to enable this check.

The check establishes that the bytes read at that moment satisfy `pkg/injectcheck` under the trial load's per-function floors and plan-derived site targets.
It does not freeze tracee memory, so a sibling thread can still mutate the instruction buffer after the read and before the kernel copies it.
It also does not establish kernel acceptance, BTF meaning, fd identity, verifier correctness, JIT correctness, or behavior of externally attached observers.

The checker cannot pair an indirect `callx` instruction with its target.
`inject.BuildLookupTargets` therefore returns `inject.ErrCheckerNotApplicable` for a matched transformed stream containing `callx`.
By default `inject-run` reports `checker not applicable: cannot pair indirect callx at instruction N; load not validated` and loads the substituted stream unchecked, preserving programs such as Kmesh that use indirect BPF calls.
With `--fail-closed`, it refuses that load with `EPERM`.
With `--validate-regions` and without `--fail-closed`, the rewrite cannot be validated, so the original program loads instead; see [Region validator](#region-validator).

A program with an indirect jump (`BPF_JA|BPF_X`) is not rewritten.
Its jump table holds instruction indexes of the original program, and the table is frozen before the load, so inserted instructions would send the jump to the wrong place.
`inject-run` skips the trial load too, because a successful load binds the table for good.
It then loads the original program, even under an explicit rule, or refuses with `EPERM` under `--fail-closed`.

In both modes:

- an invalid configuration fails before the target starts;
- a broken ptrace stop sequence, a failed register restore or a failed scratch cleanup is fatal, and `inject-run` kills and reaps the target;
- SIGINT or SIGTERM sent to `inject-run` kills the target instead of being forwarded to it;
- the kernel kills the target if the tracing thread dies (`PTRACE_O_EXITKILL`).

### Region validator

`--validate-regions` adds a second check to each rewrite the load-stream checker accepted, by the region validator of [`tools/regionval`](../../tools/regionval/README.md), which the `bpf-ninja` binary contains as `bpf-ninja regionval`.
The validator decides for each window of inserted instructions whether it keeps the original program's behaviour and whether the hooks at map lookups get the lookup's key and value.
Right before the rewrite is loaded, `inject-run` writes the original and the rewritten instructions it checked, both programs' function records, the rewrite's BTF, the stack floors the rewrite used and the instruction correspondence to a capture file in a new private temporary directory, runs the running `bpf-ninja` image (`/proc/self/exe`) as `bpf-ninja regionval --no-async-preempt-off FILE`, and removes the directory.
Only the user `inject-run` runs as can read and write that directory.
A `bpf-ninja` file replaced during the run does not change the validator.
The validator shares no code with the rewriter or the checker.
After the validator returns, `inject-run` reads the instructions from the tracee again and rejects the rewrite if they changed; a thread of the loader can still change them after that read, and the function and line records are not read again.

- A validated rewrite loads, and stderr shows `region validator validated windows=N time=Tus` after the checker line.
- A rewrite the validator does not validate ends the load as a checker rejection does: the original program loads, or with `--fail-closed` the load is refused with `EPERM`. The same holds when the validator exits with an error, prints something other than its result, or runs longer than 5 seconds. The hooks file lists the load in `refused` with cause `checker`.
- The validator is sound, not complete: it may not validate a correct rewrite, for example one whose inserted code it cannot split into windows. Such a load falls back as well.
- Only the rewrite sent to the kernel is validated, also after the [jump sequence limit](#jump-sequence-limit) retry and the [retry with fewer sites](#refused-rewrites); trial loads are not.
- A rewrite the checker cannot be applied to, one with an indirect call (`callx`), cannot be validated, so it ends as a checker rejection too. Without `--validate-regions` such a rewrite loads unchecked, as [Load-stream check](#load-stream-check) describes.

Each validated load costs one validator run, which grows with the number of windows.
In load-only tests of 20 rewrites of XDP and tc programs with 4 to 9 windows each, it took a median of 9 to 10 ms and at most 20 ms per load; on saved rewrites with up to 149 windows the validation itself took at most about 130 ms.

## Syscall stops

By default `inject-run` installs a seccomp filter in the target when its first syscall returns, not counting `execve`, `execveat` and `rt_sigreturn`.
The target then stops only on native `bpf(2)` with `BPF_PROG_LOAD` or `BPF_BTF_LOAD`, also when the command carries the `BPF_COMMON_ATTRS` flag of Linux 7.3.
Other `bpf(2)` commands, such as map operations, and every other syscall run without a stop.
With `--stop-every-syscall`, or where the filter cannot be used, the target stops at the entry and exit of every syscall of every thread instead.
Each of those stops costs the target about 12 to 14 µs, so a target that makes many syscalls, such as one that updates maps in a loop, runs much slower; what is injected is the same in both modes.

`inject-run` logs `inject-run: stopping only on bpf()` when the filter is in place.
It stops on every syscall instead, and logs `inject-run: stopping on every syscall: REASON`, when:

- the target already runs under seccomp (`Seccomp` in `/proc/PID/status` is not 0), for example with a filter inherited from a container runtime or a systemd unit, which could kill or refuse the call that adds the filter;
- `seccomp(2)` refuses the filter, for example with `EACCES` because the target lacks `CAP_SYS_ADMIN` (`inject-run` never sets `no_new_privs`), or with `EINVAL` or `ENOSYS`, as on a kernel without seccomp filter support;
- the target's seccomp mode cannot be read from `/proc/PID/status`;
- the target's first syscall comes from a process that is not native x86-64 or from a thread that is not alone.

The filter is never removed and child processes inherit it, and a `SECCOMP_RET_TRACE` with no tracer fails `bpf(2)` with `ENOSYS`.
So with the filter `inject-run` traces every child process, without instrumenting it, until it exits, also after the target has exited.
`inject-run` then returns when the last of them exits, with the target's status, as `strace -f` does.
If any are still running when the target exits, it logs `inject-run: target exited with status N; waiting for M child processes (PIDs ...); interrupt to kill them`.
A loader that leaves a daemon behind therefore keeps `inject-run` waiting; use `--stop-every-syscall` to let the daemon outlive `inject-run`.
A child created with `clone(CLONE_UNTRACED)` is not traced, so it carries the filter without a tracer, and its program and BTF loads, and those of anything it executes, fail with `ENOSYS`.
This is what differs for the target:

| | Filter (default) | Every syscall |
|---|---|---|
| Stops | program and BTF loads | entry and exit of every syscall |
| Child processes (fork, vfork, clone without `CLONE_THREAD`) | traced and kept running, never instrumented | not traced (a clone without `CLONE_THREAD` is detached at its first stop) |
| Child processes still running when the target process exits | still traced; `inject-run` returns the target's status when the last of them exits | keep running; `inject-run` returns at once |
| Child processes created with `CLONE_UNTRACED` | program and BTF loads fail with `ENOSYS` | unchanged |
| `strace` or `gdb` attach | refused for the target and its child processes | refused for the target |
| `SIGSTOP` | the target and its child processes stay stopped (`State` `t`) until `SIGCONT` | the target stays stopped (`State` `t`) until `SIGCONT`; child processes stop as usual |
| `Seccomp` in `/proc/self/status` | 2; `prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT)` fails with `EINVAL`; `no_new_privs` is not set | unchanged |
| A load that the target's own seccomp filter denies or sends to a listener | not seen: nothing is logged or injected | seen before the filter runs |

In both modes, cancelling or killing `inject-run` kills the target, and with the filter its child processes too, also those still running after the target exited.

## Equivalence claim

A rewritten program that the kernel accepts gives the same return value, packet and map effects as the original program, for the same inputs and state.
The claim assumes that the original program's behaviour does not depend on its own compiled code, on counters that inserted instructions advance, on program code that a callee runs or registers, or on time. In detail:

- The original calls no helper that returns code addresses, a call stack or branch records to the program (`bpf_get_stack`, `bpf_get_stackid`, `bpf_get_task_stack`, `bpf_get_branch_snapshot`, `bpf_get_func_ip`, `bpf_read_branch_records`), returns a perf counter to it (`bpf_perf_event_read`, `bpf_perf_event_read_value`, `bpf_perf_prog_read_value`), calls back into or registers a subprogram of the same program (`bpf_for_each_map_elem`, `bpf_loop`, `bpf_find_vma`, `bpf_user_ringbuf_drain`, `bpf_timer_set_callback`), or takes or releases a lock the verifier tracks (`bpf_spin_lock`, `bpf_spin_unlock`).
  Helpers that only cause other programs to run, such as `bpf_tail_call`, a sockmap update, `bpf_clone_redirect` or a hash computed through a flow dissector program, and helpers that take and release a lock inside the call are within the premise.
- The original calls no kernel function that takes a callback (a parameter that points to a function prototype), and none of these: the lock and critical-section functions (`bpf_res_spin_lock*`, `bpf_res_spin_unlock*`, `bpf_preempt_disable`, `bpf_preempt_enable`, `bpf_rcu_read_lock`, `bpf_rcu_read_unlock`, `bpf_local_irq_save`, `bpf_local_irq_restore`), the callback registrations (`bpf_rbtree_add_impl`, `bpf_wq_set_callback`, `bpf_wq_set_callback_impl`, `bpf_task_work_schedule_signal`, `bpf_task_work_schedule_resume` and their `_impl`), `bpf_throw`, the iterators (`bpf_iter_*_new`, `_next`, `_destroy`), the functions the verifier lets run with a lock held (`bpf_list_*`, `bpf_rbtree_*`, `bpf_refcount_acquire_impl`, `bpf_stream_*`, `bpf_arena_*_pages`), allocation (`bpf_obj_new_impl`, `bpf_percpu_obj_new_impl`, `bpf_obj_drop_impl`, `bpf_percpu_obj_drop_impl`), the casts `bpf_cast_to_kern_ctx` and `bpf_rdonly_cast`, and `bpf_session_cookie`, `bpf_session_is_return` and `__bpf_trap`.
  Kernel functions that return nothing, such as `bpf_ct_release`, are within the premise, although `calls` cannot hook them.
- Seven helpers depend on the program's code or on counters only in how they are used, which a call does not show, so the premise states their use:
  the program does not hand `bpf_probe_read_kernel`, `bpf_probe_read_kernel_str`, `bpf_snprintf`, `bpf_snprintf_btf`, `bpf_trace_printk` or `bpf_trace_vprintk` an address of its own code or of the kernel stack;
  and the records it sends with `bpf_perf_event_output`, `bpf_trace_printk` and `bpf_trace_vprintk` are compared without the fields the consumer adds to them (stacks, counters, time).
- The program does not observe its stack or task memory through typed task or per-CPU pointers.
- The program does not store pointers to its own code or stack into a map, the packet or an output record: the address of a subprogram (`ld_imm64` of a function), or, in a subprogram, the distance from its frame to a caller's frame, which the reserved slots change. Both need `CAP_PERFMON`.
- The stack slots the tool reserves lie below every access the original program makes; the [stack audit](#stack-floor) checks this before every rewrite.
- The same inputs and state include concurrent updates by other programs and by user space, and the random number stream. Time is not part of them: the clock helpers stay callable and may return other values.
- The verifier treats both programs alike where it rewrites calls (fast-call patterns, hidden arguments).
- Every kernel function the program calls has been checked against the premise.
  A review record is keyed by the function's name and by the kernel BTF that defines it: vmlinux, or the module whose BTF the load passes, under the name the kernel gives that module. A call counts as checked only when both match.
  This establishes which BTF definition the call names, not which code runs: the kernel checks the call against that BTF, then finds the function's address by its global name, in vmlinux first and then in the loaded modules, the most recently loaded first. So the premise also assumes that no other loaded module defines a symbol of that name.
  Checked today are `bpf_xdp_ct_lookup`, `bpf_skb_ct_lookup` and `bpf_ct_release`, in vmlinux and in the `nf_conntrack` module.
  The XDP receive-metadata functions are not, because the verifier substitutes the driver's own function for them, and a driver's function can run other code; `not_reviewed` says so next to their names. `inject-run` does not name the driver.

`inject-run` reports a load outside the premise in two fields of the [hooks file](#hooks-file), and in a log line each:

- `outside_premise` names the calls the premise rules out (`program "P": outside the theorem's premise: calls NAME, ...`). The claim does not hold for the load.
- `not_reviewed` names the kernel functions not checked against the premise (`program "P": kernel functions without a review record: calls NAME, ...`). The claim is not stated for the load.

Neither changes where hooks go. The use of the seven helpers above and a stored code or stack address are not detected.

## Limits

- `inject-run` instruments only the launched process and its threads.
  With the filter it keeps child processes running without instrumenting them, and waits for them after the target exits; with `--stop-every-syscall` it does not trace them (see [Syscall stops](#syscall-stops)).
  With the filter, a child created with `CLONE_UNTRACED` cannot load programs or BTF (`ENOSYS`).
  `inject-run` cannot attach to a running process.
- Sibling threads keep running while the loading thread is stopped.
  The checker reads the substituted stream immediately before resuming the loading thread, but it does not stop a sibling from changing that buffer afterward.
  Do not use `inject-run` with loaders that change load buffers, replace referenced fds, unshare fd tables or exec while another thread loads a program.
- `inject-run` forwards ordinary signals outside syscall replay.
  The target and followed child processes stay stopped on `SIGSTOP` (`State` shows `t`, tracing stop) until `SIGCONT`, except a thread in syscall replay, which finishes the replay and runs on.
  It does not fully support seccomp tracing and notification, or uncatchable signals during replay; another unexpected stop during replay ends supervision.
- `inject-run` handles only native x86-64 `bpf(2)` calls.
  Compat and x32 calls pass through without injection.
- `inject-run` can rewrite only XDP, tc (`SchedCLS`, `SchedACT`), cgroup_skb (`CGroupSKB`) and netfilter (`Netfilter`) programs loaded with BTF and `func_info`.
  In cgroup_skb and netfilter programs the packet starts at the network header, so `--func` records have no Ethernet header.
  A loader without `CAP_BPF` cannot load BTF, so `inject-run` skips its cgroup_skb programs: they load unchanged, or, when a rule matches the load, are refused with `--fail-closed`.
- It instruments map calls in the entry function and in called subprograms whose BTF parameter, callers and held context value can all be proved, and in `bpf_loop` and `bpf_for_each_map_elem` callbacks that the entry function passes a pointer into its own frame, at the same offset at every call.
  Such a callback loads the context from the entry's context slot through that pointer on entry, and its sites report `ctx_source` `callback:r2:fp-104`: the register the callback receives the pointer in, and the pointer's offset in the entry frame.
  A callback site's hook takes untrusted pointers unless its key, and an update's value, are the callback's own stack (see [Load on kernels without `arg:untrusted`](#load-on-kernels-without-arguntrusted)).
  Other callbacks and unproved sites remain skipped.
  A static function without a held context gets one passed down from the entry: it stores the context into its context slot on entry, from its own proved context parameter, or from an argument register that it never reads before writing it and that every direct call to it first loads from the caller's context slot, the entry's or that of another such function.
  Its sites report `ctx_source` `pass:r5@120,saved-r1@40`: the register and decoded start index of the site's function and of each function above it, `saved-` marking one that saves its own parameter.
  The kernel does not check the context a generated static hook receives, so these proofs and the checker are what stand behind it.
  One rule applies per program.
- A function-name selector uses the BTF `inject-run` saw the loader load.
  It may not match when the BTF fd was duplicated, inherited, passed in from outside, or evicted from the 64 MiB cache.
  Use the kernel program name then.
- `inject-run` rewrites only loads that use 8-byte `func_info` and 16-byte `line_info` records, with input buffers of at most 16 MiB each and an attr of at most 4096 bytes, and without kernel-side CO-RE records, map references by fd-array index, tokens, signatures or other unknown extensions.
  Another load that a rule matches loads unchanged, or is refused with `--fail-closed`. One that no rule matches loads unchanged; with `--lookups-json` it is logged as `lookup discovery skipped` and left out of the listing.
  An fd array of module BTF for kernel-function calls passes through unchanged.
- An offloaded XDP program (loaded with `prog_ifindex` and without `BPF_F_XDP_DEV_BOUND_ONLY`) gets no hooks: its trial load reports no stack depth, so every site has the reason `stack audit unavailable`. A device-bound program that the host runs is hooked like any other; see [XDP receive metadata](#xdp-receive-metadata).
- A program with an indirect jump (`BPF_JA|BPF_X`) is never rewritten, so its sites are not observed and it does not appear in `--lookups-json`.
- A program that a rule matches or `--lookups-json` discovers, and that references a `BPF_MAP_TYPE_INSN_ARRAY` map without an indirect jump, fails to load under `inject-run`, even when failing open.
  A successful trial load binds the array, so the loads that follow get `EBUSY`; the loader may report a different final error after retrying.
- A rule's `sites` is bound to one listing fingerprint. A program loaded in several builds under one name is narrowed by names, not by sites. Source calls the compiler merged into one instruction are one site.
- Calls that are never hooked, each listed with its reason: the callees on the deny list of [Observe helper and kernel-function calls](#observe-helper-and-kernel-function-calls), since inserted code would change what they report or the verifier treats them specially; a call right before or after another call, or at the start of its function, where the validators could not tell inserted code from the original; a kernel-function call that cannot be named through the kernel or module BTF; and a tail call that succeeds, which does not return.
- The rewrite's equivalence to the original program holds under the premise of [Equivalence claim](#equivalence-claim). A program outside it still gets hooks at its other calls, and the hooks file names the calls in `outside_premise` and `not_reviewed`.
- A result-only call hook sees no arguments; arguments are captured only for the callees with a row. Its pointer result is seen as NULL or not NULL, unless the hook has a `ret_type`, through which a capture reads the fields its condition names; the pointer itself is never recorded.
- A kernel function's result narrower than 8 bytes fills only the low `ret_size` bytes of `ret`. An 8-byte result compares unsigned.
- The region validator treats a kernel-function call as reading r1 to r5, and the load-time checker does not see kernel-function names: the deny list for kernel functions is enforced by the transformer alone.
- The integration tests use a Go loader built on cilium/ebpf.
  C and libbpf loaders go through the same syscall path but have no integration test.

[bpf-syscall-hook-design.md](bpf-syscall-hook-design.md#remaining-work) lists the work needed to lift these limits.

## Kernel requirements

| Need | For | Kernel |
|---|---|---|
| `PTRACE_GET_SYSCALL_INFO` | `inject-run` itself | 5.3 or newer |
| seccomp filters (`CONFIG_SECCOMP_FILTER`) | stopping only on loads | without them, `inject-run` stops on every syscall |
| `arg:untrusted` on global functions | the global form of untrusted hooks | 6.18 or newer in CI; older kernels get static hooks automatically |
| static BPF functions | static hooks | 6.1 or newer in CI |
| BPF JIT enabled | any hook in a program that calls `bpf_tail_call` | x86-64 JIT on; otherwise the rewritten load fails |
| fentry and kernel BTF | `--func` capture and observers at a hook | kernel BTF (`/sys/kernel/btf/vmlinux`) |
| `bpf_get_func_arg` | `--arg-filter` on pointer members at a hook | 5.17 or newer |
| `bpf_get_func_ret` | exit and gated capture at a static hook whose ctx is read with `bpf_probe_read_kernel` | 5.17 or newer |
| more than one tracing attach to a program that tail-calls | several observers or captures on such a program | any but 7.0 to 7.2.5; use `dispatch` there |

CI runs the `pkg/inject` hook tests on 6.1, 6.6, 6.12, 6.15, 6.18, 7.0, 7.1, 7.2 and 7.3-rc4.

## See also

- [inject-walkthrough.md](inject-walkthrough.md): one program from the map listing to a trace and a capture.
- [inject-observers.md](inject-observers.md): small fentry observers.
- [lookup-site-injection.md](lookup-site-injection.md): the hook ABI and the `pkg/inject` API.
- [bpf-syscall-hook-design.md](bpf-syscall-hook-design.md): how the supervisor works, its tests and remaining work.
