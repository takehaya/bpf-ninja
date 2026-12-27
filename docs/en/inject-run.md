# Add hooks at load time with inject-run

`bpf-ninja inject-run` starts a BPF loader under ptrace and rewrites the network BPF programs that a rule selects as the loader loads them.
Supported program types cover all 11 hook kinds (15 `ebpf.ProgramType`s): `XDP`, `SCHED_CLS`/`SCHED_ACT` (tc), `CGROUP_SKB`, `NETFILTER`, `LWT_IN`/`LWT_OUT`/`LWT_XMIT`/`LWT_SEG6LOCAL`, `FLOW_DISSECTOR`, `SK_REUSEPORT`, `SOCKET_FILTER`, `SOCK_OPS`, `SK_SKB`, and `SK_MSG`.
The rewritten program calls a hook function at the places the rule selects:

| Where the hook goes | Rule key |
|---|---|
| Right after a map call | `map`, `auto` |
| At program entry | `entry` |
| Right after a failed tail call | `tail_calls` |
| Right after a call of a selected helper or kernel function | `calls` |

You can [count calls](cli/stat.md#count-from-load-time-with-inject-run), capture packets at a hook with `--func`, or attach your own fentry observer.
Use it to see what a program does with its maps and calls, such as which key a lookup used, which update failed, or what a route lookup returned.
You do not change the loader, its source or its object files.
The loader can be a Go program that calls `bpf(2)` directly or a C loader.

`inject-run` is experimental and runs on Linux x86-64 only.
When the checker in `pkg/injectcheck` can pair every call of a substituted instruction stream with its target, it checks the stream before the `BPF_PROG_LOAD` that carries the stream runs.
For the `callx` instructions it cannot pair, see [Scope of the load-stream check](inject-operations.md#scope-of-the-load-stream-check).

This page walks you from the list of calls to a rule, and from the rule to a load with hooks.
The next steps are on these pages:

| Goal | Page |
|---|---|
| Observe program entry, failed tail calls, and helper and kernel-function calls | [Observe program entry and helper and kernel-function calls](inject-call-and-capture.md) |
| Capture the packets that reach a hook, record the decision state, and follow reloads | [Capture packets at a generated hook](inject-hook-capture.md) |
| Count, add CPU IDs and measure elapsed time with your own observer | [Attach your own observer](inject-observers.md) |
| Read the diagnostics, and check the behavior on failure, the checks, the limits and the kernel requirements | [Diagnose failures and check the validation and limits](inject-operations.md) |
| Supply types for the hook arguments of a map without BTF | [Supply map types from a loader ELF](inject-map-types.md) |
| Look up every flag, rule key, hooks-file field and lookups-file field | [inject-run reference](inject-reference.md) |

## Why insert a hook?

An fentry observer runs at the start of a function and an fexit observer runs at its end.
Neither can attach to a line of code or a single call inside that function.
So `inject-run` inserts a call to a hook right after the selected call.
The hook acts like an empty function.
The program passes the result to the hook so an observer can read it at the hook's entry.

For example, with `auto` and the prefix `ninja`, a lookup hit looks like this in C.

```c
// Before
value = bpf_map_lookup_elem(&sessions, &key);

// After
value = bpf_map_lookup_elem(&sessions, &key);
if (value)
    ninja_sessions(ctx, 42, &key, value);
```

Here `42` is the `site` argument, the instruction index of the original call.
Two lookups of `sessions` call the same `ninja_sessions` hook on a hit, with different values of `site`.
By default, `auto` names hooks by map and operation, and `calls` names them by callee.
For separate miss hooks and shared hooks, see [Hook names and arguments](inject-reference.md#hook-names-and-arguments).

## How long do hooks and counters last?

`inject-run` runs until the loader it started and any children it traces exit.
If the loader exits right after loading, its [counters](cli/stat.md#count-from-load-time-with-inject-run) disappear when `inject-run` exits.
The hooks stay in the program for as long as it remains loaded.
To start a fresh count on a program that is still running, use `sudo bpf-ninja -p ID --func HOOK --stat calls --no-follow`.

If the loader keeps running and replaces its programs, an attached counter keeps each old version and its maps in the kernel.
Use [`sudo bpf-ninja stat reattach`](cli/stat.md#release-unused-program-versions) to release unused versions and keep the totals.
Versions still in use have a brief gap in counting.
Run `sudo bpf-ninja stat del HOOK@PROGRAM` to read the final counts and release that counter's references to all versions.
The kernel can free them once no other references remain.

## Get started in three steps

Run as root.

```sh
# 1. List the programs the loader loads, with every map, helper, kernel-function and tail call. Nothing is rewritten.
sudo bpf-ninja inject-run --lookups-json lookups.json -- ./loader

# 2. Take the ready rules, delete the names you do not want, and load with hooks.
jq '[.programs[].rule | values]' lookups.json > rules.json
sudo bpf-ninja inject-run --config rules.json --hooks-json hooks.json -- ./loader

# 3. In another terminal, while the loader runs, capture the packets that reach a hook.
PROG_ID=$(jq '.programs[0].prog_id' hooks.json)
HOOK=$(jq -r '.programs[0].hooks[0].name' hooks.json)
sudo bpf-ninja -p "$PROG_ID" --func "$HOOK" -c 10 -w hook.pcap
```

- Step 1 lists the programs the loader loads, with their map, helper, kernel-function and tail calls. It rewrites nothing.
- Step 2 takes the ready rules from the listing and loads with hooks. Delete the names you do not want to observe from the rules.
- Step 3 runs in another terminal while the loader runs and captures the packets that reach a hook.

A ready rule selects its program by the entry function's name.
That name may not match in the cases that [Limits](inject-operations.md#limits) lists.
A rule that matches no load hooks nothing, prints nothing, and leaves the hooks file with no program.

## Walk through an example

This example takes a small XDP program from the list of its map calls to a load with hooks.
The program, the loader, the observer and the rule are in [examples/inject-walkthrough](../../examples/inject-walkthrough), with the commands to build and run them.
Nothing is attached to an interface: the loader runs the program with `BPF_PROG_TEST_RUN`.
The output in this section was recorded on a host with kernel 7.0, and long file paths are shortened to `prog.c`.

`prog.c` remembers the lengths of recent packets in a two-entry queue, notes each new length in a bloom filter, and reads a per-CPU counter.

```c
#include <linux/bpf.h>

#include <bpf/bpf_helpers.h>

struct {
  __uint(type, BPF_MAP_TYPE_QUEUE);
  __uint(max_entries, 2);
  __type(value, __u64);
} recent SEC(".maps");
struct {
  __uint(type, BPF_MAP_TYPE_BLOOM_FILTER);
  __uint(max_entries, 16);
  __type(value, __u32);
} seen SEC(".maps");
struct stat {
  __u64 pkts;
  __u64 bytes;
};
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct stat);
} stats SEC(".maps");

SEC("xdp")
int entry(struct xdp_md *ctx) {
  __u32 len = ctx->data_end - ctx->data;
  __u64 v = len;
  __u32 k = 0;
  struct stat *st;

  if (bpf_map_peek_elem(&seen, &len))
    bpf_map_push_elem(&seen, &len, BPF_ANY);
  if (bpf_map_push_elem(&recent, &v, BPF_ANY))
    bpf_map_pop_elem(&recent, &v);
  st = bpf_map_lookup_percpu_elem(&stats, &k, 0);
  if (st)
    return st->pkts ? XDP_DROP : XDP_PASS;
  return XDP_ABORTED;
}
char LICENSE[] SEC("license") = "GPL";
```

The loader is an ordinary cilium/ebpf program.
It loads `prog.o`, prints the program's ID, then runs the program once a second on packets of 64, 80, 96 and 112 bytes in turn.
With a second argument, it waits for a file of that name to appear before the workload starts.
`inject-run` needs no changes to the loader.

### 1. List the map calls

Run the loader under `inject-run` with only `--lookups-json`.
Nothing is transformed; the file lists what the loader loads.

```sh
sudo bpf-ninja inject-run --lookups-json lookups.json -- ./loader prog.o
```

In another terminal, set `PROG_ID` to the program ID printed by `./loader` and run `--list-maps` while the loader is running to show the map calls of the loaded program.
With the same file, it also shows whether `auto` can hook each call.

```sh
PROG_ID=<program ID printed by loader>
sudo bpf-ninja -p "$PROG_ID" --list-progs --list-maps --lookups-json lookups.json
```

```
prog 464334  entry
└─ func entry
   ├─ map seen    BloomFilter  peek    prog.c:33  ✓ injectable  (pc 11)
   ├─ map seen    BloomFilter  push    prog.c:34  ✓ injectable  (pc 18)
   ├─ map recent  Queue        push    prog.c:35  ✓ injectable  (pc 24)
   ├─ map recent  Queue        pop     prog.c:36  ✓ injectable  (pc 30)
   └─ map stats   PerCPUArray  lookup  prog.c:37  ✓ injectable  (pc 37)
```

`lookups.json` has the same calls with their load-time `pc`, plus a rule to start from.

```json
"calls": [
  {"kind": "peek", "pc": 11, "map": "seen", "func": "entry", "file": "prog.c", "line": 33, "label": "seen/peek@entry:33", "ctx_source": "entry", "frame": "entry", "floor": -24},
  {"kind": "push", "pc": 18, "map": "seen", "func": "entry", "file": "prog.c", "line": 34, "label": "seen/push@entry:34", "ctx_source": "entry", "frame": "entry", "floor": -24},
  {"kind": "push", "pc": 24, "map": "recent", "func": "entry", "file": "prog.c", "line": 35, "label": "recent/push@entry:35", "ctx_source": "entry", "frame": "entry", "floor": -24},
  {"kind": "pop", "pc": 30, "map": "recent", "func": "entry", "file": "prog.c", "line": 36, "label": "recent/pop@entry:36", "ctx_source": "entry", "frame": "entry", "floor": -24},
  {"kind": "lookup", "pc": 37, "map": "stats", "func": "entry", "file": "prog.c", "line": 37, "label": "stats@entry:37", "ctx_source": "entry", "frame": "entry", "floor": -24}
],
"rule": {"program": "entry", "auto": true, "maps": ["stats", "recent", "seen"], "entry": true,
         "ops": ["lookup:any", "push:any", "pop:any", "peek:any"], "hook_prefix": "ninja"}
```

The ready rule names every named map with a call, each of its ops as `op:any`, and the entry.
Loaded as it is, it hooks all of them.
Deleting a name or `entry` hooks less, never more.

[Map listing of a running program](inject-reference.md#map-listing-of-a-running-program) explains how to read the `--list-maps` output.

### 2. Write the rule

This rule observes every push and pop and the failed peeks, leaving the lookup alone.

```json
[{"program": "entry", "auto": true, "ops": ["push:any", "pop:any", "peek"], "hook": "ninja"}]
```

- `push:any` and `pop:any` call the hooks after every call. `peek` means `peek:error`, so its hook runs only when the peek fails. In this example a peek fails when the length is new.
- `inject-run` performs one trial verifier load and places each hook's spill slots below the stack floor of the function that owns the site. The `stack` block in `lookups.json` records the floor and the reserved slots.
- Without `maps`, `auto` takes every map. The lookup on `stats` gets no hook because `lookup` is not in `ops`.

### 3. Load with the hooks

```sh
sudo bpf-ninja inject-run --config rules.json --hooks-json hooks.json -- ./loader prog.o
```

The diagnostic names each hook, its op, its map and its site.

```
inject-run: program "entry": untrusted hook form global (probe_arg_untrusted_supported)
inject-run: program "entry": injected hook "ninja_seen_peek" (peek map "seen", site pc 11), hook "ninja_seen_push" (push map "seen", site pc 18), hook "ninja_recent_push" (push map "recent", site pc 24), hook "ninja_recent_pop" (pop map "recent", site pc 30), tracee fd 11
```

`hooks.json` gives the kernel ID of the transformed program, and each hook with its sites.

```json
{"program": "entry", "func": "entry", "type": "XDP", "prog_id": 8, "build": "sha256:88cc580b465df233df46acce75e98334a89bd256c1deccee048ffd5cb8827d85", "tag": "6865ec94df438983", "ctx_type": "xdp_md",
 "hook_form": {"form": "global", "reason": "probe_arg_untrusted_supported"}, "skipped": [],
 "hooks": [
  {"name": "ninja_seen_peek", "kind": "typed", "when": "error", "map": "seen",
   "sites": [{"kind": "peek", "pc": 11, "map": "seen", "func": "entry", "file": "prog.c", "line": 33, "label": "seen/peek@entry:33", "ctx_source": "entry", "frame": "entry", "floor": -24}],
   "untrusted": false, "copied": false, "static": false, "read_only": false, "site_param": true},
  ...
 ]}
```

Each hook is a global function of the transformed program.

```c
int ninja_recent_push(struct xdp_md *ctx, u32 site, const __u64 *value, u64 status);
int ninja_recent_pop(struct xdp_md *ctx, u32 site, const __u64 *value, u64 status);
int ninja_seen_peek(struct xdp_md *ctx, u32 site, const __u32 *value, u64 status);
```

`site` is the call's `pc`.
`status` holds the helper's result in the low 32 bits and, for a push, its flags above them. For a pop or a peek, the upper 32 bits are 0.
A pop hook runs after the helper, so it sees the value the helper wrote.

To capture packets at these hooks, see [Capture packets at a generated hook](inject-hook-capture.md).
To attach an observer and read its trace, see [Attach an observer to a hook](inject-observers.md#attach-an-observer-to-a-hook).

## Write a rule file

A rule file is a JSON array of rules.
Pass it with `--config FILE`.
Without `--config`, `inject-run` reads the JSON from the environment variable `BPF_NINJA_INJECT_CONFIG`.
When both are given, `--config` wins.
When neither is given, `--lookups-json` is required.

Flags before `--` belong to `inject-run`; the command and arguments after it belong to the target.

A rule needs these keys:

- `program` names the program to rewrite, either by its kernel program name or by its entry function name. A kernel program name has at most 15 characters; a function name can be longer.
- `hook_prefix` or `hook` sets the hook names.
- At least one of `map`, `auto`, `entry`, `tail_calls` and `calls` selects where the hooks go.

`inject-run` refuses these rule files before the target starts:

- a file with an unknown key;
- a file with trailing data after the array;
- an empty array;
- a file with two different rules for the same `program`; identical rules count as one;
- a file larger than 1 MiB.

Most errors in combining keys are caught there too.
The rest, such as a selector that matches no call, surface only when the program loads, and the injection for that load fails.
A rule whose `program` never loads produces no diagnostic at all.

`hook_prefix` and `hook` treat a missing key differently:

| | Rule written with `hook_prefix` | Rule written with `hook` |
|---|---|---|
| `maps` missing or empty | No map call gets a hook | Every map is taken |
| `ops` missing or empty | No map call gets a hook | Read as `["lookup"]` |
| `calls` missing or empty | No callee gets a hook | No callee gets a hook |
| A `maps` name has no call that the rule observes | The name gets no hook and is listed in `skipped_maps` with the reason | The injection fails with `Maps name "NAME" matches no lookup` or `Maps name "NAME" matches no map call` |

- In a rule written with `hook_prefix`, deleting a name never adds a hook. The ready rules are written this way.
- A rule with `map` names its single site itself. Such a rule observes that lookup without `ops`, even when it is written with `hook_prefix`.
- When a rule has both keys, they must be equal. An empty `hook_prefix` is refused.
- The name must be a C identifier. A hook name has at most 127 bytes, so the name must leave room for the longest suffix the rule appends. For the suffixes and the hook arguments, see [Hook names and arguments](inject-reference.md#hook-names-and-arguments).

[Rule keys](inject-reference.md#rule-keys) lists every key and its constraints, and [Command line](inject-reference.md#command-line) lists the flags.

## List the calls and load the ready rule

`--lookups-json` lists every program the loader loads, with its calls and a ready rule.
It leaves the load unchanged.
For the file format, see [Lookups file](inject-reference.md#lookups-file).

The ready rule uses `auto` with the hook prefix `ninja`.
For example, a lookup on the map `sessions` gets the hook `ninja_sessions`, and a miss goes to `ninja_sessions_miss`.
The rule names every named map with a call, each op the program calls as `op:any`, the entry, every hookable callee, and the tail calls if the program has any.
To observe less, delete names from `maps`, `ops` or `calls`, or delete `entry` or `tail_calls`.
To narrow to individual calls, use [`sites`](#choose-sites-from-the-listing).

At each matched load, `inject-run` first takes each function's stack floor from a trial load.
See [Stack floor](inject-reference.md#stack-floor).

Load results are reported on stderr and in the [hooks file](inject-reference.md#hooks-file).
stderr gets one line per injection, for example `inject-run: program "xdp_ingress": injected hook "ninja_sessions" (lookup map "sessions", site pc 6), tracee fd 9`.
When the rule skipped a site, the line names that site and the reason after the hooks and before `tracee fd`, and the hooks file records the same in `skipped`.

A `calls` name that is neither a helper nor a kernel function of the load, such as a misspelt one, has no site.
It is recorded in `skipped_calls` in the hooks file, and the injection line includes `; skipped call "NAME" (Calls name "NAME" is neither a helper nor a kernel function of this load)`.
When nothing else is left to hook, the load is not rewritten, and `inject-run` prints `no call site is instrumented (N skipped); Calls names that are neither a helper nor a kernel function of this load: "NAME"`.
When `inject-run` cannot rewrite a load, it prints `injection skipped` with the cause and lets the original program load.
See [When the kernel refuses a rewrite](#when-the-kernel-refuses-a-rewrite).

## Choose sites from the listing

Deleting names narrows a rule per map or per callee.
To keep only some calls of one callee, copy their labels or `pc` values from the [lookups file](inject-reference.md#lookups-file) into `sites`.

In this example, `route()` is an inlined function that calls `bpf_fib_lookup` on line 41 of `fwd.c`.
The program calls `route()` twice, and it reads the clock twice as well.

```json
"build": "sha256:5d0c9e0f41aa...",
"call_sites": [
  {"kind": "call", "pc": 20, "call": "bpf_ktime_get_ns", "func": "xdp_fwd_main", "file": "fwd.c", "line": 30, "label": "bpf_ktime_get_ns@xdp_fwd_main:30"},
  {"kind": "call", "pc": 61, "call": "bpf_fib_lookup", "func": "xdp_fwd_main", "file": "fwd.c", "line": 41, "label": "bpf_fib_lookup@xdp_fwd_main:41#1"},
  {"kind": "call", "pc": 97, "call": "bpf_fib_lookup", "func": "xdp_fwd_main", "file": "fwd.c", "line": 41, "label": "bpf_fib_lookup@xdp_fwd_main:41#2"},
  {"kind": "call", "pc": 130, "call": "bpf_ktime_get_ns", "func": "xdp_fwd_main", "file": "fwd.c", "line": 77, "label": "bpf_ktime_get_ns@xdp_fwd_main:77"}
]
```

Both inlined calls have the same label, `bpf_fib_lookup@xdp_fwd_main:41`, so each gets a suffix.
To hook only the second lookup and only the second clock read, add this key to the ready rule:

```json
"sites": {"build": "sha256:5d0c9e0f41aa...", "only": ["bpf_fib_lookup@xdp_fwd_main:41#2", 130]}
```

Each entry in `sites` is a label as listed, or the site's `pc` as a JSON number.
A label without its `#N` suffix names every site with that label.
For example, `"except": ["bpf_fib_lookup@xdp_fwd_main:41"]` removes both lookups.

| Key | Behavior |
|---|---|
| `only` | Narrows per hook. A hook is one callee, one op of one map, or the tail call. A hook with a selected site keeps only its selected sites, and every other hook keeps all its sites. |
| `except` | Removes the sites it names and keeps the rest. |

In the example above, the maps, the entry and the other callees keep their hooks.
`bpf_fib_lookup` is hooked at pc 97 only, and `bpf_ktime_get_ns` at pc 130 only.
Selecting an update of a map leaves that map's lookups alone, and deleting every `only` entry of a hook restores all its sites.
`sites` never adds a hook that the rule would not place without it, and any site left out appears in `skipped` with the reason `not selected by the rule's sites`.

`sites` has these constraints:

- It needs a rule written with `hook_prefix`.
- It takes either `only` or `except`, not both. An empty `only`, an empty `except` and an empty label are refused.
- It does not combine with `map`, `func`, `line`, `all_matches` or `site_pcs`.
- When the compiler merges calls from several source lines into one instruction, they are one site with one label, and you cannot select them apart.

### Check the `build` fingerprint

`build` is the listing's fingerprint, and `sites` is bound to that listing.
The fingerprint is a SHA-256 over the loader's instructions, the names and types of map references, every labeled site, and the BTF functions with their instruction ranges.

A rebuilt program has another fingerprint.
Loading on another kernel, using a loader with per-load relocations, or listing with another bpf-ninja version also changes it if those inputs change.
In a load with another fingerprint, the same selection may not name the same calls.

When the fingerprints differ, `inject-run` loads the program without hooks and records the load in `refused` in the hooks file.
An entry that names no site of the program, such as a label of another program, is handled the same way.
With `--fail-closed`, these loads are refused.

| Cause | Diagnostic on stderr |
|---|---|
| Fingerprint mismatch | `program "xdp_fwd_main": injection skipped: rule sites were listed from build sha256:5d0c... but this load is build sha256:9b77...; list again with --lookups-json and copy the sites from the new file` |
| Entry names no site | `rule sites: "L" names no site of this program` |

To capture packets at one site only, see [Capture at one site](inject-hook-capture.md#capture-at-one-site).

## Choose the maps and operations to observe

```json
[{"program": "xdp_ingress", "auto": true, "maps": ["sessions"], "ops": ["lookup:any", "update"],
  "hook": "obs"}]
```

`auto` hooks every supported call of the observed ops, with one hook per map and op.
The observed ops are exactly those that `ops` lists.
In a rule written with `hook`, like this one, leaving out `ops` observes lookups.
`maps` limits the rule to the named maps; calls on other maps run unchanged.
`ops` selects the calls that get a hook and the results that trigger it.

| Op | The hook runs |
|---|---|
| `lookup` or `lookup:hit` | After a lookup that found an entry. This is the default |
| `lookup:miss` | After a lookup that found nothing. The `_miss` hook gets only the key |
| `lookup:any` | After every lookup |
| `update` or `update:error` | After a `bpf_map_update_elem` that failed |
| `update:any` | After every update |
| `delete`, `push`, `pop`, `peek` | As for `update`: `:error` is the default, and `:any` is accepted |

An entry in `ops` names an op and, after the colon, the results that trigger its hook.

- Each op appears once. Use `lookup:any`, not `lookup:hit` together with `lookup:miss`.
- A rule with `ops` observes only the ops it lists, so `"ops": ["update"]` leaves the lookups alone.
- `bpf_map_lookup_percpu_elem` counts as a lookup.
- Every op except `lookup` needs `auto`.
- `push`, `pop` and `peek` work on queues, stacks and bloom filters. On a queue or stack, a pop or peek hook sees the value the helper wrote. A bloom-filter peek hook sees the value tested.
- A map call whose op the rule does not observe stays unchanged and does not appear in `skipped`.

### Check which sites `auto` skips

`auto` skips a site it cannot hook and leaves it unchanged.
It lists each skipped site with its reason in the stderr diagnostic and in the `skipped` list of the [hooks file](inject-reference.md#hooks-file).

| Skipped site | Reason and detail |
|---|---|
| Site in a function without context, or where context is lost | A function with no context parameter or caller-passed context, or no callee-saved register or aligned stack slot holding it. `auto` takes the site if it can pass context down. Otherwise the reason ends with `; ctx pass:` and the cause: non-static function, callback, reading every argument register before writing it, or a caller that cannot pass it. |
| Site in a function with no stack floor | The reason is `stack floor unavailable for this function`. |
| Context passed through an unaudited function | A site whose context would pass through a function without an audited stack floor, or whose context slot does not fit below that floor. |
| Callback site with unprovable context | Unprovable cases include a timer callback, a callback passed to another helper or kfunc, a non-static callback, a callback passed outside the entry, and a callback also called directly. |
| Callback site with invalid `callback_ctx` or instructions | `callback_ctx` is NULL, does not point to the stack, lies below the entry's stack floor, or differs between calls. The same holds when an atomic instruction, legacy packet load, or branch sits between the function pointer or `callback_ctx` and the helper call. |
| Callback site with possibly read-only key or value | Skipped only when it shares a hook with sites outside callbacks that could otherwise stay typed. |
| Call on a map not named in `maps` | The reason is `map not selected by Maps`. |
| Call on a map kind with no hook | That map kind has no hook support. |
| Site whose hook name exceeds 127 bytes | The generated hook name exceeds the length limit. |
| Site whose spill slots do not fit below the stack floor | Skipped unless a [wrapper](inject-reference.md#stack-floor) can hold them. |
| Site that breaks a kernel call-chain stack limit | Rewriting the site would exceed the kernel stack limit. |

When the rewritten program breaks the stack limit, `auto` drops sites in a fixed order.
In every rule, the call hooks go first.
`auto` then drops the sites whose context is passed down from a caller, then the sites in callbacks, then the sites that need slots below the three base ones.
The last group covers the generic hook, the update hooks and the copies of read-only values.

If the program still breaks the limit, `auto` drops every map-call site.
In a rule with `dispatch`, every map-call site needs a slot below the three base ones, so that step drops them all at once.

`auto` keeps the `entry` and `tail_calls` hooks.
If nothing is left to hook, the injection fails.
[Limits](inject-operations.md#limits) lists when the context can be passed down and which callbacks are taken.

## Observe one lookup

```json
[{"program": "xdp_ingress", "map": "sessions", "func": "xdp_ingress", "line": 42,
  "hook": "lookup_hook"}]
```

The rule must match exactly one supported lookup.
If it matches several, the injection fails.

- The compiler can inline one lookup into several places that share a source line. To take them all, add `"all_matches": true`.
- To take some of them, list their load-time instruction indexes, as in `"site_pcs": [293, 1942]`. The [lookups file](inject-reference.md#lookups-file) and [`--list-maps --lookups-json`](inject-reference.md#map-listing-of-a-running-program) show those indexes.
- `func` and `line` limit the lookup to that BTF function and that line. Both need `map`.
- This hook has no `site` argument: `lookup_hook(ctx, key, value)`.

## See every site through one hook

`"dispatch": true` sends every hooked site to one hook, named by `hook`.
The entry call and the failed tail calls reach this hook too.
A single observer attach then sees them all.

- The hook has the generic signature `hook(ctx, u64 info, const void *key, const void *value, const void *map)`.
- The low 32 bits of `info` are the site. For the other bits and what each caller passes, see [How pkg/inject rewrites a program](internals/inject-pipeline-and-abi.md#hook-kinds-and-arguments).
- `dispatch` needs one more stack slot.
- It does not combine with `copy_read_only`, `map_btf` or `calls`.

## When the kernel refuses a rewrite

When the kernel refuses the rewritten program, `inject-run` drops sites with trial loads until a rewrite loads.
Each dropped site appears in `skipped` with a reason that starts with `load:`, and the program's other sites keep their hooks.

When no rewrite loads, or the load cannot be rewritten at all, the original program loads without hooks.
The loader's other programs are still matched against the rules.
These loads are refused with `EPERM` instead of falling back to the original:

- every such load under `--fail-closed`;
- a load of a rule that names its site with `map`, also one that `all_matches` or `site_pcs` widens to several sites, when the kernel cannot give the stack audit.

In `refused`, the hooks file lists each matched load that ended without hooks, along with its `cause` and `outcome`.
A successful exit does not mean the target was injected; check the diagnostic or the hooks file.

[Retry a refused rewrite with fewer sites](inject-operations.md#retry-a-refused-rewrite-with-fewer-sites) describes the retry, and [Fall back or refuse with EPERM](inject-operations.md#fall-back-or-refuse-with-eperm) gives the exact conditions for `EPERM`.
