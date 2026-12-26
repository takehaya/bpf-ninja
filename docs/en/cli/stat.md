# Count calls and bytes

`--stat` counts calls that match a filter and can sum packet expressions and function arguments.
bpf-ninja keeps the counts in a kernel BPF map and reads them at each interval.
Add `-w PATH` to save the matching packets too.
Targets and filters are the same as for a capture; see [Choose the capture point and the target](capture.md).

## Try the smallest example

```bash
# Count the TCP packets to port 443 and their bytes at the entry of the XDP program
sudo bpf-ninja -i eth0 --stat '(calls, bytes)' "eth/ipv4/tcp[dport==443]"
```

bpf-ninja prints a table on stdout every second and once more when you stop it with Ctrl-C.

```
POINT  PROG  FUNC      STATE     CALLS  DELTA    bytes  DELTA  RMISS  DELTA
1      42    xdp_main  nofollow   5021      -  4110222      -      0      -

POINT  PROG  FUNC      STATE     CALLS  DELTA    bytes    DELTA  RMISS  DELTA
1      42    xdp_main  nofollow   9804   4783  8020118  3909896      0      0
```

Notices, warnings and the final status go to stderr.

```
stat: point 1: prog 42 func xdp_main: not following reloads; if the program is replaced, counting stops
stat status=complete recursion_misses=0
```

Two more common uses:

```bash
# Count the packets and bytes the program drops, and print them only at the end
sudo bpf-ninja -i eth0 --mode exit --stat '(calls, bytes)' --interval 0 \
  "eth where action == XDP_DROP"

# Count the hits and misses of a map lookup at two hooks added by inject-run
sudo bpf-ninja -p 42 --func ninja_sessions --func ninja_sessions_miss --stat calls
```

## Choose what to count

The value of `--stat` is one column, or several columns in parentheses.
Quote it so that the shell leaves the parentheses alone.

| Column | What it counts |
|---|---|
| `calls` | The matching calls. It is always counted, also when you do not write it |
| `bytes` | The sum of the packet lengths of the matching calls. It is short for `sum(pkt_len())` |
| `sum(pkt_len())` | The same sum, in a column named `sum_pkt_len` |
| `NAME=sum(pkt_len())` | The same sum, in a column named `NAME` |
| `sum(arg:site)` | The sum of the `site` arguments in a column named `sum_arg_site` |
| `ports=sum(be16(arg:value->port))` | The sum of the 16-bit ports converted from network byte order |

- One `--stat` makes one table. Put up to eight value columns in its parentheses, including `bytes`.
- A name consists of letters, digits and `_`, and does not start with a digit.
  `calls`, `bytes` and names that end in `_missing` or `_lost` are reserved.
- `--interval N` prints the counts every `N` seconds. Leading zeros are decimal, so `010` means ten seconds. The default is 1. With 0, bpf-ninja prints them only at the end.
- `--stat` takes one `--mode`, `entry` or `exit`. It cannot be combined with `--mode xdp`.
- You cannot combine `--stat` with `-c`, `--emit`, `--record`, `--snaplen`, `--raw-dump`, `--split-by-tag`, `--max-bytes`, `--null-output`, `--arg-echo` and `--dump-asm`.
- Filters with a `capture` clause are refused. Put the shared condition in `where`.

Without `-w`, when no column, key or filter reads the packet, bpf-ninja uses a smaller observer.

### Save the matching packets

```bash
sudo bpf-ninja -i eth0 --stat '(bytes,hist(pkt_len()))' --json -w hits.pcapng 'eth/ipv4/tcp[dport==443]'
```

One observer applies the same filters to the counts and the capture.
It updates all tables before reserving ring space, so a full ring still counts the call.
With capture enabled throughout, compare the final `calls` across all points in one table with
`exported + ringbuf_reserve_fail + lookup_miss + copy_fail` in the capture report on stderr.
Check both the capture and count statuses.

- Give `-w` a file path. Stdout carries the tables or JSON Lines, so `-w -` is refused.
  Keep stdout separate from `PATH`, the per-CPU files `PATH.cpuN` and the temporary merge file `PATH.merging`.
- If writing counts fails, bpf-ninja stops, drains the capture and merges the files if the capture succeeded.
  A broken pipe can prevent the final JSON status from reaching the reader.
- The capture uses the tag of the last set lookup. That tag and all `by @NAME` keys together can use up to two distinct sets.
- Calls without a packet go to `NOPKT`, even with `--stat calls`.

### Print several tables

```bash
sudo bpf-ninja -i eth0 --mode exit --stat 'bytes by action' --stat 'calls by ipv4.protocol' 'eth/ipv4'
```

One observer checks the conditions once and updates a separate map for each table in command order.
The tables appear as `STAT 1`, `STAT 2` and so on.
In a foreground run, `by arg:site` limits all tables to the programs selected at startup.
[Counting inside inject-run](#count-from-load-time-with-inject-run) follows new loads even with this key.
If any table needs the packet, calls without a packet go to `NOPKT` in every table.

All tables share eight slots for packet expressions and packet keys.
Each uses one slot, except that a key wider than 64 bits uses two.
Lengths written as `pkt_len()`, `bytes` and arguments use no slots.
You can group by tags from up to two different sets.

### See the distribution of values

```bash
sudo bpf-ninja -i eth0 --stat '(bytes, size=hist(pkt_len())) by ipv4.protocol' 'eth/ipv4'
```

`hist` accepts the same expressions as `sum`.
Below the table, each point and key has a list of nonempty ranges with totals and changes.
Zero has its own range, then 1, 2–3, 4–7 and so on.
Signed arguments and expressions with subtraction or negative literals put negative results in a separate range.
Unreadable values increment only `missing`.

JSON uses `form: "hist"` and a `buckets` array of 66 counts with totals and changes.
Index 0 counts zeros. Index k from 1 to 64 counts values from 2^(k−1) up to but excluding 2^k.
Index 65 counts negatives. The final bucket counts add up to `calls - missing`.

Each histogram needs 528 bytes per possible CPU and row.
A grouped table with one or more histograms defaults to 1,024 key rows in total.
Following hooks without a key reserves another 1,024 rows, about 66 MiB per histogram on 128 CPUs.

### Track minimum and maximum values

```bash
sudo bpf-ninja -i eth0 --stat '(lo=min(ipv4.ttl), hi=max(ipv4.ttl))' 'eth/ipv4'
```

`min` and `max` use the same expressions as `sum`.
They show the smallest and largest nonnegative values since attachment, with no interval delta.
The table shows a dash and JSON omits `total` until there is a value.
The same rules apply across keys and with `--sum-progs`.

- Unreadable values increment `missing`. Negative results go into `lo_negative` or `hi_negative` (`negative` in JSON).
- If four attempts to update an extreme fail, `lo_lost` or `hi_lost` increases (`lost_updates` in JSON).
  The minimum may be too high or the maximum too low. This also makes the final status `incomplete`.
- These counts have totals and changes. Neither a negative value nor a lost update increases `missing`.

### Sum packet expressions

To count IPv4 payload bytes, subtract the header length in bytes from the IPv4 total length.
This excludes Ethernet padding.

```bash
sudo bpf-ninja -i eth0 --stat 'payload=sum(ipv4.total_length - ipv4.ihl * 4)' 'eth/ipv4'
```

Use the integer arithmetic of [Kunai filters](../dsl-semantics.md) and the layers and labels in the filter.
Fields must fit in 64 bits, so slice wider fields, for example `ipv6.src[64:128]`.
Packet expressions require the DSL and cannot contain `arg:`.
Put arguments in separate sums.

A field outside the first 512 bytes or in an absent optional layer increments only that sum's missing count.
The call still counts.
Subtraction and negative literals give signed totals.
The change per CPU must fit in 64 bits between readings, and a 64-bit field triggers an overflow warning.

### Sum arguments and members

Prefix an [argument expression](../arg-member-filter.md) with `arg:`.
For example, two updates that each return `-17` contribute `-34` to `ret`.

```bash
sudo bpf-ninja -p 42 --func ninja_sessions_update --stat 'ret=sum(arg:status.ret)'
```

- Use an integer or enum of 1, 2, 4 or 8 bytes.
  You can follow one pointer and select a member or array element, as in `arg:key[0]` or `arg:value->items[2].size`.
  Booleans, bit fields and whole arrays or structures are excluded.
- Values use the host byte order by default.
  For network byte order, wrap the argument in `be16`, `be32` or `be64` to match its width in bits.
  The sum keeps the signedness given by BTF.
- Every selected function must have the requested argument or member at startup.
  A reload that lacks it gets a `skipped` row with `filter_unresolved`.
  On ordinary static functions, `--stat` checks argument positions after compiler optimization.
  If it cannot verify them, it refuses argument columns, argument keys and `--arg-filter`.
- With `--mode exit`, the observer reads the pointed-to data when the function returns.
  A filter and a sum read the same member separately.
  If another CPU updates the map between those reads, the values can differ.

A NULL pointer or failed read still counts toward `CALLS`.
Only the affected sum omits the value and increments its missing count, such as `ports_missing` in the table or `missing` in the JSON value.
For the mean of the readable values, divide the sum by `calls - missing` when that number is positive.

The change on each CPU between readings must fit in a signed 64-bit integer for signed arguments or an unsigned 64-bit integer otherwise.
Overflow in that interval is undetectable, so bpf-ninja warns when you sum a 64-bit argument.
With `--interval 0`, the interval spans the entire run.

## Know what one count means

The unit is one matching call of the target function, not one packet.

- One packet can call a hook several times, for example when a program looks up two maps or loops. At a hook, `bytes` adds the packet length once per call, so it is not the traffic volume.
- At the entry or exit of a program, one call handles one packet. A GSO or GRO packet that the kernel passes on as one `sk_buff` is one call.
- `pkt_len()` is the length from the first byte a filter can read at that hook. At a hook that starts at the IP header, the Ethernet header is not included.
- With `--mode exit`, the length is the one after the program changed the packet.
- At a multi-buffer XDP program, the length covers only the linear part of the packet.
- `--tc-vlan-reinsert` adds 4 bytes for each VLAN tag it puts back. With this flag, `bytes` is not available at a static tc function whose context the kernel does not type.

### Calls without a packet

Some hook kinds, such as `sock-ops`, also run without a packet.
With `-w` or when a column, key or filter reads the packet, these calls cannot be judged.
They are not in `CALLS`; bpf-ninja counts them in the extra column `NOPKT`.
Without `-w`, when no column, key or filter reads the packet, these calls are in `CALLS`.
`NOPKT` also counts calls where the observer could not read a static function's context or copy the packet bytes needed for filtering or counting.

## Split the counts by a key

Write `by` once after the columns in `--stat`.
The word after `by` names the table key, which splits every column.
The foreground command follows generated hooks across reloads unless you group by `arg:site` or use `--no-follow`.
Each new point starts with its own rows for the known keys, including tags from the last set scan.

Use `max_entries N` after the key to choose how many key rows the table can hold.
For example, count calls by destination and keep up to 50,000 rows.

```bash
sudo bpf-ninja -i eth0 --stat 'calls by ipv4.dst max_entries 50000' 'eth/ipv4'
```

- Use a decimal integer from 1 to 1,000,000. Without `by`, omit `max_entries`.
- Each `--stat` has its own map and limit. The default is 16,384 rows, or 1,024 if any column uses `hist`.
- All functions, programs and later versions in that map share the rows.
  The same destination at two points uses two rows. Each point gets an extra `other` row.
- When the table fills, new keys go to `other`. Existing keys keep their rows and the totals still include every match.
  If the known keys of a later version do not fit, that version counts only in `other` in the affected table.

Check stderr for a notice. To keep more keys, start the counter again with a larger `max_entries`.

### Estimate memory

Count the rows including `other`, multiply by the number of possible CPUs, then multiply by the value size.
For the example above with one point and 128 possible CPUs, the counts use 50,001 × 128 × 8 = 51,201,024 bytes (about 49 MiB).
Adding `hist(pkt_len())` raises the value size from 8 to 536 bytes and the total to about 3.2 GiB.
Hash storage and the memory used to read, sort and print the rows are extra.

The kernel preallocates the map for a fixed set of points. Known key sets such as verdicts use only the rows they need.
When following hooks, the kernel allocates hash entries as needed. The estimate includes space for later points.

bpf-ninja checks the maximum size before creating the map and reports large allocations on stderr.
It rejects a value over 32 KiB per CPU or tables estimated to need over a quarter of memory, including visible cgroup limits.
It also checks available memory for the map and a full reading.

### Group by verdict or call position

```bash
sudo bpf-ninja -i eth0 --mode exit --stat 'bytes by action'
sudo bpf-ninja -p 42 --func ninja_sessions --hooks-json hooks.json --stat 'calls by arg:site'
```

- `by action` groups by program verdict at exit.
  Use `--mode exit` without `--func` or `--site`.
  Names and the treatment of nonzero results match Kunai's `action`.
- `by arg:site` groups by call position in a generated hook's `site` argument.
  For a foreground run, supply the [hooks file](../inject-hook-capture.md) for that load.
  The program ID and kernel tag must match. Positions can change on reload.

```text
POINT  PROG  FUNC      STATE     action        CALLS  DELTA  bytes  DELTA  RMISS  DELTA
1      42    xdp_main  nofollow  (all)             5      -    320      -      0      -
1      42    xdp_main  nofollow  XDP_DROP (1)      2      -    128      -      -      -
1      42    xdp_main  nofollow  XDP_PASS (2)      3      -    192      -      -      -
1      42    xdp_main  nofollow  other             0      -      0      -      -      -
```

For each attached point, `(all)` sums the key rows and `other`.
Only keys with calls appear, plus `other` even at zero.
The `other` row includes unknown verdicts and keys beyond the table limit.
Only `(all)` carries `RMISS`, `NOPKT` and the follow gap counts.

### Group by an argument or a packet field

```bash
sudo bpf-ninja -p 42 --func ninja_sessions_update --stat 'calls by arg:status.ret'
sudo bpf-ninja -p 42 --func ninja_bpf_fib_lookup --stat 'calls by arg:ret'
sudo bpf-ninja -i eth0 --stat 'bytes by ipv4.protocol' 'eth/ipv4'
sudo bpf-ninja -i eth0 --stat 'calls by ipv4.dst' 'eth/ipv4'
sudo bpf-ninja -i eth0 --stat 'bytes by ipv6.src' 'eth/ipv6'
sudo bpf-ninja -p 42 --func rec_pols --stat 'calls by arg:value->port'
```

- `arg:status.ret` reads the result passed to the generated hook, available at entry.
  The table names known errors, including `-17 (EEXIST)` and `-524 (ENOTSUPP)`.
  It groups 0, −1 through −133 and −524 separately while space allows.
  Remaining results go to `other`.
- At a [call hook](../inject-call-and-capture.md), `arg:ret` uses the result width and sign in the hook's BTF tags.
  For a signed result, a key matching a known negative errno appears as `-22 (EINVAL)` in the table and `{"value":-22,"name":"EINVAL"}` in JSON.
  Check the callee's return convention to see whether this number indicates an error.
  A sum includes the negative value, a histogram counts it in bucket 65, and minima and maxima count it separately.
- `bpf_fib_lookup` returns signed codes, so errors and positive codes appear on separate rows.
  `bpf_ktime_get_ns` and 8-byte kernel function results are unsigned.
  A helper result without a sign tag is also unsigned.
  A pointer cannot be used directly as a key or value.
- Other integer arguments and members follow the same rules as in `sum(arg:...)`. Use a single `arg:` expression in host byte order.
  A null pointer or an unreadable member sends the call to `other`. Zero has its own row.
- A packet key can be a field or slice of up to 128 bits from the DSL filter, including a labelled layer.
  Whole IPv4, IPv6 and MAC addresses appear as addresses. A missing field sends the call to `other`.

For packet keys wider than eight bits and arguments other than `site` and `status.ret`, the observer adds a row when it first sees a value.
After `(all)`, these rows appear in descending order of total calls, with ties in numeric key order. The last row is `other`.
The first keys to get rows keep them, even if a later key occurs more often.

If the last row is already reserved or allocation fails, the call goes to `other` when the key is still absent.
Once the table is full, a new key costs a failed lookup, one capacity check and a lookup of `other`. The observer skips insertion.
A key inserted during a reading may first appear in the next one.

Counting continues while bpf-ninja reads and prints rows. A slow reading can skip interval ticks.
For a large table, increase `--interval` or use `--interval 0` for a single final reading.

### Group by a set's tag

```bash
sudo bpf-ninja -i eth0 --set "ports=$PIN" --stat 'bytes by @ports' 'eth/ipv4/tcp[dport in @ports]'
```

Use a [set](sets.md) with an identifier as its name.
Look it up once in the packet filter or with `--arg-filter @ports`.
All sets must match, and only the named set supplies the tag.
Entries with the same tag share a row. The default tag is 1.

At each reading, bpf-ninja adds new tags to the counter map.
Earlier matches stay in `other`. With `--interval 0`, tags added after startup contribute only to `other`.
Removing an entry keeps its counts and does not free a key.
Capped and finalized entries stop matching. A warning appears once per affected tag.

## Read the table

Each pair of a program and a function is one observation point and has one total row.
Functions with the same name in two programs have two rows.

| Column | Meaning |
|---|---|
| `POINT` | Number of the observation point. It is given out in order and never used again in the same run |
| `PROG`, `FUNC` | ID of the program and name of the function |
| `STATE` | Whether the row is counting; see the next section |
| `CALLS` and the named columns | Totals since the observer was attached |
| `RMISS` | Calls the kernel did not pass to the observer (`recursion_misses`) |
| `GAPS`, `GAP_MS` | Follow gaps of this function and their length in milliseconds. Shown only when the run follows a hook |
| `NOPKT` | Calls without a readable packet. Shown only where they can occur |
| `DELTA` | Change of the column to its left since the previous table |

`-` stands for a value that does not exist, such as every `DELTA` of the first table.
While the observers run, the counts of a table are not read at one instant, so `CALLS` and `bytes` can differ by the calls in progress.
The last reading follows detachment. Check the final status for missed calls and lost updates.

To add the rows of functions with the same name across programs, use `--sum-progs`.
The table lists their point numbers and program IDs and shows the worst state.
`skipped*` means the sum leaves out at least one point.
JSON always keeps programs separate.

## Count map lookup hits and misses

Include `lookup:any` in the [inject-run](../inject-run.md) rule's `ops` to generate separate hooks for hits and misses.
For the `sessions` map with the default prefix, select both hooks by name.

```bash
sudo bpf-ninja -p 42 --func ninja_sessions --func ninja_sessions_miss --stat calls
```

Read `CALLS` on the `ninja_sessions` row for hits and on the `ninja_sessions_miss` row for misses.
If you chose different hook names, use the names shown by `--list-funcs`.

## Follow a program across reloads

`STATE` says what a row covers.

| State | Meaning |
|---|---|
| `follow` | The function is a hook generated by `inject-run`. Later programs with the same hook are counted too, each in a row of its own |
| `nofollow` | The observer is attached to this program only. If the program is replaced, the count stands still |
| `replaced` | Only with `-i` without `--prog-name`: the interface switched to an XDP program without an observer for this function |
| `gone` | The kernel released the program during `stat reattach`. The final counts stay in the row |
| `skipped` | Attachment failed. See stderr or `skip_reason` in JSON. A failed reattachment keeps the counts collected before the gap |

For `-i`, bpf-ninja checks the interface at each reading.
A switch to a program loaded before startup can leave even a followed hook uncovered.
For later loads, the final reading checks each hook after pending attachments settle.
A covered hook stays in `follow`. A `replaced` row keeps the original counts and makes the run incomplete.

New states may be added in later versions.

After two hooks of program 42 were loaded again as program 57, the table looks like this:

```
POINT  PROG  FUNC                 STATE    CALLS  DELTA  RMISS  DELTA  GAPS  DELTA  GAP_MS
1      42    ninja_sessions       follow  118000      0      0      0     0      0       0
2      42    ninja_sessions_miss  follow     312      0      0      0     0      0       0
3      57    ninja_sessions       follow   30000   5021      0      0     1      0      23
4      57    ninja_sessions_miss  follow      75     12      0      0     1      0      23
```

- The rows of a new program appear together after bpf-ninja checks all its hooks and determines which attachments were late.
- stderr then says `now also counting prog 57`. The rows of program 42 stay; nothing tells whether that program still runs somewhere.
- If another observer is on the new program, none of its hooks is counted and all of its rows are `skipped`.
- Hooks are followed as in a capture, with the same reasons for a gap; see [Follow a hook across reloads](../inject-hook-capture.md#follow-a-hook-across-reloads). `--no-follow` counts only the programs named at the start.

## Judge whether the counts are complete

The run ends with a status line on stderr.
A run that follows a hook adds the follow fields of a [capture status](../../capture-lifecycle.md).

```
stat status=incomplete recursion_misses=0 follow_attached=2 follow_held=0 follow_gaps=2 follow_gap_ms=46
```

The status is `incomplete` when at least one of these holds:

- `recursion_misses` is not 0. The kernel skips an observer that is already running on the same CPU.
- There was a follow gap: a later program ran, or may have run, without the observer.
- A minimum or maximum has nonzero `lost_updates`.
- A row is `replaced`.
- More programs were loaded than can be followed. The line then has `follow_over_limit=N`, the number of functions left out.
- The final read or a count write failed. Either error gives exit code 1. An `incomplete` count alone gives exit code 0.

During periods covered by the observer, the true number of matching calls is at least `calls` and at most `calls + recursion_misses`.
This range does not include the calls in `NOPKT`, and it says nothing about the sums.

A reading that fails while the run goes on is left out with a warning, and the next one covers the longer time.

## Print JSON Lines

With `--json`, stdout has only JSON, one object per line.
Every reading prints one `stat` line per row, and the run ends with one `status` line.

```json
{"type":"stat","stat":1,"time":"2026-12-25T10:00:02Z","interval_ms":1000,"point":1,"slot":0,"prog_id":42,"func":"xdp_main","mode":"entry","state":"nofollow","calls":{"total":9804,"delta":4783},"values":[{"name":"bytes","form":"sum","expr":"pkt_len()","total":8020118,"delta":3909896,"missing":{"total":0,"delta":0}}],"recursion_misses":{"total":0,"delta":0}}
{"type":"stat","stat":1,"time":"2026-12-25T10:00:02Z","interval_ms":1000,"point":2,"prog_id":43,"func":"classify","mode":"entry","state":"skipped","skip_reason":"program (id=43) function \"classify\": observer_load_failed: ..."}
{"type":"status","status":"complete","recursion_misses":0}
```

| Field of a `stat` line | Meaning |
|---|---|
| `time` | Time of the reading, in UTC |
| `interval_ms` | Milliseconds since the previous reading. Missing in the first one |
| `point`, `prog_id`, `func`, `state` | The columns `POINT`, `PROG`, `FUNC` and `STATE` |
| `by` | Grouping key as written. The total has neither `key` nor `other` |
| `key` | Integer `value` and, when known, `name` for a key row |
| `key.address` | Text of an IPv4, IPv6 or MAC address. The numeric value is also present |
| `key.value_hi` | For keys wider than 64 bits, the upper bits as an unsigned integer, even when zero. The full number is `value_hi × 2⁶⁴ + value`. Read both parts as unsigned integers without rounding |
| `other` | `true` only on the `other` row |
| `stat` | Table number in command order, starting at 1 |
| `slot` | Target number in the BPF map `ninja_table_N` for table N, as `bpftool map dump` shows it |
| `mode` | `entry` or `exit` |
| `skip_reason` | Why the row is `skipped` |
| `calls` | Matching calls |
| `values` | The other columns, in the order you wrote them; an empty list with `calls` alone |
| `no_packet` | Calls without a readable packet. Missing where they cannot occur |
| `recursion_misses` | The column `RMISS` |
| `follow_gaps`, `follow_gap_ms` | The columns `GAPS` and `GAP_MS`, for a followed function. For a `skipped` row the time ends at the report, so the unobserved time is longer |

### Read the values

- `calls`, `no_packet`, `recursion_misses` and the follow fields are objects with `total` and `delta`. `delta` is missing in the first reading.
- A sum in `values` has the same two fields, and `name`, `form` (`sum`) and `expr`, the summed expression. `missing` counts the calls whose value could not be read; for `pkt_len()` it is always 0.
- A `skipped` row that never counted has no `slot`, `calls`, `values`, `no_packet` or `recursion_misses`.
- The `status` line has `status` and `recursion_misses`. When the run followed a hook, it also has `follow_attached`, `follow_held`, `follow_gaps` and `follow_gap_ms`. `follow_over_limit` is there only when it is not 0.

### What stays the same

- The names and meanings of these fields do not change. Later versions only add fields and values of `state`, so ignore what you do not know.
- `interval_ms` and `delta` are there only when the same output has an earlier reading.
- A foreground run prints a row while it holds its observer, and once more with the final values after the observer was detached.
- `point` identifies one observation point in a run. `slot` may be used again for another row in later versions, and nothing else about the map is promised.
- Numbers are written in decimal and can exceed 2^53. Read them with a parser that keeps large integers.

## Know the limits

- A run entered through a tail call passes neither the entry nor the exit observer of the called program, so it is not counted there. Count it at an `entry` hook of `inject-run`; see [Observe program entry and failed tail calls](../inject-call-and-capture.md#observe-program-entry-and-failed-tail-calls).
- When another tool attaches to or detaches from the same function, calls running at that moment can skip the exit observer. `recursion_misses` does not show them.
- In a foreground run, the rows of replaced programs stay in the output, and their programs and maps stay loaded until the run ends. For counters held by `inject-run`, see [Release unused program versions](#release-unused-program-versions).
- A run follows at most 1,024 functions of later programs. Functions beyond that are not counted and have no row.
- Counts start at 0 in every run. The map is freed when the run ends.
- On kernels 7.0 to 7.2.5, bpf-ninja does not attach to a function of a program that uses tail calls when another tracing program is already attached to it. The row is `skipped`; with a single target the run stops. See [Check the combinations that cannot be used](gated-capture.md#check-the-combinations-that-cannot-be-used).

## Count from load time with inject-run

For a long-running loader, put `stat` in the [rules file](../inject-reference.md#rule-keys).
Save this example as `rules.json` to count each lookup hit, lookup miss and update from the first call.
Update hooks get a second table that breaks down calls by return code.

```json
[{"program": "xdp_main", "auto": true, "ops": ["lookup:any", "update:any"], "hook": "ninja",
  "stat": [
    {"func": "*",        "count": "calls"},
    {"func": "*_update", "count": "calls by arg:status.ret"}
  ]}]
```

```bash
sudo bpf-ninja inject-run --config rules.json -- ./my-loader

# In another terminal
sudo bpf-ninja stat
sudo bpf-ninja stat --json
```

- `func` matches the whole name of a hook generated by this rule.
  Only `*` is special and matches any number of characters, including zero.
  For each load, `inject-run` warns once per entry that matched no hook.
- Each matching `count` adds one table in array order and takes one `--stat` expression.
  The optional `filter` string and `arg_filter` array of strings work like `--filter` and repeated `--arg-filter`.
  All entries for one hook must use the same filter text and argument filters in the same order.
- The first load with a matching hook creates its counter.
  Rules that select the same hook name share one counter if the tables and filters agree.
  Each program gets its own rows.
  A rule that omits the counter contributes no rows.

### Generate rules with counters

When listing calls without `--config` or `BPF_NINJA_INJECT_CONFIG`, omit `--func` to put each `--stat` in every suggested rule.
This run only lists calls.
Start counting by running the loader with the resulting `rules.json` as above.

```bash
sudo bpf-ninja inject-run --lookups-json lookups.json --stat calls --stat bytes -- ./my-loader
jq '[.programs[].rule | values]' lookups.json > rules.json
```

Each rule gets `{"func":"*","count":"calls"}` and `{"func":"*","count":"bytes"}` in its `stat` array.

### Select hooks by name

You can also use `--func` once per hook with or without counters in the rules.
For example, if the rules generate `ninja_sessions` and leave it out of `stat`, count lookup hits with this command.

```bash
sudo bpf-ninja inject-run --config rules.json --func ninja_sessions --stat calls -- ./my-loader
```

Each `--stat` adds a table to every hook selected by `--func` across all rules.
If a rule requests the same hook, the explicit counter runs and `inject-run` refuses the rule's request.
For IPv4 lengths by destination and the overall TTL range, replace `--stat calls` above with
`--filter 'eth/ipv4' --stat '(bytes, hist(pkt_len())) by ipv4.dst' --stat '(min(ipv4.ttl), max(ipv4.ttl))'`.

### Read the tables

Each table accepts up to eight value columns. Packet expressions and packet keys share eight slots across the tables for each hook.
A key wider than 64 bits uses two slots.
The JSON field `stat` numbers the tables from 1 for each hook.

Counters run at hook entry, including at an injected `entry` hook.
To narrow the selection, use `--arg-filter 'site==42'` or a Kunai filter such as `--filter 'eth/ipv4'`.
One packet can call a hook several times.

- Group by a packet field, an integer argument or a member such as `arg:status.ret`.
- For a hook with a `site` parameter, `by arg:site` uses the call positions of each load.
  Both `inject-run` and `stat add` know these positions without `--hooks-json`.
  Positions can change on reload. The filter `site==42` always selects the number 42.
- Hook entry has no program verdict, so `by action` is unavailable.
  Pinned sets (including `by @NAME`), `-w` and a `capture` clause are also unavailable.

Both commands must run as root in the same network namespace.
If several supervisors are running, use `stat --pid PID` with the PID of `inject-run`.
Each reader gets one snapshot without resetting any counts.
JSON uses the same `by`, `key` and `other` fields as a foreground run, without deltas or intervals.
The loader keeps stdout.
The counters disappear when the loader and any traced children exit.

- Each reload adds a point for each selected hook present in the new program.
  The counter and following captures share a one-second wait.
  A late attachment has a gap, and a failed attachment has a `skipped` row.
  Neither fails the load.
- If a matched load falls back to the original program, the selected hooks get skipped rows with program ID 0.
  This ID also means the loaded ID could not be read.
  When adding a counter, a skipped row also reports earlier loads of the hook whose IDs were unavailable.
  Check stderr for hooks still waiting for a matching load.
- The status field `retained_programs` counts distinct programs held by these counters, including old generations.
  Even an idle program can run again.
  Its maps stay loaded while the counter holds it.
- A [following capture](../inject-hook-capture.md) can share the program.
  On kernels 7.0 through 7.2.5, a program that uses tail calls can have observers on different functions.
  A second attachment to the same function is refused.

### Release unused program versions

After a reload, run `sudo bpf-ninja stat reattach` to let the kernel free versions held only by counters.
This command does not reset the counts.
It detaches the selected counters from one version at a time and puts them back if that version still exists.
Calls during that gap go uncounted.

For example, suppose an interface has switched from program 42 to 57.
Only the `ninja_sessions` counter still holds 42.
Here are the relevant columns of two readings.

```text
$ sudo bpf-ninja stat
POINT  PROG  FUNC            STATE   CALLS  GAPS  GAP_MS
1      42    ninja_sessions  follow    120     0       0
2      57    ninja_sessions  follow     30     0       0

$ sudo bpf-ninja stat reattach ninja_sessions
ninja_sessions freed=1 reattached=1 left_alone=0 skipped=0

$ sudo bpf-ninja stat
POINT  PROG  FUNC            STATE   CALLS  GAPS  GAP_MS
1      42    ninja_sessions  gone      120     0       0
2      57    ninja_sessions  follow     35     1       2
```

Program 42 and its private maps can now be freed.
Its row keeps all 120 calls, and `retained_programs` falls from 2 to 1.
Program 57 counted five more calls in the same row and map slot.
The gap adds one to `GAPS` and its duration to `GAP_MS`, rounded up to milliseconds.
The status is now `incomplete`.

- Omit hook names to select all counters of one `inject-run`, or list names separated by spaces.
  Use `--pid PID` to select the supervisor and `--json` for one JSON object per hook.
  An unselected counter, a capture, an interface or a program array can keep a version alive.
- `left_alone` counts versions that keep their counters without a gap.
  For example, on kernels 7.0 through 7.2.5, another tracer on the same function of a program that makes tail calls would prevent reattachment.
  Check stderr for the reason.
- If attachment fails while the program still exists, `inject-run` tries once more.
  A second failure gives a `skipped` row with the earlier counts and the reason.
  A later `reattach` visits only attached counters.
  It neither frees row slots nor consumes new ones.

### Limits for a running loader

- Each table for a hook name and program type has its own [key row limit](#split-the-counts-by-a-key) across loads.
  Write `max_entries N` after the key in `--stat`, in a rule's `count`, or with `stat add`.
  For example, use `"count": "calls by arg:site max_entries 50000"`.
- The reader receives large tables in chunks. One read can wait behind another.
  If both are busy, retry when one finishes. New loads can attach while a reading is in progress.
- For each combination of hook name and program type, the loader allows up to 1,025 points, including failed attachments.
  Further loads get no row. Check `follow_over_limit` and the `incomplete` status.
- One `inject-run` accepts 32 tables across all hooks, including those waiting for a match.
  If a definition conflicts with an existing counter or exceeds the limit, `inject-run` refuses all the new tables for that hook.
  The load continues with a diagnostic from `inject-run` and an `incomplete` status from `stat`.
  If an argument is missing at attachment, the hook's tables show `skipped` for that program.
- For `stat add`, the loader remembers up to 65,536 hooks across loads, including earlier versions.
  If that history overflows, existing counters keep running. Restart `inject-run` before adding a new counter.

### Add or remove a counter while the loader runs

You can start `inject-run` without counters.
The rules must already provide the hooks you want to count.
For example, with a rule that adds a miss hook with a `site` parameter, run these commands in another terminal.

```bash
sudo bpf-ninja stat add --func ninja_sessions_miss --filter 'eth/ipv4' \
  --stat '(bytes, hist(pkt_len())) by arg:site' --stat '(lo=min(ipv4.ttl), hi=max(ipv4.ttl))'
sudo bpf-ninja stat --json
sudo bpf-ninja stat del ninja_sessions_miss
```

- `add` takes one hook name, one or more `--stat` options and the same optional filters as `inject-run`.
  It counts on programs this supervisor loaded that still have the hook, and on subsequent loads.
- The entire request must fit in 65,536 bytes, including JSON escaping and the final newline.
  If it is too large, shorten the filters or request fewer tables. No part of a rejected request takes effect.
- Existing programs start counting at attachment. Earlier calls are outside the count.
  Read with `stat` to check each attachment.
- Repeating the same request preserves the count and the rules it covers.
  To change `max_entries`, the tables, their order, columns or filters, delete the counter first.
  Adding it again starts at zero with new point numbers and covers all rules.
- `del` stops both new keys and increments, then waits for calls in progress.
  It prints the last counts before detaching the observers for that hook.
  This frees the tables for all programs with that hook name.
  Later loads cannot recreate the counter automatically.
- The final output includes every table, with histograms and the minimum and maximum values you requested.
  Use `stat del --json HOOK` for JSON Lines.
  Deletion still releases the resources if the final read or output fails.
  Other counters keep running.
- Use `--pid PID` on either command to select a supervisor.
  Only root in the same network namespace can request changes.
  The supervisor checks the program ID, load time, type, tag and generated hook before attaching.
