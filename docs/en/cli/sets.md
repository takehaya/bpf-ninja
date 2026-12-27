# Create and update set maps

A set is a hash map with BTF, pinned in bpffs.
The map key is the value to match, and the map value is a small tag.
You can add and delete entries during a capture without re-attaching.

- You need permission to manage eBPF Maps on Linux and a writable bpffs.
- Use a fresh pin name and do not overwrite an existing map. Even if you take a pin name from the examples, check on a shared host that it does not already exist.
- To clean up, save the output of `set list` and `set schema`, then remove only the pins you created yourself with `rm -- "$PIN"`.
  `set del` deletes entries; it does not unpin the map.
- The [runtime update recipe](../examples/runtime-sets.md) covers the full procedure, including using a dedicated namespace and cleaning up pins.

## Why use a set

`--arg-filter "imsi=X"` embeds the value in the instructions, so every change of value requires re-attaching.
A filter that refers to a set matches each packet against a list, such as a list of IMSIs, in an O(1) lookup.
Adding or deleting entries takes effect immediately in the running capture.

- The fields of a composite key are matched as an AND condition, in a single lookup.
- To express an OR condition, insert several entries.
- Partial keys cannot be matched. Give every field of the key.

## Basic flow

```bash
# 1) Create the set (pin a hash map with BTF)
sudo bpf-ninja set create /sys/fs/bpf/flows --key "imsi:u64,teid:u32" --max-entries 1024

# 2) Insert an entry by field name (the tool handles widths and padding)
sudo bpf-ninja set add /sys/fs/bpf/flows imsi=999990000000001 teid=0x3039 tag=1

# 3) Capture (name the set with --set, refer to it as @NAME)
sudo bpf-ninja -p 1661 --func upf_capture_point_ul \
  --set "flows=/sys/fs/bpf/flows" --arg-filter "@flows" -w out.pcap

# 4) Add and delete entries even during the capture
sudo bpf-ninja set add /sys/fs/bpf/flows imsi=999990000000777 teid=100
sudo bpf-ninja set del /sys/fs/bpf/flows imsi=999990000000001 teid=0x3039
sudo bpf-ninja set list /sys/fs/bpf/flows
sudo bpf-ninja set schema /sys/fs/bpf/flows

# 5) Resize when it runs out of room (keeps entries and the BTF schema)
sudo bpf-ninja set resize /sys/fs/bpf/flows --max-entries 4096
```

## Subcommands

| Command | What it does |
|---|---|
| `set create PIN --key SCHEMA [--value SCHEMA] [--max-entries N]` | Creates and pins a hash map with BTF. `--max-entries` defaults to 1024 (1 to 2^32-1) |
| `set add PIN field=value ... [tag=N] [max-bytes=N]` | Adds or updates an entry |
| `set del PIN field=value ...` | Deletes an entry |
| `set list PIN` | Prints every entry as `field=value ... tag=N state=S max-bytes=M`. For a map whose value is a single integer, the line ends at `tag=N` |
| `set schema PIN` | Prints the key layout read from the BTF of the map |
| `set resize PIN --max-entries N` | Changes the capacity |

## Keys

- Give `--key` as comma-separated `name:type` pairs (for example `"imsi:u64,teid:u32"`).
- The types are `u8`, `u16`, `u32`, `u64` and `ipv6` (a 16-byte address or SRv6 SID).
- Numeric fields are aligned to their own width, and `ipv6` fields to 8 bytes. The whole key is at most 64 bytes.
- Put a 24-bit VNI in a `u32` field and a MAC address in a `u64` field.
- `tag`, `max-bytes`, `max_bytes` and `state` cannot be used as key field names.
- Values can be decimal or hexadecimal with a `0x` prefix. `set list` prints them in decimal.
- A `u64` field also accepts MAC notation (`aa:bb:cc:dd:ee:ff`). `0xaabbccddeeff` gives the same key.
- Write an `ipv6` field in IPv6 notation; `set list` also prints it in IPv6 notation.
- A value that does not fit the width of its field, a missing field, or an undefined field is an error.

## Values and tags

By default, the value is a struct of type `tag:u32,state:u8,max_bytes:u64`.

| Field | Meaning |
|---|---|
| `tag` | A small number per entry. Without `tag=N`, it is 1 (a value that marks presence) |
| `state` | One of `active`, `capped` and `finalized`. The capture process changes it when the entry reaches its limit or when finalization completes |
| `max_bytes` | The limit on output bytes for the entry. Set it with `set add ... max-bytes=N`. Omitted or 0 means no limit |

- `set add` on an existing key overwrites it.
- An update with the same tag keeps `state`, and keeps `max-bytes` unless you specify a new one.
- See [Per-entry output limit](output.md#per-entry-output-limit-set-add--max-bytesn) for how to use `max-bytes`.
- A single integer of 1, 2, 4 or 8 bytes can also serve as the value, as with `--value "tag:u16"`.
  Such a map cannot hold a limit or a state, so `max-bytes=` is an error.
- A tag must be a number in the 32-bit capture tag range (`0..4294967295`) that fits the width of the field. Even on a `tag:u64` map, `set add` rejects tags above `4294967295`, and capture keeps the low 32 bits. `ipv6` is a key-only type.
- Tag 0 is the number for traffic that matches no set entry. An entry with tag 0 therefore cannot have a limit.
- For a map with the default value type, `set list` prints `tag=N state=S max-bytes=M`, and `max-bytes=unlimited` when there is no limit.

## Match function arguments (`--set` and `--arg-filter @NAME`)

Name a set with `--set "NAME=/sys/fs/bpf/path"` and refer to it with `--arg-filter "@NAME"`.
The key is built from the fentry arguments.
For static functions, both implicit keys and explicit `arg:` mappings require [verifiable argument positions](../arg-member-filter.md#check-that-arguments-stay-in-registers).

- By default, each BTF field of the key takes the argument with the same name.
- When the names differ, map them explicitly, as in `--set "flows=/sys/fs/bpf/flows,key(imsi=arg:subscriber,teid=arg:teid)"`.
  `()` are bash metacharacters, so quotes are required.
- `arg:` also accepts a member expression such as `key->dport`.
- `@NAME` combines with the other `--arg-filter` conditions using AND. You can define several `--set` flags.
- An argument wider than its key field, for example a u64 argument for a u32 field, is an error, because the value would be truncated.
- Scalar `--arg-filter @NAME` supports integer key fields (1, 2, 4, or 8 bytes); match `ipv6` keys in the packet DSL with `in @NAME`.
- `--arg-filter @NAME` works only with `--mode entry` and `--mode exit`. It cannot be combined with `--arg-echo`.

## Match packet fields (`layer[field in @NAME]` in the DSL)

When the value to match is in the packet rather than in an argument, as with a GTP TEID or an SRv6 SID, use a bracket predicate in the DSL.
The packet field itself is the key.
It works with `--mode entry`, `--mode exit` and `--mode xdp`.

```bash
# The set is the same (key = the value to match)
sudo bpf-ninja set create /sys/fs/bpf/teids --key "teid:u32"
sudo bpf-ninja set add    /sys/fs/bpf/teids teid=0x3039

# Match gtp.teid of the packet against the set
sudo bpf-ninja -p 1661 --set "teids=/sys/fs/bpf/teids" \
  'eth/ipv4/udp/gtp[teid in @teids]' -w out.pcap

# A composite key: list fields with commas in one bracket (AND within an entry)
sudo bpf-ninja set create /sys/fs/bpf/flows --key "teid:u32,msg_type:u8"
sudo bpf-ninja -i eth0 --mode xdp --set "flows=/sys/fs/bpf/flows" \
  'eth/ipv4/udp/gtp[teid in @flows, msg_type in @flows]'

# Match a 128-bit SRv6 SID (the IPv6 destination); the key type is ipv6
sudo bpf-ninja set create /sys/fs/bpf/sids --key "dst:ipv6"
sudo bpf-ninja set add    /sys/fs/bpf/sids dst=fc00::1
sudo bpf-ninja -i eth0 --mode xdp --set "sids=/sys/fs/bpf/sids" \
  'eth/ipv6[dst in @sids]'

# Match the N-th SID of the SRH segment list; segments[0] is the final destination
sudo bpf-ninja -i eth0 --mode xdp --set "sids=/sys/fs/bpf/sids" \
  'eth/ipv6/srv6[segments[0].addr in @sids]'

# Match the source MAC; a 48-bit MAC is a u64 key, written in MAC notation
sudo bpf-ninja set create /sys/fs/bpf/macs --key "src:u64"
sudo bpf-ninja set add    /sys/fs/bpf/macs src=aa:bb:cc:dd:ee:ff
sudo bpf-ninja -i eth0 --mode xdp --set "macs=/sys/fs/bpf/macs" \
  'eth[src in @macs]/ipv4/tcp'
```

### Names and types

- The DSL field name is the name of the set key field. `gtp[teid in @teids]` refers to the key field `teid`.
- For a single-field key, the name is only a label. `ipv6[dst in @sids]` also works with a key `sid:ipv6`.
- Numeric fields are in network order in the packet and in host order in `set add`. The tool converts them, so pass plain numbers to `set add`.
- An `ipv6` field is the raw bytes of the address. The packet and the value from `set add fc00::1` are matched in the same network order.
- The key type follows the smallest read width that holds the packet field.
  The 24-bit `vxlan.vni` and `geneve.vni` are `u32`, and the 48-bit `eth.src` and `eth.dst` are `u64`.
  The value is the field's numeric value, so give a VNI as `set add vni=100` and a MAC as `set add src=aa:bb:cc:dd:ee:ff`.
- If the packet field and the set field differ in width, it is an error.

### Key width

- While a set map itself allows a key of up to 64 bytes, keys built from the packet in a DSL filter are limited to 16 bytes in total.
  A TEID (4), an IMSI (8), a TEID and an IMSI (12), and an SRv6 SID (16) all fit.
- Each numeric field is at most 8 bytes, and an `ipv6` field is 16 bytes. A 16-byte key uses the entire limit on its own.
- A bit slice can be a key if it is 64 bits or narrower, or if it covers a whole 128-bit field, as in `ipv6.dst[0:128]`. A slice of 65 to 127 bits is a type error.
- For a slice that does not start on a byte boundary, the key width is the read width that holds the bit range in the header.
  `ipv6[traffic_class[0:4] in @tc]` gives a `u8` key, and the DSCP slice `ipv6[traffic_class[0:6] in @dscp]` gives a `u16` key.

### Where you can write it

- You can use aux fields with a constant index. `srv6[segments[0].addr in @sids]` refers to entry 0 of the segment list.
- On a stack whose entries vary in length, such as `ipv6[exts[1].next_header in @nh]`, a constant index still works: bpf-ninja walks the preceding entries to find the position. A packet without that entry does not match.
- An option field whose position the parser finds by walking, such as `tcp[mss.value in @NAME]`, can also be a key. A packet without that option does not match.
- A bracket accepts only a constant index `[N]`. For a dynamic index such as `segments[srv6.last_entry]`, or for `any()` and `all()` without an index, use a `where` clause.
- `@NAME` combines by AND with the other conditions in the bracket and with the conditions on other layers.
- `in @NAME` can be used only inside a bracket predicate, not in a `where` clause.
- `in @NAME` can be given only on a required layer without a quantifier.
  An optional or repeated layer such as `vlan[...]?`, or a branch of an alternation such as `(vlan[...]|qinq)`, is an error. The filter could succeed without that layer, and the key value would then be undefined.
- Giving the same key field of the same set twice is an error, because a set is looked up only once, with a single key.

### Several values and several sets

To express an OR condition, add several entries to the same set.
Each entry is an independent key, and the packet matches if it matches any of them.

```bash
# (imsi=999990000000001 and teid=0x1000) or
# (imsi=999990000000777 and teid=0x2000)
sudo bpf-ninja set add $PIN imsi=999990000000001 teid=0x1000 tag=1
sudo bpf-ninja set add $PIN imsi=999990000000777 teid=0x2000 tag=1
```

You can also combine several sets in one filter.
Define several `--set` flags, and list them with commas in the DSL, as in `layer[a in @s1, b in @s2]`.
A comma in a bracket means AND, so the packet passes only when both fields match their sets.

```bash
sudo bpf-ninja set create /sys/fs/bpf/src --key "sport:u16"
sudo bpf-ninja set create /sys/fs/bpf/dst --key "dport:u16"
sudo bpf-ninja set add /sys/fs/bpf/src sport=1111
sudo bpf-ninja set add /sys/fs/bpf/dst dport=443
sudo bpf-ninja -i eth0 --mode xdp \
  --set "src=/sys/fs/bpf/src" --set "dst=/sys/fs/bpf/dst" \
  'eth/ipv4/tcp[sport in @src, dport in @dst]'
```

## Use a map created elsewhere

- You can use a hash map whose key has BTF.
  The key is an integer of 1, 2, 4 or 8 bytes, a `__u8[16]`, or a struct that holds only these. The whole key is at most 64 bytes.
  Bitfields and unaligned fields cannot be used.
- Recreate a map without BTF with `set create`.
- `set schema PIN` prints the name, type, and offset of each key field that bpf-ninja read from the BTF, the sizes of the key and the value, and `max_entries`. Use the field names it shows in `set add`, and its offsets when you write to the map directly with bpftool.
- The value is a single integer or a struct that starts with `tag`. The only fields the struct can add are `state` (u8) and `max_bytes` (u64).
- Capture tags are 32-bit (`0..4294967295`). Even on a `tag:u64` map, `set add` rejects tags above `4294967295`, and the capture keeps only the low 32 bits.
- When you write directly with bpftool or another tool, fill the padding with zeros. The hash covers every byte of the key, so a key with non-zero padding does not match.
  `bpf-ninja set add` does this for you.

## Resize

Once you create an eBPF Map, its capacity is fixed.
`set resize` creates a new map with the same schema, copies every entry, and then replaces the pin.

1. Stop the writers that update the map, and stop the capture. Entries added to the old map between the copy and the replacement are lost.
2. Run `set resize PIN --max-entries N`.
3. Attach the capture again. A capture keeps using the map it attached to, so the new capacity takes effect from this re-attach.

- The capacity cannot be made smaller than the current number of entries.
- A leftover temporary pin `${PIN}_resize_tmp` is an error. Check whether a previous resize ended abnormally or another resize is running, then remove it.
- If you give the same capacity, the command exits without doing anything.

## Try it locally

The `set` subcommands work without a capture target.
To see how a set behaves, create a map, add and delete entries, and check the contents with `set list` and `set schema`.
This needs root and a mounted bpffs.

```bash
PIN=/sys/fs/bpf/bpfninja_handtest

# 1) Create and pin a hash map with BTF; here the value is only a u32 tag
sudo bpf-ninja set create $PIN --key "imsi:u64,teid:u32" --value "tag:u32" --max-entries 1024

# 2) Insert entries by field name; tag becomes the value
sudo bpf-ninja set add $PIN imsi=999990000000001 teid=0x3039 tag=1
sudo bpf-ninja set add $PIN imsi=999990000000777 teid=100    tag=2

# 3) Read them back
sudo bpf-ninja set list   $PIN
sudo bpf-ninja set schema $PIN

# 4) Overwrite
sudo bpf-ninja set add  $PIN imsi=999990000000777 teid=100 tag=9
sudo bpf-ninja set list $PIN | grep 999990000000777              # now tag=9

# 5) Delete
sudo bpf-ninja set del  $PIN imsi=999990000000001 teid=0x3039
sudo bpf-ninja set list $PIN
```

The output of step 3 looks like this.
The order follows the hash map walk, so it varies between runs and kernels.

```text
$ sudo bpf-ninja set list $PIN
imsi=999990000000777 teid=100 tag=2
imsi=999990000000001 teid=12345 tag=1

$ sudo bpf-ninja set schema $PIN
hash map: key 16 B, value 4 B, max_entries 1024
  imsi                 u64   offset 0
  teid                 u32   offset 8
note: entries must zero all padding bytes (hash covers the full key)
```

- An entry added in hexadecimal, as with `teid=0x3039`, is shown by `set list` in decimal, as 12345.
- `set list` lists the entries in the map. It does not show which entry matched.

### Inspect the map with bpftool

A set map has BTF, so `bpftool map dump` prints it with field names.
You can compare it with the output of `set list`.

```bash
sudo bpftool map dump pinned $PIN
```

```text
[{
        "key": {
            "imsi": 999990000000777,
            "teid": 100
        },
        "value": 2
    }, ...
```

This is the default output of a bpftool that uses libbpf.
An older bpftool may print the fields as plain text instead.

### A 16-byte SID key

```bash
sudo bpf-ninja set create /sys/fs/bpf/sids --key "dst:ipv6"
sudo bpf-ninja set add    /sys/fs/bpf/sids dst=fc00::1
sudo bpf-ninja set list   /sys/fs/bpf/sids     # dst=fc00::1 tag=1 state=active max-bytes=unlimited
sudo bpf-ninja set schema /sys/fs/bpf/sids     # dst  ipv6  offset 0
```
