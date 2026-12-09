# Create and update set maps

A set is a hash map with BTF, pinned in bpffs.
The map key is the value to match, and the map value is a small tag.
You can add and delete entries during a capture without re-attaching.

- You need the privilege to operate BPF maps on Linux and a writable bpffs.
- Use a new pin name and do not overwrite an existing map. Even when you use a pin name from the examples, check on a shared host that it does not exist yet.
- To clean up, save the output of `set list` and `set schema`, then remove only the pins you created yourself with `rm -- "$PIN"`.
  `set del` deletes entries; it does not unpin the map.
- The [runtime update recipe](../examples/runtime-sets.md) covers the full procedure, including the use of a dedicated namespace and the cleanup of pins.

## Why use a set

`--arg-filter "imsi=X"` embeds the value in the instructions, so every change of value needs a re-attach.
A filter that refers to a set matches each packet against a list, such as a list of IMSIs, with an O(1) lookup.
Adding and deleting entries takes effect at once in the running capture.

- The fields of a composite key are matched as an AND condition, in one lookup.
- An OR condition is expressed by inserting several entries.
- Partial keys cannot be matched. Give every field of the key.

## Basic flow

```bash
# 1) set を作る (BTF 付きの hash map を pin する)
sudo bpf-ninja set create /sys/fs/bpf/flows --key "imsi:u64,teid:u32" --max-entries 1024

# 2) entry を入れる (フィールド名で指定する。幅とパディングはツールが合わせる)
sudo bpf-ninja set add /sys/fs/bpf/flows imsi=999990000000001 teid=0x3039 tag=1

# 3) capture する (--set で名前を付け、@NAME で参照する)
sudo bpf-ninja -p 1661 --func upf_capture_point_ul \
  --set "flows=/sys/fs/bpf/flows" --arg-filter "@flows" -w out.pcap

# 4) capture 中でも出し入れできる
sudo bpf-ninja set add /sys/fs/bpf/flows imsi=999990000000777 teid=100
sudo bpf-ninja set del /sys/fs/bpf/flows imsi=999990000000001 teid=0x3039
sudo bpf-ninja set list /sys/fs/bpf/flows
sudo bpf-ninja set schema /sys/fs/bpf/flows

# 5) 容量が足りなくなったら resize する (entry と BTF のスキーマは保つ)
sudo bpf-ninja set resize /sys/fs/bpf/flows --max-entries 4096
```

The steps are: create the set (pin a hash map with BTF); insert an entry by field name, with the tool handling widths and padding; capture, naming the set with `--set` and referring to it with `@NAME`; add and delete entries during the capture; and resize the set when it runs out of room, keeping its entries and its BTF schema.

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
- Values can be decimal or hexadecimal with `0x`. `set list` prints them in decimal.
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
- An update with the same tag keeps `state`, and keeps `max-bytes` if you do not give it.
- How to use `max-bytes` is explained in [Per-entry output limit](output.md#per-entry-output-limit-set-add--max-bytesn).
- A single integer of 1, 2, 4 or 8 bytes can also be the value, as with `--value "tag:u16"`.
  Such a map cannot hold a limit or a state, so `max-bytes=` is an error.
- A tag must be a number that fits the width of the field. `ipv6` is a key-only type.
- Tag 0 is the number for traffic that matches no set entry. An entry with tag 0 therefore cannot have a limit.
- For a map with the default value type, `set list` prints `tag=N state=S max-bytes=M`, and `max-bytes=unlimited` when there is no limit.

## Match function arguments (`--set` and `--arg-filter @NAME`)

Name a set with `--set "NAME=/sys/fs/bpf/path"` and refer to it with `--arg-filter "@NAME"`.
The key is built from the fentry arguments.

- By default, each BTF field of the key takes the argument with the same name.
- When the names differ, map them explicitly, as in `--set "flows=/sys/fs/bpf/flows,key(imsi=arg:subscriber,teid=arg:teid)"`.
  `()` are bash metacharacters, so quotes are required.
- `arg:` also accepts a member expression such as `key->dport`.
- `@NAME` is combined with the other `--arg-filter` conditions by AND. You can define several `--set` flags.
- An argument wider than its key field is an error, because the value would be truncated (for example, a u64 argument for a u32 field).
- `--arg-filter @NAME` works only with `--mode entry` and `--mode exit`. It cannot be combined with `--arg-echo`.

## Match packet fields (`layer[field in @NAME]` in the DSL)

When the value to match is in the packet rather than in an argument, as with a GTP TEID or an SRv6 SID, use a bracket predicate of the DSL.
The packet field itself is the key.
It works with `--mode entry`, `--mode exit` and `--mode xdp`.

```bash
# set は同じ (キー = 照合する値)
sudo bpf-ninja set create /sys/fs/bpf/teids --key "teid:u32"
sudo bpf-ninja set add    /sys/fs/bpf/teids teid=0x3039

# packet の gtp.teid を set と照合する
sudo bpf-ninja -p 1661 --set "teids=/sys/fs/bpf/teids" \
  'eth/ipv4/udp/gtp[teid in @teids]' -w out.pcap

# 複合キーは 1 つの角括弧にカンマで並べる (entry の中は AND)
sudo bpf-ninja set create /sys/fs/bpf/flows --key "teid:u32,msg_type:u8"
sudo bpf-ninja -i eth0 --mode xdp --set "flows=/sys/fs/bpf/flows" \
  'eth/ipv4/udp/gtp[teid in @flows, msg_type in @flows]'

# 128 bit の SRv6 SID (IPv6 の宛先) を照合する。キーの型は ipv6
sudo bpf-ninja set create /sys/fs/bpf/sids --key "dst:ipv6"
sudo bpf-ninja set add    /sys/fs/bpf/sids dst=fc00::1
sudo bpf-ninja -i eth0 --mode xdp --set "sids=/sys/fs/bpf/sids" \
  'eth/ipv6[dst in @sids]'

# SRH の segment list の N 番目の SID を照合する。segments[0] は最終の宛先
sudo bpf-ninja -i eth0 --mode xdp --set "sids=/sys/fs/bpf/sids" \
  'eth/ipv6/srv6[segments[0].addr in @sids]'

# 送信元 MAC を照合する。48 bit の MAC は u64 のキーで、値は MAC の表記で書ける
sudo bpf-ninja set create /sys/fs/bpf/macs --key "src:u64"
sudo bpf-ninja set add    /sys/fs/bpf/macs src=aa:bb:cc:dd:ee:ff
sudo bpf-ninja -i eth0 --mode xdp --set "macs=/sys/fs/bpf/macs" \
  'eth[src in @macs]/ipv4/tcp'
```

The examples match, in order: `gtp.teid` against a set whose key is the value to match; a composite key, written as a comma-separated list in one bracket (AND within an entry); a 128-bit SRv6 SID (the IPv6 destination) with a key of type `ipv6`; the N-th SID of the SRH segment list, where `segments[0]` is the final destination; and the source MAC, a 48-bit value in a `u64` key that you can write in MAC notation.

### Names and types

- The DSL field name is the field name of the set key. `gtp[teid in @teids]` refers to the key field `teid`.
- For a key with a single field, the name is only a label. `ipv6[dst in @sids]` also works with a key `sid:ipv6`.
- Numeric fields are in network order in the packet and in host order in `set add`. The tool converts them, so give plain numbers to `set add`.
- An `ipv6` field is the raw bytes of the address. The packet and the value from `set add fc00::1` are matched in the same network order.
- The key type follows the smallest read width that holds the packet field.
  The 24-bit `vxlan.vni` and `geneve.vni` are `u32`, and the 48-bit `eth.src` and `eth.dst` are `u64`.
  The value is the numeric value of the field, so give a VNI as `set add vni=100` and a MAC as `set add src=aa:bb:cc:dd:ee:ff`.
- If the packet field and the set field differ in width, it is an error.

### Key width

- A key built from the packet is at most 16 bytes in total.
  A TEID (4), an IMSI (8), a TEID and an IMSI (12) and an SRv6 SID (16) all fit.
- Each numeric field is at most 8 bytes, and an `ipv6` field is 16 bytes. A 16-byte key uses up the limit by itself.
- A bit slice can be a key if it is 64 bits or narrower, or if it covers a whole 128-bit field, as in `ipv6.dst[0:128]`. A slice of 65 to 127 bits is a type error.
- For a slice that does not start on a byte boundary, the key width is the read width that holds the bit range in the header.
  `ipv6[traffic_class[0:4] in @tc]` gives a `u8` key, and the DSCP slice `ipv6[traffic_class[0:6] in @dscp]` gives a `u16` key.

### Where you can write it

- You can use aux fields with a constant index. `srv6[segments[0].addr in @sids]` refers to entry 0 of the segment list.
- On a stack whose entries vary in length, such as `ipv6[exts[1].next_header in @nh]`, a constant index still works: bpf-ninja walks the preceding entries to find the position. A packet without that entry does not match.
- An option field whose position the parser finds by walking, such as `tcp[mss.value in @NAME]`, can also be a key. A packet without that option does not match.
- A bracket accepts only a constant index `[N]`. For a dynamic index such as `segments[srv6.last_entry]`, or for `any()` and `all()` without an index, use a `where` clause.
- `@NAME` is combined by AND with the other conditions in the bracket and with the conditions on other layers.
- `in @NAME` can be used only inside a bracket predicate, not in a `where` clause.
- `in @NAME` can be given only on a required layer without a quantifier.
  An optional or repeated layer such as `vlan[...]?`, or a branch of an alternation such as `(vlan[...]|qinq)`, is an error. The filter could succeed without that layer, and the key value would then be undefined.
- Giving the same key field of the same set twice is an error, because a set is looked up once, with one key.

### Several values and several sets

To express an OR condition, add several entries to the same set.
Each entry is an independent key, and the packet matches if it matches any of them.

```bash
# (imsi=999990000000001 かつ teid=0x1000) または
# (imsi=999990000000777 かつ teid=0x2000)
sudo bpf-ninja set add $PIN imsi=999990000000001 teid=0x1000 tag=1
sudo bpf-ninja set add $PIN imsi=999990000000777 teid=0x2000 tag=1
```

This matches (imsi=999990000000001 and teid=0x1000) or (imsi=999990000000777 and teid=0x2000).

You can also combine several sets in one filter.
Define several `--set` flags, and in the DSL list them with commas, as in `layer[a in @s1, b in @s2]`.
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

- A hash map whose key has BTF can be used.
  The key is an integer of 1, 2, 4 or 8 bytes, a `__u8[16]`, or a struct that holds only these. The whole key is at most 64 bytes.
  Bitfields and unaligned fields cannot be used.
- Recreate a map without BTF with `set create`.
- `set schema PIN` prints the name, type and offset of each key field that bpf-ninja read from the BTF, the sizes of the key and the value, and `max_entries`. Use the field names it shows in `set add`, and its offsets when you write to the map directly with bpftool.
- The value is a single integer or a struct that starts with `tag`. The only fields the struct can add are `state` (u8) and `max_bytes` (u64).
- When you write directly with bpftool or another tool, fill the padding with zeros. The hash covers every byte of the key, so a key with non-zero padding does not match.
  `bpf-ninja set add` does this for you.

## Resize

The capacity of a BPF map cannot change after it is created.
`set resize` creates a new map with the same schema, copies every entry and then replaces the pin.

1. Stop the writers that update the map, and the capture. Entries added to the old map between the copy and the replacement are lost.
2. Run `set resize PIN --max-entries N`.
3. Attach the capture again. A running capture keeps using the old map it attached to, so the new capacity takes effect at the next attach.

- The capacity cannot be made smaller than the current number of entries.
- If the temporary pin `${PIN}_resize_tmp` is left over, it is an error. Check whether a previous resize ended abnormally or another resize is running, then remove it.
- If you give the same capacity, the command exits without doing anything.

## Try it locally

The `set` subcommands work without a capture target.
You can see how a set behaves by creating a map, adding and deleting entries, and checking the contents with `set list` and `set schema`.
This needs root and a mounted bpffs.

```bash
PIN=/sys/fs/bpf/bpfninja_handtest

# 1) BTF 付きの hash map を作って pin する。この例では value を u32 の tag だけにする
sudo bpf-ninja set create $PIN --key "imsi:u64,teid:u32" --value "tag:u32" --max-entries 1024

# 2) フィールド名で entry を入れる。tag が value になる
sudo bpf-ninja set add $PIN imsi=999990000000001 teid=0x3039 tag=1
sudo bpf-ninja set add $PIN imsi=999990000000777 teid=100    tag=2

# 3) 読み戻す
sudo bpf-ninja set list   $PIN
sudo bpf-ninja set schema $PIN

# 4) 上書きする
sudo bpf-ninja set add  $PIN imsi=999990000000777 teid=100 tag=9
sudo bpf-ninja set list $PIN | grep 999990000000777              # tag=9 になる

# 5) 消す
sudo bpf-ninja set del  $PIN imsi=999990000000001 teid=0x3039
sudo bpf-ninja set list $PIN
```

The steps create and pin a hash map with BTF whose value is only a u32 tag, insert entries by field name with the tag as the value, read them back, overwrite one entry (its tag becomes 9), and delete an entry.

The output of step 3 looks like this.
The order is the order of the hash map walk, so it varies between runs and kernels.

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

[Back to the DSL usage guide](../dsl-usage.md)
