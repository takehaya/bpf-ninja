# Manual Test: bpf-ninja Packet Capture

Step-by-step manual verification of bpf-ninja features.
Starting from basic fentry/fexit on entry functions,
progressing through `--func` subfunction probing, and tail call environments.

Use a disposable Linux environment.
Stop if `nstest`, `vtest0`, or `vtest1` already exists.
Stop each capture with Ctrl-C before cleanup.
Remove only the resources created by this procedure.
See the [documentation entry point](../README.md).
For a missing subfunction or `Subprog` error, see [attach troubleshooting](attach-troubleshooting.md).
For load-time hooks via the experimental `inject-run` launcher, see the separate [injection walkthrough](inject-run.md#walk-through-an-example).

## Prerequisites

- Linux kernel 6.x or later (bpf2bpf call + tail call coexistence support)
- Root privileges
- clang, bpftool, tcpdump
- A C compiler (cgo uses gcc by default), libpcap development files (Debian/Ubuntu: `libpcap-dev`) and its runtime
- An `enable_libpcap` build, because section 1.5 exercises legacy `--cbpf` filters

## 0. Build

```bash
cd /path/to/bpf-ninja
CGO_ENABLED=1 go build -tags enable_libpcap -o bpf-ninja ./cmd/bpf-ninja/
```

---

## Part 1: fentry/fexit on Entry Functions

The simplest case. Attach to the XDP program's entry function and capture packets.

### 1.1 Create Test Program

```bash
cat > /tmp/xdp_simple.c << 'EOF'
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

SEC("xdp")
int xdp_pass(struct xdp_md *ctx) {
    return 2; /* XDP_PASS */
}

char _license[] SEC("license") = "GPL";
EOF
clang -O2 -g -target bpf -c /tmp/xdp_simple.c -o /tmp/xdp_simple.o
```

### 1.2 Set Up Environment

```bash
sudo ip netns add nstest
sudo ip link add vtest0 type veth peer name vtest1
sudo ip link set vtest1 netns nstest
sudo ip addr add 10.77.0.1/24 dev vtest0
sudo ip netns exec nstest ip addr add 10.77.0.2/24 dev vtest1
sudo ip link set vtest0 up
sudo ip netns exec nstest ip link set vtest1 up
sudo ip netns exec nstest ip link set lo up

# Attach XDP program
sudo ip link set dev vtest0 xdp obj /tmp/xdp_simple.o sec xdp
```

Verify connectivity:

```bash
sudo ip netns exec nstest ping -c 3 10.77.0.1
```

### 1.3 fentry (Capture Before XDP Processing)

Terminal 1:

```bash
sudo ./bpf-ninja -i vtest0 -v | tcpdump -n -r -
```

Terminal 2:

```bash
sudo ip netns exec nstest ping -c 5 10.77.0.1
```

Expected: ICMP packets are captured.

### 1.4 fexit (Capture After XDP Processing)

```bash
sudo ./bpf-ninja -i vtest0 --mode exit -v | tcpdump -n -r -
```

Expected: ICMP packets are captured.

### 1.5 With Filters

```bash
# Matching filter
sudo ./bpf-ninja -i vtest0 "eth/ipv4/icmp" -v | tcpdump -n -r -

# Non-matching filter
sudo ./bpf-ninja -i vtest0 --cbpf "tcp port 80" -v | tcpdump -n -r -
```

Run each command separately.
Wait for `capturing (...)...`, then send ping from terminal 2.
Press Ctrl-C in terminal 1 after sending and inspect the shutdown summary.
The DSL chain `eth/ipv4/icmp` records ICMP; legacy `--cbpf "tcp port 80"` reports `0 packets captured`.
Do not use `-c 3` to stop the negative case: no matching packets will advance the count.
If startup fails or the shutdown summary is missing, the test has not confirmed a zero-packet result.

### 1.6 Pcap File Output

```bash
sudo ./bpf-ninja -i vtest0 "eth/ipv4/icmp" -w /tmp/capture.pcap -c 5
# In another terminal, after capturing (...)... appears:
# sudo ip netns exec nstest ping -c 5 10.77.0.1
# After capture exits successfully:
tcpdump -n -r /tmp/capture.pcap
```

Expected: A pcap file is generated and readable by tcpdump.

### 1.7 Cleanup

```bash
sudo ip link set dev vtest0 xdp off
sudo ip link delete vtest0 2>/dev/null
sudo ip netns delete nstest 2>/dev/null
```

---

## Part 2: Subfunction Probing with `--func`

Attach to `__noinline` subfunctions and capture packets.
The test program includes both global and static subfunctions.

### 2.1 Create Test Program

```
xdp_main
  └─ classify_packet  [global __noinline]
      └─ parse_headers  [static __noinline]
```

```bash
cat > /tmp/xdp_subfunc.c << 'EOF'
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#define ETH_P_IP     0x0800
#define IPPROTO_ICMP 1

struct ethhdr {
    unsigned char h_dest[6];
    unsigned char h_source[6];
    __be16        h_proto;
} __attribute__((packed));

struct iphdr {
    __u8   ihl_ver;
    __u8   tos;
    __be16 tot_len;
    __be16 id;
    __be16 frag_off;
    __u8   ttl;
    __u8   protocol;
    __be16 check;
    __be32 saddr;
    __be32 daddr;
} __attribute__((packed));

/* static __noinline: verified in the caller's context */
static __attribute__((noinline))
int parse_headers(struct xdp_md *ctx) {
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return -1;

    if (eth->h_proto != __builtin_bswap16(ETH_P_IP))
        return -1;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return -1;

    return ip->protocol;
}

/* global __noinline: verified independently by the verifier */
__attribute__((noinline))
int classify_packet(struct xdp_md *ctx) {
    int proto = parse_headers(ctx);
    if (proto == IPPROTO_ICMP)
        return 2; /* XDP_PASS */
    return 2; /* XDP_PASS */
}

SEC("xdp")
int xdp_main(struct xdp_md *ctx) {
    return classify_packet(ctx);
}

char _license[] SEC("license") = "GPL";
EOF
clang -O2 -g -target bpf -c /tmp/xdp_subfunc.c -o /tmp/xdp_subfunc.o
```

> **Note:** The subfunction body must be non-trivial (e.g., access `ctx->data`).
> A trivial body like `return 2;` will be constant-folded by `clang -O2`,
> eliminating the bpf2bpf call entirely.

### 2.2 Set Up Environment

```bash
sudo ip netns add nstest
sudo ip link add vtest0 type veth peer name vtest1
sudo ip link set vtest1 netns nstest
sudo ip addr add 10.77.0.1/24 dev vtest0
sudo ip netns exec nstest ip addr add 10.77.0.2/24 dev vtest1
sudo ip link set vtest0 up
sudo ip netns exec nstest ip link set vtest1 up
sudo ip netns exec nstest ip link set lo up

sudo ip link set dev vtest0 xdp obj /tmp/xdp_subfunc.o sec xdp
```

Verify connectivity:

```bash
sudo ip netns exec nstest ping -c 3 10.77.0.1
```

### 2.3 List Functions with `--list-funcs`

```bash
sudo ./bpf-ninja -i vtest0 --list-funcs
```

Expected output:

```
BTF functions in program (id=XXXX):
  parse_headers                            [static] present
  classify_packet                          [global] present
  xdp_main                                 [global] present
```

### 2.4 fentry on `classify_packet` (global)

```bash
sudo ./bpf-ninja -i vtest0 --func classify_packet -v | tcpdump -n -r -
```

Expected: ICMP packets are captured.

### 2.5 fentry on `parse_headers` (static)

```bash
sudo ./bpf-ninja -i vtest0 --func parse_headers -v | tcpdump -n -r -
```

Expected: Packets are captured as well.

### 2.6 fexit on Subfunction

```bash
sudo ./bpf-ninja -i vtest0 --func classify_packet --mode exit -v | tcpdump -n -r -
```

Expected: Packets are captured.

### 2.7 Non-existent Function Name (Error)

```bash
sudo ./bpf-ninja -i vtest0 --func no_such_func
```

Expected: Error message listing available functions.

### 2.8 Cleanup

```bash
sudo ip link set dev vtest0 xdp off
sudo ip link delete vtest0 2>/dev/null
sudo ip netns delete nstest 2>/dev/null
```

---

## Part 3: Subfunction Probing in a Tail Call Environment

Verify that fentry/fexit on subfunctions works when the parent program
is reached via tail call from a dispatcher.

### 3.1 Create Test Program

```
xdp_dispatcher
  └─ tail call ─→ xdp_leaf
                    └─ classify_packet  [global]
                        └─ parse_headers  [static]
```

```bash
cat > /tmp/xdp_tc_subfunc.c << 'EOF'
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#define ETH_P_IP     0x0800
#define IPPROTO_ICMP 1

struct ethhdr {
    unsigned char h_dest[6];
    unsigned char h_source[6];
    __be16        h_proto;
} __attribute__((packed));

struct iphdr {
    __u8   ihl_ver;
    __u8   tos;
    __be16 tot_len;
    __be16 id;
    __be16 frag_off;
    __u8   ttl;
    __u8   protocol;
    __be16 check;
    __be32 saddr;
    __be32 daddr;
} __attribute__((packed));

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, 1);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u32));
} prog_array SEC(".maps");

/* static __noinline */
static __attribute__((noinline))
int parse_headers(struct xdp_md *ctx) {
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return -1;

    if (eth->h_proto != __builtin_bswap16(ETH_P_IP))
        return -1;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return -1;

    return ip->protocol;
}

/* global __noinline */
__attribute__((noinline))
int classify_packet(struct xdp_md *ctx) {
    int proto = parse_headers(ctx);
    if (proto == IPPROTO_ICMP)
        return 2;
    return 2;
}

SEC("xdp")
int xdp_leaf(struct xdp_md *ctx) {
    return classify_packet(ctx);
}

SEC("xdp")
int xdp_dispatcher(struct xdp_md *ctx) {
    bpf_tail_call(ctx, &prog_array, 0);
    return 2;
}

char _license[] SEC("license") = "GPL";
EOF
clang -O2 -g -target bpf -c /tmp/xdp_tc_subfunc.c -o /tmp/xdp_tc_subfunc.o
```

### 3.2 Set Up Environment

```bash
sudo ip netns add nstest
sudo ip link add vtest0 type veth peer name vtest1
sudo ip link set vtest1 netns nstest
sudo ip addr add 10.77.0.1/24 dev vtest0
sudo ip netns exec nstest ip addr add 10.77.0.2/24 dev vtest1
sudo ip link set vtest0 up
sudo ip netns exec nstest ip link set vtest1 up
sudo ip netns exec nstest ip link set lo up

# Load with bpftool (dispatcher and leaf as separate programs)
sudo rm -rf /sys/fs/bpf/tctest
sudo mkdir -p /sys/fs/bpf/tctest
sudo bpftool prog loadall /tmp/xdp_tc_subfunc.o /sys/fs/bpf/tctest

# Get program IDs
DISP_ID=$(sudo bpftool prog show pinned /sys/fs/bpf/tctest/xdp_dispatcher | head -1 | awk '{print $1}' | tr -d ':')
LEAF_ID=$(sudo bpftool prog show pinned /sys/fs/bpf/tctest/xdp_leaf | head -1 | awk '{print $1}' | tr -d ':')
echo "DISP_ID=$DISP_ID LEAF_ID=$LEAF_ID"

# Attach dispatcher to interface
sudo bpftool net attach xdp id "$DISP_ID" dev vtest0

# Pin prog_array and set up the tail call
MAP_ID=$(sudo bpftool prog show id "$DISP_ID" | grep -oP 'map_ids \K\d+')
sudo bpftool map pin id "$MAP_ID" /sys/fs/bpf/tctest/prog_array
sudo bpftool map update pinned /sys/fs/bpf/tctest/prog_array key 0 0 0 0 value id "$LEAF_ID"
```

Verify connectivity:

```bash
sudo ip netns exec nstest ping -c 3 10.77.0.1
```

### 3.3 Discover Tail Call Targets with `--list-progs`

```bash
sudo ./bpf-ninja -i vtest0 --list-progs
```

Expected output:

```
id=XXXX   xdp_dispatcher
id=YYYY   xdp_leaf (tailcall[0])
```

Add `--list-maps` to show the same programs as a tree of their functions, with the functions each one calls and the maps it uses.
Each map line gives the map name and type, the op (`lookup`, `update`, `delete`, `tail_call`, ...) and the source line; the dispatcher's program array shows as `tail_call` with `→` and the leaf's program ID.

```bash
sudo ./bpf-ninja -i vtest0 --list-progs --list-maps
```

### 3.4 List Leaf's Subfunctions

```bash
sudo ./bpf-ninja -p $LEAF_ID --list-funcs
```

### 3.5 fentry on Subfunction (Via Tail Call)

```bash
sudo ./bpf-ninja -p $LEAF_ID --func classify_packet -v | tcpdump -n -r -
```

Expected: ICMP packets are captured.
The bpf2bpf call inside the tail-called program goes through its trampoline normally.

### 3.6 fexit on Subfunction

```bash
sudo ./bpf-ninja -p $LEAF_ID --func classify_packet --mode exit -v | tcpdump -n -r -
```

Expected: Packets are captured.

### 3.7 Direct Attach to Tail Call Target Entry (Does Not Fire)

```bash
sudo ./bpf-ninja -p $LEAF_ID -v | tcpdump -n -r -
```

Expected: `0 packets captured`.
As in section 1.5, send ping after capture starts, stop with Ctrl-C, and check the shutdown summary.
Tail calls use `jmp` to bypass the entry function's trampoline,
so fentry on the entry function does not fire.
However, internal bpf2bpf calls are regular function calls
and their trampolines work correctly.

### 3.8 Cleanup

```bash
sudo bpftool net detach xdp dev vtest0
sudo rm -rf /sys/fs/bpf/tctest
sudo ip link delete vtest0 2>/dev/null
sudo ip netns delete nstest 2>/dev/null
```

---

## Part 4: Argument Filtering with `--arg-filter`

Filter based on the values of function arguments specified with `--func`.
Only integer parameters (excluding the first xdp_md pointer) are supported.
Entry functions with filterable integer parameters also support these options without `--func`; this fixture's entry has only `ctx`.

### 4.1 Create Test Program

```
xdp_entry
  └─ process_packet(ctx, tunnel_id)  [global __noinline, with u32 arg]
```

```bash
cat > /tmp/xdp_argfilter.c << 'EOF'
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

__attribute__((noinline))
int process_packet(struct xdp_md *ctx, __u32 tunnel_id) {
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    if (data + 1 > data_end)
        return 1;
    volatile __u32 id = tunnel_id; /* prevent clang from optimizing away the arg */
    return (id > 0) ? 2 : 1;
}

SEC("xdp")
int xdp_entry(struct xdp_md *ctx) {
    return process_packet(ctx, 42);
}

char _license[] SEC("license") = "GPL";
EOF
clang -O2 -g -target bpf -c /tmp/xdp_argfilter.c -o /tmp/xdp_argfilter.o
```

### 4.2 Set Up Environment

```bash
sudo ip netns add nstest
sudo ip link add vtest0 type veth peer name vtest1
sudo ip link set vtest1 netns nstest
sudo ip addr add 10.77.0.1/24 dev vtest0
sudo ip netns exec nstest ip addr add 10.77.0.2/24 dev vtest1
sudo ip link set vtest0 up
sudo ip netns exec nstest ip link set vtest1 up
sudo ip netns exec nstest ip link set lo up

sudo ip link set dev vtest0 xdp obj /tmp/xdp_argfilter.o sec xdp
```

Verify connectivity:

```bash
sudo ip netns exec nstest ping -c 3 10.77.0.1
```

### 4.3 List Filterable Parameters with `--list-params`

```bash
sudo ./bpf-ninja -i vtest0 --func process_packet --list-params
```

Expected output:

```
Filterable parameters for process_packet (id=XXXX):
  tunnel_id            [4 bytes, unsigned, arg index 1]
```

### 4.4 `--list-params` Without `--func` (Error)

```bash
sudo ./bpf-ninja -i vtest0 --list-params
```

Expected: An error containing `--list-params requires --func or an entry function with filterable parameters`, because this XDP entry has no filterable parameters.

### 4.5 Exact Match Filter (Hit)

```bash
sudo ./bpf-ninja -i vtest0 --func process_packet --arg-filter "tunnel_id=42" -v | tcpdump -n -r -
```

Expected: Packets are captured since tunnel_id=42.

### 4.6 Exact Match Filter (Miss)

```bash
sudo ./bpf-ninja -i vtest0 --func process_packet --arg-filter "tunnel_id=99" -v | tcpdump -n -r -
```

Expected: `0 packets captured`.
For this and the following argument-filter cases, run each command separately, send ping after capture starts, then stop with Ctrl-C and inspect the shutdown summary as in section 1.5.

### 4.7 Range Filter

```bash
# Hit (42 is within 40..50)
sudo ./bpf-ninja -i vtest0 --func process_packet --arg-filter "tunnel_id=40..50" -v | tcpdump -n -r -

# Miss (42 is outside 100..200)
sudo ./bpf-ninja -i vtest0 --func process_packet --arg-filter "tunnel_id=100..200" -v | tcpdump -n -r -
```

### 4.8 Comparison Filters

```bash
# >= (42 >= 40 → hit)
sudo ./bpf-ninja -i vtest0 --func process_packet --arg-filter "tunnel_id>=40" -v | tcpdump -n -r -

# <= (42 <= 50 → hit)
sudo ./bpf-ninja -i vtest0 --func process_packet --arg-filter "tunnel_id<=50" -v | tcpdump -n -r -

# >= (42 >= 100 → miss)
sudo ./bpf-ninja -i vtest0 --func process_packet --arg-filter "tunnel_id>=100" -v | tcpdump -n -r -
```

### 4.9 Hexadecimal Values

```bash
sudo ./bpf-ninja -i vtest0 --func process_packet --arg-filter "tunnel_id=0x2a" -v | tcpdump -n -r -
```

Expected: Packets are captured since 0x2a = 42.

### 4.10 Combined with Packet Filter

```bash
sudo ./bpf-ninja -i vtest0 --func process_packet --arg-filter "tunnel_id=42" "eth/ipv4/icmp" -v | tcpdump -n -r -
```

Expected: Only packets matching both the argument filter and the packet filter are captured.

### 4.11 Non-existent Parameter Name (Error)

```bash
sudo ./bpf-ninja -i vtest0 --func process_packet --arg-filter "no_such=42"
```

Expected: Error message listing available parameter names.

### 4.12 `--arg-filter` Without `--func` (Error)

```bash
sudo ./bpf-ninja -i vtest0 --arg-filter "tunnel_id=42"
```

Expected: An error containing `--arg-filter requires --func or an entry function with filterable parameters`, because this XDP entry has no filterable parameters.

### 4.13 Cleanup

```bash
sudo ip link set dev vtest0 xdp off
sudo ip link delete vtest0 2>/dev/null
sudo ip netns delete nstest 2>/dev/null
```
