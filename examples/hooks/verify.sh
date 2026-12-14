#!/bin/bash
# Verify hook capture examples end-to-end as root.
# Usage: ./examples/hooks/verify.sh [<hook>...]
set -euo pipefail

HOOKS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$HOOKS_DIR/../.." && pwd)"
BINARY="${BINARY:-$PROJECT_DIR/bpf-ninja}"
ASSERT_PCAP="$PROJECT_DIR/scripts/test/assert_pcap.py"

source "$PROJECT_DIR/scripts/test/capture_helpers.sh"

ALL_HOOKS=(lwt flow-dissector sk-reuseport socket-filter sock-ops sk-skb sk-msg)
SELECTED=()
if [[ $# -eq 0 ]]; then
    SELECTED=("${ALL_HOOKS[@]}")
else
    SELECTED=("$@")
fi

if [[ ! -x "$BINARY" ]]; then
    echo "bpf-ninja binary not found or not executable: $BINARY" >&2
    echo "Run 'make build' from the repository root first." >&2
    exit 1
fi

if ! command -v bpftool >/dev/null 2>&1; then
    echo "bpftool is required" >&2
    exit 1
fi

CLEANUP_CMDS=()
cleanup() {
    local i
    for ((i=${#CLEANUP_CMDS[@]}-1; i>=0; i--)); do
        eval "${CLEANUP_CMDS[$i]}" 2>/dev/null || true
    done
}
trap cleanup EXIT
trap 'exit 1' INT TERM

prog_id_by_name() {
    bpftool prog show name "$1" 2>/dev/null | head -1 | awk '{print $1}' | tr -d ':'
}

verify_lwt() {
    local obj="$HOOKS_DIR/build/lwt_prog.o"
    if [[ ! -f "$obj" ]]; then
        echo "missing $obj; run ./examples/hooks/build.sh first" >&2
        return 1
    fi

    local suffix="$$"
    local ns_a="bpfninja-lwta-${suffix}"
    local ns_b="bpfninja-lwtb-${suffix}"
    local veth_a="lwta${suffix}"
    local veth_b="lwtb${suffix}"
    local pcap_entry pcap_exit pcap_drop err_entry err_exit err_drop

    pcap_entry=$(mktemp --suffix=.pcapng)
    pcap_exit=$(mktemp --suffix=.pcapng)
    pcap_drop=$(mktemp --suffix=.pcapng)
    err_entry=$(mktemp)
    err_exit=$(mktemp)
    err_drop=$(mktemp)
    CLEANUP_CMDS+=(
        "rm -f '$pcap_entry' '$pcap_entry'.cpu* '$pcap_exit' '$pcap_exit'.cpu* '$pcap_drop' '$pcap_drop'.cpu* '$err_entry' '$err_exit' '$err_drop'"
        "ip netns del '$ns_a'"
        "ip netns del '$ns_b'"
    )

    ip netns add "$ns_a"
    ip netns add "$ns_b"
    ip link add "$veth_a" type veth peer name "$veth_b"
    ip link set "$veth_a" netns "$ns_a"
    ip link set "$veth_b" netns "$ns_b"

    ip netns exec "$ns_a" ip link set lo up
    ip netns exec "$ns_b" ip link set lo up
    ip netns exec "$ns_a" ip link set "$veth_a" up
    ip netns exec "$ns_b" ip link set "$veth_b" up
    ip netns exec "$ns_a" ip addr add 198.19.10.1/24 dev "$veth_a"
    ip netns exec "$ns_b" ip addr add 198.19.10.2/24 dev "$veth_b"
    ip netns exec "$ns_b" ip addr add 198.19.20.2/32 dev lo
    ip netns exec "$ns_b" ip addr add 198.19.20.3/32 dev lo

    # Attach lwt_xmit on egress in ns_a and lwt_in (ok + drop) on local delivery in ns_b.
    ip netns exec "$ns_a" ip route add 198.19.20.2/32 via 198.19.10.2 dev "$veth_a" \
        encap bpf xmit obj "$obj" sec lwt_xmit
    ip netns exec "$ns_a" ip route add 198.19.20.3/32 via 198.19.10.2 dev "$veth_a"
    ip netns exec "$ns_b" ip route replace local 198.19.20.2/32 dev lo \
        encap bpf in obj "$obj" sec lwt_in
    ip netns exec "$ns_b" ip route replace local 198.19.20.3/32 dev lo \
        encap bpf in obj "$obj" sec lwt_in/drop

    local in_id drop_id xmit_id
    in_id=$(prog_id_by_name lwt_in_ok)
    drop_id=$(prog_id_by_name lwt_in_drop)
    xmit_id=$(prog_id_by_name lwt_xmit_ok)
    if [[ -z "$in_id" || -z "$drop_id" || -z "$xmit_id" ]]; then
        echo "failed to resolve attached LWT program IDs (in=$in_id drop=$drop_id xmit=$xmit_id)" >&2
        return 1
    fi

    send_lwt_icmp() {
        ip netns exec "$ns_a" ping -c "$1" -i 0.1 -W 1 198.19.20.2 >/dev/null 2>&1
    }

    send_lwt_drop_icmp() {
        ip netns exec "$ns_a" ping -c "$1" -i 0.1 -W 1 198.19.20.3 >/dev/null 2>&1 || true
    }

    # Entry capture on lwt_in (L3 raw IPv4/ICMP).
    capture_run "$err_entry" count send_lwt_icmp 5 -p "$in_id" -c 3 -w "$pcap_entry" "ipv4/icmp"
    python3 "$ASSERT_PCAP" "$pcap_entry" \
        --count "$(capture_count "$err_entry")" --min-count 3 --linktype 101

    # Exit capture on lwt_xmit with verdict filter (lwt:BPF_OK).
    capture_run "$err_exit" count send_lwt_icmp 5 --mode exit -p "$xmit_id" -c 3 -w "$pcap_exit" \
        "ipv4/icmp where action == BPF_OK"
    python3 "$ASSERT_PCAP" "$pcap_exit" \
        --count "$(capture_count "$err_exit")" --min-count 3 --linktype 101 --interface lwt:BPF_OK

    # Exit capture on lwt_in_drop with verdict filter (lwt:BPF_DROP).
    capture_run "$err_drop" count send_lwt_drop_icmp 5 --mode exit -p "$drop_id" -c 3 -w "$pcap_drop" \
        "ipv4/icmp where action == BPF_DROP"
    python3 "$ASSERT_PCAP" "$pcap_drop" \
        --count "$(capture_count "$err_drop")" --min-count 3 --linktype 101 --interface lwt:BPF_DROP

    echo "lwt: PASS (lwt_in=$in_id lwt_in_drop=$drop_id lwt_xmit=$xmit_id)"
}

verify_flow_dissector() {
    local obj="$HOOKS_DIR/build/flow_dissector.o"
    if [[ ! -f "$obj" ]]; then
        echo "missing $obj; run ./examples/hooks/build.sh first" >&2
        return 1
    fi

    local suffix="$$"
    local ns_a="bpfninja-fda-${suffix}"
    local ns_b="bpfninja-fdb-${suffix}"
    local veth_a="fda${suffix}"
    local veth_b="fdb${suffix}"
    local pindir="/sys/fs/bpf/bpfninja-fd-${suffix}"
    local pcap_entry pcap_exit pcap_cont err_entry err_exit err_cont

    pcap_entry=$(mktemp --suffix=.pcapng)
    pcap_exit=$(mktemp --suffix=.pcapng)
    pcap_cont=$(mktemp --suffix=.pcapng)
    err_entry=$(mktemp)
    err_exit=$(mktemp)
    err_cont=$(mktemp)
    CLEANUP_CMDS+=(
        "rm -f '$pcap_entry' '$pcap_entry'.cpu* '$pcap_exit' '$pcap_exit'.cpu* '$pcap_cont' '$pcap_cont'.cpu* '$err_entry' '$err_exit' '$err_cont'"
        "rm -rf '$pindir'"
        "ip netns del '$ns_a'"
        "ip netns del '$ns_b'"
    )

    ip netns add "$ns_a"
    ip netns add "$ns_b"
    ip link add "$veth_a" type veth peer name "$veth_b"
    ip link set "$veth_a" netns "$ns_a"
    ip link set "$veth_b" netns "$ns_b"

    ip netns exec "$ns_a" ip link set lo up
    ip netns exec "$ns_b" ip link set lo up
    ip netns exec "$ns_a" ip link set "$veth_a" up
    ip netns exec "$ns_b" ip link set "$veth_b" up
    ip netns exec "$ns_a" ip addr add 198.19.30.1/24 dev "$veth_a"
    ip netns exec "$ns_b" ip addr add 198.19.30.2/24 dev "$veth_b"

    # tc flower on ingress invokes __skb_flow_dissect on every incoming IPv4 packet.
    ip netns exec "$ns_b" tc qdisc add dev "$veth_b" clsact
    ip netns exec "$ns_b" tc filter add dev "$veth_b" ingress protocol ip flower action ok

    bpftool prog loadall "$obj" "$pindir" type flow_dissector

    local ok_id cont_id
    ok_id=$(bpftool prog show pinned "$pindir/flow_dissect_ok" 2>/dev/null | head -1 | awk '{print $1}' | tr -d ':')
    cont_id=$(bpftool prog show pinned "$pindir/flow_dissect_continue" 2>/dev/null | head -1 | awk '{print $1}' | tr -d ':')
    if [[ -z "$ok_id" || -z "$cont_id" ]]; then
        echo "failed to resolve flow-dissector program IDs (ok=$ok_id cont=$cont_id)" >&2
        return 1
    fi

    CLEANUP_CMDS+=(
        "ip netns exec '$ns_b' bpftool prog detach id '$ok_id' flow_dissector"
        "ip netns exec '$ns_b' bpftool prog detach id '$cont_id' flow_dissector"
    )

    send_fd_icmp() {
        ip netns exec "$ns_a" ping -c "$1" -i 0.1 -W 1 198.19.30.2 >/dev/null 2>&1
    }

    ip netns exec "$ns_b" bpftool prog attach id "$ok_id" flow_dissector

    # Entry capture on flow_dissect_ok (L3 raw IPv4/ICMP).
    capture_run "$err_entry" count send_fd_icmp 5 -p "$ok_id" -c 3 -w "$pcap_entry" "ipv4/icmp"
    python3 "$ASSERT_PCAP" "$pcap_entry" \
        --count "$(capture_count "$err_entry")" --min-count 3 --linktype 101

    # Exit capture on flow_dissect_ok with verdict filter (flow-dissector:BPF_OK).
    capture_run "$err_exit" count send_fd_icmp 5 --mode exit -p "$ok_id" -c 3 -w "$pcap_exit" \
        "ipv4/icmp where action == BPF_OK"
    python3 "$ASSERT_PCAP" "$pcap_exit" \
        --count "$(capture_count "$err_exit")" --min-count 3 --linktype 101 --interface flow-dissector:BPF_OK

    ip netns exec "$ns_b" bpftool prog detach id "$ok_id" flow_dissector
    ip netns exec "$ns_b" bpftool prog attach id "$cont_id" flow_dissector

    # Exit capture on flow_dissect_continue with verdict filter (flow-dissector:BPF_FLOW_DISSECTOR_CONTINUE).
    capture_run "$err_cont" count send_fd_icmp 5 --mode exit -p "$cont_id" -c 3 -w "$pcap_cont" \
        "ipv4/icmp where action == BPF_FLOW_DISSECTOR_CONTINUE"
    python3 "$ASSERT_PCAP" "$pcap_cont" \
        --count "$(capture_count "$err_cont")" --min-count 3 --linktype 101 \
        --interface flow-dissector:BPF_FLOW_DISSECTOR_CONTINUE

    echo "flow-dissector: PASS (ok=$ok_id continue=$cont_id)"
}

verify_sk_reuseport() {
    local obj="$HOOKS_DIR/build/sk_reuseport.o"
    local trigger="$HOOKS_DIR/sk-reuseport/trigger.py"
    if [[ ! -f "$obj" ]]; then
        echo "missing $obj; run ./examples/hooks/build.sh first" >&2
        return 1
    fi

    local suffix="$$"
    local pindir="/sys/fs/bpf/bpfninja-sr-${suffix}"
    local port_pass_file port_drop_file
    local pcap_entry pcap_exit pcap_drop err_entry err_exit err_drop
    local pid_pass="" pid_drop=""

    port_pass_file=$(mktemp)
    port_drop_file=$(mktemp)
    rm -f "$port_pass_file" "$port_drop_file"
    pcap_entry=$(mktemp --suffix=.pcapng)
    pcap_exit=$(mktemp --suffix=.pcapng)
    pcap_drop=$(mktemp --suffix=.pcapng)
    err_entry=$(mktemp)
    err_exit=$(mktemp)
    err_drop=$(mktemp)
    CLEANUP_CMDS+=(
        "rm -f '$port_pass_file' '$port_drop_file' '$pcap_entry' '$pcap_entry'.cpu* '$pcap_exit' '$pcap_exit'.cpu* '$pcap_drop' '$pcap_drop'.cpu* '$err_entry' '$err_exit' '$err_drop'"
        "rm -rf '$pindir'"
    )

    bpftool prog loadall "$obj" "$pindir" type sk_reuseport

    local pass_id drop_id
    pass_id=$(bpftool prog show pinned "$pindir/sk_reuseport_pass" 2>/dev/null | head -1 | awk '{print $1}' | tr -d ':')
    drop_id=$(bpftool prog show pinned "$pindir/sk_reuseport_drop" 2>/dev/null | head -1 | awk '{print $1}' | tr -d ':')
    if [[ -z "$pass_id" || -z "$drop_id" ]]; then
        echo "failed to resolve sk-reuseport program IDs (pass=$pass_id drop=$drop_id)" >&2
        return 1
    fi

    python3 "$trigger" hold "$pindir/sk_reuseport_pass" "$port_pass_file" &
    pid_pass=$!
    CLEANUP_CMDS+=("kill '$pid_pass' 2>/dev/null || true; wait '$pid_pass' 2>/dev/null || true")

    python3 "$trigger" hold "$pindir/sk_reuseport_drop" "$port_drop_file" &
    pid_drop=$!
    CLEANUP_CMDS+=("kill '$pid_drop' 2>/dev/null || true; wait '$pid_drop' 2>/dev/null || true")

    local i
    for ((i=0; i<50; i++)); do
        [[ -s "$port_pass_file" && -s "$port_drop_file" ]] && break
        sleep 0.05
    done
    local port_pass port_drop
    port_pass=$(cat "$port_pass_file" 2>/dev/null || true)
    port_drop=$(cat "$port_drop_file" 2>/dev/null || true)
    if [[ -z "$port_pass" || -z "$port_drop" ]]; then
        echo "timed out waiting for sk-reuseport trigger sockets" >&2
        return 1
    fi

    send_sr_pass() {
        python3 "$trigger" send "$port_pass" "$1"
    }

    send_sr_drop() {
        python3 "$trigger" send "$port_drop" "$1"
    }

    # Verify captured pcap-ng Enhanced Packet Blocks start with valid IPv4+UDP headers.
    assert_l3_ipv4_udp() {
        local pcap="$1" want_port="$2"
        python3 - "$pcap" "$want_port" <<'PY'
import struct, sys

pcap_path, want_port = sys.argv[1], int(sys.argv[2])
data = open(pcap_path, "rb").read()
off, checked = 0, 0
while off + 8 <= len(data):
    btype, blen = struct.unpack_from("<II", data, off)
    if blen < 12 or off + blen > len(data):
        break
    if btype == 0x00000006:  # Enhanced Packet Block
        caplen = struct.unpack_from("<I", data, off + 20)[0]
        pkt = data[off + 28 : off + 28 + caplen]
        if len(pkt) < 28:
            raise SystemExit(f"packet too short for IPv4+UDP: {len(pkt)}")
        ver = pkt[0] >> 4
        ihl = (pkt[0] & 0x0F) * 4
        proto = pkt[9]
        if ver != 4 or ihl < 20 or proto != 17:
            raise SystemExit(f"expected IPv4/UDP L3 header, got ver={ver} ihl={ihl} proto={proto}")
        dst_port = struct.unpack_from("!H", pkt, ihl + 2)[0]
        if dst_port != want_port:
            raise SystemExit(f"UDP dst_port={dst_port}, want {want_port}")
        checked += 1
    off += blen
if checked < 3:
    raise SystemExit(f"expected >= 3 decoded IPv4/UDP packets, got {checked}")
PY
    }

    # Entry capture on sk_reuseport_pass (L3 raw IPv4/UDP).
    capture_run "$err_entry" count send_sr_pass 5 -p "$pass_id" -c 3 -w "$pcap_entry" "ipv4/udp"
    python3 "$ASSERT_PCAP" "$pcap_entry" \
        --count "$(capture_count "$err_entry")" --min-count 3 --linktype 101
    assert_l3_ipv4_udp "$pcap_entry" "$port_pass"

    # Exit capture on sk_reuseport_pass with verdict filter (sk-reuseport:SK_PASS).
    capture_run "$err_exit" count send_sr_pass 5 --mode exit -p "$pass_id" -c 3 -w "$pcap_exit" \
        "ipv4/udp where action == SK_PASS"
    python3 "$ASSERT_PCAP" "$pcap_exit" \
        --count "$(capture_count "$err_exit")" --min-count 3 --linktype 101 --interface sk-reuseport:SK_PASS
    assert_l3_ipv4_udp "$pcap_exit" "$port_pass"

    # Exit capture on sk_reuseport_drop with verdict filter (sk-reuseport:SK_DROP).
    capture_run "$err_drop" count send_sr_drop 5 --mode exit -p "$drop_id" -c 3 -w "$pcap_drop" \
        "ipv4/udp where action == SK_DROP"
    python3 "$ASSERT_PCAP" "$pcap_drop" \
        --count "$(capture_count "$err_drop")" --min-count 3 --linktype 101 --interface sk-reuseport:SK_DROP
    assert_l3_ipv4_udp "$pcap_drop" "$port_drop"

    echo "sk-reuseport: PASS (pass=$pass_id drop=$drop_id)"
}

verify_socket_filter() {
    local obj="$HOOKS_DIR/build/socket_filter.o"
    local trigger="$HOOKS_DIR/socket-filter/trigger.py"
    if [[ ! -f "$obj" ]]; then
        echo "missing $obj; run ./examples/hooks/build.sh first" >&2
        return 1
    fi

    local suffix="$$"
    local pindir="/sys/fs/bpf/bpfninja-sf-${suffix}"
    local ready_pass ready_drop pcap_entry pcap_exit pcap_drop err_entry err_exit err_drop
    local pid_pass="" pid_drop=""
    local udp_port=$(( 45000 + (suffix % 10000) ))

    ready_pass=$(mktemp)
    ready_drop=$(mktemp)
    pcap_entry=$(mktemp --suffix=.pcapng)
    pcap_exit=$(mktemp --suffix=.pcapng)
    pcap_drop=$(mktemp --suffix=.pcapng)
    err_entry=$(mktemp)
    err_exit=$(mktemp)
    err_drop=$(mktemp)
    CLEANUP_CMDS+=(
        "rm -f '$ready_pass' '$ready_drop' '$pcap_entry' '$pcap_entry'.cpu* '$pcap_exit' '$pcap_exit'.cpu* '$pcap_drop' '$pcap_drop'.cpu* '$err_entry' '$err_exit' '$err_drop'"
        "rm -rf '$pindir'"
    )

    bpftool prog loadall "$obj" "$pindir" type socket

    local pass_id drop_id
    pass_id=$(bpftool prog show pinned "$pindir/sf_pass_len" 2>/dev/null | head -1 | awk '{print $1}' | tr -d ':')
    drop_id=$(bpftool prog show pinned "$pindir/sf_drop_zero" 2>/dev/null | head -1 | awk '{print $1}' | tr -d ':')
    if [[ -z "$pass_id" || -z "$drop_id" ]]; then
        echo "failed to resolve socket-filter program IDs (pass=$pass_id drop=$drop_id)" >&2
        return 1
    fi

    python3 "$trigger" hold "$pindir/sf_pass_len" "$ready_pass" &
    pid_pass=$!
    CLEANUP_CMDS+=("kill '$pid_pass' 2>/dev/null || true; wait '$pid_pass' 2>/dev/null || true")

    python3 "$trigger" hold "$pindir/sf_drop_zero" "$ready_drop" &
    pid_drop=$!
    CLEANUP_CMDS+=("kill '$pid_drop' 2>/dev/null || true; wait '$pid_drop' 2>/dev/null || true")

    local i
    for ((i=0; i<50; i++)); do
        [[ -s "$ready_pass" && -s "$ready_drop" ]] && break
        sleep 0.05
    done
    if [[ ! -s "$ready_pass" || ! -s "$ready_drop" ]]; then
        echo "timed out waiting for socket-filter trigger sockets" >&2
        return 1
    fi

    send_sf_frames() {
        python3 "$trigger" send "$udp_port" "$1"
    }

    assert_idb_limit() {
        local pcap="$1" max_idbs="$2"
        python3 - "$pcap" "$max_idbs" <<'PY'
import struct, sys

pcap_path, max_idbs = sys.argv[1], int(sys.argv[2])
data = open(pcap_path, "rb").read()
off, idbs = 0, 0
while off + 8 <= len(data):
    btype, blen = struct.unpack_from("<II", data, off)
    if blen < 12 or off + blen > len(data):
        break
    if btype == 0x00000001:  # Interface Description Block
        idbs += 1
    off += blen
if idbs == 0 or idbs > max_idbs:
    raise SystemExit(f"expected 1..{max_idbs} IDBs, got {idbs}")
PY
    }

    # Entry capture on sf_pass_len (L2 Ethernet IPv4/UDP).
    capture_run "$err_entry" count send_sf_frames 6 -p "$pass_id" -c 4 -w "$pcap_entry" \
        "eth/ipv4/udp where udp.dport == $udp_port"
    python3 "$ASSERT_PCAP" "$pcap_entry" \
        --count "$(capture_count "$err_entry")" --min-count 4 --linktype 1

    # Exit capture on sf_pass_len returning alternating 60B / 128B byte lengths:
    # must collapse to <= 2 IDBs (SKF_DROP, SKF_PASS).
    capture_run "$err_exit" count send_sf_frames 6 --mode exit -p "$pass_id" -c 4 -w "$pcap_exit" \
        "eth/ipv4/udp where udp.dport == $udp_port and action == SKF_PASS"
    python3 "$ASSERT_PCAP" "$pcap_exit" \
        --count "$(capture_count "$err_exit")" --min-count 4 --linktype 1 --interface socket-filter:SKF_PASS
    assert_idb_limit "$pcap_exit" 2

    # Exit capture on sf_drop_zero returning 0 (SKF_DROP).
    capture_run "$err_drop" count send_sf_frames 6 --mode exit -p "$drop_id" -c 4 -w "$pcap_drop" \
        "eth/ipv4/udp where udp.dport == $udp_port and action == SKF_DROP"
    python3 "$ASSERT_PCAP" "$pcap_drop" \
        --count "$(capture_count "$err_drop")" --min-count 4 --linktype 1 --interface socket-filter:SKF_DROP
    assert_idb_limit "$pcap_drop" 2

    echo "socket-filter: PASS (pass=$pass_id drop=$drop_id)"
}

verify_sock_ops() {
    local obj="$HOOKS_DIR/build/sock_ops.o"
    local trigger="$HOOKS_DIR/sock-ops/trigger.py"
    if [[ ! -f "$obj" ]]; then
        echo "missing $obj; run ./examples/hooks/build.sh first" >&2
        return 1
    fi

    local suffix="$$"
    local pindir="/sys/fs/bpf/bpfninja-so-${suffix}"
    local cgdir="/sys/fs/cgroup/bpfninja-example-so-${suffix}"
    local pcap_entry pcap_exit err_entry err_exit

    pcap_entry=$(mktemp --suffix=.pcapng)
    pcap_exit=$(mktemp --suffix=.pcapng)
    err_entry=$(mktemp)
    err_exit=$(mktemp)
    CLEANUP_CMDS+=(
        "rm -f '$pcap_entry' '$pcap_entry'.cpu* '$pcap_exit' '$pcap_exit'.cpu* '$err_entry' '$err_exit'"
        "bpftool cgroup detach '$cgdir' sock_ops pinned '$pindir/sock_ops_pass'"
        "rmdir '$cgdir'"
        "rm -rf '$pindir'"
    )

    mkdir "$cgdir"
    bpftool prog loadall "$obj" "$pindir" type sockops
    bpftool cgroup attach "$cgdir" sock_ops pinned "$pindir/sock_ops_pass"

    local so_id
    so_id=$(bpftool prog show pinned "$pindir/sock_ops_pass" 2>/dev/null | head -1 | awk '{print $1}' | tr -d ':')
    if [[ -z "$so_id" ]]; then
        echo "failed to resolve sock-ops program ID" >&2
        return 1
    fi

    run_so_tcp() {
        python3 "$trigger" exchange "$cgdir" "$1"
    }

    assert_l3_ipv4_tcp() {
        local pcap="$1"
        python3 - "$pcap" <<'PY'
import struct, sys

pcap_path = sys.argv[1]
data = open(pcap_path, "rb").read()
off, checked = 0, 0
while off + 8 <= len(data):
    btype, blen = struct.unpack_from("<II", data, off)
    if blen < 12 or off + blen > len(data):
        break
    if btype == 0x00000006:  # Enhanced Packet Block
        caplen = struct.unpack_from("<I", data, off + 20)[0]
        pkt = data[off + 28 : off + 28 + caplen]
        if len(pkt) < 40:
            raise SystemExit(f"packet too short for IPv4+TCP: {len(pkt)}")
        ver = pkt[0] >> 4
        ihl = (pkt[0] & 0x0F) * 4
        proto = pkt[9]
        if ver != 4 or ihl < 20 or proto != 6:
            raise SystemExit(f"expected IPv4/TCP L3 header, got ver={ver} ihl={ihl} proto={proto}")
        checked += 1
    off += blen
if checked < 2:
    raise SystemExit(f"expected >= 2 decoded IPv4/TCP packets, got {checked}")
PY
    }

    # Entry capture via --cgroup on sock_ops_pass (L3 raw IPv4/TCP).
    capture_run "$err_entry" count run_so_tcp 3 --cgroup "$cgdir" -c 2 -w "$pcap_entry" "ipv4/tcp"
    python3 "$ASSERT_PCAP" "$pcap_entry" \
        --count "$(capture_count "$err_entry")" --min-count 2 --linktype 101
    assert_l3_ipv4_tcp "$pcap_entry"

    # Exit capture on sock_ops_pass with normalized return filter (sock-ops:SOCK_OPS_NONZERO).
    capture_run "$err_exit" count run_so_tcp 3 --mode exit -p "$so_id" -c 2 -w "$pcap_exit" \
        "ipv4/tcp where action == SOCK_OPS_NONZERO"
    python3 "$ASSERT_PCAP" "$pcap_exit" \
        --count "$(capture_count "$err_exit")" --min-count 2 --linktype 101 --interface sock-ops:SOCK_OPS_NONZERO
    assert_l3_ipv4_tcp "$pcap_exit"

    echo "sock-ops: PASS (id=$so_id)"
}

assert_dlt_user0_payload() {
    local pcap="$1" want_payload="$2" min_count="$3"
    python3 - "$pcap" "$want_payload" "$min_count" <<'PY'
import struct, sys

pcap_path, want_payload, min_count = sys.argv[1], sys.argv[2].encode("utf-8"), int(sys.argv[3])
data = open(pcap_path, "rb").read()
off, checked = 0, 0
while off + 8 <= len(data):
    btype, blen = struct.unpack_from("<II", data, off)
    if blen < 12 or off + blen > len(data):
        break
    if btype == 0x00000006:  # Enhanced Packet Block
        caplen, origlen = struct.unpack_from("<II", data, off + 20)
        pkt = data[off + 28 : off + 28 + caplen]
        if pkt != want_payload or origlen != len(want_payload):
            raise SystemExit(
                f"payload mismatch: got {pkt!r} (origlen={origlen}), want {want_payload!r} ({len(want_payload)})"
            )
        checked += 1
    off += blen
if checked < min_count:
    raise SystemExit(f"expected >= {min_count} payload packets, got {checked}")
PY
}

verify_sk_skb() {
    local obj="$HOOKS_DIR/build/sk_skb.o"
    local trigger="$HOOKS_DIR/sk-skb/trigger.py"
    if [[ ! -f "$obj" ]]; then
        echo "missing $obj; run ./examples/hooks/build.sh first" >&2
        return 1
    fi

    local suffix="$$"
    local pindir="/sys/fs/bpf/bpfninja-skskb-${suffix}"
    local pcap_verdict pcap_parser err_verdict err_parser
    local payload=$'GET /health HTTP/1.1\r\n\r\n'

    pcap_verdict=$(mktemp --suffix=.pcapng)
    pcap_parser=$(mktemp --suffix=.pcapng)
    err_verdict=$(mktemp)
    err_parser=$(mktemp)
    CLEANUP_CMDS+=(
        "rm -f '$pcap_verdict' '$pcap_verdict'.cpu* '$pcap_parser' '$pcap_parser'.cpu* '$err_verdict' '$err_parser'"
        "rm -rf '$pindir'"
    )

    bpftool prog loadall "$obj" "$pindir" type sk_skb

    local parser_id verdict_id
    parser_id=$(bpftool prog show pinned "$pindir/sk_skb_parser" 2>/dev/null | head -1 | awk '{print $1}' | tr -d ':')
    verdict_id=$(bpftool prog show pinned "$pindir/sk_skb_verdict" 2>/dev/null | head -1 | awk '{print $1}' | tr -d ':')
    if [[ -z "$parser_id" || -z "$verdict_id" ]]; then
        echo "failed to resolve sk-skb program IDs (parser=$parser_id verdict=$verdict_id)" >&2
        return 1
    fi

    send_sk_skb() {
        python3 "$trigger" send "$pindir/sk_skb_parser" "$pindir/sk_skb_verdict" "$1"
    }

    # Exit capture on sk_skb_verdict (DLT_USER0 = 147, interface sk-skb:SK_PASS).
    capture_run "$err_verdict" count send_sk_skb 5 --mode exit -p "$verdict_id" -c 3 -w "$pcap_verdict" \
        "where action == SK_PASS"
    python3 "$ASSERT_PCAP" "$pcap_verdict" \
        --count "$(capture_count "$err_verdict")" --min-count 3 --linktype 147 --interface sk-skb:SK_PASS
    assert_dlt_user0_payload "$pcap_verdict" "$payload" 3

    # Exit capture on sk_skb_parser (returns skb->len, collapsed to sk-skb:SK_PASS).
    capture_run "$err_parser" count send_sk_skb 5 --mode exit -p "$parser_id" -c 3 -w "$pcap_parser" \
        "where action == SK_PASS"
    python3 "$ASSERT_PCAP" "$pcap_parser" \
        --count "$(capture_count "$err_parser")" --min-count 3 --linktype 147 --interface sk-skb:SK_PASS
    assert_dlt_user0_payload "$pcap_parser" "$payload" 3

    echo "sk-skb: PASS (parser=$parser_id verdict=$verdict_id)"
}

verify_sk_msg() {
    local obj="$HOOKS_DIR/build/sk_msg.o"
    local trigger="$HOOKS_DIR/sk-msg/trigger.py"
    if [[ ! -f "$obj" ]]; then
        echo "missing $obj; run ./examples/hooks/build.sh first" >&2
        return 1
    fi

    local suffix="$$"
    local pindir="/sys/fs/bpf/bpfninja-skmsg-${suffix}"
    local pcap_exit err_exit
    local payload=$'GET /health HTTP/1.1\r\n\r\n'

    pcap_exit=$(mktemp --suffix=.pcapng)
    err_exit=$(mktemp)
    CLEANUP_CMDS+=(
        "rm -f '$pcap_exit' '$pcap_exit'.cpu* '$err_exit'"
        "rm -rf '$pindir'"
    )

    bpftool prog loadall "$obj" "$pindir" type sk_msg

    local msg_id
    msg_id=$(bpftool prog show pinned "$pindir/sk_msg_pass" 2>/dev/null | head -1 | awk '{print $1}' | tr -d ':')
    if [[ -z "$msg_id" ]]; then
        echo "failed to resolve sk-msg program ID" >&2
        return 1
    fi

    send_sk_msg() {
        python3 "$trigger" send "$pindir/sk_msg_pass" "$1"
    }

    # Exit capture on sk_msg_pass after bpf_msg_pull_data (DLT_USER0 = 147, interface sk-msg:SK_PASS).
    capture_run "$err_exit" count send_sk_msg 5 --mode exit -p "$msg_id" -c 3 -w "$pcap_exit" \
        "where action == SK_PASS"
    python3 "$ASSERT_PCAP" "$pcap_exit" \
        --count "$(capture_count "$err_exit")" --min-count 3 --linktype 147 --interface sk-msg:SK_PASS
    assert_dlt_user0_payload "$pcap_exit" "$payload" 3

    echo "sk-msg: PASS (id=$msg_id)"
}

for hook in "${SELECTED[@]}"; do
    case "$hook" in
        lwt) verify_lwt ;;
        flow-dissector) verify_flow_dissector ;;
        sk-reuseport) verify_sk_reuseport ;;
        socket-filter) verify_socket_filter ;;
        sock-ops) verify_sock_ops ;;
        sk-skb) verify_sk_skb ;;
        sk-msg) verify_sk_msg ;;
        *)
            echo "unknown hook: $hook (supported: ${ALL_HOOKS[*]})" >&2
            exit 2
            ;;
    esac
done
