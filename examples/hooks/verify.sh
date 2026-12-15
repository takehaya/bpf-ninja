#!/bin/bash
# Verify hook capture examples end-to-end as root.
# Usage: ./examples/hooks/verify.sh [<hook>...]
set -euo pipefail

HOOKS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$HOOKS_DIR/../.." && pwd)"
BINARY="${BINARY:-$PROJECT_DIR/bpf-ninja}"
ASSERT_PCAP="$PROJECT_DIR/scripts/test/assert_pcap.py"

source "$PROJECT_DIR/scripts/test/capture_helpers.sh"

ALL_HOOKS=(lwt flow-dissector sk-reuseport)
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

for hook in "${SELECTED[@]}"; do
    case "$hook" in
        lwt) verify_lwt ;;
        flow-dissector) verify_flow_dissector ;;
        sk-reuseport) verify_sk_reuseport ;;
        *)
            echo "unknown hook: $hook (supported: ${ALL_HOOKS[*]})" >&2
            exit 2
            ;;
    esac
done
