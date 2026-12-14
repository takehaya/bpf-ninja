// Minimal BTF-enabled Lightweight Tunnel (LWT) BPF programs for bpf-ninja
// capture examples and end-to-end verification.
#include <linux/bpf.h>

#define SEC(NAME) __attribute__((section(NAME), used))

SEC("lwt_in")
int lwt_in_ok(struct __sk_buff *skb) {
    (void)skb;
    return BPF_OK;
}

SEC("lwt_in/drop")
int lwt_in_drop(struct __sk_buff *skb) {
    (void)skb;
    return BPF_DROP;
}

SEC("lwt_xmit")
int lwt_xmit_ok(struct __sk_buff *skb) {
    (void)skb;
    return BPF_OK;
}

char _license[] SEC("license") = "GPL";
