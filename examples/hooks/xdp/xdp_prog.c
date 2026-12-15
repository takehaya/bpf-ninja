#include <linux/bpf.h>

#define SEC(NAME) __attribute__((section(NAME), used))

SEC("xdp")
int xdp_pass(struct xdp_md *ctx) { return XDP_PASS; }

SEC("xdp/drop")
int xdp_drop(struct xdp_md *ctx) { return XDP_DROP; }

char _license[] SEC("license") = "GPL";
