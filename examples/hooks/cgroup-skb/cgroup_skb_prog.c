#include <linux/bpf.h>

#define SEC(NAME) __attribute__((section(NAME), used))

SEC("cgroup_skb/egress")
int cg_skb_pass(struct __sk_buff *skb) { return 1; }

SEC("cgroup_skb/egress")
int cg_skb_drop(struct __sk_buff *skb) { return 0; }

char _license[] SEC("license") = "GPL";
