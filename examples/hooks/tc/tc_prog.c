#include <linux/bpf.h>
#include <linux/pkt_cls.h>

#define SEC(NAME) __attribute__((section(NAME), used))

SEC("tc")
int tc_pass(struct __sk_buff *skb) { return TC_ACT_OK; }

SEC("tc/drop")
int tc_drop(struct __sk_buff *skb) { return TC_ACT_SHOT; }

char _license[] SEC("license") = "GPL";
