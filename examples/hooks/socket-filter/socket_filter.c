// Minimal BTF-enabled SOCKET_FILTER BPF programs for bpf-ninja
// capture examples and end-to-end verification.
#include <linux/bpf.h>

#define SEC(NAME) __attribute__((section(NAME), used))

SEC("socket")
int sf_pass_len(struct __sk_buff *skb) { return skb->len; }

SEC("socket")
int sf_drop_zero(struct __sk_buff *skb) {
  (void)skb;
  return 0;
}

char _license[] SEC("license") = "GPL";
