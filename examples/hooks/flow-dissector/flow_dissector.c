// Minimal BTF-enabled Flow Dissector BPF programs for bpf-ninja
// capture examples and end-to-end verification.
#include <linux/bpf.h>

#define SEC(NAME) __attribute__((section(NAME), used))

SEC("flow_dissector")
int flow_dissect_ok(struct __sk_buff *skb) {
  (void)skb;
  return BPF_OK;
}

SEC("flow_dissector")
int flow_dissect_continue(struct __sk_buff *skb) {
  (void)skb;
  return BPF_FLOW_DISSECTOR_CONTINUE;
}

char _license[] SEC("license") = "GPL";
