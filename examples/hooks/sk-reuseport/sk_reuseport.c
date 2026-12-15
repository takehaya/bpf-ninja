// Minimal BTF-enabled SK_REUSEPORT BPF programs for bpf-ninja
// capture examples and end-to-end verification.
#include <linux/bpf.h>

#define SEC(NAME) __attribute__((section(NAME), used))

SEC("sk_reuseport")
int sk_reuseport_pass(struct sk_reuseport_md *ctx) {
  (void)ctx;
  return SK_PASS;
}

SEC("sk_reuseport")
int sk_reuseport_drop(struct sk_reuseport_md *ctx) {
  (void)ctx;
  return SK_DROP;
}

char _license[] SEC("license") = "GPL";
