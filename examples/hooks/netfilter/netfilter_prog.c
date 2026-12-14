#include <linux/bpf.h>

#define SEC(NAME) __attribute__((section(NAME), used))

#define NF_DROP 0
#define NF_ACCEPT 1

struct nf_hook_state;
struct sk_buff;
struct bpf_nf_ctx {
  const struct nf_hook_state *state;
  struct sk_buff *skb;
};

SEC("netfilter")
int nf_accept(struct bpf_nf_ctx *ctx) { return NF_ACCEPT; }

SEC("netfilter/drop")
int nf_drop(struct bpf_nf_ctx *ctx) { return NF_DROP; }

char _license[] SEC("license") = "GPL";
