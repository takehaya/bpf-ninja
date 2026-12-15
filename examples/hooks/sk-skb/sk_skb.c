#include <linux/bpf.h>

#define SEC(NAME) __attribute__((section(NAME), used))

static long (*bpf_skb_pull_data)(struct __sk_buff *skb,
                                 __u32 len) = (void *)BPF_FUNC_skb_pull_data;

SEC("sk_skb/stream_parser")
int sk_skb_parser(struct __sk_buff *skb) {
  bpf_skb_pull_data(skb, skb->len);
  return skb->len;
}

SEC("sk_skb/stream_verdict")
int sk_skb_verdict(struct __sk_buff *skb) {
  bpf_skb_pull_data(skb, skb->len);
  return SK_PASS;
}

char _license[] SEC("license") = "GPL";
