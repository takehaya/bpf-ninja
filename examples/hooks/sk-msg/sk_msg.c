#include <linux/bpf.h>

#define SEC(NAME) __attribute__((section(NAME), used))

static long (*bpf_msg_pull_data)(struct sk_msg_md *msg, __u32 start, __u32 end,
                                 __u64 flags) = (void *)BPF_FUNC_msg_pull_data;

SEC("sk_msg")
int sk_msg_pass(struct sk_msg_md *msg) {
  bpf_msg_pull_data(msg, 0, msg->size, 0);
  return SK_PASS;
}

char _license[] SEC("license") = "GPL";
