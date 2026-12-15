// Minimal BTF-enabled SOCK_OPS BPF program for bpf-ninja
// capture examples and end-to-end verification.
#include <linux/bpf.h>

#define SEC(NAME) __attribute__((section(NAME), used))

static long (*bpf_sock_ops_cb_flags_set)(void *bpf_sock, int argval) = (void *)
    BPF_FUNC_sock_ops_cb_flags_set;

SEC("sockops")
int sock_ops_pass(struct bpf_sock_ops *skops) {
  switch (skops->op) {
  case BPF_SOCK_OPS_TCP_CONNECT_CB:
  case BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB:
  case BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB:
  case BPF_SOCK_OPS_TCP_LISTEN_CB:
    bpf_sock_ops_cb_flags_set(skops,
                              BPF_SOCK_OPS_STATE_CB_FLAG |
                                  BPF_SOCK_OPS_PARSE_ALL_HDR_OPT_CB_FLAG);
    break;
  }
  return 1;
}

char _license[] SEC("license") = "GPL";
