#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/udp.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1024);
  __type(key, __u32);
  __type(value, __u64);
} ports SEC(".maps");

/* Pass UDP to ports below 1024, which have an entry in ports; drop the rest. */
SEC("xdp")
int stat_demo(struct xdp_md *ctx) {
  void *data = (void *)(long)ctx->data, *end = (void *)(long)ctx->data_end;
  struct ethhdr *eth = data;
  struct iphdr *ip = (void *)(eth + 1);
  struct udphdr *udp = (void *)(ip + 1);
  __u64 *seen;
  __u32 port;

  if ((void *)(udp + 1) > end || eth->h_proto != bpf_htons(ETH_P_IP) ||
      ip->ihl != 5 || ip->protocol != IPPROTO_UDP)
    return XDP_PASS;
  port = bpf_ntohs(udp->dest);
  seen = bpf_map_lookup_elem(&ports, &port);
  if (!seen)
    return XDP_DROP;
  __sync_fetch_and_add(seen, 1);
  return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
