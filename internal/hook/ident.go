package hook

// IdentNames names the words --record-ident records for a packet at h: what
// Identity loads, then for an sk_buff its head. It is nil at a hook whose
// Identity is not the address of a packet buffer, which refuses the flag.
// For a native XDP_PASS, data_hard_start becomes skb->head of the resulting
// sk_buff, unless the driver copies the packet.
func (h *Hook) IdentNames() []string {
	switch h.Kind {
	case KindXDP:
		return []string{"data_hard_start"}
	case KindTC, KindCgroupSKB, KindNetfilter, KindLWT, KindSkReuseport, KindSocketFilter, KindSkSKB:
		return []string{"skb", "head"}
	}
	return nil
}
