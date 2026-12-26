package hook

// Ident is what Hook.Identity loads, for a capture that records it
// (--record-ident).
type Ident uint8

const (
	// IdentNone: the identity is not the address of a packet buffer.
	IdentNone Ident = iota
	// IdentXDP: xdp_buff->data_hard_start. For a native XDP_PASS it becomes
	// skb->head of the resulting sk_buff, unless the driver copies the packet.
	IdentXDP
	// IdentSkb: the sk_buff. Its head is recorded as well.
	IdentSkb
)

// IdentNames returns the names of the values that a record's ident block
// holds, in their order, or nil for a hook without one.
func (h *Hook) IdentNames() []string {
	switch h.Ident {
	case IdentXDP:
		return []string{"data_hard_start"}
	case IdentSkb:
		return []string{"skb", "head"}
	}
	return nil
}
