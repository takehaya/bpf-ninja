package hook

import (
	"slices"
	"testing"
)

// TestIdentNames pins which hooks can record the address of the packet's
// buffer, and that no other hook claims to.
func TestIdentNames(t *testing.T) {
	want := map[Kind][]string{
		KindXDP:          {"data_hard_start"},
		KindTC:           {"skb", "head"},
		KindCgroupSKB:    {"skb", "head"},
		KindNetfilter:    {"skb", "head"},
		KindLWT:          {"skb", "head"},
		KindSkReuseport:  {"skb", "head"},
		KindSocketFilter: {"skb", "head"},
		KindSkSKB:        {"skb", "head"},
	}
	for _, h := range registry {
		if got := h.IdentNames(); !slices.Equal(got, want[h.Kind]) {
			t.Errorf("%s: IdentNames() = %q, want %q", h.Kind, got, want[h.Kind])
		}
	}
}
