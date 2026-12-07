//go:build linux && amd64

package syscallhook

import (
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/takehaya/bpf-ninja/pkg/inject"
	"golang.org/x/sys/unix"
)

// A map's identity comes from fixed offsets of its bpf_map_info. A map
// without BTF has no types; a map of maps gets the inner flags the kernel
// does not report; a BTF the kernel does not hand out is an error naming
// the descriptor.
func TestRawMapFromInfo(t *testing.T) {
	info := func(typ ebpf.MapType, name string, btfID uint32) []byte {
		b := make([]byte, 88)
		put32(b, 0, uint32(typ))
		put32(b, 4, 99) // id
		put32(b, 8, 4)
		put32(b, 12, 16)
		put32(b, 16, 1024) // max_entries
		put32(b, 20, unix.BPF_F_NO_PREALLOC)
		copy(b[24:40], name)
		put32(b, 64, btfID)
		put32(b, 68, 1)
		put32(b, 72, 2)
		return b
	}
	for _, tc := range []struct {
		name string
		info []byte
		want inject.RawMap
	}{
		{"hash", info(ebpf.Hash, "sessions", 0),
			inject.RawMap{Name: "sessions", Type: ebpf.Hash, KeySize: 4, ValueSize: 16, Flags: unix.BPF_F_NO_PREALLOC}},
		{"full name", info(ebpf.ProgramArray, "0123456789abcdef", 0),
			inject.RawMap{Name: "0123456789abcdef", Type: ebpf.ProgramArray, KeySize: 4, ValueSize: 16, Flags: unix.BPF_F_NO_PREALLOC}},
		{"array of maps", info(ebpf.ArrayOfMaps, "outer", 0),
			inject.RawMap{Name: "outer", Type: ebpf.ArrayOfMaps, KeySize: 4, ValueSize: 16, Flags: unix.BPF_F_NO_PREALLOC, InnerFlags: unix.BPF_F_RDONLY_PROG}},
		{"hash of maps", info(ebpf.HashOfMaps, "outer", 0),
			inject.RawMap{Name: "outer", Type: ebpf.HashOfMaps, KeySize: 4, ValueSize: 16, Flags: unix.BPF_F_NO_PREALLOC, InnerFlags: unix.BPF_F_RDONLY_PROG}},
	} {
		got, err := rawMapFromInfo(7, tc.info)
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %+v, %v\nwant %+v", tc.name, got, err, tc.want)
		}
	}
	// No BTF has this id, and an unprivileged lookup is refused before that.
	got, err := rawMapFromInfo(7, info(ebpf.Hash, "sessions", math.MaxInt32))
	if err == nil || !strings.HasPrefix(err.Error(), "map fd 7 BTF: ") || errors.Unwrap(err) == nil || !reflect.DeepEqual(got, inject.RawMap{}) {
		t.Errorf("unknown BTF id: %+v, %v", got, err)
	}
}
