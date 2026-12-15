//go:build enable_libpcap

package program

import (
	"strings"
	"testing"

	"github.com/cilium/ebpf"
)

func TestCBPFRejectsDLTUser0(t *testing.T) {
	for _, pt := range []ebpf.ProgramType{ebpf.SkSKB, ebpf.SkMsg} {
		_, err := compileCBPF("tcp port 80", pt)
		if err == nil {
			t.Errorf("compileCBPF(%s): expected error for DLT_USER0, got nil", pt)
			continue
		}
		if !strings.Contains(err.Error(), "DLT_USER0") {
			t.Errorf("compileCBPF(%s): error = %q, want DLT_USER0 mention", pt, err.Error())
		}
	}
}
