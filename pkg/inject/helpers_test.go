package inject

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/cilium/ebpf/asm"
)

// helperFnName spells a helper name the way cilium/ebpf names its
// asm.BuiltinFunc constants: "bpf_map_lookup_elem" -> "FnMapLookupElem".
func helperFnName(name string) string {
	var b strings.Builder
	b.WriteString("Fn")
	for _, part := range strings.Split(strings.TrimPrefix(name, "bpf_"), "_") {
		if part != "" {
			b.WriteString(strings.ToUpper(part[:1]) + part[1:])
		}
	}
	return b.String()
}

func TestHelperTable(t *testing.T) {
	if len(helperTable) != 212 {
		t.Fatalf("helperTable has %d rows, want 212", len(helperTable))
	}
	if helperTable[0].Ret != RetUnsupported {
		t.Errorf("row 0 is %s, want %s", helperTable[0].Ret, RetUnsupported)
	}
	for id, row := range helperTable {
		if id > 0 && row.Ret != RetScalar && row.Ret != RetPointer && row.Ret != RetVoid {
			t.Errorf("id %d %s: kind %q", id, row.Name, row.Ret)
		}
		if got, want := asm.BuiltinFunc(id).String(), helperFnName(row.Name); got != want {
			t.Errorf("id %d: cilium/ebpf names it %s, table %s (%s)", id, got, row.Name, want)
		}
	}
	// cilium/ebpf knows exactly the same 212 Linux helpers.
	if s := asm.BuiltinFunc(212).String(); strings.HasPrefix(s, "Fn") {
		t.Errorf("cilium/ebpf knows helper 212 (%s); regenerate the table", s)
	}
}

// The generated type column: socket kinds take the kernel structs behind
// them, a BTF-id kind its struct, and map values and memory stay untyped.
func TestHelperRetTypes(t *testing.T) {
	want := map[asm.BuiltinFunc]string{
		asm.FnSkLookupTcp:         "sock",
		asm.FnSkLookupUdp:         "sock",
		asm.FnSkcLookupTcp:        "sock_common",
		asm.FnTcpSock:             "tcp_sock",
		asm.FnSkFullsock:          "sock",
		asm.FnGetCurrentTaskBtf:   "task_struct",
		asm.FnSkcToTcpSock:        "tcp_sock",
		asm.FnMapLookupElem:       "",
		asm.FnRingbufReserve:      "",
		asm.FnThisCpuPtr:          "",
		asm.FnDynptrData:          "",
		asm.FnKptrXchg:            "",
		asm.FnMapLookupPercpuElem: "",
	}
	for fn, typ := range want {
		if row, _ := helperByID(int64(fn)); row.RetType != typ {
			t.Errorf("%s: type %q, want %q", fn, row.RetType, typ)
		}
	}
	for id, row := range helperTable {
		if row.RetType != "" && row.Ret != RetPointer {
			t.Errorf("id %d %s: type %q on a %s result", id, row.Name, row.RetType, row.Ret)
		}
	}
}

func TestHelperByID(t *testing.T) {
	want := map[asm.BuiltinFunc]CalleeRet{
		asm.FnTailCall:      RetVoid,
		asm.FnSpinLock:      RetVoid,
		asm.FnSpinUnlock:    RetVoid,
		asm.FnKtimeGetNs:    RetScalar,
		asm.FnSkLookupTcp:   RetPointer,
		asm.FnMapLookupElem: RetPointer,
	}
	for fn, ret := range want {
		row, ok := helperByID(int64(fn))
		if !ok || row.Ret != ret {
			t.Errorf("helperByID(%s) = %v, %v; want %s", fn, row, ok, ret)
		}
	}
	for _, id := range []int64{-1, 212} {
		if row, ok := helperByID(id); ok {
			t.Errorf("helperByID(%d) = %v, true; want false", id, row)
		}
	}
}

// Cross-check the generated UAPI signs against libbpf when installed.
// Older headers may omit helpers introduced after their release.
func TestHelperReturnSigns(t *testing.T) {
	header, err := os.ReadFile("/usr/include/bpf/bpf_helper_defs.h")
	if os.IsNotExist(err) {
		t.Skip("libbpf headers not installed")
	}
	if err != nil {
		t.Fatal(err)
	}
	decl := regexp.MustCompile(`(?m)^static (?:__bpf_fastcall )?(.+?) *\(\* *(?:const )?(bpf_\w+)\).* = \(void \*\) (\d+);`)
	seen := 0
	for _, m := range decl.FindAllStringSubmatch(string(header), -1) {
		id, err := strconv.Atoi(m[3])
		if err != nil {
			t.Fatal(err)
		}
		h, ok := helperByID(int64(id))
		if !ok || h.Ret != RetScalar {
			continue
		}
		seen++
		want := m[1] == "long" || m[1] == "int" || m[1] == "__s64"
		if h.Name != m[2] || h.RetSigned != want {
			t.Errorf("helper %d: %+v, header declares %s %s", id, h, m[1], m[2])
		}
	}
	if seen == 0 {
		t.Fatal("no scalar prototypes found")
	}
	t.Logf("checked %d scalar helpers", seen)
}
