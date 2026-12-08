package filter

import (
	"reflect"
	"testing"

	"github.com/takehaya/bpf-ninja/internal/attach"
)

// TestParseAndValidateFiltersErrors pins the error of each validation step
// against the resolved parameter, and that the first bad expression wins.
func TestParseAndValidateFiltersErrors(t *testing.T) {
	params := []attach.FuncParamInfo{
		{Name: "id", Index: 1, Size: 4},
		{Name: "flags", Index: 2, Size: 8},
		{Name: "count", Index: 3, Size: 4, Signed: true},
		{Name: "tiny", Index: 4, Size: 1, Signed: true},
	}
	for _, c := range []struct {
		name  string
		exprs []string
		want  string
	}{
		{"value too wide", []string{"id=4294967296"},
			`value 4294967296 in "id=4294967296" is out of range for 32-bit unsigned parameter [0, 4294967295]`},
		{"negative value for an unsigned parameter", []string{"id=-1"},
			`value 18446744073709551615 in "id=-1" is out of range for 32-bit unsigned parameter [0, 4294967295]`},
		{"signed value too wide", []string{"tiny>=128"},
			`value 128 in "tiny>=128" is out of range for 8-bit signed parameter [-128, 127]`},
		{"range minimum too wide", []string{"id=4294967296..4294967297"},
			`value 4294967296 in "id=4294967296..4294967297" is out of range for 32-bit unsigned parameter [0, 4294967295]`},
		{"range maximum too wide", []string{"id=1..4294967296"},
			`value 4294967296 in "id=1..4294967296" is out of range for 32-bit unsigned parameter [0, 4294967295]`},
		{"signed range maximum too wide", []string{"tiny=-128..128"},
			`value 128 in "tiny=-128..128" is out of range for 8-bit signed parameter [-128, 127]`},
		{"signed range inverted", []string{"count=10..-10"},
			`invalid range in "count=10..-10": min (10) > max (-10) for signed parameter`},
		// As int64 the minimum is negative, so only the resolved signedness refuses it.
		{"unsigned range inverted", []string{"flags=9223372036854775808..5"},
			`invalid range in "flags=9223372036854775808..5": min (9223372036854775808) > max (5)`},
		{"network-order width", []string{"id=be16(1)"},
			`"id=be16(1)": be16 width must equal the 32-bit argument/member width`},
		{"network-order width on a wider parameter", []string{"flags!=be32(1)"},
			`"flags!=be32(1)": be32 width must equal the 64-bit argument/member width`},
		{"first bad expression wins", []string{"id=1", "tiny>=128", "id=4294967296"},
			`value 128 in "tiny>=128" is out of range for 8-bit signed parameter [-128, 127]`},
	} {
		t.Run(c.name, func(t *testing.T) {
			filters, err := ParseAndValidateFilters(c.exprs, params)
			if err == nil || err.Error() != c.want || filters != nil {
				t.Errorf("ParseAndValidateFilters = %+v, %v; want the error %q", filters, err, c.want)
			}
		})
	}
}

// TestParseAndValidateFiltersResult pins every field of the filters built
// from resolved parameters, in the order of the expressions.
func TestParseAndValidateFiltersResult(t *testing.T) {
	params := []attach.FuncParamInfo{
		{Name: "id", Index: 1, Size: 4},
		{Name: "count", Index: 3, Size: 4, Signed: true},
		{Name: "member", Index: 5, Size: 2, Deref: true, Offset: 12, ThroughOpaque: true},
		{Name: "flags", Index: 6, Size: 8},
	}
	// 0x80000080 reads the same in either byte order; a signed leaf's stored
	// bit pattern is sign-extended.
	got, err := ParseAndValidateFilters([]string{"count=be32(0x80000080)", "id!=be32(0x80000080)", "count=-10..10", "member<=7", "flags=9223372036854775808..18446744073709551615"}, params)
	if err != nil {
		t.Fatal(err)
	}
	want := []ArgFilter{
		{ParamName: "count", ParamIndex: 3, ParamSize: 4, Signed: true, Op: OpEqual, Value: 0xffffffff80000080},
		{ParamName: "id", ParamIndex: 1, ParamSize: 4, Op: OpNotEqual, Value: 0x80000080},
		{ParamName: "count", ParamIndex: 3, ParamSize: 4, Signed: true, Op: OpRange, Value: 0xfffffffffffffff6, MaxValue: 10},
		{ParamName: "member", ParamIndex: 5, ParamSize: 2, Deref: true, Offset: 12, ThroughOpaque: true, Op: OpLessEqual, Value: 7},
		{ParamName: "flags", ParamIndex: 6, ParamSize: 8, Op: OpRange, Value: 1 << 63, MaxValue: 1<<64 - 1},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("filters =\n %+v\nwant\n %+v", got, want)
	}
	if got, err := ParseAndValidateFilters([]string{}, params); got != nil || err != nil {
		t.Errorf("no expressions: %+v, %v", got, err)
	}
}
