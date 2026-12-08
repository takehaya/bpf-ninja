package recordbuild_test

import (
	"reflect"
	"testing"

	"github.com/cilium/ebpf/btf"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/takehaya/bpf-ninja/internal/filter"
	"github.com/takehaya/bpf-ninja/internal/record"
	"github.com/takehaya/bpf-ninja/internal/recordbuild"
)

// An entry layout takes each slot from the hook parameter of that name when
// its shape fits, in parameter order: a later site or status replaces what
// info stood in for, info never replaces either, and the last of key and arg
// has the key slot.
func TestEntryParamSlots(t *testing.T) {
	type P = attach.FuncParamInfo
	none := record.Scalar{ParamIndex: -1}
	noKey, noValue := record.Bytes{Name: "key", ParamIndex: -1}, record.Bytes{Name: "value", ParamIndex: -1}
	layout := func(site, status record.Scalar, key, value record.Bytes) *record.Layout {
		return &record.Layout{Mode: record.ModeEntry, Site: site, Status: status, Key: key, Value: value}
	}
	pol := &btf.Struct{Name: "pol", Size: 6, Members: []btf.Member{{Name: "rc", Type: u32}}}
	for _, c := range []struct {
		name     string
		params   []P
		maxBytes int
		want     *record.Layout
	}{
		{"nothing recordable", []P{{Name: "ctx", Index: 0, Size: 8, Kind: "ptr-struct"}, {Name: "other", Index: 1, Size: 4}}, 64, nil},
		{"wrong shapes", []P{
			{Name: "site", Index: 1, Size: 8}, {Name: "site", Index: 2, Size: 4, Kind: "ptr"},
			{Name: "info", Index: 3, Size: 4}, {Name: "info", Index: 4, Size: 8, Kind: "ptr"},
			{Name: "status", Index: 5, Size: 4}, {Name: "status", Index: 6, Size: 8, Kind: "ptr"},
			{Name: "ret", Index: 7, Size: 4}, {Name: "ret", Index: 8, Size: 8, Kind: "ptr", RetSize: 4},
		}, 64, nil},
		{"site", []P{{Name: "site", Index: 1, Size: 4}}, 64,
			layout(record.Scalar{Name: "site", ParamIndex: 1, Size: 4}, none, noKey, noValue)},
		{"info alone", []P{{Name: "info", Index: 2, Size: 8}}, 64,
			layout(record.Scalar{Name: "info", ParamIndex: 2, Size: 4}, record.Scalar{Name: "info", ParamIndex: 2, Size: 8}, noKey, noValue)},
		{"site and status before info", []P{{Name: "site", Index: 1, Size: 4}, {Name: "status", Index: 2, Size: 8}, {Name: "info", Index: 3, Size: 8}}, 64,
			layout(record.Scalar{Name: "site", ParamIndex: 1, Size: 4}, record.Scalar{Name: "status", ParamIndex: 2, Size: 8}, noKey, noValue)},
		{"site before info", []P{{Name: "site", Index: 1, Size: 4}, {Name: "info", Index: 3, Size: 8}}, 64,
			layout(record.Scalar{Name: "site", ParamIndex: 1, Size: 4}, record.Scalar{Name: "info", ParamIndex: 3, Size: 8}, noKey, noValue)},
		{"status before info", []P{{Name: "status", Index: 2, Size: 8}, {Name: "info", Index: 3, Size: 8}}, 64,
			layout(record.Scalar{Name: "info", ParamIndex: 3, Size: 4}, record.Scalar{Name: "status", ParamIndex: 2, Size: 8}, noKey, noValue)},
		{"info before site and status", []P{{Name: "info", Index: 1, Size: 8}, {Name: "site", Index: 2, Size: 4}, {Name: "status", Index: 3, Size: 8}}, 64,
			layout(record.Scalar{Name: "site", ParamIndex: 2, Size: 4}, record.Scalar{Name: "status", ParamIndex: 3, Size: 8}, noKey, noValue)},
		{"ret", []P{{Name: "ret", Index: 4, Size: 8}}, 64,
			layout(none, record.Scalar{Name: "ret", ParamIndex: 4, Size: 8}, noKey, noValue)},
		{"narrow signed ret after status", []P{{Name: "status", Index: 2, Size: 8}, {Name: "ret", Index: 4, Size: 2, Signed: true, RetSize: 2}}, 64,
			layout(none, record.Scalar{Name: "ret", ParamIndex: 4, Size: 2, Signed: true}, noKey, noValue)},
		{"integer key and value", []P{{Name: "key", Index: 2, Size: 4}, {Name: "value", Index: 3, Size: 8}}, 4,
			layout(none, none, record.Bytes{Name: "key", ParamIndex: 2, Size: 4, Len: 4}, record.Bytes{Name: "value", ParamIndex: 3, Size: 8})},
		{"arg after key", []P{{Name: "key", Index: 2, Size: 4}, {Name: "arg", Index: 3, Size: 2}}, 0,
			layout(none, none, record.Bytes{Name: "arg", ParamIndex: 3, Size: 2}, noValue)},
		{"key after arg", []P{{Name: "arg", Index: 2, Size: 4}, {Name: "key", Index: 3, Size: 2}}, 8,
			layout(none, none, record.Bytes{Name: "key", ParamIndex: 3, Size: 2, Len: 2}, noValue)},
		{"pointer value", []P{{Name: "value", Index: 3, Size: 8, Kind: "ptr-struct", Type: &btf.Pointer{Target: pol}}}, 4,
			layout(none, none, noKey, record.Bytes{Name: "value", ParamIndex: 3, Pointer: true, Size: 6, Len: 4, Type: pol})},
		{"untyped value with a size tag", []P{{Name: "value", Index: 3, Size: 8, Kind: "ptr", Type: &btf.Pointer{Target: &btf.Void{}}, VoidSize: 12}}, 64,
			layout(none, none, noKey, record.Bytes{Name: "value", ParamIndex: 3, Pointer: true, Size: 12, Len: 12, Type: &btf.Void{}})},
	} {
		got, err := recordbuild.Build(attach.Target{Generated: true, Params: c.params}, filter.TargetFilters{},
			recordbuild.Options{Mode: record.ModeEntry, MaxBytes: c.maxBytes})
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s:\n got %+v %v\nwant %+v", c.name, got, err, c.want)
		}
	}
}

// --record-max outside 0..MaxBytesLimit is refused whatever the hook has,
// also for a default (not explicit) capture.
func TestEntryMaxBytesRange(t *testing.T) {
	for maxBytes, want := range map[int]string{
		-1:                       "--record-max -1: must be 0..4096",
		record.MaxBytesLimit + 1: "--record-max 4097: must be 0..4096",
	} {
		for _, explicit := range []bool{false, true} {
			l, err := recordbuild.Build(attach.Target{Generated: true}, filter.TargetFilters{},
				recordbuild.Options{Mode: record.ModeEntry, MaxBytes: maxBytes, Explicit: explicit})
			if l != nil || err == nil || err.Error() != want {
				t.Errorf("max %d explicit %v: %+v %v, want %q", maxBytes, explicit, l, err, want)
			}
		}
	}
	for _, maxBytes := range []int{0, record.MaxBytesLimit} {
		if l, err := recordbuild.Build(attach.Target{Generated: true}, filter.TargetFilters{},
			recordbuild.Options{Mode: record.ModeEntry, MaxBytes: maxBytes}); l != nil || err != nil {
			t.Errorf("max %d with no parameters: %+v %v", maxBytes, l, err)
		}
	}
}
