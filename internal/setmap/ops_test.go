package setmap

import (
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/takehaya/bpf-ninja/internal/testutil"
)

// TestResizeGrowPreservesEntriesAndSchema is the end-to-end for `set
// resize`: create a composite-key set, add entries, grow it, and verify
// the replacement pin keeps the capacity, every entry, and the BTF key
// schema (field names, offsets, widths).
func TestResizeGrowPreservesEntriesAndSchema(t *testing.T) {
	testutil.SkipIfNotRoot(t)

	pin := fmt.Sprintf("/sys/fs/bpf/bpfninja_resize_%d", os.Getpid())
	if err := Create(pin, "imsi:u64,teid:u32", "", 16); err != nil {
		t.Skipf("creating pinned set map (bpffs unavailable?): %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(pin) })

	def, err := Open(pin)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	for i := range 3 {
		err := def.Add(map[string]string{
			"imsi": fmt.Sprintf("%d", 999990000000001+i),
			"teid": fmt.Sprintf("%d", 0x1000+i),
		}, EntryValue{Tag: uint64(i + 1)})
		if err != nil {
			def.Close()
			t.Fatalf("Add: %v", err)
		}
	}
	wantFields := def.Fields
	var wantList strings.Builder
	if err := def.List(&wantList); err != nil {
		def.Close()
		t.Fatalf("List: %v", err)
	}
	def.Close()

	oldMax, copied, err := Resize(pin, 4096)
	if err != nil {
		t.Fatalf("Resize: %v", err)
	}
	if oldMax != 16 || copied != 3 {
		t.Fatalf("Resize = (oldMax %d, copied %d), want (16, 3)", oldMax, copied)
	}

	got, err := Open(pin)
	if err != nil {
		t.Fatalf("Open after resize: %v", err)
	}
	t.Cleanup(got.Close)
	if got.Map.MaxEntries() != 4096 {
		t.Fatalf("max_entries = %d, want 4096", got.Map.MaxEntries())
	}
	if fmt.Sprintf("%+v", got.Fields) != fmt.Sprintf("%+v", wantFields) {
		t.Fatalf("key schema changed: %+v, want %+v", got.Fields, wantFields)
	}
	var gotList strings.Builder
	if err := got.List(&gotList); err != nil {
		t.Fatalf("List after resize: %v", err)
	}
	if sortedLines(gotList.String()) != sortedLines(wantList.String()) {
		t.Fatalf("entries changed:\n got: %q\nwant: %q", gotList.String(), wantList.String())
	}
	if _, err := os.Stat(pin + "_resize_tmp"); !os.IsNotExist(err) {
		t.Fatalf("temporary pin left behind: %v", err)
	}
}

// TestResizeShrinkBelowCountFails verifies a shrink below the live entry
// count is rejected up front and the original map survives untouched.
func TestResizeShrinkBelowCountFails(t *testing.T) {
	testutil.SkipIfNotRoot(t)

	pin := fmt.Sprintf("/sys/fs/bpf/bpfninja_shrink_%d", os.Getpid())
	if err := Create(pin, "teid:u32", "", 16); err != nil {
		t.Skipf("creating pinned set map (bpffs unavailable?): %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(pin) })

	def, err := Open(pin)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	for i := range 3 {
		if err := def.Add(map[string]string{"teid": fmt.Sprintf("%d", i+1)}, EntryValue{Tag: 1}); err != nil {
			def.Close()
			t.Fatalf("Add: %v", err)
		}
	}
	def.Close()

	if _, _, err := Resize(pin, 2); err == nil || !strings.Contains(err.Error(), "cannot shrink") {
		t.Fatalf("Resize(2) = %v, want 'cannot shrink' error", err)
	}

	got, err := Open(pin)
	if err != nil {
		t.Fatalf("Open after failed shrink: %v", err)
	}
	t.Cleanup(got.Close)
	if got.Map.MaxEntries() != 16 {
		t.Fatalf("max_entries = %d, want the original 16", got.Map.MaxEntries())
	}
}

// TestResizeLeftoverTmpPinFails verifies a leftover temporary pin (from a
// crashed or concurrent resize) is reported with a recovery hint instead
// of a bare EEXIST from the pin syscall.
func TestResizeLeftoverTmpPinFails(t *testing.T) {
	testutil.SkipIfNotRoot(t)

	pin := fmt.Sprintf("/sys/fs/bpf/bpfninja_tmppin_%d", os.Getpid())
	if err := Create(pin, "teid:u32", "", 16); err != nil {
		t.Skipf("creating pinned set map (bpffs unavailable?): %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(pin) })
	if err := Create(pin+"_resize_tmp", "teid:u32", "", 16); err != nil {
		t.Fatalf("creating leftover tmp pin: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(pin + "_resize_tmp") })

	if _, _, err := Resize(pin, 32); err == nil || !strings.Contains(err.Error(), "remove it and retry") {
		t.Fatalf("Resize = %v, want a leftover-tmp error with a recovery hint", err)
	}
}

// TestResizeSameCapacityNoop verifies a same-capacity resize succeeds
// without touching the map.
func TestResizeSameCapacityNoop(t *testing.T) {
	testutil.SkipIfNotRoot(t)

	pin := fmt.Sprintf("/sys/fs/bpf/bpfninja_noop_%d", os.Getpid())
	if err := Create(pin, "teid:u32", "", 16); err != nil {
		t.Skipf("creating pinned set map (bpffs unavailable?): %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(pin) })

	oldMax, copied, err := Resize(pin, 16)
	if err != nil {
		t.Fatalf("Resize: %v", err)
	}
	if oldMax != 16 || copied != 0 {
		t.Fatalf("Resize = (oldMax %d, copied %d), want (16, 0)", oldMax, copied)
	}
}

// activeTagsOf reduces TagInfos to the tags of ACTIVE entries — the
// view the capture process's poll loop derives for quiesce decisions.
func activeTagsOf(t *testing.T, def *Definition) []uint32 {
	t.Helper()
	infos, err := def.TagInfos()
	if err != nil {
		t.Fatalf("TagInfos: %v", err)
	}
	var tags []uint32
	for _, in := range infos {
		if in.State == StateActive {
			tags = append(tags, in.Tag)
		}
	}
	return tags
}

// TestTagsRoundTrip verifies TagInfos returns exactly the tag of every
// live entry (duplicates included) and tracks runtime add/delete — the
// view the poll loop's snapshot is built from.
func TestTagsRoundTrip(t *testing.T) {
	testutil.SkipIfNotRoot(t)

	pin := fmt.Sprintf("/sys/fs/bpf/bpfninja_tags_%d", os.Getpid())
	if err := Create(pin, "imsi:u64", "", 16); err != nil {
		t.Skipf("creating pinned set map (bpffs unavailable?): %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(pin) })

	def, err := Open(pin)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(def.Close)

	sortedTags := func() []uint32 {
		tags := activeTagsOf(t, def)
		slices.Sort(tags)
		return tags
	}

	if got := sortedTags(); len(got) != 0 {
		t.Fatalf("Tags on empty map = %v, want empty", got)
	}

	entries := map[string]uint64{"1001": 1, "1002": 2, "1003": 2}
	for imsi, tag := range entries {
		if err := def.Add(map[string]string{"imsi": imsi}, EntryValue{Tag: tag}); err != nil {
			t.Fatalf("Add(%s): %v", imsi, err)
		}
	}
	if got, want := sortedTags(), []uint32{1, 2, 2}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("Tags = %v, want %v", got, want)
	}

	if err := def.Delete(map[string]string{"imsi": "1002"}); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if got, want := sortedTags(), []uint32{1, 2}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("Tags after delete = %v, want %v", got, want)
	}
}

// TestExtendedValueLayout is the end-to-end for the default
// tag/state/max_bytes value: create, re-open (BTF round-trip), add with
// and without a cap, list rendering, TagInfos, the active-only Tags
// view, and SetState transitions.
func TestExtendedValueLayout(t *testing.T) {
	testutil.SkipIfNotRoot(t)

	pin := fmt.Sprintf("/sys/fs/bpf/bpfninja_extval_%d", os.Getpid())
	if err := Create(pin, "imsi:u64", "", 16); err != nil {
		t.Skipf("creating pinned set map (bpffs unavailable?): %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(pin) })

	def, err := Open(pin)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(def.Close)

	if def.TagWidth() != 4 {
		t.Fatalf("TagWidth = %d, want 4", def.TagWidth())
	}
	if def.StateOff() != 4 {
		t.Fatalf("StateOff = %d, want 4", def.StateOff())
	}
	if f, ok := def.ValField(ValFieldMaxBytes); !ok || f.Off != 8 || f.Size != 8 {
		t.Fatalf("max_bytes field = %+v ok=%v, want off 8 size 8", f, ok)
	}

	if err := def.Add(map[string]string{"imsi": "1001"}, EntryValue{Tag: 1, MaxBytes: 4096, HasMaxBytes: true}); err != nil {
		t.Fatalf("Add capped: %v", err)
	}
	if err := def.Add(map[string]string{"imsi": "1002"}, EntryValue{Tag: 2}); err != nil {
		t.Fatalf("Add uncapped: %v", err)
	}

	var list strings.Builder
	if err := def.List(&list); err != nil {
		t.Fatalf("List: %v", err)
	}
	want := sortedLines("imsi=1001 tag=1 state=active max-bytes=4096\nimsi=1002 tag=2 state=active max-bytes=unlimited")
	if got := sortedLines(list.String()); got != want {
		t.Fatalf("List =\n%s\nwant\n%s", got, want)
	}

	infos, err := def.TagInfos()
	if err != nil {
		t.Fatalf("TagInfos: %v", err)
	}
	byTag := map[uint32]TagInfo{}
	for _, in := range infos {
		byTag[in.Tag] = in
	}
	if in := byTag[1]; in.MaxBytes != 4096 || in.State != StateActive {
		t.Fatalf("tag 1 info = %+v", in)
	}
	if in := byTag[2]; in.MaxBytes != 0 {
		t.Fatalf("tag 2 info = %+v", in)
	}

	// Park tag 1: it must leave the active Tags view but stay listed.
	if n, err := def.SetState(1, StateCapped); err != nil || n != 1 {
		t.Fatalf("SetState = (%d, %v), want (1, nil)", n, err)
	}
	if tags := activeTagsOf(t, def); len(tags) != 1 || tags[0] != 2 {
		t.Fatalf("active tags = %v, want [2]", tags)
	}
	list.Reset()
	if err := def.List(&list); err != nil {
		t.Fatalf("List after park: %v", err)
	}
	if !strings.Contains(list.String(), "imsi=1001 tag=1 state=capped") {
		t.Fatalf("parked entry not listed: %q", list.String())
	}
	// Idempotent: same state again updates nothing.
	if n, err := def.SetState(1, StateCapped); err != nil || n != 0 {
		t.Fatalf("SetState repeat = (%d, %v), want (0, nil)", n, err)
	}

	// An Add-update (e.g. raising the cap) must not reactivate a parked
	// entry: the state carries over.
	if err := def.Add(map[string]string{"imsi": "1001"}, EntryValue{Tag: 1, MaxBytes: 8192, HasMaxBytes: true}); err != nil {
		t.Fatalf("Add update: %v", err)
	}
	list.Reset()
	if err := def.List(&list); err != nil {
		t.Fatalf("List after update: %v", err)
	}
	if !strings.Contains(list.String(), "imsi=1001 tag=1 state=capped max-bytes=8192") {
		t.Fatalf("update reset the parked state: %q", list.String())
	}

	// An omitted max-bytes on an update is sticky too: re-asserting
	// membership must not silently clear the budget. Explicit 0 uncaps.
	if err := def.Add(map[string]string{"imsi": "1001"}, EntryValue{Tag: 1}); err != nil {
		t.Fatalf("Add update without max-bytes: %v", err)
	}
	list.Reset()
	if err := def.List(&list); err != nil {
		t.Fatalf("List after cap-less update: %v", err)
	}
	if !strings.Contains(list.String(), "imsi=1001 tag=1 state=capped max-bytes=8192") {
		t.Fatalf("cap-less update cleared the cap or state: %q", list.String())
	}
	if err := def.Add(map[string]string{"imsi": "1001"}, EntryValue{Tag: 1, HasMaxBytes: true}); err != nil {
		t.Fatalf("Add explicit max-bytes=0: %v", err)
	}
	list.Reset()
	if err := def.List(&list); err != nil {
		t.Fatalf("List after uncap: %v", err)
	}
	if !strings.Contains(list.String(), "imsi=1001 tag=1 state=capped max-bytes=unlimited") {
		t.Fatalf("explicit max-bytes=0 did not uncap: %q", list.String())
	}

	// A cap on tag 0 can never be enforced; reject it at the source.
	if err := def.Add(map[string]string{"imsi": "1003"}, EntryValue{Tag: 0, MaxBytes: 10, HasMaxBytes: true}); err == nil || !strings.Contains(err.Error(), "tag 0") {
		t.Fatalf("cap on tag 0 = %v, want rejection", err)
	}

	// Re-tagging assigns the entry to a new job: state starts active.
	if err := def.Add(map[string]string{"imsi": "1001"}, EntryValue{Tag: 9}); err != nil {
		t.Fatalf("Add re-tag: %v", err)
	}
	list.Reset()
	if err := def.List(&list); err != nil {
		t.Fatalf("List after re-tag: %v", err)
	}
	if !strings.Contains(list.String(), "imsi=1001 tag=9 state=active") {
		t.Fatalf("re-tag kept the parked state: %q", list.String())
	}
}

// TestLegacyValueLayoutCompat pins the pre-#89 behavior: a plain u32
// tag value still opens, adds, and lists — with caps rejected and every
// entry reported active/uncapped.
func TestLegacyValueLayoutCompat(t *testing.T) {
	testutil.SkipIfNotRoot(t)

	pin := fmt.Sprintf("/sys/fs/bpf/bpfninja_legacyval_%d", os.Getpid())
	if err := Create(pin, "imsi:u64", "tag:u32", 16); err != nil {
		t.Skipf("creating pinned set map (bpffs unavailable?): %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(pin) })

	def, err := Open(pin)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(def.Close)

	if def.StateOff() != -1 {
		t.Fatalf("StateOff = %d, want -1", def.StateOff())
	}
	if err := def.Add(map[string]string{"imsi": "1001"}, EntryValue{Tag: 3}); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if err := def.Add(map[string]string{"imsi": "1002"}, EntryValue{Tag: 4, MaxBytes: 100, HasMaxBytes: true}); err == nil || !strings.Contains(err.Error(), ValFieldMaxBytes) {
		t.Fatalf("Add with cap on legacy layout = %v, want max_bytes error", err)
	}
	// An explicit max-bytes=0 must error too: silently dropping it would
	// let a caller believe a cap removal took effect.
	if err := def.Add(map[string]string{"imsi": "1002"}, EntryValue{Tag: 4, HasMaxBytes: true}); err == nil || !strings.Contains(err.Error(), ValFieldMaxBytes) {
		t.Fatalf("Add with explicit max-bytes=0 on legacy layout = %v, want max_bytes error", err)
	}
	if n, err := def.SetState(3, StateCapped); err != nil || n != 0 {
		t.Fatalf("SetState on legacy layout = (%d, %v), want (0, nil)", n, err)
	}
	infos, err := def.TagInfos()
	if err != nil {
		t.Fatalf("TagInfos: %v", err)
	}
	if len(infos) != 1 || infos[0] != (TagInfo{Tag: 3}) {
		t.Fatalf("TagInfos = %+v, want [{3 0 0}]", infos)
	}
}

// sortedLines canonicalizes multi-line output whose line order is not
// stable (hash map iteration order).
func sortedLines(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

func TestValidateTag(t *testing.T) {
	cases := []struct {
		name    string
		tag     uint64
		size    uint32
		wantErr string
	}{
		{name: "zero u64", tag: 0, size: 8},
		{name: "max u32 on u64", tag: MaxTag, size: 8},
		{name: "above u32 on u64", tag: MaxTag + 1, size: 8, wantErr: "32-bit capture tag limit"},
		{name: "max u16", tag: math.MaxUint16, size: 2},
		{name: "above u16", tag: math.MaxUint16 + 1, size: 2, wantErr: "does not fit"},
		{name: "max u8", tag: math.MaxUint8, size: 1},
		{name: "above u8", tag: math.MaxUint8 + 1, size: 1, wantErr: "does not fit"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateTag(tc.tag, tc.size)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("got %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestAddRejectsTagAboveUint32(t *testing.T) {
	def := &Definition{
		KeySize:   4,
		Fields:    []KeyField{{Name: "teid", Off: 0, Size: 4}},
		IsScalar:  true,
		ValFields: []KeyField{{Name: ValFieldTag, Off: 0, Size: 8}},
	}
	err := def.Add(map[string]string{"teid": "1"}, EntryValue{Tag: math.MaxUint32 + 1})
	if err == nil || !strings.Contains(err.Error(), "32-bit capture tag limit") {
		t.Fatalf("expected 32-bit tag limit error, got %v", err)
	}
}

// TestTagInfosAndSetStateLegacyHighTag verifies that an existing tag:u64 pin
// carrying a raw tag above MaxUint32 (which Add on main previously allowed)
// keeps TagInfos and SetState working using the datapath's low 32 bits.
func TestTagInfosAndSetStateLegacyHighTag(t *testing.T) {
	testutil.SkipIfNotRoot(t)

	pin := fmt.Sprintf("/sys/fs/bpf/bpfninja_high_tag_%d", os.Getpid())
	if err := Create(pin, "teid:u32", "tag:u64,state:u8,max_bytes:u64", 16); err != nil {
		t.Skipf("creating pinned set map: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(pin) })

	def, err := Open(pin)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(def.Close)

	key := make([]byte, int(def.KeySize))
	binary.LittleEndian.PutUint32(key, 0x1234)
	val := make([]byte, int(def.Map.ValueSize()))
	const lowTag = uint32(7)
	putField(val, def.TagField(), (uint64(1)<<32)|uint64(lowTag))
	mf, _ := def.ValField(ValFieldMaxBytes)
	putField(val, mf, 4096)
	if err := def.Map.Put(key, val); err != nil {
		t.Fatalf("Map.Put raw high tag: %v", err)
	}

	infos, err := def.TagInfos()
	if err != nil {
		t.Fatalf("TagInfos on legacy high-tag entry: %v", err)
	}
	if len(infos) != 1 || infos[0].Tag != lowTag || infos[0].State != StateActive || infos[0].MaxBytes != 4096 {
		t.Fatalf("TagInfos = %+v, want [{Tag:%d State:%d MaxBytes:4096}]", infos, lowTag, StateActive)
	}

	updated, err := def.SetState(lowTag, StateCapped)
	if err != nil {
		t.Fatalf("SetState on legacy high-tag entry: %v", err)
	}
	if updated != 1 {
		t.Fatalf("SetState updated = %d, want 1", updated)
	}
	infos, err = def.TagInfos()
	if err != nil || len(infos) != 1 || infos[0].State != StateCapped {
		t.Fatalf("TagInfos after SetState = (%+v, %v), want State=%d", infos, err, StateCapped)
	}
}
