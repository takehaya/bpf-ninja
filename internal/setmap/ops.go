// Management operations behind `bpf-ninja set ...`: create a pinned set
// map with synthesized BTF, and add/delete/list entries by field name so
// nobody has to hand-assemble zero-padded little-endian hex like bpftool
// requires (the exact error class behind the IMSI-encoding saga).
package setmap

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

// FieldSpec is one `name:type` element of a --key/--value schema string.
type FieldSpec struct {
	Name    string
	Size    uint32
	IsBytes bool // network-order byte string (ipv6): copied, never putUint'd
}

// fieldAlign is a field's layout/store alignment: its width for a numeric
// field, but 8 for a 16-byte ipv6 field — kunai extracts it as two 8-byte
// DWord stores, which require an 8-aligned offset. (This is the store
// granularity, not the C `unsigned char[16]` type alignment of 1.)
func fieldAlign(size uint32, isBytes bool) uint32 {
	if isBytes {
		return 8
	}
	return size
}

// ParseSchema parses "imsi:u64,teid:u32" into field specs.
func ParseSchema(s string) ([]FieldSpec, error) {
	var out []FieldSpec
	seen := map[string]bool{}
	for ent := range strings.SplitSeq(s, ",") {
		ent = strings.TrimSpace(ent)
		if ent == "" {
			continue
		}
		name, typ, ok := strings.Cut(ent, ":")
		name = strings.TrimSpace(name)
		if !ok || name == "" {
			return nil, fmt.Errorf("schema entry %q: want name:type (e.g. imsi:u64)", ent)
		}
		if seen[name] {
			return nil, fmt.Errorf("duplicate field name %q in schema", name)
		}
		seen[name] = true
		size, isBytes, err := typeKind(strings.TrimSpace(typ))
		if err != nil {
			return nil, fmt.Errorf("schema entry %q: %w", ent, err)
		}
		out = append(out, FieldSpec{Name: name, Size: size, IsBytes: isBytes})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty schema")
	}
	return out, nil
}

// typeKind resolves a schema type token to its width and whether it is a
// network-order byte string. `ipv6` is a 16-byte address (an SRv6 SID):
// byte-string semantics, distinct from a numeric u128 because it is copied
// verbatim in wire order, never endianness-converted.
func typeKind(t string) (size uint32, isBytes bool, err error) {
	switch t {
	case "u8":
		return 1, false, nil
	case "u16":
		return 2, false, nil
	case "u32":
		return 4, false, nil
	case "u64":
		return 8, false, nil
	case "ipv6":
		return 16, true, nil
	}
	return 0, false, fmt.Errorf("unsupported type %q (u8/u16/u32/u64/ipv6)", t)
}

// layout assigns naturally-aligned offsets and returns the padded total
// size, mirroring C struct layout so BTF offsets match what a C writer of
// the same struct would produce.
func layout(fields []FieldSpec) ([]KeyField, uint32) {
	var out []KeyField
	var cur, maxAlign uint32
	maxAlign = 1
	for _, f := range fields {
		align := fieldAlign(f.Size, f.IsBytes)
		if align > maxAlign {
			maxAlign = align
		}
		cur = (cur + align - 1) &^ (align - 1)
		out = append(out, KeyField{Name: f.Name, Off: cur, Size: f.Size, IsBytes: f.IsBytes})
		cur += f.Size
	}
	total := (cur + maxAlign - 1) &^ (maxAlign - 1)
	return out, total
}

// intType builds a BTF unsigned integer of the given byte width.
func intType(size uint32) *btf.Int {
	return &btf.Int{Name: fmt.Sprintf("__u%d", size*8), Size: size, Encoding: btf.Unsigned}
}

// fieldType is the BTF type for one key field: an unsigned integer for
// numeric fields, or a `__u8[N]` array for byte-string (ipv6) fields. The
// array form is faithful to C's `struct in6_addr` (unsigned char[16]),
// is alignment-1, and prints in memory (= network) order in bpftool,
// unlike a __u128 integer which tools would render byte-reversed.
func fieldType(f KeyField) btf.Type {
	if f.IsBytes {
		return &btf.Array{Index: intType(4), Type: intType(1), Nelems: f.Size}
	}
	return intType(f.Size)
}

// synthesizeStruct builds the BTF struct for a schema.
func synthesizeStruct(name string, fields []KeyField, size uint32) *btf.Struct {
	st := &btf.Struct{Name: name, Size: size}
	for _, f := range fields {
		st.Members = append(st.Members, btf.Member{
			Name:   f.Name,
			Type:   fieldType(f),
			Offset: btf.Bits(f.Off * 8),
		})
	}
	return st
}

// synthesizeType builds the BTF for a key or value schema: a single scalar
// keeps its field name reachable via a typedef (so implicit name matching
// works); anything else becomes a struct named structName.
func synthesizeType(structName string, fields []KeyField, size uint32) btf.Type {
	if len(fields) == 1 && fields[0].Off == 0 && fields[0].Size == size {
		return &btf.Typedef{Name: fields[0].Name, Type: fieldType(fields[0])}
	}
	return synthesizeStruct(structName, fields, size)
}

// Create builds a BTF-carrying HASH set map and pins it at path. The key
// schema comes from keySchema ("imsi:u64,teid:u32"); the value defaults
// to a __u32 tag when valueSchema is empty.
func Create(path, keySchema, valueSchema string, maxEntries uint32) error {
	keySpecs, err := ParseSchema(keySchema)
	if err != nil {
		return fmt.Errorf("--key: %w", err)
	}
	keyFields, keySize := layout(keySpecs)
	if keySize > MaxKeySize {
		return fmt.Errorf("key size %d exceeds the %d-byte limit", keySize, MaxKeySize)
	}
	// "tag" / "max-bytes" are reserved as `set add` value assignments,
	// and "state" / "max_bytes" collide with the extended value layout's
	// field names in `set list` output — none of them can name a key
	// field without becoming unaddressable or ambiguous on the CLI.
	for _, f := range keyFields {
		if f.Name == reservedTagName || f.Name == reservedMaxBytesName || f.Name == ValFieldMaxBytes || f.Name == ValFieldState {
			return fmt.Errorf("key field name %q is reserved (it is a value assignment or value-layout field name)", f.Name)
		}
	}

	if valueSchema == "" {
		valueSchema = DefaultValueSchema
	}
	valSpecs, err := ParseSchema(valueSchema)
	if err != nil {
		return fmt.Errorf("--value: %w", err)
	}
	valFields, valSize := layout(valSpecs)
	// Two recognized shapes: a single integer tag (legacy, any field
	// name), or the extended `tag[,state,max_bytes]` struct. ipv6 is a
	// key-only type.
	if len(valFields) == 1 && !valFields[0].IsBytes && validValueFieldSize(valSize) {
		// legacy single-scalar tag
	} else if err := validateValueFields(valFields); err != nil {
		return fmt.Errorf("--value %q: %w", valueSchema, err)
	}

	m, err := ebpf.NewMap(&ebpf.MapSpec{
		Name: "bpfninja_set", Type: ebpf.Hash,
		KeySize: keySize, ValueSize: valSize, MaxEntries: maxEntries,
		Key:   synthesizeType("bpfninja_set_key", keyFields, keySize),
		Value: synthesizeType("bpfninja_set_val", valFields, valSize),
	})
	if err != nil {
		return fmt.Errorf("creating map: %w", err)
	}
	defer func() { _ = m.Close() }()
	if err := m.Pin(path); err != nil {
		return fmt.Errorf("pinning at %s: %w", path, err)
	}
	return nil
}

// Resize changes a pinned set map's capacity. BPF maps cannot change
// max_entries in place, so this creates a new map with the same key/value
// BTF (reused from the old map, so externally-created maps keep their
// names and types), copies every entry, and atomically replaces the pin
// via rename(2) on bpffs. Returns the old capacity and the entry count.
//
// Two caveats, by construction:
//   - A running capture holds the old map's fd from attach time; the new
//     capacity takes effect from the next attach, not for live sessions.
//   - Entries added to the old map between the copy and the pin swap are
//     lost. Resize while no writer is active.
func Resize(path string, newMax uint32) (oldMax uint32, copied int, err error) {
	m, err := ebpf.LoadPinnedMap(path, nil)
	if err != nil {
		return 0, 0, fmt.Errorf("opening pinned map %s: %w", path, err)
	}
	defer func() { _ = m.Close() }()
	if m.Type() != ebpf.Hash {
		return 0, 0, fmt.Errorf("%s: map type %s is not supported (need hash)", path, m.Type())
	}
	oldMax = m.MaxEntries()
	if oldMax == newMax {
		return oldMax, 0, nil
	}

	// Count first so a shrink below the live entry count fails up front
	// instead of erroring out mid-copy with a half-populated new map. A
	// separate counting pass (rather than snapshotting the entries) keeps
	// memory flat for large sets; the copy below streams a second pass.
	count, err := countEntries(m)
	if err != nil {
		return 0, 0, fmt.Errorf("%s: reading entries: %w", path, err)
	}
	if count > uint64(newMax) {
		return 0, 0, fmt.Errorf("%s holds %d entries; cannot shrink to %d", path, count, newMax)
	}

	// The temporary pin name avoids '.' — bpffs rejects dotted pin names
	// with EPERM (bpf_lookup reserves the dot). It is deterministic, so a
	// leftover from a crashed resize (or a concurrent one) would fail the
	// Pin below with a bare EEXIST; surface it with a recovery hint.
	tmp := path + "_resize_tmp"
	if _, serr := os.Stat(tmp); serr == nil {
		return 0, 0, fmt.Errorf("%s exists (crashed or concurrent resize?); remove it and retry", tmp)
	} else if !errors.Is(serr, fs.ErrNotExist) {
		return 0, 0, fmt.Errorf("checking %s: %w", tmp, serr)
	}

	keyBTF, valueBTF, err := mapBTFTypes(m)
	if err != nil {
		return 0, 0, fmt.Errorf("%s: %w", path, err)
	}
	info, err := m.Info()
	if err != nil {
		return 0, 0, fmt.Errorf("%s: map info: %w", path, err)
	}
	next, err := ebpf.NewMap(&ebpf.MapSpec{
		Name: info.Name, Type: m.Type(), Flags: m.Flags(),
		KeySize: m.KeySize(), ValueSize: m.ValueSize(), MaxEntries: newMax,
		Key: keyBTF, Value: valueBTF,
	})
	if err != nil {
		return 0, 0, fmt.Errorf("creating resized map: %w", err)
	}
	defer func() { _ = next.Close() }()
	copied, err = copyEntries(m, next)
	if err != nil {
		return 0, 0, fmt.Errorf("%s: copying entries: %w", path, err)
	}

	if err := next.Pin(tmp); err != nil {
		return 0, 0, fmt.Errorf("pinning at %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		err = fmt.Errorf("replacing pin %s: %w", path, err)
		if uerr := next.Unpin(); uerr != nil {
			err = errors.Join(err, fmt.Errorf("cleaning up %s (remove it before retrying): %w", tmp, uerr))
		}
		return 0, 0, err
	}
	return oldMax, copied, nil
}

// countEntries walks the map without retaining anything.
func countEntries(m *ebpf.Map) (uint64, error) {
	var n uint64
	key := make([]byte, int(m.KeySize()))
	val := make([]byte, int(m.ValueSize()))
	iter := m.Iterate()
	for iter.Next(&key, &val) {
		n++
	}
	return n, iter.Err()
}

// copyEntries streams every entry of src into dst as raw bytes (no schema
// decoding), one at a time so memory stays flat for large sets.
func copyEntries(src, dst *ebpf.Map) (int, error) {
	var n int
	key := make([]byte, int(src.KeySize()))
	val := make([]byte, int(src.ValueSize()))
	iter := src.Iterate()
	for iter.Next(&key, &val) {
		if err := dst.Put(key, val); err != nil {
			return n, err
		}
		n++
	}
	return n, iter.Err()
}

// reservedTagName / reservedMaxBytesName are the field=value keys that
// `set add`/`del` treat as value assignments rather than key fields.
const (
	reservedTagName      = "tag"
	reservedMaxBytesName = "max-bytes"
)

// DefaultValueSchema is the value layout `set create` uses when --value
// is omitted: the extended struct carrying the tag, the entry state
// (active/capped/finalized) and the per-entry byte cap (0 = uncapped).
const DefaultValueSchema = "tag:u32,state:u8,max_bytes:u64"

// EntryValue is the parsed value side of one `set add`: the tag plus
// the optional per-entry byte cap (0 = uncapped).
type EntryValue struct {
	Tag         uint64
	MaxBytes    uint64
	HasTag      bool
	HasMaxBytes bool
}

// ParseFieldValues splits `field=value` CLI args, keeping each key field's
// value as a raw string (BuildKey parses it per the schema, since only the
// schema knows whether a field is numeric or an IPv6 address). The
// reserved `tag=` / `max-bytes=` assignments are always numeric, so they
// are parsed here.
func ParseFieldValues(args []string) (fields map[string]string, val EntryValue, err error) {
	fields = map[string]string{}
	for _, a := range args {
		name, vs, ok := strings.Cut(a, "=")
		if !ok || name == "" || vs == "" {
			return nil, val, fmt.Errorf("argument %q: want field=value", a)
		}
		switch name {
		case reservedTagName:
			if val.HasTag {
				return nil, val, fmt.Errorf("%s= given twice", reservedTagName)
			}
			v, perr := parseUint(vs)
			if perr != nil {
				return nil, val, fmt.Errorf("argument %q: %w", a, perr)
			}
			val.Tag, val.HasTag = v, true
			continue
		case reservedMaxBytesName, ValFieldMaxBytes:
			if val.HasMaxBytes {
				// Always name the documented spelling so the message is
				// stable whichever alias order the user typed.
				return nil, val, fmt.Errorf("%s= given twice (max_bytes= is the same assignment)", reservedMaxBytesName)
			}
			v, perr := parseUint(vs)
			if perr != nil {
				return nil, val, fmt.Errorf("argument %q: %w", a, perr)
			}
			val.MaxBytes, val.HasMaxBytes = v, true
			continue
		}
		if _, dup := fields[name]; dup {
			return nil, val, fmt.Errorf("field %q given twice", name)
		}
		fields[name] = vs
	}
	return fields, val, nil
}

// parseUint is a deliberate copy of filter.parseValue (hex/dec): filter
// imports setmap, so setmap can't import filter without a cycle. Keep in
// sync; setmap has no need for the signed/negative branch.
func parseUint(s string) (uint64, error) {
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		return strconv.ParseUint(s[2:], 16, 64)
	}
	return strconv.ParseUint(s, 10, 64)
}

// parseKeyValue reads a numeric key field's value: decimal or 0x hex, or
// for a u64 field a MAC address (aa:bb:cc:dd:ee:ff or aa-bb-...), which
// is the 48-bit number of its wire bytes. That is the value kunai
// extracts for eth.src / eth.dst into a u64 key.
func parseKeyValue(f KeyField, raw string) (uint64, error) {
	if !strings.ContainsAny(raw, ":-") {
		v, err := parseUint(raw)
		if err != nil {
			return 0, fmt.Errorf("key field %s: %w", f.Name, err)
		}
		return v, nil
	}
	hw, err := net.ParseMAC(raw)
	if err != nil || len(hw) != 6 {
		return 0, fmt.Errorf("key field %s: %q is not a number or a 6-byte MAC address", f.Name, raw)
	}
	if f.Size != 8 {
		return 0, fmt.Errorf("key field %s: a MAC address needs a u64 field, not %s", f.Name, f.typeName())
	}
	return binary.BigEndian.Uint64(append([]byte{0, 0}, hw...)), nil
}

// BuildKey assembles the zero-padded key bytes for the definition from
// named field values. Every key field must be present (full-key rule) and
// every provided name must be a key field; values must fit their field.
// Padding is zeroed — hash maps hash all key_size bytes, so a non-zero
// pad byte would make lookups silently miss.
func (d *Definition) BuildKey(values map[string]string) ([]byte, error) {
	key := make([]byte, int(d.KeySize))
	used := map[string]bool{}
	for _, f := range d.Fields {
		raw, ok := values[f.Name]
		if !ok {
			return nil, fmt.Errorf("missing key field %s (%s at offset %d) — partial keys are not supported", f.Name, f.typeName(), f.Off)
		}
		if f.IsBytes {
			// ipv6: a network-order 16-byte address, copied verbatim so it
			// matches the wire bytes kunai extracts (never endianness-flipped).
			// Reject an IPv4 literal (net.ParseIP would silently widen it to
			// an IPv4-mapped ::ffff:a.b.c.d, an unexpected key).
			parsed := net.ParseIP(raw)
			if parsed == nil || parsed.To4() != nil {
				return nil, fmt.Errorf("key field %s: %q is not an IPv6 address", f.Name, raw)
			}
			copy(key[f.Off:f.Off+f.Size], parsed.To16())
		} else {
			v, perr := parseKeyValue(f, raw)
			if perr != nil {
				return nil, perr
			}
			if f.Size < 8 && v >= 1<<(8*f.Size) {
				return nil, fmt.Errorf("value %d does not fit key field %s (u%d)", v, f.Name, f.Size*8)
			}
			putUint(key[f.Off:f.Off+f.Size], v)
		}
		used[f.Name] = true
	}
	for name := range values {
		if !used[name] {
			return nil, fmt.Errorf("unknown key field %q (key has: %s)", name, d.fieldNames())
		}
	}
	return key, nil
}

// typeName renders a key field's schema type token (u8/…/u64 or ipv6).
func (f KeyField) typeName() string {
	if f.IsBytes {
		return "ipv6"
	}
	return fmt.Sprintf("u%d", f.Size*8)
}

func (d *Definition) fieldNames() string {
	names := make([]string, len(d.Fields))
	for i, f := range d.Fields {
		names[i] = f.Name + ":" + f.typeName()
	}
	return strings.Join(names, ", ")
}

// putUint writes v into buf in native endianness at the field's width.
func putUint(buf []byte, v uint64) {
	switch len(buf) {
	case 1:
		buf[0] = byte(v)
	case 2:
		binary.NativeEndian.PutUint16(buf, uint16(v))
	case 4:
		binary.NativeEndian.PutUint32(buf, uint32(v))
	case 8:
		binary.NativeEndian.PutUint64(buf, v)
	}
}

// putField / getField access one value field inside a full value buffer.
func putField(val []byte, f KeyField, v uint64) { putUint(val[f.Off:f.Off+f.Size], v) }
func getField(val []byte, f KeyField) uint64    { return getUint(val[f.Off : f.Off+f.Size]) }

// MaxTag is the maximum capture tag value carried by ringbuf records and
// tombstones (32-bit capture tag limit).
const MaxTag uint64 = math.MaxUint32

// validateTag checks that tag fits both the 32-bit capture tag limit and
// the target map's tag field width.
func validateTag(tag uint64, tagSize uint32) error {
	if tag > MaxTag {
		return fmt.Errorf("tag %d exceeds 32-bit capture tag limit (%d)", tag, MaxTag)
	}
	if tagSize < 8 && tag >= 1<<(8*tagSize) {
		return fmt.Errorf("tag %d does not fit the map's %d-byte tag field", tag, tagSize)
	}
	return nil
}

// Add inserts (or updates) one entry: the tag (default 1 = plain
// presence), state active, and — when the layout carries it — the
// per-entry byte cap (0 = uncapped). An explicit max-bytes= on a
// layout without the field is an error even for 0, so a caller cannot
// believe a cap (or its removal) took effect when it was ignored.
func (d *Definition) Add(values map[string]string, ev EntryValue) error {
	key, err := d.BuildKey(values)
	if err != nil {
		return err
	}
	tf := d.TagField()
	if err := validateTag(ev.Tag, tf.Size); err != nil {
		return err
	}
	mf, hasMax := d.ValField(ValFieldMaxBytes)
	if ev.HasMaxBytes && !hasMax {
		return fmt.Errorf("this map's value has no %s field (created with a plain tag value); recreate it with --value %q to use per-entry caps",
			ValFieldMaxBytes, DefaultValueSchema)
	}
	if ev.HasMaxBytes && ev.MaxBytes > 0 && ev.Tag == 0 {
		return fmt.Errorf("tag 0 is the unmatched-traffic tag and can never be cap-enforced; give the entry a non-zero tag")
	}
	val := make([]byte, int(d.Map.ValueSize()))
	putField(val, tf, ev.Tag)
	if hasMax {
		putField(val, mf, ev.MaxBytes)
	}
	// Both value fields are sticky across an update of the SAME tag: the
	// state must not be silently reset (it would reactivate an entry the
	// capture process parked), and an omitted max-bytes= must not
	// silently clear an existing cap (explicit max-bytes=0 is the way to
	// uncap — HasMaxBytes distinguishes the two). Re-tagging assigns the
	// entry to a new job, which starts active like any fresh entry, with
	// whatever cap this Add carries. (There is no CLI to flip state back
	// — finalized tags are single-use by design.)
	sf, hasState := d.ValField(ValFieldState)
	if hasState || hasMax {
		old := make([]byte, int(d.Map.ValueSize()))
		switch err := d.Map.Lookup(key, &old); {
		case err == nil:
			if getField(old, tf) == ev.Tag {
				if hasState {
					putField(val, sf, getField(old, sf))
				}
				if hasMax && !ev.HasMaxBytes {
					putField(val, mf, getField(old, mf))
				}
			}
		case errors.Is(err, ebpf.ErrKeyNotExist):
			// fresh entry: state active, cap as given
		default:
			// A transient lookup failure must not silently reactivate a
			// parked entry or drop its cap — surface it instead.
			return fmt.Errorf("reading existing entry before update: %w", err)
		}
	}
	return d.Map.Put(key, val)
}

// Delete removes one entry.
func (d *Definition) Delete(values map[string]string) error {
	key, err := d.BuildKey(values)
	if err != nil {
		return err
	}
	return d.Map.Delete(key)
}

// stateName renders a state byte for `set list`.
func stateName(s uint8) string {
	switch s {
	case StateActive:
		return "active"
	case StateCapped:
		return "capped"
	case StateFinalized:
		return "finalized"
	}
	return fmt.Sprintf("%d", s)
}

// List writes all entries as `field=value ... tag=N [state=S]
// [max-bytes=M]` lines (the value columns follow the map's layout).
func (d *Definition) List(out io.Writer) error {
	sf, hasState := d.ValField(ValFieldState)
	mf, hasMax := d.ValField(ValFieldMaxBytes)
	key := make([]byte, int(d.KeySize))
	val := make([]byte, int(d.Map.ValueSize()))
	iter := d.Map.Iterate()
	for iter.Next(&key, &val) {
		var parts []string
		for _, f := range d.Fields {
			if f.IsBytes {
				parts = append(parts, fmt.Sprintf("%s=%s", f.Name, net.IP(key[f.Off:f.Off+f.Size]).String()))
			} else {
				parts = append(parts, fmt.Sprintf("%s=%d", f.Name, getUint(key[f.Off:f.Off+f.Size])))
			}
		}
		parts = append(parts, fmt.Sprintf("tag=%d", getField(val, d.TagField())))
		if hasState {
			parts = append(parts, fmt.Sprintf("state=%s", stateName(uint8(getField(val, sf)))))
		}
		if hasMax {
			if mb := getField(val, mf); mb > 0 {
				parts = append(parts, fmt.Sprintf("max-bytes=%d", mb))
			} else {
				parts = append(parts, "max-bytes=unlimited")
			}
		}
		_, _ = fmt.Fprintln(out, strings.Join(parts, " "))
	}
	return iter.Err()
}

// TagInfo is one entry's value side, as seen by the capture process.
type TagInfo struct {
	Tag      uint32
	State    uint8
	MaxBytes uint64 // 0 = uncapped
}

// TagInfos returns the value of every entry currently in the map.
// Order is unspecified; duplicates are possible when multiple keys
// share a tag. Layouts without state/max_bytes report active/uncapped.
func (d *Definition) TagInfos() ([]TagInfo, error) {
	sf, hasState := d.ValField(ValFieldState)
	mf, hasMax := d.ValField(ValFieldMaxBytes)
	key := make([]byte, int(d.KeySize))
	val := make([]byte, int(d.Map.ValueSize()))
	var infos []TagInfo
	iter := d.Map.Iterate()
	for iter.Next(&key, &val) {
		// The BPF datapath stores the low 32 bits of the tag in records.
		info := TagInfo{Tag: uint32(getField(val, d.TagField()))}
		if hasState {
			info.State = uint8(getField(val, sf))
		}
		if hasMax {
			info.MaxBytes = getField(val, mf)
		}
		infos = append(infos, info)
	}
	return infos, iter.Err()
}

// SetState rewrites the state field of every entry carrying tag,
// returning how many entries were updated. Layouts without a state
// field update nothing. Used by the capture process to advance a
// capped tag through capped → finalized without deleting the entry
// (so `set list` keeps showing which key the tag belonged to).
func (d *Definition) SetState(tag uint32, state uint8) (int, error) {
	sf, hasState := d.ValField(ValFieldState)
	if !hasState {
		return 0, nil
	}
	key := make([]byte, int(d.KeySize))
	val := make([]byte, int(d.Map.ValueSize()))
	updated := 0
	iter := d.Map.Iterate()
	for iter.Next(&key, &val) {
		// Match the BPF datapath's low-32-bit view so legacy tag:u64 pins remain manageable.
		if uint32(getField(val, d.TagField())) != tag || uint8(getField(val, sf)) == state {
			continue
		}
		putField(val, sf, uint64(state))
		if err := d.Map.Update(key, val, ebpf.UpdateExist); err != nil {
			if errors.Is(err, ebpf.ErrKeyNotExist) {
				continue
			}
			return updated, err
		}
		updated++
	}
	return updated, iter.Err()
}

func getUint(buf []byte) uint64 {
	switch len(buf) {
	case 1:
		return uint64(buf[0])
	case 2:
		return uint64(binary.NativeEndian.Uint16(buf))
	case 4:
		return uint64(binary.NativeEndian.Uint32(buf))
	case 8:
		return binary.NativeEndian.Uint64(buf)
	}
	return 0
}

// Schema writes the key layout, one field per line.
func (d *Definition) Schema(w io.Writer) {
	_, _ = fmt.Fprintf(w, "hash map: key %d B, value %d B, max_entries %d\n",
		d.KeySize, d.Map.ValueSize(), d.Map.MaxEntries())
	for _, f := range d.Fields {
		_, _ = fmt.Fprintf(w, "  %-20s %-5s offset %d\n", f.Name, f.typeName(), f.Off)
	}
	_, _ = fmt.Fprintf(w, "note: entries must zero all padding bytes (hash covers the full key)\n")
}
