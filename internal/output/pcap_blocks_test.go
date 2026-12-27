package output

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/takehaya/bpf-ninja/internal/capture"
)

func buildPcapBlock(typ uint32, body []byte) []byte {
	n := uint32(12 + len(body))
	b := make([]byte, n)
	binary.LittleEndian.PutUint32(b[0:4], typ)
	binary.LittleEndian.PutUint32(b[4:8], n)
	copy(b[8:], body)
	binary.LittleEndian.PutUint32(b[n-4:], n)
	return b
}

func buildPcapOpt(code uint16, val []byte) []byte {
	padded := (len(val) + 3) &^ 3
	b := make([]byte, 4+padded)
	binary.LittleEndian.PutUint16(b[0:2], code)
	binary.LittleEndian.PutUint16(b[2:4], uint16(len(val)))
	copy(b[4:], val)
	return b
}

func validSHBBytes() []byte {
	var buf bytes.Buffer
	fw := &FastNgWriter{w: &buf}
	_ = fw.writeSHB("")
	return buf.Bytes()
}

// patchIDBTsresol rewrites the single if_tsresol byte in the first IDB of a
// little-endian shard, keeping all block lengths and trailers valid.
func patchIDBTsresol(t *testing.T, raw []byte, res byte) []byte {
	t.Helper()
	b := bytes.Clone(raw)
	le := binary.LittleEndian
	for off := 0; off+12 <= len(b); {
		typ := le.Uint32(b[off : off+4])
		n := int(le.Uint32(b[off+4 : off+8]))
		if typ == blkIDB {
			opts := b[off+16 : off+n-4]
			for pos := 0; pos+4 <= len(opts); {
				code := le.Uint16(opts[pos : pos+2])
				l := int(le.Uint16(opts[pos+2 : pos+4]))
				if code == idbOptIfTsresol && l == 1 {
					opts[pos+4] = res
					return b
				}
				if code == optEndOfOpt {
					break
				}
				pos += 4 + ((l + 3) &^ 3)
			}
		}
		off += n
	}
	t.Fatal("if_tsresol option not found")
	return nil
}

func TestMergeRejectsBadIDBTsresolWithoutPanic(t *testing.T) {
	for _, layout := range []struct {
		name string
		cfg  Config
	}{
		{"plain", Config{}},
		{"hook", Config{Hooks: []string{"hook_a"}}},
	} {
		for _, res := range []byte{0x49, 0x14, 0xc0} {
			t.Run(layout.name, func(t *testing.T) {
				base := filepath.Join(t.TempDir(), "out.pcapng")
				shard := base + ".cpu0"
				w, err := NewWriter(shard, layout.cfg)
				if err != nil {
					t.Fatal(err)
				}
				pkt := capture.Packet{Timestamp: time.Unix(1, 0), Data: []byte{1, 2, 3, 4}, SiteID: 1, PacketID: 1}
				if err := w.Write(pkt); err != nil {
					t.Fatal(err)
				}
				if err := w.Close(); err != nil {
					t.Fatal(err)
				}
				raw, err := os.ReadFile(shard)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(shard, patchIDBTsresol(t, raw, res), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(base, []byte("keep"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := MergeShardFiles(base, 1, Config{}); err == nil {
					t.Fatalf("accepted if_tsresol=%#x", res)
				}
				if got, err := os.ReadFile(base); err != nil || string(got) != "keep" {
					t.Fatalf("existing output changed: %q %v", got, err)
				}
			})
		}
	}
}

func TestValidatePcapBlocksMalformedOptionsAndLengths(t *testing.T) {
	shb := validSHBBytes()
	idbFixed := make([]byte, 8)
	endOpt := buildPcapOpt(optEndOfOpt, nil)

	idbWith := func(opts ...[]byte) []byte {
		body := append([]byte(nil), idbFixed...)
		for _, o := range opts {
			body = append(body, o...)
		}
		return append(bytes.Clone(shb), buildPcapBlock(blkIDB, body)...)
	}

	validIDB := idbWith(buildPcapOpt(idbOptIfTsresol, []byte{9}), endOpt)
	isbFixed := make([]byte, 12)
	isbBadOpt := append(bytes.Clone(validIDB), buildPcapBlock(blkISB, append(append([]byte(nil), isbFixed...), buildPcapOpt(2, []byte{1, 2, 3, 4})...))...)

	overrunIDB := func() []byte {
		body := append([]byte(nil), idbFixed...)
		hdr := make([]byte, 4)
		binary.LittleEndian.PutUint16(hdr[0:2], idbOptIfName)
		binary.LittleEndian.PutUint16(hdr[2:4], 16)
		body = append(body, hdr...)
		return append(bytes.Clone(shb), buildPcapBlock(blkIDB, body)...)
	}()

	oversizedEPB := func() []byte {
		body := make([]byte, 20)
		binary.LittleEndian.PutUint32(body[12:16], 1024)
		return append(bytes.Clone(validIDB), buildPcapBlock(blkEPB, body)...)
	}()

	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"tsresol-length-2", idbWith(buildPcapOpt(idbOptIfTsresol, []byte{9, 0}), endOpt)},
		{"filter-empty", idbWith(buildPcapOpt(idbOptIfFilter, nil), endOpt)},
		{"tsoffset-short", idbWith(buildPcapOpt(idbOptIfTsoffset, []byte{1, 2, 3, 4}), endOpt)},
		{"option-overruns-idb", overrunIDB},
		{"isb-short-option", isbBadOpt},
		{"epb-caplen-exceeds-block", oversizedEPB},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := validatePcapBlocks(bytes.NewReader(tc.data)); err == nil {
				t.Fatalf("validatePcapBlocks accepted %s", tc.name)
			}
		})
	}
}

func TestMergeDamagedShardsNeverPanics(t *testing.T) {
	r := rand.New(rand.NewPCG(42, 99))
	dir := t.TempDir()

	makeBase := func(cfg Config) []byte {
		p := filepath.Join(dir, "seed.pcapng")
		w, err := NewWriter(p, cfg)
		if err != nil {
			t.Fatal(err)
		}
		for i := range 3 {
			pkt := capture.Packet{Timestamp: time.Unix(int64(i+1), 0), Data: []byte{byte(i), 1, 2, 3}, SiteID: 1, PacketID: uint64(i + 1)}
			if err := w.Write(pkt); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	seeds := [][]byte{
		makeBase(Config{}),
		makeBase(Config{Hooks: []string{"hook_a", "hook_b"}}),
	}

	for i := range 500 {
		raw := bytes.Clone(seeds[i%len(seeds)])
		switch r.IntN(3) {
		case 0:
			raw[r.IntN(len(raw))] ^= byte(1 << r.IntN(8))
		case 1:
			raw = raw[:r.IntN(len(raw))]
		case 2:
			for range 3 {
				raw[r.IntN(len(raw))] = byte(r.Uint32())
			}
		}
		base := filepath.Join(dir, "out.pcapng")
		if err := os.WriteFile(base+".cpu0", raw, 0o600); err != nil {
			t.Fatal(err)
		}
		_ = MergeShardFiles(base, 1, Config{})
		_ = os.Remove(base)
	}
}
