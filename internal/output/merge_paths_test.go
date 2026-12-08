package output

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/takehaya/bpf-ninja/internal/capture"
)

// shardPacket is one packet of a test shard: its time in seconds, the byte
// that tags its frame, and its verdict.
type shardPacket struct {
	sec    int
	tag    byte
	action uint32
}

func writeTaggedShard(t *testing.T, path string, cfg Config, pkts []shardPacket) {
	t.Helper()
	w, err := NewWriter(path, cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range pkts {
		if err := w.Write(capture.Packet{Timestamp: time.Unix(int64(p.sec), 0), Data: []byte{p.tag, 0, 0, 0}, Action: p.action}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}

// mergedPackets reads a merged file back as "second tag interface-name/link"
// lines, in file order.
func mergedPackets(t *testing.T, path string) []string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	r, err := pcapgo.NewNgReader(f, pcapgo.DefaultNgReaderOptions)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for {
		data, ci, err := r.ReadPacketData()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		intf, err := r.Interface(ci.InterfaceIndex)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, fmt.Sprintf("%d %c %d:%s/%d", ci.Timestamp.Unix(), data[0], ci.InterfaceIndex, intf.Name, intf.LinkType))
	}
}

// mergedInterfaces reads all interface names of a merged pcap-ng file in order.
func mergedInterfaces(t *testing.T, path string) []string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	r, err := pcapgo.NewNgReader(f, pcapgo.DefaultNgReaderOptions)
	if err != nil {
		t.Fatal(err)
	}
	for {
		_, _, err := r.ReadPacketData()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	names := make([]string, r.NInterfaces())
	for i := range names {
		intf, err := r.Interface(i)
		if err != nil {
			t.Fatal(err)
		}
		names[i] = intf.Name
	}
	return names
}

// A merge that knows no verdict interfaces (the standalone merge of exit
// shards) takes its link type and initial interface table from the first
// input, preserving the shard's verdict interface order, then adds lazily
// created unknown-verdict interfaces in the order the merge meets them.
// Packets with one timestamp keep the order the heap gives them.
func TestMergeSeedsExitLayoutFromFirstShard(t *testing.T) {
	base := filepath.Join(t.TempDir(), "out.pcapng")
	cfg := xdpExitConfig()
	cfg.LinkType = layers.LinkTypeRaw
	writeTaggedShard(t, base+".cpu0", cfg, []shardPacket{{1, 'a', 2}, {2, 'b', 9}, {2, 'c', 2}, {4, 'd', 9}})
	writeTaggedShard(t, base+".cpu1", cfg, []shardPacket{{1, 'e', 8}, {2, 'f', 9}, {3, 'g', 1}, {4, 'h', 8}})
	writeTaggedShard(t, base+".cpu3", cfg, []shardPacket{{2, 'i', 2}, {2, 'j', 1}})

	if err := MergeShardFiles(base, 4, Config{IsFexit: true}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"1 a 2:xdp:PASS/101",
		"1 e 5:xdp:UNKNOWN(8)/101",
		"2 b 6:xdp:UNKNOWN(9)/101",
		"2 f 6:xdp:UNKNOWN(9)/101",
		"2 c 2:xdp:PASS/101",
		"2 i 2:xdp:PASS/101",
		"2 j 1:xdp:DROP/101",
		"3 g 1:xdp:DROP/101",
		"4 d 6:xdp:UNKNOWN(9)/101",
		"4 h 5:xdp:UNKNOWN(8)/101",
	}
	if got := mergedPackets(t, base); !reflect.DeepEqual(got, want) {
		t.Fatalf("merged packets:\n got %q\nwant %q", got, want)
	}
	wantIfaces := []string{
		"xdp:ABORTED", "xdp:DROP", "xdp:PASS", "xdp:TX", "xdp:REDIRECT",
		"xdp:UNKNOWN(8)", "xdp:UNKNOWN(9)",
	}
	if got := mergedInterfaces(t, base); !reflect.DeepEqual(got, wantIfaces) {
		t.Fatalf("merged interfaces:\n got %q\nwant %q", got, wantIfaces)
	}
	if _, err := os.Stat(base + ".merging"); !os.IsNotExist(err) {
		t.Fatalf("temp file left behind: %v", err)
	}

	// An empty first shard (0 packets, upfront IDBs only) still seeds the
	// full configured verdict interface table for the remaining shards.
	emptyBase := filepath.Join(t.TempDir(), "empty-first.pcapng")
	writeTaggedShard(t, emptyBase+".cpu0", cfg, nil)
	writeTaggedShard(t, emptyBase+".cpu1", cfg, []shardPacket{{1, 'x', 2}, {2, 'y', 1}})
	if err := MergeShardFiles(emptyBase, 2, Config{IsFexit: true}); err != nil {
		t.Fatal(err)
	}
	wantEmptyPkts := []string{"1 x 2:xdp:PASS/101", "2 y 1:xdp:DROP/101"}
	if got := mergedPackets(t, emptyBase); !reflect.DeepEqual(got, wantEmptyPkts) {
		t.Fatalf("empty-first merged packets:\n got %q\nwant %q", got, wantEmptyPkts)
	}
	wantEmptyIfaces := []string{"xdp:ABORTED", "xdp:DROP", "xdp:PASS", "xdp:TX", "xdp:REDIRECT"}
	if got := mergedInterfaces(t, emptyBase); !reflect.DeepEqual(got, wantEmptyIfaces) {
		t.Fatalf("empty-first merged interfaces:\n got %q\nwant %q", got, wantEmptyIfaces)
	}
}

// patchEPBInterface rewrites the interface id of the n-th EPB (from 0) of a
// little-endian pcap-ng file, leaving its block structure valid.
func patchEPBInterface(t *testing.T, path string, n int, iface uint32) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for off := 0; off+12 <= len(b); off += int(binary.LittleEndian.Uint32(b[off+4:])) {
		if binary.LittleEndian.Uint32(b[off:]) != blkEPB {
			continue
		}
		if n == 0 {
			binary.LittleEndian.PutUint32(b[off+8:], iface)
			if err := os.WriteFile(path, b, 0o644); err != nil {
				t.Fatal(err)
			}
			return
		}
		n--
	}
	t.Fatalf("%s has no such EPB", path)
}

// Failures name their phase, leave no temp file, and keep an earlier output.
func TestMergeFailurePaths(t *testing.T) {
	plain := []shardPacket{{1, 'a', 0}, {3, 'b', 0}, {5, 'c', 0}}
	for _, c := range []struct {
		name string
		// prepare returns the output path; base is where the shards go.
		prepare func(t *testing.T, base string) string
		want    string
	}{
		{"unopenable shard", func(t *testing.T, base string) string {
			// cpu1's path runs through cpu0, a regular file: not "missing".
			// The layout detection opens every input first, so it reports it.
			if err := os.Remove(base + ".cpu1"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(base+".cpu0/x", base+".cpu1"); err != nil {
				t.Fatal(err)
			}
			return base
		}, "reading shard BASE.cpu1 layout: open BASE.cpu1: not a directory"},
		{"first packet unreadable", func(t *testing.T, base string) string {
			patchEPBInterface(t, base+".cpu1", 0, 7)
			return base
		}, "reading shard packet: Interface id 7 not present in section (have only 1 interfaces)"},
		{"later packet unreadable", func(t *testing.T, base string) string {
			patchEPBInterface(t, base+".cpu1", 2, 7)
			return base
		}, "reading shard packet: Interface id 7 not present in section (have only 1 interfaces)"},
		{"output directory missing", func(t *testing.T, base string) string {
			return filepath.Join(filepath.Dir(base), "missing", "out.pcapng")
		}, "creating pcap file: open DIR/missing/out.pcapng.merging: no such file or directory"},
		{"output is a directory", func(t *testing.T, base string) string {
			out := base + ".d"
			if err := os.MkdirAll(filepath.Join(out, "sub"), 0o755); err != nil {
				t.Fatal(err)
			}
			return out
		}, "renaming merged file into place: rename BASE.d.merging BASE.d: file exists"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			base := filepath.Join(dir, "out.pcapng")
			writeTaggedShard(t, base+".cpu0", Config{}, plain)
			writeTaggedShard(t, base+".cpu1", Config{}, plain)
			if err := os.WriteFile(base, []byte("earlier output"), 0o644); err != nil {
				t.Fatal(err)
			}
			out := c.prepare(t, base)
			err := mergeFiles([]string{base + ".cpu0", base + ".cpu1"}, out, Config{})
			want := strings.NewReplacer("BASE", base, "DIR", dir).Replace(c.want)
			if err == nil || err.Error() != want {
				t.Fatalf("error %v, want %s", err, want)
			}
			if _, err := os.Stat(out + ".merging"); !os.IsNotExist(err) {
				t.Fatalf("temp file left behind: %v", err)
			}
			if got, err := os.ReadFile(base); err != nil || string(got) != "earlier output" {
				t.Fatalf("earlier output changed: %q %v", got, err)
			}
		})
	}
}

// checkHookOptions rejects option areas that end mid-option; bytes after
// opt_endofopt are not looked at.
func TestCheckHookOptionsFraming(t *testing.T) {
	le := binary.LittleEndian
	id := le.AppendUint64(le.AppendUint16(le.AppendUint16(nil, epbOptPacketID), 8), 5)
	end := []byte{0, 0, 0, 0}
	for _, c := range []struct {
		name  string
		opts  []byte
		hasID bool
		want  string
	}{
		{"short header", append(append([]byte(nil), id...), 0, 0), false, "truncated hook EPB option header"},
		{"end with length", append(append([]byte(nil), id...), 0, 0, 4, 0, 1, 2, 3, 4), false, "opt_endofopt has length 4"},
		{"value past the area", id[:8], false, "hook EPB option 5 overruns the block"},
		{"bytes after end", append(append(append([]byte(nil), id...), end...), 0xff, 0xff, 0xff), true, ""},
	} {
		hasID, err := checkHookOptions(c.opts)
		if c.want != "" {
			if err == nil || err.Error() != c.want || hasID {
				t.Errorf("%s: hasID=%v err=%v, want %q", c.name, hasID, err, c.want)
			}
			continue
		}
		if err != nil || hasID != c.hasID {
			t.Errorf("%s: hasID=%v err=%v", c.name, hasID, err)
		}
	}
}
