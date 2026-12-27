package output

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"

	"github.com/takehaya/bpf-ninja/internal/capture"
	"github.com/takehaya/bpf-ninja/internal/hook"
)

func TestRawHookLinkType(t *testing.T) {
	for _, kind := range []hook.Kind{hook.KindCgroupSKB, hook.KindNetfilter} {
		for _, fast := range []string{"0", "1"} {
			t.Run(string(kind)+"/fast="+fast, func(t *testing.T) {
				t.Setenv("BPF_NINJA_FAST_PCAPNG", fast)
				h, ok := hook.ByName(kind)
				if !ok {
					t.Fatalf("no hook %s", kind)
				}
				path := filepath.Join(t.TempDir(), "raw.pcapng")
				w, err := NewWriter(path, Config{LinkType: h.LinkType})
				if err != nil {
					t.Fatal(err)
				}
				if err := w.Close(); err != nil {
					t.Fatal(err)
				}
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				r, err := pcapgo.NewNgReader(bytes.NewReader(data), pcapgo.DefaultNgReaderOptions)
				if err != nil {
					t.Fatal(err)
				}
				if got := r.LinkType(); got != 101 {
					t.Errorf("pcap-ng link type = %d, want LINKTYPE_RAW (101)", got)
				}
			})
		}
	}
}

// writePacketsToFile writes pkts through a fresh Writer at path. fast selects
// the FastNgWriter (BPF_NINJA_FAST_PCAPNG=1, the default) vs the gopacket
// NgWriter (BPF_NINJA_FAST_PCAPNG=0); both are set explicitly so the test
// does not depend on the ambient default.
func writePacketsToFile(t *testing.T, path string, pkts []capture.Packet, fast bool) {
	t.Helper()
	if fast {
		t.Setenv("BPF_NINJA_FAST_PCAPNG", "1")
	} else {
		t.Setenv("BPF_NINJA_FAST_PCAPNG", "0")
	}
	w, err := NewWriter(path, Config{})
	if err != nil {
		t.Fatalf("NewWriter(fast=%v): %v", fast, err)
	}
	if err := w.WriteBatch(pkts); err != nil {
		t.Fatalf("WriteBatch(fast=%v): %v", fast, err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close(fast=%v): %v", fast, err)
	}
}

func testPackets() []capture.Packet {
	// A mix of lengths and sub-microsecond timestamps so any timestamp
	// truncation or length-padding difference between the two writers shows up.
	base := time.Unix(1700000000, 123456789)
	mk := func(i, n int) capture.Packet {
		data := make([]byte, n)
		for j := range data {
			data[j] = byte((i*7 + j) & 0xff)
		}
		return capture.Packet{Timestamp: base.Add(time.Duration(i) * 137 * time.Nanosecond), Data: data, CapLen: uint16(n)}
	}
	pkts := []capture.Packet{mk(0, 64), mk(1, 65), mk(2, 128), mk(3, 1), mk(4, 1500), mk(5, 60)}
	pkts[2].OrigLen = 1500 // cut by the snaplen
	pkts[5].OrigLen = 10   // below the captured length: written as 60
	return pkts
}

// readbackPackets reads every packet from a pcap-ng file. Only a clean EOF
// ends the read — any other error is a decode failure and fails the test,
// so a corrupt file cannot pass as a short-but-equal packet list.
func readbackPackets(t *testing.T, path string) []capture.Packet {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	r, err := pcapgo.NewNgReader(f, pcapgo.DefaultNgReaderOptions)
	if err != nil {
		t.Fatalf("NewNgReader(%s): %v", path, err)
	}
	var out []capture.Packet
	for {
		data, ci, err := r.ReadPacketData()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatalf("ReadPacketData(%s) after %d packets: %v", path, len(out), err)
		}
		cp := make([]byte, len(data))
		copy(cp, data)
		out = append(out, capture.Packet{Timestamp: ci.Timestamp, Data: cp, OrigLen: uint32(ci.Length)})
	}
}

// TestFastNgWriterEquivalent is the equivalence gate for defaulting the
// FastNgWriter: its file must read back to exactly the packets gopacket's
// NgWriter produces (same count, timestamps, and bytes). The two are not
// byte-identical on disk — gopacket emits optional SHB/IDB description
// strings this writer omits — so equivalence is checked at the packet level,
// which is what any consumer sees.
func TestFastNgWriterEquivalent(t *testing.T) {
	pkts := testPackets()
	dir := t.TempDir()
	fastPath := filepath.Join(dir, "fast.pcapng")
	stdPath := filepath.Join(dir, "std.pcapng")

	writePacketsToFile(t, fastPath, pkts, true)
	writePacketsToFile(t, stdPath, pkts, false)

	fast := readbackPackets(t, fastPath)
	std := readbackPackets(t, stdPath)
	if len(fast) != len(std) || len(fast) != len(pkts) {
		t.Fatalf("packet count mismatch: fast=%d std=%d want=%d", len(fast), len(std), len(pkts))
	}
	for i := range fast {
		if !fast[i].Timestamp.Equal(std[i].Timestamp) {
			t.Fatalf("packet %d: ts fast=%v std=%v", i, fast[i].Timestamp, std[i].Timestamp)
		}
		if !bytes.Equal(fast[i].Data, std[i].Data) {
			t.Fatalf("packet %d: data mismatch (fast %d vs std %d bytes)", i, len(fast[i].Data), len(std[i].Data))
		}
		if want := max(pkts[i].OrigLen, uint32(len(pkts[i].Data))); fast[i].OrigLen != want || std[i].OrigLen != want {
			t.Fatalf("packet %d: original length fast=%d std=%d, want %d", i, fast[i].OrigLen, std[i].OrigLen, want)
		}
	}
}

// TestEPBOriginalLength writes a 128-byte cut of a 1500-byte packet with
// each EPB writer and reads the EPB back: captured length 128, original
// length 1500. An original length below the captured length (or 0, a
// record without the field) is written as the captured length.
func TestEPBOriginalLength(t *testing.T) {
	data := make([]byte, 128)
	writers := map[string]func(*FastNgWriter, uint32) error{
		"plain": func(fw *FastNgWriter, n uint32) error { return fw.WritePacket(time.Unix(1, 0), data, n) },
		"id":    func(fw *FastNgWriter, n uint32) error { return fw.WritePacketID(time.Unix(1, 0), data, n, 0, 7) },
		"hook": func(fw *FastNgWriter, n uint32) error {
			return fw.WriteHookPacket(time.Unix(1, 0), data, n, 0, 7, []byte("filter[a]=1"))
		},
	}
	for name, write := range writers {
		for orig, want := range map[uint32]int{1500: 1500, 129: 129, 128: 128, 127: 128, 0: 128, 64: 128, 1 << 20: 1 << 20} {
			var buf bytes.Buffer
			fw, err := NewFastNgWriter(&buf, layers.LinkTypeEthernet, "")
			if err != nil {
				t.Fatal(err)
			}
			if err := write(fw, orig); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			r, err := pcapgo.NewNgReader(&buf, pcapgo.DefaultNgReaderOptions)
			if err != nil {
				t.Fatal(err)
			}
			_, ci, err := r.ReadPacketData()
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if ci.CaptureLength != len(data) || ci.Length != want {
				t.Errorf("%s orig=%d: captured %d original %d, want %d and %d", name, orig, ci.CaptureLength, ci.Length, len(data), want)
			}
		}
	}
}

// TestEPBSizeMatchesWritePacket pins EPBSize (the --max-bytes* accounting
// unit) to the actual byte delta WritePacket produces, across every
// padding remainder.
func TestEPBSizeMatchesWritePacket(t *testing.T) {
	var buf bytes.Buffer
	fw, err := NewFastNgWriter(&buf, layers.LinkTypeEthernet, "")
	if err != nil {
		t.Fatalf("NewFastNgWriter: %v", err)
	}
	ts := time.Unix(1700000000, 123456789)
	for caplen := 0; caplen <= 7; caplen++ {
		before := buf.Len()
		if err := fw.WritePacket(ts, make([]byte, caplen), 0); err != nil {
			t.Fatalf("WritePacket(caplen=%d): %v", caplen, err)
		}
		if got, want := buf.Len()-before, EPBSize(caplen); got != want {
			t.Fatalf("caplen %d: wrote %d bytes, EPBSize says %d", caplen, got, want)
		}
	}
}

// TestFastNgWriterReadback confirms the fast-path file is a valid pcap-ng that
// reads back to the same packets (data + timestamp), independent of the
// byte-identity check above.
func TestFastNgWriterReadback(t *testing.T) {
	pkts := testPackets()
	path := filepath.Join(t.TempDir(), "fast.pcapng")
	writePacketsToFile(t, path, pkts, true)

	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	r, err := pcapgo.NewNgReader(f, pcapgo.DefaultNgReaderOptions)
	if err != nil {
		t.Fatalf("NewNgReader: %v", err)
	}
	for i, want := range pkts {
		data, ci, err := r.ReadPacketData()
		if err != nil {
			t.Fatalf("packet %d: read: %v", i, err)
		}
		if !bytes.Equal(data, want.Data) {
			t.Fatalf("packet %d: data mismatch (%d vs %d bytes)", i, len(data), len(want.Data))
		}
		if !ci.Timestamp.Equal(want.Timestamp) {
			t.Fatalf("packet %d: ts mismatch: got %v want %v", i, ci.Timestamp, want.Timestamp)
		}
	}
	if _, _, err := r.ReadPacketData(); err == nil {
		t.Fatalf("expected EOF after %d packets", len(pkts))
	}
}
