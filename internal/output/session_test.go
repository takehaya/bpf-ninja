package output

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"

	"github.com/takehaya/bpf-ninja/internal/capture"
)

func testSession() string {
	return SessionComment("clock=monotonic wall_offset_ns=1700000000123456789", []string{"id=42", "id=43"})
}

func TestSessionCommentFitsOption(t *testing.T) {
	programs := make([]string, 3000)
	for i := range programs {
		programs[i] = fmt.Sprintf("id=%d hook=tc name=name func=func", i)
	}
	got := SessionComment("clock=reader", programs)
	if len(got) > 65535 {
		t.Fatalf("%d bytes do not fit in an option", len(got))
	}
	shown := strings.Count(got, "\nprogram ")
	if want := fmt.Sprintf("\nprograms_omitted=%d", len(programs)-shown); !strings.HasSuffix(got, want) {
		t.Fatalf("ends in %q, want %q", got[len(got)-40:], want)
	}
}

// Every layout writes the comment, with either writer, and both merges keep
// it, whether the capture gives it or, in the merge subcommand, only the
// shards have it.
func TestSessionCommentInEveryLayout(t *testing.T) {
	exit, multi := xdpExitConfig(), xdpExitConfig()
	multi.MultiPoint = true
	for name, cfg := range map[string]Config{"plain": {}, "exit": exit, "multi-point": multi, "hook": {Hooks: []string{"a"}, NoRunIDs: true}} {
		for _, fast := range []string{"0", "1"} {
			t.Run(name+" fast="+fast, func(t *testing.T) {
				t.Setenv("BPF_NINJA_FAST_PCAPNG", fast)
				cfg.SessionComment = testSession()
				base := filepath.Join(t.TempDir(), "out.pcapng")
				w, err := NewWriter(base+".cpu0", cfg)
				if err != nil {
					t.Fatal(err)
				}
				if err := w.Write(capture.Packet{Timestamp: time.Unix(1, 0), Data: []byte{1}, SiteID: 1, Mode: 1}); err != nil {
					t.Fatal(err)
				}
				if err := w.Close(); err != nil {
					t.Fatal(err)
				}
				for merge, cfg := range map[string]Config{"capture": cfg, "subcommand": {IsFexit: cfg.IsFexit}} {
					if err := MergeShardFiles(base, 1, cfg); err != nil {
						t.Fatalf("%s: %v", merge, err)
					}
					for _, path := range []string{base + ".cpu0", base} {
						if got := sectionComment(t, path); got != testSession() {
							t.Errorf("%s: %s has comment %q", merge, filepath.Base(path), got)
						}
					}
				}
			})
		}
	}
}

func sectionComment(t *testing.T, path string) string {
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
	return r.SectionInfo().Comment
}

// A merge takes no comment from a file that another tool wrote.
func TestMergeIgnoresForeignSectionComment(t *testing.T) {
	base := filepath.Join(t.TempDir(), "out.pcapng")
	writeTaggedShard(t, base+".cpu0", Config{SessionComment: "my notes"}, []shardPacket{{1, 'a', 0}})
	if err := MergeShardFiles(base, 1, Config{}); err != nil {
		t.Fatal(err)
	}
	if got := sectionComment(t, base); got != "" {
		t.Fatalf("comment %q", got)
	}
}

// A merge of two runs has no comment, since neither offset is right for all
// packets, and not that of the run which asks for the merge.
func TestMergeOfTwoRunsHasNoComment(t *testing.T) {
	first, second := testSession(), SessionComment("clock=reader", nil)
	for name, cfg := range map[string]Config{
		"plain": {},
		"hook":  {Hooks: []string{"a", "b"}},
	} {
		base := filepath.Join(t.TempDir(), "out.pcapng")
		for cpu, s := range []string{first, second} {
			cfg.SessionComment = s
			writeTaggedShard(t, fmt.Sprintf("%s.cpu%d", base, cpu), cfg, nil)
		}
		if err := MergeShardFiles(base, 2, cfg); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := sectionComment(t, base); got != "" {
			t.Errorf("%s: comment %q", name, got)
		}
	}
}

// The merge of an entry + exit capture keeps the ids that pair its records,
// and the merged file has the interfaces of the shards.
func TestMergeKeepsPacketIDs(t *testing.T) {
	base := filepath.Join(t.TempDir(), "out.pcapng")
	cfg := xdpExitConfig()
	cfg.MultiPoint = true
	for cpu := range uint64(2) {
		w, err := NewWriter(fmt.Sprintf("%s.cpu%d", base, cpu), cfg)
		if err != nil {
			t.Fatal(err)
		}
		at := func(ns uint64) time.Time { return time.Unix(5, int64(10*ns+cpu)) }
		for run := range uint64(2) {
			id := cpu<<48 | (run + 1)
			if err := w.WriteBatch([]capture.Packet{
				{Timestamp: at(2 * run), Data: []byte{1, 2, 3}, Mode: 0, PacketID: id},
				{Timestamp: at(2*run + 1), Data: []byte{1, 2}, Mode: 1, Action: 9, PacketID: id},
			}); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	}
	for name, cfg := range map[string]Config{"capture": cfg, "subcommand": {IsFexit: true}} {
		if err := MergeShardFiles(base, 2, cfg); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(base)
		if err != nil {
			t.Fatal(err)
		}
		const cpu1 = 1 << 48
		want := []uint64{1, cpu1 | 1, 1, cpu1 | 1, 2, cpu1 | 2, 2, cpu1 | 2}
		if got := epbPacketIDs(t, raw); !slices.Equal(got, want) {
			t.Errorf("%s: ids %x, want %x", name, got, want)
		}
		wantNames := []string{"xdp:ABORTED", "xdp:DROP", "xdp:PASS", "xdp:TX", "xdp:REDIRECT", "xdp:entry", "xdp:UNKNOWN(9)"}
		if got := mergedInterfaces(t, base); !slices.Equal(got, wantNames) {
			t.Errorf("%s: interfaces %q, want %q", name, got, wantNames)
		}
	}
}

// The ident is in the comment of every EPB of every layout, after what else
// is there, and the merge keeps it.
func TestIdentComments(t *testing.T) {
	exit, multi := xdpExitConfig(), xdpExitConfig()
	multi.MultiPoint = true
	pkt := capture.Packet{Timestamp: time.Unix(1, 0), Data: []byte{1, 2, 3}, SiteID: 1, Mode: 1, Action: 2, PacketID: 7,
		Ident: [2]uint64{0xffff888101234500, 0xffff88810abcd000}}
	const ident = "skb=0xffff888101234500 head=0xffff88810abcd000"
	for name, c := range map[string]struct {
		cfg    Config
		prefix string
	}{
		"plain":       {Config{}, ""},
		"exit":        {exit, ""},
		"multi-point": {multi, ""},
		"hook":        {Config{Hooks: []string{"a"}, RecordReturn: true}, "return=0x00000002 "},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("BPF_NINJA_FAST_PCAPNG", "0") // gopacket's writer has no options
			cfg := c.cfg
			cfg.IdentNames = []string{"skb", "head"}
			base := filepath.Join(t.TempDir(), "out.pcapng")
			w, err := NewWriter(base+".cpu0", cfg)
			if err != nil {
				t.Fatal(err)
			}
			header := w.LastBatchBytes()
			if err := w.WriteBatch([]capture.Packet{pkt, pkt}); err != nil {
				t.Fatal(err)
			}
			if got, want := w.LastBatchBytes()-header, uint64(2*HookEPBSize(3, true, len(c.prefix+ident))); got != want {
				t.Errorf("accounted %d bytes, want %d", got, want)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			if err := MergeShardFiles(base, 1, cfg); err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{base + ".cpu0", base} {
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				want := []string{c.prefix + ident, c.prefix + ident}
				if got := epbComments(t, raw); !slices.Equal(got, want) {
					t.Errorf("%s: comments %q, want %q", filepath.Base(path), got, want)
				}
			}
			if name == "exit" {
				if got := mergedPackets(t, base); !strings.HasSuffix(got[0], "2:xdp:PASS/1") {
					t.Errorf("packet %q is not on the interface of its verdict", got[0])
				}
			}
		})
	}
}

// epbOptions stays in step with NgReader over blocks without options and
// other blocks; a packet of another link type fails the merge.
func TestEPBOptionsStayInStep(t *testing.T) {
	var b bytes.Buffer
	fw, err := NewFastNgWriter(&b, layers.LinkTypeEthernet, "")
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Unix(1, 0)
	write := func(iface int, data, comment string) {
		t.Helper()
		if err := fw.WriteHookPacket(ts, []byte(data), 0, iface, 0, []byte(comment)); err != nil {
			t.Fatal(err)
		}
	}
	write(0, "a", "first")
	write(0, "b", "")
	b.Write(buildPcapBlock(0x0bad, []byte{1, 2, 3, 4}))
	write(0, "c", "third")
	fw.linkType = uint16(layers.LinkTypeRaw)
	if _, err := fw.AddInterface("other"); err != nil {
		t.Fatal(err)
	}
	write(1, "d", "of the other link type")

	path := filepath.Join(t.TempDir(), "x")
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	var in mergeInputs
	defer func() { _ = in.close() }()
	if err := in.open(path, false); err != nil {
		t.Fatal(err)
	}
	var buf []byte
	for _, want := range [][2]string{{"a", "first"}, {"b", ""}, {"c", "third"}} {
		it, err := nextItem(in.shards[0], 0, &buf)
		if err != nil {
			t.Fatal(err)
		}
		comment := ""
		if len(it.options) > 0 {
			comment = string(it.options[4 : 4+binary.LittleEndian.Uint16(it.options[2:])])
		}
		if string(it.data) != want[0] || comment != want[1] {
			t.Errorf("packet %q with comment %q, want %q", it.data, comment, want)
		}
	}
	if _, err := nextItem(in.shards[0], 0, &buf); !errors.Is(err, pcapgo.ErrNgLinkTypeMismatch) {
		t.Errorf("packet of another link type: %v", err)
	}
}

func writeSections(t *testing.T, links ...layers.LinkType) string {
	t.Helper()
	var b bytes.Buffer
	for i, link := range links {
		fw, err := NewFastNgWriter(&b, link, SessionComment(fmt.Sprintf("clock=monotonic wall_offset_ns=%d", i+1), nil))
		if err != nil {
			t.Fatal(err)
		}
		if err := fw.WriteHookPacket(time.Unix(int64(i), 0), []byte{byte(i)}, 1, 0, 0, []byte{byte('a' + i)}); err != nil {
			t.Fatal(err)
		}
	}
	base := filepath.Join(t.TempDir(), "out")
	if err := os.WriteFile(base+".cpu0", b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return base
}

func TestMergeRejectsMixedSections(t *testing.T) {
	base := writeSections(t, layers.LinkTypeEthernet, layers.LinkTypeRaw, layers.LinkTypeEthernet)
	if err := MergeShardFiles(base, 1, Config{}); !errors.Is(err, pcapgo.ErrNgLinkTypeMismatch) {
		t.Fatalf("mixed sections: %v", err)
	}
}

func TestMergeRejectsEarlyOptionEOF(t *testing.T) {
	var in mergeInputs
	defer func() { _ = in.close() }()
	if err := in.open(writeSections(t, layers.LinkTypeEthernet) + ".cpu0", false); err != nil {
		t.Fatal(err)
	}
	if _, err := in.shards[0].options.next(); err != nil {
		t.Fatal(err)
	}
	if err := newShardMerge(in.shards, nil, false).advance(0); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("missing packet options: %v", err)
	}
}

func TestMergeMultipleSections(t *testing.T) {
	base := writeSections(t, layers.LinkTypeEthernet, layers.LinkTypeEthernet)
	if err := MergeShardFiles(base, 1, Config{}); err != nil {
		t.Fatal(err)
	}
	if got := sectionComment(t, base); got != "" {
		t.Errorf("merged section claims %q", got)
	}
	raw, err := os.ReadFile(base)
	if err != nil {
		t.Fatal(err)
	}
	if got := epbComments(t, raw); !slices.Equal(got, []string{"a", "b"}) {
		t.Errorf("packet comments %q", got)
	}
}

func TestMergeRejectsMixedShards(t *testing.T) {
	base := filepath.Join(t.TempDir(), "out")
	writeTaggedShard(t, base+".cpu0", Config{}, nil)
	writeTaggedShard(t, base+".cpu1", Config{LinkType: layers.LinkTypeRaw}, nil)
	if err := MergeShardFiles(base, 2, Config{}); !errors.Is(err, pcapgo.ErrNgLinkTypeMismatch) {
		t.Fatalf("mixed shards: %v", err)
	}
}
