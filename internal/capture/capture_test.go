package capture

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestParsePacket(t *testing.T) {
	// metadata (32B): kernel_ts=12345, action=2 (PASS), mode=1 (exit), pad=0, caplen=4, tag=7, packet id, orig_len
	pktData := []byte{0xde, 0xad, 0xbe, 0xef}

	raw := make([]byte, MetadataSize+len(pktData))
	binary.NativeEndian.PutUint64(raw[0:8], 12345)                  // kernel_ts_ns
	binary.NativeEndian.PutUint32(raw[8:12], 2)                     // action = XDP_PASS
	raw[12] = 1                                                     // mode = exit
	raw[13] = 0                                                     // pad
	binary.NativeEndian.PutUint16(raw[14:16], uint16(len(pktData))) // caplen
	binary.NativeEndian.PutUint32(raw[16:20], 7)                    // tag
	binary.NativeEndian.PutUint64(raw[20:28], 3<<48|42)             // packet id (cpu 3, seq 42)
	binary.NativeEndian.PutUint32(raw[28:32], 1500)                 // orig_len
	copy(raw[MetadataSize:], pktData)

	pkt, err := ParseRawSample(raw)
	if err != nil {
		t.Fatalf("ParseRawSample failed: %v", err)
	}

	if pkt.Action != 2 {
		t.Errorf("Action = %d, want 2", pkt.Action)
	}
	if pkt.Mode != 1 {
		t.Errorf("Mode = %d, want 1", pkt.Mode)
	}
	if pkt.Tag != 7 {
		t.Errorf("Tag = %d, want 7", pkt.Tag)
	}
	if pkt.CapLen != uint16(len(pktData)) {
		t.Errorf("CapLen = %d, want %d", pkt.CapLen, len(pktData))
	}
	if pkt.OrigLen != 1500 {
		t.Errorf("OrigLen = %d, want 1500", pkt.OrigLen)
	}
	if pkt.PacketID != 3<<48|42 {
		t.Errorf("PacketID = %#x, want %#x", pkt.PacketID, uint64(3<<48|42))
	}
	if len(pkt.Data) != len(pktData) {
		t.Errorf("Data length = %d, want %d", len(pkt.Data), len(pktData))
	}
	if pkt.Data[0] != 0xde || pkt.Data[3] != 0xef {
		t.Errorf("Data = %x, want deadbeef", pkt.Data)
	}
}

// TestParsePacketCaplenTrim verifies caplen-based trimming when the
// raw record carries trailing slack (the bpf_ringbuf_reserve+submit
// path always submits a full reservation, so caplen < len(raw)-16).
func TestParsePacketCaplenTrim(t *testing.T) {
	pktData := []byte{0xde, 0xad, 0xbe, 0xef}
	const slack = 16
	raw := make([]byte, MetadataSize+len(pktData)+slack)
	binary.NativeEndian.PutUint64(raw[0:8], 0)
	binary.NativeEndian.PutUint32(raw[8:12], 0)
	raw[12] = 0
	binary.NativeEndian.PutUint16(raw[14:16], uint16(len(pktData)))
	copy(raw[MetadataSize:], pktData)
	// raw[MetadataSize+len(pktData):] is trailing slack — should be ignored.

	pkt, err := ParseRawSample(raw)
	if err != nil {
		t.Fatalf("ParseRawSample failed: %v", err)
	}
	if len(pkt.Data) != len(pktData) {
		t.Errorf("Data length = %d, want %d (slack should be trimmed)", len(pkt.Data), len(pktData))
	}
}

func TestParsePacketTooShort(t *testing.T) {
	raw := make([]byte, 3) // less than MetadataSize (20)
	_, err := ParseRawSample(raw)
	if err == nil {
		t.Fatal("expected error for short sample, got nil")
	}
}

func TestParsePacketMetadataOnly(t *testing.T) {
	// metadata only, no packet data (edge case)
	raw := make([]byte, MetadataSize)
	binary.NativeEndian.PutUint64(raw[0:8], 0)  // kernel_ts = 0
	binary.NativeEndian.PutUint32(raw[8:12], 0) // action = 0
	raw[12] = 0                                 // mode = entry

	pkt, err := ParseRawSample(raw)
	if err != nil {
		t.Fatalf("ParseRawSample failed: %v", err)
	}
	if len(pkt.Data) != 0 {
		t.Errorf("Data length = %d, want 0", len(pkt.Data))
	}
}

// makeRecord builds a ringbuf record with the given caplen payload
// filled with byte value fill, mirroring the BPF reserve+submit format.
func makeRecord(buf []byte, fill byte, caplen int) []byte {
	raw := buf[:MetadataSize+caplen]
	binary.NativeEndian.PutUint16(raw[OffsetCapLen:OffsetCapLen+2], uint16(caplen))
	for i := range caplen {
		raw[MetadataSize+i] = fill
	}
	return raw
}

// TestBatchBuilderOwnsPayload is the regression test for the slice-
// aliasing bug: ParseRawSample returns a Packet whose Data aliases the
// source record buffer, which the reader reuses across reads. Before the
// fix, a batch flushed to sink handed every Packet the LAST record's
// bytes. batchBuilder must copy each payload so the flushed batch
// preserves per-packet content even when the source buffer is mutated
// after add().
func TestBatchBuilderOwnsPayload(t *testing.T) {
	var got [][]byte
	sink := func(_ int, pkts []Packet) error {
		for _, p := range pkts {
			cp := make([]byte, len(p.Data))
			copy(cp, p.Data)
			got = append(got, cp)
		}
		return nil
	}

	bb := newBatchBuilder(0, sink)

	// One reused source buffer, exactly as the reader reuses
	// ringbuf.Record.RawSample / the mmap ring across reads.
	src := make([]byte, MetadataSize+64)
	fills := []byte{0xAA, 0xBB, 0xCC}
	for _, f := range fills {
		raw := makeRecord(src, f, 8)
		pkt, err := ParseRawSample(raw)
		if err != nil {
			t.Fatalf("ParseRawSample: %v", err)
		}
		bb.add(pkt)
		// Scribble over the shared buffer to simulate the next read
		// overwriting the previous record in place.
		for i := range src {
			src[i] = 0
		}
	}
	if err := bb.flush(); err != nil {
		t.Fatal(err)
	}

	if len(got) != len(fills) {
		t.Fatalf("got %d packets, want %d", len(got), len(fills))
	}
	for i, f := range fills {
		for j, b := range got[i] {
			if b != f {
				t.Fatalf("packet %d byte %d = %#x, want %#x (aliasing regression)", i, j, b, f)
			}
		}
	}
}

// TestBatchBuilderArenaOverflow feeds more total payload than the
// arena's initial capacity to verify two properties of the overflow
// handling: add never calls sink (critical for the fast reader, where
// add runs inside ReadBatch's callback before consPos is committed), and
// the arena grows via append without corrupting payloads already queued
// — their bytes must survive the reallocation intact.
func TestBatchBuilderArenaOverflow(t *testing.T) {
	var got [][]byte
	sinkCalls := 0
	sink := func(_ int, pkts []Packet) error {
		sinkCalls++
		for _, p := range pkts {
			cp := make([]byte, len(p.Data))
			copy(cp, p.Data)
			got = append(got, cp)
		}
		return nil
	}

	bb := newBatchBuilder(0, sink)
	// Shrink the arena so the packets below overflow it well before the
	// explicit flush, forcing append to reallocate mid-batch.
	bb.arena = make([]byte, 0, 32)

	caplens := []int{16, 16, 16, 16, 48}
	src := make([]byte, MetadataSize+64)
	for i, caplen := range caplens {
		raw := makeRecord(src, byte(i+1), caplen)
		pkt, err := ParseRawSample(raw)
		if err != nil {
			t.Fatalf("ParseRawSample: %v", err)
		}
		bb.add(pkt)
		// Overwrite the shared source to prove the payload was copied.
		for k := range src {
			src[k] = 0
		}
	}

	// add() must not have flushed despite overflowing the arena.
	if sinkCalls != 0 {
		t.Fatalf("sink called %d times during add (want 0; add must not flush)", sinkCalls)
	}
	// The total payload exceeded the initial 32 B, so the arena must
	// have grown.
	if cap(bb.arena) <= 32 {
		t.Fatalf("arena cap = %d, want > 32 (append should have grown it)", cap(bb.arena))
	}

	if err := bb.flush(); err != nil {
		t.Fatal(err)
	}

	if sinkCalls != 1 {
		t.Fatalf("sink called %d times, want 1 (single explicit flush)", sinkCalls)
	}
	if len(got) != len(caplens) {
		t.Fatalf("got %d packets, want %d", len(got), len(caplens))
	}
	for i, caplen := range caplens {
		if len(got[i]) != caplen {
			t.Fatalf("packet %d len = %d, want %d", i, len(got[i]), caplen)
		}
		for j, b := range got[i] {
			if b != byte(i+1) {
				t.Fatalf("packet %d byte %d = %#x, want %#x (survived realloc)", i, j, b, byte(i+1))
			}
		}
	}
}

func TestParsePacketRejectsMalformedMetadata(t *testing.T) {
	raw := make([]byte, MetadataSize)
	binary.NativeEndian.PutUint16(raw[OffsetCapLen:], 1)
	if _, err := ParseRawSample(raw); err == nil {
		t.Fatal("oversized caplen accepted")
	}
	binary.NativeEndian.PutUint16(raw[OffsetCapLen:], 0)
	raw[OffsetMode] = 3
	if _, err := ParseRawSample(raw); err == nil {
		t.Fatal("unknown mode accepted")
	}
}

func TestParseHookSite(t *testing.T) {
	raw := make([]byte, MetadataSize+1)
	raw[OffsetSiteID] = 255
	binary.NativeEndian.PutUint16(raw[OffsetCapLen:], 1)
	binary.NativeEndian.PutUint64(raw[OffsetPacketID:], 7)
	raw[MetadataSize] = 42
	p, err := ParseRawSample(raw)
	if err != nil || p.SiteID != 255 || p.PacketID != 7 || len(p.Data) != 1 || p.Data[0] != 42 {
		t.Fatalf("packet=%+v err=%v", p, err)
	}
}

func TestParseRecordBlock(t *testing.T) {
	raw := make([]byte, MetadataSize+16+2+5)
	raw[OffsetMode] = 1 | ModeRecordFlag
	raw[OffsetSiteID] = 2
	binary.NativeEndian.PutUint16(raw[OffsetCapLen:], 2)
	binary.NativeEndian.PutUint16(raw[MetadataSize:], 16)
	raw[MetadataSize+2] = 0xee
	raw[MetadataSize+16], raw[MetadataSize+17] = 0xaa, 0xbb
	p, err := ParseRawSample(raw)
	if err != nil {
		t.Fatal(err)
	}
	if p.Mode != 1 || p.SiteID != 2 || len(p.Record) != 16 || p.Record[2] != 0xee || len(p.Data) != 2 || p.Data[0] != 0xaa || p.Data[1] != 0xbb {
		t.Fatalf("packet=%+v", p)
	}
	legacy := make([]byte, MetadataSize+1)
	binary.NativeEndian.PutUint16(legacy[OffsetCapLen:], 1)
	if p, err := ParseRawSample(legacy); err != nil || p.Record != nil {
		t.Fatalf("legacy record=%v err=%v", p.Record, err)
	}
	for name, n := range map[string]uint16{"short": 4, "overrun": 40} {
		bad := append([]byte(nil), raw...)
		binary.NativeEndian.PutUint16(bad[MetadataSize:], n)
		if _, err := ParseRawSample(bad); err == nil {
			t.Fatalf("%s block accepted", name)
		}
	}
	tooLong := append([]byte(nil), raw...)
	binary.NativeEndian.PutUint16(tooLong[OffsetCapLen:], 8)
	if _, err := ParseRawSample(tooLong); err == nil {
		t.Fatal("caplen past the block accepted")
	}
	noBlock := make([]byte, MetadataSize+4)
	noBlock[OffsetMode] = ModeRecordFlag
	if _, err := ParseRawSample(noBlock); err == nil {
		t.Fatal("missing block accepted")
	}
	badMode := append([]byte(nil), raw...)
	badMode[OffsetMode] = 3 | ModeRecordFlag
	if _, err := ParseRawSample(badMode); err == nil {
		t.Fatal("mode 3 accepted")
	}
}

func TestParseIdentBlock(t *testing.T) {
	raw := make([]byte, MetadataSize+IdentSize+16+2)
	raw[OffsetMode] = 1 | ModeIdentFlag
	binary.NativeEndian.PutUint16(raw[OffsetCapLen:], 2)
	binary.NativeEndian.PutUint64(raw[MetadataSize:], 0xffff888001020300)
	binary.NativeEndian.PutUint64(raw[MetadataSize+8:], 0xffff888004050600)
	want := [2]uint64{0xffff888001020300, 0xffff888004050600}

	alone := bytes.Clone(raw)
	alone[MetadataSize+IdentSize] = 0xaa
	if p, err := ParseRawSample(alone); err != nil || p.Mode != 1 || p.Ident != want || p.Record != nil || len(p.Data) != 2 || p.Data[0] != 0xaa {
		t.Fatalf("ident alone: packet=%+v err=%v", p, err)
	}

	both := bytes.Clone(raw)
	both[OffsetMode] |= ModeRecordFlag
	binary.NativeEndian.PutUint16(both[MetadataSize+IdentSize:], 16)
	both[MetadataSize+IdentSize+16] = 0xbb
	if p, err := ParseRawSample(both); err != nil || p.Mode != 1 || p.Ident != want || len(p.Record) != 16 || len(p.Data) != 2 || p.Data[0] != 0xbb {
		t.Fatalf("ident and record: packet=%+v err=%v", p, err)
	}

	for _, n := range []int{MetadataSize, MetadataSize + IdentSize - 1, MetadataSize + IdentSize + 1} {
		if _, err := ParseRawSample(alone[:n]); err == nil {
			t.Errorf("sample cut to %d bytes accepted", n)
		}
	}
	if _, err := ParseRawSample(both[:MetadataSize+IdentSize+4]); err == nil {
		t.Error("record block cut after the ident accepted")
	}
}

func TestBatchBuilderCopiesRecord(t *testing.T) {
	var got []Packet
	b := newBatchBuilder(0, func(_ int, pkts []Packet) error {
		got = append(got, pkts...)
		return nil
	})
	src := []byte{1, 2, 3, 4}
	b.add(Packet{Data: src[:1], Record: src[1:]})
	src[1], src[2] = 9, 9
	if len(got) != 0 || !bytes.Equal(b.buf[0].Record, []byte{2, 3, 4}) {
		t.Fatalf("record aliases the source: %v", b.buf[0].Record)
	}
}
