package output

import (
	"bytes"
	"testing"
	"time"

	"github.com/google/gopacket/pcapgo"

	"github.com/takehaya/bpf-ninja/internal/capture"
)

// dummy Ethernet frame (14-byte header + 4 bytes payload)
var testPktData = []byte{
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // dst
	0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // src
	0x08, 0x00, // ethertype IPv4
	0xde, 0xad, 0xbe, 0xef, // payload
}

func newTestWriter(buf *bytes.Buffer, cfg Config) *Writer {
	w := &Writer{cfg: cfg}
	var err error
	if cfg.IsFexit {
		err = w.initExitMode(buf)
	} else {
		w.pcapWriter, err = pcapgo.NewNgWriter(buf, cfg.linkTypeOrDefault())
	}
	if err != nil {
		panic(err)
	}
	return w
}

func TestExitModeInterfaces(t *testing.T) {
	var buf bytes.Buffer
	w := newTestWriter(&buf, xdpExitConfig())

	// Write one packet per action (0-4)
	for action := uint32(0); action <= 4; action++ {
		pkt := capture.Packet{
			Timestamp: time.Unix(1000000, 0),
			Data:      testPktData,
			Action:    action,
			Mode:      1,
		}
		if err := w.Write(pkt); err != nil {
			t.Fatalf("Write action=%d: %v", action, err)
		}
	}

	// Flush before reading: Write() no longer flushes per-packet.
	if err := w.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	// Read back
	r, err := pcapgo.NewNgReader(&buf, pcapgo.DefaultNgReaderOptions)
	if err != nil {
		t.Fatalf("NewNgReader: %v", err)
	}

	// Read all packets first (reader parses IDBs lazily)
	for action := uint32(0); action <= 4; action++ {
		_, ci, err := r.ReadPacketData()
		if err != nil {
			t.Fatalf("ReadPacketData action=%d: %v", action, err)
		}
		if ci.InterfaceIndex != int(action) {
			t.Errorf("action=%d: InterfaceIndex = %d, want %d", action, ci.InterfaceIndex, action)
		}
	}

	// Now verify interface names
	expectedNames := []string{"xdp:ABORTED", "xdp:DROP", "xdp:PASS", "xdp:TX", "xdp:REDIRECT"}
	if r.NInterfaces() != len(expectedNames) {
		t.Fatalf("NInterfaces = %d, want %d", r.NInterfaces(), len(expectedNames))
	}
	for i, name := range expectedNames {
		iface, err := r.Interface(i)
		if err != nil {
			t.Fatalf("Interface(%d): %v", i, err)
		}
		if iface.Name != name {
			t.Errorf("Interface(%d).Name = %q, want %q", i, iface.Name, name)
		}
	}
}

func TestExitModeUnknownAction(t *testing.T) {
	var buf bytes.Buffer
	w := newTestWriter(&buf, xdpExitConfig())

	pkt := capture.Packet{
		Timestamp: time.Unix(1000000, 0),
		Data:      testPktData,
		Action:    99, // unknown
		Mode:      1,
	}
	if err := w.Write(pkt); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := w.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	r, err := pcapgo.NewNgReader(&buf, pcapgo.DefaultNgReaderOptions)
	if err != nil {
		t.Fatalf("NewNgReader: %v", err)
	}

	// An out-of-table verdict gets its own lazily-added interface rather
	// than being silently attributed to interface 0.
	_, ci, err := r.ReadPacketData()
	if err != nil {
		t.Fatalf("ReadPacketData: %v", err)
	}
	if ci.InterfaceIndex != 5 {
		t.Errorf("InterfaceIndex = %d, want 5 (lazy unknown-verdict interface)", ci.InterfaceIndex)
	}
	iface, err := r.Interface(5)
	if err != nil {
		t.Fatalf("Interface(5): %v", err)
	}
	if iface.Name != "xdp:UNKNOWN(99)" {
		t.Errorf("Interface(5).Name = %q, want %q", iface.Name, "xdp:UNKNOWN(99)")
	}
}

// tcExitConfig mirrors the tc hook's exit layout, including the signed
// TC_ACT_UNSPEC verdict stored as its uint32 bit pattern.
func tcExitConfig() Config {
	return Config{
		IsFexit:  true,
		HookName: "tc",
		Actions: []ActionName{
			{Value: uint32(0xffffffff), Name: "tc:TC_ACT_UNSPEC"},
			{Value: 0, Name: "tc:TC_ACT_OK"},
			{Value: 1, Name: "tc:TC_ACT_RECLASSIFY"},
			{Value: 2, Name: "tc:TC_ACT_SHOT"},
		},
	}
}

// TestExitModeTCInterfaces pins the fix for the old behavior where
// tc-exit reused the hardcoded xdp interface table: TC_ACT_UNSPEC (-1)
// must land on its own named interface, and TC_ACT_OK must not be
// labeled as an XDP action.
func TestExitModeTCInterfaces(t *testing.T) {
	var buf bytes.Buffer
	w := newTestWriter(&buf, tcExitConfig())

	for _, action := range []uint32{0xffffffff /* -1 */, 0, 2} {
		pkt := capture.Packet{
			Timestamp: time.Unix(1000000, 0),
			Data:      testPktData,
			Action:    action,
			Mode:      1,
		}
		if err := w.Write(pkt); err != nil {
			t.Fatalf("Write action=%d: %v", int32(action), err)
		}
	}
	if err := w.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	r, err := pcapgo.NewNgReader(&buf, pcapgo.DefaultNgReaderOptions)
	if err != nil {
		t.Fatalf("NewNgReader: %v", err)
	}
	wantIfaces := []int{0 /* UNSPEC */, 1 /* OK */, 3 /* SHOT */}
	for i, want := range wantIfaces {
		_, ci, err := r.ReadPacketData()
		if err != nil {
			t.Fatalf("ReadPacketData %d: %v", i, err)
		}
		if ci.InterfaceIndex != want {
			t.Errorf("packet %d: InterfaceIndex = %d, want %d", i, ci.InterfaceIndex, want)
		}
	}
	wantNames := []string{"tc:TC_ACT_UNSPEC", "tc:TC_ACT_OK", "tc:TC_ACT_RECLASSIFY", "tc:TC_ACT_SHOT"}
	if r.NInterfaces() != len(wantNames) {
		t.Fatalf("NInterfaces = %d, want %d", r.NInterfaces(), len(wantNames))
	}
	for i, name := range wantNames {
		iface, err := r.Interface(i)
		if err != nil {
			t.Fatalf("Interface(%d): %v", i, err)
		}
		if iface.Name != name {
			t.Errorf("Interface(%d).Name = %q, want %q", i, iface.Name, name)
		}
	}
}

func TestEntryModeUnchanged(t *testing.T) {
	var buf bytes.Buffer
	w := newTestWriter(&buf, Config{})

	if w.actionToID != nil {
		t.Fatal("actionToID should be nil in entry mode")
	}

	pkt := capture.Packet{
		Timestamp: time.Unix(1000000, 0),
		Data:      testPktData,
		Action:    0,
		Mode:      0,
	}
	if err := w.Write(pkt); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := w.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	r, err := pcapgo.NewNgReader(&buf, pcapgo.DefaultNgReaderOptions)
	if err != nil {
		t.Fatalf("NewNgReader: %v", err)
	}

	if r.NInterfaces() != 1 {
		t.Fatalf("NInterfaces = %d, want 1", r.NInterfaces())
	}

	_, ci, err := r.ReadPacketData()
	if err != nil {
		t.Fatalf("ReadPacketData: %v", err)
	}
	if ci.InterfaceIndex != 0 {
		t.Errorf("InterfaceIndex = %d, want 0", ci.InterfaceIndex)
	}
}

func TestCollapseNonZeroAction(t *testing.T) {
	actions := []ActionName{
		{Value: 0, Name: "socket-filter:SKF_DROP"},
		{Value: 1, Name: "socket-filter:SKF_PASS"},
	}

	t.Run("collapsed", func(t *testing.T) {
		var buf bytes.Buffer
		w := newTestWriter(&buf, Config{
			IsFexit:               true,
			CollapseNonZeroAction: true,
			HookName:              "socket-filter",
			Actions:               actions,
		})
		for _, act := range []uint32{0, 60, 128, 1500} {
			if err := w.Write(capture.Packet{
				Timestamp: time.Unix(1000000, 0),
				Data:      testPktData,
				Action:    act,
				Mode:      1,
			}); err != nil {
				t.Fatalf("Write action=%d: %v", act, err)
			}
		}
		if err := w.Flush(); err != nil {
			t.Fatalf("Flush: %v", err)
		}
		r, err := pcapgo.NewNgReader(&buf, pcapgo.DefaultNgReaderOptions)
		if err != nil {
			t.Fatalf("NewNgReader: %v", err)
		}
		wantIfaces := []int{0, 1, 1, 1}
		for i, want := range wantIfaces {
			_, ci, err := r.ReadPacketData()
			if err != nil {
				t.Fatalf("ReadPacketData[%d]: %v", i, err)
			}
			if ci.InterfaceIndex != want {
				t.Errorf("pkt %d: InterfaceIndex = %d, want %d", i, ci.InterfaceIndex, want)
			}
		}
		if r.NInterfaces() != 2 {
			t.Fatalf("NInterfaces = %d, want 2", r.NInterfaces())
		}
	})

	t.Run("raw_return_uncollapsed", func(t *testing.T) {
		var buf bytes.Buffer
		w := newTestWriter(&buf, Config{
			IsFexit:               true,
			CollapseNonZeroAction: true,
			RawReturn:             true,
			HookName:              "socket-filter",
			Actions:               []ActionName{{Value: 0, Name: "return:0x00000000"}},
		})
		for _, act := range []uint32{0, 60, 128, 1500} {
			if err := w.Write(capture.Packet{
				Timestamp: time.Unix(1000000, 0),
				Data:      testPktData,
				Action:    act,
				Mode:      1,
			}); err != nil {
				t.Fatalf("Write action=%d: %v", act, err)
			}
		}
		if err := w.Flush(); err != nil {
			t.Fatalf("Flush: %v", err)
		}
		r, err := pcapgo.NewNgReader(&buf, pcapgo.DefaultNgReaderOptions)
		if err != nil {
			t.Fatalf("NewNgReader: %v", err)
		}
		for i := range 4 {
			_, ci, err := r.ReadPacketData()
			if err != nil {
				t.Fatalf("ReadPacketData[%d]: %v", i, err)
			}
			if ci.InterfaceIndex != i {
				t.Errorf("pkt %d: InterfaceIndex = %d, want %d", i, ci.InterfaceIndex, i)
			}
		}
		if r.NInterfaces() != 4 {
			t.Fatalf("NInterfaces = %d, want 4", r.NInterfaces())
		}
	})
}
