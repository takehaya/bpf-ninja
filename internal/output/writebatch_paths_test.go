package output

import (
	"bufio"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket/pcapgo"
	"github.com/takehaya/bpf-ninja/internal/capture"
)

var errSinkGone = errors.New("sink gone")

// armedSink takes every write until it is armed, then fails them all.
type armedSink struct {
	armed bool
	n     int
}

func (s *armedSink) Write(p []byte) (int, error) {
	if s.armed {
		return 0, errSinkGone
	}
	s.n += len(p)
	return len(p), nil
}

func sized(n int, p capture.Packet) capture.Packet {
	p.Timestamp, p.Data = time.Unix(1, 0), make([]byte, n)
	return p
}

// An empty batch is a no-op whatever the writer's state: no error from a
// closed writer, and the last batch's size stays.
func TestWriteBatchEmpty(t *testing.T) {
	w, err := NewWriter(filepath.Join(t.TempDir(), "out.pcapng"), Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Write(sized(5, capture.Packet{})); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteBatch(nil); err != nil || w.LastBatchBytes() != 40 {
		t.Fatalf("empty batch after close: %v, last %d", err, w.LastBatchBytes())
	}
	if err := w.WriteBatch([]capture.Packet{{}}); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("batch after close: %v", err)
	}
}

// LastBatchBytes is what each layout put on disk for the batch. A batch the
// fast writer fails keeps the size of the batch before it; the gopacket
// writer counts the packets it wrote before the failure. A record the writer
// refuses flushes what precedes it, and a failing flush joins its error.
func TestWriteBatchLastBytes(t *testing.T) {
	exit := xdpExitConfig()
	multi := xdpExitConfig()
	multi.IsFexit, multi.MultiPoint = false, true
	for _, c := range []struct {
		name  string
		cfg   Config
		std   bool
		batch []capture.Packet
		want  uint64
		// bad fails as the second packet of a batch.
		bad       capture.Packet
		wantErr   string
		wantAfter uint64
	}{
		{"fast", Config{}, false, []capture.Packet{sized(5, capture.Packet{}), sized(0, capture.Packet{})}, 72,
			sized(100, capture.Packet{}), "EPB header: sink gone", 72},
		{"multi-point", multi, false, []capture.Packet{sized(5, capture.Packet{PacketID: 9}), sized(8, capture.Packet{Mode: 1, Action: 7, PacketID: 9})}, 112,
			sized(100, capture.Packet{PacketID: 3}), "EPB header: sink gone", 112},
		{"hooks", recordConfig(), false, []capture.Packet{sized(5, capture.Packet{SiteID: 1, Record: recordBlock(2)}), sized(8, capture.Packet{SiteID: 2, PacketID: 4})}, 120,
			sized(3, capture.Packet{SiteID: 3}), "invalid hook record: site_id=3 packet_id=0\nsink gone", 120},
		{"hooks write", recordConfig(), false, []capture.Packet{sized(1, capture.Packet{SiteID: 2})}, 36,
			sized(100, capture.Packet{SiteID: 1, Record: recordBlock(2)}), "EPB: sink gone", 36},
		{"hooks comment", recordConfig(), false, []capture.Packet{sized(1, capture.Packet{SiteID: 2})}, 36,
			sized(3, capture.Packet{SiteID: 2, Record: recordBlock(2)}), "site_id=2 records nothing but carries a record block\nsink gone", 36},
		{"gopacket", Config{}, true, []capture.Packet{sized(5, capture.Packet{}), sized(0, capture.Packet{})}, 72,
			sized(5000, capture.Packet{}), "writing pcap packet: sink gone", 40},
		{"gopacket exit", exit, true, []capture.Packet{sized(5, capture.Packet{Action: 2}), sized(1, capture.Packet{Action: 9})}, 76,
			sized(5000, capture.Packet{Action: 1}), "writing pcap packet: sink gone", 40},
	} {
		t.Run(c.name, func(t *testing.T) {
			sink := &armedSink{}
			var reported []error
			c.cfg.OnError = func(err error) { reported = append(reported, err) }
			w := &Writer{cfg: c.cfg}
			var err error
			switch {
			case len(c.cfg.Hooks) > 0:
				w.bufWriter = bufio.NewWriterSize(sink, 64)
				err = w.initHooks(w.bufWriter)
			case c.cfg.MultiPoint:
				w.cfg.IsFexit = true
				w.bufWriter = bufio.NewWriterSize(sink, 64)
				err = w.initMultiPoint(w.bufWriter)
			case c.cfg.IsFexit:
				err = w.initExitMode(sink)
			case c.std:
				w.pcapWriter, err = pcapgo.NewNgWriter(sink, c.cfg.linkTypeOrDefault())
			default:
				w.bufWriter = bufio.NewWriterSize(sink, 64)
				w.fastWriter, err = NewFastNgWriter(w.bufWriter, c.cfg.linkTypeOrDefault())
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := w.WriteBatch(c.batch); err != nil || w.LastBatchBytes() != c.want {
				t.Fatalf("batch: %v, last %d, want %d", err, w.LastBatchBytes(), c.want)
			}
			if err := w.Flush(); err != nil {
				t.Fatal(err)
			}
			sink.armed = true
			err = w.WriteBatch([]capture.Packet{c.batch[0], c.bad, c.batch[0]})
			if err == nil || err.Error() != c.wantErr || w.LastBatchBytes() != c.wantAfter {
				t.Fatalf("failing batch: %v, last %d; want %q, last %d", err, w.LastBatchBytes(), c.wantErr, c.wantAfter)
			}
			if len(reported) != 1 || reported[0] != err {
				t.Fatalf("OnError got %v, want the batch error once", reported)
			}
			// The first failure is terminal and is what every later call returns.
			if again := w.WriteBatch(c.batch); again != err {
				t.Fatalf("later batch: %v, want %v", again, err)
			}
		})
	}
}

// An exit-mode batch stops at a verdict whose interface cannot be added:
// the interface write's own error comes back unwrapped, and the packets
// before it are counted.
func TestWriteBatchExitInterfaceFailure(t *testing.T) {
	sink := &armedSink{}
	var reported []error
	cfg := xdpExitConfig()
	cfg.OnError = func(err error) { reported = append(reported, err) }
	w := &Writer{cfg: cfg}
	if err := w.initExitMode(sink); err != nil {
		t.Fatal(err)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	sink.armed = true
	// The first packet nearly fills gopacket's 4096-byte buffer, so the
	// interface block of the unknown verdict is what overflows it.
	err := w.WriteBatch([]capture.Packet{sized(4020, capture.Packet{Action: 1}), sized(4, capture.Packet{Action: 9}), sized(4, capture.Packet{Action: 1})})
	if err != errSinkGone || w.LastBatchBytes() != 4052 {
		t.Fatalf("batch: %v, last %d", err, w.LastBatchBytes())
	}
	if len(reported) != 1 || reported[0] != errSinkGone {
		t.Fatalf("OnError got %v", reported)
	}
}

// failOnceSink fails the next Write when armed and counts any bytes written
// after that failure.
type failOnceSink struct {
	failOnce  bool
	failed    bool
	afterFail int
}

func (s *failOnceSink) Write(p []byte) (int, error) {
	if s.failOnce && !s.failed {
		s.failed = true
		return 0, errSinkGone
	}
	if s.failed {
		s.afterFail += len(p)
	}
	return len(p), nil
}

// A multi-point fast-writer batch stops immediately when lazily adding an
// unknown-verdict interface fails, rather than writing packets to interface 0.
func TestWriteBatchMultiPointInterfaceFailure(t *testing.T) {
	t.Run("unbuffered-no-writes-after-failed-idb", func(t *testing.T) {
		sink := &failOnceSink{}
		var reported []error
		cfg := xdpExitConfig()
		cfg.MultiPoint = true
		cfg.IsFexit = true
		cfg.OnError = func(err error) { reported = append(reported, err) }
		w := &Writer{cfg: cfg}
		if err := w.initMultiPoint(sink); err != nil {
			t.Fatal(err)
		}
		initial := []capture.Packet{sized(5, capture.Packet{Mode: 1, Action: 1, PacketID: 1})}
		if err := w.WriteBatch(initial); err != nil || w.LastBatchBytes() != 56 {
			t.Fatalf("initial batch: %v, last %d, want 56", err, w.LastBatchBytes())
		}
		sink.failOnce = true
		err := w.WriteBatch([]capture.Packet{
			sized(4, capture.Packet{Mode: 1, Action: 9, PacketID: 2}),
			sized(4, capture.Packet{Mode: 0, PacketID: 3}),
		})
		if err != errSinkGone || sink.afterFail != 0 || w.LastBatchBytes() != 56 {
			t.Fatalf("batch: err=%v afterFail=%d last=%d, want errSinkGone/0/56", err, sink.afterFail, w.LastBatchBytes())
		}
		if len(reported) != 1 || reported[0] != errSinkGone {
			t.Fatalf("OnError got %v, want [%v]", reported, errSinkGone)
		}
		if again := w.WriteBatch(initial); again != errSinkGone {
			t.Fatalf("later batch: %v, want %v", again, errSinkGone)
		}
	})

	t.Run("buffered-overflow-on-lazy-idb", func(t *testing.T) {
		sink := &armedSink{}
		var reported []error
		cfg := xdpExitConfig()
		cfg.MultiPoint = true
		cfg.IsFexit = true
		cfg.OnError = func(err error) { reported = append(reported, err) }
		w := &Writer{cfg: cfg, bufWriter: bufio.NewWriterSize(sink, 128)}
		if err := w.initMultiPoint(w.bufWriter); err != nil {
			t.Fatal(err)
		}
		initial := []capture.Packet{sized(5, capture.Packet{Mode: 1, Action: 1, PacketID: 1})}
		if err := w.WriteBatch(initial); err != nil || w.LastBatchBytes() != 56 {
			t.Fatalf("initial batch: %v, last %d, want 56", err, w.LastBatchBytes())
		}
		if err := w.Flush(); err != nil {
			t.Fatal(err)
		}
		sink.armed = true
		// The first packet (108 bytes) fits inside the 128-byte buffer, so the
		// lazy IDB for Action 9 is what overflows and triggers errSinkGone.
		err := w.WriteBatch([]capture.Packet{
			sized(60, capture.Packet{Mode: 1, Action: 1, PacketID: 2}),
			sized(4, capture.Packet{Mode: 1, Action: 9, PacketID: 3}),
			sized(4, capture.Packet{Mode: 0, PacketID: 4}),
		})
		if err != errSinkGone || w.LastBatchBytes() != 56 {
			t.Fatalf("batch: err=%v last=%d, want errSinkGone/56", err, w.LastBatchBytes())
		}
		if len(reported) != 1 || reported[0] != errSinkGone {
			t.Fatalf("OnError got %v, want [%v]", reported, errSinkGone)
		}
	})
}
