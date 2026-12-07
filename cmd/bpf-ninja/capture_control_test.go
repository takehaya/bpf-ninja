package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/takehaya/bpf-ninja/internal/output"
	"github.com/takehaya/bpf-ninja/internal/setmap"
)

// TestCaptureWait pins what ends a capture from outside its write path,
// both for the poll loop (ended) and the blocking wait (block): a signal,
// the first output failure, or a reader failure — which must also become
// the capture's failure.
func TestCaptureWait(t *testing.T) {
	readerErr := errors.New("reader broke")
	writeErr := errors.New("disk full")
	for _, tc := range []struct {
		name    string
		trigger func(sig chan os.Signal, readerFailed chan struct{}, failure *outputFailure)
		wantErr error
	}{
		{"signal", func(sig chan os.Signal, _ chan struct{}, _ *outputFailure) { sig <- os.Interrupt }, nil},
		{"output failure", func(_ chan os.Signal, _ chan struct{}, f *outputFailure) { f.record(writeErr) }, writeErr},
		{"reader failure", func(_ chan os.Signal, failed chan struct{}, _ *outputFailure) { close(failed) }, readerErr},
	} {
		newWait := func() (*captureWait, chan os.Signal, chan struct{}) {
			sig, failed := make(chan os.Signal, 1), make(chan struct{})
			reader := shardReader{err: func() error { return readerErr }, failures: failed}
			return &captureWait{sig: sig, reader: reader, failure: newOutputFailure()}, sig, failed
		}
		t.Run(tc.name+"/ended", func(t *testing.T) {
			w, sig, failed := newWait()
			if w.ended() {
				t.Fatal("ended with nothing pending")
			}
			tc.trigger(sig, failed, w.failure)
			if !w.ended() {
				t.Fatal("not ended")
			}
			if got := w.failure.err(); got != tc.wantErr {
				t.Fatalf("failure = %v, want %v", got, tc.wantErr)
			}
		})
		t.Run(tc.name+"/block", func(t *testing.T) {
			w, sig, failed := newWait()
			returned := make(chan struct{})
			go func() { w.block(); close(returned) }()
			select {
			case <-returned:
				t.Fatal("block returned with nothing pending")
			case <-time.After(20 * time.Millisecond):
			}
			tc.trigger(sig, failed, w.failure)
			select {
			case <-returned:
			case <-time.After(5 * time.Second):
				t.Fatal("block did not return")
			}
			if got := w.failure.err(); got != tc.wantErr {
				t.Fatalf("failure = %v, want %v", got, tc.wantErr)
			}
		})
	}
}

// TestCaptureLimitsReached pins the limits the poll loop checks: -c once
// enough packets are claimed, --max-bytes with its stderr notice, and
// the lifecycle tick on every 100th iteration only.
func TestCaptureLimitsReached(t *testing.T) {
	var captured atomic.Int64
	count := captureLimits{count: 3, captured: &captured}
	captured.Store(2)
	if count.reached(0) {
		t.Fatal("-c 3 reached at 2 packets")
	}
	captured.Store(3)
	if !count.reached(1) {
		t.Fatal("-c 3 not reached at 3 packets")
	}
	unlimited := captureLimits{captured: &captured}
	if unlimited.reached(0) {
		t.Fatal("reached without any limit")
	}

	caps := newByteCaps(false, 10)
	total := captureLimits{captured: new(atomic.Int64), caps: caps}
	caps.addTotal(9)
	_, stderr, _ := captureStdio(t, func() error {
		if total.reached(0) {
			t.Error("--max-bytes 10 reached at 9 bytes")
		}
		return nil
	})
	if stderr != "" {
		t.Fatalf("stderr before the cap = %q", stderr)
	}
	caps.addTotal(1)
	_, stderr, _ = captureStdio(t, func() error {
		if !total.reached(0) {
			t.Error("--max-bytes 10 not reached at 10 bytes")
		}
		return nil
	})
	if want := "\ntotal output cap reached (--max-bytes 10); stopping\n"; stderr != want {
		t.Fatalf("stderr = %q, want %q", stderr, want)
	}

	// A finalizer that already failed makes every tick ask for the exit.
	fin := newTestFinalizer(t, 1)
	fin.fail(7, errors.New("merge failed"))
	lc := newCapLifecycle(nil, fin, nil, fin.basePath, false)
	ticking := captureLimits{captured: new(atomic.Int64), snapshot: true, lifecycle: lc}
	for it, want := range map[int]bool{0: true, 1: false, 99: false, 100: true, 150: false, 200: true} {
		if got := ticking.reached(it); got != want {
			t.Errorf("snapshot tick at iteration %d = %v, want %v", it, got, want)
		}
	}
	quiet := captureLimits{captured: new(atomic.Int64), lifecycle: lc}
	if quiet.reached(0) {
		t.Fatal("lifecycle ticked without a snapshot need")
	}
}

func TestAnyCapEntry(t *testing.T) {
	for _, tc := range []struct {
		infos []setmap.TagInfo
		want  bool
	}{
		{nil, false},
		{[]setmap.TagInfo{{Tag: 1}}, false},
		{[]setmap.TagInfo{{Tag: 0, MaxBytes: 100}}, false},
		{[]setmap.TagInfo{{Tag: 1}, {Tag: 2, MaxBytes: 1}}, true},
	} {
		if got := anyCapEntry(tc.infos); got != tc.want {
			t.Errorf("anyCapEntry(%+v) = %v, want %v", tc.infos, got, tc.want)
		}
	}
}

// TestSeedCapLimitsWarnings pins the startup diagnostics for a snapshot
// without any capped entry.
func TestSeedCapLimitsWarnings(t *testing.T) {
	const (
		noEntry  = "warning: no set entry currently carries max-bytes; --exit-when-capped will not trigger until one is added\n"
		noLayout = "warning: no attached set layout can carry max-bytes (plain tag value); --exit-when-capped can never trigger in this run — recreate the map with the default --value layout to use per-entry caps\n"
	)
	for _, tc := range []struct {
		name           string
		caps           *byteCaps
		exitWhenCapped bool
		want           string
	}{
		{"per-tag caps, exit-when-capped", newByteCaps(true, 0), true, noEntry},
		{"no per-tag caps, exit-when-capped", nil, true, noLayout},
		{"total cap only, exit-when-capped", newByteCaps(false, 10), true, noLayout},
		{"per-tag caps", newByteCaps(true, 0), false, ""},
		{"no caps", nil, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, stderr, _ := captureStdio(t, func() error {
				seedCapLimits(nil, tc.caps, tc.exitWhenCapped)
				return nil
			})
			if stderr != tc.want {
				t.Fatalf("stderr = %q, want %q", stderr, tc.want)
			}
		})
	}
}

// TestOpenRawDumpWriters pins the per-shard raw-dump file names, the
// in-memory variant, and that a shard that fails to open is named in
// the error after the others are closed.
func TestOpenRawDumpWriters(t *testing.T) {
	base := filepath.Join(t.TempDir(), "capture")
	writers, err := openRawDumpWriters(base, 42, 0, 3)
	if err != nil {
		t.Fatal(err)
	}
	for i, w := range writers {
		if _, ok := w.(*output.RawDumpWriter); !ok {
			t.Errorf("writer %d is %T, want a file-backed writer", i, w)
		}
		if _, err := os.Stat(fmt.Sprintf("%s.W42.cpu%d.raw", base, i)); err != nil {
			t.Error(err)
		}
	}
	if _, err := closeRawDumpWriters(writers); err != nil {
		t.Fatal(err)
	}

	inMem, err := openRawDumpWriters(filepath.Join(t.TempDir(), "capture"), 0, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := inMem[0].(*output.InMemoryRawDumpWriter); !ok {
		t.Errorf("--in-memory-buffer writer is %T", inMem[0])
	}
	if _, err := closeRawDumpWriters(inMem); err != nil {
		t.Fatal(err)
	}

	// Shard 1 cannot be created: its path is a directory.
	blocked := filepath.Join(t.TempDir(), "capture")
	if err := os.Mkdir(blocked+".W0.cpu1.raw", 0o755); err != nil {
		t.Fatal(err)
	}
	writers, err = openRawDumpWriters(blocked, 0, 0, 3)
	if writers != nil || err == nil || !strings.HasPrefix(err.Error(), "opening raw-dump writer 1: ") {
		t.Fatalf("writers=%v err=%v, want the shard 1 open error", writers, err)
	}
}

// fakeRawSink is a raw-dump writer that reports a close error and
// write-path anomalies.
type fakeRawSink struct {
	closeErr  error
	anomalies output.WriteAnomalies
	closed    int
}

func (s *fakeRawSink) WriteRaw([]byte) error { return nil }
func (s *fakeRawSink) Flush() error          { return nil }
func (s *fakeRawSink) Close() error          { s.closed++; return s.closeErr }
func (s *fakeRawSink) Anomalies() output.WriteAnomalies {
	return s.anomalies
}

// plainRawSink has no anomalies to report.
type plainRawSink struct{ closed int }

func (s *plainRawSink) WriteRaw([]byte) error { return nil }
func (s *plainRawSink) Flush() error          { return nil }
func (s *plainRawSink) Close() error          { s.closed++; return nil }

// TestCloseRawDumpWriters pins the shutdown close of the raw-dump
// writers: every open slot is closed once and cleared, close errors name
// their shard, and the anomalies of the writers that report them add up.
func TestCloseRawDumpWriters(t *testing.T) {
	errA, errB := errors.New("a"), errors.New("b")
	ok := &fakeRawSink{anomalies: output.WriteAnomalies{FlushErrors: 1, BytesLost: 10}}
	failA := &fakeRawSink{closeErr: errA, anomalies: output.WriteAnomalies{ShortWrites: 2, BytesLost: 5}}
	plain := &plainRawSink{}
	failB := &fakeRawSink{closeErr: errB}
	writers := []output.Sink{ok, nil, failA, plain, failB}

	anomalies, err := closeRawDumpWriters(writers)
	if want := (output.WriteAnomalies{FlushErrors: 1, ShortWrites: 2, BytesLost: 15}); anomalies != want {
		t.Errorf("anomalies = %+v, want %+v", anomalies, want)
	}
	if err == nil || err.Error() != "closing raw shard 2: a\nclosing raw shard 4: b" || !errors.Is(err, errA) || !errors.Is(err, errB) {
		t.Errorf("err = %q", err)
	}
	for i, w := range writers {
		if w != nil {
			t.Errorf("slot %d not cleared", i)
		}
	}
	if ok.closed != 1 || failA.closed != 1 || plain.closed != 1 || failB.closed != 1 {
		t.Errorf("close counts = %d %d %d %d, want 1 each", ok.closed, failA.closed, plain.closed, failB.closed)
	}

	// Nothing left to close: no error, no anomalies.
	if anomalies, err := closeRawDumpWriters(writers); err != nil || anomalies.Any() {
		t.Errorf("second close: anomalies=%+v err=%v", anomalies, err)
	}
}
