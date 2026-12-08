package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/google/gopacket/pcapgo"

	"github.com/takehaya/bpf-ninja/internal/capture"
	"github.com/takehaya/bpf-ninja/internal/output"
)

// splitFixture is the --split-by-tag write path over a temp directory, with
// no reader in front of it.
type splitFixture struct {
	base  string
	cfg   output.Config
	ctl   *captureControl
	caps  *byteCaps
	fin   *tagFinalizer
	split *splitShards
}

func newSplitFixture(t testing.TB, shards int, caps *byteCaps, finalize bool) *splitFixture {
	t.Helper()
	f := &splitFixture{
		base: filepath.Join(t.TempDir(), "out.pcap"),
		ctl:  &captureControl{outputErr: newOutputFailure()},
		caps: caps,
	}
	f.cfg.OnError = f.ctl.outputErr.record
	if finalize {
		f.fin = newTagFinalizer(f.base, f.cfg, shards)
	}
	f.split = newSplitShards(f.base, f.cfg, shards, caps, f.fin, f.ctl)
	t.Cleanup(f.closeWriters)
	return f
}

// closeWriters closes whatever is still open, the way the capture loop
// does on shutdown. Close errors are the tests' own business.
func (f *splitFixture) closeWriters() {
	if f.fin != nil {
		_ = f.fin.closeAll()
	}
	for _, m := range f.split.shardWriters {
		for _, e := range m {
			if e.w != nil {
				_ = e.w.Close()
			}
		}
	}
}

func (f *splitFixture) path(shard int, tag uint32) string {
	return output.TagShardPath(f.base, shard, tag)
}

// registered is the writer the finalizer holds for (tag, shard).
func (f *splitFixture) registered(tag uint32, shard int) *output.Writer {
	f.fin.mu.Lock()
	defer f.fin.mu.Unlock()
	if ws := f.fin.writers[tag]; ws != nil {
		return ws[shard]
	}
	return nil
}

func (f *splitFixture) checkCounters(t *testing.T, written, limited uint64) {
	t.Helper()
	if got := f.ctl.written.Load(); got != written {
		t.Errorf("written = %d, want %d", got, written)
	}
	if got := f.ctl.limited.Load(); got != limited {
		t.Errorf("limited = %d, want %d", got, limited)
	}
}

// splitPayloadLen is the payload size of every splitBatch packet.
const splitPayloadLen = 6

// splitBatch returns one packet per tag, in order. Each payload starts with
// seq+index so a file's packets can be told apart and their order checked.
func splitBatch(seq byte, tags ...uint32) []capture.Packet {
	base := time.Unix(1700000000, 0).UTC()
	pkts := make([]capture.Packet, len(tags))
	for i, tag := range tags {
		id := seq + byte(i)
		pkts[i] = capture.Packet{
			Timestamp: base.Add(time.Duration(id) * time.Millisecond),
			Data:      []byte{id, byte(tag), 0xaa, 0xbb, 0xcc, 0xdd},
			Tag:       tag,
		}
	}
	return pkts
}

// pcapIDs returns the first payload byte of every packet in a pcap-ng file.
func pcapIDs(t *testing.T, path string) []byte {
	t.Helper()
	fh, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fh.Close() }()
	r, err := pcapgo.NewNgReader(fh, pcapgo.DefaultNgReaderOptions)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	var ids []byte
	for {
		data, _, err := r.ReadPacketData()
		if err == io.EOF {
			return ids
		}
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		ids = append(ids, data[0])
	}
}

func checkPcapIDs(t *testing.T, path string, want ...byte) {
	t.Helper()
	if got := pcapIDs(t, path); !bytes.Equal(got, want) {
		t.Errorf("%s holds packets %v, want %v", filepath.Base(path), got, want)
	}
}

// splitStderr returns what fn printed to stderr.
func splitStderr(t *testing.T, fn func()) string {
	t.Helper()
	_, stderr, _ := captureStdio(t, func() error { fn(); return nil })
	return stderr
}

func linkDevFull(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("no /dev/full")
	}
	if err := os.Symlink("/dev/full", path); err != nil {
		t.Fatal(err)
	}
}

// Every same-tag run goes to its own (shard, tag) file, in arrival order,
// and the file is what a writer fed the same packets directly produces.
func TestSplitShardsRoutesRunsByTag(t *testing.T) {
	f := newSplitFixture(t, 2, nil, false)
	if err := f.split.writeShard(0, nil); err != nil {
		t.Fatal(err)
	}
	if n := len(f.split.shardWriters[0]); n != 0 {
		t.Fatalf("empty batch created %d entries", n)
	}
	first := splitBatch(0, 1, 1, 2, 1, 3, 3)
	second := splitBatch(10, 3, 1)
	other := splitBatch(20, 2, 2)
	for _, b := range []struct {
		shard int
		pkts  []capture.Packet
	}{{0, first}, {0, second}, {1, other}} {
		if err := f.split.writeShard(b.shard, b.pkts); err != nil {
			t.Fatal(err)
		}
	}
	f.checkCounters(t, 10, 0)
	if n0, n1 := len(f.split.shardWriters[0]), len(f.split.shardWriters[1]); n0 != 3 || n1 != 1 {
		t.Fatalf("entries per shard = %d, %d, want 3, 1", n0, n1)
	}
	for tag, e := range f.split.shardWriters[0] {
		if e.w == nil || e.ctr != nil || e.st != nil {
			t.Errorf("tag %d entry = %+v, want only a writer", tag, e)
		}
	}
	f.closeWriters()

	checkPcapIDs(t, f.path(0, 1), 0, 1, 3, 11)
	checkPcapIDs(t, f.path(0, 2), 2)
	checkPcapIDs(t, f.path(0, 3), 4, 5, 10)
	checkPcapIDs(t, f.path(1, 2), 20, 21)
	if _, err := os.Stat(f.path(1, 1)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("shard 1 has a tag 1 file it never saw: %v", err)
	}

	ref := filepath.Join(t.TempDir(), "ref.pcap")
	w, err := output.NewWriter(ref, f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.WriteBatch([]capture.Packet{first[0], first[1], first[3], second[1]}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(ref)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(f.path(0, 1))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("tag 1 file differs from a directly written one (%d vs %d bytes)", len(got), len(want))
	}
}

// A finalized tag's records are dropped and counted, its writer is left to
// the finalizer, and the warning is printed once.
func TestSplitShardsDropsFinalizedTag(t *testing.T) {
	f := newSplitFixture(t, 1, nil, true)
	if err := f.split.writeShard(0, splitBatch(0, 5, 5)); err != nil {
		t.Fatal(err)
	}
	e := f.split.shardWriters[0][5]
	w := e.w
	if w == nil || f.registered(5, 0) != w {
		t.Fatalf("tag 5 writer %p is not the registered one %p", w, f.registered(5, 0))
	}
	f.fin.stateFor(5).finalized.Store(true)

	stderr := splitStderr(t, func() {
		if err := f.split.writeShard(0, splitBatch(10, 5, 5, 5, 6)); err != nil {
			t.Error(err)
		}
		if err := f.split.writeShard(0, splitBatch(20, 5)); err != nil {
			t.Error(err)
		}
	})
	const warning = "warning: tag 5 was finalized; dropping records for its re-added set entry (--finalize-on-del tags are single-use)\n"
	if stderr != warning {
		t.Errorf("stderr = %q, want one warning", stderr)
	}
	f.checkCounters(t, 3, 4)
	if e.w != nil {
		t.Error("finalized tag kept its writer in the shard entry")
	}
	if f.registered(5, 0) != w {
		t.Error("finalized tag's writer left the finalizer's registry")
	}
	f.closeWriters()
	checkPcapIDs(t, f.path(0, 5), 0, 1)
	checkPcapIDs(t, f.path(0, 6), 13)
}

// Reaching a per-tag cap closes the capping shard's writer at once and the
// other shards' on their next sighting; later records are dropped and the
// file is never reopened.
func TestSplitShardsPerTagCap(t *testing.T) {
	for _, finalize := range []bool{false, true} {
		t.Run(fmt.Sprintf("finalize=%v", finalize), func(t *testing.T) {
			caps := newByteCaps(true, 0)
			f := newSplitFixture(t, 2, caps, finalize)
			ctr := caps.counterFor(9)
			epb := uint64(output.EPBSize(splitPayloadLen))

			// Uncapped so far: shard 1 opens its tag 9 file.
			if err := f.split.writeShard(1, splitBatch(0, 9)); err != nil {
				t.Fatal(err)
			}
			e0, e1 := f.split.entryFor(0, 9), f.split.shardWriters[1][9]
			if e0.ctr != ctr || e1.ctr != ctr {
				t.Fatal("shard entries do not share the tag's counter")
			}
			ctr.limit.Store(3 * epb)

			stderr := splitStderr(t, func() {
				if err := f.split.writeShard(0, splitBatch(10, 9, 9, 4)); err != nil {
					t.Error(err)
				}
			})
			if want := fmt.Sprintf("tag 9 capped at %d bytes (effective max-bytes %d)\n", 3*epb, 3*epb); stderr != want {
				t.Errorf("stderr = %q, want %q", stderr, want)
			}
			f.checkCounters(t, 4, 0)
			if !ctr.capped.Load() || ctr.bytes.Load() != 3*epb {
				t.Errorf("counter: capped=%v bytes=%d, want true, %d", ctr.capped.Load(), ctr.bytes.Load(), 3*epb)
			}
			if got := caps.total.Load(); got != 0 {
				t.Errorf("total = %d without --max-bytes, want 0", got)
			}
			if e0.w != nil || e1.w == nil {
				t.Errorf("after the cap: shard 0 writer %p, shard 1 writer %p, want closed and still open", e0.w, e1.w)
			}
			if finalize && (f.registered(9, 0) != nil || f.registered(9, 1) != e1.w) {
				t.Error("registry does not match: want shard 0 deregistered, shard 1 registered")
			}
			checkPcapIDs(t, f.path(0, 9), 10, 11)

			// Both shards see the capped tag again.
			stderr = splitStderr(t, func() {
				if err := f.split.writeShard(0, splitBatch(20, 9, 4)); err != nil {
					t.Error(err)
				}
				if err := f.split.writeShard(1, splitBatch(30, 9, 9)); err != nil {
					t.Error(err)
				}
			})
			if stderr != "" {
				t.Errorf("stderr = %q on later sightings, want nothing", stderr)
			}
			f.checkCounters(t, 5, 3)
			if e0.w != nil || e1.w != nil {
				t.Errorf("capped tag still has writers: shard 0 %p, shard 1 %p", e0.w, e1.w)
			}
			if finalize && f.registered(9, 1) != nil {
				t.Error("shard 1 writer still registered after its close")
			}
			checkPcapIDs(t, f.path(0, 9), 10, 11)
			checkPcapIDs(t, f.path(1, 9), 0)
			f.closeWriters()
			checkPcapIDs(t, f.path(0, 4), 12, 21)
		})
	}
}

// --max-bytes counts every written run; per-tag counters exist only when
// per-entry caps can apply.
func TestSplitShardsTotalAccounting(t *testing.T) {
	epb := uint64(output.EPBSize(splitPayloadLen))
	for _, perTag := range []bool{false, true} {
		t.Run(fmt.Sprintf("perTag=%v", perTag), func(t *testing.T) {
			caps := newByteCaps(perTag, 1<<30)
			f := newSplitFixture(t, 1, caps, false)
			if err := f.split.writeShard(0, splitBatch(0, 1, 1, 2)); err != nil {
				t.Fatal(err)
			}
			f.checkCounters(t, 3, 0)
			if got := caps.total.Load(); got != 3*epb {
				t.Errorf("total = %d, want %d", got, 3*epb)
			}
			e := f.split.shardWriters[0][1]
			if (e.ctr != nil) != perTag {
				t.Fatalf("tag counter present = %v, want %v", e.ctr != nil, perTag)
			}
			if perTag && e.ctr.bytes.Load() != 2*epb {
				t.Errorf("tag 1 bytes = %d, want %d", e.ctr.bytes.Load(), 2*epb)
			}
		})
	}
}

// A failed open stops the batch there: earlier runs stay written, later
// ones are not touched, and the error comes back as NewWriter made it.
func TestSplitShardsOpenFailure(t *testing.T) {
	for _, finalize := range []bool{false, true} {
		t.Run(fmt.Sprintf("finalize=%v", finalize), func(t *testing.T) {
			f := newSplitFixture(t, 1, nil, finalize)
			if err := os.Mkdir(f.path(0, 2), 0o755); err != nil {
				t.Fatal(err)
			}
			_, want := output.NewWriter(f.path(0, 2), f.cfg)
			if !errors.Is(want, syscall.EISDIR) {
				t.Fatalf("NewWriter on a directory: %v", want)
			}

			err := f.split.writeShard(0, splitBatch(0, 1, 1, 2, 3))
			if err == nil || err.Error() != want.Error() || !errors.Is(err, syscall.EISDIR) {
				t.Fatalf("err = %v, want %v", err, want)
			}
			f.checkCounters(t, 2, 0)
			if e := f.split.shardWriters[0][2]; e == nil || e.w != nil {
				t.Errorf("tag 2 entry = %+v, want one without a writer", e)
			}
			if _, seen := f.split.shardWriters[0][3]; seen {
				t.Error("the run after the failure was processed")
			}
			if got := f.ctl.outputErr.err(); got != nil {
				t.Errorf("open failure reached the writer's OnError: %v", got)
			}
			if finalize {
				if got, want := fmt.Sprint(f.fin.Err()), "tag 2 output failed: "+want.Error(); got != want {
					t.Errorf("finalizer error = %q, want %q", got, want)
				}
			}
			f.closeWriters()
			checkPcapIDs(t, f.path(0, 1), 0, 1)
		})
	}
}

// A failed write is returned as is, is not counted, and is recorded for
// the tag.
func TestSplitShardsWriteFailure(t *testing.T) {
	f := newSplitFixture(t, 1, newByteCaps(false, 1<<30), true)
	if err := f.split.writeShard(0, splitBatch(0, 7)); err != nil {
		t.Fatal(err)
	}
	total := f.caps.total.Load()
	e := f.split.shardWriters[0][7]
	if err := e.w.Close(); err != nil {
		t.Fatal(err)
	}

	err := f.split.writeShard(0, splitBatch(10, 7, 7, 8))
	if err != os.ErrClosed { // the identical value, not a wrapped one
		t.Fatalf("err = %v, want os.ErrClosed itself", err)
	}
	f.checkCounters(t, 1, 0)
	if got := f.caps.total.Load(); got != total {
		t.Errorf("total moved from %d to %d on a failed write", total, got)
	}
	if e.w == nil || f.registered(7, 0) != e.w {
		t.Error("failed write released the writer")
	}
	if _, seen := f.split.shardWriters[0][8]; seen {
		t.Error("the run after the failure was processed")
	}
	if got := fmt.Sprint(f.fin.Err()); got != "tag 7 output failed: file already closed" {
		t.Errorf("finalizer error = %q", got)
	}
	if got := f.ctl.outputErr.err(); got != os.ErrClosed {
		t.Errorf("writer OnError got %v, want os.ErrClosed", got)
	}
}

// A capped tag whose writer fails to close keeps the writer (and its
// registration) and returns the close error; the run is still counted as
// limited.
func TestSplitShardsCappedCloseFailure(t *testing.T) {
	for _, finalize := range []bool{false, true} {
		t.Run(fmt.Sprintf("finalize=%v", finalize), func(t *testing.T) {
			caps := newByteCaps(true, 0)
			f := newSplitFixture(t, 1, caps, finalize)
			linkDevFull(t, f.path(0, 8))
			if err := f.split.writeShard(0, splitBatch(0, 8)); err != nil {
				t.Fatal(err)
			}
			caps.counterFor(8).capped.Store(true)

			err := f.split.writeShard(0, splitBatch(10, 8, 8, 1))
			if !errors.Is(err, syscall.ENOSPC) {
				t.Fatalf("err = %v, want ENOSPC", err)
			}
			f.checkCounters(t, 1, 2)
			e := f.split.shardWriters[0][8]
			if e.w == nil {
				t.Fatal("failed close released the writer")
			}
			if cerr := e.w.Close(); cerr != err { // the identical value, not a wrapped one
				t.Errorf("returned %v, want the writer's close error %v", err, cerr)
			}
			if _, seen := f.split.shardWriters[0][1]; seen {
				t.Error("the run after the failure was processed")
			}
			if finalize {
				if f.registered(8, 0) != e.w {
					t.Error("failed close deregistered the writer")
				}
				if got, want := fmt.Sprint(f.fin.Err()), "tag 8 output failed: "+err.Error(); got != want {
					t.Errorf("finalizer error = %q, want %q", got, want)
				}
			}
		})
	}
}

// When the close at the cap transition fails, the run is already written
// and charged to the tag, but not to --max-bytes.
func TestSplitShardsCapTransitionCloseFailure(t *testing.T) {
	for _, finalize := range []bool{false, true} {
		t.Run(fmt.Sprintf("finalize=%v", finalize), func(t *testing.T) {
			caps := newByteCaps(true, 1<<30)
			f := newSplitFixture(t, 1, caps, finalize)
			linkDevFull(t, f.path(0, 8))
			ctr := caps.counterFor(8)
			ctr.limit.Store(1)
			epb := uint64(output.EPBSize(splitPayloadLen))

			var err error
			stderr := splitStderr(t, func() { err = f.split.writeShard(0, splitBatch(0, 8, 8, 1)) })
			if !errors.Is(err, syscall.ENOSPC) {
				t.Fatalf("err = %v, want ENOSPC", err)
			}
			if want := fmt.Sprintf("tag 8 capped at %d bytes (effective max-bytes 1)\n", 2*epb); stderr != want {
				t.Errorf("stderr = %q, want %q", stderr, want)
			}
			f.checkCounters(t, 2, 0)
			if got := ctr.bytes.Load(); got != 2*epb {
				t.Errorf("tag bytes = %d, want %d", got, 2*epb)
			}
			if got := caps.total.Load(); got != 0 {
				t.Errorf("total = %d after a failed close, want 0", got)
			}
			e := f.split.shardWriters[0][8]
			if e.w == nil {
				t.Fatal("failed close released the writer")
			}
			if _, seen := f.split.shardWriters[0][1]; seen {
				t.Error("the run after the failure was processed")
			}
			if finalize {
				if f.registered(8, 0) != e.w {
					t.Error("failed close deregistered the writer")
				}
				if got, want := fmt.Sprint(f.fin.Err()), "tag 8 output failed: "+err.Error(); got != want {
					t.Errorf("finalizer error = %q, want %q", got, want)
				}
			}
		})
	}
}

// Shards write concurrently with nothing but the atomics between them:
// every packet is either written or counted as limited, and a cap is
// announced once however many shards reach it.
func TestSplitShardsConcurrentShards(t *testing.T) {
	const shards, rounds, perRound = 4, 200, 5
	caps := newByteCaps(true, 1<<40)
	f := newSplitFixture(t, shards, caps, true)
	epb := uint64(output.EPBSize(splitPayloadLen))
	caps.counterFor(2).limit.Store(300 * epb)

	stderr := splitStderr(t, func() {
		var wg sync.WaitGroup
		for shard := range shards {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for r := range rounds {
					if err := f.split.writeShard(shard, splitBatch(byte(r), 1, 2, 2, 3, 1)); err != nil {
						t.Error(err)
						return
					}
				}
			}()
		}
		wg.Wait()
	})
	if n := strings.Count(stderr, "tag 2 capped at "); n != 1 || strings.Count(stderr, "\n") != 1 {
		t.Errorf("stderr = %q, want one cap notice", stderr)
	}
	written, limited := f.ctl.written.Load(), f.ctl.limited.Load()
	if written+limited != shards*rounds*perRound || limited == 0 {
		t.Errorf("written %d + limited %d, want %d in total with some limited", written, limited, shards*rounds*perRound)
	}
	if got := caps.total.Load(); got != written*epb {
		t.Errorf("total = %d, want %d for %d written packets", got, written*epb, written)
	}
	if err := f.fin.Err(); err != nil {
		t.Error(err)
	}
}

func TestSplitShardsOpenWriterFDLimitHint(t *testing.T) {
	const wantHint = "--split-by-tag opens one file per (CPU, tag); raise `ulimit -n` or reduce the number of distinct tags"
	for _, tc := range []struct {
		name     string
		errno    syscall.Errno
		wantHint bool
	}{
		{"emfile", syscall.EMFILE, true},
		{"enfile", syscall.ENFILE, true},
		{"eacces", syscall.EACCES, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSplitFixture(t, 1, nil, false)
			f.split.newWriter = func(path string, _ output.Config) (*output.Writer, error) {
				return nil, &os.PathError{Op: "open", Path: path, Err: tc.errno}
			}
			err := f.split.writeShard(0, splitBatch(1, 7))
			if !errors.Is(err, tc.errno) {
				t.Fatalf("writeShard error = %v, want %v", err, tc.errno)
			}
			hasHint := strings.Contains(err.Error(), wantHint)
			if hasHint != tc.wantHint {
				t.Fatalf("writeShard error = %q; wantHint=%v", err.Error(), tc.wantHint)
			}
		})
	}
}

// BenchmarkSplitShardsWrite measures the split write path alone: one
// 256-packet batch per iteration into /dev/null-backed tag files.
//
// Run: go test -run '^$' -bench BenchmarkSplitShardsWrite -benchmem ./cmd/bpf-ninja/
func BenchmarkSplitShardsWrite(b *testing.B) {
	const batch, numTags = 256, 16
	orders := []struct {
		name string
		tag  func(i int) uint32
	}{
		{"clustered", func(i int) uint32 { return uint32(i*numTags/batch) + 1 }},
		{"interleaved", func(i int) uint32 { return uint32(i%numTags) + 1 }},
	}
	modes := []struct {
		name     string
		caps     func() *byteCaps
		finalize bool
	}{
		{"plain", func() *byteCaps { return nil }, false},
		{"caps+finalize", func() *byteCaps { return newByteCaps(true, 1<<62) }, true},
	}
	for _, order := range orders {
		for _, mode := range modes {
			b.Run(order.name+"/"+mode.name, func(b *testing.B) {
				f := newSplitFixture(b, 1, mode.caps(), mode.finalize)
				payload := make([]byte, 64)
				pkts := make([]capture.Packet, batch)
				for i := range pkts {
					pkts[i] = capture.Packet{Timestamp: time.Unix(1700000000, int64(i)*1000), Data: payload, Tag: order.tag(i)}
				}
				for tag := uint32(1); tag <= numTags; tag++ {
					if err := os.Symlink(os.DevNull, f.path(0, tag)); err != nil {
						b.Fatal(err)
					}
				}
				// Open every tag's writer before timing.
				if err := f.split.writeShard(0, pkts); err != nil {
					b.Fatal(err)
				}
				b.ReportAllocs()
				b.ResetTimer()
				for range b.N {
					if err := f.split.writeShard(0, pkts); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
