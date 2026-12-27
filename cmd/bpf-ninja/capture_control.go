package main

import (
	"fmt"
	"os"
	"sync/atomic"

	"github.com/cilium/ebpf"

	"github.com/takehaya/bpf-ninja/internal/capture"
)

// One control belongs to one probe/capture, including all its shards.
type captureControl struct {
	counters    *statPrinter
	written     atomic.Uint64
	limited     atomic.Uint64
	nullRecords atomic.Uint64
	quiesce     func() error
	blockTag    func(uint32) error
	barrier     func() func() (bool, error)
	stats       *capture.SessionStats
	outputErr   *outputFailure
	// follow is set when the capture follows a generated hook to later
	// programs (follow.go).
	follow *followStats
}

func (c *captureControl) stopBeforeDrain(stop func(), readerErr func() error, failure *outputFailure) func() {
	return func() {
		if c.quiesce != nil {
			failure.record(c.quiesce())
		}
		stop()
		failure.record(readerErr())
	}
}

// shardReader is a started per-shard ringbuf reader as the capture loops
// use it, whichever implementation runs underneath.
type shardReader struct {
	stop     func()
	err      func() error
	failures <-chan struct{}
	label    string
}

// shardSession is what both reader implementations expose about the
// shards they run.
type shardSession interface {
	Err() error
	Failures() <-chan struct{}
	Barrier() func() (bool, error)
	Stats() *capture.SessionStats
}

// adopt hands the reader's tag barrier and stats to the control and
// returns the reader in its common shape. It also runs when starting the
// shards failed, so the stats stay reportable.
func (c *captureControl) adopt(s shardSession, stop func(), label string) shardReader {
	r := shardReader{stop: stop, err: s.Err, failures: s.Failures(), label: label}
	c.barrier = s.Barrier
	c.stats = s.Stats()
	return r
}

// startShardReader starts the per-shard reader that parses records into
// packet batches for sink: the in-tree fast reader when fast is set,
// cilium/ebpf's ringbuf reader otherwise.
func (c *captureControl) startShardReader(fast bool, inners []*ebpf.Map, sink capture.ShardSink) (shardReader, error) {
	if fast {
		fr, err := capture.NewFastShardedReader(inners)
		if err != nil {
			return shardReader{}, err
		}
		stop, err := fr.RunShardsFast(sink)
		return c.adopt(fr, stop, "fastrb (mmap bypass)"), err
	}
	r, err := capture.NewShardedReader(inners)
	if err != nil {
		return shardReader{}, err
	}
	stop, err := r.RunShards(sink)
	return c.adopt(r, stop, "ringbuf.Reader"), err
}

// startRawShardReader is startShardReader for the --raw-dump path: sink
// receives each record's bytes verbatim.
func (c *captureControl) startRawShardReader(fast bool, inners []*ebpf.Map, sink capture.RawShardSink) (shardReader, error) {
	if fast {
		fr, err := capture.NewFastShardedReader(inners)
		if err != nil {
			return shardReader{}, err
		}
		stop, err := fr.RunRawShardsFast(sink)
		return c.adopt(fr, stop, "fastrb (mmap bypass)"), err
	}
	r, err := capture.NewShardedReader(inners)
	if err != nil {
		return shardReader{}, err
	}
	stop, err := r.RunRawShards(sink)
	return c.adopt(r, stop, "ringbuf.Reader"), err
}

// captureWait is what ends a running capture from outside its write
// path: SIGINT/SIGTERM, a reader failure, or the first output failure.
// A reader failure is recorded as the capture's failure.
type captureWait struct {
	sig     <-chan os.Signal
	reader  shardReader
	failure *outputFailure
}

// block waits until the capture is ended.
func (w *captureWait) block() {
	select {
	case <-w.sig:
	case <-w.reader.failures:
		w.failure.record(w.reader.err())
	case <-w.failure.done:
	}
}

// ended reports, without blocking, whether the capture is ended.
func (w *captureWait) ended() bool {
	select {
	case <-w.reader.failures:
		w.failure.record(w.reader.err())
		return true
	case <-w.failure.done:
		return true
	case <-w.sig:
		return true
	default:
		return false
	}
}

// captureLimits is what the poll loop of pumpShards checks to end the
// capture by itself: -c, --max-bytes, and the set-entry lifecycle.
type captureLimits struct {
	count    int64         // -c; 0 = no limit
	captured *atomic.Int64 // packets counted against count
	caps     *byteCaps     // nil when nothing can cap
	// snapshot is set when the lifecycle needs its ~1s tick.
	snapshot  bool
	lifecycle *capLifecycle
}

// reached reports whether a limit ends the capture at poll iteration it
// (one iteration per 10 ms).
func (l *captureLimits) reached(it int) bool {
	if l.count > 0 && l.captured.Load() >= l.count {
		return true
	}
	if l.caps != nil && l.caps.totalReached() {
		fmt.Fprintf(os.Stderr, "\ntotal output cap reached (--max-bytes %d); stopping\n", l.caps.totalLimit)
		return true
	}
	return l.snapshot && it%100 == 0 && l.lifecycle.tick()
}
