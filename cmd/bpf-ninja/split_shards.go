package main

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"

	"github.com/takehaya/bpf-ninja/internal/capture"
	"github.com/takehaya/bpf-ninja/internal/output"
)

// tagShard is one shard's entry for a tag: its live writer and the tag's
// cached shared state.
type tagShard struct {
	w   *output.Writer
	ctr *tagCounter  // non-nil only when per-entry caps can apply (split + sets)
	st  *tagFinState // non-nil only with --finalize-on-del
}

// splitShards is the write path of captureLoopShardedSplit: it routes each
// shard's packets to that shard's per-tag writers.
type splitShards struct {
	basePath     string
	cfg          output.Config
	caps         *byteCaps // nil when nothing can cap
	perTag       bool      // per-entry caps may apply
	fin          *tagFinalizer
	ctl          *captureControl
	newWriter    func(string, output.Config) (*output.Writer, error)
	shardWriters []map[uint32]*tagShard
}

// newSplitShards returns the split write path of numShards shards writing
// under basePath.
func newSplitShards(basePath string, cfg output.Config, numShards int, caps *byteCaps, fin *tagFinalizer, ctl *captureControl) *splitShards {
	// One tag->writer map per shard; only ever touched by that shard's
	// goroutine (writeShard runs single-threaded per shardIdx). The entry
	// caches the tag's shared byte counter and finalize state so the
	// write path never takes the byteCaps / finalizer lock.
	shardWriters := make([]map[uint32]*tagShard, numShards)
	for i := range shardWriters {
		shardWriters[i] = map[uint32]*tagShard{}
	}
	return &splitShards{
		basePath:     basePath,
		cfg:          cfg,
		caps:         caps,
		perTag:       caps != nil && caps.perTag,
		fin:          fin,
		ctl:          ctl,
		newWriter:    output.NewWriter,
		shardWriters: shardWriters,
	}
}

// entryFor returns the shard's entry for tag, creating it on first sight.
func (s *splitShards) entryFor(shardIdx int, tag uint32) *tagShard {
	m := s.shardWriters[shardIdx]
	if e := m[tag]; e != nil {
		return e
	}
	e := &tagShard{}
	if s.perTag {
		e.ctr = s.caps.counterFor(tag)
	}
	if s.fin != nil {
		e.st = s.fin.stateFor(tag)
	}
	m[tag] = e
	return e
}

// openWriter opens the shard's live file of tag.
func (s *splitShards) openWriter(shardIdx int, tag uint32) (*output.Writer, error) {
	w, err := s.newWriter(output.TagShardPath(s.basePath, shardIdx, tag), s.cfg)
	if err != nil {
		// Splitting opens one file (and fd) per distinct tag per CPU, so
		// a large tag cardinality can exhaust the fd limit mid-capture;
		// surface that cause instead of a bare "too many open files".
		if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) {
			return nil, fmt.Errorf("%w — --split-by-tag opens one file per (CPU, tag); raise `ulimit -n` or reduce the number of distinct tags", err)
		}
		return nil, err
	}
	// Keep the live file current so it is complete within a second of
	// the last write (e.g. after its set entry is removed).
	w.EnablePeriodicFlush(time.Second)
	return w, nil
}

// writeShard writes one batch of shard shardIdx to its per-tag files. It
// stops at the first failing run; the runs before it stay written.
func (s *splitShards) writeShard(shardIdx int, pkts []capture.Packet) error {
	// Write same-tag runs as batches; packets from one set-map value
	// tend to arrive together, so this stays close to WriteBatch cost.
	for i := 0; i < len(pkts); {
		tag := pkts[i].Tag
		j := i + 1
		for j < len(pkts) && pkts[j].Tag == tag {
			j++
		}
		if err := s.writeRun(shardIdx, tag, pkts[i:j]); err != nil {
			return err
		}
		i = j
	}
	return nil
}

// writeRun writes run, consecutive packets of one tag, to the shard's file
// of that tag, or drops it when the tag is finalized or capped.
func (s *splitShards) writeRun(shardIdx int, tag uint32, run []capture.Packet) error {
	e := s.entryFor(shardIdx, tag)
	if e.st != nil && e.st.finalized.Load() {
		// Finalized (its set entry was removed and it quiesced):
		// its writers belong to the finalizer now, which closed
		// them before merging. Records can only appear here if
		// the entry was re-added after finalize — drop them.
		e.w = nil
		warnDropped(tag, e.st)
		s.ctl.limited.Add(uint64(len(run)))
		return nil
	}
	if e.ctr != nil && e.ctr.capped.Load() {
		s.ctl.limited.Add(uint64(len(run)))
		// Capped (possibly by another shard): drop the run and
		// release the fd. capped is one-way, so the writer is
		// never reopened (NewWriter would truncate the file).
		if e.w != nil {
			return s.closeWriter(e, shardIdx, tag)
		}
		return nil
	}
	if e.w == nil {
		w, err := s.openWriter(shardIdx, tag)
		if err != nil {
			return s.failTag(tag, err)
		}
		e.w = w
		if s.fin != nil {
			s.fin.register(tag, shardIdx, w)
		}
	}

	if err := e.w.WriteBatch(run); err != nil {
		return s.failTag(tag, err)
	}
	s.ctl.written.Add(uint64(len(run)))
	if s.caps != nil {
		n := epbBytes(e.w, run)
		if e.ctr != nil && s.caps.addTag(e.ctr, n) {
			if err := s.capReached(e, shardIdx, tag); err != nil {
				return err
			}
		}
		if s.caps.totalLimit > 0 {
			s.caps.addTotal(n)
		}
	}
	return nil
}

// capReached reports that tag just reached its cap and closes this shard's
// writer of it.
func (s *splitShards) capReached(e *tagShard, shardIdx int, tag uint32) error {
	// The printed limit is the effective per-tag reduction
	// (see effectiveLimits), not necessarily any single
	// entry's max-bytes value.
	fmt.Fprintf(os.Stderr, "tag %d capped at %d bytes (effective max-bytes %d)\n",
		tag, e.ctr.bytes.Load(), e.ctr.limit.Load())
	// Release this shard's fd right away instead of on
	// the next sighting — traffic may stop here. Other
	// shards close theirs when they next see the tag
	// (their writers are not ours to touch).
	return s.closeWriter(e, shardIdx, tag)
}

// closeWriter closes the entry's writer and takes it out of the entry and
// the finalizer's registry. A failed close leaves both in place.
func (s *splitShards) closeWriter(e *tagShard, shardIdx int, tag uint32) error {
	if err := e.w.Close(); err != nil {
		return s.failTag(tag, err)
	}
	e.w = nil
	if s.fin != nil {
		s.fin.deregister(tag, shardIdx)
	}
	return nil
}

// failTag returns err after recording it as the tag's output failure when
// the finalizer is active.
func (s *splitShards) failTag(tag uint32, err error) error {
	if s.fin != nil {
		s.fin.fail(tag, err)
	}
	return err
}
