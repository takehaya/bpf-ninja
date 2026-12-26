// Merge per-CPU shard pcap-ng files (<base>.cpuN) into a single
// time-ordered pcap-ng at <base>. Each shard is written in timestamp
// order by its single producer, so a k-way merge across shards yields a
// globally ordered file without loading every packet into memory.
package output

import (
	"container/heap"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcapgo"
)

type mergeItem struct {
	ts       time.Time
	data     []byte
	origLen  uint32 // EPB Original Packet Length
	options  []byte // the EPB's option area, copied as it is
	block    []byte // complete hook EPB, including options
	srcIface int    // source-file interface index; mapped to the output by name (fexit)
	idx      int    // which shard reader to pull the next packet from
}

// mergeHeap is a min-heap on packet timestamp.
type mergeHeap []mergeItem

func (h mergeHeap) Len() int           { return len(h) }
func (h mergeHeap) Less(i, j int) bool { return h[i].ts.Before(h[j].ts) }
func (h mergeHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *mergeHeap) Push(x any)        { *h = append(*h, x.(mergeItem)) }
func (h *mergeHeap) Pop() any {
	old := *h
	n := len(old)
	it := old[n-1]
	*h = old[:n-1]
	return it
}

// MergeShardFiles merges <basePath>.cpu0..cpu(numShards-1) into a single
// time-ordered pcap-ng written to basePath. Missing shard files are skipped; malformed files fail the merge. The shard files are left in place.
func MergeShardFiles(basePath string, numShards int, cfg Config) error {
	inPaths := make([]string, numShards)
	for i := range numShards {
		inPaths[i] = fmt.Sprintf("%s.cpu%d", basePath, i)
	}
	return mergeFiles(inPaths, basePath, cfg)
}

// MergeOneTagShards merges one tag's per-CPU shard files
// (<stem>.cpu0..cpu(numShards-1).<tag><ext>) into <stem>.<tag><ext>,
// written atomically via temp + rename. Missing shards (CPUs that never
// saw the tag) are skipped; with no shard files at all the output is
// a valid empty pcap-ng, so the merged file still appears as the
// completion ack for a tag that captured nothing. Shards are left in
// place. Used by --finalize-on-del while the capture keeps running.
func MergeOneTagShards(basePath string, numShards int, tag uint32, cfg Config) error {
	inPaths := make([]string, numShards)
	for i := range numShards {
		inPaths[i] = TagShardPath(basePath, i, tag)
	}
	return mergeFiles(inPaths, TagMergedPath(basePath, tag), cfg)
}

// mergeFiles k-way merges the given pcap-ng input files (each already in
// timestamp order) into a single time-ordered pcap-ng at outPath, written
// atomically via a temp file + rename. Only missing inputs are skipped. Malformed headers or packets fail the
// merge without publishing a partial output. Inputs are left in
// place. Shared by MergeShardFiles, the tag-split merge, and the `merge`
// subcommand.
func mergeFiles(inPaths []string, outPath string, cfg Config) error {
	if comment, ok := sessionCommentOf(inPaths); ok {
		cfg.SessionComment = comment
	}
	if len(cfg.Hooks) == 0 {
		hooks, linkType, err := detectHookLayout(inPaths)
		if err != nil {
			return err
		}
		cfg.Hooks = hooks
		if len(hooks) > 0 {
			cfg.LinkType = linkType
		}
	}
	if len(cfg.Hooks) > 0 {
		return mergeHookFiles(inPaths, outPath, cfg)
	}

	cfg.epbOptions = true // copied from the inputs
	var in mergeInputs
	defer in.close()
	for _, p := range inPaths {
		if err := in.open(p); err != nil {
			return err
		}
	}
	cfg = seedExitLayout(cfg, in.files)

	// Write to a temp file and rename on success so a mid-merge failure
	// (disk full / short write) never leaves a truncated base file over the
	// still-valid per-CPU shards — the merge is atomic.
	tmpPath := outPath + ".merging"
	out, err := NewWriter(tmpPath, cfg)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = out.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if err := newShardMerge(in.shards, out, cfg.IsFexit).run(); err != nil {
		return err
	}

	// Flush+close the temp before renaming so all bytes are on disk; a
	// close (flush) failure must fail the merge, not silently truncate.
	if err := out.Close(); err != nil {
		return fmt.Errorf("closing merged file: %w", err)
	}
	if err := os.Rename(tmpPath, outPath); err != nil {
		return fmt.Errorf("renaming merged file into place: %w", err)
	}
	committed = true
	return nil
}

// mergeInputs is the shard files of one merge that exist, each with the
// reader the merge pulls its packets from.
type mergeInputs struct {
	files  []*os.File
	shards []shardReader
}

// shardReader reads the packets of one shard, and beside it the options that
// NgReader drops.
type shardReader struct {
	*pcapgo.NgReader
	options *epbOptions
}

// open validates the shard at p and adds it with a reader at its first
// packet. A missing shard is skipped.
func (in *mergeInputs) open(p string) error {
	f, err := os.Open(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("opening shard %s: %w", p, err)
	}
	if err := validatePcapBlocks(f); err != nil {
		_ = f.Close()
		return fmt.Errorf("validating shard %s: %w", p, err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		_ = f.Close()
		return err
	}
	// A packet of another link type is an error instead of skipped unseen, so
	// that the options stay in step (read skips it).
	options := pcapgo.DefaultNgReaderOptions
	options.ErrorOnMismatchingLinkType = true
	r, err := pcapgo.NewNgReader(f, options)
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("reading shard %s header: %w", p, err)
	}
	in.files = append(in.files, f)
	in.shards = append(in.shards, shardReader{r, newEPBOptions(f)})
	return nil
}

// close closes every shard open added.
func (in *mergeInputs) close() {
	for _, f := range in.files {
		_ = f.Close()
	}
}

// seedExitLayout gives an exit-mode merge that has no verdict interfaces a
// layout to write: the first input's interfaces, or the plain layout when
// there is none to take.
func seedExitLayout(cfg Config, files []*os.File) Config {
	if !cfg.IsFexit || len(cfg.Actions) != 0 {
		return cfg
	}
	// Exit-mode merge with no configured verdict interfaces (the
	// standalone `bpf-ninja merge` subcommand does not know the hook):
	// seed the output layout from the first input's interface table so
	// the merged file keeps the shards' interface names and order
	// whatever hook wrote them.
	if len(files) > 0 {
		cfg = seedFromShard(cfg, files[0])
	}
	if len(cfg.Actions) == 0 {
		// Nothing usable to seed from (all inputs missing/unreadable),
		// so there are no packets either: drop to the plain single-
		// interface layout and still produce a valid empty pcap-ng at
		// outPath, matching the non-fexit readerless behavior.
		cfg = Config{LinkType: cfg.LinkType, SessionComment: cfg.SessionComment, epbOptions: true}
	}
	return cfg
}

// seedFromShard reads the first shard's initial interface table via an
// independent section reader so the merge reader's file offset stays untouched.
// NewNgReader stops after interface 0 until ReadPacketData advances past the
// remaining header IDBs.
func seedFromShard(cfg Config, f *os.File) Config {
	r, err := pcapgo.NewNgReader(io.NewSectionReader(f, 0, math.MaxInt64), pcapgo.DefaultNgReaderOptions)
	if err != nil {
		return cfg
	}
	_, _, _ = r.ReadPacketData()
	for i := range r.NInterfaces() {
		intf, ierr := r.Interface(i)
		if ierr != nil {
			break
		}
		cfg.Actions = append(cfg.Actions, ActionName{Value: uint32(i), Name: intf.Name})
		if cfg.LinkType == 0 {
			cfg.LinkType = intf.LinkType
		}
	}
	return cfg
}

// shardMerge is the state of one k-way merge: the shard readers, the heap
// of each shard's next packet, and the writer the packets go to in
// timestamp order.
type shardMerge struct {
	readers []shardReader
	out     *Writer
	isFexit bool
	// One reusable buffer per shard. The heap holds at most one item per
	// shard at a time, and a shard's next packet is only read after its
	// current item has been popped and written, so overwriting the buffer
	// is safe and avoids a per-packet allocation across the whole merge.
	bufs [][]byte
	h    *mergeHeap
	// Exit-mode interface mapping is by NAME, not index: each shard may
	// have lazily added unknown-verdict interfaces in its own encounter
	// order, so the same index can mean different verdicts across shards.
	// ifaceMap caches source-index → output-id per reader.
	ifaceMap []map[int]int
}

// newShardMerge prepares the merge of readers into out; isFexit maps each
// packet's interface by name, otherwise all go to interface 0.
func newShardMerge(readers []shardReader, out *Writer, isFexit bool) *shardMerge {
	return &shardMerge{
		readers:  readers,
		out:      out,
		isFexit:  isFexit,
		bufs:     make([][]byte, len(readers)),
		h:        &mergeHeap{},
		ifaceMap: make([]map[int]int, len(readers)),
	}
}

// run writes every shard's packets to out in timestamp order.
func (m *shardMerge) run() error {
	for i := range m.readers {
		if err := m.advance(i); err != nil {
			return err
		}
	}
	for m.h.Len() > 0 {
		it := heap.Pop(m.h).(mergeItem)
		if err := m.out.writeMerged(it, m.outIface(it.idx, it.srcIface)); err != nil {
			return fmt.Errorf("writing merged packet: %w", err)
		}
		if err := m.advance(it.idx); err != nil {
			return err
		}
	}
	return nil
}

// advance puts shard i's next packet on the heap; a shard at its end adds
// nothing.
func (m *shardMerge) advance(i int) error {
	it, err := nextItem(m.readers[i], i, &m.bufs[i])
	if err == nil {
		heap.Push(m.h, it)
	} else if !errors.Is(err, io.EOF) {
		return fmt.Errorf("reading shard packet: %w", err)
	}
	return nil
}

// outIface is the output interface id of interface srcIdx of shard rIdx.
func (m *shardMerge) outIface(rIdx, srcIdx int) int {
	if !m.isFexit {
		return 0
	}
	ids := m.ifaceMap[rIdx]
	if ids == nil {
		ids = map[int]int{}
		m.ifaceMap[rIdx] = ids
	}
	if id, ok := ids[srcIdx]; ok {
		return id
	}
	id := 0
	if intf, ierr := m.readers[rIdx].Interface(srcIdx); ierr == nil {
		id = m.out.ifaceIDByName(intf.Name)
	}
	ids[srcIdx] = id
	return id
}

// read returns the next packet with its options, which are valid until the
// next call. It skips packets of another link type than the first
// interface's, as NgReader does by default.
func (r shardReader) read() ([]byte, gopacket.CaptureInfo, []byte, error) {
	for {
		data, ci, err := r.ReadPacketData()
		if err != nil && !errors.Is(err, pcapgo.ErrNgLinkTypeMismatch) {
			return nil, ci, nil, err
		}
		options, oerr := r.options.next()
		if oerr != nil {
			return nil, ci, nil, oerr
		}
		if err == nil {
			return data, ci, options, nil
		}
	}
}

// nextItem reads the next packet from a shard reader into the shard's
// reusable buffer *buf (grown as needed), preserving EOF and read errors. Bytes are
// copied out because pcapgo reuses its own internal read buffer.
func nextItem(r shardReader, idx int, buf *[]byte) (mergeItem, error) {
	data, ci, options, err := r.read()
	if err != nil {
		return mergeItem{}, err
	}
	if cap(*buf) < len(data) {
		*buf = make([]byte, len(data))
	} else {
		*buf = (*buf)[:len(data)]
	}
	copy(*buf, data)
	return mergeItem{ts: ci.Timestamp, data: *buf, options: options, origLen: uint32(ci.Length), srcIface: ci.InterfaceIndex, idx: idx}, nil
}
