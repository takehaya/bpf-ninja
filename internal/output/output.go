// Package output writes captured packets in pcap format to a file or stdout.
package output

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"

	"github.com/takehaya/bpf-ninja/internal/capture"
	"github.com/takehaya/bpf-ninja/internal/record"
)

// fileBufSize is the outer bufio.Writer capacity sitting between the
// pcapng writer and an underlying *os.File. pcapgo.NgWriter wraps its
// destination in a 4 KiB bufio internally, so without this outer
// stage every ~120 64-byte packets at 100 % match would still cost a
// write(2) syscall. 1 MiB lets the file path coalesce ~32 KiB worth
// of pcapng records per syscall, which is what tcpdump's libpcap
// _IOFBF stdio buffer effectively does.
const fileBufSize = 1 << 20

// stdoutFlushInterval bounds the time pcap consumers piped from
// bpf-ninja's stdout (e.g. `bpf-ninja ... | tcpdump -r -`) wait for
// the producer's bufio to fill before seeing data. 1 ms is well
// below interactive-feel thresholds and orders of magnitude smaller
// than per-packet write costs we removed.
const stdoutFlushInterval = time.Millisecond

// ActionName pairs a verdict value with its pcap-ng interface name
// (e.g. "xdp:DROP"). Signed verdicts are stored as their uint32 bit
// pattern. The hook registry (internal/hook) is the source of these;
// output only renders them.
type ActionName struct {
	Value uint32
	Name  string
}

// Config selects the writer layout for one capture run. The zero value
// is the fentry Ethernet layout.
type Config struct {
	// OnError is called once on the first write or flush failure, including
	// background flushes. It must not block or call back into this Writer.
	OnError func(error)

	// IsFexit selects the exit-mode layout: one pcap-ng interface per
	// verdict (Actions) so Wireshark shows the verdict as the
	// interface name.
	IsFexit bool

	// RawReturn labels explicit function returns by their u32 bit pattern,
	// without interpreting them as enclosing-hook verdicts.
	RawReturn bool

	// CollapseNonZeroAction maps any non-zero action to 1 when resolving
	// verdict interfaces (unless RawReturn is set). Used by hooks whose
	// BPF programs return byte lengths (e.g. socket-filter, sock-ops).
	CollapseNonZeroAction bool

	// LinkType is the pcap-ng link type; the zero value means Ethernet.
	LinkType layers.LinkType

	// Actions lists the exit-mode verdict interfaces in creation order.
	// Required when IsFexit is set (the shard merge fills it from its
	// input files when left empty).
	Actions []ActionName

	// HookName prefixes lazily-added interfaces for verdicts outside
	// Actions ("<HookName>:UNKNOWN(<n>)").
	HookName string

	// MultiPoint selects the entry+exit layout of one run: the verdict
	// interfaces of exit mode plus one "<HookName>:entry" interface for
	// entry records (Packet.Mode == 0), and every EPB carries
	// epb_packetid = Packet.PacketID so the entry and exit records of
	// one invocation can be paired. NewWriter sets IsFexit for it.
	MultiPoint bool

	// Hooks enables one interface per capture-local site (slice index + 1).
	// Every EPB carries the invocation PacketID. Mutually exclusive with verdict layouts.
	Hooks []string

	// Records, when set, has one layout per Hooks element (nil for a site
	// that records nothing); a record's block becomes its EPB's opt_comment.
	Records []*record.Layout

	// NoRunIDs accepts hook records with PacketID 0 (captures that do not
	// follow runs) and writes them without epb_packetid.
	NoRunIDs bool

	// RecordReturn puts return=0x%08x (Packet.Action, the function's return
	// at fexit) first in every hook record's comment, since the hook layout
	// has no per-verdict interfaces.
	RecordReturn bool

	// IdentNames, when set, names the values of Packet.Ident; every EPB's
	// opt_comment gives them.
	IdentNames []string

	// SessionComment is the comment of the section header (Session.Comment).
	// A merge takes it from its inputs, if they agree on one.
	SessionComment string

	// epbOptions says that EPBs can have options, which gopacket's NgWriter
	// cannot write, so every layout uses the fast writer.
	epbOptions bool
}

// linkTypeOrDefault resolves the zero value to Ethernet.
func (c Config) linkTypeOrDefault() layers.LinkType {
	if c.LinkType == 0 {
		return layers.LinkTypeEthernet
	}
	return c.LinkType
}

// Writer writes captured packets in pcapng format.
type Writer struct {
	cfg        Config
	pcapWriter *pcapgo.NgWriter
	fastWriter *FastNgWriter // default for non-fexit; env BPF_NINJA_FAST_PCAPNG=0 falls back to pcapWriter
	bufWriter  *bufio.Writer // non-nil only when wrapping an *os.File
	file       *os.File      // non-nil only when writing to a file (not stdout)
	actionToID map[uint32]int
	nameToID   map[string]int // exit mode: interface name → id, for the shard merge
	entryID    int            // multi-point: interface id of entry records

	flushStop chan struct{}
	flushDone chan struct{}
	flushMu   sync.Mutex
	failure   error // first write/flush failure; protected by flushMu
	closed    bool
	closeOnce sync.Once
	closeErr  error
	// lastBatchBytes is the on-disk size the last WriteBatch emitted, read by
	// byte-cap accounting so a record comment is rendered only once.
	lastBatchBytes uint64
	// comment is the reusable render buffer for hook record comments.
	comment []byte
}

// NewWriter creates a pcapng writer. If path is empty, writes to stdout.
// In exit mode (cfg.IsFexit), creates one pcapng interface per verdict in
// cfg.Actions so that Wireshark displays the verdict as the interface name.
func NewWriter(path string, cfg Config) (*Writer, error) {
	if len(cfg.Hooks) > 0 && (cfg.MultiPoint || cfg.IsFexit) {
		return nil, fmt.Errorf("hook layout needs no verdict layout")
	}
	if len(cfg.Records) > 0 && len(cfg.Records) != len(cfg.Hooks) {
		return nil, fmt.Errorf("record layouts need one entry per hook")
	}
	if cfg.MultiPoint {
		cfg.IsFexit = true
	}
	if len(cfg.IdentNames) > 0 {
		cfg.epbOptions = true
	}
	if cfg.IsFexit && len(cfg.Actions) == 0 {
		return nil, fmt.Errorf("exit-mode writer needs at least one action interface (Config.Actions)")
	}
	var dest io.Writer
	w := &Writer{cfg: cfg}

	if path != "" {
		f, err := os.Create(path)
		if err != nil {
			return nil, fmt.Errorf("creating pcap file: %w", err)
		}
		w.file = f
		w.bufWriter = bufio.NewWriterSize(f, fileBufSize)
		dest = w.bufWriter
	} else {
		dest = os.Stdout
	}

	var err error
	// FastNgWriter is the default hot-path writer (~18% faster per packet
	// than gopacket's NgWriter, benchmarked); it emits packet-equivalent
	// pcap-ng (see TestFastNgWriterEquivalent). Exit mode uses the gopacket
	// writer for its per-action interfaces, unless its EPBs have options. Set
	// BPF_NINJA_FAST_PCAPNG=0 to force the gopacket writer where there are
	// no options.
	useFast := cfg.epbOptions || os.Getenv("BPF_NINJA_FAST_PCAPNG") != "0"
	if len(cfg.Hooks) > 0 {
		err = w.initHooks(dest)
	} else if cfg.MultiPoint || cfg.IsFexit && cfg.epbOptions {
		err = w.initVerdicts(dest)
	} else if cfg.IsFexit {
		err = w.initExitMode(dest)
	} else if useFast {
		w.fastWriter, err = NewFastNgWriterComment(dest, cfg.linkTypeOrDefault(), cfg.SessionComment)
	} else {
		intf := pcapgo.DefaultNgInterface
		intf.LinkType = cfg.linkTypeOrDefault()
		w.pcapWriter, err = pcapgo.NewNgWriterInterface(dest, intf, w.ngOptions())
	}
	if err != nil {
		if w.file != nil {
			if cerr := w.file.Close(); cerr != nil {
				err = fmt.Errorf("%w (also failed to close file: %v)", err, cerr)
			}
		}
		return nil, fmt.Errorf("creating pcap writer: %w", err)
	}

	if path == "" {
		w.startStdoutFlusher()
	}

	return w, nil
}

// initHooks uses the same opaque id option as gated capture, with a stable
// interface table across shards. Site ids are local to this capture, not ELF PCs.
func (w *Writer) initHooks(dest io.Writer) error {
	fw := &FastNgWriter{w: dest, linkType: uint16(w.cfg.linkTypeOrDefault())}
	if err := fw.writeSHB(w.cfg.SessionComment); err != nil {
		return err
	}
	if len(w.cfg.Hooks) > 255 {
		return fmt.Errorf("hook layout needs 1..255 hooks, got %d", len(w.cfg.Hooks))
	}
	seen := map[string]bool{}
	for i, name := range w.cfg.Hooks {
		if name == "" || seen[name] {
			return fmt.Errorf("empty or duplicate hook name %q", name)
		}
		seen[name] = true
		if err := fw.writeIDBDescription(fw.linkType, name, fmt.Sprintf("%s%d", hookDescriptionPrefix, i+1)); err != nil {
			return err
		}
		fw.nIfaces++
	}
	w.fastWriter = fw
	return nil
}

// initExitMode creates one pcapng interface per verdict in cfg.Actions
// (e.g. xdp:ABORTED..xdp:REDIRECT, or tc:TC_ACT_UNSPEC..tc:TC_ACT_TRAP).
func (w *Writer) initExitMode(dest io.Writer) error {
	actions := w.cfg.Actions
	pw, err := pcapgo.NewNgWriterInterface(dest, w.ngInterface(actions[0].Name), w.ngOptions())
	if err != nil {
		return err
	}

	w.actionToID = map[uint32]int{actions[0].Value: 0}
	w.nameToID = map[string]int{actions[0].Name: 0}
	for _, a := range actions[1:] {
		id, err := pw.AddInterface(w.ngInterface(a.Name))
		if err != nil {
			return err
		}
		w.actionToID[a.Value] = id
		w.nameToID[a.Name] = id
	}

	w.pcapWriter = pw
	return nil
}

// initVerdicts creates the verdict interfaces, and an entry interface in the
// multi-point layout, on the fast writer: gopacket's NgWriter cannot emit
// EPB options such as the pairing id.
func (w *Writer) initVerdicts(dest io.Writer) error {
	names := make([]string, 0, len(w.cfg.Actions)+1)
	w.actionToID = map[uint32]int{}
	w.nameToID = map[string]int{}
	for i, a := range w.cfg.Actions {
		names = append(names, a.Name)
		w.actionToID[a.Value] = i
		w.nameToID[a.Name] = i
	}
	if w.cfg.MultiPoint {
		entryName := w.cfg.HookName + ":entry"
		names = append(names, entryName)
		w.entryID = len(names) - 1
		w.nameToID[entryName] = w.entryID
	}
	fw := &FastNgWriter{w: dest, linkType: uint16(w.cfg.linkTypeOrDefault())}
	if err := fw.writeSHB(w.cfg.SessionComment); err != nil {
		return err
	}
	for _, n := range names {
		if _, err := fw.AddInterface(n); err != nil {
			return err
		}
	}
	w.fastWriter = fw
	return nil
}

// addInterface appends a named interface on whichever writer is active.
func (w *Writer) addInterface(name string) (int, error) {
	if w.fastWriter != nil {
		return w.fastWriter.AddInterface(name)
	}
	return w.pcapWriter.AddInterface(w.ngInterface(name))
}

// EPBSize is the on-disk size of one record this writer emits for a
// packet of caplen bytes: multi-point and hook layouts add the epb_packetid
// option to every EPB. Byte-cap accounting uses it.
func (w *Writer) EPBSize(caplen int) int {
	if w.cfg.MultiPoint || len(w.cfg.Hooks) > 0 {
		return EPBSizeID(caplen)
	}
	return EPBSize(caplen)
}

// ifaceIDForPacket routes a record to its interface: entry records to
// the entry interface in multi-point mode, everything else by verdict.
func (w *Writer) ifaceIDForPacket(pkt *capture.Packet) int {
	if w.cfg.MultiPoint && pkt.Mode == 0 {
		return w.entryID
	}
	return w.ifaceIDForAction(pkt.Action)
}

// ngInterface builds the pcap-ng interface block shared by every
// exit-mode interface: same link type, only the name differs.
func (w *Writer) ngInterface(name string) pcapgo.NgInterface {
	return pcapgo.NgInterface{
		Name:                name,
		LinkType:            w.cfg.linkTypeOrDefault(),
		TimestampResolution: 9,
		SnapLength:          0,
		OS:                  runtime.GOOS,
	}
}

// ngOptions is the section header gopacket's writer starts a file with.
func (w *Writer) ngOptions() pcapgo.NgWriterOptions {
	options := pcapgo.DefaultNgWriterOptions
	options.SectionInfo.Comment = w.cfg.SessionComment
	return options
}

// ifaceIDForAction maps a verdict value to its pcap-ng interface id,
// lazily adding a "<hook>:UNKNOWN(<n>)" interface for verdicts outside
// the configured set (e.g. cgroup-skb egress congestion codes) so no
// packet is ever silently attributed to the wrong verdict. A failed interface
// write is retained as a terminal error and prevents further packet writes.
func (w *Writer) ifaceIDForAction(action uint32) int {
	if w.cfg.CollapseNonZeroAction && action != 0 && !w.cfg.RawReturn {
		action = 1
	}
	if id, ok := w.actionToID[action]; ok {
		return id
	}
	prefix := w.cfg.HookName
	if prefix == "" {
		prefix = "verdict"
	}
	name := fmt.Sprintf("%s:UNKNOWN(%d)", prefix, int32(action))
	if w.cfg.RawReturn {
		name = fmt.Sprintf("return:0x%08x", action)
	}
	id, err := w.addInterface(name)
	if err != nil {
		_ = w.remember(err)
		id = 0
	}
	w.actionToID[action] = id
	w.nameToID[name] = id
	return id
}

// ifaceIDByName maps an interface name to this writer's interface id,
// lazily adding it when unseen. Used by the shard merge, which matches
// interfaces by name rather than by verdict value (shards may carry
// lazily-added unknown-verdict interfaces at arbitrary indices).
func (w *Writer) ifaceIDByName(name string) int {
	if id, ok := w.nameToID[name]; ok {
		return id
	}
	id, err := w.addInterface(name)
	if err != nil {
		_ = w.remember(err)
		id = 0
	}
	w.nameToID[name] = id
	return id
}

// Write outputs a captured packet.
func (w *Writer) Write(pkt capture.Packet) error {
	return w.WriteBatch([]capture.Packet{pkt})
}

// writeMerged writes one packet of a shard to an explicit pcap-ng interface
// id, bypassing the verdict→interface mapping, with the options it had there.
// Only the shard merge uses this (it resolves interfaces by name via
// ifaceIDByName), on a Writer whose Config.epbOptions is set.
func (w *Writer) writeMerged(it mergeItem, ifaceID int) (err error) {
	w.flushMu.Lock()
	defer w.flushMu.Unlock()
	defer func() { err = w.remember(err) }()
	if w.failure != nil {
		return w.failure
	}
	if w.closed {
		return os.ErrClosed
	}
	return w.fastWriter.writeOptions(it.ts, it.data, it.origLen, ifaceID, it.options)
}

// WriteBatch writes multiple packets in one call.
func (w *Writer) WriteBatch(pkts []capture.Packet) (err error) {
	if len(pkts) == 0 {
		return nil
	}
	// One lock for the whole batch: mutual exclusion with the
	// periodic flusher; uncontended for writers with no flusher.
	w.flushMu.Lock()
	defer w.flushMu.Unlock()
	defer func() { err = w.remember(err) }()
	if w.failure != nil {
		return w.failure
	}
	if w.closed {
		return os.ErrClosed
	}
	switch {
	case w.fastWriter == nil:
		return w.writeGopacketBatch(pkts)
	case len(w.cfg.Hooks) > 0:
		return w.writeHookBatch(pkts)
	case len(w.cfg.IdentNames) > 0:
		return w.writeIdentBatch(pkts)
	case w.cfg.MultiPoint:
		return w.writeMultiPointBatch(pkts)
	default:
		return w.writePlainBatch(pkts)
	}
}

// writeHookBatch writes a batch in the hook layout: every record on its
// site's interface, with its packet id and its record block as the comment.
// A record of an unknown site, or without the packet id the capture
// requires, fails the batch.
func (w *Writer) writeHookBatch(pkts []capture.Packet) error {
	var batchBytes uint64
	for i := range pkts {
		p := &pkts[i]
		if p.SiteID == 0 || int(p.SiteID) > len(w.cfg.Hooks) || (p.PacketID == 0 && !w.cfg.NoRunIDs) {
			return w.failBatch(fmt.Errorf("invalid hook record: site_id=%d packet_id=%d", p.SiteID, p.PacketID))
		}
		comment, cerr := w.recordComment(p)
		if cerr != nil {
			return w.failBatch(cerr)
		}
		if err := w.fastWriter.WriteHookPacket(p.Timestamp, p.Data, p.OrigLen, int(p.SiteID)-1, p.PacketID, comment); err != nil {
			return w.failBatch(err)
		}
		batchBytes += uint64(HookEPBSize(len(p.Data), p.PacketID != 0, len(comment)))
	}
	w.lastBatchBytes = batchBytes
	return nil
}

// writeMultiPointBatch writes a batch in the multi-point layout: every
// record on its entry or verdict interface, with its packet id.
func (w *Writer) writeMultiPointBatch(pkts []capture.Packet) error {
	var batchBytes uint64
	for i := range pkts {
		p := &pkts[i]
		ifaceID := w.ifaceIDForPacket(p)
		if w.failure != nil {
			return w.failBatch(w.failure)
		}
		if err := w.fastWriter.WritePacketID(p.Timestamp, p.Data, p.OrigLen, ifaceID, p.PacketID); err != nil {
			return w.failBatch(err)
		}
		batchBytes += uint64(EPBSizeID(len(p.Data)))
	}
	w.lastBatchBytes = batchBytes
	return nil
}

// writeIdentBatch writes a batch in the plain, exit or multi-point layout
// with the ident of every packet in its comment.
func (w *Writer) writeIdentBatch(pkts []capture.Packet) error {
	var batchBytes uint64
	for i := range pkts {
		p := &pkts[i]
		ifaceID := 0
		if w.cfg.IsFexit {
			ifaceID = w.ifaceIDForPacket(p)
			if w.failure != nil {
				return w.failBatch(w.failure)
			}
		}
		w.comment = w.appendIdent(w.comment[:0], p)
		if err := w.fastWriter.WriteHookPacket(p.Timestamp, p.Data, p.OrigLen, ifaceID, p.PacketID, w.comment); err != nil {
			return w.failBatch(err)
		}
		batchBytes += uint64(HookEPBSize(len(p.Data), p.PacketID != 0, len(w.comment)))
	}
	w.lastBatchBytes = batchBytes
	return nil
}

// writePlainBatch writes a batch on the fast writer's single interface.
func (w *Writer) writePlainBatch(pkts []capture.Packet) error {
	var batchBytes uint64
	for i := range pkts {
		p := &pkts[i]
		if err := w.fastWriter.WritePacket(p.Timestamp, p.Data, p.OrigLen); err != nil {
			return w.failBatch(err)
		}
		batchBytes += uint64(EPBSize(len(p.Data)))
	}
	w.lastBatchBytes = batchBytes
	return nil
}

// writeGopacketBatch writes a batch through gopacket's NgWriter: on
// interface 0, or in exit mode on each packet's verdict interface.
func (w *Writer) writeGopacketBatch(pkts []capture.Packet) error {
	var ci gopacket.CaptureInfo
	w.lastBatchBytes = 0
	for i := range pkts {
		p := &pkts[i]
		ci.Timestamp = p.Timestamp
		ci.CaptureLength = len(p.Data)
		ci.Length = int(origLength(p.Data, p.OrigLen))
		ci.InterfaceIndex = 0
		if w.actionToID != nil {
			ci.InterfaceIndex = w.ifaceIDForAction(p.Action)
			if w.failure != nil {
				return w.failure
			}
		}
		if err := w.pcapWriter.WritePacket(ci, p.Data); err != nil {
			return fmt.Errorf("writing pcap packet: %w", err)
		}
		w.lastBatchBytes += uint64(EPBSize(len(p.Data)))
	}
	return nil
}

// LastBatchBytes is the on-disk size the most recent WriteBatch emitted.
func (w *Writer) LastBatchBytes() uint64 { return w.lastBatchBytes }

// failBatch flushes the records already written (so the shard file stays a
// readable, mergeable prefix) and returns err; remember records it. A flush
// that fails with err itself (bufio keeps a failed write's error) is not
// reported twice.
func (w *Writer) failBatch(err error) error {
	if w.bufWriter != nil {
		if ferr := w.bufWriter.Flush(); ferr != nil && !errors.Is(err, ferr) {
			err = errors.Join(err, ferr)
		}
	}
	return err
}

// Flush forces both the pcapng inner buffer and (when present) the
// outer file bufio to drain to the underlying io.Writer / file.
// Safe to call concurrently with the stdout flusher goroutine.
// remember is called with flushMu held. A failed buffered write is terminal:
// retrying after Close cannot recover bytes discarded by the underlying writer.
func (w *Writer) remember(err error) error {
	if w.failure == nil && err != nil {
		w.failure = err
		if w.cfg.OnError != nil {
			w.cfg.OnError(err)
		}
	}
	return w.failure
}

func (w *Writer) Flush() error {
	w.flushMu.Lock()
	defer w.flushMu.Unlock()
	if w.closed {
		return w.closeErr
	}
	return w.flushLocked()
}

func (w *Writer) flushLocked() error {
	if w.failure != nil {
		return w.failure
	}
	if w.pcapWriter != nil {
		if err := w.pcapWriter.Flush(); err != nil {
			return w.remember(err)
		}
	}
	if w.bufWriter != nil {
		return w.remember(w.bufWriter.Flush())
	}
	return nil
}

// Close returns the same result on every call, including concurrent callers.
func (w *Writer) Close() error {
	w.closeOnce.Do(func() {
		if w.flushStop != nil {
			close(w.flushStop)
			<-w.flushDone
		}
		w.flushMu.Lock()
		defer w.flushMu.Unlock()
		err := w.flushLocked()
		if w.file != nil {
			err = errors.Join(err, w.file.Close())
		}
		w.closeErr = err
		w.closed = true
	})
	return w.closeErr
}

// startStdoutFlusher starts a background goroutine that calls Flush()
// every stdoutFlushInterval. Pipe consumers (e.g.
// `bpf-ninja ... | tcpdump -r -`) need to see data before the
// pcapgo bufio fills, otherwise they appear stuck.
func (w *Writer) startStdoutFlusher() {
	w.startFlusher(stdoutFlushInterval)
}

// EnablePeriodicFlush starts a background flusher on a file writer so its
// on-disk pcap-ng stays current within interval — a reader can copy or tail
// the file mid-capture and, once writes to it stop, it is complete after at
// most one interval. No-op if a flusher is already running (stdout writers
// start one in NewWriter).
func (w *Writer) EnablePeriodicFlush(interval time.Duration) {
	if w.flushStop != nil {
		return
	}
	w.startFlusher(interval)
}

// startFlusher runs a ticker goroutine that Flush()es every interval until
// Close stops it. Flush holds flushMu, so it never races the writes.
func (w *Writer) startFlusher(interval time.Duration) {
	w.flushStop = make(chan struct{})
	w.flushDone = make(chan struct{})
	go func() {
		defer close(w.flushDone)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-w.flushStop:
				return
			case <-ticker.C:
				if w.Flush() != nil {
					return
				}
			}
		}
	}()
}
