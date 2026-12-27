package output

import (
	"bufio"
	"bytes"
	"container/heap"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// Hook shards have a fixed, identical interface table. Preserve complete EPBs,
// including packet ids, instead of passing them through NgReader (which drops
// EPB options). Only this writer's little-endian, nanosecond layout is accepted.
const (
	hookDescriptionPrefix = "bpf-ninja capture site_id="
	maxHookBlockSize      = 1 << 20
	hookEPBHeaderSize     = 28
)

// detectHookLayout takes the hook table from the first shard when the
// caller supplied none. checkHookHeader checks every table against it.
func (in *mergeInputs) detectHookLayout(cfg *Config) error {
	for i, r := range in.shards {
		first, err := r.Interface(0)
		if err != nil {
			return err
		}
		hook := strings.HasPrefix(first.Description, hookDescriptionPrefix)
		if i > 0 && hook != (len(cfg.Hooks) > 0) {
			return fmt.Errorf("cannot merge legacy and hook capture shards (%s)", in.files[i].Name())
		}
		if !hook || i > 0 {
			continue
		}
		// NgReader reads the remaining interfaces on the first packet.
		if _, _, err := r.ReadPacketData(); err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		cfg.LinkType = first.LinkType
		for j := range r.NInterfaces() {
			intf, err := r.Interface(j)
			if err != nil {
				return err
			}
			cfg.Hooks = append(cfg.Hooks, intf.Name)
		}
	}
	return nil
}

// readHookBlock bounds allocation to one MiB, including headers and options. A malformed/truncated shard remains available on failure.
func readHookBlock(r io.Reader) ([]byte, error) {
	var hdr [8]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.LittleEndian.Uint32(hdr[4:]))
	if n < 12 || n%4 != 0 || n > maxHookBlockSize {
		return nil, fmt.Errorf("invalid hook block length %d", n)
	}
	b := make([]byte, n)
	copy(b, hdr[:])
	if _, err := io.ReadFull(r, b[8:]); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	if binary.LittleEndian.Uint32(b[n-4:]) != uint32(n) {
		return nil, fmt.Errorf("hook block lengths disagree")
	}
	return b, nil
}

// checkHookHeader reads the section header and the interface table of a hook
// shard. The table has to be the one in want, the header of the merged file.
// The section comments can differ: a merge of two runs has none.
func checkHookHeader(r io.Reader, want []byte) (string, error) {
	section, err := readHookBlock(r)
	if err != nil {
		return "", fmt.Errorf("header: %w", err)
	}
	if len(section) < 28 || binary.LittleEndian.Uint32(section) != blkSHB {
		return "", errors.New("invalid hook section header")
	}
	table := want[binary.LittleEndian.Uint32(want[4:]):]
	got := make([]byte, len(table))
	if _, err := io.ReadFull(r, got); err != nil {
		return "", fmt.Errorf("header: %w", err)
	}
	if !bytes.Equal(section[8:24], want[8:24]) || !bytes.Equal(got, table) {
		return "", errors.New("interface table differs")
	}
	var comment string
	err = validatePcapOptions(section[24:len(section)-4], binary.LittleEndian, func(code uint16, value []byte) error {
		if code == epbOptComment {
			comment = string(value)
		}
		return nil
	})
	return comment, err
}

func mergeHookFiles(files []*os.File, outPath string, cfg Config) (err error) {
	var header bytes.Buffer
	w := &Writer{cfg: cfg}
	if err := w.initHooks(&header); err != nil {
		return err
	}
	table := header.Bytes()[binary.LittleEndian.Uint32(header.Bytes()[4:]):]
	var readers []*bufio.Reader
	for i, f := range files {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		r := bufio.NewReaderSize(f, 64<<10)
		comment, err := checkHookHeader(r, header.Bytes())
		if err != nil {
			return fmt.Errorf("hook shard %s %w", f.Name(), err)
		}
		cfg.SessionComment = commonSession(cfg.SessionComment, comment, i == 0)
		readers = append(readers, r)
	}
	out, err := os.Create(outPath + ".merging")
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(outPath + ".merging")
		}
		if out != nil {
			err = errors.Join(err, out.Close())
		}
	}()
	dest := bufio.NewWriterSize(out, fileBufSize)
	if err := (&FastNgWriter{w: dest}).writeSHB(cfg.SessionComment); err != nil {
		return err
	}
	if _, err := dest.Write(table); err != nil {
		return err
	}
	// runIDs latches on the first EPB whether these shards carry epb_packetid;
	// every later EPB must agree, so a file cannot mix the two shapes.
	var runIDs *bool
	next := func(i int) (mergeItem, error) {
		b, err := readHookBlock(readers[i])
		if err != nil {
			return mergeItem{}, err
		}
		if binary.LittleEndian.Uint32(b) != blkEPB || len(b) < EPBSize(0) {
			return mergeItem{}, fmt.Errorf("expected hook EPB")
		}
		iface := binary.LittleEndian.Uint32(b[8:])
		caplen := int(binary.LittleEndian.Uint32(b[20:]))
		if int(iface) >= len(cfg.Hooks) || caplen > 65535 || len(b) < EPBSize(caplen) {
			return mergeItem{}, fmt.Errorf("invalid hook EPB interface or length")
		}
		hasID, err := checkHookOptions(b[hookEPBHeaderSize+(caplen+3)&^3 : len(b)-4])
		if err != nil {
			return mergeItem{}, err
		}
		if runIDs == nil {
			runIDs = &hasID
		} else if *runIDs != hasID {
			return mergeItem{}, fmt.Errorf("hook EPB epb_packetid presence changes mid-stream")
		}
		ts := uint64(binary.LittleEndian.Uint32(b[12:]))<<32 | uint64(binary.LittleEndian.Uint32(b[16:]))
		return mergeItem{ts: time.Unix(0, int64(ts)), block: b, idx: i}, nil
	}
	h := &mergeHeap{}
	for i := range readers {
		it, err := next(i)
		if err == nil {
			heap.Push(h, it)
		} else if !errors.Is(err, io.EOF) {
			return fmt.Errorf("reading hook shard %s: %w", files[i].Name(), err)
		}
	}
	for h.Len() > 0 {
		it := heap.Pop(h).(mergeItem)
		if _, err := dest.Write(it.block); err != nil {
			return err
		}
		n, err := next(it.idx)
		if err == nil {
			heap.Push(h, n)
		} else if !errors.Is(err, io.EOF) {
			return fmt.Errorf("reading hook shard %s: %w", files[it.idx].Name(), err)
		}
	}
	if err := dest.Flush(); err != nil {
		return err
	}
	if err := out.Close(); err != nil {
		out = nil
		return err
	}
	out = nil
	if err := os.Rename(outPath+".merging", outPath); err != nil {
		return err
	}
	committed = true
	return nil
}

// checkHookOptions parses the options WriteHookPacket writes — an optional
// epb_packetid (nonzero), then an optional opt_comment (non-empty), ended by
// opt_endofopt — and reports whether an epb_packetid was present. Each option
// appears at most once and in that order; any other shape is an error naming
// the offending option. An empty region means no options at all.
func checkHookOptions(o []byte) (hasID bool, err error) {
	if len(o) == 0 {
		return false, nil
	}
	var seen hookOptions
	var sawEnd bool
	for pos := 0; pos < len(o); {
		if len(o)-pos < 4 {
			return false, fmt.Errorf("truncated hook EPB option header")
		}
		code, n := binary.LittleEndian.Uint16(o[pos:]), int(binary.LittleEndian.Uint16(o[pos+2:]))
		pos += 4
		if code == optEndOfOpt {
			if n != 0 {
				return false, fmt.Errorf("opt_endofopt has length %d", n)
			}
			sawEnd = true
			break
		}
		if pos+n > len(o) {
			return false, fmt.Errorf("hook EPB option %d overruns the block", code)
		}
		if err := seen.add(code, o[pos:pos+n]); err != nil {
			return false, err
		}
		pos += (n + 3) &^ 3
	}
	if !sawEnd {
		return false, fmt.Errorf("hook EPB options missing opt_endofopt")
	}
	return seen.packetID, nil
}

// hookOptions is which of a hook EPB's options checkHookOptions has passed.
type hookOptions struct {
	packetID, comment bool
}

// add checks the option code with value val against the ones before it:
// each at most once, the epb_packetid first.
func (s *hookOptions) add(code uint16, val []byte) error {
	switch code {
	case epbOptPacketID:
		if s.packetID {
			return fmt.Errorf("duplicate epb_packetid")
		}
		if s.comment {
			return fmt.Errorf("epb_packetid after opt_comment")
		}
		if len(val) != 8 || binary.LittleEndian.Uint64(val) == 0 {
			return fmt.Errorf("invalid epb_packetid")
		}
		s.packetID = true
	case epbOptComment:
		if s.comment {
			return fmt.Errorf("duplicate opt_comment")
		}
		if len(val) == 0 {
			return fmt.Errorf("empty opt_comment")
		}
		s.comment = true
	default:
		return fmt.Errorf("unexpected hook EPB option %d", code)
	}
	return nil
}
