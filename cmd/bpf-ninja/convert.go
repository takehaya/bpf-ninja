// bpf-ninja convert: offline converter for the --raw-dump output.
// Reads `*.W<offset>.cpu<N>.raw` files and emits a single pcap-ng via
// FastNgWriter. Records are streamed in per-file order; the BPF
// kernel timestamps make each per-CPU file strictly monotonic, and
// Wireshark / tshark re-sort across files on display.

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/urfave/cli/v3"

	"github.com/takehaya/bpf-ninja/internal/capture"
	"github.com/takehaya/bpf-ninja/internal/output"
)

func newConvertFlags() []cli.Flag {
	return []cli.Flag{
		&cli.StringSliceFlag{
			Name: "read", Aliases: []string{"r"},
			Usage: "input raw-dump file(s) or glob pattern(s) (e.g. 'out.W*.cpu*.raw')",
		},
		&cli.StringFlag{
			Name: "output", Aliases: []string{"o"},
			Usage: "output pcap-ng file path (default stdout)",
		},
	}
}

func newConvertCommand() *cli.Command {
	return &cli.Command{
		Name:  "convert",
		Usage: "convert raw-dump files to standard pcap-ng",
		Description: `Convert one or more --raw-dump output files into a standard
pcap-ng file that tcpdump / Wireshark / tshark can read directly.

Examples:
  bpf-ninja convert -r 'session.W*.cpu*.raw' -o session.pcapng
  bpf-ninja convert -r in.cpu0.raw -r in.cpu1.raw -o out.pcapng
  bpf-ninja convert -r 'session.W*.cpu*.raw'   # to stdout`,
		Flags:  newConvertFlags(),
		Action: runConvert,
	}
}

func runConvert(ctx context.Context, cmd *cli.Command) error {
	patterns := cmd.StringSlice("read")
	if len(patterns) == 0 {
		return fmt.Errorf("--read/-r required")
	}
	outputPath := cmd.String("output")

	var files []string
	seen := map[string]bool{}
	for _, p := range patterns {
		matches, err := filepath.Glob(p)
		if err != nil {
			return fmt.Errorf("glob %q: %w", p, err)
		}
		if len(matches) == 0 {
			matches = []string{p}
		}
		for _, m := range matches {
			if seen[m] {
				continue
			}
			seen[m] = true
			files = append(files, m)
		}
	}
	if len(files) == 0 {
		return fmt.Errorf("no input files matched")
	}

	var sink io.Writer
	var sinkCloser io.Closer
	if outputPath == "" {
		sink = os.Stdout
	} else {
		f, err := os.Create(outputPath)
		if err != nil {
			return fmt.Errorf("creating output: %w", err)
		}
		sink = f
		sinkCloser = f
	}
	if sinkCloser != nil {
		defer func() { _ = sinkCloser.Close() }()
	}
	bw := bufio.NewWriterSize(sink, 1<<20)
	defer func() { _ = bw.Flush() }()

	// Raw dumps carry no hook identity in their header today, so the
	// offline convert always renders Ethernet framing (all raw-dump
	// capable hooks are L2 hooks).
	fastW, err := output.NewFastNgWriter(bw, layers.LinkTypeEthernet, rawDumpSession(files))
	if err != nil {
		return fmt.Errorf("creating pcap-ng writer: %w", err)
	}

	totalRecords := 0
	for _, path := range files {
		n, err := convertFile(path, fastW)
		if err != nil {
			return fmt.Errorf("converting %s: %w", path, err)
		}
		totalRecords += n
	}
	dest := outputPath
	if dest == "" {
		dest = "stdout"
	}
	fmt.Fprintf(os.Stderr, "converted %d records from %d file(s) → %s\n",
		totalRecords, len(files), dest)
	return nil
}

// rawDumpSession is the session comment for dumps that all come from one
// run, going by the offset in their headers, and "" otherwise. A dump of a
// run with --rx-hwts has the offset 0 and says nothing about its clock.
func rawDumpSession(files []string) string {
	var offset uint64
	for i, path := range files {
		got, err := rawDumpOffset(path)
		if err != nil || got == 0 || i > 0 && got != offset {
			return "" // convertFile reports a file it cannot read
		}
		offset = got
	}
	return output.SessionComment(fmt.Sprintf("clock=monotonic wall_offset_ns=%d", offset), nil)
}

// rawDumpOffset reads the wall offset from the header of a raw dump.
func rawDumpOffset(path string) (uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	hdr := make([]byte, output.RawDumpHeaderSize)
	if _, err := io.ReadFull(f, hdr); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(hdr[20:28]), nil
}

// convertFile reads one raw-dump file and emits each record as an
// EPB via fastW. Returns the number of records emitted.
func convertFile(path string, fastW *output.FastNgWriter) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	br := bufio.NewReaderSize(f, 1<<20)

	hdr := make([]byte, output.RawDumpHeaderSize)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return 0, fmt.Errorf("reading header: %w", err)
	}
	meta := make([]byte, capture.MetadataSize)
	switch {
	case bytes.Equal(hdr[0:16], output.RawDumpMagic):
	case bytes.HasPrefix(hdr[0:16], []byte("XNINJA-RAW-V2")):
		meta = meta[:capture.OffsetOrigLen] // 28-byte metadata (0.26 to 0.32) without orig_len: written as uncut
	case bytes.HasPrefix(hdr[0:16], []byte("XNINJA-RAW-V1")):
		return 0, fmt.Errorf("raw dump is format V1 (20-byte record metadata); this build reads V2 and V3 — convert it with bpf-ninja 0.25 or earlier")
	default:
		return 0, fmt.Errorf("magic mismatch: got %q, want %q", hdr[0:16], output.RawDumpMagic)
	}
	if binary.BigEndian.Uint32(hdr[16:20]) != output.RawDumpEndianMagic {
		return 0, fmt.Errorf("endian magic mismatch (file produced on a different-endian host?)")
	}
	wallOffsetNs := binary.LittleEndian.Uint64(hdr[20:28])

	var data []byte
	count := 0
	for {
		if _, err := io.ReadFull(br, meta); err != nil {
			if err == io.EOF {
				break
			}
			return count, fmt.Errorf("reading record metadata: %w", err)
		}
		kernelTs := capture.RecordKernelTs(meta)
		caplen := capture.RecordCapLen(meta)
		if cap(data) < int(caplen) {
			data = make([]byte, caplen)
		} else {
			data = data[:caplen]
		}
		if caplen > 0 {
			if _, err := io.ReadFull(br, data); err != nil {
				return count, fmt.Errorf("reading record data: %w", err)
			}
		}
		var origLen uint32
		if len(meta) == capture.MetadataSize {
			origLen = capture.RecordOrigLen(meta)
		}
		ts := time.Unix(0, int64(kernelTs+wallOffsetNs))
		if err := fastW.WritePacket(ts, data, origLen); err != nil {
			return count, fmt.Errorf("writing EPB: %w", err)
		}
		count++
	}
	return count, nil
}
