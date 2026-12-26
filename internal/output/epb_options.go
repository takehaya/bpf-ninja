package output

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"os"
)

// epbOptions steps through the packet blocks of a pcap-ng file beside the
// NgReader that decodes them, and returns what NgReader drops: the options
// of each block. The file must have passed validatePcapBlocks.
type epbOptions struct {
	r     *bufio.Reader
	order binary.ByteOrder
	buf   []byte
}

// newEPBOptions reads f from its start, through a reader of its own so that
// the file offset NgReader uses stays untouched.
func newEPBOptions(f *os.File) *epbOptions {
	return &epbOptions{r: bufio.NewReaderSize(io.NewSectionReader(f, 0, math.MaxInt64), 64<<10)}
}

// next returns the options of the next packet block, opt_endofopt included,
// or nil when it has none. The bytes are valid until the next call. Only a
// little-endian section, the only kind this program writes, has its options
// returned: their values could not be copied as they are.
func (o *epbOptions) next() ([]byte, error) {
	for {
		var header [12]byte
		if _, err := io.ReadFull(o.r, header[:8]); err != nil {
			return nil, err
		}
		typ, used, err := readBlockOrder(o.r, &header, &o.order)
		if err != nil {
			return nil, err
		}
		n := o.order.Uint32(header[4:8])
		switch typ {
		case blkEPB:
			return o.options(int(n - used))
		case blkPacket, blkSimple:
			_, err := o.r.Discard(int(n - used))
			return nil, err
		}
		if _, err := o.r.Discard(int(n - used)); err != nil {
			return nil, err
		}
	}
}

// options reads the rest of an EPB, rest bytes with its trailer, and returns
// its option area.
func (o *epbOptions) options(rest int) ([]byte, error) {
	var fixed [20]byte
	if _, err := io.ReadFull(o.r, fixed[:]); err != nil {
		return nil, err
	}
	data := int(o.order.Uint32(fixed[12:16])+3) &^ 3
	size := rest - len(fixed) - data - 4
	if size <= 0 || o.order != binary.LittleEndian {
		_, err := o.r.Discard(rest - len(fixed))
		return nil, err
	}
	if size > maxControlBlockSize {
		return nil, fmt.Errorf("pcap-ng packet has %d bytes of options", size)
	}
	if _, err := o.r.Discard(data); err != nil {
		return nil, err
	}
	if cap(o.buf) < size {
		o.buf = make([]byte, size)
	}
	o.buf = o.buf[:size]
	if _, err := io.ReadFull(o.r, o.buf); err != nil {
		return nil, err
	}
	_, err := o.r.Discard(4) // the trailing length
	return o.buf, err
}
