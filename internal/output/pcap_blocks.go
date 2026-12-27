package output

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
)

const (
	blkPacket = 0x00000002
	blkSimple = 0x00000003
	blkISB    = 0x00000005

	idbOptIfFilter   = 11
	idbOptIfTsoffset = 14

	maxControlBlockSize = 1 << 20
)

// validatePcapBlocks counts sections and verifies framing and option bounds
// before a merge. NgReader can return io.EOF for both a clean end and a truncated
// packet/trailer, and its IDB and ISB parsers panic on out-of-range timestamp
// resolutions or short options.
func validatePcapBlocks(src io.Reader) (int, error) {
	sections := 0
	r := bufio.NewReaderSize(src, 64<<10)
	var order binary.ByteOrder
	var header [12]byte
	var trailer [4]byte
	for {
		_, err := io.ReadFull(r, header[:8])
		if err == io.EOF {
			return sections, nil
		}
		if err != nil {
			return 0, err
		}
		typ, used, err := readBlockOrder(r, &header, &order)
		if err != nil {
			return 0, err
		}
		if typ == blkSHB {
			sections++
		}
		n := order.Uint32(header[4:8])
		if n < used+4 || n%4 != 0 {
			return 0, fmt.Errorf("invalid pcap-ng block length %d", n)
		}
		if err := validateBlockBody(r, typ, n, used, order); err != nil {
			return 0, err
		}
		if _, err := io.ReadFull(r, trailer[:]); err != nil {
			return 0, fmt.Errorf("truncated pcap-ng trailer: %w", err)
		}
		if order.Uint32(trailer[:]) != n {
			return 0, fmt.Errorf("pcap-ng block lengths disagree")
		}
	}
}

func readBlockOrder(r io.Reader, header *[12]byte, order *binary.ByteOrder) (uint32, uint32, error) {
	if binary.LittleEndian.Uint32(header[:4]) == blkSHB {
		if _, err := io.ReadFull(r, header[8:]); err != nil {
			return 0, 0, err
		}
		switch binary.LittleEndian.Uint32(header[8:]) {
		case 0x1a2b3c4d:
			*order = binary.LittleEndian
		case 0x4d3c2b1a:
			*order = binary.BigEndian
		default:
			return 0, 0, fmt.Errorf("invalid pcap-ng byte-order magic")
		}
		return blkSHB, 12, nil
	}
	if *order == nil {
		return 0, 0, fmt.Errorf("pcap-ng input has no section header")
	}
	return (*order).Uint32(header[:4]), 8, nil
}

func validateBlockBody(r io.Reader, typ, n, used uint32, order binary.ByteOrder) error {
	bodyLen := n - used - 4
	switch typ {
	case blkSHB:
		return validateControlBlock(r, bodyLen, 12, order, nil)
	case blkIDB:
		return validateControlBlock(r, bodyLen, 8, order, validateIDBOption)
	case blkISB:
		return validateControlBlock(r, bodyLen, 12, order, validateISBOption)
	case blkEPB, blkPacket:
		return validatePacketBody(r, bodyLen, n, order)
	case blkSimple:
		if bodyLen < 4 {
			return fmt.Errorf("invalid pcap-ng block length %d", n)
		}
	}
	if _, err := io.CopyN(io.Discard, r, int64(bodyLen)); err != nil {
		return fmt.Errorf("truncated pcap-ng block: %w", err)
	}
	return nil
}

func validateControlBlock(r io.Reader, bodyLen, fixed uint32, order binary.ByteOrder, check func(uint16, []byte) error) error {
	if bodyLen < fixed || bodyLen > maxControlBlockSize {
		return fmt.Errorf("invalid pcap-ng control block body length %d", bodyLen)
	}
	body := make([]byte, bodyLen)
	if _, err := io.ReadFull(r, body); err != nil {
		return fmt.Errorf("truncated pcap-ng block: %w", err)
	}
	if fixed == 12 && check == nil && (order.Uint16(body[0:2]) != shbVersionMajor || order.Uint16(body[2:4]) != shbVersionMinor) {
		return nil
	}
	return validatePcapOptions(body[fixed:], order, check)
}

func validatePacketBody(r io.Reader, bodyLen, n uint32, order binary.ByteOrder) error {
	if bodyLen < 20 {
		return fmt.Errorf("invalid pcap-ng block length %d", n)
	}
	var hdr [20]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return fmt.Errorf("truncated pcap-ng block: %w", err)
	}
	if caplen := order.Uint32(hdr[12:16]); caplen > bodyLen-20 {
		return fmt.Errorf("pcap-ng capture length %d exceeds block", caplen)
	}
	if _, err := io.CopyN(io.Discard, r, int64(bodyLen-20)); err != nil {
		return fmt.Errorf("truncated pcap-ng block: %w", err)
	}
	return nil
}

func validatePcapOptions(opts []byte, order binary.ByteOrder, check func(uint16, []byte) error) error {
	for len(opts) > 0 {
		if len(opts) < 4 {
			return fmt.Errorf("truncated pcap-ng option header")
		}
		code := order.Uint16(opts[0:2])
		length := int(order.Uint16(opts[2:4]))
		opts = opts[4:]
		if code == optEndOfOpt {
			if length != 0 {
				return fmt.Errorf("pcap-ng opt_endofopt has length %d", length)
			}
			return nil
		}
		padded := (length + 3) &^ 3
		if padded > len(opts) {
			return fmt.Errorf("pcap-ng option %d overruns block", code)
		}
		if check != nil {
			if err := check(code, opts[:length]); err != nil {
				return err
			}
		}
		opts = opts[padded:]
	}
	return nil
}

func validateIDBOption(code uint16, val []byte) error {
	switch code {
	case idbOptIfTsresol:
		if len(val) != 1 {
			return fmt.Errorf("invalid pcap-ng if_tsresol length %d", len(val))
		}
		exp := val[0] & 0x7f
		if (val[0]&0x80 != 0 && exp >= 64) || (val[0]&0x80 == 0 && exp >= 20) {
			return fmt.Errorf("invalid pcap-ng if_tsresol %#x", val[0])
		}
	case idbOptIfFilter:
		if len(val) < 1 {
			return fmt.Errorf("invalid pcap-ng if_filter length %d", len(val))
		}
	case idbOptIfTsoffset:
		if len(val) != 8 {
			return fmt.Errorf("invalid pcap-ng if_tsoffset length %d", len(val))
		}
	}
	return nil
}

func validateISBOption(code uint16, val []byte) error {
	switch code {
	case 2, 3, 4, 5:
		if len(val) != 8 {
			return fmt.Errorf("invalid pcap-ng ISB option %d length %d", code, len(val))
		}
	}
	return nil
}
