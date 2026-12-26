package output

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/google/gopacket/pcapgo"
)

// Session is what a capture file says about the run that wrote it, beside
// the packets: which clock its timestamps come from and which programs it
// observed. Every layout writes it as the comment of the section header.
type Session struct {
	Clock Clock
	// WallOffsetNs is what the capture added to CLOCK_MONOTONIC to get its
	// timestamps. Only for ClockMonotonic.
	WallOffsetNs uint64
	Programs     []SessionProgram
}

// SessionProgram is one (program, function) pair the capture attached to.
type SessionProgram struct {
	// SiteID is the pair's site_id in the hook layout, 0 in the others.
	SiteID int
	ID     uint32
	Hook   string
	// Name is the program's entry function, Func the observed one.
	Name, Func string
}

// Clock names the source of a capture's timestamps.
type Clock string

const (
	// ClockMonotonic: bpf_ktime_get_ns in the probe, plus a constant.
	ClockMonotonic Clock = "monotonic"
	// ClockReader: the wall clock when the reader read the record.
	ClockReader Clock = "reader"
	// ClockRxHWTS: the NIC's receive timestamp.
	ClockRxHWTS Clock = "rx-hwts"
)

const (
	sessionCommentPrefix = "bpf-ninja capture\n"
	maxSessionComment    = 65535 // the length of a pcapng option is a u16
)

// Comment renders s as lines of KEY=VALUE pairs:
//
//	bpf-ninja capture
//	clock=monotonic wall_offset_ns=1798324662360022550
//	program id=42 hook=xdp name=xdp_entry func=xdp_entry
//
// Programs that do not fit in a pcapng option are counted instead.
func (s Session) Comment() string {
	var b strings.Builder
	b.WriteString(sessionCommentPrefix)
	fmt.Fprintf(&b, "clock=%s", s.Clock)
	if s.Clock == ClockMonotonic {
		fmt.Fprintf(&b, " wall_offset_ns=%d", s.WallOffsetNs)
	}
	for i, p := range s.Programs {
		line := "\nprogram " + p.String()
		if b.Len()+len(line) > maxSessionComment-len("\nprograms_omitted=4294967295") {
			fmt.Fprintf(&b, "\nprograms_omitted=%d", len(s.Programs)-i)
			break
		}
		b.WriteString(line)
	}
	return b.String()
}

func (p SessionProgram) String() string {
	s := fmt.Sprintf("id=%d hook=%s name=%s func=%s", p.ID, p.Hook, p.Name, p.Func)
	if p.SiteID > 0 {
		return fmt.Sprintf("site_id=%d %s", p.SiteID, s)
	}
	return s
}

// sessionCommentOf returns the session comment of the first of paths that
// exists, for a merge that was not told the run's own. An input without one,
// or one another tool wrote, gives "".
func sessionCommentOf(paths []string) string {
	for _, path := range paths {
		comment, err := readSessionComment(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "" // the merge itself reports a damaged input
		}
		return comment
	}
	return ""
}

func readSessionComment(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	// NgReader can panic on a malformed interface block, which it reads here.
	if err := validatePcapBlocks(f); err != nil {
		return "", err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	r, err := pcapgo.NewNgReader(f, pcapgo.DefaultNgReaderOptions)
	if err != nil {
		return "", err
	}
	comment := r.SectionInfo().Comment
	if !strings.HasPrefix(comment, sessionCommentPrefix) {
		return "", nil
	}
	return comment, nil
}
