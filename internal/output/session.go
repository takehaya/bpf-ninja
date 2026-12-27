package output

import (
	"fmt"
	"strings"
)

// sessionCommentPrefix starts the section comment of every capture file, so
// that a merge can tell it from a comment another tool wrote.
const sessionCommentPrefix = "bpf-ninja capture\n"

// SessionComment is the comment of a capture's section header: the clock
// line, then one "program ..." line per attached program, as many as fit in
// a pcapng option, with the count of the others after them:
//
//	bpf-ninja capture
//	clock=monotonic wall_offset_ns=1798324662360022550
//	program id=42 hook=xdp name=xdp_entry func=xdp_entry
func SessionComment(clock string, programs []string) string {
	const room = 65535 - len("\nprograms_omitted=4294967295")
	b := strings.Builder{}
	b.WriteString(sessionCommentPrefix + clock)
	for i, p := range programs {
		if b.Len()+len("\nprogram ")+len(p) > room {
			fmt.Fprintf(&b, "\nprograms_omitted=%d", len(programs)-i)
			break
		}
		b.WriteString("\nprogram " + p)
	}
	return b.String()
}

// commonSession keeps only a bpf-ninja comment shared by every input.
func commonSession(previous, next string, first bool) string {
	if strings.HasPrefix(next, sessionCommentPrefix) && (first || next == previous) {
		return next
	}
	return ""
}
