package main

import (
	"encoding/binary"
	"io"
	"os"
	"testing"
)

// captureStdout returns what f prints.
func captureStdout(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = stdout }()
	f()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// Each observer kind decodes its own event layout; a wrong size or an op
// outside its hook table stops the observer.
func TestPrintEvent(t *testing.T) {
	le := binary.LittleEndian
	conditional := make([]byte, 32)
	le.PutUint32(conditional, 1)
	le.PutUint32(conditional[4:], 7)
	le.PutUint64(conditional[8:], 99)
	le.PutUint64(conditional[16:], ^uint64(1)) // -2
	le.PutUint32(conditional[24:], 3)
	latency := make([]byte, 24)
	le.PutUint32(latency, 5)
	le.PutUint32(latency[4:], 1)
	le.PutUint64(latency[8:], ^uint64(0)) // -1
	le.PutUint64(latency[16:], 1234)
	badOp := func(b []byte, off int, op uint32) []byte {
		b = append([]byte(nil), b...)
		le.PutUint32(b[off:], op)
		return b
	}
	for _, c := range []struct {
		name, kind string
		event      []byte
		want       string
		wantErr    string
	}{
		{"conditional", "conditional", conditional, "hook=ninja_recent_pop site=7 value=99 ret=-2 cpu=3\n", ""},
		{"latency", "latency", latency, "hook=ninja_seen_push site=5 ret=-1 ns=1234\n", ""},
		{"conditional size", "conditional", conditional[:31], "", "conditional event size: 31"},
		{"conditional op", "conditional", badOp(conditional, 0, 3), "", "unknown op: 3"},
		{"latency size", "latency", conditional, "", "latency event size: 32"},
		{"latency op", "latency", badOp(latency, 4, 2), "", "unknown latency op: 2"},
		{"count has no events", "count", latency, "", ""},
	} {
		var err error
		got := captureStdout(t, func() { err = printEvent(c.kind, c.event) })
		if got != c.want || (err == nil) != (c.wantErr == "") || (err != nil && err.Error() != c.wantErr) {
			t.Errorf("%s: printed %q, err %v; want %q, err %q", c.name, got, err, c.want, c.wantErr)
		}
	}
}
