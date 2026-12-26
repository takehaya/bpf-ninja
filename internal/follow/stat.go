package follow

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// StatRequest is a single operation. Only "links" accepts a program ID.
type StatRequest struct {
	Op     string   `json:"op"`
	ProgID uint32   `json:"prog_id,omitempty"`
	JSON   bool     `json:"json,omitempty"`
	Func   string   `json:"func,omitempty"`
	Hooks  []string `json:"hooks,omitempty"` // reattach only, empty selects all
	// Keep a single table compatible with existing supervisors. A peer
	// that does not understand more_stats rejects the whole operation.
	Stat      string   `json:"stat,omitempty"`
	MoreStats []string `json:"more_stats,omitempty"`
	Args      []string `json:"args,omitempty"`
	Filter    string   `json:"filter,omitempty"`

	// Stream is negotiated in the handshake. Only the server sets Output.
	Stream bool      `json:"stream,omitempty"`
	Output io.Writer `json:"-"`
	// Final is installed by the server for a deletion only.
	Final func(StatReply) error `json:"-"`
}

// StatReply keeps the requesting terminal's output off the loader's streams.
type StatReply struct {
	Chunk      []byte   `json:"chunk,omitempty"`
	Snapshot   bool     `json:"snapshot,omitempty"`
	Output     string   `json:"output,omitempty"`
	Diagnostic string   `json:"diagnostic,omitempty"`
	Links      []uint32 `json:"links,omitempty"`
	Error      string   `json:"error,omitempty"`
}

const statTimeout = 30 * time.Second

var errStatTooLarge = fmt.Errorf("stat request too large (limit %d bytes including JSON encoding and newline), shorten the filters or use fewer --stat tables", bufio.MaxScanTokenSize)

func (s *Server) serveStat(w *wire) {
	if w.send(message{Type: typeStat, Version: Version, Stream: true}, handshakeTimeout) != nil {
		return
	}
	if w.conn.SetReadDeadline(time.Now().Add(handshakeTimeout)) != nil {
		return
	}
	if !w.in.Scan() {
		if errors.Is(w.in.Err(), bufio.ErrTooLong) {
			_ = w.conn.SetWriteDeadline(time.Now().Add(handshakeTimeout))
			_ = w.out.Encode(StatReply{Error: errStatTooLarge.Error()})
		}
		return
	}
	// Scanner caps a request at 64 KiB. Check the whole line before dispatch.
	req, ok := decodeRequest(w.in.Bytes())
	if !ok {
		return
	}
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return
	}
	if req.Stream {
		req.Output = statOutputWriter{w}
	}
	if req.Op == "del" {
		req.Final = w.finalSnapshot
	}
	reply, err := s.opts.Stat(req)
	if err != nil {
		reply.Error = err.Error()
	}
	_ = w.conn.SetWriteDeadline(time.Now().Add(statTimeout))
	_ = w.out.Encode(reply)
}

// encoding/json normally merges duplicate keys and accepts alternative
// capitalizations. Do not let a second operation override the first.
func decodeRequest(line []byte) (StatRequest, bool) {
	var req StatRequest
	if json.Unmarshal(line, &req) != nil || req.Op == "" {
		return StatRequest{}, false
	}
	d := json.NewDecoder(bytes.NewReader(line))
	_, _ = d.Token() // already verified as a complete object
	seen := map[string]bool{}
	for d.More() {
		k, err := d.Token()
		key, ok := k.(string)
		if err != nil || !ok || seen[key] {
			return StatRequest{}, false
		}
		seen[key] = true
		switch key {
		case "op", "json", "func", "prog_id":
		case "stream":
			if req.Op != "read" && req.Op != "del" {
				return StatRequest{}, false
			}
		case "hooks":
			if req.Op != "reattach" {
				return StatRequest{}, false
			}
		case "stat", "more_stats", "filter", "args":
			if req.Op != "add" {
				return StatRequest{}, false
			}
		default:
			return StatRequest{}, false
		}
		var value json.RawMessage
		if d.Decode(&value) != nil || string(value) == "null" {
			return StatRequest{}, false
		}
	}
	return req, true
}

// Keep even a base64-encoded frame under 64 KiB. A chunk may split a
// UTF-8 sequence or a JSON line. The reader writes the original bytes.
type statOutputWriter struct{ *wire }

func (w statOutputWriter) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		n := min(len(p), 32<<10)
		if err := w.conn.SetWriteDeadline(time.Now().Add(statTimeout)); err != nil {
			return written, err
		}
		if err := w.out.Encode(StatReply{Chunk: p[:n]}); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

func (w *wire) finalSnapshot(reply StatReply) error {
	reply.Snapshot = true
	if err := w.conn.SetWriteDeadline(time.Now().Add(statTimeout)); err != nil {
		return err
	}
	if err := w.out.Encode(reply); err != nil {
		return err
	}
	ack, err := w.receive(statTimeout)
	if err != nil {
		return err
	}
	if ack.Type != "printed" {
		return errors.New("expected printed acknowledgement")
	}
	return nil
}

func (o Options) statConn(slot int, pid int) (*net.UnixConn, error) {
	c, err := net.DialTimeout("unix", o.address(slot), handshakeTimeout)
	if err != nil {
		return nil, err
	}
	conn := c.(*net.UnixConn)
	peer, err := o.checkPeer(conn)
	if err != nil || pid != 0 && int(peer) != pid {
		_ = conn.Close()
		return nil, fmt.Errorf("no matching supervisor at %s", o.address(slot))
	}
	return conn, nil
}

func (o Options) exchange(conn *net.UnixConn, req StatRequest, timeout time.Duration) (StatReply, error) {
	w := newWire(conn)
	if err := w.send(message{Type: typeStat, Version: Version}, handshakeTimeout); err != nil {
		return StatReply{}, err
	}
	hello, err := w.receive(handshakeTimeout)
	if err != nil {
		return StatReply{}, err
	}
	if hello.Type != typeStat || hello.Version != Version {
		return StatReply{}, fmt.Errorf("incompatible inject-run on %s", conn.RemoteAddr())
	}
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return StatReply{}, err
	}
	// Check the actual wire size before writing. Otherwise an oversized
	// request may see only a broken pipe when the server stops scanning.
	req.Stream = hello.Stream && o.StatOutput != nil && (req.Op == "read" || req.Op == "del")
	line, err := json.Marshal(req)
	if err != nil {
		return StatReply{}, err
	}
	if len(line)+1 > bufio.MaxScanTokenSize {
		return StatReply{}, errStatTooLarge
	}
	if _, err := conn.Write(append(line, '\n')); err != nil {
		return StatReply{}, err
	}
	// The server waits for our request before writing the reply, so the
	// handshake scanner cannot have buffered any of it.
	dec := json.NewDecoder(conn)
	reply, err := o.receiveStat(conn, dec, req.Stream, timeout)
	if err != nil {
		return StatReply{}, err
	}
	if reply.Snapshot {
		if req.Op != "del" || o.PrintFinal == nil {
			return StatReply{}, errors.New("unexpected final snapshot")
		}
		if err := o.PrintFinal(reply); err != nil {
			return StatReply{}, err
		}
		if err := w.send(message{Type: "printed"}, handshakeTimeout); err != nil {
			return StatReply{}, err
		}
		reply, err = o.receiveStat(conn, dec, false, timeout)
		if err != nil {
			return StatReply{}, err
		}
		if reply.Snapshot {
			return StatReply{}, errors.New("duplicate final snapshot")
		}

	}
	if reply.Error != "" {
		return reply, errors.New(reply.Error)
	}
	return reply, nil
}

// The timeout limits stalls, not the total duration of a progressing reply.
func (o Options) receiveStat(conn *net.UnixConn, dec *json.Decoder, stream bool, timeout time.Duration) (StatReply, error) {
	for {
		if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
			return StatReply{}, err
		}
		var reply StatReply
		if err := dec.Decode(&reply); err != nil {
			return StatReply{}, err
		}
		if reply.Chunk == nil {
			return reply, nil
		}
		if !stream || len(reply.Chunk) == 0 || len(reply.Chunk) > 32<<10 {
			return StatReply{}, errors.New("invalid stat output chunk")
		}
		if _, err := o.StatOutput.Write(reply.Chunk); err != nil {
			return StatReply{}, err
		}
	}
}

// StatCommand contacts a single supervisor. Keep the selected connection open
// during discovery so a new process taking its slot cannot get the request.
func (o Options) StatCommand(pid int, req StatRequest) (StatReply, error) {
	var selected *net.UnixConn
	for slot := range Slots {
		conn, err := o.statConn(slot, pid)
		if err != nil {
			continue
		}
		if selected != nil {
			_ = conn.Close()
			return StatReply{}, errors.New("multiple inject-run processes; select one with --pid")
		}
		selected = conn
		defer func() { _ = conn.Close() }()
	}
	if selected == nil {
		return StatReply{}, errors.New("no matching inject-run in this network namespace (both commands must run as root)")
	}
	return o.exchange(selected, req, statTimeout)
}

// CounterLinks returns only IDs vouched for by an authenticated supervisor.
// Missing replies leave the capture's normal exclusion in force.
func (o Options) CounterLinks(progID uint32) map[uint32]bool {
	ids := make(map[uint32]bool)
	for slot := range Slots {
		conn, err := o.statConn(slot, 0)
		if err != nil {
			continue
		}
		reply, err := o.exchange(conn, StatRequest{Op: "links", ProgID: progID}, handshakeTimeout)
		_ = conn.Close()
		if err == nil {
			for _, id := range reply.Links {
				ids[id] = true
			}
		}
	}
	return ids
}
