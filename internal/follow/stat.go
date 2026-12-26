package follow

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// StatRequest is a one-shot read. Only "links" accepts a program ID.
type StatRequest struct {
	Op     string `json:"op"`
	ProgID uint32 `json:"prog_id,omitempty"`
	JSON   bool   `json:"json,omitempty"`
}

// StatReply keeps the requesting terminal's output off the loader's streams.
type StatReply struct {
	Output     string   `json:"output,omitempty"`
	Diagnostic string   `json:"diagnostic,omitempty"`
	Links      []uint32 `json:"links,omitempty"`
	Error      string   `json:"error,omitempty"`
}

const statTimeout = 30 * time.Second

func (s *Server) serveStat(w *wire) {
	if w.send(message{Type: typeStat, Version: Version}, handshakeTimeout) != nil {
		return
	}
	if w.conn.SetReadDeadline(time.Now().Add(handshakeTimeout)) != nil || !w.in.Scan() {
		return
	}
	// Scanner caps a request at 64 KiB. Check the whole line before dispatch.
	var req StatRequest
	dec := json.NewDecoder(bytes.NewReader(w.in.Bytes()))
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF {
		return
	}
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return
	}
	reply, err := s.opts.Stat(req)
	if err != nil {
		reply.Error = err.Error()
	}
	_ = w.conn.SetWriteDeadline(time.Now().Add(statTimeout))
	_ = w.out.Encode(reply)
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

func exchange(conn *net.UnixConn, req StatRequest, timeout time.Duration) (StatReply, error) {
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
	if err := w.out.Encode(req); err != nil {
		return StatReply{}, err
	}
	// The server waits for our request before writing the reply, so the
	// handshake scanner cannot have buffered any of it.
	var reply StatReply
	if err := json.NewDecoder(conn).Decode(&reply); err != nil {
		return StatReply{}, err
	}
	if reply.Error != "" {
		return reply, errors.New(reply.Error)
	}
	return reply, nil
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
	return exchange(selected, req, statTimeout)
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
		reply, err := exchange(conn, StatRequest{Op: "links", ProgID: progID}, handshakeTimeout)
		_ = conn.Close()
		if err == nil {
			for _, id := range reply.Links {
				ids[id] = true
			}
		}
	}
	return ids
}
