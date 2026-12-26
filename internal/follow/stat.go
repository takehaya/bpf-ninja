package follow

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// StatRequest is a single operation. Only "links" accepts a program ID.
type StatRequest struct {
	PID     int    `json:"-"` // supervisor PID as seen by the authenticated client
	Command string `json:"-"`

	Op     string   `json:"op"`
	Top    *int     `json:"top,omitempty"`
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
	Miss bool `json:"miss,omitempty"` // diagnostic lists alternatives if no supervisor matched

	Chunk      []byte   `json:"chunk,omitempty"`
	Snapshot   bool     `json:"snapshot,omitempty"`
	Output     string   `json:"output,omitempty"`
	Diagnostic string   `json:"diagnostic,omitempty"`
	Links      []uint32 `json:"links,omitempty"`
	Error      string   `json:"error,omitempty"`
}

const statTimeout = 30 * time.Second

// Capture subscriptions and link identification remain on Version.
const statVersion = 3
const readTimeout = 5 * time.Second

var errStatTooLarge = fmt.Errorf("stat request too large (limit %d bytes including JSON encoding and newline), shorten the filters or use fewer --stat tables", bufio.MaxScanTokenSize)

func (s *Server) serveStat(w *wire, hello message) {
	if w.send(message{Type: typeStat, Version: Version, StatVersion: statVersion, Command: s.opts.Command, Stream: true}, handshakeTimeout) != nil {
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
	if req.Op != "links" && hello.StatVersion != statVersion {
		_ = w.out.Encode(StatReply{Error: "incompatible stat protocol, use matching bpf-ninja versions"})
		return
	}
	req.PID, req.Command = hello.PID, s.opts.Command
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
		case "top":
			if req.Top == nil || *req.Top < 0 || req.JSON || req.Op != "read" && req.Op != "del" {
				return StatRequest{}, false
			}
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

type supervisor struct {
	conn    *net.UnixConn
	pid     int
	command string
	reply   StatReply
	err     error
	spool   *os.File
}

func (p *supervisor) label() string {
	cmd := p.command
	if cmd == "" && p.pid > 0 {
		// A stopped supervisor cannot send its startup name. Never print arguments.
		data, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", p.pid))
		args := strings.Split(string(data), "\x00")
		if i := slices.Index(args, "--"); i >= 0 && i+1 < len(args) {
			cmd = args[i+1]
		}
		if cmd == "" {
			data, _ = os.ReadFile(fmt.Sprintf("/proc/%d/comm", p.pid))
			cmd = strings.TrimSpace(string(data))
		}
	}
	if cmd == "" {
		cmd = "?"
	}
	return fmt.Sprintf("PID %d COMMAND %q", p.pid, cmd)
}

func (o Options) exchange(p *supervisor, req StatRequest, timeout time.Duration, identify bool) (StatReply, error) {
	conn := p.conn
	w := newWire(conn)
	hello := message{Type: typeStat, Version: Version}
	if req.Op != "links" {
		hello.StatVersion = statVersion
		hello.PID = p.pid
	}
	if err := w.send(hello, handshakeTimeout); err != nil {
		return StatReply{}, err
	}
	peer, err := w.receive(handshakeTimeout)
	if err != nil {
		return StatReply{}, err
	}
	p.command = peer.Command
	if peer.Type != typeStat || peer.Version != Version || req.Op != "links" && peer.StatVersion != statVersion {
		return StatReply{}, fmt.Errorf("incompatible stat protocol on %s, use matching bpf-ninja versions", conn.RemoteAddr())
	}
	if identify {
		return StatReply{}, nil
	}
	return o.sendStat(w, req, timeout, peer.Stream)
}

func (o Options) sendStat(w *wire, req StatRequest, timeout time.Duration, stream bool) (StatReply, error) {
	conn := w.conn
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return StatReply{}, err
	}
	// Check the actual wire size before writing. Otherwise an oversized
	// request may see only a broken pipe when the server stops scanning.
	req.Stream = stream && o.StatOutput != nil && (req.Op == "read" || req.Op == "del")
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
	if req.Op == "del" && err != nil {
		return StatReply{}, fmt.Errorf("deletion may have succeeded: %w", err)
	}
	if req.Op == "del" && !reply.Snapshot && reply.Error == "" {
		return StatReply{}, errors.New("deletion may have succeeded, final snapshot unavailable")
	}
	if err != nil {
		return StatReply{}, err
	}
	if reply.Snapshot {
		if req.Op != "del" || o.PrintFinal == nil {
			return StatReply{}, errors.New("unexpected final snapshot")
		}
		if err := o.PrintFinal(reply); err != nil {
			return StatReply{}, fmt.Errorf("deletion may have succeeded: %w", err)
		}
		if err := w.send(message{Type: "printed"}, handshakeTimeout); err != nil {
			return StatReply{}, fmt.Errorf("deletion may have succeeded: %w", err)
		}
		reply, err = o.receiveStat(conn, dec, false, timeout)
		if err != nil {
			return StatReply{}, fmt.Errorf("deletion may have succeeded: %w", err)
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

// Discover before sending any mutation. Keep the authenticated connections
// open so a replacement cannot inherit a request meant for the old process.
func (o Options) discover(pid int) []*supervisor {
	var slots [Slots]*supervisor
	var wg sync.WaitGroup
	for i := range slots {
		wg.Go(func() {
			c, err := net.DialTimeout("unix", o.address(i), handshakeTimeout/2)
			if errors.Is(err, syscall.ECONNREFUSED) {
				return
			}
			if err != nil {
				if pid == 0 {
					slots[i] = &supervisor{err: err}
				}
				return
			}
			conn := c.(*net.UnixConn)
			peer, err := o.checkPeer(conn)
			if pid != 0 && int(peer) != pid {
				_ = conn.Close()
				return
			}
			if peer <= 0 && err == nil {
				err = errors.New("supervisor PID unavailable in this namespace")
			}
			slots[i] = &supervisor{conn: conn, pid: int(peer), err: err}
		})
	}
	wg.Wait()
	peers := slices.DeleteFunc(slots[:], func(p *supervisor) bool { return p == nil })
	slices.SortStableFunc(peers, func(a, b *supervisor) int { return cmp.Compare(a.pid, b.pid) })
	return peers
}

func (o Options) StatCommand(pid int, req StatRequest) (StatReply, error) {
	deadline := time.Now().Add(readTimeout)
	peers := o.discover(pid)
	if len(peers) == 0 {
		return StatReply{}, errors.New("no matching inject-run in this network namespace (both commands must run as root)")
	}
	ambiguous := req.Op != "read" && len(peers) > 1
	var wg sync.WaitGroup
	for _, p := range peers {
		if p.err != nil {
			if p.conn != nil {
				_ = p.conn.Close()
			}
			continue
		}
		wg.Go(func() {
			defer func() { _ = p.conn.Close() }()
			client := o
			if req.Op == "read" {
				// One deadline even for a peer sending a trickle of chunks.
				timer := time.AfterFunc(time.Until(deadline), func() { _ = p.conn.Close() })
				defer timer.Stop()
				if len(peers) > 1 && o.StatOutput != nil {
					// Spool concurrently so a stalled lower PID cannot block another
					// reader or require buffering all runs' JSON in memory.
					p.spool, p.err = os.CreateTemp("", "bpf-ninja-stat-*")
					if p.err != nil {
						return
					}
					if p.err = os.Remove(p.spool.Name()); p.err != nil {
						return
					}
					client.StatOutput = p.spool
				}
			}
			p.reply, p.err = client.exchange(p, req, statTimeout, ambiguous)
		})
	}
	wg.Wait()
	return o.combine(peers, ambiguous, req.Func)
}

func (o Options) combine(peers []*supervisor, ambiguous bool, selector string) (StatReply, error) {
	var result StatReply
	var errs error
	var misses strings.Builder
	matched := false
	if ambiguous {
		errs = errors.New("multiple inject-run processes, select one with --pid")
	}
	for _, p := range peers {
		if p.spool != nil {
			if p.err == nil {
				_, p.err = p.spool.Seek(0, io.SeekStart)
			}
			if p.err == nil {
				_, p.err = io.Copy(o.StatOutput, p.spool)
			}
			_ = p.spool.Close()
		}
		switch {
		case p.err != nil:
			errs = errors.Join(errs, fmt.Errorf("%s: %w", p.label(), p.err))
		case ambiguous:
			errs = errors.Join(errs, errors.New(p.label()))
		case p.reply.Miss:
			misses.WriteString(p.reply.Diagnostic)
		default:
			matched = true
			result.Output += p.reply.Output
			result.Diagnostic += p.reply.Diagnostic
			result.Links = append(result.Links, p.reply.Links...)
		}
	}
	if !matched && errs == nil && misses.Len() > 0 {
		result.Diagnostic = misses.String()
		errs = fmt.Errorf("no hook matches %q", selector)
	}
	return result, errs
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
		reply, err := o.exchange(&supervisor{conn: conn}, StatRequest{Op: "links", ProgID: progID}, handshakeTimeout, false)
		_ = conn.Close()
		if err == nil {
			for _, id := range reply.Links {
				ids[id] = true
			}
		}
	}
	return ids
}
