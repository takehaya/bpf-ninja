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
	// What add does about hooks that are counted otherwise. By default it is
	// refused.
	SkipExisting bool `json:"skip_existing,omitempty"`
	Replace      bool `json:"replace,omitempty"`

	// Stream is negotiated in the handshake. Only the server sets Output.
	Stream bool      `json:"stream,omitempty"`
	Output io.Writer `json:"-"`
	// Final is installed by the server if EndsCounters. It returns nil once
	// the client has received the complete final counts.
	Final func(StatReply) error `json:"-"`
	// Alive is installed by the server. It fails if the client has gone.
	Alive func() error `json:"-"`
	// Done closes when the heartbeat detects a disconnected client.
	Done <-chan struct{} `json:"-"`
}

// EndsCounters reports whether the request can stop counters. Their final
// counts then arrive as a snapshot that the client confirms.
func (r StatRequest) EndsCounters() bool { return r.Op == "del" || r.Op == "add" && r.Replace }

// Prints reports whether the reply can have counts.
func (r StatRequest) Prints() bool { return r.Op == "read" || r.EndsCounters() }

// StatReply keeps the requesting terminal's output off the loader's streams.
type StatReply struct {
	Miss bool `json:"miss,omitempty"` // diagnostic lists alternatives if no supervisor matched
	Busy bool `json:"busy,omitempty"` // no content, the request is still queued or running

	Chunk      []byte   `json:"chunk,omitempty"`
	Snapshot   bool     `json:"snapshot,omitempty"`
	Output     string   `json:"output,omitempty"`
	Diagnostic string   `json:"diagnostic,omitempty"`
	Links      []uint32 `json:"links,omitempty"`
	Error      string   `json:"error,omitempty"`
}

// MarkOutputFailed corrects the status formatted before the terminal write.
func (r *StatReply) MarkOutputFailed() {
	r.Diagnostic = strings.Replace(r.Diagnostic, "stat status=complete ", "stat status=incomplete ", 1)
}

// Capture subscriptions and link identification remain on Version.
const statVersion = 4

// statStall limits the wait for the peer's next frame, not the whole request.
const statStall = 5 * time.Second

func (o Options) stall() time.Duration {
	if o.Stall > 0 {
		return o.Stall
	}
	return statStall
}

var errStatTooLarge = fmt.Errorf("stat request too large (limit %d bytes including JSON encoding and newline), shorten the filters or use fewer --stat tables", bufio.MaxScanTokenSize)

func (s *Server) serveStat(w *wire, hello message) {
	if w.send(message{Type: typeStat, Version: Version, StatVersion: statVersion, Command: s.opts.Command, Stream: true}, handshakeTimeout) != nil {
		return
	}
	if w.conn.SetReadDeadline(time.Now().Add(handshakeTimeout)) != nil {
		return
	}
	f := &statFrames{wire: w, stall: s.opts.stall()}
	if !w.in.Scan() {
		if errors.Is(w.in.Err(), bufio.ErrTooLong) {
			_ = f.reply(StatReply{Error: errStatTooLarge.Error()})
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
	stop := func() {}
	if req.Op != "links" {
		if hello.StatVersion != statVersion {
			_ = f.reply(StatReply{Error: "incompatible stat protocol, use matching bpf-ninja versions"})
			return
		}
		req.Alive = f.busy
		req.Done, stop = f.beat()
	}
	req.PID, req.Command = hello.PID, s.opts.Command
	if req.Stream {
		req.Output = f
	}
	if req.EndsCounters() {
		req.Final = f.finalSnapshot
	}
	reply, err := s.opts.Stat(req)
	stop()
	if err != nil {
		reply.Error = err.Error()
	}
	_ = f.reply(reply)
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
			if req.Top == nil || *req.Top < 0 || req.JSON || !req.Prints() {
				return StatRequest{}, false
			}
		case "stream":
			if !req.Prints() {
				return StatRequest{}, false
			}
		case "hooks":
			if req.Op != "reattach" {
				return StatRequest{}, false
			}
		case "stat", "more_stats", "filter", "args", "skip_existing", "replace":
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

// statFrames writes the frames of one request. The handler and the heartbeat
// share the connection.
type statFrames struct {
	*wire
	mu    sync.Mutex
	stall time.Duration
}

// A failed write can leave part of a frame behind. The encoder keeps its
// error, so no other frame follows.
func (f *statFrames) reply(r StatReply) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.conn.SetWriteDeadline(time.Now().Add(f.stall)); err != nil {
		return err
	}
	return f.out.Encode(r)
}

func (f *statFrames) busy() error { return f.reply(StatReply{Busy: true}) }

// beat sends busy frames until stop returns. They tell a client that waits
// for a long request from one whose supervisor no longer runs.
func (f *statFrames) beat() (<-chan struct{}, func()) {
	done, joined := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(joined)
		tick := time.NewTicker(f.stall / 5)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-tick.C:
				if f.busy() != nil {
					return
				}
			}
		}
	}()
	return joined, func() { close(done); <-joined }
}

// Keep even a base64-encoded frame under 64 KiB. A chunk may split a
// UTF-8 sequence or a JSON line. The reader writes the original bytes.
func (f *statFrames) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		n := min(len(p), 32<<10)
		if err := f.reply(StatReply{Chunk: p[:n]}); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

func (f *statFrames) finalSnapshot(reply StatReply) error {
	reply.Snapshot = true
	if err := f.reply(reply); err != nil {
		return err
	}
	ack, err := f.receive(f.stall)
	if err != nil {
		return err
	}
	if ack.Type != typeReceived {
		return errors.New("the client did not confirm the final counts")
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
	if err := conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return StatReply{}, err
	}
	// Check the actual wire size before writing. Otherwise an oversized
	// request may see only a broken pipe when the server stops scanning.
	req.Stream = stream && o.StatOutput != nil && req.Prints()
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
	if req.Prints() && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
		err = errors.New("connection closed before the full snapshot arrived. Check whether inject-run is still running")
	}
	// An add with replace can find nothing to end.
	if err == nil && reply.Error == "" && (reply.Snapshot && !req.EndsCounters() || !reply.Snapshot && req.Op == "del") {
		err = errors.New("unexpected end of the reply")
	}
	switch {
	case err != nil && req.EndsCounters():
		return StatReply{}, fmt.Errorf("no final counts received: %w; nothing was freed, see \"bpf-ninja stat\"", err)
	case err != nil:
		return StatReply{}, err
	case reply.Error != "":
		return reply, errors.New(reply.Error)
	case reply.Snapshot:
		last, err := o.confirm(w, dec, timeout)
		reply.Diagnostic += last.Diagnostic
		switch {
		case err != nil && req.Op == "del":
			reply.Diagnostic += fmt.Sprintf("stat: the final counts are complete, but the supervisor did not confirm the deletion, see \"bpf-ninja stat\": %v\n", err)
		case err != nil:
			// The counts are still printed, before this error.
			reply.Error = fmt.Sprintf("the final counts are complete, but the new counter is not confirmed, see \"bpf-ninja stat\": %v", err)
		}
	}
	return reply, nil
}

// confirm lets the supervisor free the ended counters. This process now holds
// the complete final counts. Printing them can take long or fail without
// holding up the supervisor.
func (o Options) confirm(w *wire, dec *json.Decoder, timeout time.Duration) (StatReply, error) {
	if err := w.send(message{Type: typeReceived}, timeout); err != nil {
		return StatReply{}, err
	}
	reply, err := o.receiveStat(w.conn, dec, false, timeout)
	if err == nil && reply.Error != "" {
		err = errors.New(reply.Error)
	}
	return reply, err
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
		if reply.Busy {
			continue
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
	peers := o.discover(pid)
	if len(peers) == 0 {
		if pid != 0 {
			return StatReply{}, fmt.Errorf("no inject-run with PID %d in this network namespace (both commands must run as root). Run 'bpf-ninja stat' to list PIDs", pid)
		}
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
			if o.StatOutput != nil && !ambiguous && req.Prints() {
				// Receive into a file. A slow terminal must neither hold the
				// supervisor's command queue nor block the other readers.
				p.spool, p.err = os.CreateTemp("", "bpf-ninja-stat-*")
				if p.err != nil {
					return
				}
				if p.err = os.Remove(p.spool.Name()); p.err != nil {
					return
				}
				client.StatOutput = p.spool
			}
			p.reply, p.err = client.exchange(p, req, o.stall(), ambiguous)
		})
	}
	wg.Wait()
	return o.combine(peers, ambiguous, req.Func)
}

func (p *supervisor) printSpool(w io.Writer) error {
	if p.spool == nil {
		return nil
	}
	defer func() { _ = p.spool.Close() }()
	if p.err != nil {
		return nil // Never print a partial reply.
	}
	if _, err := p.spool.Seek(0, io.SeekStart); err != nil {
		return err
	}
	_, err := io.Copy(w, p.spool)
	return err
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
		if err := p.printSpool(o.StatOutput); err != nil {
			// A failed terminal write does not undo a change. Keep
			// the diagnostics, including the outcome of a del or replace.
			p.reply.MarkOutputFailed()
			errs = errors.Join(errs, fmt.Errorf("%s: %w", p.label(), err))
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
			if p.reply.Error != "" {
				errs = errors.Join(errs, fmt.Errorf("%s: %s", p.label(), p.reply.Error))
			}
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
