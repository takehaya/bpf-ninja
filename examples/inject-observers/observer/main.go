// observer attaches one example to the hooks of the walkthrough program.
package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
)

var hooks = []string{"ninja_recent_push", "ninja_recent_pop", "ninja_seen_peek"}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	if len(os.Args) != 4 || !slices.Contains([]string{"count", "conditional", "latency"}, os.Args[1]) {
		return fmt.Errorf("usage: %s count|conditional|latency OBJECT PROG_ID", os.Args[0])
	}
	kind := os.Args[1]
	id, err := strconv.ParseUint(os.Args[3], 10, 32)
	if err != nil {
		return err
	}
	target, err := ebpf.NewProgramFromID(ebpf.ProgramID(id))
	if err != nil {
		return err
	}
	defer func() { _ = target.Close() }()
	spec, err := ebpf.LoadCollectionSpec(os.Args[2])
	if err != nil {
		return err
	}
	names, mapName, err := observerLayout(spec, kind)
	if err != nil {
		return err
	}
	for _, p := range spec.Programs {
		p.AttachTarget = target
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return fmt.Errorf("load observer: %w", err)
	}
	defer coll.Close()
	// observerLayout puts the latency entry observer first, before either push.
	detach, err := attachObservers(coll, kind, names)
	if err != nil {
		return err
	}
	defer detach()
	m, ok := coll.Maps[mapName]
	if !ok {
		return fmt.Errorf("%s object lacks map %q", kind, mapName)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if kind == "count" {
		if err := announceReady(kind); err != nil {
			return err
		}
		return printCounters(ctx, m)
	}
	rd, err := ringbuf.NewReader(m)
	if err != nil {
		return err
	}
	defer func() { _ = rd.Close() }()
	if err := announceReady(kind); err != nil {
		return err
	}
	go func() { <-ctx.Done(); _ = rd.Close() }()
	return printEvents(rd, kind)
}

// attachObservers attaches the named programs of coll in order and returns
// the func that detaches them, last first. When one cannot be attached it
// detaches the earlier ones itself.
func attachObservers(coll *ebpf.Collection, kind string, names []string) (detach func(), err error) {
	var links []link.Link
	detach = func() {
		for _, l := range slices.Backward(links) {
			_ = l.Close()
		}
	}
	for _, name := range names {
		p, ok := coll.Programs[name]
		if !ok {
			detach()
			return nil, fmt.Errorf("%s object lacks program %q", kind, name)
		}
		l, err := link.AttachTracing(link.TracingOptions{Program: p})
		if err != nil {
			detach()
			return nil, err
		}
		links = append(links, l)
	}
	return detach, nil
}

// printEvents prints the events of a conditional or latency observer until
// the reader is closed.
func printEvents(rd *ringbuf.Reader, kind string) error {
	for {
		rec, err := rd.Read()
		if errors.Is(err, ringbuf.ErrClosed) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := printEvent(kind, rec.RawSample); err != nil {
			return err
		}
	}
}

// printEvent prints one event in the format of its observer kind.
func printEvent(kind string, b []byte) error {
	switch kind {
	case "conditional":
		return printConditional(b)
	case "latency":
		return printLatency(b)
	}
	return nil
}

// printConditional prints one event of the conditional observer.
func printConditional(b []byte) error {
	if len(b) != 32 {
		return fmt.Errorf("conditional event size: %d", len(b))
	}
	op := binary.LittleEndian.Uint32(b)
	if int(op) >= len(hooks) {
		return fmt.Errorf("unknown op: %d", op)
	}
	fmt.Printf("hook=%s site=%d value=%d ret=%d cpu=%d\n", hooks[op], binary.LittleEndian.Uint32(b[4:]),
		binary.LittleEndian.Uint64(b[8:]), int32(binary.LittleEndian.Uint64(b[16:])), binary.LittleEndian.Uint32(b[24:]))
	return nil
}

// printLatency prints one event of the latency observer.
func printLatency(b []byte) error {
	if len(b) != 24 {
		return fmt.Errorf("latency event size: %d", len(b))
	}
	op := binary.LittleEndian.Uint32(b[4:])
	names := []string{"ninja_recent_push", "ninja_seen_push"}
	if int(op) >= len(names) {
		return fmt.Errorf("unknown latency op: %d", op)
	}
	fmt.Printf("hook=%s site=%d ret=%d ns=%d\n", names[op], binary.LittleEndian.Uint32(b),
		int32(binary.LittleEndian.Uint64(b[8:])), binary.LittleEndian.Uint64(b[16:]))
	return nil
}

// The loader waits for this file before running its first packet.
func announceReady(kind string) error {
	if path := os.Getenv("INJECT_OBSERVER_READY"); path != "" {
		if err := os.WriteFile(path, nil, 0600); err != nil {
			return err
		}
	}
	fmt.Printf("attached %s\n", kind)
	return nil
}

// Return programs in attachment order and the map read by user space.
func observerLayout(spec *ebpf.CollectionSpec, kind string) ([]string, string, error) {
	names := []string{"on_push", "on_pop", "on_peek"}
	mapName, mapType := "events", ebpf.RingBuf
	switch kind {
	case "count":
		mapName, mapType = "counters", ebpf.PerCPUHash
	case "conditional":
	case "latency":
		// Keep entry attached until both push consumers have detached (LIFO).
		names = []string{"on_entry", "on_push", "on_seen_push"}
	default:
		return nil, "", fmt.Errorf("unknown observer kind %q", kind)
	}
	if len(spec.Programs) != len(names) {
		return nil, "", fmt.Errorf("%s object: expected %d programs, got %d", kind, len(names), len(spec.Programs))
	}
	for _, name := range names {
		if p, ok := spec.Programs[name]; !ok || p == nil {
			return nil, "", fmt.Errorf("%s object lacks program %q", kind, name)
		}
	}
	if m, ok := spec.Maps[mapName]; !ok || m == nil || m.Type != mapType {
		return nil, "", fmt.Errorf("%s object requires %s map %q", kind, mapType, mapName)
	}
	return names, mapName, nil
}

type counterKey struct{ Op, Site uint32 }
type counter struct{ Calls, Failures uint64 }

func printCounters(ctx context.Context, m *ebpf.Map) error {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			totals := make(map[counterKey]counter)
			var key counterKey
			var values []counter
			it := m.Iterate()
			for it.Next(&key, &values) {
				var sum counter
				for _, c := range values {
					sum.Calls += c.Calls
					sum.Failures += c.Failures
				}
				totals[key] = sum
			}
			if err := it.Err(); err != nil {
				return err
			}
			keys := make([]counterKey, 0, len(totals))
			for key := range totals {
				keys = append(keys, key)
			}
			slices.SortFunc(keys, func(a, b counterKey) int {
				if a.Op != b.Op {
					return int(a.Op) - int(b.Op)
				}
				return int(a.Site) - int(b.Site)
			})
			fmt.Println("snapshot")
			for _, key := range keys {
				if int(key.Op) >= len(hooks) {
					return fmt.Errorf("unknown op: %d", key.Op)
				}
				c := totals[key]
				fmt.Printf("hook=%s site=%d calls=%d failures=%d\n", hooks[key.Op], key.Site, c.Calls, c.Failures)
			}
		}
	}
}
