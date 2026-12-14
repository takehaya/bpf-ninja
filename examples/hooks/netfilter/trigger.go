//go:build ignore

// Load and attach a BPF_PROG_TYPE_NETFILTER program to IPv4 LOCAL_OUT in the
// current network namespace, write its program ID to <ready-file>, and wait
// for SIGINT/SIGTERM before detaching.
package main

import (
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintf(os.Stderr, "usage: %s <obj-path> <prog-name> <ready-file>\n", os.Args[0])
		os.Exit(2)
	}
	objPath, progName, readyPath := os.Args[1], os.Args[2], os.Args[3]

	spec, err := ebpf.LoadCollectionSpec(objPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load spec: %v\n", err)
		os.Exit(1)
	}
	pspec, ok := spec.Programs[progName]
	if !ok {
		fmt.Fprintf(os.Stderr, "program %q not found in %s\n", progName, objPath)
		os.Exit(1)
	}
	pspec.Type = ebpf.Netfilter
	pspec.AttachType = ebpf.AttachNetfilter

	prog, err := ebpf.NewProgram(pspec)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load program %s: %v\n", progName, err)
		os.Exit(1)
	}
	defer func() { _ = prog.Close() }()

	l, err := link.AttachNetfilter(link.NetfilterOptions{
		Program:        prog,
		ProtocolFamily: link.NetfilterProtoIPv4,
		Hook:           link.NetfilterInetLocalOut,
		Priority:       -128,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "attach netfilter: %v\n", err)
		os.Exit(1)
	}
	defer func() { _ = l.Close() }()

	info, err := prog.Info()
	if err != nil {
		fmt.Fprintf(os.Stderr, "prog info: %v\n", err)
		os.Exit(1)
	}
	id, ok := info.ID()
	if !ok {
		fmt.Fprintln(os.Stderr, "program has no ID")
		os.Exit(1)
	}

	tmp, err := os.CreateTemp(filepath.Dir(readyPath), ".nf-ready-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "create temp file: %v\n", err)
		os.Exit(1)
	}
	tmpName := tmp.Name()
	if _, err := fmt.Fprintf(tmp, "%d\n", id); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		fmt.Fprintf(os.Stderr, "write ready file: %v\n", err)
		os.Exit(1)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		fmt.Fprintf(os.Stderr, "close ready file: %v\n", err)
		os.Exit(1)
	}
	if err := os.Rename(tmpName, readyPath); err != nil {
		_ = os.Remove(tmpName)
		fmt.Fprintf(os.Stderr, "rename ready file: %v\n", err)
		os.Exit(1)
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
}
