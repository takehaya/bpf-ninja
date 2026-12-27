package main

import (
	"context"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/takehaya/bpf-ninja/internal/attach"
	"github.com/urfave/cli/v3"
)

func TestImplicitEntryParamFlags(t *testing.T) {
	integerEntry := attach.Target{
		ProgID: 42, FuncName: "replacement", Type: ebpf.Extension,
		Params: []attach.FuncParamInfo{{Name: "orig_ret", Index: 1, Size: 4, Signed: true}},
	}
	pointerEntry := attach.Target{ProgID: 45, FuncName: "pointer_replacement", Type: ebpf.Extension, Params: []attach.FuncParamInfo{{Name: "q", Index: 1, Size: 8, Kind: "ptr-struct"}}}
	ctxEntry := attach.Target{ProgID: 43, FuncName: "entry", Type: ebpf.XDP}
	ctxExtension := attach.Target{ProgID: 44, FuncName: "ctx_replacement", Type: ebpf.Extension}
	for _, flag := range []string{"--arg-filter", "--list-params", "--arg-echo", "sum(arg:orig_ret)", "calls by arg:orig_ret"} {
		for _, tc := range []struct {
			name     string
			targets  []attach.Target
			explicit bool
			wantErr  bool
		}{
			{"integer EXT entry", []attach.Target{integerEntry}, false, false},
			{"pointer EXT entry", []attach.Target{pointerEntry}, false, false},
			{"ordinary entry", []attach.Target{ctxEntry}, false, true},
			{"ctx-only EXT entry", []attach.Target{ctxExtension}, false, true},
			{"mixed targets", []attach.Target{integerEntry, ctxEntry}, false, true},
			{"explicit function", []attach.Target{ctxEntry}, true, false},
		} {
			t.Run(flag+"/"+tc.name, func(t *testing.T) {
				cmd := newRootCommand()
				// Inject resolved targets: actual resolution requires live BPF programs.
				cmd.Action = func(_ context.Context, c *cli.Command) error {
					stat, err := parseStatFlags(c, &runOptions{modes: []string{"entry"}})
					if err != nil {
						return err
					}
					return validateImplicitEntryParams(c, tc.targets, stat)
				}
				args := []string{"bpf-ninja", "-p", "42"}
				want := flag + " requires --func or an entry function with filterable parameters"
				if strings.Contains(flag, "arg:") {
					args = append(args, "--stat", "bytes", "--stat", flag)
					want = "--stat with arg: requires --func"
				} else {
					args = append(args, flag)
				}
				if flag == "--arg-filter" {
					args = append(args, "orig_ret=2")
				}
				if tc.explicit {
					args = append(args, "--func", "entry")
				}
				err := cmd.Run(context.Background(), args)
				if tc.wantErr {
					if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "has none") {
						t.Fatalf("unexpected validation error: %v", err)
					}
				} else if err != nil {
					t.Fatal(err)
				}
			})
		}
	}
	if err := validateImplicitEntryParams(newRootCommand(), []attach.Target{ctxEntry}, nil); err != nil {
		t.Fatalf("capture without argument options: %v", err)
	}
}
