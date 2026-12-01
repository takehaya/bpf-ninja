package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/urfave/cli/v3"

	"github.com/takehaya/bpf-ninja/tools/regionval"
)

// bpf-ninja regionval prints what tools/regionval's command prints: one
// regionval.Run result per capture, and exit status 2 without arguments.
func TestRegionvalCommand(t *testing.T) {
	const capture = "../../tools/regionval/testdata/captures/dae--dae-bpf_bpfel.o--tproxy_lan_egress_l2.json"
	app := newRootCommand()
	var out bytes.Buffer
	app.Writer = &out
	// As inject-run --validate-regions runs it.
	if err := app.Run(context.Background(), []string{"bpf-ninja", "regionval", "--no-async-preempt-off", capture}); err != nil {
		t.Fatal(err)
	}
	untimed := func(data []byte) map[string]any {
		var r map[string]any
		if err := json.Unmarshal(data, &r); err != nil {
			t.Fatalf("%v: %s", err, data)
		}
		delete(r, "time_ms")
		delete(r, "time_us")
		return r
	}
	want, err := json.Marshal(regionval.Run(capture))
	if err != nil {
		t.Fatal(err)
	}
	if got := untimed(out.Bytes()); !reflect.DeepEqual(got, untimed(want)) {
		t.Fatalf("got %v, want %s", got, want)
	}
	app = newRootCommand()
	app.ExitErrHandler = func(context.Context, *cli.Command, error) {}
	var exit cli.ExitCoder
	if err := app.Run(context.Background(), []string{"bpf-ninja", "regionval"}); !errors.As(err, &exit) || exit.ExitCode() != 2 {
		t.Fatalf("without arguments: %v", err)
	}
}
