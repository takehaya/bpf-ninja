//go:build linux && amd64

package syscallhook

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"time"

	"github.com/takehaya/bpf-ninja/pkg/injectcheck"
)

// regionValidatorTimeout bounds one run of the region validator.
const regionValidatorTimeout = 5 * time.Second

// regionValidatorWaitDelay bounds the wait for the validator's output after
// the validator exits or is killed, which a descendant that inherited the
// output would otherwise extend until the descendant exits.
const regionValidatorWaitDelay = time.Second

// regionCaptureFile is a capture file of the region validator, format 1
// (tools/regionval/README.md, Capture files).
type regionCaptureFile struct {
	Format              int           `json:"format"`
	Program             string        `json:"program"`
	OriginalInsns       string        `json:"original_insns_hex"`
	OriginalFuncInfo    string        `json:"original_func_info_hex"`
	TransformedInsns    string        `json:"transformed_insns_hex"`
	TransformedFuncInfo string        `json:"transformed_func_info_hex"`
	TransformedBTF      string        `json:"transformed_btf_hex"`
	Floors              []regionFloor `json:"floors"`
	Hints               struct {
		Certificate injectcheck.Certificate `json:"certificate"`
	} `json:"hints"`
}

type regionFloor struct {
	Name  string `json:"name"`
	Floor int16  `json:"floor"`
}

// regionCapture is the capture of program's load t whose rewritten stream,
// as checkLoad read it, is encoded. The floors are those the rewrite used.
func regionCapture(program string, t *transformed, encoded []byte) ([]byte, error) {
	var original bytes.Buffer
	if err := t.original.Marshal(&original, wire); err != nil {
		return nil, err
	}
	c := regionCaptureFile{Format: 1, Program: program, OriginalInsns: hex.EncodeToString(original.Bytes()),
		OriginalFuncInfo: hex.EncodeToString(t.funcInfo), TransformedInsns: hex.EncodeToString(encoded),
		TransformedFuncInfo: hex.EncodeToString(t.result.FuncInfo), TransformedBTF: hex.EncodeToString(t.result.BTFBytes)}
	frames := t.request.Stack.Frames
	for _, name := range slices.Sorted(maps.Keys(frames)) {
		c.Floors = append(c.Floors, regionFloor{name, frames[name]})
	}
	c.Hints.Certificate = t.cert
	return json.Marshal(c)
}

// validateRegions runs the region validator command on capture, from a file
// in a private directory it removes afterwards, and returns the number of
// windows of a validated load. A load it does not validate, its failure,
// output it cannot read, a run past timeout and output still held open
// regionValidatorWaitDelay after the validator ends are errors.
func validateRegions(command []string, capture []byte, timeout time.Duration) (int, error) {
	dir, err := os.MkdirTemp("", "bpf-ninja-regionval-")
	if err != nil {
		return 0, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	path := filepath.Join(dir, "capture.json")
	if err := os.WriteFile(path, capture, 0o600); err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, command[0], append(slices.Clone(command[1:]), path)...)
	cmd.WaitDelay = regionValidatorWaitDelay
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return 0, fmt.Errorf("timed out after %v", timeout)
	}
	if exit := (*exec.ExitError)(nil); errors.As(err, &exit) {
		return 0, fmt.Errorf("%w: %s", err, bytes.TrimSpace(exit.Stderr))
	} else if err != nil {
		return 0, err
	}
	var r struct {
		Validated bool
		Structure struct {
			Stage  string `json:"failed_stage"`
			Reason string
		}
		Windows []struct {
			Kind, Func, Rule, Reason string
			Start                    int
			Validated                bool
		}
		Counts struct{ Windows int }
	}
	if err := json.Unmarshal(out, &r); err != nil {
		return 0, fmt.Errorf("reading its result: %w", err)
	}
	if r.Validated {
		return r.Counts.Windows, nil
	}
	if r.Structure.Stage != "" {
		return 0, fmt.Errorf("not validated: stage %s: %s", r.Structure.Stage, r.Structure.Reason)
	}
	for _, w := range r.Windows {
		if !w.Validated {
			return 0, fmt.Errorf("not validated: %s window at %d in %s: rule %s: %s", w.Kind, w.Start, w.Func, w.Rule, w.Reason)
		}
	}
	return 0, errors.New("not validated")
}
