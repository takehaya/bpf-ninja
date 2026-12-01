//go:build linux && amd64

package syscallhook

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/takehaya/bpf-ninja/pkg/inject"
	"github.com/takehaya/bpf-ninja/pkg/injectcheck"
)

// loadCheckPolicy says whether the checker checks a rewrite whose check
// inputs gave err. With the region validator (validate), a rewrite the
// checker cannot be applied to is rejected, since it would load unvalidated.
func loadCheckPolicy(err error, failClosed, validate bool) (bool, error) {
	if err == nil {
		return true, nil
	}
	if errors.Is(err, inject.ErrCheckerNotApplicable) {
		if validate {
			return false, checkerRejection{fmt.Errorf("region validator rejected the transform: %v, so the rewrite was not validated; probe was not installed", err)}
		}
		if failClosed {
			return false, err
		}
		return false, nil
	}
	return false, checkerRejection{fmt.Errorf("checker rejected the transform: %w; probe was not installed", err)}
}

// checkerRejection is a rewrite the load-time checker refused.
type checkerRejection struct{ error }

func (e checkerRejection) Unwrap() error { return e.error }

// Layout hints remain untrusted; injectcheck accounts for every instruction.
func loadCheckInputs(original asm.Instructions, result *inject.LookupResultRaw, audit inject.StackAudit, stack inject.StackReport) (injectcheck.Certificate, injectcheck.Premises, error) {
	names, wrappers := map[string]bool{}, map[string]bool{}
	for _, h := range result.Hooks {
		names[h.Name] = true
		for _, site := range h.Sites {
			if site.Wrapper != "" {
				wrappers[site.Wrapper] = true
			}
		}
	}
	var spans, wrapped []injectcheck.Span
	for i := 0; i < len(result.Instructions); i++ {
		fn := btf.FuncMetadata(&result.Instructions[i])
		if fn == nil || !names[fn.Name] && !wrappers[fn.Name] {
			continue
		}
		end := i + 1
		for end < len(result.Instructions) && btf.FuncMetadata(&result.Instructions[end]) == nil {
			end++
		}
		if wrappers[fn.Name] {
			wrapped = append(wrapped, injectcheck.Span{Start: i, End: end})
		} else {
			spans = append(spans, injectcheck.Span{Start: i, End: end})
		}
		i = end - 1
	}
	cert, err := injectcheck.FromLabels(result.Instructions, len(original), spans)
	if err != nil {
		return cert, injectcheck.Premises{}, fmt.Errorf("checker cannot build instruction correspondence: %w", err)
	}
	cert.Wrappers = wrapped
	targets, err := inject.BuildLookupTargets(result.Instructions, result.Hooks)
	if err != nil {
		if errors.Is(err, inject.ErrCheckerNotApplicable) {
			return cert, injectcheck.Premises{}, err
		}
		return cert, injectcheck.Premises{}, fmt.Errorf("checker cannot build site targets: %w", err)
	}
	frames := make([]injectcheck.FrameFloor, 0, len(stack.Functions))
	for _, frame := range stack.Functions {
		frames = append(frames, injectcheck.FrameFloor{Start: frame.Start, LowestOffset: frame.Floor})
	}
	return cert, injectcheck.Premises{LowestOffset: audit.LowestOffset, Frames: frames, Targets: targets}, nil
}

// checkLoad validates the assembled wire stream, not the transformer's symbolic projection.
func checkLoad(original asm.Instructions, encoded []byte, cert injectcheck.Certificate, premises injectcheck.Premises) (injectcheck.Verdict, error) {
	out, err := asm.AppendInstructions(nil, bytes.NewReader(encoded), wire, "linux")
	if err != nil {
		cause := fmt.Errorf("decode load stream: %w", err)
		return injectcheck.Verdict{Kind: "load_encoding", Premises: premises, Reason: cause.Error()}, cause
	}
	verdict, err := (injectcheck.Pair{Format: injectcheck.FormatVersion, Original: injectcheck.Instructions(original),
		Transformed: injectcheck.Instructions(out), Certificate: cert, Premises: premises}).Validate()
	if err != nil {
		return verdict, fmt.Errorf("checker rejected [%s]: %w", verdict.Kind, err)
	}
	return verdict, nil
}
