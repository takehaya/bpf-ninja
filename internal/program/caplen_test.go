package program

import (
	"testing"

	"github.com/takehaya/bpf-ninja/pkg/kunai/codegen"
)

// TestFinishCompileCaptureAll pins that a `capture all` clause keeps the
// default capture length unless another clause asks for more.
func TestFinishCompileCaptureAll(t *testing.T) {
	for _, c := range []struct {
		capture codegen.CaptureInfo
		want    int
	}{
		{codegen.CaptureInfo{CaptureAll: true, MaxCapLen: 54}, 0},
		{codegen.CaptureInfo{CaptureAll: true, MaxCapLen: 9000}, 9000},
		{codegen.CaptureInfo{MaxCapLen: 54}, 54},
	} {
		out := codegen.Output{Capture: c.capture}
		if err := finishCompile(&out, nil); err != nil {
			t.Fatal(err)
		}
		if out.Capture.MaxCapLen != c.want {
			t.Errorf("%+v: MaxCapLen = %d, want %d", c.capture, out.Capture.MaxCapLen, c.want)
		}
	}
}
