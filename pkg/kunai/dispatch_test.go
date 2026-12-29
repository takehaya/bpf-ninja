package kunai

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/takehaya/bpf-ninja/pkg/kunai/dslvocab"
	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab"
)

func TestCompileDeclaredPairs(t *testing.T) {
	v, err := dslvocab.Bundled()
	if err != nil {
		t.Fatal(err)
	}
	for parent := range v {
		for name, child := range v {
			expr := parent + "/" + name
			t.Run(expr, func(t *testing.T) {
				_, err := compileForTest(expr)
				if slices.ContainsFunc(child.Consts, func(c vocab.DispatchConst) bool { return c.Parent == parent }) {
					if err != nil {
						t.Fatal(err)
					}
				} else if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("no dispatch constant for %q under %q", name, parent)) {
					t.Fatalf("%s: want missing dispatch error, got %v", expr, err)
				}
			})
		}
	}
}
