package regionval

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The validator shares no code with the rest of bpf-ninja: its packages
// import no other package of the module, and only the bpf-ninja command
// imports them. Every Go file of the module counts, tests included.
func TestIndependentOfTheRewriter(t *testing.T) {
	const module, self = "github.com/takehaya/bpf-ninja", "github.com/takehaya/bpf-ninja/tools/regionval"
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	files := 0
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			// The go tool skips these too.
			if name := d.Name(); rel != "." && (strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || name == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		files++
		inside := strings.HasPrefix(rel, "tools/regionval/")
		for _, spec := range f.Imports {
			imp, _ := strconv.Unquote(spec.Path.Value)
			ofModule := imp == module || strings.HasPrefix(imp, module+"/")
			validator := imp == self || strings.HasPrefix(imp, self+"/")
			switch {
			case inside && ofModule && !validator:
				t.Errorf("%s imports %s: the validator must not use the rest of the module", rel, imp)
			case !inside && validator && !strings.HasPrefix(rel, "cmd/bpf-ninja/"):
				t.Errorf("%s imports %s: only cmd/bpf-ninja may use the validator", rel, imp)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 100 {
		t.Fatalf("parsed only %d Go files under %s", files, root)
	}
}
