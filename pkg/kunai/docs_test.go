package kunai

import (
	"io/fs"
	"os"
	"regexp"
	"testing"
	"testing/fstest"

	"github.com/takehaya/bpf-ninja/pkg/kunai/codegen"
	"github.com/takehaya/bpf-ninja/pkg/kunai/protocols"
	"github.com/takehaya/bpf-ninja/pkg/kunai/vocab"
)

// TestAuthoringGuideExamples loads every complete vocabulary file of the
// authoring guide next to the bundled ones.
func TestAuthoringGuideExamples(t *testing.T) {
	example := regexp.MustCompile("(?s)```p4\n(// pkg/kunai/protocols/(\\w+)\\.p4\n.*?)```")
	for _, lang := range []string{"en", "ja"} {
		page, err := os.ReadFile("../../docs/" + lang + "/dsl-vocab-authoring.md")
		if err != nil {
			t.Fatal(err)
		}
		files := fstest.MapFS{}
		if err := fs.WalkDir(protocols.FS, ".", func(name string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() {
				return err
			}
			data, err := protocols.FS.ReadFile(name)
			files[name] = &fstest.MapFile{Data: data}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		examples := example.FindAllSubmatch(page, -1)
		if len(examples) != 2 {
			t.Errorf("%s: found %d complete examples, want 2", lang, len(examples))
		}
		for _, m := range examples {
			files[string(m[2])+".p4"] = &fstest.MapFile{Data: m[1]}
		}
		v, err := vocab.Load(files, ".")
		if err != nil {
			t.Errorf("%s: %v", lang, err)
			continue
		}
		for _, m := range examples {
			if _, err := CompileWithVocab("eth/ipv4/udp/"+string(m[2]), v, codegen.Capabilities{}); err != nil {
				t.Errorf("%s: %v", lang, err)
			}
		}
	}
}
