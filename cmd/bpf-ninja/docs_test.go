package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/takehaya/bpf-ninja/pkg/kunai"
	"github.com/takehaya/bpf-ninja/pkg/kunai/dslvocab"
	"github.com/urfave/cli/v3"
)

var updateDocs = flag.Bool("update-docs", false, "update generated CLI and protocol references")

// Each help invocation gets a fresh command graph. Running --help initializes
// urfave's built-in help/version/completion commands and inherited flags without
// running capture, conversion, injection or map operations. Guard application
// actions so a change in help handling fails the generator rather than doing
// real work.
func docsCommand(t *testing.T, path []string) (*cli.Command, string) {
	t.Helper()
	root := newRootCommand()
	root.Version = "source checkout"
	var guard func(*cli.Command)
	guard = func(cmd *cli.Command) {
		cmd.Action = func(context.Context, *cli.Command) error {
			return fmt.Errorf("documentation attempted to execute %s", cmd.Name)
		}
		for _, child := range cmd.Commands {
			guard(child)
		}
	}
	guard(root)
	var out bytes.Buffer
	root.Writer, root.ErrWriter = &out, &out
	args := append([]string{root.Name}, path...)
	args = append(args, "--help")
	if err := root.Run(context.Background(), args); err != nil {
		t.Fatalf("help for %v: %v", path, err)
	}
	cmd := root
	for _, name := range path {
		cmd = cmd.Command(name)
		if cmd == nil {
			t.Fatalf("command missing: %v", path)
		}
	}
	return cmd, out.String()
}

// docsLanguage holds the prose of the generated references in one language.
// The help output, the flag data and the protocol catalogue are the same in
// every language.
type docsLanguage struct {
	dir            string // docs/<dir>/cli/generated
	commandsIntro  string
	flagTableHead  string
	hiddenDefault  string
	protocolsIntro string
}

var docsLanguages = []docsLanguage{
	{
		dir: "ja",
		commandsIntro: "`make docs-update` で更新し、`make docs-check` で生成元との差分を検査します。\n" +
			"この文書を含むソースのコマンド定義と urfave/cli の help から生成しています。\n" +
			"説明文は CLI と共通の英語です。各 flag の使い方は、[ドキュメントの入口](../../README.md)から目的のページへ進んで確認してください。\n\n" +
			"表の必須列は flag metadata の Required を示します。\nAction 内の入力検査は表に含まれません。\n" +
			"複数値列は slice/map flag が複数の値を受け付けるかを示します。\nmode などの組合せ条件は、各コマンドのページを確認してください。\n" +
			"各表には、そのコマンドの公開 flag を記載します。\nhelp ブロックには、継承した flag を含む実際の help 出力を記録します。\n" +
			"非表示の flag と completion command は一覧の対象外です。\n組込みの `help [command]` / `--help` も利用できます。\n\n",
		flagTableHead: "| Flag / aliases | 型 | 既定値の表示 | 必須 | 複数値 | 環境変数 |\n",
		hiddenDefault: "(help では省略)",
		protocolsIntro: "`make docs-update` で更新し、`make docs-check` で生成元との差分を検査します。\n" +
			"`--dsl-help` と同じ公開 help API と、同梱の vocabulary から生成しています。\n" +
			"掲載する field の範囲は help と同じです。\n内部 field のうち help が表示しないものは含めません。\noffset と可変長構造の注記を併せて読んでください。\n" +
			"式の書き方と型の詳細は、[DSL 文法](../../dsl-grammar.md)と[型の仕様](../../dsl-types.md)を参照してください。\n\n",
	},
	{
		dir: "en",
		commandsIntro: "Run `make docs-update` to regenerate this file; `make docs-check` fails when it differs from the source.\n" +
			"It is generated from the command definitions and the urfave/cli help of the source tree that contains it.\n" +
			"The descriptions are the English text the CLI prints. To learn how to use a flag, start at the [documentation home](../../README.md) and go to the page for your task.\n\n" +
			"The Required column shows the Required setting in the flag metadata.\nChecks that a command makes on its input when it runs are not shown.\n" +
			"The Multiple column shows whether a slice or map flag accepts more than one value.\nFor the flags that a mode or another flag requires, see the page of each command.\n" +
			"Each table lists the public flags of its command.\nThe help block shows the actual help output, including inherited flags.\n" +
			"Hidden flags and the completion command are not listed.\nThe built-in `help [command]` and `--help` are available as well.\n\n",
		flagTableHead: "| Flag / aliases | Type | Default shown | Required | Multiple | Environment variables |\n",
		hiddenDefault: "(not shown in help)",
		protocolsIntro: "Run `make docs-update` to regenerate this file; `make docs-check` fails when it differs from the source.\n" +
			"It is generated from the bundled vocabulary through the same public help API as `--dsl-help`.\n" +
			"It lists the same fields as the help.\nInternal fields that the help does not show are left out.\nRead the notes on offsets and variable-length structures together with the fields.\n" +
			"For how to write expressions and for the details of types, see the [DSL grammar](../../dsl-grammar.md) and the [type reference](../../dsl-types.md).\n\n",
	},
}

func docsCell(s string) string {
	s = html.EscapeString(s)
	s = strings.ReplaceAll(s, "|", "&#124;")
	s = strings.ReplaceAll(s, "\n", "<br>")
	return "<code>" + s + "</code>"
}

func commandReference(t *testing.T, lang docsLanguage) []byte {
	t.Helper()
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		if *updateDocs {
			t.Fatal("regenerate the command reference on Linux x86-64")
		}
		t.Skip("command reference uses Linux x86-64 command definitions")
	}
	var out bytes.Buffer
	out.WriteString("# CLI reference\n\n<!-- Generated by cmd/bpf-ninja/docs_test.go; do not edit. -->\n\n")
	out.WriteString(lang.commandsIntro)
	var visit func([]string)
	visit = func(path []string) {
		cmd, help := docsCommand(t, path)
		name := strings.Join(append([]string{"bpf-ninja"}, path...), " ")
		fmt.Fprintf(&out, "## %s\n\n```text\n%s```\n\n", name, help)
		out.WriteString(lang.flagTableHead + "|---|---|---|---|---|---|\n")
		for _, f := range cmd.VisibleFlags() {
			doc, ok := f.(cli.DocGenerationFlag)
			if !ok {
				t.Fatalf("flag %v has no documentation interface", f.Names())
			}
			required := false
			if r, ok := f.(cli.RequiredFlag); ok {
				required = r.IsRequired()
			}
			multi := false
			if m, ok := f.(cli.DocGenerationMultiValueFlag); ok {
				multi = m.IsMultiValueFlag()
			}
			// Mirror the help text: an explicit DefaultText, else the flag's value.
			value := doc.GetDefaultText()
			if value == "" && doc.TakesValue() && !required {
				value = doc.GetValue()
			}
			if !doc.IsDefaultVisible() {
				value = lang.hiddenDefault
			}
			fmt.Fprintf(&out, "| %s | %s | %s | %t | %t | %s |\n", docsCell(strings.Join(f.Names(), ", ")), docsCell(doc.TypeName()), docsCell(value), required, multi, docsCell(strings.Join(doc.GetEnvVars(), ", ")))
		}
		out.WriteString("\n")
		for _, child := range cmd.VisibleCommands() {
			visit(append(slices.Clone(path), child.Name))
		}
	}
	visit(nil)
	return append(bytes.TrimRight(out.Bytes(), "\n"), '\n')
}

func protocolReference(t *testing.T, lang docsLanguage) []byte {
	t.Helper()
	var out bytes.Buffer
	out.WriteString("# Bundled protocol reference\n\n<!-- Generated by cmd/bpf-ninja/docs_test.go; do not edit. -->\n\n")
	out.WriteString(lang.protocolsIntro + "```text\n")
	if err := kunai.WriteProtocolCatalogue(&out); err != nil {
		t.Fatal(err)
	}
	out.WriteString("```\n\n")
	v, err := dslvocab.Bundled()
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(v))
	for name := range v {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		fmt.Fprintf(&out, "## %s\n\n```text\n", name)
		if err := kunai.WriteProtocolHelp(&out, name); err != nil {
			t.Fatal(err)
		}
		out.WriteString("```\n\n")
	}
	return append(bytes.TrimRight(out.Bytes(), "\n"), '\n')
}

func TestDocumentation(t *testing.T) {
	for _, lang := range docsLanguages {
		for _, tc := range []struct {
			name     string
			generate func(*testing.T, docsLanguage) []byte
		}{
			{"commands.md", commandReference},
			{"protocols.md", protocolReference},
		} {
			t.Run(lang.dir+"/"+tc.name, func(t *testing.T) {
				got := tc.generate(t, lang)
				if !bytes.Equal(got, tc.generate(t, lang)) {
					t.Fatal("reference generation is not deterministic")
				}
				path := filepath.Join("..", "..", "docs", lang.dir, "cli", "generated", tc.name)
				if *updateDocs {
					if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, got, 0644); err != nil {
						t.Fatal(err)
					}
				}
				want, err := os.ReadFile(path)
				if err != nil {
					t.Fatalf("%v; run make docs-update", err)
				}
				if !bytes.Equal(got, want) {
					t.Fatalf("%s is stale; run make docs-update and review the diff", path)
				}
			})
		}
	}
}

func TestFollowDocumentationDescribesProgramAdmission(t *testing.T) {
	for path, want := range map[string]string{
		"../../docs/en/inject-hook-capture.md": "whether they follow the same hook or different hooks",
		"../../docs/ja/inject-hook-capture.md": "同じ hook でも異なる hook でも",
	} {
		contents, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(contents, []byte(want)) {
			t.Errorf("%s does not explain program-level follower admission", path)
		}
	}
}

func TestFollowDocumentationDescribesScopeAndDeadline(t *testing.T) {
	for path, wants := range map[string][]string{
		"../../docs/en/inject-hook-capture.md": {
			"programs of the same kind (XDP, tc, cgroup-skb or netfilter)",
			"Another target thread keeps running until it reaches a stop",
			"If a retry attaches the observer, the capture reports a `late` gap",
			"holds that load for at most one second",
		},
		"../../docs/ja/inject-hook-capture.md": {
			"同じ種類 (XDP、tc、cgroup-skb、netfilter) のプログラム",
			"停止点 (program または BTF のロード、signal、`--stop-every-syscall`",
			"再試行で observer を attach できた場合は、ロードからの時間を含む `late` gap",
		},
		"../../README.md":                      {"holds each load for at most one second"},
		"../../docs/ja/architecture/README.md": {"1 回のロードにつき最大 1 秒間 loader を止めておく"},
		"../../docs/en/architecture/README.md": {"holds that load for at most one second"},
	} {
		contents, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range wants {
			if !bytes.Contains(contents, []byte(want)) {
				t.Errorf("%s does not contain %q", path, want)
			}
		}
	}
}
