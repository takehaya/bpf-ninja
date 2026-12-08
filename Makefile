.PHONY: build build-libpcap clean test test-unit test-bpf test-integration test-all vet goreleaser
.PHONY: install-lint-tools lint lint-ci p4c-check lean-build lean-gen lean-vocab golden-update golden-diff
.PHONY: regionval-test regionval-check helpergen-check

BINARY = bpf-ninja
DIFF_FROM_BRANCH_NAME ?= main
CGO_ENABLED ?= 0
export CGO_ENABLED
GO_TAGS ?=
GO_TAG_FLAGS = $(if $(strip $(GO_TAGS)),-tags '$(GO_TAGS)')

build:
	go build $(GO_TAG_FLAGS) -o $(BINARY) ./cmd/bpf-ninja/

build-libpcap: ## Build the legacy tcpdump/cBPF configuration (needs libpcap-dev)
	$(MAKE) build CGO_ENABLED=1 GO_TAGS=enable_libpcap

vet:
	go vet $(GO_TAG_FLAGS) ./...

## Lint:

install-lint-tools: ## install lint tools
	./scripts/install_lint_tools.sh

lint: ## Run lefthook pre-commit on all files
	lefthook run pre-commit --all-files

# bash with pipefail, so that a git diff that fails makes lint-ci fail
# instead of handing lefthook an empty list.
lint-ci: SHELL := /bin/bash
lint-ci: .SHELLFLAGS := -o pipefail -c
lint-ci: ## Run lefthook pre-commit on changed files (for CI)
	@git rev-parse --verify --quiet '$(DIFF_FROM_BRANCH_NAME)^{commit}' >/dev/null || \
		{ echo "lint-ci: $(DIFF_FROM_BRANCH_NAME) is not a commit" >&2; exit 1; }
	@if ! git diff --quiet $(DIFF_FROM_BRANCH_NAME) HEAD; then \
		{ git diff --name-only -z --diff-filter=d $(DIFF_FROM_BRANCH_NAME) HEAD && \
		  git diff --name-only -z --no-renames --diff-filter=D $(DIFF_FROM_BRANCH_NAME) HEAD -- '*.go'; } | \
		lefthook run pre-commit --files-from-stdin; \
	fi

test: test-unit

test-unit:
	go test $(GO_TAG_FLAGS) ./...

test-bpf:
	sudo env "PATH=$(PATH)" "HOME=$(HOME)" "GOPATH=$$(go env GOPATH)" "GOMODCACHE=$$(go env GOMODCACHE)" \
		CGO_ENABLED=1 python3 scripts/test/privileged.py

test-bench-run:
	sudo env "PATH=$(PATH)" "HOME=$(HOME)" "GOPATH=$$(go env GOPATH)" "GOMODCACHE=$$(go env GOMODCACHE)" \
		bash benchmark/microbench/run_runtime.sh

test-integration: build-libpcap
	sudo scripts/test/run_tests.sh

test-all: test-unit test-bpf test-integration

lean-build: ## Build the Lean 4 spec (needs elan; not part of test-unit)
	cd spec/lean && lake build

lean-vocab: ## Regenerate spec/lean/Kunai/VocabData.lean from the bundled .p4 vocabulary
	go run ./spec/lean/gen/vocab2lean > spec/lean/Kunai/VocabData.lean.tmp \
		&& mv spec/lean/Kunai/VocabData.lean.tmp spec/lean/Kunai/VocabData.lean

lean-gen: ## Regenerate the vocabulary and pkg/kunai/dsltest/testdata/spec_vectors*.json from the Lean spec
	$(MAKE) lean-vocab
	$(MAKE) lean-build
	mkdir -p pkg/kunai/dsltest/testdata
	spec/lean/.lake/build/bin/gen > pkg/kunai/dsltest/testdata/spec_vectors.json.tmp \
		&& mv pkg/kunai/dsltest/testdata/spec_vectors.json.tmp pkg/kunai/dsltest/testdata/spec_vectors.json
	spec/lean/.lake/build/bin/gen --generated > pkg/kunai/dsltest/testdata/spec_vectors_gen.json.tmp \
		&& mv pkg/kunai/dsltest/testdata/spec_vectors_gen.json.tmp pkg/kunai/dsltest/testdata/spec_vectors_gen.json

regionval-test: ## Run the region validator's Go tests (tools/regionval, no Dafny needed)
	$(MAKE) -C tools/regionval test

regionval-check: ## Run the region validator's CI steps (needs dafny and goimports; see tools/regionval/README.md)
	$(MAKE) -C tools/regionval ci

helpergen-check: ## Compare the generated helper tables with a Linux tree: make helpergen-check KSRC=<linux source tree>
	@if [ -z "$(KSRC)" ]; then \
		echo "helpergen-check: KSRC is not set; give the Linux source tree the tables come from, e.g. make helpergen-check KSRC=\$$HOME/src/linux-7.0.13" >&2; \
		exit 2; \
	fi
	go run ./tools/helpergen -ksrc "$(KSRC)" -check

p4c-check: ## Validate bundled .p4 vocab with the official p4c parser (docker required)
	./scripts/p4c-check.sh

goreleaser: ## build with goreleaser
	goreleaser release --snapshot --clean

clean:
	rm -f $(BINARY)

golden-update: ## Rewrite the bytecode golden (pkg/kunai/dsltest/testdata/golden) and list the filters that moved
	cd pkg/kunai/dsltest && go test -run '^TestGolden$$' -update

GOLDEN_BASE ?= main
golden-diff: ## Diff every golden filter's text between GOLDEN_BASE (default main) and the working tree, without instruction indexes (GOLDEN_DIFF_INDEX=1 keeps them); scripts/golden-diff.sh exits 0 same, 1 moved, 2 error
	./scripts/golden-diff.sh "$(GOLDEN_BASE)"

.PHONY: docs-update docs-check

docs-update: ## Regenerate CLI and protocol references without loading BPF
	go test $(GO_TAG_FLAGS) ./cmd/bpf-ninja -run '^TestDocumentation$$' -count=1 -update-docs

docs-check: ## Fail if generated references drift from this checkout
	go test $(GO_TAG_FLAGS) ./cmd/bpf-ninja -run '^TestDocumentation$$' -count=1

.PHONY: figures figures-image figures-local site site-image site-local site-serve

DOCKER ?= $(shell command -v docker 2>/dev/null || { test ! -x /Applications/Docker.app/Contents/Resources/bin/docker || printf '%s' /Applications/Docker.app/Contents/Resources/bin/docker; } || : )
ifeq ($(strip $(DOCKER)),)
DOCKER = docker
endif

FIGURES_IMAGE ?= bpf-ninja-figures:bookworm
SITE_IMAGE ?= bpf-ninja-site:bookworm
# The site has a Japanese book in build/site/ja/ and an English book in
# build/site/en/. SITE_VERSIONS=1 also builds each release tag that has
# docs/OUTLINE.md into build/site/vX.Y.Z/. In Docker this mounts the git
# directory read-only, at its own path so that a linked worktree also finds it.
SITE_VERSIONS ?=
SITE_BUILD_FLAGS = $(if $(SITE_VERSIONS),--all-versions)
SITE_GIT_DIR = $(if $(SITE_VERSIONS),$(shell git rev-parse --path-format=absolute --git-common-dir))

figures-image: ## Build the Docker image for compiling TikZ figures to SVG
	"$(DOCKER)" build -f docs/figures/Dockerfile -t "$(FIGURES_IMAGE)" docs/figures

figures: figures-image ## Compile docs/figures/tikz/*.tex to docs/figures/svg/*.svg in Docker
	"$(DOCKER)" run --rm --network none --user "$$(id -u):$$(id -g)" \
	  -v "$(CURDIR)/docs/figures:/work/docs/figures" \
	  "$(FIGURES_IMAGE)" sh docs/figures/build-figures.sh

figures-local: ## Compile docs/figures/tikz/*.tex to docs/figures/svg/*.svg using local lualatex
	sh docs/figures/build-figures.sh

site-image: ## Build the Docker image for generating the mdBook documentation site
	"$(DOCKER)" build --platform linux/amd64 -f docs/website/Dockerfile -t "$(SITE_IMAGE)" docs/website

site: site-image ## Build the mdBook documentation site into build/site/ in Docker (SITE_VERSIONS=1 adds release tags)
	@mkdir -p build
	"$(DOCKER)" run --rm --network none --user "$$(id -u):$$(id -g)" \
	  -e MDBOOK_SITE_URL \
	  -v "$(CURDIR):/work:ro" \
	  -v "$(CURDIR)/build:/work/build" \
	  $(if $(SITE_GIT_DIR),-v "$(SITE_GIT_DIR):$(SITE_GIT_DIR):ro") \
	  "$(SITE_IMAGE)" python3 docs/website/build.py $(SITE_BUILD_FLAGS)

site-local: ## Build the mdBook documentation site into build/site/ using local mdbook (SITE_VERSIONS=1 adds release tags)
	python3 docs/website/build.py $(SITE_BUILD_FLAGS)

site-serve: ## Serve build/site/ locally on http://localhost:8000/
	python3 -m http.server -d build/site 8000
