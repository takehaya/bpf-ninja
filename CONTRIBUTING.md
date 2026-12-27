# Contributing

Keep user guides, architecture documentation, and reproducible public examples
in this repository. Keep unpublished drafts, internal issue notes, review memos,
and raw research data in a separate private repository.

The reserved private paths are listed in `.public-content-policy.json` and
excluded by `.gitignore`. Published papers and talks belong under
`docs/publications/<name>/`. Prepare a separate public version and copy only
explicitly selected files; do not merge a private branch or its history.
Check embedded speaker notes, document metadata, links, and build dependencies
before pushing a publication branch. A public draft PR is already public.

Install the local checks after cloning. Python 3 and Lefthook are required:

```sh
lefthook install
python3 scripts/check-public-content.py --index
python3 scripts/check-public-content.py --head HEAD
```

The existing Lefthook configuration checks the index before a commit and reads
the exact refs passed by Git before a push. It checks every newly introduced
commit, including files added and subsequently deleted. New branches and tags
are checked relative to the fixed history baseline in the policy, not a guessed
upstream branch. That baseline leaves historical cleanup as a separate task;
the tip of every ref is always checked. Missing history causes a failure.

The `Public content` workflow runs the same check in CI. CI runs after upload;
local checks and keeping drafts outside the public checkout provide the earlier
protection. These path checks do not identify private content copied under a
different name, and local hooks can be bypassed. Review publication content
before uploading it. Private credentials are never needed to build or test the
public repository.

Run the guard's tests with:

```sh
python3 -m unittest discover -s scripts/tests -p 'test_public_content.py'
```

## Dependency updates

[Dependabot](.github/dependabot.yml) checks Go modules and GitHub Actions
weekly and Docker base images monthly. Review major updates separately.
For a `cilium/ebpf` update, check the kernel matrix. For a `DafnyRuntimeGo`
update, check compatibility with the compiler pinned in the regionval workflows
and the generated Go code. Keep the two documentation images on the same
Debian digest.

The Python versions in `docs/publications/ebpf_workshop_2026/requirements.txt`
reproduce the published figure and are outside the routine update schedule.

## Build and test

For pull requests and pushes to `main`, changes confined to `docs/`,
Markdown files, `.github/dependabot.yml` and `.release-please-manifest.json` skip the full Test and
Lint workflows. This also covers the changelog and version updates that
Release Please proposes. Public content checks still run. Pages builds the
site for changes to the book. The Documentation checks workflow runs the Go
tests that read specific guides and generated references.
If a new Go test reads a guide, include that path in
[`docs-check.yml`](.github/workflows/docs-check.yml).

Before merging a release pull request, describe what changed for users in
`docs/en/releases.md` and `docs/ja/releases.md`.

Use Go 1.26 or later on Linux.
The default build is static and needs no libpcap:

```sh
make build
make vet test
```

`make` defaults to `CGO_ENABLED=0` with no build tags.
To enable legacy `--cbpf` filters, install the libpcap development package (`libpcap-dev` on Debian/Ubuntu or `libpcap-devel` on Fedora/RHEL), then run:

```sh
make build-libpcap
make vet test CGO_ENABLED=1 GO_TAGS=enable_libpcap
```

The equivalent build command is `CGO_ENABLED=1 go build -tags enable_libpcap ./cmd/bpf-ninja`.
This binary needs libpcap at runtime.
The default build supports DSL filters, pcapng output, and conversion/merging; `--cbpf` and its assembly dumps return an error explaining how to enable legacy support.

The checks include a cognitive complexity limit for Go functions, measured by [cccc](https://github.com/moznion/cccc) with the settings in `cccc.toml`; `make install-lint-tools` installs the pinned release.
When a function goes over the limit, split it into helpers named for its phases or cases instead of raising the limit.
Tests, generated code and `tools/regionval` are not measured.

Local Lefthook checks default to the libpcap-free configuration.
To run the same checks with legacy support, use `CGO_ENABLED=1 GOFLAGS=-tags=enable_libpcap make lint`.
CI checks both configurations.
`make test-bpf` always enables legacy support for both test discovery and execution, and `make test-integration` builds the libpcap variant.
These privileged suites need root and clang with BPF support; see [the integration prerequisites](scripts/test/README.md).

| Command | Runs | Needs |
|---|---|---|
| `make test` | Unit tests (`go test ./...`), with no BPF | Nothing extra |
| `make test-bpf` | `scripts/test/privileged.py`: the privileged Go suites, including verifier load tests of the generated fentry, fexit and xdp programs | root, python3, clang, a C compiler and libpcap-dev, because it builds with `-tags enable_libpcap`. See [privileged tests](docs/privileged-tests.md) |
| `make test-integration` | `scripts/test/run_tests.sh`: a veth pair with a dummy XDP program, entry and exit capture, filters, pcap output and graceful shutdown. It removes the veth pair at the end | root, clang, tcpdump, python3, a C compiler (gcc) and libpcap-dev, because it runs `make build-libpcap` first |
| `make test-all` | All three | All of the above |

clang is needed only to run the BPF load tests locally.
Using bpf-ninja does not require it.

CI runs the privileged Go suites on kernels 6.1, 6.6, 6.12, 6.15, 6.18, 7.0, 7.1, 7.2 and 7.3-rc4 with [vimto](https://github.com/lmb/vimto) and QEMU.
The shell integration tests run once, on the kernel of the CI runner.
To run the load tests on one kernel locally, install vimto and QEMU first.
`.vimto.toml` runs the commands as root in the VM.

```sh
# Install vimto and QEMU
CGO_ENABLED=0 go install lmb.io/vimto@v0.4.0
sudo apt install qemu-system-x86

# One cell of the CI kernel matrix
python3 scripts/test/privileged.py --kernel 6.6

# Only the BPF verifier load tests, on a specific kernel
vimto -kernel :6.6 exec -- go test -v -count 1 -timeout 5m ./internal/program/ -run TestBpf
```

## Bytecode golden

`pkg/kunai/dsltest/testdata/golden` pins the bytecode kunai emits for every
filter the spec vectors compile and for a curated list: the evaluation filter
set, the tc load matrix, and a few netfilter and set filters. `go test ./...`
compares against it, so a refactor that should not change the output needs no
extra step.

When a change is meant to move bytecode or warnings, run `make golden-update`
and commit the result. It prints each filter that moved, with its instruction
counts and which part changed (`code` for the instructions, `meta` for the
capture length, set extractions and warnings). The curated `.asm` files show
the change as text. `make golden-diff GOLDEN_BASE=main` prints the text diff
of every filter between the base and the working tree, so a reviewer can check
the filters the manifest lists only by hash. An added or removed filter shows
in full against an empty file. The diff leaves out instruction
indexes, so inserted instructions do not renumber the rest of the program;
`GOLDEN_DIFF_INDEX=1` keeps them. To tell the outcomes apart in a script, run
`./scripts/golden-diff.sh BASE` directly: it exits 0 when no filter moved, 1
when one did, and 2 on an error such as a base without the golden test. `make`
reports any failing recipe as status 2. Adding spec vectors with
`make lean-gen` also needs `make golden-update`, because each new filter gets
a manifest line.

## Command and protocol references

Run `make docs-update` after changing command metadata or public protocol help, then review `docs/en/cli/generated/` and `docs/ja/cli/generated/`.
Run `make docs-check` or the normal Go tests to compare the checked-in references without writing them or loading BPF.
The generator uses urfave/cli v3 help and documentation interfaces.
Generate and compare the command reference on Linux x86-64; other platforms skip that comparison and refuse updates because the `inject-run` command definition differs.
When changing the generator, construct a fresh command graph for each help invocation and keep capture, injection, and map-management actions disabled.
Update the manually authored constraints and examples when behavior changes.
A generated flag table is not a substitute for those explanations.
