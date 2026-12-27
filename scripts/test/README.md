# Integration tests

Run `make test-integration` with root access, clang with BPF support, iproute2, ping, bpftool, tcpdump, and libpcap development files installed.
The target builds with `CGO_ENABLED=1` and `-tags enable_libpcap` so legacy `--cbpf` cases run too.
The suite creates the `xdptest`,
`xdptctest`, and `xdpargtest` namespaces and their test interfaces. Run one suite
at a time and do not reuse those names for other work.

`capture_helpers.sh` waits for the CLI's `capturing (...)...` reader-ready line
before sending test traffic. A successful capture requires exit status 0 and
exactly one `N packets captured` shutdown summary. Negative tests signal the
actual capture process after sending traffic; a missing summary, timeout,
premature exit, or signal termination without graceful shutdown is a failure.
Diagnostics are printed on failure. An explicit return status of 77 denotes an
optional capability skip; diagnostic text alone cannot turn a failure into a
skip. Final-file content checks are separate from these lifecycle checks.

Run the helper fault-injection tests without root or network setup:

```sh
python3 -m unittest discover -s scripts/tests -p test_capture_helpers.py -v
go test ./internal/testutil
```

The Go compiler helper skips only a missing clang in local runs. With `CI=true`
or `CI=1`, missing clang fails too. An installed compiler returning an error
always fails the test, including invalid C or missing BPF target support.

`BINARY` can select another executable for `run_tests.sh`; it must be built with `-tags enable_libpcap`.
Both shell suites check legacy compilation before creating network resources.
The helper tests use `CAPTURE_READY_POLLS`, `CAPTURE_TIMEOUT` (seconds), and `CAPTURE_SETTLE`
(seconds) to exercise startup and timeout failures quickly.

For a VM scenario that replaces a program under a running capture, see the [follow scenario](follow/README.md).
`scripts/test/privileged.py` runs it after the Go suites.

For an isolated VM check of `inject-run` map type supplementation without interface attachment, see the [map type fixture](../../pkg/syscallhook/testdata/maptypes/README.md).
It uses the default libpcap-free build and `BPF_PROG_TEST_RUN`.

`scripts/test/docs-capture.sh` and `scripts/test/docs-stat.sh` run the documented capture and `--stat` counting commands inside temporary network namespaces.
`docs-capture.sh` requires the `enable_libpcap` build because it exercises `--cbpf`.
`docs-stat.sh` uses the default libpcap-free build, compiles `scripts/test/stat_demo.c` with clang in its output directory, checks `--stat` counts and completion status against sent traffic, and runs the `inject-run` counter workflow on x86_64.
