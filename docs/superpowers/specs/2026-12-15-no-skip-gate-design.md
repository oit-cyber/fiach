# No-skip test gate

Date: 2026-12-15. Status: design (user: "proceed with recommendations").
Issue: #20.

## Intent

Some tests prove a safety rule but skip when the machine cannot run them, and
`make check` does not show skips. `TestGraph_NoNetwork` proves that the graph
needs no network; it skips when `unshare -rn` fails, which the default Ubuntu
24.04 runner can cause (AppArmor restricts unprivileged user namespaces). A
green CI run then does not prove that the test ran. The practice comes from
goolang, where a missing tool fails the gate.

## Goals

- `make test` fails on every skip that is not on a committed list of
  permitted skips. Each entry has a reason.
- `make test` fails when a test on a small committed list of required tests
  does not pass (skipped, absent, renamed).
- An entry on the permitted list that no longer skips fails too, so the list
  only shrinks to the truth.
- CI lets `unshare -rn` work, so `TestGraph_NoNetwork` runs there.
- The checker has its own tests, including a positive control that it fails
  on an unplanned skip.

## Non-goals

- `make race` and `make fuzz` stay as they are (no gate there).
- No change to the tests that skip; the gate reads their result.
- No third-party test runner (gotestsum and so on): standard library only.

## Approaches

- **A. Permitted-skip list, plus a small required list (chosen).** Any new
  skip fails by default; the required list catches a deleted or renamed
  proof. Two short files to keep.
- **B. Required list only.** Catches removal, but a new safety test that
  skips passes until someone lists it.
- **C. Tests call t.Fatal in place of t.Skip under an environment variable.**
  No list, but every skip site changes, and a deleted test passes.

## Design

- `tools/skipgate`: a `main` package, standard library only, not part of the
  release (the release builds `./cmd/fiach` only). It reads `go test -json`
  output on standard input and the two lists by path, and exits 1 with one
  line for each violation.
- Strict input: a line that is not a JSON object, or a line over 1 MiB, is
  an error (go 1.27 emits build output as JSON events, so stdout holds JSON
  only). An empty input (no test results) is an error.
- Lists in `tools/skipgate/`: `skips.tsv` (package, test, reason) and
  `required.tsv` (package, test, reason). Package paths are module-relative
  (`internal/graph`). A line with an empty field, a duplicate key, or a
  malformed package path is an error. `#` lines are comments.
- Rules, for each run:
  - a skip whose (package, test) is not in `skips.tsv`: violation;
  - a `skips.tsv` entry with no skip in the run: violation (stale entry);
  - a `required.tsv` entry with no `pass` in the run: violation.
- For a failed test, the gate prints the test's own output lines, because
  `-json` hides the normal output.
- `make test` writes each `go test -json` run (default tags and
  `fiach_auto`) to a file under a temporary folder, keeps the `go test` exit
  status, runs the gate over each, and fails when either fails.
- Required list: `TestGraph_NoNetwork`, the three boundary rules
  (`TestImports_NetworkOnlyInRespond`, `TestImports_GraphdbOnlyInGraph`,
  `TestImports_NoGraphInPolicyRespondApproval`), and their guard
  (`TestImports_GuardSeesAViolation`).
- Permitted skips today: `TestGraph_NoNetworkChild` and
  `TestGraph_NoNetworkChildCanSeeDialFail` (run only as children), and
  `TestWriteFixtures` (a fixture generator).
- CI `check` job: a step before `make check` runs
  `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`.
- `CLAUDE.md` (Workflow) says how to add a permitted skip or a required test.

## Constraints

- Red-first TDD; `make check` before each commit. The gate reads our own
  output, not customer input, so it gets strict parsing but no fuzz target.
- No em-dashes in human-facing text; Australian spelling.

## Left to the builder

- The exact violation text, inside "one line, names package and test".
- Whether the Makefile logic stays inline or moves to `scripts/test.sh`.
