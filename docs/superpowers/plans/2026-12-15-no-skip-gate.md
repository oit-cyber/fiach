# No-skip test gate Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `make test` fails when a test skips without a listed reason, or when a required safety test does not pass, and CI lets `TestGraph_NoNetwork` run.

**Architecture:** A standard-library `main` package, `tools/skipgate`, reads `go test -json` output and two TSV lists and reports violations. The Makefile runs it over both test runs. CI enables unprivileged user namespaces before `make check`.

**Tech Stack:** Go 1.27, `encoding/json/v2`, GNU make, GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-15-no-skip-gate-design.md`

## Global Constraints

- Red-first TDD; the commit message records what the red run printed.
- An absence test has a positive control that proves the check can fail.
- `make check` passes before each commit.
- Standard library only; `tools/skipgate` is not in the release (`scripts/release.sh` builds `./cmd/fiach` only).
- Input limits: one line at most 1 MiB; a non-JSON line, a line that is not an object, or input with no test result is an error.
- List files: `tools/skipgate/skips.tsv` and `tools/skipgate/required.tsv`, three tab-separated fields (module-relative package, test name, reason), `#` comments, no empty field, no duplicate (package, test).
- Error text names the file, the line number and the rule; it does not echo input bytes.
- Conventional commits ending with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`; commit with `git -c gpg.ssh.program=ssh-keygen commit` in a retry loop.
- No em-dashes in human-facing text. Australian spelling.

## Review Focus

1. A skip in a subtest (`TestX/case`): the gate keys on the full name, so it is a violation unless listed. Task 1 pins it.
2. A package-level skip event (no `Test` field, for a package with no tests): ignored. Task 1 pins it.
3. `go test` fails and the gate passes (or the reverse): `make test` fails in both conditions. Task 2 pins it with a positive control.
4. A test that runs in both the default and the `fiach_auto` run: the gate checks each run on its own, so a skip in either run counts. Task 2 runs the gate on both files.
5. Output from a failed test is lost under `-json`: the gate prints the failed test's output lines. Task 1 pins it.

---

### Task 1: `tools/skipgate`

**Files:**
- Create: `tools/skipgate/main.go` (flag parsing, exit codes), `tools/skipgate/gate.go` (pure logic), `tools/skipgate/gate_test.go`, `tools/skipgate/skips.tsv`, `tools/skipgate/required.tsv`

**Interfaces:**
- Produces:
  - `type Key struct{ Package, Test string }` (Package is module-relative, without `github.com/oit-cyber/fiach/`)
  - `func LoadList(name string, r io.Reader) (map[Key]string, error)` (value = reason)
  - `type Result struct{ Passed, Skipped, Failed map[Key]bool; Output map[Key][]string }`
  - `func ReadEvents(r io.Reader) (Result, error)`
  - `func Check(res Result, skips, required map[Key]string) []string` (violations, sorted)
  - CLI: `go run ./tools/skipgate -skips tools/skipgate/skips.tsv -required tools/skipgate/required.tsv < run.json`; exit 0 clean, 1 on violation or bad input; prints each violation and, for each failed test, its output.

- [ ] **Step 1: Write the failing tests**

```go
func TestLoadList(t *testing.T)                    // good file with a comment line -> 2 keys with reasons
func TestLoadList_Rejects(t *testing.T)            // 2 fields; empty reason; duplicate key; package with "github.com/" prefix or a space -> error naming file and line
func TestReadEvents(t *testing.T)                  // pass, skip, fail events for TestA, TestB/sub, TestC; a package event with no Test is ignored; output lines of TestC kept
func TestReadEvents_Rejects(t *testing.T)          // "not json", "[1]", a 1 MiB+1 line, empty input, input with only package events -> error
func TestCheck_UnlistedSkipFails(t *testing.T)     // positive control: a skip not in skips -> one violation naming package and test
func TestCheck_ListedSkipPasses(t *testing.T)      // the same skip listed -> no violation
func TestCheck_StaleSkipEntryFails(t *testing.T)   // listed skip that passed or is absent -> violation
func TestCheck_RequiredMustPass(t *testing.T)      // required test skipped, absent, failed -> one violation each; passed -> none
func TestCheck_SubtestKeyIsFullName(t *testing.T)  // skip of TestX/case with only TestX listed -> violation
func TestLists_AreValid(t *testing.T)              // the committed skips.tsv and required.tsv load
```

- [ ] **Step 2: Run them to see them fail**

Run: `go test ./tools/skipgate/`
Expected: FAIL to build (`undefined: LoadList`).

- [ ] **Step 3: Implement** the interfaces above, and write the two lists from the spec (Design: required list, permitted skips) with their reasons.

- [ ] **Step 4: Run**

Run: `go test ./tools/skipgate/` and `go test -json -count=1 ./... | go run ./tools/skipgate -skips tools/skipgate/skips.tsv -required tools/skipgate/required.tsv`
Expected: PASS, then exit 0 on this machine (where `unshare -rn` works).

- [ ] **Step 5: Mutation checks** (each restored): `Check` ignores unlisted skips; `Check` skips the stale-entry rule; `ReadEvents` accepts a non-JSON line. Expected: a Task 1 test fails for each.

- [ ] **Step 6: Commit** `feat(tools): add a gate that fails on an unlisted test skip`

### Task 2: `make test` runs the gate, and CI enables user namespaces

**Files:**
- Modify: `Makefile` (`test` target), `.github/workflows/ci.yml` (`check` job), `CLAUDE.md` (Workflow)
- Create: `scripts/test.sh` if the Makefile recipe passes about five lines
- Test: `scripts/test-gate-selftest.sh` or a Go test that runs the recipe against fixtures (builder's call), run from `release-test` or `make test`

**Interfaces:**
- Consumes: the `tools/skipgate` CLI of Task 1.

- [ ] **Step 1: Write the failing self-test** for the recipe: with a fake `go test` result that has an unlisted skip and exit 0, the recipe exits non-zero; with a clean result and a `go test` exit 1, it exits non-zero; with a clean result and exit 0, it exits 0 (positive control).
- [ ] **Step 2: Run it to see it fail.** Expected: the first case exits 0 with today's `make test`.
- [ ] **Step 3: Implement.** Write each `go test -json -count=1` run (default, and `FIACH_EXPECT_AUTO=1 ... -tags fiach_auto`) to a file in `mktemp -d`, keep each exit status, run the gate on each file, and exit non-zero if any status or gate failed. Add the CI step `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` before `make check`, with a comment that names `TestGraph_NoNetwork`. Add three lines to `CLAUDE.md` Workflow: a skip needs an entry in `tools/skipgate/skips.tsv` with a reason; a proof that must run goes in `required.tsv`; a stale entry fails.
- [ ] **Step 4: Run** `make check`. Expected: exit 0.
- [ ] **Step 5: Commit** `build: fail make test on an unlisted skip and run the no-network test in CI`

Open the PR with "Closes #20". The CI `check` log must show the gate passing with `TestGraph_NoNetwork` in the required list; check that in the run before merge.
