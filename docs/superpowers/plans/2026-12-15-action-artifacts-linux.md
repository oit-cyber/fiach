# Offline sink, part 3: Linux action artifacts

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Three Velociraptor artifacts (`Custom.Fiach.Kill`, `Custom.Fiach.Quarantine`, `Custom.Fiach.Isolate`) that act on one Linux host only after every check passes, and report one final row that `fiach outcome` can read.

**Architecture:** Fixed VQL text in a top-level `actions/` folder; every target value is a parameter. Two test layers: Go text tests in `internal/respond` pin the VQL rules on every `make check`; `scripts/actions-test.sh` runs each artifact with the real pinned Velociraptor binary in user namespaces (`make actions-test`, a local gate like `make fuzz`).

**Tech Stack:** VQL (Velociraptor v0.77.4), Go text tests, bash, `unshare`.

**Spec:** `docs/superpowers/specs/2026-12-14-offline-sink-design.md`, section 3, with the spike answers in `docs/spikes/2026-12-14-offline-collector-spike.md` and `docs/spikes/2026-12-15-isolation-spike.md`. Windows artifacts get their own plan after a Windows lab run.

## Global Constraints

- Folder: `actions/` at the repo root, never inside `artifacts/`: `velociraptor --definitions DIR` loads subfolders too (measured 2026-12-15), and `scripts/release.sh` builds the triage collector with `--definitions "$ROOT/artifacts"`.
- Every check and every action step is an eager `LET x <= ...`. A lazy `LET x = ...` is allowed only for a function with parameters.
- Every action step's variable appears in the final `SELECT`.
- The final row has exactly these columns: `checks` (a dict of check name to bool), `acted` (bool), `detail` (an array of fixed rule names, never input bytes).
- Common checks, in this order, before any change: `os` (`info().OS = "linux"`), `deadline` (`now() < timestamp(string=NotAfter).Unix`, so an unparseable `NotAfter` fails), `host` (`info().HostID = HostID` and `info().Hostname = Hostname`). Then the target check.
- Parameters: common `HostID`, `Hostname`, `NotAfter` (RFC 3339, the token's `not_after`); Kill `PID`, `ProcessStart` (RFC 3339, compared to the second through `timestamp(epoch=...)`); Quarantine `Path`, `FileSHA256`; Isolate `NftPath` (default `/usr/sbin/nft`).
- Quarantine destination: computed in VQL as `/var/lib/fiach/quarantine/` + `FileSHA256` + `.quarantine`, after a check that `FileSHA256` matches `^[0-9a-f]{64}$`. No destination parameter. It must equal `plan.QuarantineDest("linux", sha)`.
- Isolate rules: the fixed table text of the isolation spike, applied with `nft -f` from a `tempfile`, `acted` true only when the readback lists input, output and forward chains, each `policy drop`.
- `execve` appears only in `Custom.Fiach.Isolate`, always with a fixed `argv` list. No shell anywhere.
- Velociraptor exits 0 when an action fails: tests and `outcome` read the final row, never the exit status.
- `make actions-test` needs `VR_CACHE` (see `scripts/release.sh`); without it the script exits 2 with a message and does not skip in silence. It is not in `make check` (CI has no binary).
- Error text and `detail` carry rule names only. No em-dashes in human-facing text. Australian spelling.
- Red-first TDD; signed conventional commits ending with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. A check that passes before the action and is evaluated again after it (a lazy `LET`): the action runs on a wrong target. Task 1's text test refuses `LET name = ` without parameters.
2. `NotAfter` empty or not RFC 3339: `timestamp()` gives zero or null; the deadline check must be false, not true. Task 1 pins it in `actions-test.sh`.
3. `FileSHA256` with `../` or upper case: the computed destination must never leave the quarantine folder. Task 2 pins it.
4. A process that exits and its PID is reused between the check and `pskill`: the start time check and the kill are one step. Task 1 pins the off-by-one-second case.
5. The triage collector build loads an action artifact: Task 4's release test refuses any `pskill`, `rm(`, `execve` or action artifact name under `artifacts/`.

---

### Task 1: `Custom.Fiach.Kill`, the shared text rules, and the test script

**Files:**
- Create: `actions/Custom.Fiach.Kill.yaml`, `internal/respond/actions_test.go`, `scripts/actions-test.sh`
- Modify: `Makefile` (target `actions-test`)

**Interfaces:**
- Produces: `func actionRuleGaps(def string, actionSteps []string) []string` in `actions_test.go` (Tasks 2 and 3 call it); `scripts/actions-test.sh` helpers `vr_collect ARTIFACT ARGS...` (prints the final row JSON) and `host_args` (prints `HostID=... Hostname=... NotAfter=...` for this host).

- [ ] **Step 1: Write the failing tests.** `TestActions_KillRules`: the file loads; `actionRuleGaps` returns nothing; the text holds `pskill(` once, `pslist(`, `timestamp(epoch=`. `TestActions_RuleGapsSeesALazyLet` (positive control): a definition with `LET x = SELECT` gives a gap; a definition whose final `SELECT` lacks an action step gives a gap. `actions-test.sh` kill cases, each on a `sleep 300` started by the script: right PID and start: `acted` true and the process is gone; start one second off: `acted` false, process alive; wrong `HostID`: false, alive; `NotAfter` in the past: false, alive; `NotAfter=bad`: false, alive.
- [ ] **Step 2: Run them.** Expected: the Go test fails (`no such file`); `VR_CACHE=~/.cache/fiach/velociraptor/v0.77.4 make actions-test` fails on the missing artifact.
- [ ] **Step 3: Implement** the artifact, the helper and the script (an EXIT trap kills each `sleep` it started).
- [ ] **Step 4: Run** `go test ./internal/respond/` and the make target. Expected: PASS; every case prints `ok:`.
- [ ] **Step 5: Mutants**, each restored: a lazy target check; the start time compare removed. Expected: a test fails for each.
- [ ] **Step 6: Commit** `feat(actions): add the Linux kill artifact and its tests`

### Task 2: `Custom.Fiach.Quarantine`

**Files:** Create `actions/Custom.Fiach.Quarantine.yaml`; modify `internal/respond/actions_test.go`, `scripts/actions-test.sh`.

- [ ] **Step 1: Write the failing tests.** `TestActions_QuarantineRules`: `actionRuleGaps` is empty; the text holds `upload(`, `copy(`, `rm(`, the SHA-256 pattern check, and the folder string that `plan.QuarantineDest("linux", strings.Repeat("a", 64))` begins with. `actions-test.sh` runs each case in `unshare -rm` with a tmpfs over `/var/lib`, on a file it writes: right hash: `acted` true, the file is gone, the destination exists with mode 0600 and the same hash, the folder is 0700; wrong hash: false, file stays; `FileSHA256` with `../` or upper case: false, nothing written; wrong host: false.
- [ ] **Step 2: Run them.** Expected: FAIL (no artifact).
- [ ] **Step 3: Implement.** Order: checks, `upload`, hash of the upload equals `FileSHA256`, create the folder 0700, `copy` with 0600, hash the copy, `rm` the original. Each step runs only when every earlier one passed.
- [ ] **Step 4: Run** both test layers. Expected: PASS.
- [ ] **Step 5: Mutants**, each restored: `rm` before the copy hash; the SHA-256 pattern check removed. Expected: a test fails for each.
- [ ] **Step 6: Commit** `feat(actions): add the Linux quarantine artifact`

### Task 3: `Custom.Fiach.Isolate`

**Files:** Create `actions/Custom.Fiach.Isolate.yaml`; modify `internal/respond/actions_test.go`, `scripts/actions-test.sh`.

- [ ] **Step 1: Write the failing tests.** `TestActions_IsolateRules`: `actionRuleGaps` is empty; the table text equals the spike's; `execve(argv=[` with `NftPath` first; `parse_json`; no `execve` in the other two artifacts. `actions-test.sh` uses the spike's two namespaces and live peer: peer connected before (positive control); after the artifact: `acted` true, peer timed out, loopback connected; `NftPath=/nonexistent/nft`: `acted` false and `detail` holds `nft-missing`; wrong host: false, peer connected.
- [ ] **Step 2: Run them.** Expected: FAIL (no artifact).
- [ ] **Step 3: Implement** from the spike's final artifact, with the common checks and the final row columns.
- [ ] **Step 4: Run** both layers. Expected: PASS.
- [ ] **Step 5: Mutant**, restored: `acted` from the apply return code in place of the readback. Expected: the `nft-missing` or a readback case fails.
- [ ] **Step 6: Commit** `feat(actions): add the Linux isolate artifact`

### Task 4: keep actions out of the triage build, and document them

**Files:** Modify `scripts/release.sh`, `scripts/release-test.sh`, `packaging/README.txt`, `docs/superpowers/specs/2026-12-14-offline-sink-design.md`, `CLAUDE.md` (Workflow).

- [ ] **Step 1: Write the failing test** in `release-test.sh`: `check_no_action_artifacts` dies on a copy of `artifacts/` that holds a file in a subfolder with `pskill(`, or a file named `Custom.Fiach.Kill`; passes on the real `artifacts/` (positive control).
- [ ] **Step 2: Run it.** Expected: FAIL (`check_no_action_artifacts: command not found`).
- [ ] **Step 3: Implement** the check (recursive, over every file under the folder) and call it before the triage collector build. README: the order kill, quarantine, isolate; isolation ends at a reboot and root can remove it, so isolate at the switch too; the manual undo `nft delete table inet fiach_isolate`. Spec: section 3 folder is `actions/`, with the reason. CLAUDE.md: `make actions-test` before a change to `actions/` merges.
- [ ] **Step 4: Run** `make check` and `make actions-test`. Expected: exit 0.
- [ ] **Step 5: Commit** `build: keep action artifacts out of the triage collector`

Open the PR with "Refs #7". Paste the `make actions-test` output into the PR body: CI cannot run it.
