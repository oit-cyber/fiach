# Issue #8 Follow-ups Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close the follow-up items of GitHub issue #8 (from the #2 final review): one importer limit change, small refactors in `cmd/fiach`, `actionlog` and `plan/render`, and missing tests.

**Architecture:** Each task touches one package or one command file group. No task changes a signed format. Task 1 changes what the Velociraptor importer accepts; every other task is a refactor, a display change, or a test.

**Tech Stack:** Go 1.27 (toolchain go1.27.5), vendored modules (`GOFLAGS=-mod=vendor`), golangci-lint v2.15.0.

**Spec:** GitHub issue #8 (`gh issue view 8`), `CLAUDE.md`, `docs/design/response-sink.md`.

## Global Constraints

- Red-first TDD: every change lands with a test that was seen to fail. A test that passes at once needs a temporary mutation of the covered code that makes it fail; record the mutation and its output in the report. Undo with an edit, never `git checkout`, `git stash` or `git reset`.
- A test that proves absence needs a positive control that proves the check can fail.
- Hostile strings stay byte-exact and are escaped (`%q` or JSON) in every display and log line. Error values never carry input bytes: name the rule, the column and the byte offset only.
- Every importer bounds its input; reject, never repair.
- Only `internal/graph` imports graphdb. `internal/policy`, `internal/respond` and `internal/approval` never import `internal/graph`. `policy.Decide` stays pure.
- `make check` passes before each commit. `make fuzz` (60 s per target) passes on the importer before Task 1 merges.
- Conventional commits, one logical change per commit, signed: `git -c gpg.ssh.program=ssh-keygen commit -S`. The trailer names the model that wrote the commit.
- No em-dashes in human-facing text. Australian spelling.

## Review Focus

1. A Windows long path of 32767 UTF-16 units, each written by Velociraptor as a `\uXXXX` escape (about 196 KB of JSON), must import as a row, not as a rejection. Task 1 pins it.
2. A path one byte above the limit, and a line one byte above the limit, must be rejected rows with the line number and offset, not a failed import. Task 1 pins it.
3. `velociraptor.MaxPathLen` and `plan.MaxFilePathBytes` must not drift apart. Task 1 pins it with a cross-package test.
4. The approver must see every field that the signature binds, escaped. Task 4 pins `HostKey` and `FileSHA256`.
5. A validly signed null body must be refused by each caller of `envelope.Open`, not only by the envelope. Task 6 pins it.

---

### Task 1: Velociraptor importer limits

**Files:**
- Modify: `internal/ingest/velociraptor/parse.go:30-45`
- Test: `internal/ingest/velociraptor/parse_test.go`, `internal/boundary/` (or `cmd/fiach/`; pick the package that already imports both `plan` and `velociraptor`, and create no new import edge into `internal/graph`)

**Interfaces:**
- Produces: exported `velociraptor.MaxPathLen = 98301` (rename of `maxPathLen`), `velociraptor.MaxLineLen = 256 << 10`.

- [ ] **Step 1: Write the failing tests.** `TestParse_LongWindowsPathAccepted`: one process row whose path is 32767 copies of `中` (a 3-byte UTF-8 character) written as JSON escapes, so the path is exactly 98301 bytes and the line is above 64 KiB; assert one row, zero rejections, and the path bytes equal. `TestParse_PathOneAboveLimitRejected`: the same with one more ASCII byte; assert zero rows, one rejection with `ErrInvalidRow`, the line number and the offset. `TestParse_LineOneAboveLimitRejected`: a line of `MaxLineLen+1` bytes; assert `ErrLineTooLong` with its line number, and that the next line still parses. `TestLimits_PathAgreesWithPlan`: `velociraptor.MaxPathLen == plan.MaxFilePathBytes`.
- [ ] **Step 2: Run** `go test ./internal/ingest/velociraptor/` and the cross-package test. Expected: FAIL (path rejected, constant undefined).
- [ ] **Step 3: Change the constants** in `parse.go`. Update the comments that name 64 KiB or 4096.
- [ ] **Step 4: Run** the tests. Expected: PASS. Then `make check`, then `make fuzz` on the six velociraptor fuzz targets (60 s each) and record each `ok` line.
- [ ] **Step 5: Commit** `fix(ingest): accept a Windows long path end to end`.

### Task 2: One source for the checked hashes in `cmd/fiach`

**Files:**
- Modify: `cmd/fiach/approve.go:99-122`, `cmd/fiach/respond.go:95-125`, `cmd/fiach/plan.go:159`, `cmd/fiach/graph.go` (the inventory hash given as `InventorySHA256`)
- Test: `cmd/fiach/respond_test.go`

**Interfaces:**
- Consumes: `asset.Inventory.SHA256() string` (exists).
- Produces: `func writeCheckedHashes(w io.Writer, peopleSHA, inventorySHA, requestID string) error` in `cmd/fiach`, printing exactly the current text `People list SHA-256: %s\nInventory SHA-256: %s\nRequest: %s\n`.

- [ ] **Step 1: Write the failing test.** `TestRespond_SinkFailurePrintsHashes`: drive `respond` with a sink that fails; assert stdout holds the three hash lines and the request ID before the failure text, and that the request ID is the one in the intent entry.
- [ ] **Step 2: Run** `go test ./cmd/fiach/ -run 'Respond|Approve'`. Expected: FAIL.
- [ ] **Step 3:** Add `writeCheckedHashes`; call it from `approve` and from `respond` on every path after the intent entry (`out.RequestID` is set there). Replace the local inventory hash in `approve.go`, `plan.go` and `graph.go` with `inv.SHA256()`; confirm by reading `asset.Load` that it hashes the same bytes. Add a comment to the empty `respond.DeliverySent` case in `finishRespond` that says why it prints nothing more.
- [ ] **Step 4: Run** the tests and `make check`. Expected: PASS, with every existing approve and respond output test unchanged.
- [ ] **Step 5: Commit** in two commits: `refactor(cli): hash the inventory once and print checked hashes through one helper`, then `fix(cli): print the checked hashes when the sink fails`.

### Task 3: Lock path from `actionlog`

**Files:**
- Modify: `internal/actionlog/lock.go:13-18`, `cmd/fiach/plan.go:218`
- Test: `internal/actionlog/lock_test.go`

**Interfaces:**
- Produces: `func LockPath(logPath string) string` in `actionlog`; `Lock` uses it.

- [ ] **Step 1: Write the failing test** `TestLockPath`: `LockPath("/x/action.log") == "/x/action.log.lock"`, and while `Lock` holds the log, a file exists at `LockPath`.
- [ ] **Step 2: Run** `go test ./internal/actionlog/`. Expected: FAIL (undefined).
- [ ] **Step 3:** Add `LockPath`; use it in `Lock` and in `cmd/fiach/plan.go`.
- [ ] **Step 4: Run** `make check`. Expected: PASS, and the plan lock-removal message tests unchanged.
- [ ] **Step 5: Commit** `refactor(actionlog): export the lock path so messages name the right file`.

### Task 4: Render shows every bound field, escaped

**Files:**
- Modify: `internal/plan/render.go`
- Test: `internal/plan/render_test.go` (the bidi test `TestRender_NoRawBidi` and its neighbours)

- [ ] **Step 1: Write the failing tests.** `TestRender_ShowsHostKey`: the item text holds `HostKey` quoted with `%q`. `TestRender_FileSHA256Escaped`: an item whose `FileSHA256` holds a bidi override shows it escaped. Extend `TestRender_NoRawBidi` to put a bidi override in `Reason`, `Action`, `Concerns` and `FileSHA256` too, with one control per field that proves the scan sees a raw override in that field's position.
- [ ] **Step 2: Run** `go test ./internal/plan/ -run Render`. Expected: FAIL.
- [ ] **Step 3:** Print `HostKey` with `%q` on each item. Print `FileSHA256` with `%q`. Replace the verdict string literals in `render.go` with the `policy` verdict constants.
- [ ] **Step 4: Run** `make check`. Expected: PASS. Update any render golden text in the same commit and say so in the report.
- [ ] **Step 5: Commit** `fix(plan): show the host key and escape the file hash in the approver diff`.

### Task 5: `plan.Read` comment and unknown-reason check

**Files:**
- Modify: `internal/plan/plan.go` (`Read`)
- Test: `internal/plan/plan_test.go` (`TestRead_VerdictReasonPairs`)

- [ ] **Step 1:** In the unknown-reason case, assert `errors.Is(err, ErrMalformed)`. Show it fail by a mutation that returns another error.
- [ ] **Step 2:** Add a comment in `Read` that says why the size check runs before `envelope.Open`.
- [ ] **Step 3: Run** `make check`. **Commit** `test(plan): pin ErrMalformed for an unknown reason`.

### Task 6: Signed null bodies and the `Request` field guard

**Files:**
- Test: `internal/envelope/envelope_test.go`, `internal/plan/plan_test.go`, `internal/approval/token_test.go`

- [ ] **Step 1:** `TestOpen_ValidlySignedNullBody`: sign the body `null` with a real key; record what `Open` returns. `TestRead_RefusesSignedNullBody` and `TestVerify_RefusesSignedNullBody`: each caller refuses it, with the named error that the caller already uses. A test that passes at once needs a mutation.
- [ ] **Step 2:** `TestRequestDifference_CoversEveryField`: `reflect.TypeOf(Request{}).NumField()` equals the number of fields that `requestDifference` compares, so a new field fails the test until the helper covers it.
- [ ] **Step 3: Run** `make check`. **Commit** `test: refuse signed null bodies in every caller and guard requestDifference`.

### Task 7: Test cleanups

**Files:**
- Test: `internal/respond/respond_test.go`, `internal/asset/asset_test.go`

- [ ] **Step 1:** Find the `err == nil ||` condition that follows an `errors.Is` check on the same error (about line 839) and remove only that redundant part. Do not change line 854 or 940, where the nil check is needed.
- [ ] **Step 2:** In the `asset` SHA-256 control, check the `Load` error, and make the mutation change one byte only.
- [ ] **Step 3: Run** `make check`. **Commit** `test: remove a redundant nil check and tighten the inventory hash control`.

### Task 8: `cmd/fiach` plan publish tests

**Files:**
- Test: `cmd/fiach/plan_test.go`

- [ ] **Step 1:** `TestPublishPlan_TmpRemovalFailureNamed`: the tmp file cannot be removed; assert the message names the tmp file with `%q`. `TestPublishPlan_NoItemsLogFailsVerifyAfter`: zero items, and the log does not verify after the publish; assert the zero-item text. In the zero-item lock-removal test, assert the printed head.
- [ ] **Step 2:** Use the existing seams (`syncDir`, `lockLog`). Add no production seam unless no test can reach the branch; if you add one, say why in the report.
- [ ] **Step 3: Run** `make check`. **Commit** `test(cli): cover the remaining publish failure texts`.
