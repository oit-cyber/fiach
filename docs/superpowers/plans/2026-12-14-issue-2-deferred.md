# Issue #2 Deferred Findings Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close the open items of GitHub issue #2 (minor findings from the PR #1 reviews) on branch `fix/issue-2-deferred`.

**Architecture:** One task per package or per closely tied group of items, in dependency order. Each task is red-first TDD and ends in one signed commit (or a few atomic ones). No task changes the OT safety rule, the signed log chain, or a package boundary.

**Tech Stack:** Go, `make check` (gofmt, build, vet, golangci-lint, tests), `make fuzz`.

**Spec:** GitHub issue #2 (`gh issue view 2`), the triage of 2026-12-14 (below), `docs/design/response-sink.md`, `CLAUDE.md`.

## Triage and decisions (2026-12-14, against main 6cbac59)

Item numbers follow issue order, 1 to 32.

- Already fixed, verified in code: 3 (`requireHardLinks`, `TestPlan_RefusesNoHardLinks`), 4 (`logHead` and `checkLog` refuse a missing log; `verifyLog` takes a checkpoint), 8 (`actionlog_test.go` "unknown kind" row).
- Item 2: a result entry records a three-value delivery state: `sent`, `not-sent`, `unknown`.
- Item 30: a failure after the plan file exists keeps exit 1, and the text names exactly what exists.
- Item 26: deferred to a new issue for the real sink and delivery task. No change here.
- Item 32: waived. Run `/simplify` on each commit of this branch instead.
- Items 14 and 24: `Read` caps `Target.FilePath` at the largest real OS path (`MaxFilePathBytes = 98301`, that is 32767 UTF-16 units times 3 bytes), so no real hostile path is refused. `Build` returns the named `ErrTooLarge` when the sealed plan exceeds `MaxPlanBytes`. A smaller cap that makes 1000 items fit was rejected: an attacker picks a long path so that a size rule drops the item.

## Global Constraints

- Red-first TDD: every change lands with a test seen to fail first. Record the failing output in the commit body or the task report.
- A test that proves absence needs a positive control that proves the check can fail.
- Error values never carry input bytes: name the rule, the column and the byte offset only.
- Hostile strings stay byte-exact and are escaped (`%q` or JSON) in every display and log line.
- `internal/policy`, `internal/respond` and `internal/approval` never import `internal/graph`. `policy.Decide` stays pure.
- `make check` passes before every commit. `make fuzz` before a parser change merges (Task 6, Task 8 touch parsers).
- Conventional commits, one logical change per commit, signed. Commit signing goes through the forwarded 1Password agent: `git -c gpg.ssh.program=ssh-keygen commit -S`.
- No em-dashes in human-facing text. Australian spelling.
- Run `/simplify` on the diff of each task before its commit (replaces item 32).

## Review Focus

1. A caller that leaves `respond.Config.Now` nil after the change to a clock function: `Execute` must refuse before any log write, not panic after the intent. Task 3 pins this.
2. A sink that returns `Sent: true` with an error: the log must never say `not-sent` for it. Task 2 pins this.
3. A plan with 1000 refused items, each with a 98301-byte path: `Build` must give `ErrTooLarge`, not "built plan fails its own check". Task 6 pins this.
4. A raw bidi rune (U+202A to U+202E, U+2066 to U+2069) in any field that `Render` prints: no output line may hold it raw. Task 7 pins this over every action and verdict.
5. `fiach plan` with zero findings and a link failure: the text must not say "proposals are logged". Task 10 pins this.

---

### Task 1: evidence errors carry no input bytes (items 5, 12)

**Files:**
- Modify: `internal/evidence/evidence.go:105,302,354,408`
- Test: `internal/evidence/open_test.go`

**Interfaces:** none new. Error sentinels (`ErrInvalidHash`, `ErrCollectorMismatch`, `ErrInvalidRef`, `ErrNotFound`) keep their names.

- [ ] **Step 1: Write the failing tests.** In `open_test.go`, for inputs `"a"` and `""` passed as the input hash to `OpenInput` and as the collector hash, assert the exact error text equals `"<ErrInvalidHash text>: input hash"` (and `": collector hash"`), and assert `!strings.Contains(err.Error(), in)` for a 63-char hex input that contains a marker such as `"deadbeef"`. Remove the `len(in) > 1` skip. Add `TestStore_Collector_NoRecord`: store an input, delete its `.collector` file, expect `errors.Is(err, ErrNotFound)`; control: the same call before the delete succeeds.
- [ ] **Step 2: Run** `go test ./internal/evidence/ -run 'Open|Collector'`. Expected: FAIL on the exact-text and no-marker assertions.
- [ ] **Step 3: Implement.** At the four sites write the error without any caller value, in the same form as line 268. Line 105: `"%w: collector hash"`. Line 354: `"%w: %w: hash"`. Line 408: `"%w: input hash"`. Line 302: `"%w: the stored collector record does not match"` (the input hash there is validated hex, but drop it so that one rule covers every site).
- [ ] **Step 4: Run** `make check`. Expected: PASS.
- [ ] **Step 5: Commit** `fix(evidence): keep input bytes out of hash errors`.

### Task 2: respond records a three-value delivery state (items 2, 16, 28)

**Files:**
- Modify: `internal/respond/respond.go` (`Result`, `deliver`, `ErrBadPayload` comment :39-42, `scanLog` comment :288-292)
- Modify: `cmd/fiach/respond.go:99-113` (text for `unknown`)
- Modify: `docs/design/response-sink.md` (result payload)
- Test: `internal/respond/respond_test.go`, `cmd/fiach/respond_test.go`

**Interfaces:**
- Produces:
  ```go
  type Delivery string
  const (
      DeliverySent    Delivery = "sent"
      DeliveryNotSent Delivery = "not-sent"
      DeliveryUnknown Delivery = "unknown"
  )
  // ErrNotSent: a sink wraps it when it fails before any byte left this host.
  var ErrNotSent = errors.New("respond: the sink sent nothing")
  func delivery(out Outcome, sinkErr error) Delivery
  type Result struct {
      RequestID string   `json:"request_id"`
      Delivery  Delivery `json:"delivery"`
      Error     string   `json:"error,omitempty"`
  }
  ```
  `Outcome` keeps `Sent bool` (what the sink says). `Execute` on a sink error still returns `ErrSinkFailed`, and now returns `out.Delivery` set too: add `Delivery Delivery` to `Outcome`, set by `Execute` like `Head`.

- [ ] **Step 1: Write the failing tests.** `TestDelivery` table: (Sent true, nil) gives `sent`; (Sent false, nil) gives `not-sent`; (false, `fmt.Errorf("x: %w", ErrNotSent)`) gives `not-sent`; (false, `errors.New("timeout")`) gives `unknown`. The row (Sent true, non-nil error) is the project owner's choice (see Step 3) and must never give `not-sent`. `TestExecute_SinkErrorRecordsUnknown`: a sink that returns an error; read the result entry from the log; assert `"delivery":"unknown"` and no `"sent"` member. `TestExecute_SinkClosesLog` (item 16): a sink whose `Send` closes the `*actionlog.Log` (pass it through a test hook or close the file under the log path) so the result append fails; assert `errors.Is(err, ErrSinkFailed)` and the error also names "write result". Add `errors.Is(err, ErrBadPayload)` to `TestExecute_UndecodablePayloadRefused`.
- [ ] **Step 2: Run** `go test ./internal/respond/`. Expected: FAIL (undefined `Delivery`, `delivery`).
- [ ] **Step 3: Implement `delivery`.** The project owner writes this body (learning mode). The implementer adds the types and a stub `func delivery(Outcome, error) Delivery { panic("TODO(owner)") }`, wires it into `deliver`, and stops for the owner.
- [ ] **Step 4: Wire the rest.** `deliver` builds `Result{RequestID, Delivery: delivery(out, sinkErr)}` and sets `Error: resultSinkFailed` when `sinkErr != nil`. `cmd/fiach/respond.go`: on `ErrSinkFailed` with `out.Delivery == DeliveryUnknown`, print `The action may have reached the host: check the host before any retry.` before the head. Replace `if !out.Sent` with a switch on `out.Delivery`. Fix the two comments (item 28): `ErrBadPayload` is "a payload that does not decode"; a payload that decodes without `request_id` (for example `{}`) is skipped because it cannot match a request. Update the result payload in `response-sink.md`.
- [ ] **Step 5: Run** `make check`. Expected: PASS.
- [ ] **Step 6: Commit** `feat(respond): record sent, not-sent or unknown for each result`.

### Task 3: respond takes the result time after Send, and the inventory carries its hash (items 1, 27, 17)

**Files:**
- Modify: `internal/asset/asset.go` (`Inventory`, `Load`)
- Modify: `internal/respond/respond.go` (`Config`, `deliver`, every `cfg.Now` and `cfg.InventorySHA256` use)
- Modify: `cmd/fiach/respond.go` (Config literal)
- Test: `internal/asset/asset_test.go`, `internal/respond/respond_test.go`

**Interfaces:**
- Produces: `func (inv *Inventory) SHA256() string` (lowercase hex of every byte `Load` read, BOM included). `respond.Config.Now` becomes `Now func() time.Time`. `Config.InventorySHA256` is removed.
- Consumes: Task 2 `Result`.

- [ ] **Step 1: Write the failing tests.** `TestLoad_SHA256`: `Load` of a fixture; `inv.SHA256()` equals `sha256Hex(fileBytes)`; control: a one-byte change gives a different hash. `TestExecute_ResultTimeAfterSend`: a clock that returns T, T+1s, T+2s, ... on each call and a sink that records the call count; assert the result entry time is after the intent entry time and after the clock value seen at `Send`. `TestExecute_IntentWithOtherPlanHashStillRefused` (item 17): append an intent for the same `request_id` with `plan_hash` of 64 `"9"`; expect `ErrAlreadyUsed` and zero sink calls; control: without that intent the run reaches the sink. `TestExecute_NilClockRefused`: `Config.Now` nil gives an error, the log bytes are unchanged and the sink is not called; control: the same config with a clock reaches the sink.
- [ ] **Step 2: Run** `go test ./internal/asset/ ./internal/respond/`. Expected: FAIL.
- [ ] **Step 3: Implement.** `Load` records the hash of `data` before the BOM trim. `Execute` calls `cfg.Now()` once for the checks and the intent, and again in `deliver` after `Send` for the result. A nil `cfg.Now` is a configuration error (`errors.New("respond: Config.Now is nil")`), not a fallback to `time.Now`.
- [ ] **Step 4: Run** `make check`. Expected: PASS.
- [ ] **Step 5: Commit** `fix(respond): time the result after the sink returns` (and a separate `refactor(asset): record the inventory hash in Load` if the diff reads better split).

### Task 4: respond prints the hashes it checked (item 31)

**Files:** Modify `cmd/fiach/respond.go:99-113`. Test `cmd/fiach/respond_test.go`.

**Interfaces:** Consumes Task 3 `Inventory.SHA256()`. Use the same line format `approve` prints (read `cmd/fiach/approve.go` near line 100 and match it exactly).

- [ ] **Step 1: Failing test.** `TestRespond_PrintsCheckedHashes`: stdout holds the people hash, the inventory hash and the request ID lines, in the `approve` format, before the first sink line.
- [ ] **Step 2: Run** `go test ./cmd/fiach/ -run TestRespond_PrintsCheckedHashes`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `make check`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(cli): respond prints the hashes it checked`.

### Task 5: plan exports one action list and one class type (item 23)

**Files:** Modify `internal/plan/plan.go` (:56,117,215,220,331,335,344,394,468), `internal/plan/render.go` (:15,40), `internal/respond/respond.go:82`.

**Interfaces:**
- Produces:
  ```go
  type Class string
  const (ClassIT Class = "it"; ClassOT Class = "ot")
  const (ActionKill = "kill-process"; ActionQuarantine = "quarantine-file"; ActionIsolate = "isolate-host")
  func KnownAction(a string) bool
  ```
  `Item.AssetClass` becomes type `Class` (JSON form unchanged: `"it"` and `"ot"`).

- [ ] **Step 1: Failing test.** `TestKnownAction`: true for the three names, false for `""`, `"Kill-process"`, `"kill-process "`. Add a golden test that a plan built before the change (a fixture in `testdata/`) still reads byte-identically, to prove the JSON form did not change.
- [ ] **Step 2: Run** `go test ./internal/plan/`. Expected: FAIL (undefined).
- [ ] **Step 3: Implement.** Replace every literal site listed above with the constants or `KnownAction`. `grep -rn '"kill-process"\|"quarantine-file"\|"isolate-host"' --include='*.go' internal cmd` afterwards must find only the constant block and tests.
- [ ] **Step 4: Run** `make check`. Expected: PASS.
- [ ] **Step 5: Commit** `refactor(plan): name the actions and asset classes once`.

### Task 6: plan Read rules and Build size error (items 25, 14, 24, 13)

**Files:** Modify `internal/plan/plan.go` (`checkItem`, `Build`, constants). Test `internal/plan/plan_test.go`.

**Interfaces:**
- Consumes: Task 5 constants.
- Produces: `const MaxFilePathBytes = 98301`; `var ErrTooLarge = errors.New("plan: the plan is larger than MaxPlanBytes")`; `Read` returns an error that wraps `ErrTooLarge` for an oversize input; `Build` checks `len(raw) > MaxPlanBytes` after `envelope.Seal` and returns `fmt.Errorf("%w: %d findings; split them by host", ErrTooLarge, n)`.

- [ ] **Step 1: Failing tests.**
  - Item 25: `TestRead_VerdictReasonPairs`. Drive `policy.Decide` over every row of the policy test table (export a helper in a `_test` package or copy the reason list from `policy`), collect each (verdict, reason) pair it gives, and assert each pair passes `Read`. Then assert that `refuse` with `all-checks-passed`, and `auto` with any refusal reason, fail `Read` with "reason does not match verdict".
  - Item 14: a refused item with a `FilePath` of `MaxFilePathBytes+1` bytes fails `Read`; control: exactly `MaxFilePathBytes` passes.
  - Item 24: `Build` with 1000 refused findings, each with a `MaxFilePathBytes` path, gives `errors.Is(err, ErrTooLarge)`.
  - Item 13: table rows, each with a control that the unchanged input passes: `Build` with `MaxItems+1` findings; `Build` with zero findings gives a plan with zero items; `Build` with nil `Rand` uses `crypto/rand` (two builds give different plan IDs); `Build` with a 63-byte key; `Read` with a bad `asset_class`, a bad reason, a bad `evidence_hash`, a bad `file_sha256`, a zero `observed_at`, a zero `created_at`, an oversize `tool_version`.
- [ ] **Step 2: Run** `go test ./internal/plan/`. Expected: FAIL on the new rules only. The item 13 rows that already pass are recorded as "pass first, positive control shown".
- [ ] **Step 3: Implement.** A `reasonsFor` map from verdict to its allowed `policy.Reason` set, built from the policy reason constants; `checkItem` gains the pair rule and the path length rule.
- [ ] **Step 4: Run** `make check` and `go test -run XXX -fuzz FuzzRead -fuzztime 60s ./internal/plan/`. Expected: PASS, no new crasher.
- [ ] **Step 5: Commit** `fix(plan): check verdict and reason together and bound the file path`.

### Task 7: render text follows the policy and the head line is exact (items 6, 15)

**Files:** Modify `internal/plan/render.go:76`. Test `internal/plan/render_test.go`.

- [ ] **Step 1: Failing tests.** `"stale-evidence"` renders `the evidence is older than the policy age limit` (no number, because the plan does not carry `MaxEvidenceAge`). `TestRender_EscapesAssetID` asserts `lines[0]` equals the exact head line with the `%q` asset ID. `TestRender_NoRawBidi`: for each action and each verdict, an item whose asset ID, file path and host key each hold U+202E and U+2067; no output line holds a rune in U+202A to U+202E or U+2066 to U+2069; control: the same scan finds the rune in the raw item.
- [ ] **Step 2: Run** `go test ./internal/plan/ -run Render`. Expected: FAIL on the text.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `make check`. Expected: PASS.
- [ ] **Step 5: Commit** `fix(plan): name the policy age limit in the stale-evidence text`.

### Task 8: approval cleanup and tests (items 22, 10, 11)

**Files:** Modify `internal/approval/token.go:157-166`. Test `internal/approval/people_test.go`, `internal/approval/token_test.go:446`.

- [ ] **Step 1: Failing tests.** People list rows: CRLF line ends, a blank line between rows, a blank last line (expected results: decide from `LoadPeople`'s doc comment; if it says nothing, refuse CRLF and a blank inner line, and record that rule in the doc comment). Add a `FuzzLoadPeople` seed with a `log_key` line and an unterminated quote in the first data row. In `FuzzVerifyBody`, compare `Request` field by field and `ProcessStart` with `Equal`; add a unit test where two `time.Time` values are `Equal` but `!=` (one with a monotonic reading) to prove the old comparison was wrong.
- [ ] **Step 2: Run** `go test ./internal/approval/`. Expected: FAIL on the `Equal` unit test (or record a pass with control if the rows already pass).
- [ ] **Step 3: Implement.** `Verify` keeps the `Person` that `keyOf` found (capture it in the closure) instead of the second `people.Key` call.
- [ ] **Step 4: Run** `make check` and `go test -run XXX -fuzz FuzzLoadPeople -fuzztime 60s ./internal/approval/`. Expected: PASS.
- [ ] **Step 5: Commit** `test(approval): cover CRLF people lists and compare times with Equal`.

### Task 9: policy and envelope test gaps (items 7, 9)

**Files:** Modify `internal/policy/policy_test.go:66-82`, `Makefile:19-21`, `internal/envelope/envelope_test.go:98-111`.

- [ ] **Step 1:** Rename the target-not-exact rows from "3 ..." to "4 ..." (check 4 is `exactTarget`). Add `golangci-lint run --build-tags fiach_auto ./...` as a second line of the `lint` target. Add `Open` rows: a body with `\r\n` line ends, and `"body":null`; both refused.
- [ ] **Step 2: Run** `make lint` and `go test ./internal/envelope/ ./internal/policy/`. If the tagged lint finds issues, fix them in this task. Expected: PASS.
- [ ] **Step 3: Commit** `test: lint the fiach_auto build and cover envelope CRLF and null bodies`.

### Task 10: plan command output and post-publish failures (items 29, 30, 18)

**Files:** Modify `cmd/fiach/plan.go:175-256`, `cmd/fiach/approve.go:161` and every `printf(` caller. Test `cmd/fiach/plan_test.go`.

**Interfaces:** `printf` is renamed `writef(w io.Writer, format string, a ...any) error`.

- [ ] **Step 1: Failing tests.**
  - Item 30: with a stub that fails the folder sync, exit is 1 and stderr says `plan is published at "<out>" and the proposals are logged, but the folder sync failed`, and stdout still holds the head line. With a stub that fails the lock removal after success, exit is 1 and stderr says `plan is published at "<out>" and the proposals are logged, but the log lock was not removed: remove "<lock>" before the next plan or respond`. With zero findings and a link failure, stderr does not hold `proposals are logged` and says `no proposals were logged (the plan has no items)`.
  - Item 18: a corrupt log (flip one byte of a signed line) gives exit 1 and `action log does not verify`; an empty log file gives `ErrLogInit` text; control: the fixture log passes. A rejected inventory row prints the `parseInventory` warning text for `plan`.
- [ ] **Step 2: Run** `go test ./cmd/fiach/ -run 'Plan'`. Expected: FAIL on the new texts.
- [ ] **Step 3: Implement.** `runPlan` uses `writef`. `publishPlan` builds each post-publish message from the state it reached. The stdout head is printed on every path where `head.Seq != 0`.
- [ ] **Step 4: Run** `make check`. Expected: PASS.
- [ ] **Step 5: Commit** `fix(cli): name the exact plan state when a step after publish fails` (and a separate `refactor(cli): rename printf to writef`).

### Task 11: approve command tests (items 19, 20, 21)

**Files:** Test `cmd/fiach/respond_test.go:260-465`.

- [ ] **Step 1: Add tests.** A second `approve` to the same `-out` exits 1 and the first token is unchanged (byte compare). `-for 4h` passes; `-for 4h1s` fails; no `-for` gives a token whose window is 1h (read `not_after` minus `not_before`). `-show -for 1h` gives `exitUsage`. The log bytes are identical before and after `approve` and `approve -show`. `-show` output has no `reason:` line; control: the item in the plan holds a non-empty reason. After the loop in `TestApprove_RefusesUnverifiedHost`, run the same approve with the original fixture inventory and expect `exitClean` (permanent mutation control).
- [ ] **Step 2: Run** `go test ./cmd/fiach/ -run Approve`. A test that passes first needs its control shown failing by a temporary mutation; record the mutation and its output in the report.
- [ ] **Step 3: Run** `make check`. Expected: PASS.
- [ ] **Step 4: Commit** `test(cli): cover approve limits, log stability and the unverified-host control`.

### Task 12: close out

- [ ] **Step 1:** Open a new issue for item 26 (quarantine destination in the signed diff), linked to the real sink and delivery task.
- [ ] **Step 2:** Run `make fuzz` on the final head. Expected: every target clean.
- [ ] **Step 3:** Whole-branch review, then push and open a PR to `main`. In issue #2, tick each item with its commit, mark 3, 4, 8 as fixed earlier, 26 as moved, 32 as waived.
