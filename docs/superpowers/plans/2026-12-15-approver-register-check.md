# Approver asset register check Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `fiach approve` prints an asset register checklist for its target, so the approver checks the customer's register and an old signed inventory cannot reach an action.

**Architecture:** A pure function in `internal/plan`, `RegisterCheck`, runs `CheckAsset` and then formats the inventory row values that the approver must find in the register. `cmd/fiach/approve.go` prints its lines after the item diff, in `-show` mode and before a signature. The runbook and the design docs make this check the guard against an old inventory, in place of the change-ticket hash compare and the dropped option B.

**Tech Stack:** Go.

**Spec:** `docs/superpowers/specs/2026-12-15-approver-register-check-design.md`

## Global Constraints

- Red-first TDD: each test is seen to fail before the change; the commit message records what it printed.
- An absence test (nothing printed) has a positive control that proves the check can fail.
- Hostile strings: the asset ID comes from the inventory; print it with `%q` only. All other text is fixed in code.
- `internal/policy`, `internal/respond` and `internal/approval` never import `internal/graph`.
- `make check` passes before each commit. No parser changes, so no new fuzz target.
- Conventional commits, one logical change each, ending with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Subagents stage only; the controller commits with `git -c gpg.ssh.program=ssh-keygen commit` in a retry loop.
- No em-dashes in human-facing text. Australian spelling.
- Checklist text, exactly (two lines, the second indented two spaces):
  - `Asset register check (refuse to approve on any difference):`
  - `  asset %q: class IT, in scope, critical yes` or `... critical no`

## Review Focus

1. An asset ID that holds a newline or a right-to-left override: the checklist line shows it escaped (`%q`), on one line. Task 1 pins it.
2. An approver who runs `approve` without `-show`: the checklist prints there too, before the token is written. Task 1 pins it.
3. A request whose item is not approvable (an unverified host, an OT, out-of-scope or unknown asset): `approve` refuses and prints no checklist line. Task 1 pins it in the plan package for each case, and through the CLI for the unverified host, with a positive control.
4. A critical asset: the line says `critical yes`, taken from the inventory row, not from the plan's concerns. Task 1 pins it.
5. The runbook still tells the approver to refuse on an `Inventory SHA-256` difference as the only guard: Task 2 removes that claim everywhere it appears.

---

### Task 1: `plan.RegisterCheck` and `approve` prints it

**Files:**
- Create: `internal/plan/register.go`, `internal/plan/register_test.go`
- Modify: `cmd/fiach/approve.go` (about lines 115-135: call `RegisterCheck` in place of `CheckAsset`, print its lines after the `plan.Render` loop and before `if f.show`)
- Test: `cmd/fiach/approve_register_test.go`

**Interfaces:**
- Consumes: `plan.CheckAsset(it Item, inv *asset.Inventory) error`, `(*asset.Inventory).ByID(id string) asset.Asset` (fields `Critical`, `InScope`, `Class`, `Known`).
- Produces: `func RegisterCheck(it Item, inv *asset.Inventory) ([]string, error)`. It returns the `CheckAsset` error unchanged when the item is not approvable, and the two checklist lines otherwise. `critical` comes from `inv.ByID(it.AssetID).Critical`.

- [ ] **Step 1: Write the failing tests**

```go
// internal/plan/register_test.go
func TestRegisterCheck_Lines(t *testing.T)            // IT, in scope, critical no -> exactly the two Global Constraints lines
func TestRegisterCheck_Critical(t *testing.T)         // same row with critical yes -> second line ends "critical yes"
func TestRegisterCheck_EscapesAssetID(t *testing.T)   // asset ID "WS\nX‮Y": the line holds strconv.Quote of it and no raw '\n' or U+202E
func TestRegisterCheck_RefusesWhatCheckAssetRefuses(t *testing.T) // OT row, out-of-scope row, unknown ID, refused item: nil lines, err equals CheckAsset's error text

// cmd/fiach/approve_register_test.go
func TestApprove_PrintsRegisterCheck(t *testing.T)    // "show" and "sign" args (as TestApprove_PrintsBoundHashes): stdout holds the two lines for the item's asset, after plan.Render(item)'s last line
func TestApprove_RefusedPrintsNoRegisterCheck(t *testing.T) // the unverified-host plan of TestApprove_RefusesUnverifiedHost: each item exits exitError naming "refused: plan: item is not class it", stdout lacks "Asset register check"; positive control: the fixture plan's needs-approval item prints it
```

Build the plan-package inventories with `asset.Load` over a small CSV in the test (the v3 header of `internal/asset/testdata/inventory_v3.csv`). Reuse `newRespondEnv`, `planWith`, `firstNeedingApproval`, `showArgs` and `approveArgs` in the CLI tests. After writing any Go file that holds U+202E, run `sed -i 's/\xe2\x80\xae/\\u202e/g' FILE` and confirm `grep -cP '\x{202e}' FILE` prints 0.

- [ ] **Step 2: Run them to see them fail**

Run: `go test ./internal/plan/ -run RegisterCheck` and `go test ./cmd/fiach/ -run RegisterCheck`
Expected: FAIL to build, `undefined: RegisterCheck` (plan); the CLI tests fail on the missing lines once the plan package builds.

- [ ] **Step 3: Implement `RegisterCheck` in `internal/plan/register.go`, and print it in `cmd/fiach/approve.go`**

`approve` calls `RegisterCheck` where it calls `CheckAsset` today and keeps the `refused: %w` wrap. Print each returned line with `writef(stdout, "%s\n", line)` after the `Render` loop, so `-show` and a signing run both print it.

- [ ] **Step 4: Run the packages**

Run: `go test ./internal/plan/ ./cmd/fiach/`
Expected: PASS.

- [ ] **Step 5: Mutation checks**

One at a time, each restored after: (a) remove the print loop in `approve.go`; (b) make `RegisterCheck` take `critical` from `it.Concerns` holding `critical-asset` (killed by `TestRegisterCheck_Critical` if its hand-built item has no concerns and its row is critical); (c) print the asset ID with `%s`. Expected: a Task 1 test fails for each.

- [ ] **Step 6: Commit** `feat(approve): print the asset register check for the target`

### Task 2: the runbook and design docs make the register check the guard

**Files:**
- Modify: `packaging/README.txt` (custodian section about lines 102-112; approver checks about lines 143-149)
- Modify: `docs/design/response-sink.md` (Threat model, about lines 70-80)
- Modify: `docs/design/graph.md` (Decided; Open items first bullet)
- Modify: `docs/spikes/2026-12-13-home-lab-dry-run.md` (about lines 310-316)

**Interfaces:**
- Consumes: the checklist text from Task 1 (Global Constraints).
- Produces: none.

- [ ] **Step 1: Write the failing test**

```go
// cmd/fiach/readme_test.go (extend the existing README test file)
func TestReadme_ApproverChecksTheRegister(t *testing.T) // packaging/README.txt holds "Asset register check" and "asset_id" in the custodian section's register sentence, and no longer holds "Refuse to approve if \"Inventory SHA-256\" differs"
```

- [ ] **Step 2: Run it to see it fail**

Run: `go test ./cmd/fiach/ -run TestReadme_ApproverChecksTheRegister`
Expected: FAIL, the README lacks "Asset register check".

- [ ] **Step 3: Edit the docs**

- README custodian section: the inventory is an export of the customer's asset register, and `asset_id` holds the register's asset ID. Replace "The signature stops an edited row ... approver checks this value" with: the signature does not stop an old signed pair; the approver's register check does. The custodian still writes the inventory SHA-256 in the change ticket as a record.
- README approver checks: keep "Plan hash" and "Evidence SHA-256". Add: the approver opens the asset register, finds the asset ID that the `Asset register check` line names, and refuses to approve if the class, scope or critical value differs. "Inventory SHA-256" becomes a record to compare, not the guard.
- `response-sink.md` threat model: the register check replaces the hash compare as the check against an old pair; name the `fiach_auto` gap (automatic actions skip the approver; the automatic-sink task must close it).
- `graph.md`: add a Decided entry (2026-12-15, user: the approver checks the asset register; option B dropped) and remove the first Open items bullet.
- Lab dry-run runbook: the approver step checks the `Asset register check` line against the lab inventory (the lab has no register).

- [ ] **Step 4: Run the test and the package**

Run: `go test ./cmd/fiach/`
Expected: PASS.

- [ ] **Step 5: Commit** `docs: make the asset register check the guard against an old inventory`

Open the PR with "Closes" for nothing (no issue tracks option B); say in the body that it replaces option B and that the `fiach_auto` gap moves to the automatic-sink task.
