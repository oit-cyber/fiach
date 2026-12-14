# Offline sink, part 1: signed inventory and quarantine destination

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The custodian signs the inventory and `plan`, `approve` and `respond` refuse an inventory without that signature; the signed plan names the exact quarantine destination.

**Architecture:** The inventory signature copies the people signature: a domain-separated `envelope` over a strict JSON body that binds the customer ID and the inventory SHA-256, opened only with the custodian key of the release-signed customer record. The quarantine destination is a fixed rule of OS and file hash, so the plan stores only the OS; `plan.Render` prints the path the approver signs.

**Tech Stack:** Go, `encoding/json/v2`, ed25519 through `internal/envelope`.

**Spec:** `docs/superpowers/specs/2026-12-14-offline-sink-design.md`, sections 1 and 2. Parts 3 to 6 of the spec get their own plans after the lab run answers the Windows and isolation questions.

## Global Constraints

- Red-first TDD: each test is seen to fail before the change; the commit message records what it printed.
- An absence test (nothing written, nothing leaked) has a positive control that proves the check can fail.
- `make check` passes before each commit. `make fuzz` (60 s a target) passes before a PR that adds or changes a parser merges.
- Error values never carry input bytes: name the rule, the column and the byte offset only. Paths in errors use `%q` and `oserr.Inner`.
- `internal/policy`, `internal/respond` and `internal/approval` never import `internal/graph`.
- Conventional commits, one logical change each, ending with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Subagents stage only; the controller commits with `git -c gpg.ssh.program=ssh-keygen commit` in a retry loop.
- No em-dashes in human-facing text. Australian spelling.
- Inventory signature: domain `fiach/inventory/v1/`, format `fiach.inventory-sig.v1`, envelope at most 4 KiB, file `<inventory>.sig` beside the CSV.
- Quarantine destination, Windows: `C:\ProgramData\Fiach\Quarantine\<sha256>.quarantine`. Linux: `/var/lib/fiach/quarantine/<sha256>.quarantine`. `<sha256>` is the plan's 64 lowercase hex file hash.

## Review Focus

1. An inventory signed for one customer, given with another customer's record: refused, naming the customer, never "signature bad". Task 1 pins it.
2. An inventory edited by one byte after signing (an OT row changed to IT): refused before `asset.Load` sees the bytes. Task 1 pins it; Task 3 repeats it through `plan`.
3. A `.sig` file present but empty, or a `.sig` for the people list put beside the inventory: refused as a signature error, not a parse panic. Task 1 pins it.
4. A collection whose `client_info.json` says `Windows` or `darwin`, or nothing: the quarantine item is refused with a reason, and Build never makes a plan that Read refuses. Task 5 pins it.
5. A plan so large that `omitPaths` turns a quarantine item into a refused item: the item drops its `target_os` too, and Read accepts the plan. Task 5 pins it.

---

## PR A: signed inventory (Tasks 1 to 4)

### Task 1: inventory signature in `internal/trust`

**Files:**
- Create: `internal/trust/inventorysig.go`
- Modify: `internal/trust/record.go` (two error values beside `ErrPeopleSig`)
- Test: `internal/trust/inventorysig_test.go`

**Interfaces:**
- Consumes: `envelope.Seal`, `envelope.Open`, `Record.custodianKey()`, `sha256Hex`, `isLowerHex64`, `asset.Load`, `asset.MaxInventoryBytes`.
- Produces:
  - `const InventorySigFormat = "fiach.inventory-sig.v1"`, `InventoryDomain = "fiach/inventory/v1/"`, `MaxInventorySigBytes = 4 << 10`
  - `var ErrInventorySig = errors.New("trust: inventory signature refused")`, `ErrInventoryChanged = errors.New("trust: inventory changed since it was signed")`
  - `func SignInventory(inv []byte, rec Record, custodian ed25519.PrivateKey, at time.Time) ([]byte, error)`
  - `func LoadInventory(inv, sig []byte, rec Record) (*asset.Inventory, error)`

- [ ] **Step 1: Write the failing tests**

Use the record and custodian key helpers in `helpers_test.go`, and `internal/assess/testdata/inventory.csv` as the inventory bytes.

```go
func TestInventorySig_RoundTrip(t *testing.T)           // Sign then Load: no error; inv.SHA256() == sha256Hex(bytes)
func TestInventorySig_OneByteChangeRefused(t *testing.T) // flip "IT" to "OT" in one row after signing: errors.Is(err, ErrInventoryChanged)
func TestInventorySig_OtherCustomerRefused(t *testing.T) // sign for record A, Load with record B (other custodian): errors.Is(err, ErrInventorySig)
func TestInventorySig_SameCustodianOtherCustomer(t *testing.T) // both records share one custodian key: errors.Is(err, ErrInventorySig), message contains "another customer"
func TestInventorySig_PeopleSigRefused(t *testing.T)    // a SignPeople envelope as the inventory .sig: errors.Is(err, ErrInventorySig) (domain separation)
func TestInventorySig_EmptyAndOversizeSigRefused(t *testing.T) // []byte{} and MaxInventorySigBytes+1 bytes: errors.Is(err, ErrInventorySig)
func TestSignInventory_RefusesNonCustodianKey(t *testing.T)
func TestSignInventory_RefusesRejectedRows(t *testing.T) // an inventory with one row asset.Load rejects: error, no signature
func TestLoadInventory_ErrorsCarryNoInputBytes(t *testing.T) // a row holding "a\nb\u202ec": err.Error() has neither
func FuzzLoadInventorySig(f *testing.F)                 // seeds: a valid sig, a people sig, empty; invariant: no panic, and err == nil implies the body re-marshals to the same bytes
```

Every refusal test also asserts that `LoadInventory` returned a nil inventory.

- [ ] **Step 2: Run the tests to see them fail**

Run: `go test ./internal/trust/ -run 'InventorySig|SignInventory|LoadInventory'`
Expected: FAIL to build, `undefined: SignInventory`.

- [ ] **Step 3: Implement in `internal/trust/inventorysig.go`**

Mirror `peoplesig.go`: body `{format, customer_id, inventory_sha256, signed_at}` with `RejectUnknownMembers`, the canonical re-marshal check and the UTC rule. `SignInventory` refuses a key that is not the record's custodian key and an inventory for which `asset.Load` returns an error or any rejected row. `LoadInventory` checks in this order, and reads no CSV byte before the last check: envelope (custodian key of `rec`), body form, `customer_id == rec.CustomerID` (else `ErrInventorySig` with the rule `signed for another customer`; not `ErrCustomerMismatch`, whose text names the people list), `len(inv) <= asset.MaxInventoryBytes` and the SHA-256 (else `ErrInventoryChanged`), then `asset.Load`; a rejected row is `ErrInventorySig` with the rule `signed inventory has a rejected row`.

- [ ] **Step 4: Run the tests to see them pass**

Run: `go test ./internal/trust/` then `go test -run '^$' -fuzz '^FuzzLoadInventorySig$' -fuzztime 60s ./internal/trust/`
Expected: PASS, and the fuzz run ends with no failure.

- [ ] **Step 5: Commit** `feat(trust): sign and verify the inventory with the custodian key`

### Task 2: `fiach inventory sign`

**Files:**
- Create: `cmd/fiach/inventory.go`
- Modify: `cmd/fiach/main.go` (dispatch `inventory`, usage text)
- Test: `cmd/fiach/inventory_test.go`

**Interfaces:**
- Consumes: `trust.SignInventory`, `trust.LoadInventory`, `readRecordFiles`, `trust.LoadRecord`, `builtinKey`, `readLimited`, `actionlog.LoadKey`, `writeNew`.
- Produces: `func runInventory(args []string, stdout, stderr io.Writer, now func() time.Time) (int, error)` with one subcommand, `sign`: `fiach inventory sign -inventory I -customer R -key K`. It writes `I.sig` and prints `Signed the inventory %q for customer %q.`. Test helper `signInventory(t, e obEnv, path string)` in `inventory_test.go` for Task 3.

- [ ] **Step 1: Write the failing tests**

```go
func TestInventorySign_WritesSig(t *testing.T)          // exit 0; I.sig exists; trust.LoadInventory accepts the pair
func TestInventorySign_RefusesExistingSig(t *testing.T) // second run: exit 1, stderr names %q of I.sig, the first .sig bytes unchanged
func TestInventorySign_RefusesOperatorKey(t *testing.T) // -key operator.key: exit 1, no I.sig (positive control: the custodian key in the first test writes one)
func TestInventorySign_Usage(t *testing.T)              // no flags, an extra argument, an unknown subcommand: exit 2
```

- [ ] **Step 2: Run them to see them fail**

Run: `go test ./cmd/fiach/ -run InventorySign`
Expected: FAIL, exit 2 "unknown command" for `inventory`.

- [ ] **Step 3: Implement `runInventory` and `runInventorySign`**

Follow `runPeopleSign` in `cmd/fiach/people.go:172`: the same flag pattern, and a check of the written bytes with `trust.LoadInventory` before `writeNew`. Refuse when `I.sig` exists, as `people sign` does.

- [ ] **Step 4: Run them to see them pass**

Run: `go test ./cmd/fiach/ -run InventorySign`
Expected: PASS.

- [ ] **Step 5: Commit** `feat(cli): add fiach inventory sign`

### Task 3: `plan`, `approve` and `respond` require the signed inventory

**Files:**
- Modify: `cmd/fiach/chain.go` (new helper), `cmd/fiach/plan.go:124-131`, `cmd/fiach/approve.go:92-99`, `cmd/fiach/respond.go:82-89`
- Modify: `cmd/fiach/plan_test.go`, `cmd/fiach/respond_test.go` and any other test env that passes `-inventory` to these three commands: sign a copy of the fixture inventory in the env set-up
- Test: `cmd/fiach/signedinv_test.go`

**Interfaces:**
- Consumes: `trust.LoadInventory`, `readSigned`, `trust.Chain.Customer`, `signInventory` (Task 2 test helper).
- Produces: `func loadSignedInventory(path string, rec trust.Record) (*asset.Inventory, error)` in `chain.go`. It reads `path` and `path+".sig"` with `readSigned(path, asset.MaxInventoryBytes, "inventory")`.

- [ ] **Step 1: Write the failing tests**

Table over the three commands (`plan`, `approve -show`, `respond`), each from a valid env:

```go
func TestSignedInventory_UnsignedRefused(t *testing.T)  // remove I.sig: exit 1, stderr contains "inventory signature" and %q of I.sig; no plan, no token, no new log entry
func TestSignedInventory_OTRowEditedRefused(t *testing.T) // after signing, change the target row's zone_class to IT->OT or OT->IT: exit 1, errors name "changed since it was signed"
func TestSignedInventory_ValidAccepted(t *testing.T)    // positive control: the same env with the signed copy runs as before
```

For `plan` and `respond`, also assert that the action log bytes are unchanged after a refusal.

- [ ] **Step 2: Run them to see them fail**

Run: `go test ./cmd/fiach/ -run SignedInventory`
Expected: FAIL: the unsigned and edited cases exit 0 or 3.

- [ ] **Step 3: Replace `readInventory` + `parseInventory` at the three sites with `loadSignedInventory(f.inventory, chain.Customer)`**

`assess` and `graph` keep `readInventory` + `parseInventory` (spec section 1). Update the `-inventory` flag help of the three commands to `inventory CSV (version 2); INV.sig must sit beside it`.

- [ ] **Step 4: Run the whole package**

Run: `go test ./cmd/fiach/`
Expected: PASS. A test env that still passes an unsigned inventory fails here; sign its copy in the set-up.

- [ ] **Step 5: Mutation check**

Change `loadSignedInventory` to skip the signature (call `parseInventory` directly). Run `go test ./cmd/fiach/ -run SignedInventory`. Expected: FAIL. Restore, and confirm with `git diff` that the mutant is gone.

- [ ] **Step 6: Commit** `feat(cli): require a custodian-signed inventory in plan, approve and respond`

### Task 4: runbooks and the graph design

**Files:**
- Modify: `packaging/README.txt`, `docs/spikes/2026-12-13-home-lab-dry-run.md` (steps 5 and 6), `docs/design/graph.md` (open item on the unsigned inventory), `docs/design/response-sink.md` (threat model paragraph: the approver no longer relies on comparing hashes)

- [ ] **Step 1:** Add `fiach inventory sign -inventory inventory.csv -customer customer.json -key custodian.key` to the README onboarding steps beside `people sign`, and say that each inventory change needs a new signature by the custodian.
- [ ] **Step 2:** In the lab runbook, sign both `inventory-it.csv` and `inventory-ot.csv`, and add the negative check: an edited row after signing gives exit 1.
- [ ] **Step 3:** In `graph.md`, replace the open item with the decision (2026-12-14, user): the custodian signs the inventory; `assess` and `graph` do not check it.
- [ ] **Step 4:** Run `go test ./cmd/fiach/ -run Readme` (the README tests) and `make check`. Expected: PASS, 0 lint issues.
- [ ] **Step 5: Commit** `docs: sign the inventory in the runbooks and record the decision`

Open PR A. Run `make fuzz` before it merges (Task 1 adds a parser).

## PR B: quarantine destination in the plan (Task 5)

### Task 5: the plan names the quarantine destination

**Files:**
- Modify: `internal/plan/plan.go` (Item field, Input field, reason, Build, checkItem, `withoutPath`, `reasonMatchesVerdict`), `internal/plan/render.go` (quarantine `after:` line, refusal text for the new reason), `cmd/fiach/plan.go:164` (pass the OS)
- Test: `internal/plan/quarantine_test.go`, a new seed in `FuzzRead` (`internal/plan/plan_test.go:511`)

**Interfaces:**
- Consumes: `assess.Analysis.Report.Host.Observed.OS` (values from `client_info.json`, for example `windows`, `linux`).
- Produces:
  - `Item.TargetOS string `json:"target_os,omitzero"`` placed after `Target`
  - `Input.HostOS string`
  - `const OSWindows = "windows"`, `OSLinux = "linux"`, `ReasonUnknownOS = "unknown-os"`
  - `func QuarantineDest(os, sha256 string) (string, bool)` returns the destination from Global Constraints, false for any other OS or a hash that is not 64 lowercase hex

- [ ] **Step 1: Write the failing tests**

```go
func TestQuarantineDest(t *testing.T)                 // windows -> C:\ProgramData\Fiach\Quarantine\<h>.quarantine; linux -> /var/lib/fiach/quarantine/<h>.quarantine; "Windows", "darwin", "", a bad hash -> false
func TestBuild_QuarantineGetsTargetOS(t *testing.T)   // HostOS "linux", one IT quarantine finding: item.TargetOS == "linux"; kill and isolate items have TargetOS ""
func TestBuild_UnknownOSRefusesQuarantine(t *testing.T) // HostOS "darwin" and "": the quarantine item is refused with ReasonUnknownOS, TargetOS ""; Read accepts the plan
func TestRead_TargetOSRules(t *testing.T)             // sign by hand: needs-approval quarantine without target_os -> refused; kill item with target_os -> refused; refused item with target_os -> refused
func TestRender_QuarantineNamesDestination(t *testing.T) // pins the after: line, below
func TestBuild_SizeLimitDropsTargetOS(t *testing.T)   // the long-path plan of size_test.go with quarantine items: shed items have TargetOS "" and Read accepts the plan
```

The pinned line, with `%q` for the path:

```
after:  a copy goes into the encrypted collector output; the file moves to "<dest>" and the host keeps no copy in place
```

The refusal text for `unknown-os`: `The host OS is not known, so the quarantine destination is not known. Take no action. Collect again with a collector that reports the OS.`

- [ ] **Step 2: Run them to see them fail**

Run: `go test ./internal/plan/ -run 'Quarantine|TargetOS|UnknownOS'`
Expected: FAIL to build, `undefined: QuarantineDest`.

- [ ] **Step 3: Implement**

- `decide`: a needs-approval quarantine item gets `TargetOS = in.HostOS` when `QuarantineDest(in.HostOS, hash)` is true; otherwise the item becomes Refuse with `ReasonUnknownOS` and `Concerns` nil. Every other item has `TargetOS` "".
- `checkItem`: `target_os` set if and only if the item is a needs-approval `quarantine-file`, and then `QuarantineDest` must be true.
- `withoutPath` clears `TargetOS` when it turns an item into a refusal.
- `reasonMatchesVerdict`: `unknown-os` is Refuse only, as `plan-size-limit` is.
- `cmd/fiach/plan.go`: `HostOS: a.Report.Host.Observed.OS`.

- [ ] **Step 4: Run the package and the CLI**

Run: `go test ./internal/plan/ ./cmd/fiach/` and `go test ./internal/plan/ -run TestGolden`
Expected: PASS. The golden plans hold no quarantine item, so their bytes do not change.

- [ ] **Step 5: Mutation checks**

Two mutants, one at a time, each restored after: `checkItem` accepts a needs-approval quarantine item without `target_os`; `decide` keeps the item needs-approval when the OS is unknown. Expected: a Task 5 test fails for each.

- [ ] **Step 6: Fuzz**

Add a quarantine seed with `target_os` to `FuzzRead`, and the invariant that an accepted needs-approval quarantine item has a destination. Run `go test -run '^$' -fuzz '^FuzzRead$' -fuzztime 60s ./internal/plan/`. Expected: no failure.

- [ ] **Step 7: Commit** `feat(plan): name the quarantine destination in the signed plan`

Open PR B with "Refs #7". Issue #7 stays open: its last item (a delivered step with no result entry) belongs to the collector sink, part 4.
