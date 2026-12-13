# Response sink (task 8) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fiach turns the findings of one stored collection into an operator-signed plan, lets a second person approve one IT item with their own key, and runs the approved item through a dry-run sink, with every step in the signed action log.

**Architecture:** `policy.Decide` refuses OT and blocks Auto unless the `fiach_auto` tag is set. A small `envelope` package gives the signed-JSON form that the plan and the token share. `approval` owns the people list and the token, `plan` owns the plan file and its rendering, `respond` owns the sink and the ordered execute step. `cmd/fiach` gains `keygen`, `plan`, `approve` and `respond`.

**Tech Stack:** Go 1.27, stdlib only (`crypto/ed25519`, `encoding/json/v2`, `encoding/json/jsontext`, `encoding/csv`, `crypto/rand`), golangci-lint v2.

**Spec:** `docs/design/response-sink.md`

## Global Constraints

- Red-first TDD: run each new test and see it fail before the code. Put the failing line in the commit body as `Red: <line>`.
- `make check` passes before every commit. `make fuzz` (FUZZTIME 60s) passes before the branch merges.
- Every parser of a file (people list, plan, token) has a size limit, rejects unknown members, rejects on any bad field (never repairs), and has a `Fuzz` target.
- Hostile strings (file paths, names, asset IDs from a collection) stay byte-exact in data and are shown with `%q` or JSON. Error values name the rule and the field, never input bytes.
- `internal/policy`, `internal/respond` and `internal/approval` never import `internal/graph`. `policy.Decide` stays pure. No package gets network code.
- Domain prefixes, exactly: `fiach/plan/v1/`, `fiach/approval/v1/`. Formats: `fiach.people.v1`, `fiach.plan.v1`, `fiach.approval.v1`.
- Token window at most 4 h. Request IDs and plan IDs are 128-bit from `crypto/rand`, lowercase hex.
- Action names on the wire: `kill-process`, `quarantine-file`, `isolate-host`. There is no reboot action.
- Conventional commits, one logical change each, ending with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- No em-dashes in human-facing text. Australian spelling.

## Review Focus

1. A collection from an unverified host: the item has no inventory asset ID and a claimed ID the attacker chose. Expect Refuse, the claimed ID escaped in every rendered line, and `approve` refusing it. Test: Task 7 `TestBuild_UnverifiedHostIsRefusedAndEscaped`.
2. A token used a second time, after a dry-run. Expect `respond` to refuse with "request already has an intent entry" and no sink call. Test: Task 9 `TestExecute_ReplayRefused`.
3. The approver's laptop clock runs ahead, so `not_before` is after `respond`'s time. Expect a refusal that names the time window, not a signature error. Test: Task 5 `TestVerify_NotYetValid`.
4. The people list changed after the approval (approver role removed, or a person added). Expect a refusal that names the people list hash. Test: Task 9 `TestExecute_PeopleListChanged`.
5. The intent entry cannot be written (log broken or closed). Expect no sink call. Test: Task 9 `TestExecute_IntentFailureNeverCallsSink`, with a positive control that the counting sink does count.

---

### Task 1: Policy refuses OT and blocks Auto unless built with `fiach_auto`

**Files:**
- Create: `internal/policy/auto_off.go`, `internal/policy/auto_on.go`, `internal/policy/auto_test.go`
- Modify: `internal/policy/policy.go` (reasons, `decideVerdict`, its order comment, `Hash`), `internal/policy/policy_test.go`
- Modify: `Makefile` (`test` target), `CLAUDE.md` (OT rule), `docs/design/hunter-killer.md` (Response decision and OT approval token sections)

**Interfaces:**
- Produces: `policy.ReasonAutoNotBuilt Reason = "auto-not-built"`; unexported `const autoBuilt bool`. `ReasonOTOrUnknown` now comes with `Refuse`.

- [ ] **Step 1: Write the failing tests**

In `policy_test.go`, change the OT row of `TestDecide` and move it so the rows follow the new order (OT before target-not-exact):

```go
{name: "3 OT asset", a: func(a *asset.Asset) { a.Class = asset.ClassOT }, want: Refuse, reason: ReasonOTOrUnknown},
{name: "3 OT beats vague target", a: func(a *asset.Asset) { a.Class = asset.ClassOT },
    f: func(f *detect.Finding) { f.Target.PID = 0 }, want: Refuse, reason: ReasonOTOrUnknown},
```

Make the "all checks pass" row depend on the build:

```go
{name: "10 all checks pass", want: autoWant(), reason: autoReason()},
```

with helpers in `auto_test.go`:

```go
func autoWant() Verdict   { if autoBuilt { return Auto }; return NeedsApproval }
func autoReason() Reason  { if autoBuilt { return ReasonAllChecksPassed }; return ReasonAutoNotBuilt }
func TestAutoBuilt_MatchesTag(t *testing.T) // reads os.Getenv("FIACH_EXPECT_AUTO") == "1" and compares with autoBuilt
```

`TestPolicyHash_ChangesWithEveryField` gains no row (the build is not a Policy field), but add `TestPolicyHash_NamesBuild`: the hash input contains `auto=<autoBuilt>`; assert by computing `Hash` and comparing with a hash computed from the expected string, so a missing line fails.

- [ ] **Step 2: Run and see them fail**

Run: `go test ./internal/policy/ -run 'TestDecide|TestAutoBuilt|TestPolicyHash' -count=1`
Expected: FAIL, `3 OT asset: got needs-approval`, and `autoBuilt` undefined (compile error is the first red; record it).

- [ ] **Step 3: Implement**

`auto_off.go`: `//go:build !fiach_auto`, `const autoBuilt = false`. `auto_on.go`: `//go:build fiach_auto`, `const autoBuilt = true`. In `decideVerdict` move `a.Class != asset.ClassIT` to directly after the out-of-scope case and return `Refuse`; add `case !autoBuilt: return NeedsApproval, ReasonAutoNotBuilt` as the last case. Update the numbered order comment to the table in the spec. `Hash` writes `auto=%t\n` after `live=`.

- [ ] **Step 4: Make `make test` run both builds**

```make
test:
	$(GO) test -count=1 ./...
	FIACH_EXPECT_AUTO=1 $(GO) test -count=1 -tags fiach_auto ./internal/policy/
```

`TestAutoBuilt_MatchesTag` must fail when run as `FIACH_EXPECT_AUTO=1 go test ./internal/policy/` without the tag (positive control: run it once by hand and record the failure).

- [ ] **Step 5: Run and see them pass**

Run: `make test`
Expected: PASS in both runs.

- [ ] **Step 6: Change the docs**

`CLAUDE.md` OT rule becomes: "**OT safety.** Fiach refuses every containment action on an OT or unknown asset and gives a recovery recommendation only. An asset with no positive IT tag is OT. An IT action needs a signed approval from a second person (`docs/design/response-sink.md`). Automatic action exists only in a build with the `fiach_auto` tag, which release builds never set. Dry-run is the default." In `hunter-killer.md`, add one line under "Response decision" and under "OT approval token": "Superseded for the triage kit by `docs/design/response-sink.md`."

- [ ] **Step 7: `make check`, then commit**

`feat(policy): refuse OT actions and build Auto only with fiach_auto`

---

### Task 2: Action log `proposal` entries

**Files:**
- Modify: `internal/actionlog/actionlog.go` (`Kind` constants, `Append` and `verifyLine` kind checks), `internal/actionlog/actionlog_test.go`

**Interfaces:**
- Produces: `actionlog.KindProposal Kind = "proposal"`.

- [ ] **Step 1: Failing test** `TestAppend_AcceptsProposal`: append `KindProposal`, then `KindIntent`, `KindResult`; `Verify` with `Visit` sees kinds `[proposal intent result]`. Keep `TestAppend_RejectsBadInput` rejecting `Kind("other")` (positive control).
- [ ] **Step 2: Run** `go test ./internal/actionlog/ -run TestAppend -count=1`. Expected: FAIL, `unknown entry kind`.
- [ ] **Step 3: Implement** with one helper `func (k Kind) valid() bool` used by both checks.
- [ ] **Step 4: Run** `make check`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(actionlog): add the proposal entry kind`

---

### Task 3: Signed envelope

**Files:**
- Create: `internal/envelope/envelope.go`, `internal/envelope/envelope_test.go`

**Interfaces:**
- Produces:
  - `func KeyID(pub ed25519.PublicKey) string`: lowercase hex SHA-256 of the 32 public key bytes.
  - `func Seal(domain string, key ed25519.PrivateKey, body any) ([]byte, error)`: body encoded with `json.Deterministic(true)`; output is `{"body":<body>,"key_id":"<hex>","sig":"<base64 std>"}` plus `\n`; signature over `domain + body bytes`.
  - `func Open(domain string, raw []byte, maxBytes int, keyOf func(keyID string) (ed25519.PublicKey, bool)) (body []byte, keyID string, err error)`
  - `func Hash(domain string, body []byte) string`: hex SHA-256 of `domain + body`.
  - Errors: `ErrMalformed`, `ErrUnknownKey`, `ErrBadSignature`.

- [ ] **Step 1: Failing tests**
  - `TestSealOpen_RoundTrip`: `Open(Seal(...))` returns the same body bytes and `KeyID(pub)`.
  - `TestOpen_Rejects` table, each wants its sentinel with `errors.Is`: over `maxBytes`; no trailing newline; two newlines; extra member `"x":1`; members reordered; spaces added; unknown key ID (`ErrUnknownKey`); one body byte changed (`ErrBadSignature`); sealed under another domain (`ErrBadSignature`); sig not 64 bytes; `key_id` not 64 hex.
  - `TestOpen_ErrorsDoNotCopyInput`: body holds `"\u202eSECRET"`; no error string contains `SECRET`.
- [ ] **Step 2: Run** `go test ./internal/envelope/ -count=1`. Expected: FAIL (package has no code).
- [ ] **Step 3: Implement.** Canonical check as `actionlog.verifyLine` does: decode with `json.RejectUnknownMembers(true)`, re-encode with the one encoder `Seal` uses, compare bytes.
- [ ] **Step 4: Add** `FuzzOpen` (seed: one sealed value, one empty input); property: `Open` never panics and any accepted input re-seals to the same bytes under the same key.
- [ ] **Step 5: Run** `make check` and `go test ./internal/envelope/ -run '^$' -fuzz FuzzOpen -fuzztime 60s`. Expected: PASS.
- [ ] **Step 6: Commit** `feat(envelope): add the signed JSON envelope for plans and tokens`

---

### Task 4: People list

**Files:**
- Create: `internal/approval/people.go`, `internal/approval/people_test.go`, `internal/approval/testdata/people_v1.csv`

**Interfaces:**
- Consumes: `envelope.KeyID`.
- Produces:
  - `type Role uint8` with `RoleOperator Role = 1`, `RoleApprover Role = 2`; `func (r Role) Has(x Role) bool`.
  - `type Person struct { KeyID, Name string; Roles Role; Public ed25519.PublicKey }`
  - `type People struct` (unexported fields); `func LoadPeople(r io.Reader) (*People, error)`; `func (p *People) LogKey() ed25519.PublicKey` (from the `log_key` line); `func (p *People) Key(keyID string) (Person, bool)`; `func (p *People) SHA256() string` (hex SHA-256 of the exact bytes read).
  - `const MaxPeopleBytes = 64 << 10`, `const MaxPeople = 256`.

File form:

```
format,fiach.people.v1
log_key,<64 hex: action log public key>
key_id,person,roles,public_key_hex
<64 hex>,Alex Operator,operator,<64 hex>
<64 hex>,Sam Approver,approver,<64 hex>
```

- [ ] **Step 1: Failing tests**
  - `TestLoadPeople_ReadsFixture`: two people, roles as written, `SHA256` equals `sha256sum` of the fixture.
  - `TestLoadPeople_RejectsWholeFile` table (each returns an error and a nil list): over size; over `MaxPeople` rows; wrong format line; wrong header; `key_id` not equal to `KeyID(public)`; duplicate key ID; name empty, over 64 bytes, or non-printable ASCII (`"Sam\u202e"`); unknown role `admin`; role list `operator+operator`; public key not 64 lowercase hex; a person key equal to `log_key`; `log_key` line missing or not 64 lowercase hex; a name with a leading or trailing space or two spaces in a row; two names equal under ASCII case folding but not byte-equal (`Alex Operator` and `alex operator`). Positive control: one name on two keys loads.
  - `TestLoadPeople_ErrorsDoNotCopyInput`: a bad name `"SECRET\u202e"` does not appear in the error.
- [ ] **Step 2: Run** `go test ./internal/approval/ -count=1`. Expected: FAIL (undefined `LoadPeople`).
- [ ] **Step 3: Implement** with `encoding/csv` (`FieldsPerRecord` fixed per line kind, `LazyQuotes` false), `io.LimitReader(r, MaxPeopleBytes+1)`. Roles: `operator`, `approver`, `operator+approver`.
- [ ] **Step 4: Add** `FuzzLoadPeople` (seed: the fixture); property: no panic; an accepted list has every `Key(id).KeyID == id`.
- [ ] **Step 5: Run** `make check` and 60 s of `FuzzLoadPeople`. Expected: PASS.
- [ ] **Step 6: Commit** `feat(approval): load the people list that names operators and approvers`

---

### Task 5: Approval token

**Files:**
- Create: `internal/approval/token.go`, `internal/approval/token_test.go`

**Interfaces:**
- Consumes: `envelope.Seal/Open/Hash`, `People`, `Person`.
- Produces:
  - `type Target struct { Kind string `json:"kind"`; PID int64 `json:"pid,omitzero"`; ProcessStart time.Time `json:"process_start,omitzero"`; FilePath string `json:"file_path,omitempty"`; FileSHA256 string `json:"file_sha256,omitempty"` }` (Kind is `process` or `file`).
  - `type Request struct { RequestID, PlanHash, Action, AssetID string; Target Target; EvidenceHash, PolicyHash, PeopleSHA256, InventorySHA256 string }` with JSON names as in the spec.
  - `type Token struct { Request; Format, ChangeTicket, ApproverKeyID string; NotBefore, NotAfter time.Time; SHA256 string }` (`SHA256` is `envelope.Hash` of the body, not serialised).
  - `const TokenDomain = "fiach/approval/v1/"`, `MaxTokenBytes = 16 << 10`, `MaxWindow = 4 * time.Hour`.
  - `func Sign(req Request, ticket string, key ed25519.PrivateKey, notBefore time.Time, d time.Duration) ([]byte, error)`
  - `func Verify(raw []byte, people *People, want Request, operator Person, now time.Time) (Token, error)`
  - Errors: `ErrNotApprover`, `ErrSamePerson`, `ErrMismatch` (names the field), `ErrOutsideWindow`.

- [ ] **Step 1: Failing tests** (people: operator Alex, approver Sam, Alex also holding a second key with role `approver`, Kim with both roles):
  - `TestVerify_Accepts`: Sam signs, `Verify` returns the token with the same fields.
  - `TestVerify_Refuses` table: Alex's second key (`ErrSamePerson`); Kim when Kim is the operator (`ErrSamePerson`); an operator-only key (`ErrNotApprover`); key not in list (`envelope.ErrUnknownKey`); each `Request` field changed in `want` (`ErrMismatch`, error names the JSON field); `now` after `NotAfter` (`ErrOutsideWindow`).
  - `TestVerify_NotYetValid`: `now = notBefore - 1s` gives `ErrOutsideWindow`, and the error text names `not_before`.
  - `TestSign_Refuses`: `d` of 0, negative, or `MaxWindow + 1ns`; empty ticket; ticket over 64 bytes or with non-printable ASCII.
  - `TestVerify_ChecksWindowInBody`: a token whose body has a 5 h window, sealed by hand with `envelope.Seal`, is refused (`ErrOutsideWindow`).
- [ ] **Step 2: Run** `go test ./internal/approval/ -run 'TestVerify|TestSign' -count=1`. Expected: FAIL (undefined).
- [ ] **Step 3: Implement.** `Verify` order: open envelope with `people.Key`; approver role; `Name != operator.Name`; format; window; field equality; time. Compare requests field by field so the error names the field.
- [ ] **Step 4: Add** `FuzzVerify` (seed: one good token); property: no panic, and an accepted token always has `ApproverKeyID` equal to the envelope key ID.
- [ ] **Step 5: Run** `make check` and 60 s of `FuzzVerify`. Expected: PASS.
- [ ] **Step 6: Commit** `feat(approval): sign and verify one-item approval tokens`

---

### Task 6: Expose what `plan` needs from assess, evidence and asset

**Files:**
- Modify: `internal/assess/assess.go`, `internal/assess/assess_test.go`, `internal/evidence/evidence.go`, `internal/evidence/open_test.go`, `internal/asset/asset.go`, `internal/asset/asset_test.go`

**Interfaces:**
- Produces:
  - `type assess.Analysis struct { Report report.Report; Findings []detect.Finding; Host asset.Asset; ZipSHA256 string }`; `func assess.Analyse(r io.Reader, cfg Config) (Analysis, error)`. `Run` becomes `Analyse(...).Report`.
  - `func (s *evidence.Store) Collector(inputSHA string) (string, error)`: the recorded collector SHA-256 (exports `collectorOf`).
  - `func (inv *asset.Inventory) ByID(id string) asset.Asset`: unknown asset (OT, out of scope) when missing or `inv` is nil.

- [ ] **Step 1: Failing tests**: `TestAnalyse_MatchesRun` (same fixture as the golden test; `Analyse(...).Report` equals `Run(...)`, `Findings` length equals report findings, `Host.Verified` true); `TestStore_Collector` (returns the hash given to `Put`; unknown input gives an error); `TestInventory_ByID` (known IT row; missing ID gives `Known == false`, `Class == ClassOT`; nil inventory same).
- [ ] **Step 2: Run** `go test ./internal/assess/ ./internal/evidence/ ./internal/asset/ -count=1`. Expected: FAIL (undefined).
- [ ] **Step 3: Implement** with no behaviour change to `Run`.
- [ ] **Step 4: Run** `make check`. Expected: PASS, golden files unchanged.
- [ ] **Step 5: Commit** `refactor(assess): return the findings and host beside the report`

---

### Task 7: Plan file

**Files:**
- Create: `internal/plan/plan.go`, `internal/plan/plan_test.go`

**Interfaces:**
- Consumes: `policy.Decide`, `detect.Finding`, `asset.Asset`, `asset.Inventory.ByID`, `approval.People/Person/Target/Request`, `envelope`, `actionlog.Log`, `actionlog.KindProposal`.
- Produces:
  - `const Format = "fiach.plan.v1"`, `Domain = "fiach/plan/v1/"`, `MaxPlanBytes = 1 << 20`, `MaxItems = 1000`.
  - `type Item struct { RequestID, FindingID, AssetID, HostKey, AssetClass, Verdict, Reason, Action string; Target approval.Target; EvidenceHash string; ObservedAt time.Time }` (`AssetClass` is `it` or `ot`; `AssetID` is the inventory ID, or the claimed ID for an unverified host).
  - `type Body struct { Format, PlanID string; CreatedAt time.Time; OperatorKeyID, ToolVersion, ZipSHA256, CollectorSHA256, InventorySHA256, PeopleSHA256, PolicyHash string; Items []Item }`
  - `type Signed struct { Body Body; Hash string; Operator approval.Person }`
  - `type Input struct { Findings []detect.Finding; Host asset.Asset; Policy policy.Policy; Now time.Time; ToolVersion, ZipSHA256, CollectorSHA256, InventorySHA256 string; People *approval.People; Rand io.Reader }`
  - `func Build(in Input, operatorKey ed25519.PrivateKey) (raw []byte, s Signed, err error)`
  - `func Read(raw []byte, people *approval.People) (Signed, error)`
  - `func (s Signed) Request(requestID string) (Item, approval.Request, error)`
  - `func CheckAsset(it Item, inv *asset.Inventory) error`: refuses unless `ByID(it.AssetID)` is Known, InScope and `ClassIT`.
  - `func ActionName(k detect.ActionKind) string`
  - `type Proposal struct { RequestID, PlanHash, FindingID, Verdict, Reason, Action string }` (JSON snake case); `func LogProposals(l *actionlog.Log, s Signed, at time.Time) error`.

- [ ] **Step 1: Failing tests** (build the people list in code with fixed seeds; `Rand` is a fixed reader):
  - `TestBuild_ITNeedsApprovalOTRefused`: one IT finding and one OT finding; IT item verdict `needs-approval`, OT item `refuse` with reason `ot-or-unknown-asset`; items sorted by `FindingID`; `Read(raw)` returns an equal `Signed`.
  - `TestBuild_UnverifiedHostIsRefusedAndEscaped`: host from `VerifyCollection` with claimed ID `"WS\u202e1"`; item verdict `refuse`, reason `out-of-scope`, `AssetID` byte-exact.
  - `TestBuild_RefusesNonOperator`: an approver-only key gives an error and no bytes.
  - `TestRead_Refuses`: plan signed by an approver-only key; wrong format; over `MaxItems`; item with unknown verdict; item with a `Target.Kind` not `process` or `file`; request ID not 32 hex; duplicate request ID.
  - `TestRequest_CarriesPlanFields`: `Request(id)` fills `PlanHash`, `PolicyHash`, `PeopleSHA256`, `InventorySHA256` from the body; unknown ID is an error.
  - `TestCheckAsset`: IT in scope passes; OT, unknown, out of scope each fail.
  - `TestLogProposals_OnePerItem`: a log with two items holds two `proposal` entries whose `request_id` values equal the items'.
- [ ] **Step 2: Run** `go test ./internal/plan/ -count=1`. Expected: FAIL (package has no code).
- [ ] **Step 3: Implement.** `Build` checks the operator role first, then calls `policy.Decide(f, in.Host, in.Policy, policy.WindowState{}, in.Now)` per finding.
- [ ] **Step 4: Add** `FuzzRead` (seed: one built plan); property: no panic; an accepted plan has unique request IDs and at most `MaxItems` items.
- [ ] **Step 5: Run** `make check` and 60 s of `FuzzRead`. Expected: PASS.
- [ ] **Step 6: Commit** `feat(plan): build and read the operator-signed plan`

---

### Task 8: Render the diff and the recommendation

**Files:**
- Create: `internal/plan/render.go`, `internal/plan/render_test.go`

**Interfaces:**
- Produces: `func Render(it Item) []string`. NeedsApproval items get the diff; Refuse items get the recommendation; any other verdict gets one line saying no action.

- [ ] **Step 1: Failing tests**
  - `TestRender_KillDiff`: lines include `action: kill process`, the PID, the start time in RFC 3339 UTC, the guard line about PID and start time, and `never:  no reboot`.
  - `TestRender_QuarantineEscapesPath`: path `"C:\\x\u202etxt.exe"` appears only as its `%q` form; no line holds the raw U+202E.
  - `TestRender_OTRecommendation`: for each action kind, the lines name the zone conduit, site change control and restore to known-good.
  - `TestRender_OTNeverSaysStopOrReboot`: no line, lowercased, contains `kill`, `stop the process`, `terminate` or `reboot`/`restart`, except inside a line that starts with `never` or `do not`. Positive control in the same test: the checker flags the line `"stop the process"`.
  - `TestRender_OtherRefusals`: `out-of-scope`, `asset-mismatch`, `target-not-exact`, `stop-switch` each give a non-empty fixed text.
- [ ] **Step 2: Run** `go test ./internal/plan/ -run TestRender -count=1`. Expected: FAIL (undefined `Render`).
- [ ] **Step 3: Implement** `Render` and the draft `func otRecommendation(action string) []string` from the spec's three points.
- [ ] **Step 4: The user writes the final `otRecommendation` text.** Stop and ask the user to replace the draft body. Run the tests on their text.
- [ ] **Step 5: Run** `make check`. Expected: PASS.
- [ ] **Step 6: Commit** `feat(plan): render the dry-run diff and the OT recovery recommendation`

---

### Task 9: Dry-run sink and execute

**Files:**
- Create: `internal/respond/respond.go`, `internal/respond/respond_test.go`

**Interfaces:**
- Consumes: `plan.Read/Signed.Request/CheckAsset/Render`, `approval.Verify/People`, `actionlog.Open/Verify/LoadKey`, `asset.Inventory`.
- Produces:
  - `type Action struct { RequestID string; Item plan.Item }`; `type Outcome struct { Sent bool; Lines []string }`
  - `type Sink interface { Send(ctx context.Context, a Action) (Outcome, error) }`; `type DryRunSink struct{}`
  - `type Intent struct { RequestID, PlanHash, TokenSHA256, ApproverKeyID, ChangeTicket string; DryRun bool }`; `type Result struct { RequestID string; Sent bool; Error string }` (JSON snake case; `Error` holds a rule name, never input bytes).
  - `type Config struct { Plan, Token []byte; People *approval.People; Inventory *asset.Inventory; InventorySHA256 string; LogPath string; LogKey ed25519.PrivateKey; Sink Sink; Now time.Time }`
  - `func Execute(ctx context.Context, cfg Config) (Outcome, error)`
  - Errors: `ErrNoProposal`, `ErrAlreadyUsed`, `ErrHashMismatch` (names `people_sha256` or `inventory_sha256`).

- [ ] **Step 1: Failing tests** (helper builds people, inventory, plan, proposals in a temp log, and a token from Sam; a counting sink wraps `DryRunSink`):
  - `TestExecute_DryRunWritesIntentThenResult`: outcome `Sent == false`, `Lines` equal `plan.Render(item)`; log ends `proposal… intent result`, intent `DryRun == true`, sink called once.
  - `TestExecute_ReplayRefused`: a second `Execute` with the same token gives `ErrAlreadyUsed`, sink count stays 1, log unchanged.
  - `TestExecute_NoProposalRefused`: a plan whose proposals were never logged gives `ErrNoProposal`.
  - `TestExecute_PeopleListChanged`: people list with one more row gives `ErrHashMismatch` naming `people_sha256`, sink count 0.
  - `TestExecute_OTInInventoryRefused`: a plan sealed by hand with Alex's key (a stand-in for a defect in `Build`) marks an asset as `needs-approval` that the inventory, the same file the plan names, says is OT; Sam's token matches the plan. `CheckAsset` refuses, sink count 0.
  - `TestExecute_IntentFailureNeverCallsSink`: log path in a directory made read-only after the proposals (or a closed log via a test hook); sink count 0. Positive control: the same sink counts 1 in the happy test.
  - `TestExecute_SinkErrorRecorded`: a sink that fails gives an error, and the log's result entry has `Sent == false` and a non-empty `Error`.
  - `TestDryRunSink_RefusesUnknownAction`: action `reboot` gives an error.
  - `TestExecute_LogKeyMustMatchPeopleList`: a `LogKey` whose public half differs from `People.LogKey()` gives an error before any log write, sink count 0.
- [ ] **Step 2: Run** `go test ./internal/respond/ -count=1`. Expected: FAIL (package has no code).
- [ ] **Step 3: Implement** in the spec's order: check the log public key against `People.LogKey()`, read plan, compare `People.SHA256()` and `InventorySHA256` with the plan body (`ErrHashMismatch`), verify token (operator from the plan, `want` from `Signed.Request`), `CheckAsset`, scan the log with `actionlog.Verify` and `Visit` (decode only `request_id`), `actionlog.Open`, append intent, send, append result, close.
- [ ] **Step 4: Run** `make check`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(respond): run an approved item through the dry-run sink`

---

### Task 10: `fiach keygen` and `fiach plan`

**Files:**
- Modify: `cmd/fiach/main.go` (subcommand dispatch and usage text)
- Create: `cmd/fiach/keygen.go`, `cmd/fiach/plan.go`, `cmd/fiach/plan_test.go`

**Interfaces:**
- Consumes: `assess.Analyse`, `evidence.Store.Collector`, `plan.Build/LogProposals/Render`, `approval.LoadPeople`, `actionlog.Open/LoadKey`.
- Produces: commands
  - `fiach keygen -out K -person NAME -roles R`: writes a hex seed with `O_EXCL`, mode 0600; prints one people-list row.
  - `fiach plan -evidence S -zip-sha256 H -asset-id A -inventory I -people L -key K -actionlog G -logkey J -out P`: plan file with `O_EXCL`, then proposals; prints each item's ID, verdict and rendered lines. Exit 0 with no items, 3 with items.
  - `func triagePolicy() policy.Policy`: not live, no stop, no minimums, `MaxEvidenceAge: 24 * time.Hour`, `WindowLimit: 0`.

- [ ] **Step 1: Failing tests**: `TestKeygen_WritesSeedAndRow` (mode 0600, row loads with `LoadPeople`, second run on the same path fails); `TestPlan_EndToEnd` (fixture zip assessed into a temp store, then `plan` with an IT inventory: exit 3, plan reads back, log holds one proposal per item); `TestPlan_RefusesExistingOut`; `TestPlan_UsageErrors` (each missing flag gives exit 2).
- [ ] **Step 2: Run** `go test ./cmd/fiach/ -count=1`. Expected: FAIL.
- [ ] **Step 3: Implement.** The action log key and the operator key are two different flags and two different files; refuse when they hold the same seed. Refuse unless the action log public key equals `People.LogKey()`. `keygen -log` prints the `log_key,<hex>` line instead of a person row.
- [ ] **Step 4: Run** `make check`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(cmd/fiach): add the keygen and plan commands`

---

### Task 11: `fiach approve` and `fiach respond`

**Files:**
- Create: `cmd/fiach/approve.go`, `cmd/fiach/respond.go`, `cmd/fiach/respond_test.go`

**Interfaces:**
- Consumes: `plan.Read/CheckAsset/Render/Signed.Request`, `approval.Sign/LoadPeople`, `respond.Execute/DryRunSink`. `respond` refuses unless the action log public key equals `People.LogKey()` (Execute does this check; Task 9).
- Produces: commands
  - `fiach approve -plan P -key K -people L -inventory I -request R -ticket T [-for D]` (default `-for 1h`, at most 4 h): prints the people list SHA-256, the inventory SHA-256 and the rendered item, then writes the token to `-out` with `O_EXCL`. Refuses non-NeedsApproval items, hash differences and `CheckAsset` failures.
  - `fiach respond -plan P -approval T -people L -inventory I -actionlog G -logkey J`: prints the outcome lines. Exit 0 on success.

- [ ] **Step 1: Failing tests**:
  - `TestLab_ApprovedITAndRefusedOT`: the kit's done-test in miniature. One IT and one OT finding; `plan` by Alex; `approve` by Sam on the IT item succeeds; `approve` on the OT item exits 1 with a message naming the refusal; `respond` exits 0 and prints the dry-run lines; the log reads `proposal proposal intent result`.
  - `TestApprove_RefusesOwnApproval`: Alex approving with his second key exits 1.
  - `TestRespond_SecondRunRefused`: exit 1, log unchanged.
  - `TestApprove_UsageErrors`, `TestRespond_UsageErrors`: exit 2.
- [ ] **Step 2: Run** `go test ./cmd/fiach/ -count=1`. Expected: FAIL.
- [ ] **Step 3: Implement** both commands as thin wrappers.
- [ ] **Step 4: Run** `make check` and `make fuzz`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(cmd/fiach): add the approve and respond commands`
