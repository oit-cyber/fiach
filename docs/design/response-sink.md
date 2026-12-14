# Design: response sink (task 8)

Status: approved in conversation, 2026-12-13. Builds on
`docs/design/hunter-killer.md`; where the two differ, this document wins for
the triage kit.

## Intent

Fiach is a triage kit for an anticipated attack on Australian critical
infrastructure, not a product to sell. Task 8 lets the kit propose
containment safely during an incident:

- An OT asset (anything without a positive IT tag) never gets an action. It
  gets a recovery recommendation only.
- An IT asset gets an action only after a second person approves it with
  their own key.
- The approver sees exactly what would change before they sign.
- The signed action log records every proposal and every action before it
  runs.

Task 8 stops at a signed, approved plan and a dry-run sink. Nothing reaches a
host. Delivery to the host (most likely a one-action offline collector that
Fiach builds for one exact target) is a later task.

## Goals

1. `policy.Decide` refuses every action on OT or unknown assets.
2. `policy.Decide` never returns Auto in a build without the `fiach_auto`
   build tag. Release builds do not set the tag.
3. `fiach plan` turns the findings of one stored collection into a plan file,
   signed by the operator's personal key, with a dry-run diff for each IT item
   and a recovery recommendation for each refused item.
4. `fiach approve` lets an approver read the plan and sign one item with
   their personal key, giving an approval token.
5. `fiach respond` checks the plan and the token, writes the intent to the
   signed action log, calls the dry-run sink, and writes the result.
6. The approver is a different person from the operator. Fiach enforces it.

## Non-goals

- No delivery to any host: no Velociraptor client, no network, no offline
  remediation collector. The only sink is the dry-run sink.
- No Auto execution path, even in a `fiach_auto` build. `respond` requires a
  token for every item.
- No policy configuration file and no stop switch command. The triage build
  uses a fixed policy in code (see "Policy in the triage build").
- No new action kinds. There is no reboot action and there never will be one
  in this kit.
- No key storage in a TPM or HSM. Keys are hex seed files, as
  `actionlog.LoadKey` reads them today.

## Anti-goals (a failure even if it works)

- Any path by which an OT or unknown asset gets an action, an approval token
  that verifies, or a recommendation to stop a process or reboot.
- An approval that the operator can give to themselves, with a second key or
  by editing a file.
- A token that works twice, works for another target, or works after the
  plan's evidence changed.
- A log that shows a verdict that did not happen, or an action with no intent
  entry before it.
- Hostile strings (paths, names) shown or logged without escaping, or error
  values that carry input bytes.

## Threat model (user decision)

For task 8 the operator is a person who can make mistakes, and the plan
command can have defects. The operator is not treated as an adversary. The
approver is the check for the plan. The token binds the SHA-256 of the
people list and of the inventory. The custodian signs the inventory, and
`plan`, `approve` and `respond` refuse an inventory that the custodian did
not sign or that changed after signing. This stops an edited row. It does
not stop an old signed pair: `LoadInventory` accepts every pair that the
custodian ever signed for the customer. The approver's asset register
check stops it (decided 2026-12-15, user;
`docs/superpowers/specs/2026-12-15-approver-register-check-design.md`). The
inventory is an export of the customer's asset register, and `fiach approve`
ends with an `Asset register check` line for its target: the asset ID, the
FQDN, class IT, in scope and the critical value of the inventory row. The
approver finds the asset in the register, which the operator does not
control, and refuses if the register lacks it or differs in any value,
the host name included (an old row can map a register ID to a machine that
has moved). An old inventory can cause a harmful action only by showing an
OT or out-of-scope asset, or another host, as an IT target, and every such
item reaches the approver in a release build. An old inventory can still
change a report or the graph, because `assess` and `graph` do not check the
signature; those outputs drive no action. The `Inventory SHA-256:` line stays a record to
compare with the change ticket. A signed "current inventory" entry in the
action log (option B) was dropped: the operator's log key signs it, so it
adds nothing against an insider. Automatic actions (`fiach_auto` builds) skip
the approver, so the automatic-sink task must close this gap on its own. A
wrong people list shows as a hash difference against the copies that site
change control keeps.

A custodian key signs the people list. The custodian key comes from the
customer record, and the release key signs that record. The operator cannot
add a person. An operator who controls the laptop can still replace the
binary; the signed binary from packaging addresses that.

## Constraints

From `CLAUDE.md`: hostile input rules (size and depth limits, strict parsing,
reject never repair, a fuzz target for every parser); hostile strings stay
byte-exact and are escaped with `%q` or JSON; `internal/policy`,
`internal/respond` and `internal/approval` never import `internal/graph`;
`policy.Decide` stays pure; only `internal/respond` may have network access
(task 8 adds none); red-first TDD with the failing output recorded; positive
controls for every absence test; `make check` before each commit and
`make fuzz` before a parser change merges.

## Approaches

Two choices were open. The user approved the recommendation in each.

**Where the OT Refuse and the Auto block go.**

- A (chosen): in `policy.Decide`. Check "OT or unknown" returns Refuse. The
  last check returns NeedsApproval with reason `auto-not-built` unless the
  `fiach_auto` tag sets a compile-time constant. One function decides and the
  log records the true verdict. Cost: the hunter-killer design table and the
  `CLAUDE.md` OT rule change.
- B: keep `Decide` and change verdicts in a layer above it. Rejected: two
  places decide, the log would hold a verdict that did not happen, and a new
  caller could skip the layer.

**Where `fiach plan` gets its findings.**

- A (chosen): from the evidence store. The operator gives the zip SHA-256 and
  Fiach runs the read-only assessment again on the stored copy. The plan
  rests on evidence bytes and nobody can change a finding between the report
  and the plan.
- B: from `report.json`. Rejected: a person can edit that file, so it would
  be one more hostile input that needs a parser and a fuzz target.

**How a person approves** (user decision). The approver signs with their own
Ed25519 key, and the approver is a different person from the operator.
Rejected: a terminal confirmation recorded under the log key, because the log
then shows only that someone at the laptop said yes, not who.

**Packages** (no real alternative): the hunter-killer design already names
`approval` and `respond`, and `respond` must stay the only package that will
ever hold network code, so token checks and the plan cannot live in it.

## Decided design

### Policy changes (`internal/policy`)

New check order. First match wins:

| # | Check | Verdict | Reason |
|---|---|---|---|
| 1 | `p.Stop` | Refuse | `stop-switch` |
| 1b | asset HostKey differs from finding HostKey | Refuse | `asset-mismatch` |
| 2 | asset not Known or not InScope | Refuse | `out-of-scope` |
| 3 | asset class not IT | **Refuse** | `ot-or-unknown-asset` |
| 4 | target not exact | Refuse | `target-not-exact` |
| 5 | critical IT asset | NeedsApproval | `critical-asset` |
| 6 | confidence below minimum | NeedsApproval | `low-confidence` |
| 7 | isolate with fewer than two sources | NeedsApproval | `isolate-needs-two-sources` |
| 8a | evidence in the future | NeedsApproval | `evidence-in-future` |
| 8 | evidence older than the maximum | NeedsApproval | `stale-evidence` |
| 9 | window count at or over the limit | NeedsApproval | `window-limit` |
| 10a | **Auto not built** | **NeedsApproval** | **`auto-not-built`** |
| 10 | otherwise | Auto | `all-checks-passed` |

The OT check moves above the exact-target check, so every refused OT item
carries the OT reason and gets the OT recommendation. Both are Refuse, so the
move does not weaken anything.

`autoBuilt` is a constant in two files: `auto_off.go`
(`//go:build !fiach_auto`, false) and `auto_on.go` (`//go:build fiach_auto`,
true). `Decide` stays pure. `make test` runs the suite twice, with and without
the tag, and a test in each build asserts the value it expects, so a build
that silently drops the tag fails.

`Policy.Hash` adds `auto=<bool>` so a decision records which build made it.

### Policy in the triage build

`fiach plan` uses a fixed `policy.Policy` value built in `cmd/fiach`: not
live, no stop, no confidence minimums, `MaxEvidenceAge` 24 h,
`WindowLimit` 0. Every IT item therefore gets NeedsApproval. Under this
policy the `reason` that Decide returns is not a fact about the finding (it is
`low-confidence` because no minimum is set), so the approver's view does not
show it. The view shows this line:

```
approval: required by the triage policy; Fiach takes no automatic action
```

Then it shows one `concern: <reason> (<fixed text>)` line for each fact that
`policy.Concerns` reports, or `concern: none found`. The concerns are
`critical-asset`, `low-confidence` (only when the policy sets a minimum),
`isolate-needs-two-sources`, `evidence-in-future` and `stale-evidence`, in
check order. The plan keeps `reason` as Decide returned it, and the action
log records that.

### People list (`internal/approval`)

A CSV file the kit carries, one row per key:

```
format,fiach.people.v1
key_id,person,roles,public_key_hex
```

- `key_id`: lowercase hex SHA-256 of the 32-byte public key. Computed, and
  checked on load.
- `person`: a name, compared byte-exact. Printable ASCII, 1 to 64 bytes.
- `roles`: `operator`, `approver`, or `operator+approver`.
- `public_key_hex`: 64 lowercase hex characters.

Rules: strict CSV, a size limit, a row limit, no duplicate key IDs, reject the
whole file on any bad row (it is a trust root, so it is never partly loaded).
The second line is `log_key,<64 hex>`: the action log public key. No
person's key may equal it. `plan` and `respond` refuse to run unless their
action log key matches it, so the people list hash, which every token
binds, also binds the log key. Names are compared byte-exact; a list that
holds two names equal under ASCII case folding but not byte-equal is
refused, and a name may not start or end with a space or hold two spaces
in a row. One person may hold several keys under one name. Fuzz target
required.

### Plan file (`internal/plan`)

JSON, one object: `{"body":<body>,"key_id":<hex>,"sig":<base64>}`. The
signature is Ed25519 over `fiach/plan/v1/` followed by the body bytes exactly
as stored, as in the action log. `PlanHash` is the SHA-256 of the same signed
bytes.

Body fields:

- `format`: `fiach.plan.v1`
- `plan_id`: 128-bit random, hex
- `created_at`, `operator_key_id`, `tool_version`
- `zip_sha256`, `collector_sha256`, `inventory_sha256`, `people_sha256`,
  `policy_hash`
- `items`: one per finding, sorted by finding ID:
  - `request_id`: 128-bit random, hex
  - `finding_id`, `asset_id`, `host_key`, `asset_class`
  - `verdict`, `reason`, `action`
  - `concerns`: for a needs-approval item only, the `policy.Concerns` reasons
    in check order; omitted when empty. `Read` refuses an unknown name, a
    repeat, a list out of order, or concerns on another verdict.
  - `target`: kind, PID, process start, file path (byte-exact), file SHA-256
  - `evidence_hash`, `observed_at`

The plan holds no display text. The diff (NeedsApproval items) and the
recommendation (Refuse items) are rendered from the item fields by one
function, which `plan`, `approve` and `respond` all call. So the approver
always reads a diff that agrees with the target fields, and no signed text
can disagree with them.

`fiach plan` writes the file with `O_EXCL`, then appends one `proposal` entry
to the action log per item (verdict, reason, request ID, plan hash). The
action log gets a third kind, `proposal`, next to `intent` and `result`.

Parsing a plan (in `approve` and `respond`) is strict: size limit, unknown
members rejected, canonical form required (as `actionlog.verifyLine` does),
the signature checked against the people list before any field is used, and
the operator key must have the `operator` role. Fuzz target required.

### Dry-run diff

Lines a person reads, rendered from the plan item fields only. Every hostile string is
shown with `%q`. For example:

```
host WS-OFF-17 (asset WS-OFF-17, IT)
action: kill process
before: process 4312 started 2026-12-12T09:02:11Z is running
after:  that process is stopped; nothing else on the host changes
guard:  the host stops the process only if both the PID and the start time match
never:  no reboot, no other process, no file change
```

Quarantine shows the escaped path, the SHA-256, the guard that the hash must
match at move time, and where the file goes. Isolate shows that all traffic
stops except to the responder's collection channel.

### Recovery recommendation

Fixed text per reason and action kind, in code, never built from input. For
`ot-or-unknown-asset` it tells the site to:

- isolate at the zone conduit, not on the asset;
- decide under site change control, with the asset vendor;
- restore to known-good from a verified backup or a signed vendor image, in
  a planned outage.

It never recommends stopping a process or rebooting an OT asset. A test
asserts the absence of those instructions, with a positive control that shows
the check catches them. Other Refuse reasons (`out-of-scope`,
`asset-mismatch`, `target-not-exact`, `stop-switch`) get short fixed text:
take no action, report to the owner, or collect again.

The OT recommendation text is the user's, because site practice is their
field. The build started with a draft from the three points above. The user
accepted the draft text on 2026-12-13, so the text is final. The absence test
runs against it.

### Approval token (`internal/approval`)

JSON, one object: `{"body":<body>,"key_id":<hex>,"sig":<base64>}`, signed
over `fiach/approval/v1/` plus the body bytes. Body fields, fixed order:
`format` (`fiach.approval.v1`), `request_id`, `plan_hash`, `action`,
`asset_id`, `target`, `evidence_hash`, `policy_hash`, `people_sha256`,
`inventory_sha256`, `change_ticket`, `approver_key_id`, `not_before`,
`not_after`.

`fiach approve -plan P -key K -people L -customer C -inventory I -request R -ticket T [-for D]`:
checks the plan, prints the people list SHA-256, the inventory SHA-256 and
the item's diff, and writes one token. It refuses an item that is not
NeedsApproval, a plan whose `people_sha256` or `inventory_sha256` differs
from the files given, and an item whose asset is not class IT, known and in
scope in the given inventory. `-for` is at most 4 h. `not_before` is the
current time. `approve` does not touch the action log; it may run on the
approver's own laptop.

`fiach approve -show` prints the item's diff, the file hashes, and the plan,
policy and evidence hashes that the token binds, and signs nothing. `approve`
without `-show` prints the same lines before it signs. `fiach plan` prints
the plan and policy hashes, so the operator can give them to the approver by
another route; the evidence line uses the label of the findings report.

### Respond (`internal/respond`)

```go
type Sink interface {
    Send(ctx context.Context, a Action) (Outcome, error)
}
```

`DryRunSink` returns an Outcome that says nothing was sent and repeats the
diff. It refuses any action kind other than kill, quarantine and isolate.

`respond.Execute` takes the plan, the token, the people list, the inventory,
the action log, the sink and the time, and runs in this order:

1. Verify the plan (signature, operator role).
2. Verify the token: key in the list with the `approver` role; signature;
   approver person differs from the plan's operator person; approver key is
   not the log key; `plan_hash`, `request_id`, action, asset, target, evidence
   hash and policy hash equal the plan item; the item is NeedsApproval; the
   time is within `not_before` and `not_after`; window at most 4 h; the
   people list and inventory given hash to the token's `people_sha256` and
   `inventory_sha256`; the item's asset is class IT, known and in scope in
   that inventory.
3. Read the action log with `actionlog.Verify` and refuse if any `intent`
   entry already holds the request ID, or if no `proposal` entry holds it.
   The log must hold the checkpoint `-head N:HASH`, the last head in the
   change ticket. A log cut at the end still verifies, so without the
   checkpoint an older copy of the log, from before an intent, would let a
   used token pass again. The checkpoint stops a person who puts back an
   old copy; it does not stop a holder of the log key who also gives an
   old head (see the log key risk in `packaging.md`).
4. Append the `intent` entry (request ID, plan hash, token hash, approver key
   ID, change ticket, dry-run true).
5. Call the sink.
6. Append the `result` entry: `request_id`, `delivery` and, on a sink
   error, `error` (the rule name `sink-failed`). `delivery` is `sent`,
   `not-sent` or `unknown`. A sink error records `not-sent` only if the
   sink wraps `ErrNotSent`, which proves that no byte left the host. A bare
   error records `unknown`, because a real sink can send and then fail. The
   command then tells the operator to check the host before any retry.
   Result entries that an earlier version wrote hold `sent` (a bool), not
   `delivery`. A reader must accept both forms.

If step 4 fails, the sink is never called. A dry-run consumes the token: a
later real delivery needs a new token.

`fiach respond -plan P -approval T -people L -customer C -inventory I -actionlog A -logkey K -head N:HASH` prints the
outcome. The `respond` package gets no network code in task 8.

### Exit status

`plan`: 0 when the plan has no items, 3 when it has items (a person must
read it). `approve` and `respond`: 0 on success. All: 1 for an error, 2 for a
usage error. Error values name the rule and the field, never input bytes.

### Documents to change

- `CLAUDE.md` OT rule: in the triage kit, Fiach refuses every action on an
  OT or unknown asset and gives a recovery recommendation only; an IT action
  needs a signed approval from a second person; Auto exists only in a
  `fiach_auto` build.
- `docs/design/hunter-killer.md`: point the response decision table and the
  OT approval token section at this document.

## Left to the builder

- Exact Go type and function names, and file layout inside each package.
- Size and row limits for the people list, the plan and the token.
- The fixed text for the non-OT Refuse reasons.
- Wording of the diff lines, within the rules above.
- Whether `plan` reuses `assess.Run` as is or a small refactor exposes the
  findings and the asset without building a report.
