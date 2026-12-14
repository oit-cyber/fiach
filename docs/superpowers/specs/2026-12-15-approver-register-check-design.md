# The approver checks the asset register

Date: 2026-12-15. Status: design, approved approach (user).

## Intent

The custodian signs the inventory, but every inventory the custodian ever
signed for the customer still loads (`trust.LoadInventory`). An operator can
run `plan` with an old signed inventory. The only guard today is a hash
compare: the approver compares the `Inventory SHA-256` line of
`approve -show` with the value the custodian wrote in the change ticket.
`docs/design/graph.md` (Open items) and `docs/design/response-sink.md`
(Threat model) record this gap, and the earlier plan was a signed
"current inventory" entry in the action log (option B).

The customer already keeps an asset register. At the sites Fiach serves it is
usually a spreadsheet, and the approver can open it at approval time (user,
2026-12-15). The register is the authority that the operator does not control,
so the approver checks each target against it.

## Why this closes the gap

An old inventory can cause harm in one way only: it shows an asset as IT that
the register now shows as OT, or as in scope when it is now out of scope.
The reverse error is safe, because Fiach refuses an OT or unknown asset. In a
release build every IT action is `needs-approval`, so every harmful item
reaches the approver, and the approver checks it against the register,
whatever file the operator used. This stops the operator mistake and the
insider operator alike, because neither controls the register.

## Goals

- `approve` (with and without `-show`) ends with a register checklist for
  its target: `approve` handles one request, so the checklist names one
  asset, with the values the approver must find in the register, and one
  instruction to refuse on a difference.
- The runbook (`packaging/README.txt`, step 3) makes the register check the
  required guard against an old inventory.
- The custodian checklist says that the inventory `asset_id` column holds the
  asset ID of the register, so the approver can find each row.
- The design docs record the decision and close the open item.

## Non-goals

- No new action log kind, no change to the signed plan, the token or the
  inventory signature. Option B is dropped, not deferred.
- No proof that the approver looked. The approval signature stays the
  approver's statement.
- Fiach does not read the register spreadsheet. Its layout differs at each
  site, and a parser for it would be one more hostile-input surface.
- Automatic actions (`fiach_auto` builds) skip the approver. The
  automatic-sink task must solve a stale inventory on its own; this design
  does not cover it.

## Anti-goals

- A checklist so long that the approver skims it. One asset line.
- A checklist that prints a value the approver cannot find in a register
  (an internal host key, a hash).

## Approaches

- **A. The approver checks the register (chosen).** Small change, stops both
  the mistake and the insider at the one step that can cause harm. Depends
  on an approver who looks.
- **B. A, plus a "current inventory" entry in the action log.** Stops an
  operator mistake earlier, but the operator's log key signs the entry, so it
  adds nothing against an insider, and it needs a new log kind, parser and
  fuzz target. Rejected: A makes it unnecessary.
- **C. A, plus an expiry date on the inventory signature.** Keeps the file
  close to the register and helps `assess` and `graph`, but the custodian must
  sign again on a schedule, and a missed signing blocks the site. Not now;
  it does not close this gap.

## Design

- A pure function in `internal/plan` builds the checklist lines from the
  item and the inventory, so tests pin the text without the CLI. It runs
  `CheckAsset` first, so a checklist never prints for an item that is not
  approvable. (Correction 2026-12-15: an earlier draft listed one line per
  distinct asset of the plan; `approve` handles one request at a time.)
- Each line names the asset ID with `%q` and the three values the register
  must hold: class IT, in scope, and critical yes or no. Class and scope
  need no new data: `plan.CheckAsset` already requires both for every
  `needs-approval` item. Critical comes from the inventory row
  (`inv.ByID(...).Critical`), the value the approver compares, not from the
  plan's concerns. Proposed text:

  ```
  Asset register check (refuse to approve on any difference):
    asset "WS-ENG-03" (fqdn "ws-eng-03.corp.example"): class IT, in scope, critical no
  ```

- `approve` prints the checklist after the item diff, in `-show` mode and
  before it signs.
- `packaging/README.txt` step 3: the approver opens the register, finds each
  asset ID of the checklist, and refuses to approve on a difference in class,
  scope or critical. The `Inventory SHA-256` compare against the change
  ticket stays as a record, no longer the only guard.
- `docs/design/response-sink.md` threat model and `docs/design/graph.md` open
  item: replace the hash-compare text and option B with this decision.

## Constraints

- Hostile strings: the asset ID comes from the inventory; print it with `%q`
  only. All other text is fixed in code.
- Red-first TDD; `make check` before each commit. No parser changes, so no
  fuzz target is needed.
- No em-dashes in human-facing text; Australian spelling.

## Left to the builder

- The exact checklist wording, inside the shape above.
- Whether the checklist function lives beside `Render` or in its own file.

## Correction after the final review (2026-12-15)

The checklist line also prints the FQDN of the inventory row. The
collection is bound to the row through the host name and the HostID, so an
old row can map a register ID to a machine that has moved (for example, a
machine retagged as OT under a new ID while the old ID goes to a new IT
laptop). The approver checks the host name as well as the ID, and refuses
when the register does not hold the asset.
