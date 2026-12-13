# Spike: home-lab dry run of the triage kit

Date: 2026-12-13. Branch `feat/hunter-killer-slice-1` at 75c529b.

**Question.** Can a responder go from one offline collection zip to one
approved IT dry run and one refused OT item with only the `fiach` binary and
its usage text, and which steps need the lab hosts?

**Success criteria.** A local run end to end with a built binary, a log that
holds the expected entries, and a runbook with the expected output of each
lab step.

## Findings

| # | Hypothesis | Result | Evidence |
|---|---|---|---|
| H1 | The built binary runs assess, keygen, plan, approve -show, approve and respond on the fixture zip | Refuted, then fixed | A `go build` binary failed every `plan`: "tool_version is not 1 to 64 printable ASCII bytes". Fixed in 75c529b. After the fix, every step ran. |
| H2 | The OT plan shows only the recovery text and approve refuses it | Confirmed | Both OT items: `refused ("ot-or-unknown-asset")` and the six recovery lines. `approve`: exit 1, `refused: plan: item is not class it`, no token file. |
| H3 | A second respond is refused and the log keeps its bytes | Confirmed | Exit 1, `the request already has an intent in the action log`. Log SHA-256 equal before and after. |
| H4 | Each input of a step is in the output of an earlier step | Partly confirmed | The zip SHA-256 is in `report.md`. The request ID is in the `plan` output. The people list must be built by hand (see surprises). |

Log after the run: seq 1 to 4 proposals (2 needs-approval, 2 refuse),
seq 5 intent (`dry_run` true), seq 6 result (`sent` false).

### Surprises

- **Release builds could not make a plan.** `version()` gives the
  pseudo-version, the 40-byte revision and "(modified)": 92 bytes. `go test`
  stamps no VCS data, so every test used a short version. Only a run of the
  real binary found it. Fixed in 75c529b with a test that gives `versionOf`
  the shape of a release build.
- **No collection artifact exists.** The parser reads the columns of
  `Custom.Fiach.YaraHits` (`ClientId`, `Fqdn`, `Rule`, `TargetKind`, `Pid`,
  `ProcessStartTime`, `FilePath`, `FileSHA256`), a rule-set SHA-256
  parameter and the `{"FiachEnd":"fiach.end.v1"}` end row. The fixture zip
  was made to match. No artifact YAML is in the repo, so a real host cannot
  make a zip that Fiach reads as complete. This blocks the lab run.
- **The people list is built by hand.** `keygen` prints one row. The
  operator must add `format,fiach.people.v1`, the `log_key` line and the
  header `key_id,person,roles,public_key_hex` in that order. The usage text
  does not say so.
- **No command verifies the action log alone.** An auditor can check the log
  only through `plan` or `respond`.
- **The OT refusal in approve is terse.** "item is not class it" is correct,
  but it does not repeat the recovery text.

### Measurements

| Metric | Expected | Actual |
|---|---|---|
| `assess` on the fixture zip (1298 bytes) | under 1 s | 4 ms |
| `tool_version` of a dirty VCS build | under 64 bytes | 92 bytes |
| Log entries after the run | 4 proposals, 1 intent, 1 result | as expected |

## Recommendation

**Verdict:** proceed after one blocking task.

1. Write and verify the `Custom.Fiach.YaraHits` artifact YAML against a
   real Velociraptor 0.77.4 build (the open task 9 follow-up). This blocks
   the lab run.
2. Run the lab runbook below on one Windows or Linux lab host.
3. Then packaging. Add a `keygen -people` helper (or a runbook template)
   and a `fiach log verify` command there.

**Open questions.**

- Which lab host OS comes first?
- Does the runbook use EICAR, or a benign YARA test string? EICAR can trip
  the lab host's own antivirus before the collection runs.

## Runbook

Steps 1 to 3 need the lab. Steps 4 to 10 run on the responder laptop,
offline. Each step lists the expected exit status and output. A different
result is a finding: record it and stop.

### Before the run

- The `fiach` binary from a clean `go build ./cmd/fiach`, with its SHA-256
  recorded.
- The Velociraptor 0.77.4 binary, with its SHA-256 recorded (the collector
  hash for step 4).
- The verified `Custom.Fiach.YaraHits` artifact (blocking task 1).
- Three people or three key files: operator, approver, log.

### 1. Plant the benign sample (lab host)

Put a file with the benign YARA test string on the lab host. Record its path
and SHA-256.

### 2. Build the offline collector (lab)

Build an offline collector for `Custom.Fiach.YaraHits` with the rule set.
Record the rule set SHA-256.

### 3. Collect (lab host)

Run the collector. Copy the zip to the responder laptop. Record the zip
SHA-256 with `sha256sum`.

### 4. Assess

```sh
fiach assess -zip C.zip -asset-id ASSET -inventory inventory.csv \
  -evidence store -out report -collector-sha256 COLLECTOR_SHA
```

Expect exit 3, "N findings. Fiach took no action." `report/report.md`
lists the zip SHA-256 and shows "end row: yes". A missing end row means the
artifact is wrong.

### 5. Make the keys and the people list

```sh
fiach keygen -out alex.key -person "Alex Operator" -roles operator
fiach keygen -out sam.key  -person "Sam Approver"  -roles approver
fiach keygen -out log.key  -log
```

Write `people.csv` by hand, in this order:

```
format,fiach.people.v1
log_key,<hex from the -log line>
key_id,person,roles,public_key_hex
<row from alex>
<row from sam>
```

### 6. Make two inventories

`inventory-it.csv` holds the lab host with `zone_class` IT.
`inventory-ot.csv` is the same file with `zone_class` OT for that host.

### 7. Plan, IT and OT

```sh
fiach plan -evidence store -zip-sha256 ZIP_SHA -asset-id ASSET \
  -inventory inventory-it.csv -people people.csv -key alex.key \
  -actionlog action.log -logkey log.key -out plan-it.json
```

Expect exit 3, one `needs-approval` item for each finding, with the line
`approval: required by the triage policy; Fiach takes no automatic action`.
Run it again with `inventory-ot.csv` and `-out plan-ot.json`. Expect each
item `refused ("ot-or-unknown-asset")` with the recovery text.

### 8. Approver reads, then signs

```sh
fiach approve -show -plan plan-it.json -people people.csv \
  -inventory inventory-it.csv -request REQ
fiach approve -plan plan-it.json -key sam.key -people people.csv \
  -inventory inventory-it.csv -request REQ -ticket CHG-1 -out token.json
```

Expect `-show` to print the item and write nothing. Expect the second
command to print `Token: "token.json" (valid for 1h0m0s)`.

Negative checks: the same command with `-key alex.key` gives exit 1,
"signer does not hold the approver role". `approve` on an OT request gives
exit 1 and no token.

### 9. Respond

```sh
fiach respond -plan plan-it.json -approval token.json -people people.csv \
  -inventory inventory-it.csv -actionlog action.log -logkey log.key
```

Expect exit 0 and "Dry run: nothing was sent to any host." The benign
sample on the lab host must not change: check its SHA-256 again.

### 10. Replay and log

Run step 9 again. Expect exit 1, "the request already has an intent in the
action log", and the same `action.log` SHA-256 before and after. The log
holds one proposal for each item of both plans, then one intent and one
result.
