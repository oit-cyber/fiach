# Spike: home-lab dry run of the triage kit

Date: 2026-12-13. Branch `feat/hunter-killer-slice-1` at 75c529b, then
the artifact commit after it.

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
| H5 | A real Velociraptor 0.77.4 collection with `artifacts/Custom.Fiach.YaraHits.yaml` runs through every step | Confirmed on Linux | `artifacts collect` on this Fedora host: 2 file hits, 1 process hit, end row. `assess`: identity verified, end row yes, row counts agree, one gap (not root). Plan, approve, respond and replay as in H1 to H3. The marker process was alive after `respond`. Log: 6 proposals, 1 intent, 1 result. |

Log after the run: seq 1 to 4 proposals (2 needs-approval, 2 refuse),
seq 5 intent (`dry_run` true), seq 6 result (`sent` false).

### Surprises

- **Release builds could not make a plan.** `version()` gives the
  pseudo-version, the 40-byte revision and "(modified)": 92 bytes. `go test`
  stamps no VCS data, so every test used a short version. Only a run of the
  real binary found it. Fixed in 75c529b with a test that gives `versionOf`
  the shape of a release build.
- **No collection artifact existed.** The fixture zip was made to match the
  parser, and no artifact YAML was in the repo. Now
  `artifacts/Custom.Fiach.YaraHits.yaml` gives the columns, the `Rules`
  parameter and the end row, and `TestArtifact_MatchesTheRowContract`
  keeps it in step with the parser.
- **The collector matches itself.** The collector holds the rules text in
  its own memory, so `proc_yara` on its own PID always matches. With the
  default `ProcessRegex` of `.`, every collection would propose to kill the
  collector's PID, which is free or reused once it exits. The artifact
  excludes `getpid()`.
- **Velociraptor fails in silence.** A relative `--output` path opens from
  `/`, the failure is logged at INFO, and the exit status is 0 with no zip.
  Without root, `proc_yara` logs "permission denied" at INFO and gives no
  row. Always pass an absolute `--output` path and check that the zip
  exists.
- **Process start times have whole seconds.** `pslist` gives
  `CreateTime` to the second on Linux. The later delivery task compares PID
  and start time on the host, so it must compare at the same precision.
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

**Verdict:** proceed. The blocker is resolved for Linux.

1. Run the lab runbook below on one Linux lab host as root, then on one
   Windows lab host as Administrator. The Windows run is not verified: the
   `Rules` argument on a Windows command line and the default glob need a
   check.
2. Then packaging. Add a `keygen -people` helper (or a runbook template)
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
- The `artifacts/` folder from the repo, which holds
  `Custom.Fiach.YaraHits.yaml`.
- Three people or three key files: operator, approver, log.

### 1. Plant the benign sample (lab host)

Write `rules.yar`:

```
rule Fiach_Lab_Benign_Marker
{
    strings:
        $m = "FIACH-LAB-BENIGN-MARKER-7f3c"
    condition:
        $m
}
```

Put a file that holds `FIACH-LAB-BENIGN-MARKER-7f3c` under the scan path.
Record its path and SHA-256. For a process hit, start a process that holds
the marker in memory, for example
`python3 -c 'm = "FIACH-LAB-" + "BENIGN-MARKER-7f3c"; import time; time.sleep(1200)'`.
The marker is built from two parts, so the command line alone does not
match.

### 2. Collect (lab host, as root)

```sh
velociraptor --definitions /abs/path/artifacts artifacts collect \
  Custom.Fiach.YaraHits --args Rules="$(cat rules.yar)" \
  --args PathGlobs="Glob
/home/**" --output /abs/path/collection.zip
```

The `--output` path must be absolute. Check that the zip exists: a bad
path gives exit 0 and no zip.

### 3. Move the zip

Copy the zip to the responder laptop. Record the zip SHA-256 with
`sha256sum`, and the Velociraptor binary SHA-256 for `-collector-sha256`.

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
