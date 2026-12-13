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

- A lab build of `fiach` and the two collectors (see "Lab key and lab
  build"). A real release kit needs the real release key, which does not
  exist yet. `make release` refuses a tag until
  `internal/release/release.pub` holds a valid key.
- Three people or three key files: operator, approver, log.
- A custodian key and a signed customer record (step 5).

### Lab key and lab build

This binary is a **lab build, not a release**. It trusts a throwaway key
that has no link to any real release. Never ship it and never give it to a
customer. Work in a scratch clone.

```sh
ssh-keygen -t ed25519 -N '' -C lab-release -f lab-release
cp lab-release.pub internal/release/release.pub
go build -o fiach ./cmd/fiach
git checkout internal/release/release.pub
```

Do not commit the `release.pub` change. Never commit `lab-release`. The
binary has the lab public key built in, so `customer.json` (step 5) must be
signed with `lab-release`. A build with the empty `release.pub` refuses
every signed file with "this build has no release key".

Build the collectors with the real rules file (step 1), outside `make
release`, which needs a tag and a real key:

```sh
RULES=rules.yar VR_CACHE=/path/to/velociraptor-cache \
  scripts/release.sh collectors collectors
```

`VR_CACHE` holds the three pinned Velociraptor binaries. The build makes no
network call.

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

Copy `collectors/fiach-collector-linux-amd64` from the kit to the lab host.
It holds the artifact and the rules, so it needs no other file.

```sh
sudo ./fiach-collector-linux-amd64
```

The collector scans `/home`, `/root` and `/tmp`, so put the sample from
step 1 under one of them. It writes a zip and a `.log` file in its working
folder, so run it from a writable folder, not from a read-only stick. Check
that the zip exists: Velociraptor can exit 0 and write nothing. A scan of a
large `/home` takes many minutes.

The Windows collector (`fiach-collector-windows-amd64.exe`, run as
Administrator) is built by the release and checked by hash, but it is **not
verified on a Windows host**. The lab run must cover it.

### 3. Move the zip

Copy the zip to the responder laptop. Record the zip SHA-256 with
`sha256sum`. The collector SHA-256 for `-collector-sha256` is in
`SHA256SUMS`.

### 4. Assess

```sh
fiach assess -zip C.zip -asset-id ASSET -inventory inventory.csv \
  -evidence store -out report -collector-sha256 COLLECTOR_SHA
```

Expect exit 3, "N findings. Fiach took no action." `report/report.md`
lists the zip SHA-256 and shows "end row: yes". A missing end row means the
artifact is wrong.

### 5. Onboard: keys, customer record, people list, log

The release holder and the customer's custodian do this once for each
customer. The responder only receives the files.

```sh
fiach keygen -out custodian.key -custodian      # prints custodian_key,HEX,KEY_ID
fiach customer make -id lab-1 -name "Home Lab" -custodian-key HEX -out customer.json
ssh-keygen -Y sign -f lab-release -n fiach-customer@oit-cyber customer.json
fiach keygen -out log.key -log                  # prints log_key,HEX
fiach keygen -out alex.key -person "Alex Operator" -roles operator
fiach keygen -out sam.key  -person "Sam Approver"  -roles approver
fiach people init -customer customer.json -log-key HEX -out people.csv
fiach people add -people people.csv -key-id ID -person "Alex Operator" \
  -roles operator -public-key HEX
fiach people add -people people.csv -key-id ID -person "Sam Approver" \
  -roles approver -public-key HEX
fiach people sign -people people.csv -customer customer.json -key custodian.key
fiach log init -actionlog action.log -logkey log.key -people people.csv \
  -customer customer.json
```

Sign `customer.json` with the private lab key (`lab-release`), as in "Lab
key and lab build". A real release uses the release key in the agent.
`keygen -person` prints `KEY_ID,NAME,ROLES,PUBLIC_KEY_HEX`, the values that
`people add` needs. Expect
`people sign` to write `people.csv.sig`, and `log init` to create a log with
one signed `init` entry. `log init` runs once for each customer.

### 6. Make two inventories

`inventory-it.csv` holds the lab host with `zone_class` IT.
`inventory-ot.csv` is the same file with `zone_class` OT for that host.

```
asset_id,client_id,fqdn,zone_class,critical,in_scope,host_id
LAB-01,C.0000000000000001,fedora.local,IT,no,yes,be9283b0-64b6-49e9-bf30-7966de209965
```

The `fqdn` and `host_id` must equal the collection: read them with
`unzip -p C.zip client_info.json` (`Fqdn`, `HostID`). The `client_id` of an
offline collection is any value of the form `C.` and 16 lowercase hex
digits. Use the same `asset_id` (`LAB-01`) in `-asset-id` in steps 4 and 7.

### 7. Plan, IT and OT

```sh
fiach plan -evidence store -zip-sha256 ZIP_SHA -asset-id ASSET \
  -inventory inventory-it.csv -people people.csv -customer customer.json \
  -key alex.key -actionlog action.log -logkey log.key -out plan-it.json
```

Expect exit 3, one `needs-approval` item for each finding, with the line
`approval: required by the triage policy; Fiach takes no automatic action`,
and a `Log head: N HASH` line. Copy that line into the change ticket. Run
it again with `inventory-ot.csv` and `-out plan-ot.json`. Expect each item
`refused ("ot-or-unknown-asset")` with the recovery text.

### 8. Approver reads, then signs

```sh
fiach approve -show -plan plan-it.json -people people.csv \
  -customer customer.json -inventory inventory-it.csv -request REQ
fiach approve -plan plan-it.json -key sam.key -people people.csv \
  -customer customer.json -inventory inventory-it.csv -request REQ \
  -ticket CHG-1 -out token.json
```

Expect `-show` to print the item and write nothing. Expect the second
command to print `Token: "token.json" (valid for 1h0m0s)`.

Negative checks: the same command with `-key alex.key` gives exit 1,
"signer does not hold the approver role". `approve` on an OT request gives
exit 1 and no token.

### 9. Respond

```sh
fiach respond -plan plan-it.json -approval token.json -people people.csv \
  -customer customer.json -inventory inventory-it.csv \
  -actionlog action.log -logkey log.key
```

Expect exit 0, "Dry run: nothing was sent to any host." and a
`Log head: N HASH` line. The benign sample on the lab host must not
change: check its SHA-256 again.

### 10. Replay and verify the log

Run step 9 again. Expect exit 1, "the request already has an intent in the
action log", and the same `action.log` SHA-256 before and after. Then:

```sh
fiach log verify -actionlog action.log -people people.csv \
  -customer customer.json -head N:HASH
```

Use the head from the change ticket. Expect the count of each kind and the
head. The log holds one `init`, one proposal for each item of both plans,
then one intent and one result. A wrong count in `-head` (for example
`4:HASH` for the head at 5) gives exit 1, "checkpoint not in log".

A new people list with a new `log_key` cannot verify the old log. Keep the
old people list and its `.sig` to verify the old log.
