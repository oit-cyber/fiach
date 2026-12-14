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

Steps 1 to 3 need the lab. Steps 4 to 15 run on the responder laptop,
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

For the graph steps (11 to 14), give the lab one IT zone, one OT zone and
two connections from the lab host, and hold both open while the collector
runs (step 2). The collector reads established connections only, so a
connection that closed before the run is not in the zip.

- One connection to a host in the OT zone, for example
  `nc OT_IP 502`. The OT host needs no collector. Any listener on that
  address works, for example `nc -l 502` on a second lab machine.
- One connection to a host in the declared conduit, for example
  `nc DMZ_IP 443`.

The two connections give one path into OT and one undeclared conduit. The
lab holds no real OT asset.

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

Run the Linux collector as real root, with `sudo`. Under a fake root (for
example `fakeroot` or a user namespace) the RHEL packages source logs an
ERROR and the collection is incomplete, so the coverage section of the
graph report then shows a gap for that host.

The Windows collector (`fiach-collector-windows-amd64.exe`, run as
Administrator) is built by the release and checked by hash, but it is **not
verified on a Windows host**. The Windows VQL (netstat, pslist, RDPAuth) has
not run on a real host yet, so the lab run must cover it, including the
graph steps 11 to 14.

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
one signed `init` entry and print `Log head: 1 HASH`. Copy that line into the
change ticket: the next `plan` needs it as `-head 1:HASH`. `log init` runs
once for each customer.

### 6. Make two inventories

`inventory-it.csv` holds the lab host with `zone_class` IT.
`inventory-ot.csv` is the same file with `zone_class` OT for that host.

```
asset_id,client_id,fqdn,zone_class,critical,in_scope,host_id
LAB-01,C.0000000000000001,fedora.local,IT,no,yes,be9283b0-64b6-49e9-bf30-7966de209965
```

The custodian signs both inventories with the custodian key. Each command
writes a `.sig` file beside its CSV: `inventory-it.csv.sig` and
`inventory-ot.csv.sig`.

```sh
fiach inventory sign -inventory inventory-it.csv -customer customer.json -key custodian.key
fiach inventory sign -inventory inventory-ot.csv -customer customer.json -key custodian.key
```

Negative check: change an inventory after it is signed. Copy the signed
inventory and its signature, then change `zone_class` in the copy:

```sh
cp inventory-it.csv edited.csv
cp inventory-it.csv.sig edited.csv.sig
```

Edit `edited.csv` so that the host has `zone_class` OT. Run this `plan`
command, with the same values as step 7:

```sh
fiach plan -evidence store -zip-sha256 ZIP_SHA -asset-id ASSET \
  -inventory edited.csv -people people.csv -customer customer.json \
  -key alex.key -actionlog action.log -logkey log.key -head N:HASH \
  -out plan-edited.json
```

Expect exit 1 and the line `fiach plan: trust: inventory changed since it was signed`.
Delete `edited.csv` and `edited.csv.sig` after the check.

The `fqdn` and `host_id` must equal the collection: read them with
`unzip -p C.zip client_info.json` (`Fqdn`, `HostID`). The `client_id` of an
offline collection is any value of the form `C.` and 16 lowercase hex
digits. Use the same `asset_id` (`LAB-01`) in `-asset-id` in steps 4 and 7.

### 7. Plan, IT and OT

```sh
fiach plan -evidence store -zip-sha256 ZIP_SHA -asset-id ASSET \
  -inventory inventory-it.csv -people people.csv -customer customer.json \
  -key alex.key -actionlog action.log -logkey log.key -head N:HASH \
  -out plan-it.json
```

`-head` is the last head in the change ticket. `plan` and `respond` refuse
a log that does not hold it. Expect exit 3, one `needs-approval` item for
each finding, with the line
`approval: required by the triage policy; Fiach takes no automatic action`,
and a `Log head: N HASH` line. Copy that line into the change ticket. Run
it again with `inventory-ot.csv`, `-out plan-ot.json` and the new head.
Expect each item `refused ("ot-or-unknown-asset")` with the recovery text.
Without `-head`, expect exit 2.

### 8. Approver reads, then signs

```sh
fiach approve -show -plan plan-it.json -people people.csv \
  -customer customer.json -inventory inventory-it.csv -request REQ
fiach approve -plan plan-it.json -key sam.key -people people.csv \
  -customer customer.json -inventory inventory-it.csv -request REQ \
  -ticket CHG-1 -out token.json
```

Expect `-show` to print the item and write nothing. The last lines are the
`Asset register check`. The lab has no asset register, so check the asset,
fqdn, class, scope and critical value of that line against the row in
`inventory-it.csv`. The approver refuses on a difference. The
`Inventory SHA-256:` line is a record: compare it with the change ticket
(for the lab, `sha256sum inventory-it.csv`). Expect the second command to print `Token: "token.json" (valid for 1h0m0s)`.

Negative checks: the same command with `-key alex.key` gives exit 1,
"signer does not hold the approver role". `approve` on an OT request gives
exit 1 and no token.

### 9. Respond

```sh
fiach respond -plan plan-it.json -approval token.json -people people.csv \
  -customer customer.json -inventory inventory-it.csv \
  -actionlog action.log -logkey log.key -head N:HASH
```

Before this step, copy `action.log` to `action-before.log`. Expect exit 0,
"Dry run: nothing was sent to any host." and a `Log head: N HASH` line.
Copy that line into the change ticket. The benign sample on the lab host
must not change: check its SHA-256 again.

### 10. Replay and verify the log

Run step 9 again with the new head. Expect exit 1, "the request already has
an intent in the action log", and the same `action.log` SHA-256 before and
after.

Rollback check: copy `action-before.log` over a copy of the log, and run
step 9 on that copy with the head from step 9. Expect exit 1, "checkpoint
not in log". The old copy holds no intent, so without `-head` the used
token would pass again. Then:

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

### 11. Graph: store key, registers and inventory

Steps 11 to 14 need the signed customer record, the signed people list
(step 5) and a zip that step 4 stored in the evidence store. They run
offline. Use one store folder and one store key for each customer, and
never share either between two customers.

```sh
mkdir -p keys
fiach keygen -store keys/store.key
```

Expect exit 0, no output on stdout, and a 65 byte file with mode 0600. The
command refuses a path that exists, and it does not make the `keys`
folder. The key is a secret. The customer's custodian holds it between
cases, because the store is the customer's data. This is not the rule for
the log key, which comes from the team vault (see `packaging/README.txt`).
Fetch the key for the case. Never put it in the evidence store or a
ticket, and delete the laptop copy at the end of the case.

Write the inventory with the version 3 columns. Step 6 shows the short
version 2 form. The graph needs `ips` and `zone`, and an OT host needs
`vendor`, `product` and `firmware` for the CVE match. The `ips` of the lab
host must hold the address that the lab host has in the collection.

```
asset_id,client_id,fqdn,zone_class,critical,in_scope,host_id,ips,zone,vendor,product,firmware
LAB-01,,fedora.local,IT,no,yes,be9283b0-64b6-49e9-bf30-7966de209965,192.0.2.10,it-lan,,,
LAB-OT-1,,ot1.lab.example,OT,yes,yes,,198.51.100.20,ot-cell,Example Controls,exampleplc,2.1.0
```

Write `zones.csv` with one IT zone, one OT zone and the zone of the
declared conduit. Write `conduits.csv` with one declared conduit and no
other row. Every flow between two zones that no row covers is an
undeclared conduit, so a missing file is refused.

```
zone_id,zone_class,cidrs,description
it-lan,IT,192.0.2.0/24,Lab office network
ot-cell,OT,198.51.100.0/24,Lab control cell
dmz,IT,203.0.113.0/24,Lab DMZ
```

```
from_zone,to_zone,protocol,port,description
it-lan,dmz,tcp,443,Lab web access
```

Write `collections.csv`: the header `zip_sha256,asset_id`, then one row for
each zip that `assess` stored, with the lowercase hex SHA-256 of the zip
(step 3). The file is at most 4 MiB and 100,000 rows. One bad row, such
as a repeated zip, a control byte in the asset ID or an asset ID longer
than 64 bytes, rejects the whole file with the line number.

### 12. Graph: load

```sh
fiach graph load -people people.csv -customer customer.json \
  -storekey keys/store.key -store graph -inventory inventory.csv \
  -zones zones.csv -conduits conduits.csv -evidence store \
  -collections collections.csv \
  -cve cve.jsonl.gz -cve-sig cve.jsonl.gz.sig -aliases aliases.csv
```

The `-cve`, `-cve-sig` and `-aliases` files come from the kit `cve/`
folder. `-cve` and `-cve-sig` go together, and `-aliases` needs `-cve`.
Leave all three out to load with no CVE data. The store folder is made
on the first load and needs no other step.

Expect exit 0 and two lines, for example:

```
Loaded 3 hosts and 3 edges. 0 peer rows skipped. 0 rejected rows.
CVE: 1 vulnerability matches
```

With no `-cve` the second line reads
`CVE: not loaded, the software was not checked`.

Exit codes: 0 when every collected host is verified and complete. Exit 3
when a collected host is not verified or has a gap, with one
`Attention: asset "ID" verified false, gaps [...]` line for each such
host. Read those lines before you trust the paths. Exit 1 is an error and
exit 2 is a usage error. A host that no zip covers (the OT host here)
does not change the exit code. The coverage section of every report
marks it `not collected`. NOT VERIFIED is for a collection that failed the
identity check.

Run `graph load` again after a new `assess`, or after a fix to the
inventory or to a row of the collections file. The same zip gives the same
keys. A second load follows these rules:

- Give the full inventory, zone register and conduit list each time. The
  last load sets the inventory hosts and the conduits. A host that the new
  inventory does not list is no longer an inventory host and is not a query
  source. Its zone and firmware edges go. The data of an asset that you
  remove from the inventory stays in the store and reads as OT, marked "left
  the inventory". Use a new store folder to drop it.
- Give the CVE flags again. Software that a load with no `-cve` adds is not
  checked.
- A zip that you load again replaces its own data. An edge that the zip no
  longer gives loses the share of that zip. If a fixed asset ID moves the
  zip to another host, no flow of the old host stays.
- A collection that the collections file leaves out keeps the data of the
  earlier load.
- A contradiction is not kept for ever. The report shows it while a
  complete collection that claims the asset fails the identity check. A
  second load that verifies the same zip clears it. A load that stops before
  it ends does not clear it.
- Each load records the SHA-256 of the inventory, the zone register and the
  conduit list. The coverage section of each report names them.

### 13. Graph: the five queries

Make the report folder first, because `-out` does not make it. Then run
one command for each query. The five
queries are `reach-ot`, `blast`, `credential`, `conduit` and `vuln`.

```sh
mkdir -p reports
for q in reach-ot blast credential conduit vuln; do
  fiach graph paths -people people.csv -customer customer.json \
    -storekey keys/store.key -store graph -query $q -out reports/$q
done
```

Each run exits 0 and prints `Report: "reports/Q.json" and "reports/Q.md"`.
A result with paths is not an error. The command refuses an `-out` name
that exists. Options: `-hops N` (1 to 10, default 6) and `-max N` (default
1,000). Read the `Coverage` section first: it comes first in every report.

### 14. Graph: expected results for the lab

| Query | Expected |
|---|---|
| `reach-ot` | One path, lab host to the OT host, 1 hop, with the zone crossing `it-lan -> ot-cell`, the service and the evidence (zip SHA-256, offset, record SHA-256, line). |
| `conduit` | One undeclared conduit: the flow to the OT zone. The flow to the DMZ is declared and not listed. |
| `credential` | One account if the lab host logged on remotely to or from the OT host. With no such logon, the list is empty. |
| `blast` | One path from each host that has a YARA finding (step 4 gave a finding), to the OT host. With no finding, `No path in the collected connections and logons, within 6 hops.` |
| `vuln` | With the kit CVE bundle, any CVE that matches the OT host, with the CNA text labelled and the date of the CVE data. With no `-cve`, the section says that the software was not checked. |

The `Coverage` section lists every inventory host and every collected
host. The lab host reads `identity verified, collection complete`. The OT
host reads `not collected` with the gap that no complete collection of it
is in the graph: the lab did not collect it. The peers that the inventory
does not list (an address in a zone only) are a count for each zone, for
example `3 peers in zone "unknown"`. The JSON report keeps one coverage
entry for each peer. A path that joins at such a peer is flagged, because
two hosts can share one address.

Rules for the vulnerability text:

- Every vulnerability line ends with `CVE data as of DATE`, the commit
  date of the bundle. Check that date against the kit.
- A line that starts `CNA solution:` or `CNA workaround:` quotes the text
  of the CNA. It is not a Fiach statement.
- With no CVE data, the report says that the software was not checked. It
  never says "not vulnerable". Search the report for that phrase: it must
  not appear.
- An OT or unknown asset lists compensating controls first and states that
  a patch needs the asset owner's change process.

Negative checks (each one must pass):

1. Run step 12 again with `-storekey` set to a second key from
   `keygen -store`, or with the folder of another customer. Expect exit 1,
   one message (`the store folder belongs to another customer or key, or
   is not a Fiach store`), and the same `sha256sum` for every file of the
   store folder before and after. A wrong key and a wrong customer give
   the same message, so check both before you retry. Never reuse a folder
   for a second customer: make a new folder and a new key.
2. Run step 13 with an `-out` name that exists. Expect exit 1 and no
   change to the old files.
3. `chmod 644 keys/store.key`, then run step 12. Expect exit 1, and no
   store folder: the key must not be open to group or others.
4. Add a `collections.csv` row for an asset ID that the inventory does not
   hold. Expect exit 3 and an `Attention:` line for that asset.

**Windows lab host.** The key file mode check is Unix style. On Windows,
check that `graph` accepts the file that `keygen -store` wrote, and that
it still refuses a key of 32 zero bytes. Record the result. If `graph`
refuses a good key, that is a finding: stop.

### 15. Graph: recovery

- **An empty or short marker.** If a crash during the first load leaves a
  marker file `fiach-store.v1` that is empty or short, the next run exits
  1 with `the tenant marker is malformed`. If the folder holds no other
  file, delete that marker file and run step 12 again. If the folder holds
  graph files (for example `snapshot.json` or `wal`), do not delete the
  marker. Stop and report: the store may belong to another customer.
- **A partial report.** If `graph paths` fails after it writes part of
  `FILE.md`, delete `FILE.md` before you run it again, because the command
  refuses a name that exists. The command removes `FILE.json` itself when
  the second write fails, but it cannot remove a partial `FILE.md`.
- **A store from an earlier build.** A folder that has no marker is
  refused. Make a new folder and load again.
