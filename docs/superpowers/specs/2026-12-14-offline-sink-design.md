# Design: offline collector sink

Date: 2026-12-14. Status: draft for approval.

Builds on `docs/design/response-sink.md` (task 8) and the response path
security review of 2026-12-14. Closes issue #7. Each decision below names
its owner: **user** (the user decided it in the design conversation) or
**design call** (made while writing this document; the user can change it).

## Intent

Task 8 ends at a signed, approved plan and a dry-run sink: nothing reaches a
host. This design lets an approved IT action reach the host, with the same
safety rules, during an incident where the network may be down and the
customer's Velociraptor server may not be trusted.

The kit is for an anticipated attack on Australian critical infrastructure.
It must work from a USB stick and one laptop. A person, not Fiach, carries
each action to the host.

## Goals

1. `fiach respond` with the collector sink builds one offline collector for
   one approved plan item. The collector acts on that one target on that one
   host, and on nothing else.
2. Before it acts, the collector checks on the host that the host and the
   target are the ones the approver signed. If any check fails, it acts on
   nothing and reports which check failed.
3. A new command, `fiach outcome`, reads the collector's output, verifies it,
   and appends an `outcome` entry to the signed action log. The log then
   shows what happened on the host, not only that a collector was built.
4. The custodian signs the inventory. `plan`, `approve` and `respond` refuse
   an inventory without a valid custodian signature.
5. The signed plan names where a quarantined file goes (issue #7), and
   `approve -show` shows it.
6. A person can stop containment. While a stop is in force, `respond` builds
   no collector and `outcome` still records outcomes.

## Non-goals

- The server path (delivery through the customer's Velociraptor server API).
  It comes later, behind the same `Sink` interface (**user**).
- Any network code. The collector sink runs a local binary only.
- Undo collectors. Restoring a quarantined file or ending an isolation is a
  new plan item with its own approval, in a later task. Until then the kit
  README gives the manual steps.
- Deleting a quarantined file. A later, separately approved action can do it.
- New action kinds. The three stay: `kill-process`, `quarantine-file`,
  `isolate-host`.
- Key storage in a TPM or HSM (security review requirement 1). It stays a
  sink requirement for the server path, where automation can act at scale.

## Anti-goals (a failure even if it works)

- A collector that acts on an OT or unknown asset, on a host other than the
  inventory row, or on a target other than the signed one.
- A collector that acts after its deadline as the host clock reads it.
- VQL or collector spec text built by string concatenation from plan or
  inventory values.
- An `outcome` entry that claims an action that the output does not prove.
- A stop that one person can clear alone.
- Hostile strings (paths, names) shown or logged without escaping, or error
  values that carry input bytes.

## Constraints

From `CLAUDE.md`: OT refuse, two-person approval, dry-run default, authority
scope, hostile input (size and depth limits, strict parsing, reject never
repair, a fuzz target for every parser), hostile strings byte-exact and
escaped, record the collector binary SHA-256 and the input SHA-256 with every
import, no outbound network call, evidence over assertion, red-first TDD,
`make check` before each commit, `make fuzz` before a parser change merges.

From `docs/design/packaging.md`: the kit carries a pinned Velociraptor binary
(`packaging/velociraptor.sha256`). The release build already makes
collectors with `velociraptor --definitions DIR collector SPEC`. Collectors
are not reproducible, so their SHA-256 is what binds them.

From the security review: the sink addresses the host from the inventory row,
not from a collection; it checks identity again on the host; the host clock is
not trusted; the log is read once; the sink has a time limit.

## Approaches

**How an approved action reaches the host** (**user**: C).

- A: a one-action offline collector that a person runs on the host. No
  network code, no trust in the Velociraptor server, works with the network
  down. Slow: a person goes to each host.
- B: through the customer's Velociraptor server API. Fast and scales, but
  needs network code and an API certificate, and trusts the server during an
  attack. Makes stop control, rate limits and identity checks critical.
- C (chosen): A first, then B as a later task.

**How the inventory is authenticated** (**user**: A).

- A (chosen): the custodian signs the inventory, as with the people list.
- B: the customer puts the inventory SHA-256 in the change ticket and the
  approver compares it. No code, but the OT rule then rests on a person
  comparing two hashes.
- C: no change; record the risk. Rejected: an operator can mark an OT asset
  IT.

**Where a quarantined file goes** (**design call**: C; the user has not
chosen).

- A: copy into the encrypted collector output, verify, delete the original.
  Nothing stays on the host, but a false positive cannot be undone if the
  copy is lost.
- B: move to a fixed, locked quarantine folder on the host. Easy to undo, but
  an administrator on that host can restore it, and no copy leaves the host.
- C (chosen): copy into the encrypted output, verify the copy's SHA-256, then
  move as in B. The evidence survives a rebuild of the host and a false
  positive can be undone on the host. Cost: two copies of the file.

## Decided design

### 1. Signed inventory (`internal/trust`, `cmd/fiach`)

- `fiach inventory sign -inventory inventory.csv -customer customer.json
  -key custodian.key` writes `inventory.csv.sig` beside the CSV. The
  signature envelope uses its own domain (`fiach/inventory/v1/`) and binds
  the customer ID and the inventory SHA-256, as the people signature does.
- The signing key is the custodian key that the customer record names (the
  same key that signs the people list). **Design call**: one custodian key,
  because a second key adds a second person to find in an incident and no
  separation the threat needs.
- `trust` gets a loader that checks the record, the signature and the hash
  before the CSV bytes reach `asset.Load`, in the order `trust.Load` uses for
  people.
- `plan`, `approve` and `respond` require the signature. `assess` and `graph`
  do not read it: they take no action, they have no customer record to check
  it against, and their reports already record the inventory SHA-256.
  **Design call**: the first hour of triage must not wait for a custodian.
- `docs/design/graph.md` records the decision and closes its open item.

### 2. Quarantine destination in the plan (issue #7)

- A fixed rule gives the destination; the plan does not hold a free path.
  Windows: `C:\ProgramData\Fiach\Quarantine\<sha256>.quarantine`. Linux:
  `/var/lib/fiach/quarantine/<sha256>.quarantine`. `<sha256>` is the target
  file hash from the plan, so the name carries no hostile bytes.
- The plan item gets the target OS (`windows` or `linux`) from the
  collection's client info. **Design call**: the collection, not a new
  inventory column, because an inventory format change costs a new version,
  a parser change and a fixture migration, and a wrong OS fails safe: a
  collector built for the other OS does not run on the host. `plan.Read`
  refuses a quarantine item without a known OS. The new field uses
  `omitzero`, so plans without a quarantine item keep their signed bytes; a
  quarantine item in a plan from an earlier version is refused, and the
  operator makes a new plan (plans live for hours, not weeks).
- `plan.Render` shows `after:` with the exact destination and states that a
  copy goes into the encrypted collector output. A test pins the line.
- The approver signs the item, so the approver signs the destination.

### 3. Fiach artifacts (`packaging/artifacts/`)

Three artifacts, one for each action: `Custom.Fiach.Kill`,
`Custom.Fiach.Quarantine`, `Custom.Fiach.Isolate`. Each has fixed VQL text in
the repo, in `actions/`, a folder apart from the triage artifacts, because
`--definitions` loads every artifact in its folder and the triage collector
must never hold an action artifact. (Corrected 2026-12-15: this said
`artifacts/actions/`, but `--definitions` loads subfolders too, so the triage
build from `artifacts/` would have loaded them. `release.sh` now refuses any
action step under `artifacts/`.) Every target value is an
artifact parameter. Fiach never writes VQL.

VQL rules from the spike (`docs/spikes/2026-12-14-offline-collector-spike.md`),
each pinned by a test on the artifact text where a text test can catch it:

- Every check and every action step is an eager `LET x <= ...`. A lazy
  `LET x = ...` runs again at each reference, so a check can give a different
  answer after the action, and an unreferenced action step never runs.
- Every action step appears in the final row.
- `pslist()` gives `CreateTime` as text: compare through
  `timestamp(epoch=...)`.
- `upload()` returns `sha256` in lower case.

Common checks, in this order, before any change:

1. Deadline: the host clock is before `NotAfter`. The host clock is not
   trusted; this check is a second line after the person's written deadline.
2. Host: the host's HostID and hostname equal `HostID` and `Hostname`
   (from the signed inventory row, not from a collection). `respond` refuses
   an item whose inventory row has an empty `host_id` (not enrolled), because
   the collector then has nothing to compare (**design call**).
3. Target: kill: a process with `PID` exists and its start time equals
   `ProcessStart` to the second. Quarantine: the file at `Path` exists and
   its SHA-256 equals `FileSHA256`. Isolate: no target check.

Then the action:

- Kill: `pskill` on the PID right after the start time check. The rows record
  the process seen and the result.
- Quarantine: `upload` the file into the collection, hash the uploaded copy,
  and only if it equals `FileSHA256` copy the file to the destination, hash
  the destination, remove the original, and restrict the folder ACL
  (Windows: SYSTEM and Administrators; Linux: root, mode 0700).
- Isolate: block all traffic except loopback. **Design call**: no allow list,
  because the offline path needs no server connection; the kit README gives
  the manual undo.

Several items for one host: each item gets its own collector. The README
gives the order kill, then quarantine, then isolate, because Windows can
lock the file of a running process. Fiach does not enforce the order
(**design call**): a wrong order makes a check fail, and a failed check acts
on nothing.

Each artifact emits one final row: `checks` (each check, pass or fail),
`acted` (bool), `detail` (fixed rule names only, no input bytes).

### 4. Collector sink (`internal/respond`)

- `CollectorSink` implements `Sink`. `Send` builds one collector for the
  action and returns `Sent: false` with the collector path in `Lines`.
- It verifies the Velociraptor binary against the pinned SHA-256 before each
  run, then runs `velociraptor --definitions DIR collector SPEC` with an
  argument vector, no shell, no network (`unshare -n` where available), and a
  time limit from the context.
- The spec is written by a JSON encoder, never by text templates (JSON is
  valid YAML). Parameter values go in as JSON strings.
- Output encryption: `EncryptionScheme: X509` with an empty `public_key`
  encrypts to the frontend certificate of the Velociraptor config that builds
  the collector (spike rule 6). So the case key is a Velociraptor config: a
  new command, `fiach case keygen -out case.yaml`, runs `velociraptor config
  generate` and writes the config with mode 0600. `respond` builds with
  `-case case.yaml`; `outcome` decrypts with the same file. The config never
  goes on the stick with a collector. **Design call**, confirmed on Linux by
  the spike.
- The spec booleans are JSON booleans (`false`, not `"N"`).
- The collector file name is `fiach-<request_id>-<os>[.exe]`. The request ID
  is hex, so the name carries no hostile bytes.
- `NotAfter` is the token's `not_after`.
- New delivery state `built`: the result entry records `delivery: built`,
  `collector_sha256` and the collector file name. Readers accept `built`;
  `log verify` counts it.
- The intent entry gains `sink: "collector"` beside `dry_run`.
- `respond` reads the log once: the scan and the append go through one open
  file under the lock (security review requirement 5). `cmd/fiach/respond.go`
  gives the sink a context with a deadline (requirement 6).

### 5. `fiach outcome` (`cmd/fiach`, `internal/respond`)

`fiach outcome -zip OUT.zip -people ... -customer ... -inventory ...
-actionlog ... -logkey ... -head N:HASH -request REQ`

1. Store the output zip in the evidence store first (input SHA-256 recorded).
2. Decrypt through a `velociraptor query` with the case config and the
   `collector` accessor (`velociraptor unzip` fails on X.509 output, spike
   rule 5). The query reads only the result rows and the upload index, with
   the zip path passed by `--env`, and writes them to stdout as JSON lines.
   Fiach then parses those lines with a new strict parser: size and depth
   limits, reject never repair, a fuzz target.
3. Check the log: a `result` entry with `delivery: built` for REQ, no earlier
   `outcome` for REQ.
4. Check the output: the collection's HostID equals the inventory row, the
   artifact is the one for the item's action, the final row's parameters
   equal the plan item.
5. Append `outcome`: `request_id`, `collector_sha256` (from the result
   entry), `output_sha256`, `acted`, `checks`, and the evidence reference.

A collector that is never run leaves a `built` result and no `outcome`.
`log verify` prints each such request as a note and keeps exit 0, because
the log itself is intact. After the token's `not_after`, the note says the
collector has expired. **Design call**.

### 6. Stop control

- `fiach stop -reason TEXT -key person.key` appends a `stop` entry. Any person
  in the signed people list can stop. The entry holds the person's key ID and
  a signature by that person over the reason and the log head, so the log
  shows who stopped it.
- `fiach resume` needs two people: the payload holds signatures by two
  different persons in the list. **Design call**: stopping must be easy and
  resuming must not be one person's choice.
- While the last `stop` has no later `resume`, `respond` refuses before the
  intent entry. `outcome` still runs, because it records what already
  happened.
- A stop does not reach a collector that is already built. The deadline and
  the person carrying it are the controls for that case; the README says so.

### 7. Log changes (`internal/actionlog`)

New kinds `outcome`, `stop`, `resume`. `log verify` counts each kind. A log
that an earlier version wrote stays valid. An earlier version refuses a log
with the new kinds. **Design call**: no forward compatibility and no log
version field; the README says to use one kit version for the whole of a
case.

## Spike before the plan

These cannot be checked from the code. A throwaway spike answers them before
the implementation plan. If an answer is no, this design changes first.

Status 2026-12-14: questions 1 to 4 answered yes on Linux
(`docs/spikes/2026-12-14-offline-collector-spike.md`). Question 5 and all of
Windows go to the lab run, before the PR that adds the matching artifact.

Status 2026-12-15: question 5 answered on Linux
(`docs/spikes/2026-12-15-isolation-spike.md`): one nftables table, applied
with `nft -f` and read back. The built-in Windows artifact undoes itself when
it cannot reach the server, so Windows isolation needs its own design and a
Windows lab run.

1. Does `velociraptor collector SPEC` accept parameters for a custom artifact
   and bake them into the collector? Which VQL gives the host's HostID and
   hostname on each OS (`info()` or another plugin), and do they equal the
   values in `client_info.json` of a collection from the same host?
2. Can VQL read a process start time and call `pskill` with no gap that a
   test can observe? On Windows and Linux?
3. Can VQL upload a file, hash the uploaded copy, copy, hash, remove and set
   the ACL, with no shell?
4. Does X.509 output encryption work for an offline collector, and can Fiach
   (or the pinned binary) decrypt it offline?
5. What does isolation with no allow list need on each OS, and does the
   built-in quarantine artifact's VQL serve as a base?

The Linux Velociraptor binary is known. The Windows binary has a pinned
SHA-256 in `packaging/velociraptor.sha256` but is not downloaded yet; the
download needs the user's approval first.

## Build order

Separate PRs, in this order:

1. Signed inventory (section 1).
2. Quarantine destination in the plan (section 2), closes #7.
3. Fiach artifacts (section 3), with the spike answers.
4. Collector sink (section 4), including one log read and the sink deadline.
5. `fiach outcome` and its parser (section 5).
6. Stop control (section 6).
7. Lab runs on Linux and Windows with real collectors before first field use.

## Left to the builder

- Exact Go type names, flag names beyond those above, and file layout.
- Size limits for the collector output and its rows.
- The wording of `Lines` and of the README steps.
- How `log verify` prints built requests that have no outcome.
