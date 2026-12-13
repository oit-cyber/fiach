# Design: Fiach hunter-killer (detect and contain)

Status: draft, 2026-12-12. Output of `/orchestrate` (architect, database and API
specialists). The security review, test strategy and design review did not run
and are open items.

## Decisions (Darragh, 2026-12-12)

- **Superseded by [response-sink.md](response-sink.md) (2026-12-13).** Fiach
  refuses every containment action on an OT or unknown asset and gives a
  recovery recommendation only. Each IT action needs a signed approval from
  a second person. Automatic action exists only in a build with the
  `fiach_auto` tag, which release builds never set. The original decision
  follows for the record.
- Containment actions (kill process, quarantine file, isolate host) run
  automatically on IT hosts. On OT assets an operator approves each action
  through site change control. An asset without a positive IT tag is OT.
- Actions go through Velociraptor only. Fiach has no endpoint agent.
- Detection: YARA and Sigma, ASD/ACSC CTIS indicator feeds, graph behaviour
  hunts.
- No action against systems outside the customer's authority (no hack-back).
- Trust no tool: all input is hostile; every import records the collector binary
  hash and the input SHA-256. Fiach makes no outbound network call except to the
  customer's Velociraptor server.
- No claim that a named vendor or product is compromised, in code, docs, tests
  or sample data.

## Data flow and packages

```
import -> evidence -> ingest -> detect / intel / hunt -> Finding
       -> asset -> policy.Decide -> actionlog (intent)
       -> respond | approval -> actionlog (result)
```

| Package (`internal/`) | Responsibility |
|---|---|
| `evidence` | Keep raw input read-only, content-addressed by SHA-256. Record the collector hash. Return `EvidenceRef`. |
| `ingest/{velociraptor,zeek,suricata}` | Parse hostile input with size and depth limits. Fuzz tested. |
| `intel` | Load CTIS feed bundles offline. Match hashes, domains, IPs. |
| `detect` | Turn imported YARA and Sigma hits and `intel` matches into Findings. |
| `graph` | The only importer of graphdb. |
| `hunt` | Behaviour hunts through `graph`. |
| `asset` | IT/OT classification, critical list, authority scope. |
| `policy` | The pure `Decide` function. |
| `approval` | Verify OT approval tokens. |
| `respond` | The only package with network access. Velociraptor. Fake sink in tests. |
| `actionlog` | Ed25519-signed hash chain. |

`policy`, `respond` and `approval` never import `graph`.

## Where detection runs

YARA runs on the endpoint through Velociraptor VQL `yara()`. Fiach imports each
hit as a hostile claim with its `EvidenceRef`. Reason: a parser of malware bytes
must not run inside the process that holds the action keys, and in-process YARA
needs cgo and libyara or yara-x. Cost: Fiach cannot rescan old data with new
rules. Sigma also runs on the endpoint (`sigma()`) in slice 1. Sigma over
imported structured events inside Fiach is a later slice; it reads fields only,
so the parser risk is low.

The `yara()` and `sigma()` hit output fields are not documented
(docs.velociraptor.app/vql_reference/parsers/yara, .../popular/sigma). Capture a
fixture from a real test server before the parser fixes field names.

## Response decision

Superseded for the triage kit by `docs/design/response-sink.md`.

`Decide(f Finding, a Asset, p Policy, s WindowState, now time.Time) Decision`

`Decision{Verdict Auto|NeedsApproval|Refuse, Reasons []ReasonCode, Action, EvidenceHash, PolicyHash, DryRun bool}`

Pure: the caller passes window counts and the time. First match wins:

| # | Check | Verdict |
|---|---|---|
| 1 | Stop switch on | Refuse |
| 2 | Asset outside authority scope, or target seen only in Zeek (no inventory record) | Refuse |
| 3 | Target not exact (no PID plus process start time, or no file SHA-256) | Refuse |
| 4 | Asset OT or unknown | NeedsApproval |
| 5 | IT asset on critical list (domain controllers, jump hosts, historians, the Velociraptor server, the Fiach host) | NeedsApproval |
| 6 | Confidence below the minimum for the action (isolate higher than kill) | NeedsApproval |
| 7 | Isolate with fewer than two independent sources | NeedsApproval |
| 8 | Evidence older than the maximum age | NeedsApproval |
| 9 | Host or action count in the window above the limit | NeedsApproval |
| 10 | Otherwise | Auto, with `DryRun` from policy (default on) |

A CTIS feed hit alone never satisfies check 7.

## OT approval token

Superseded for the triage kit by `docs/design/response-sink.md`.

Offline Ed25519 signature (stdlib `crypto/ed25519`), domain prefix
`fiach/approval/v1/`. Do not reuse geata-pam's `lugh-keychain/v1/` prefix: a
shared prefix lets a signature from one protocol verify in the other.

Fields, fixed order: request ID (nonce), action, asset ID, exact target,
`EvidenceHash`, `PolicyHash`, change ticket ID, approver key ID, not-before,
expiry (at most 4 h after not-before).

Accept only when: the key is in the approver list, the signature verifies, the
request ID is unused (checked against the action log, never the graph), the time
is inside the window, and asset, target and evidence hash equal the pending
request.

## Action log

Fiach Ed25519-signed hash chain, JSONL with fsync. Write the intent before the
send and the result after. Export the head hash at intervals to the change
ticket or WORM storage; without that checkpoint, truncation of the tail is not
detectable.

Rejected: graphdb `PersistentAuditLogger`. Its chain is unkeyed
(`sha256.Sum256(eventData)`, `pkg/audit/persistent_logger.go:87`), so anyone
with write access can recompute it, and its rotation deletes files.

The graph holds a one-way projection of the log (`Action`, `Approval` nodes with
`log_seq`, `entry_hash`, `authority="actionlog"`). Nothing acts on the graph
copy. Displays show the log head hash and "unverified copy".

## Evidence link

`EvidenceRef{InputSHA256, CollectorSHA256, Offset, Length, RecordSHA256, Line, SourceIDs}`.
`Line` and `SourceIDs` (Zeek `uid`, Velociraptor `FlowId`) are hints for people
only: the attacker controls them. `EvidenceHash` is the SHA-256 of the sorted
refs and appears in the decision, the token and the log.

## Graph schema

A graphdb `UniquenessRule` covers one label and one property
(`pkg/storage/uniqueness_rules.go`). So every node has `key` = SHA-256 of its
natural-key fields joined by byte 0x1f, with the fields also stored as separate
properties. One uniqueness rule per label on `key`. Version the key recipe: a
change splits nodes.

| Label | Natural key |
|---|---|
| Host | `asset_id`, else hash(zone ID, IP). `zone_class` IT, OT or UNKNOWN |
| Account | hash(domain, name, SID) |
| Process | hash(Host key, `pid`, `start_time`) |
| File | `sha256` |
| Service | hash(Host key, name, `image_path`) |
| PersistenceItem | hash(Host key, kind, location, value hash); `first_collection_seq`, `last_collection_seq` |
| Zone | zone ID from the register |
| Asset | `asset_id`; `criticality`, `authority_scope` |
| Finding | hash(rule ID, target key, `evidence_hash`) |
| Indicator | hash(type, lowercase value, feed ID) |
| Evidence | `input_sha256` |
| Action, Approval | `request_id` |
| Collection | source collection ID; `seq`, `status` open or complete |

Edges: RAN_ON, LOGGED_ON, SPAWNED, EXECUTED, STORES, DEFINES, FLOWS_TO (one per
source, destination, protocol, port, with `count`, `first_seen`, `last_seen`),
IN_ZONE, CONDUIT, DESCRIBES, ABOUT, MATCHES, SUPPORTED_BY (carries the
`EvidenceRef` fields), FROM_COLLECTION, MIRRORS, APPROVED_BY.

Import: upserts only (graphdb batch creates are not atomic). Write the
Collection as open, write the data, mark it complete. After a crash, replay open
Collections from the raw input; the same input gives the same keys. Hunts read
complete Collections only. Unverified: `UpsertEdgeWithTenant` matches on (from,
to, type).

Mid-size site estimate (2,000 IT hosts, 300 OT assets, 30 days of Zeek): about
2,600 hosts plus up to 20,000 external peers, 0.5 to 1 million processes,
300,000 files, 150,000 to 300,000 FLOWS_TO edges.

## Velociraptor integration

Source: docs.velociraptor.app/docs/server_automation/server_api/ and
.../deployment/security/.

- gRPC API, one method `Query` (VQL), mTLS from the Velociraptor CA. API client
  config from `velociraptor config api_client --name N --role api,ROLE`;
  certificate valid one year.
- Start with `collect_client(client_id, artifacts, env)`, wait on
  `System.Flow.Completion` for the `FlowId`, read rows with `source()`. Pass
  data with `env`, never in VQL text.
- Role `api` is mandatory. Least privilege (to verify on a test server): `api`
  plus a custom role with `COLLECT_CLIENT` only. Velociraptor has no
  per-user artifact allowlist, so Fiach enforces its own.
- Client for slice 2: subprocess `velociraptor --api_config X query ... --format jsonl`,
  argument vector, no shell, timeout, behind an interface. Later option: a
  minimal gRPC client generated from pinned `.proto` files. Rejected: importing
  the Velociraptor Go module (dependency tree).

Built-in remediation artifacts:

| Action | Windows | Linux |
|---|---|---|
| Kill process | `Windows.Remediation.Process`: regex match, `PidRegex` default `.`, no start-time check. Not safe for Fiach. | not found |
| Quarantine file | not found | not found |
| Isolate host | `Windows.Remediation.Quarantine` | `Linux.Remediation.Quarantine` (nft) |

So Fiach needs its own artifacts for kill (exact PID plus start-time check on
the endpoint before the kill) and file quarantine (exact path plus SHA-256 check
before the move). These run on customer hosts: lab test on Windows and Linux
before any engagement.

## CTIS indicator feeds

Format, access and eligibility are not confirmed from an official page (the
cyber.gov.au pages did not load). Access is through partner connectors with
credentials at onboarding. Confirm with ASD.

Offline import design, assuming STIX 2.1 JSON: a person downloads the bundle on
another host and gives the file to Fiach, which hashes it as evidence. Accept
`indicator` objects with `pattern_type` `stix`, `spec_version` 2.1, not revoked,
not expired, and a single comparison on `file:hashes.'SHA-256'`,
`domain-name:value`, `ipv4-addr:value` or `ipv6-addr:value`. Refuse `AND`,
`FOLLOWEDBY`, `WITHIN`, `REPEATS`, `MATCHES`, `LIKE`, other pattern types, and
patterns over a size or depth limit.

## Slice 1

No Velociraptor server, no graphdb:

1. Velociraptor JSONL fixture with YARA hits (synthetic, real-shaped).
2. `evidence` stores it; `ingest/velociraptor` parses it.
3. `detect` makes a Finding; `asset` classifies from an inventory file.
4. `policy.Decide`; `actionlog` appends; fake `respond` sink in dry-run.

Then, one slice at a time: OT approval tokens, CTIS on Zeek data, `graph` and
`hunt`, the real Velociraptor client and custom artifacts, Sigma in Fiach.

## Open items

- Security review, test strategy and design review did not run (model safeguards
  stopped the agents). Run them before slice 1 merges.
- Where the action-log key and the approver keys live. lugh-keychain is not
  found on disk.
- Historian: IT or OT per site (on the critical list either way).
- `yara()` and `sigma()` hit fields: capture from a real server.
- CTIS format and eligibility: confirm with ASD.
