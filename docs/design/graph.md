# Graph: attack paths into OT, and vulnerabilities with a fix

Status: design, 2026-12-13. Follows `docs/design/hunter-killer.md` (graph
schema) and `docs/design/packaging.md` (trust chain, kit). Task 5 of the
triage kit order.

## Intent

A responder at a critical infrastructure site needs two answers fast: how an
intruder in IT could reach the plant (OT), and what to fix first. Fiach loads
what the collections show (hosts, network connections, logons, installed
software) into a per-customer graph, then runs five fixed path queries over
it. Every path and every edge links to the raw record bytes behind it.

When Fiach finds a vulnerability on a path, it also suggests a fix: the
vendor's patch, or compensating controls. On OT, compensating controls come
first, because a patch on a plant asset goes through the asset owner's change
process and outage window. Fiach never acts on a graph result.

## Goals

- Five path queries (below), each with a fixed definition, a hop limit, a
  result cap and a stated meaning for "no result".
- A vulnerability finding for each host or OT asset whose software version
  falls inside a CVE's affected range, with the CVE's own `solutions` and
  `workarounds` text and Fiach's compensating controls for the asset class.
- New collection data: network connections, logons and installed software,
  from Velociraptor artifacts that ship in 0.77.4.
- Inventory version 3 with IP addresses, zone, and for OT assets the vendor,
  product and firmware version. A zone register that declares the conduits.
- A signed CVE bundle in the kit, built from a pinned cvelistV5 commit on the
  release machine.
- Each customer's graph store is encrypted with a key that the customer holds.
- Output as JSON and Markdown, the same way as `fiach assess`.

## Non-goals

- The Zeek and Suricata importers (task 6). The graph takes their connections
  later through the same `FLOWS_TO` edge.
- Process, file, service and persistence nodes, and the behaviour hunts.
- Any action from a graph result. Containment stays in `plan`, `approve` and
  `respond`, which never import `internal/graph`.
- Exploit prediction (EPSS), the CISA KEV list and vendor advisories other
  than cvelistV5. A later task can add them as extra evidence.
- A query language for the responder. The five queries are fixed Go code.

## Anti-goals

The task fails, even if it works, if:

- "no path found" reads as "the plant is safe". Every report states the data
  coverage behind it: which hosts gave connections, logons and software, and
  which did not;
- Fiach states that a product is not vulnerable. It can say only "affected",
  "possibly affected" or "not listed in the CVE data of <date>";
- a graph result changes what `respond` does;
- a query or an import builds query text from a field value;
- a test, fixture or doc names a real vendor or product as vulnerable or
  compromised. Fixtures use synthetic vendors and products.

## Threat model

Inherited from `hunter-killer.md`. This task adds three cases:

- An attacker on a host controls the rows it reports: connection addresses,
  account names, program names and versions. A row can hide a path (omit a
  connection) or invent one (a fake connection to an OT address). Fiach
  cannot stop either from host data alone. Each edge cites its source host
  and evidence, so the report shows which host's word a path rests on. Zeek
  (task 6) is the outside cross-check.
- A hostile CVE bundle could hide a vulnerability. The bundle is signed with
  the release key, so only a kit release can change it.
- A crafted name (right-to-left override, control bytes) could hide a node in
  a report. Names stay byte-exact in the graph and are escaped in every
  display line, as everywhere in Fiach.

## Data sources

| Data | Velociraptor artifact (0.77.4) | Graph |
|---|---|---|
| Network connections | `netstat()` (Windows) and `connections()` (Linux), each with a `pslist()` name lookup, no hashing | `FLOWS_TO` Host to Host or Host to Peer |
| Logons | `Windows.EventLogs.RDPAuth` (4624, 4625, logon types 3, 7, 10), `Linux.Sys.LastUserLogin` | `LOGGED_ON` Account to Host, `REMOTE_LOGON` Host to Host |
| Installed software | `Windows.Sys.Programs`, `Linux.Debian.Packages`, `rpm -qa` with a fixed argument list | `INSTALLED` Host to Software |
| OT asset firmware | inventory v3 columns | `INSTALLED` Host to Software |
| Zones, IPs | inventory v3, zone register | `IN_ZONE`, `CONDUIT` |
| CVEs | signed CVE bundle | `AFFECTED_BY` Software to Vulnerability |

Limits of this data, which every report states:

- Netstat shows only the connections that are open at collection time. A path
  that uses a connection made once a day is likely missed until Zeek.
- `RDPAuth` covers network, unlock and remote interactive logons, not every
  logon type. Service and batch logons (types 4 and 5) are out.
- `Windows.Sys.Programs` reads the live registry; per-user installs of users
  who are not logged on are missed.

The collector specs set only read parameters. Fiach does not use
`NetstatEnriched`: it hashes and verifies every process binary, and it has
`KillProcess` and `DumpProcess` switches. The release test fails if a spec
sets either switch. `Linux.RHEL.Packages` is out too, because `dnf` writes
cache and log files on the host.

## Inventory version 3 and the zone register

Inventory v3 adds columns to v2 (`asset_id, client_id, fqdn, zone_class,
critical, in_scope, host_id`): `ips` (one or more addresses, separated by a
space), `zone`, `vendor`, `product`, `firmware`. `vendor`, `product` and
`firmware` may be empty for an IT host, whose software comes from the
collection. Fiach still reads v2; a v2 inventory gives no zones and no OT
firmware, and the report says so.

The zone register is a second CSV, `zones.csv`: `zone_id, zone_class, cidrs,
description` (`cidrs` is one or more IPv4 or IPv6 prefixes, separated by a
space). The conduits are a third CSV, `conduits.csv`: `from_zone, to_zone,
protocol, port, description`. A conduit is directed.

Class rule (safety): a host is OT if its inventory `zone_class` is OT, or if
its zone's class is OT, or if it has no positive IT tag. So an IT-tagged asset
in an OT zone counts as OT. This is the existing rule, made explicit for zones.

Address rules (builder's call, conservative):

- An IP in two inventory rows: the inventory is rejected (as for a duplicate
  `asset_id`). A multi-homed host lists all its IPs in one row.
- Zone prefixes that overlap: the register is rejected.
- A peer IP that the inventory does not list: if it falls in one zone prefix,
  it is a Host with key hash(zone ID, IP) and that zone's class. Else it is a
  Host with zone "unknown" and key hash("unknown", IP).
- NAT and DHCP change are not resolved. The report states that addresses are
  as collected.
- Unknown-zone peers are never dropped. They are not targets of the OT queries
  (else every internet peer would be an "OT asset"); the report lists them in
  their own "unknown peers" section with the paths that reach them. This is
  only a report rule: the containment rule (unknown means OT, refuse) does not
  change.

Both files are hostile input with the usual size limits, strict parsing and a
fuzz target. They are not signed in this task (Open items).

## Graph schema (subset of hunter-killer.md)

| Label | Natural key |
|---|---|
| Host | `asset_id`, else hash(zone ID, IP) for a peer that the inventory does not list |
| Zone | zone ID |
| Account | hash(domain, name, SID) |
| Software | hash(source, vendor, product, version), with the raw fields kept byte-exact |
| Vulnerability | CVE ID |
| Collection | source collection ID; `seq`, `status` open or complete, `host`, `claimed_id`, `mismatches`, coverage and finding IDs |
| Meta | `cve` (the CVE basis) and `inputs` (the SHA-256 values and the version of the inventory, zone register and conduit list of the last load) |

Edges: `FLOWS_TO` (one per source Host and destination Host), `REMOTE_LOGON`,
`LOGGED_ON`, `IN_ZONE`, `CONDUIT`, `INSTALLED`, `AFFECTED_BY` (with the match
of each CVE basis: affected or possible, and the rule that matched),
`FROM_COLLECTION`.

There is no Evidence node and no `SUPPORTED_BY` edge. An edge holds the
`EvidenceRef` of its records itself. `FLOWS_TO`, `REMOTE_LOGON`, `LOGGED_ON`
and `INSTALLED` hold one part for each Collection (`parts`). A reader derives
the view from the parts of complete Collections only: `services` (sorted
`proto/port`) and `service_stats` (count, `first_seen`, `last_seen` and
process names for each service) on `FLOWS_TO`, `accounts` and `logon_stats`
on the logon edges, and `refs` (at most 16 `EvidenceRef`) with `ref_count`.
A second load of a zip removes that zip's part from an edge that the zip no
longer gives, and deletes an edge with no part left.

A Host is contradicted while a complete Collection claims its asset ID and
that Collection names another Host, or a complete Collection of the Host
reports identity mismatches. The View derives this from the Collection
nodes on each read, so a second load that verifies the same zip clears it. A
contradicted Host counts as OT. A Host whose asset left the inventory also
counts as OT, and the result marks it "left the inventory" and not
"verified". Its data stays in the store, and a new store folder drops it.

An open Collection (a reload that has not completed) counts only to set a
contradiction, never to clear one. The Collection node keeps the claim of the
last complete load in `claimed_id`, `host` and `mismatches`. The claim of the
load in progress goes to the `pending_` copies. The stored claim and the
pending claim each contradict, so a reload that stops keeps the earlier
answer. Only a reload that completes and verifies clears it.

The key recipe follows `hunter-killer.md`: SHA-256 of the natural-key fields
joined by byte 0x1f, versioned.

Logons as path hops (builder's call): a logon row with a source address (for
example `IpAddress` in a 4624 event of type 3 or 10, or the host field of a
wtmp record) gives a `REMOTE_LOGON` edge from the source Host to the target
Host, with the Account key, logon type and time as properties. That edge is
one hop. Every logon row also gives `LOGGED_ON` Account to Host, which query 3
uses. A logon with no source address (local or unlock) is `LOGGED_ON` only and
is never a path hop. Path queries cross `FLOWS_TO` and `REMOTE_LOGON`, never
`LOGGED_ON`, so an Account node is never inside a path.

## The five path queries

Each query has a hop limit (default 6, maximum 10) and a result cap (default
1,000). A capped result says that it is capped. Paths cross `FLOWS_TO` and
`REMOTE_LOGON` edges only, unless the query says otherwise. An OT target is a
Host that is OT by the class rule above and is in the inventory or in a zone.

1. **Reach into OT.** For each IT host, the shortest path to each OT asset,
   with each zone crossing named. No result means: no path in the collected
   connections and logons, within the hop limit.
2. **Blast radius.** For each host with a finding from `assess`, every OT
   asset within N hops, ordered by hop count and asset criticality. This ranks
   the containment work; it does not start any.
3. **Credential bridge.** Each account that logged on to an IT host and to an
   OT host, or to a host that has a `FLOWS_TO` edge into an OT zone. One hop
   from the account each way, so no path search.
4. **Undeclared conduit.** Each `FLOWS_TO` edge between two zones with no
   matching `CONDUIT` (zones, protocol, port) in the register. A one-hop check
   against the IEC 62443 zones and conduits model. A `FLOWS_TO` to a host with
   no zone is reported as "zone unknown", never dropped. Such flows are a
   second list with its own cap, so that many unknown peers cannot push a
   known crossing out of the result. The known crossings with an OT zone
   come first, then the rest by key.
5. **Vulnerable stepping stone.** Each path from query 1 or 2 that passes
   through a host with an `AFFECTED_BY` edge. Each result carries the
   remediation (below) and names each matched program or firmware of the
   host (source, vendor, name, version, status, fix versions). Ordered by: OT
   target criticality, then `affected` before `possible`, then hop count.

The queries are Go code in `internal/graph` over the graphdb storage and
algorithm API. No query text exists, so no field value can become query text.

## Vulnerability matching and remediation

The CVE bundle holds, for each CVE, the `affected` entries of the CNA and of
every ADP container (verbatim), plus the CNA's `solutions`, `workarounds` and
`references`. The parser in the obsidian-wiki tool
(`/mnt/ssd2/Workspace/github.com/obsidian-wiki-cve-wt/tools/wiki-graph/cve_affected.go`,
branch `feat/cve-affected`; read it as a design source, do not copy code)
keeps only the `affected` entries, so Fiach has its own
parser. It reuses that tool's lessons: read the ADP containers too, keep
entries verbatim, and never decide "not affected" in the loader.

Matching, from strict to loose:

1. CPE: a CPE on the software row (rare on hosts) or in the inventory
   matches a CPE in the CVE.
2. Alias table: a reviewed file in the kit maps a collected (publisher,
   name) pair to a CVE (vendor, product) pair. The table starts empty except
   for synthetic test rows; it grows with real use.
3. Exact match of the normalised vendor and product (lower case, trimmed).

Version comparison uses the CVE's `versionType` when Fiach knows it (semver,
custom dotted numbers). A version that Fiach cannot compare, a placeholder
range (`0`, `*`), or an unknown `versionType` gives `possible`, never "not
affected". This holds for an exact unaffected version too: when the entry's
default status is affected and the unaffected version cannot be compared,
the result is `possible`.

The Linux package sources (`debian`, `rhel`) give no publisher, so the name
rule cannot match them. An alias row with an empty publisher cell is allowed
for these two sources only. A product with no usable vendor and no alias row
(and no CPE) is not checked: its result says "not checked: no vendor", and
query 5 lists its host as unchecked. It never reads as "not listed in the
CVE data".

The matcher rules have a version, `cve.MatcherVersion`, now `2`. It is part
of the CVE basis, and the Meta node stores it as `matcher`. A Meta node with
no `matcher`, or with another value, is no CVE pass of this build: every
result reads as not checked, and the report says that the CVE data must be
loaded again with this build. This holds from the first read after an
upgrade, not only after the next load.

Remediation in each vulnerability result:

- **Patch:** the CVE's `solutions` text and the fixed version from the
  `affected` ranges, if any.
- **Compensating controls:** the CVE's `workarounds` text, then Fiach's
  default controls for the asset class. For OT: restrict the conduit to the
  declared protocol and port, isolate the zone path that the query found,
  turn off the affected service if the asset owner agrees, monitor the conduit.
  For IT: the same, plus "patch in the next change window".
- On an OT asset the report lists compensating controls first and says that a
  patch needs the asset owner's change process.

Every vulnerability result states "CVE data as of <cvelistV5 commit date>".

## The CVE bundle

`fiach cve build` runs on the release machine. It reads a cvelistV5 checkout
at a pinned commit, writes one bundle file (`fiach.cve.v1`, JSON lines with an
end record, the same pattern as the obsidian-wiki sidecar), and records the
commit hash and date in the bundle. `make release` signs the bundle with the
release key, namespace `fiach-cve@oit-cyber`, and lists it in `SHA256SUMS`.
On site, Fiach refuses an unsigned bundle or one with the wrong namespace.

Scope and size (builder's call): the bundle holds every CVE record that has an
`affected` entry, reduced to the fields above. It is not filtered by vendor,
because a filter would hide CVEs for products that the alias table does not
know yet. The bundle is gzip-compressed JSON lines, at most 2 GiB compressed,
with a per-record size limit (the largest real `affected` block is about
960 KB; the limit is 4 MiB). `graph load` streams it once and keeps only the
records whose vendor and product (or CPE) match a collected Software node, so
memory stays small and no index is needed. The release holder chooses the
cvelistV5 commit at `make release` time (`CVELIST_DIR`); the build refuses a
checkout with local changes.

## graphdb use

- Library, not server: `github.com/dd0wney/graphdb`, tag v1.13.0, vendored
  (`go mod vendor`) so that a release builds offline. Only `internal/graph`
  imports it (project rule).
- One store folder per customer, in the case folder, opened with
  `storage.NewGraphStorageWithConfig`. graphdb takes a lock file, so two
  processes cannot open one store.
- Encryption: `encryption.NewEngine(key)` with a 32-byte key from a file that
  the customer's custodian holds, given with `-storekey`. Fiach never writes
  the key into the case folder. `UseDiskBackedEdges` stays false, because the
  disk-backed edge store is not encrypted in v1.13.0. A test writes a known
  marker string, closes the store, and checks that no file in the store folder
  contains it; the positive control runs the same check without encryption
  and finds the marker.
- Tenancy: one store per customer is the boundary. The graphdb tenant ID is
  the customer ID, as a second guard. The tenant marker in the store folder
  (see Commands) binds the folder to the customer and the store key.
- Writes: the import follows `hunter-killer.md`: write each Collection as
  open, upsert the data, then mark each Collection complete in one write
  with its coverage and finding IDs. Queries read complete Collections only.
  There is no replay of open Collections after a crash: a load that stops
  half-way leaves open Collections, which no query reads, and a rerun of the
  same load completes them.
- Tests use `Ephemeral` stores in a temp folder.

### graphdb links `net/http`

graphdb's `pkg/storage` imports its `pkg/metrics`, which imports the
Prometheus client and through it `net/http` and `expvar`. The embedded store
opens no socket (no listener, no outbound call was found), but the Fiach
binary would link network code outside `internal/respond`.

- **A. Accept the link, guard it (recommended for this task).** A test lists
  the imports of every Fiach package and allows `net` and `net/http` only in
  `internal/respond` and in the graphdb vendored tree. A second test runs a
  graph load and all five queries in a network namespace with no interface
  (`unshare -rn`, Linux) and checks that they pass; the positive control
  makes one dial in the same namespace and sees it fail. Pros: no change to
  graphdb. Cons: the network code is still in the binary.
- **B. Remove it upstream.** Put graphdb's metrics behind a build tag or an
  interface, so that the embedded store links no network package. Pros: the
  binary has no network code outside `respond`. Cons: a change and a release
  in another repo before this task can finish.

Recommendation: A now, and an issue on graphdb for B.

## Commands

- `fiach graph load -people P -customer RECORD -storekey K -store DIR
  -inventory F -zones F -conduits F -evidence DIR -collections F
  [-max-zip-bytes N] [-cve F -cve-sig F [-aliases F]]`.
  - `-collections` is a CSV of `zip_sha256, asset_id` rows, one for each zip
    that `assess` stored. It is hostile input: at most 4 MiB and 100,000
    rows, a lowercase hex SHA-256, a valid UTF-8 asset ID with no control
    byte and at most 64 bytes, and no repeated zip. Each broken rule rejects
    the whole file, and the error names the line and the rule only.
    `graph.Load` checks each row again before any write.
  - For each row, `graph load` reads the zip from the hash-checked evidence
    store and runs the same host identity check as `assess` and `plan` (a
    mismatch makes the host unverified, so OT, and is flagged). No change to
    `assess` is needed. Each edge carries the `EvidenceRef` of the record
    that gave it.
  - `-conduits` is required: with no conduit file, every flow between zones
    would look undeclared.
  - The CVE flags are optional as a group. `-cve` and `-cve-sig` go
    together. `-aliases` needs `-cve`. With no `-cve`, the report says that
    the software was not checked.
  - `-max-zip-bytes` is the largest zip that the evidence store accepts
    (default 1 GiB).
  - The inventory, the zone register and the conduit list have no
    collector binary. `graph load` puts each file in the evidence store and
    records the SHA-256 of the file itself as the collector value, so the
    record names the file and nothing else. The evidence store keeps a set
    of collector SHA-256 values for each input (sorted, one for each line),
    so one file can come from two collectors (for example, an empty
    results file that two collectors gave).
  - The load records the SHA-256 of the inventory, the zone register and the
    conduit list, and the inventory version, in the `inputs` Meta node. Each
    report names them. A version 2 inventory gives a note: no zones and no
    OT firmware.
  - Exit codes: 0 when every host that this load collected is verified and
    complete, 3 when a person must read the result (a collected host is not
    verified or has a gap, and one `Attention:` line names each such host),
    1 on an error, 2 on a usage error. A host that no zip covers does not
    change the exit code.
  - The order is the chain, then the checks of the inventory, the zone
    register, the conduit list and the collections file, then the store key,
    then the store lock, then the evidence writes. A bad record stops the run
    before any input is read. A refused input file leaves no store folder and
    no tenant marker. A locked store stops the run before any evidence write.
    The CVE bundle and the alias table are read after the lock.
- `fiach graph paths -people P -customer RECORD -storekey K -store DIR
  -query reach-ot|blast|credential|conduit|vuln [-hops N] [-max N] -out FILE`:
  FILE.json and FILE.md, with the coverage section first. The Markdown
  coverage section lists the inventory hosts and the collected hosts. The
  peers that the query touched are a count for each zone, and the JSON keeps
  one entry for each peer. A host with no collection reads "not collected".
  NOT VERIFIED is for a collection that failed the identity check. The hop
  detail of a `REMOTE_LOGON` names the account by domain and name. `graph load` marks
  each host that has a YARA finding, so `blast` needs no extra input. A name
  that exists is refused. If the second file cannot be written, the first is
  removed, so a rerun is not refused. Exit 0 on success: a result with paths
  is not an error. CNA text in the vulnerability lines is labelled `CNA
  solution:` or `CNA workaround:`, so a reader does not take it for advice
  from Fiach.
- `fiach cve build -cvelist DIR -out FILE -commit HASH -date DATE` (release
  machine only). It runs no git: `release.sh` reads the commit and its UTC date
  and passes them.

`graph` loads the customer chain first (`loadChain`, as in `plan`, `approve`
and `respond`). The graphdb tenant ID is the `customer_id` of the verified
record.

The store folder holds a tenant marker, `fiach-store.v1`. Its content is one
line: the lowercase hex of HMAC-SHA256 (key = the store key, message =
`fiach.store.tenant.v1` 0x1f the customer ID) and a newline. The HMAC keeps
the customer ID off the disk in plain text and binds the key. `graph.Open`
checks it while it holds the Fiach lock and before graphdb opens the folder:
a new folder gets the marker (O_EXCL, mode 0600, fsync). A different marker,
or a folder that holds any file and no marker, is `graph.ErrWrongTenant`, and a malformed
marker is refused. `graph load` and `graph paths` print a plain message that
names no customer, and exit 1. A wrong store key now shows as the same
refusal, because the marker is an HMAC under the key. The store key file must
not be readable by group or others, and the key must not be 32 zero bytes.

Platforms: `graph` builds and runs on Linux, Windows and macOS, like the
rest of Fiach (CGO off). Fiach takes its own lock file on the store folder
(as `actionlog.Lock` does), so a platform where graphdb's lock is weaker
still has one writer. The no-network test runs on Linux only; the Windows lab
run covers `graph` on Windows.

## Approaches

- **A. graphdb, as `hunter-killer.md` decided (chosen).** It follows the
  approved design, handles a large site (about 2,600 hosts and up to a
  million processes later), and the hunts can use the same store. Costs: a
  pinned, vendored dependency with an unstable API, and the `net/http` link
  above.
- **B. A small in-memory graph in Fiach's own Go code.** Smaller, no
  dependency, easier to test. Rejected: it departs from the approved design,
  it does not scale to process-level data, and the hunts would need graphdb
  later anyway.

## Constraints

- Go 1.27.5, `toolchain go1.27.5`. Fiach was standard library only until now;
  graphdb and its vendored dependencies become the first exception.
- Every new parser (artifact rows, inventory v3, zones, conduits, CVE bundle,
  alias table) has size and depth limits, strict parsing, reject-never-repair,
  and a fuzz target.
- Errors carry the rule, the column and the byte offset, never input bytes.
- Red-first TDD; a test that proves absence has a positive control.
- `make check` before each commit; `make fuzz` before a parser change merges.
- No em-dashes in human-facing text; Australian spelling.

## Left to the builder

- Transaction or open/complete Collections for the import (above).
- The exact artifact parameters for each collector spec, inside the
  read-only rule.
- The hop limit default within 4 to 8, if the lab run shows 6 is wrong.
- The Markdown layout of the path report.

## Decided

- Decided 2026-12-14 (user): the custodian signs the inventory. `assess` and
  `graph` do not check that signature. `plan`, `approve` and `respond` refuse
  an inventory with no valid signature, an inventory that changed after
  signing, and an inventory signed for another customer. A change to the
  inventory is a new file with a new signature, and the old pair stays as a
  record.
- Decided 2026-12-15 (user): the approver checks the target of each approval
  against the customer's asset register (`fiach approve` prints an
  `Asset register check` line with the asset ID and the FQDN), so an old
  signed inventory must pass the approver's register check before it reaches
  an action. The inventory `asset_id` is the register's asset ID. The planned
  signed "current inventory" entry in the action log is dropped. Automatic
  actions skip the approver; the automatic-sink task must close that gap.

## Open items

- Sign the zone register and the conduit list the way the people list is
  signed (custodian key), or leave them unsigned. This task leaves them
  unsigned.
- The alias table needs real (publisher, name) pairs from lab collections.
- The graphdb upstream issue for the metrics build tag (option B above).
- ReachOT and the other path queries cut a capped result by source key
  order, so the cap can drop the paths of one source in favour of another
  (M6).
- The import guard judges only Fiach packages. It does not pin the set of
  third-party packages that import `net`, so a new dependency with network
  code would pass (A8).
- On Windows, a UDP row of `netstat()` may have an empty `Raddr.IP`. This is
  not verified (A5).
- The Windows lab run: the VQL of the artifacts, the netstat `Raddr` and
  protocol values, RDPAuth, and `graph` on Windows.
- On Windows, `os.Rename` onto the 0400 collector record may fail, because
  MoveFileEx refuses a read-only target. Check this in the Windows lab run
  (M-2).
- A second collector on a zip is accepted without a message. The record keeps
  every pair (M-3).
- Two accounts with the same domain and name in one edge give the same hop
  text. The refs still tell them apart (M-4).
- Linux lab check: the `Type` of `connections()` must be exactly "TCP" or
  "UDP", IPv6 included (M-5).
- A stop between the edge writes and the inventory clean-up leaves the old
  inventory edges visible until a rerun. This errs toward more data (M-6).
- Before the first signed release: run `go mod vendor` and compare the
  result with the vendored tree.
- A Host that left the inventory keeps its old `zone` property, so it can
  still be an OT target in zone "unknown". This errs toward more OT paths,
  and the extra paths count under the result cap. Clear the property when
  the inventory drops the row.
- The JSON coverage of a Host that left the inventory still says
  `"verified": true` beside `"left_inventory": true`. Its class is OT, so no
  action follows.
- The Markdown shows "left the inventory" and not "NOT VERIFIED" for a Host
  that is both. Show both marks.
- The `pending_` claim properties stay on a complete Collection. They are
  rewritten on each open, so they are never read as stale values.
