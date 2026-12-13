# Fiach

Fiach is an offline triage kit for suspected intrusions at Australian critical
infrastructure sites, across both IT and OT. It turns endpoint collections into
findings, plans containment that a second person must approve, and maps the
attack paths from IT into OT. It does this from one laptop, with no cloud
service, and with evidence that a regulator or a court can check.

*Fiach* is Irish for "hunt".

> **Status: early development.** The assessment, planning, approval and graph
> features work end to end on synthetic and lab data. The response sink is
> dry-run only: Fiach does not yet send any action to a host. Do not use Fiach
> as the only control in a live incident.

## Why Fiach

Incident tools built for corporate IT assume that a fast, automatic response is
always good. On an OT network that assumption can stop a plant. Fiach starts
from the other end:

- **OT-safe by construction.** Fiach refuses every containment action on an OT
  asset or on an asset it cannot classify. It gives a recovery recommendation
  instead. An asset with no positive IT tag is treated as OT.
- **Two people for every action.** An IT action needs a signed approval from a
  person other than the operator who planned it. Dry-run is the default.
- **Evidence over assertion.** Every finding and every proposed action links to
  the raw record bytes behind it. The signed, hash-chained action log is the
  authority for what was proposed, approved and done.
- **Works when everything else is down.** Fiach runs offline from a read-only
  USB stick on one laptop. It makes no outbound network call.
- **Trusts no tool.** Every importer treats its input as hostile. Each import
  records the SHA-256 of the collector binary and of the input.

## What it does

| Stage | Command | Result |
|---|---|---|
| Collect | Velociraptor offline collector (in the kit) | A zip of process, connection, logon, software and YARA data from one host. The collector changes nothing on the host. |
| Assess | `fiach assess` | A JSON and Markdown report of findings, each linked to its evidence hash, with a coverage statement of what was and was not checked. |
| Plan | `fiach plan` | An operator-signed plan. Each finding gets a verdict from a pure policy function: refuse, or needs approval. Every proposal goes to the action log before the plan file exists. |
| Approve | `fiach approve` | The approver sees the exact dry-run diff, then signs a short-lived token for one request. |
| Respond | `fiach respond` | Checks the plan, the token, the inventory and the log, writes an intent entry, calls the sink, and writes a result entry. A token works once. |
| Graph | `fiach graph load`, `fiach graph paths` | An encrypted per-customer graph of hosts, zones, conduits, accounts and software. Five path queries: `reach-ot`, `blast`, `credential`, `conduit` and `vuln`. |
| Vulnerabilities | `fiach cve build` | A signed, offline CVE bundle from cvelistV5. Each result cites the bundle date and suggests a patch or a compensating control. With no CVE data, Fiach says "not checked", never "not vulnerable". |

Run `fiach` with no argument for the full usage text.

## How it works

```
collector zip -> evidence store (read-only, content-addressed by SHA-256)
              -> ingest (strict parsers, size and depth limits, fuzz tested)
              -> detect -> findings -> assess report
                                    -> policy.Decide -> plan -> action log (proposal)
                                    -> approve (second person) -> token
                                    -> respond -> action log (intent, result)
              -> graph (encrypted store) -> path reports
```

The safety boundaries are part of the build, not only a convention:

- Only `internal/respond` may import a network package, and only
  `internal/graph` may import the graph database. Tests in
  `internal/boundary` fail the build when another package does.
- `internal/policy`, `internal/respond` and `internal/approval` never import the
  graph, also checked in `internal/boundary`. `policy.Decide` is pure: the
  caller passes the counts and the time.
- Automatic action exists only in a build with the `fiach_auto` tag. Without
  it, every IT action needs approval. Release builds never set the tag.

## Using the kit

The operator guide ships inside the kit: [`packaging/README.txt`](packaging/README.txt).
It covers kit verification, collection on Linux and Windows hosts, the
assess, plan, approve and respond cycle, action log custody, and the graph.

A release kit holds static binaries for Linux, Windows and macOS (arm64), the
pinned Velociraptor offline collectors, the YARA rules, a signed CVE bundle,
and a `SHA256SUMS` file signed with the release key.

## Building from source

Requirements: Go 1.27 or later, and `golangci-lint` for `make check`. The
build uses the vendored module tree and fetches nothing.

```sh
make build    # go build ./...
make check    # gofmt, build, vet, golangci-lint, tests, release-script tests
make fuzz     # every fuzz target, FUZZTIME each (default 60s)
go build -o fiach ./cmd/fiach
```

`make release` builds a signed kit. It needs a release key, a clean cvelistV5
checkout and the pinned Velociraptor binaries. See
[`docs/design/packaging.md`](docs/design/packaging.md).

## Repository layout

| Path | Contents |
|---|---|
| `cmd/fiach` | The command-line tool |
| `internal/evidence` | Read-only, content-addressed evidence store |
| `internal/ingest/velociraptor` | Collection zip reader and row parsers |
| `internal/detect` | Turns imported hits into findings |
| `internal/asset`, `internal/zone` | Inventory, IT and OT classification, zone register |
| `internal/policy` | The pure containment decision |
| `internal/plan`, `internal/approval`, `internal/respond` | Signed plans, approval tokens, the response sink |
| `internal/actionlog`, `internal/envelope`, `internal/sshsig`, `internal/trust` | Signed hash-chained log, signed envelopes, signature checks, customer trust chain |
| `internal/graph`, `internal/pathreport`, `internal/cve` | Encrypted graph store, path reports, CVE matching |
| `internal/release` | Release kit checks |
| `artifacts/` | The Velociraptor artifacts that the collectors run |
| `packaging/` | Collector templates, YARA rules, the operator guide |
| `docs/design/` | Design documents |
| `docs/spikes/` | Experiments that de-risked a design choice |

## Design documents

- [`docs/design/hunter-killer.md`](docs/design/hunter-killer.md): the overall detection and containment design
- [`docs/design/response-sink.md`](docs/design/response-sink.md): plans, approvals, the action log and the response sink
- [`docs/design/packaging.md`](docs/design/packaging.md): the kit, keys and the customer trust chain
- [`docs/design/graph.md`](docs/design/graph.md): the graph, the five path queries and vulnerability matching

## Roadmap

- A real Velociraptor response sink, behind the existing approval gate
- Network evidence importers (Zeek, Suricata), so that host and network views
  can be compared, with any disagreement reported as a finding
- Sigma rules and offline ASD/ACSC indicator feeds
- Passive reading of ICS protocols from captures
- Measured detection and false-positive rates from lab adversary emulation

## Contributing

Fiach follows a few strict rules. Please read [`CLAUDE.md`](CLAUDE.md), which
states them for both people and coding agents:

- Red-first TDD. Every change lands with a test that was seen to fail first.
- A test that proves absence needs a positive control.
- `make check` passes before every commit. `make fuzz` passes before a parser change merges.
- Keep hostile strings byte-exact, and escape them in every display and log line.
- Synthetic fixtures only. No client data in the repository, ever.
- Conventional commits, one logical change per commit.

## Security

Please report a vulnerability privately through
[GitHub security advisories](https://github.com/oit-cyber/fiach/security/advisories/new),
not in a public issue.

## Licence

Fiach is licensed under the [Apache License, Version 2.0](LICENSE).

The vendored dependencies in `vendor/` keep their own licences. The release
kit includes the Velociraptor offline collector, which is distributed under
its own licence.
