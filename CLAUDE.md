# Fiach

Per-customer security graph for Australian critical infrastructure (IT and
OT): hunt for intrusions, find attack paths into OT, contain malware, recover
to known-good. Design: `docs/design/hunter-killer.md`. Spikes: `docs/spikes/`.

## Rules that are not negotiable

- **OT safety.** Fiach refuses every containment action on an OT or unknown
  asset and gives a recovery recommendation only. An asset with no positive IT
  tag is OT. An IT action needs a signed approval from a second person
  (`docs/design/response-sink.md`). Automatic action exists only in a build
  with the `fiach_auto` tag, which release builds never set. Dry-run is the
  default.
- **Authority.** Act only on assets inside the customer's authority scope. No
  action against any system outside it.
- **Hostile input.** Every importer treats its input as hostile: size and depth
  limits, strict parsing, reject (never repair) malformed records, no shell and
  no VQL text built from field values. Every parser has a fuzz target.
- **Hostile strings are evidence, not text.** Keep paths and names from input
  byte-exact (an attacker picks odd names, such as a right-to-left override,
  so that a filter drops them). Escape them in every display and log line
  (`%q` or JSON). Error values never carry input bytes: name the rule, the
  column and the byte offset only.
- **Trust no tool.** Record the collector binary SHA-256 and the input SHA-256
  with every import. No outbound network call except to the customer's
  Velociraptor server, and only from `internal/respond`.
- **Evidence over assertion.** Every finding and every action links to the raw
  record bytes behind it (`EvidenceRef`). Nothing acts on the graph copy of the
  action log; the signed log is the authority.
- **Sovereignty.** Each tenant's store is encrypted with a key the customer
  holds. Data stays in Australia.
- **No client data** in the repo, ever. Fixtures are synthetic and real-shaped.
- **No claim that a named vendor or product is compromised** in code, docs,
  tests or sample data.
- No em-dashes in human-facing text. Australian spelling.

## Package boundaries

- Only `internal/graph` imports graphdb (pinned commit, unstable Go API).
- Only `internal/respond` has network access.
- `internal/policy`, `internal/respond` and `internal/approval` never import
  `internal/graph`.
- `policy.Decide` stays pure: the caller passes window counts and the time.

## Workflow

- Red-first TDD: every change lands with a test that was seen to fail against
  the code before the change. Record what it printed.
- A test that proves absence (no leak, no tamper missed) needs a positive
  control that proves the check can fail.
- `make check` (gofmt, build, vet, golangci-lint, tests) must pass before a
  commit. `make fuzz` before a parser change merges.
- `make test` fails on a skipped test unless `tools/skipgate/skips.tsv` lists
  it with a reason, and on a listed skip that no longer skips. A test that
  proves a rule here goes in `tools/skipgate/required.tsv`, so a skip, a
  rename or a deletion of it fails the run.
- `VR_CACHE=~/.cache/fiach/velociraptor/v0.77.4 make actions-test` before a
  change to `actions/` merges: it runs each action artifact with the pinned
  Velociraptor binary. CI cannot run it.
- Conventional commits, one logical change per commit.
