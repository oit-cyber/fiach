# Packaging the Fiach triage kit

Status: design, 2026-12-13. Follows `docs/design/response-sink.md` (task 8)
and the home-lab spike `docs/spikes/2026-12-13-home-lab-dry-run.md`.

## Intent

A responder carries one USB stick to a customer site and runs the whole kit
offline: collect, assess, plan, approve and respond (dry run). Nothing is
downloaded on site and nothing on the stick is trusted on faith: every file
has a SHA-256 and a signature that a laptop can check with tools it already
has.

The customer, not the responder, decides who may approve. A person at the
customer (the custodian) signs the people list. Fiach refuses a people list
that the customer's custodian did not sign, so an operator cannot add a
person, by mistake or on purpose.

## Goals

- A release: static Fiach binaries, Velociraptor offline collectors built
  from `artifacts/Custom.Fiach.YaraHits.yaml`, one `SHA256SUMS` file, and a
  signature on it from the Fiach release key.
- The Fiach binaries rebuild byte for byte from a tagged commit.
- A trust chain from the release key to the people list (below).
- Commands that replace the manual steps of the spike: people list init,
  add and sign; action log init and verify.
- The action log can no longer start again in silence after a deletion.
- The case folder works on the laptop disk; a FAT case folder is refused
  with a clear message.

## Non-goals

- Delivery of actions to hosts. The sink stays dry-run.
- CI workflows (a peer session owns them).
- Encrypted (X509) collections.
- The content of the YARA rule set. The release takes a rule file as input
  and records its SHA-256.
- Automatic update of the kit.
- A macOS collector. Fiach itself builds for macOS; collectors are Windows
  and Linux only.

## Anti-goals

The kit fails, even if it works, if:

- it needs a network connection on site;
- the stick holds a file that `SHA256SUMS` does not list;
- an operator can vouch for a custodian, or sign a people list that Fiach
  accepts;
- the stick holds a secret key (release, custodian, operator, approver or
  log);
- a lost stick gives away the list of customers.

## Threat model

Unchanged from task 8: the operator can make mistakes and is not an
adversary. This task adds two cases:

- An operator edits the people list (adds a person, changes a role or a
  key). The custodian signature fails and Fiach refuses the list.
- A laptop or a stick is lost. The stick holds no secret key and no
  customer record (see Customer records), so it gives away nothing but the
  public kit.

Out of scope: an attacker who holds the release private key. Such a person
can sign a kit or a customer record with any key. The key stays in
1Password and signs only on the release machine.

## Decisions

Decided by the user (2026-12-13):

- The custodian is a person at the customer.
- Each customer is set up at onboarding, before an incident.
- Approach B (below): one generic build, and one signed record for each
  customer.
- The release key lives in 1Password as an SSH Ed25519 key, and signs with
  `ssh-keygen -Y sign`.
- The USB stick is read-only; the case folder lives on the laptop's disk.
- `fiach log init`, head printing and `fiach log verify -head`.
- `fiach people init`, `people add` and `people sign`.
- Static builds of Fiach for Linux, Windows and macOS; Velociraptor
  collectors for Windows and Linux; one signed `SHA256SUMS`.
- One log key for each customer (see Keys).

Builder's calls, recorded here so that the user can check them:

- The plan and token formats stay `fiach.plan.v1` and `fiach.approval.v1`
  with the new members required. Nothing is released yet, so no path for
  old files exists. Tests change to the new form.
- The hard-link probe runs on each folder that Fiach publishes into with a
  hard link: the evidence store (`assess`, `plan`) and the folder of the
  `plan -out` file. No `-case` flag.
- The release public key is `internal/release/release.pub`, read with
  `go:embed` (`go:embed` cannot read a file outside its own package).
  Tests replace it through an unexported seam with a key made in the test.
- Reproducible means: the same bytes on any machine with the pinned
  toolchain (`toolchain go1.27.5` in `go.mod`). The version comes only from
  the VCS stamp of the tag; no `-ldflags -X`. `release-check` builds two
  times in two different folders.
- `release-check` uses the synthetic marker rule from the spike. A real
  release takes `RULES=path`.
- The approvers are whoever the custodian puts on the people list. The
  design does not depend on whether they are customer staff or the
  responder's colleagues.

## Approaches

**A. One build for each customer.** The custodian public key is built into
a Fiach binary for that customer. The binary alone is the anchor, but each
customer has a different hash, a key change needs a new build, and a
responder who covers several customers carries several builds.

**B. One generic build and a signed customer record (chosen).** Every kit
holds the same binary with the release public key built in. At onboarding
the release key signs a record that binds the customer to the custodian
public key. One hash for all customers; a key change needs a new record
only. The risk is the same as A: in both, the holder of the release key can
choose any custodian.

**Rejected: the approver checks a custodian key fingerprint by eye.** It
fails when a person is tired, and it moves the trust back to the operator.

## Trust chain

1. The release key (SSH Ed25519, in 1Password) signs `SHA256SUMS` and each
   customer record. Its public key is built into Fiach.
2. The custodian key (Ed25519, a seed file that the custodian holds, made
   with `fiach keygen -custodian`) signs the people list.
3. Fiach accepts a people list only when:
   - the customer record verifies against the built-in release key;
   - the people list signature verifies against the custodian public key in
     that record;
   - the customer ID in the people list signature equals the one in the
     record;
   - the people list bytes hash to the SHA-256 in the signature.

The checks run in `plan`, `approve`, `respond` and `log verify`, before any
other work. Each failure names the rule that failed and no input bytes.

### Customer record (`fiach.customer.v1`)

A JSON object: `format`, `customer_id` (lowercase letters, digits and
hyphens, 1 to 64 bytes), `customer_name` (printable, 1 to 128 bytes),
`custodian_public_key` (64 lowercase hex), `custodian_key_id`
(`envelope.KeyID` of that key), `issued_at` (RFC 3339 UTC). Strict decode,
unknown members refused, canonical form required, as for the plan.

Its signature is a detached SSH signature (`customer.json.sig`, the armoured
`SSH SIGNATURE` format of `ssh-keygen -Y sign`) with the namespace
`fiach-customer@oit-cyber`. Fiach parses that format with the standard
library: the `SSHSIG` magic, version 1, the public key blob (must equal the
built-in release key, type `ssh-ed25519`), the namespace (exact), an empty
reserved field, the hash algorithm (`sha512` only), and the Ed25519
signature over the SSHSIG signed-data blob. The parser is hostile-input
code: size limits, strict parsing, and a fuzz target.

### People list signature (`fiach.people-sig.v1`)

The people list CSV keeps its format. Its signature sits next to it as
`people.csv.sig`: the `envelope` format with the domain `fiach/people/v1/`,
signed by the custodian key. The body holds `format`, `customer_id`,
`people_sha256` and `signed_at`.

### Where the files go on the command line

Every command that takes `-people L` also takes `-customer R`. Fiach reads
`L` and `L.sig`, and `R` and `R.sig`. A missing `.sig` file is a refusal.
The plan body and the approval token add `customer_id` and the SHA-256 of
the customer record, so an approval cannot move to another customer.

## Keys

| Key | Made by | Held by | Lifetime |
|---|---|---|---|
| Release | the release holder, in 1Password | 1Password only | until rotated with a new build |
| Custodian | the custodian, with `fiach keygen -custodian` | the custodian | until a new customer record |
| Operator | each responder, with `fiach keygen -person` | that responder | until a new people list |
| Approver | each approver, with `fiach keygen -person` | that approver | until a new people list |
| Log | the responder team at onboarding, with `fiach keygen -log` | the team's 1Password vault; copied to the laptop's encrypted disk for a case only | one key for each customer, until a new people list |

The onboarding order is: custodian key, customer record (signed by the
release key), operator, approver and log keys, then `people init`, `people
add` for each person, and `people sign` by the custodian. After that the
team runs `log init` once for the customer. Every later case appends to the
same log with the same log key.

Risk of the per-customer log key: a person who copies it from a laptop can
sign log entries for that customer until the custodian signs a new people
list with a new log key. The head that the operator copies into each change
ticket shows any entry that was cut or replaced after that point.

## Customer records

Customer records are not part of the release, so a lost stick gives away no
customer list. At onboarding the release holder makes the record, signs it,
and gives it to the customer with their onboarding pack. On the day, the
customer's custodian gives the responder the record, the signed people list
and the inventory. These three files go into the case folder.

## Commands

- `fiach keygen -custodian -out K` writes a custodian seed and
  prints the custodian public key and key ID for the record.
- `fiach customer make -id ID -name NAME -custodian-key HEX -out R` writes
  the unsigned record. The release holder signs it with
  `ssh-keygen -Y sign -n fiach-customer@oit-cyber`.
- `fiach people init -customer R -log-key HEX -out L` writes the format,
  `log_key` and header lines.
- `fiach people add -people L -key-id ID -person NAME -roles R -public-key
  HEX` appends one row, after it checks the row with `LoadPeople`.
  `fiach keygen -person` prints the values that this command needs.
- `fiach people sign -people L -customer R -key K` writes `L.sig` with the
  custodian key. It refuses if `K` is not the custodian key in the record.
- `fiach log init -actionlog G -logkey J -people L -customer R` creates the
  log with one signed `init` entry that names the customer ID. It refuses
  if `G` exists. It runs once for each customer, not for each case.
- `fiach log verify -actionlog G -people L -customer R [-head N:HASH]`
  verifies the chain with the log key from the people list, prints the
  count of each kind and the head, and with `-head` refuses a log whose
  entry `N` does not have hash `HASH` or that holds fewer than `N`
  entries.

`plan` and `respond` refuse a log that does not exist or does not start
with an `init` entry for this customer. After each write they print
`Log head: N HASH`. The runbook tells the operator to copy that line into
the change ticket.

`actionlog` gets the kind `init`. Only `log init` writes it, and only as
entry 1.

## Case folder

The case folder (evidence store, plan files, tokens, action log, reports)
lives on the laptop's encrypted disk. Before it writes, `plan` checks that
the folder supports hard links: it links a probe file and removes both. On
FAT or exFAT the probe fails, and `plan` refuses with "the case folder must
be on a disk that supports hard links (not FAT or exFAT)". The stick stays
read-only.

## Release

### Inputs

- A tagged commit with a clean tree. The build refuses a dirty tree.
- The Velociraptor release binaries for Linux and Windows (amd64), in a
  local cache folder outside the repo, each checked against a SHA-256
  pinned in `packaging/velociraptor.sha256`. The release machine downloads
  them by hand once, with the user's approval. The build itself makes no
  network call.
- The YARA rule file. Its SHA-256 goes into `SHA256SUMS`.

### Steps

1. `make release VERSION=vX.Y.Z` builds Fiach for linux/amd64,
   windows/amd64 and darwin/arm64 with `CGO_ENABLED=0`, `-trimpath`,
   `-ldflags "-s -w -buildid="` and the VCS data stamped. It builds two
   Velociraptor collectors with `velociraptor --definitions artifacts
   collector SPEC` from specs in `packaging/` (target ZIP, artifact
   `Custom.Fiach.YaraHits`, the rule file as `Rules`). It writes
   `dist/fiach-kit-vX.Y.Z/` and `SHA256SUMS`.
2. `make release-check` builds the Fiach binaries a second time in a fresh
   folder and compares the hashes. It runs the collector build inside a
   network namespace with no network (`unshare -n`) to prove that it
   downloads nothing.
3. `make sign` runs `ssh-keygen -Y sign -n fiach-release@oit-cyber` on
   `SHA256SUMS` with the release key through the 1Password agent. It is a
   separate step because it needs a person to approve the 1Password
   prompt.

The collectors are not reproducible (Velociraptor repacks a binary with an
embedded config); their SHA-256 in `SHA256SUMS` is what binds them.

### Kit layout

```
fiach-kit-vX.Y.Z/
  README.txt                 the short runbook and the verify commands
  SHA256SUMS
  SHA256SUMS.sig
  bin/fiach-linux-amd64
  bin/fiach-windows-amd64.exe
  bin/fiach-darwin-arm64
  collectors/fiach-collector-linux-amd64
  collectors/fiach-collector-windows-amd64.exe
  artifacts/Custom.Fiach.YaraHits.yaml
  rules/rules.yar
```

### Verify on site

The release public key fingerprint is published outside the kit (printed
in the onboarding pack and kept in 1Password). The responder writes an
`allowed_signers` line for it, then:

```
ssh-keygen -Y verify -f allowed_signers -I fiach-release \
  -n fiach-release@oit-cyber -s SHA256SUMS.sig < SHA256SUMS
sha256sum -c SHA256SUMS
```

Both tools ship with Linux, macOS and Windows 10 or later (OpenSSH and
`certutil` on Windows; the README gives the Windows commands).

## Constraints

- Standard library only, as now. The SSH signature parser is written here.
- Hostile input rules apply to every new format: the customer record, the
  people list signature and the SSH signature. Each parser has a fuzz
  target.
- Error values carry no input bytes.
- No network call at build or on site.
- No secret key in the repo, in `dist/` or on the stick. Tests use keys
  made in the test; the built-in release key in tests is a test key set
  through an unexported seam.
- Red-first TDD; `make check` and `make fuzz` before merge.

## Left to the builder

- Go names, file layout and the seam for the test release key.
- The exact SSH signature parse code, within the rules above.
- The Velociraptor collector spec details, and how to stop its tool
  download (if `unshare -n` shows a download attempt, find the spec or
  flag that supplies the target binary).
- The README wording.

## Open items

- The release key does not exist yet. The user makes it in 1Password; until
  then the release steps use a test key and `make sign` is not run.
- The Linux Velociraptor 0.77.4 binary is known (archive SHA-256
  `890c1b8458276909cfbbfb2edad2e0b9c31672b95532e41516c39d2537925157`).
- The Windows Velociraptor binary needs a download. Ask the user before the
  download. The Windows collector is a later, gated step.
- The Windows collector run is not verified on a Windows host. The lab run
  covers it.
- The branch: PR #1 is not merged. This work starts on a new branch from
  `feat/hunter-killer-slice-1` and rebases onto `main` after PR #1 merges.
