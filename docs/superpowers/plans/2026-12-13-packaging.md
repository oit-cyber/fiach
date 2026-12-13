# Packaging Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship the triage kit as a signed, reproducible USB release, with a
trust chain from the release key through a customer record to a people list
that the customer's custodian signs.

**Architecture:** A new `internal/sshsig` verifies `ssh-keygen -Y sign`
signatures. A new `internal/trust` loads the customer record (signed by the
release key) and the people list signature (signed by the custodian) into one
`Chain`. `cmd/fiach` gains `customer`, `people` and `log` commands and a
`-customer` flag. A release script builds static binaries and Velociraptor
collectors and writes `SHA256SUMS`.

**Tech Stack:** Go 1.27.5 standard library only. Velociraptor 0.77.4.
`ssh-keygen -Y` with the 1Password SSH agent. Bash and make for the release.

**Spec:** `docs/design/packaging.md`

## Global Constraints

- Standard library only. No new module dependency.
- Every new parser (SSH signature, customer record, people signature) treats
  input as hostile: size limits, strict decode, unknown members refused,
  canonical form required, and a fuzz target.
- Error values carry no input bytes: name the rule, the field or the offset.
- No network call at build time or on site.
- No secret key in the repo, in `dist/` or on the stick. Tests make their
  keys in the test.
- Formats stay `fiach.plan.v1` and `fiach.approval.v1`, with the new members
  required. No path for old files.
- Namespaces: `fiach-customer@oit-cyber` (customer record),
  `fiach-release@oit-cyber` (`SHA256SUMS`). Domain `fiach/people/v1/`
  (people signature).
- Formats: `fiach.customer.v1`, `fiach.people-sig.v1`.
- `customer_id`: lowercase letters, digits and hyphens, 1 to 64 bytes.
  `customer_name`: printable ASCII, 1 to 128 bytes.
- Log head line, exact: `Log head: <seq> <hash>`.
- Hard-link refusal, exact: `the case folder must be on a disk that supports
  hard links (not FAT or exFAT)`.
- Toolchain pinned: `toolchain go1.27.5` in `go.mod`. Release flags:
  `CGO_ENABLED=0`, `-trimpath`, `-ldflags "-s -w -buildid="`, VCS stamp on,
  no `-X`.
- Red-first TDD. Record the red output in the commit body. `make check` before
  each commit. `make fuzz` before merge.
- Deviation from the spec, by necessity: the release key file is
  `internal/release/release.pub`, because `go:embed` cannot read outside its
  package folder.

## Review Focus

1. A people list that a Windows editor saved with CRLF after the custodian
   signed it: Fiach refuses it and says that the list does not match its
   signature (Task 4, `TestLoad_RefusesChangedPeopleBytes`).
2. A customer record signed with the release namespace instead of the
   customer namespace: refused, so a kit signature cannot pass as a record
   (Task 4, `TestLoadRecord_RefusesReleaseNamespace`).
3. A build whose `release.pub` holds no key: every command that needs the
   chain refuses with "this build has no release key" and never accepts
   (Task 6 and Task 7, `TestPlan_RefusesWithoutReleaseKey`).
4. An action log copied from another customer: `plan` and `respond` refuse it
   (Task 8, `TestPlan_RefusesForeignLog`).
5. The hard-link probe leaves no file behind, on success and on failure
   (Task 9, `TestRequireHardLinks_LeavesNoFile`).

---

### Task 1: SSH signature verification (`internal/sshsig`)

**Files:**
- Create: `internal/sshsig/sshsig.go`, `internal/sshsig/sshsig_test.go`,
  `internal/sshsig/sshsigtest/sign.go`,
  `internal/sshsig/testdata/golden.{msg,sig,pub}`

**Interfaces:**
- Produces:
  - `const MaxSignatureBytes = 4 << 10`
  - `var ErrMalformed, ErrWrongKey, ErrNamespace, ErrBadSignature error`
  - `func ParsePublicKey(line []byte) (ed25519.PublicKey, error)`: one
    `ssh-ed25519 <base64> [comment]` line. Any other type is `ErrMalformed`.
  - `func Verify(armoured []byte, pub ed25519.PublicKey, namespace string, msg []byte) error`
  - `sshsigtest.Sign(t testing.TB, priv ed25519.PrivateKey, namespace string, msg []byte) []byte`
    and `sshsigtest.PublicKeyLine(pub ed25519.PublicKey) []byte`, for tests
    in other packages.

Format facts (from OpenSSH `PROTOCOL.sshsig`): the armour is
`-----BEGIN SSH SIGNATURE-----`, base64 lines, `-----END SSH SIGNATURE-----`.
The blob is the 6 bytes `SSHSIG`, `uint32` version 1, then SSH strings
(`uint32` length + bytes): public key blob, namespace, reserved (must be
empty), hash algorithm (`sha512` only. Refuse `sha256` and others), signature
blob. The public key blob is string `ssh-ed25519` + string(32 bytes). The
signature blob is string `ssh-ed25519` + string(64 bytes). The signed data is
`SSHSIG` + string(namespace) + string(reserved) + string(hash algorithm) +
string(SHA-512 of the message). Refuse trailing bytes in every blob.

- [ ] **Step 1: Make the golden vector.** In a scratch folder, run
  `ssh-keygen -t ed25519 -N '' -f k`, write `golden.msg`, then
  `ssh-keygen -Y sign -f k -n fiach-customer@oit-cyber golden.msg`. Copy
  `golden.msg`, `golden.msg.sig` (as `golden.sig`) and `k.pub` (as
  `golden.pub`) to `testdata/`. Delete `k`. Never commit a private key.
- [ ] **Step 2: Write the failing tests.**
  - `TestVerify_Golden`: `Verify(golden.sig, ParsePublicKey(golden.pub), "fiach-customer@oit-cyber", golden.msg)` is nil.
  - `TestVerify_Refuses`: table, each with its error: other key
    (`ErrWrongKey`). Namespace `fiach-release@oit-cyber` (`ErrNamespace`).
    Message with one byte changed (`ErrBadSignature`). Hash `sha256` and a
    reserved field that is not empty, made with an in-test blob builder
    (`ErrMalformed`). Armour lines missing, extra bytes after the blob,
    input over `MaxSignatureBytes` (`ErrMalformed`). The golden case is the
    positive control in the same table.
  - `TestSign_RoundTrip`: `sshsigtest.Sign` output verifies, and
    `ssh-keygen -Y check-novalidate` accepts it when `ssh-keygen` is on the
    path (skip with a message when it is not).
  - `TestParsePublicKey`: golden line ok. `ssh-rsa` line, bad base64, key of
    31 bytes refused.
  - `FuzzVerify`: seeds golden and three refusal cases. Property: no panic,
    and an accepted input decodes (armour removed) to the same blob as the
    golden signature. Ed25519 in Go refuses a non-canonical signature, and
    the parser refuses trailing bytes, so no other blob can pass.
- [ ] **Step 3: Run** `go test ./internal/sshsig/ -count=1`. Expected: FAIL
  (undefined: Verify).
- [ ] **Step 4: Implement** `sshsig.go` and `sshsigtest/sign.go`. Errors name
  the rule only.
- [ ] **Step 5: Run** `go test ./internal/sshsig/ -count=1` and
  `go test -run '^$' -fuzz FuzzVerify -fuzztime 60s ./internal/sshsig/`.
  Expected: PASS.
- [ ] **Step 6: Commit** `feat(sshsig): verify ssh-keygen -Y signatures with the standard library`.

### Task 2: Built-in release key (`internal/release`)

**Files:**
- Create: `internal/release/release.go`, `internal/release/release.pub`,
  `internal/release/release_test.go`

**Interfaces:**
- Consumes: `sshsig.ParsePublicKey`.
- Produces: `var ErrNoKey error`. `func PublicKey() (ed25519.PublicKey, error)`.
  `release.pub` is embedded with `//go:embed`. Lines that start with `#` and
  blank lines are skipped. No key line gives `ErrNoKey`. Two key lines give
  an error.

- [ ] **Step 1: Write the failing tests** on an unexported
  `parseKeyFile(b []byte)`: comment only gives `ErrNoKey`. One key line
  gives that key. Two key lines and an `ssh-rsa` line give errors.
  `TestPublicKey_ShippedFile`: the shipped file gives either a key or
  `ErrNoKey`, never another error.
- [ ] **Step 2: Run** `go test ./internal/release/ -count=1`. Expected: FAIL.
- [ ] **Step 3: Implement.** `release.pub` holds only the comment
  `# The Fiach release public key: one ssh-ed25519 line. Empty until the release key exists.`
- [ ] **Step 4: Run** the tests. Expected: PASS.
- [ ] **Step 5: Commit** `feat(release): embed the release public key`.

### Task 3: The `init` log entry (`internal/actionlog`)

**Files:**
- Modify: `internal/actionlog/actionlog.go`
- Test: `internal/actionlog/actionlog_test.go`

**Interfaces:**
- Produces: `KindInit Kind = "init"`. `var ErrInitNotFirst error`.
  `Append(KindInit, ...)` refuses unless the log is empty. `Verify` refuses
  an `init` entry at any seq other than 1.

- [ ] **Step 1: Write the failing tests**: `TestAppend_InitOnlyFirst`
  (init on an empty log ok. Init after one entry: `ErrInitNotFirst`, log
  bytes unchanged). `TestVerify_RefusesLateInit` (a hand-signed log with
  init at seq 2 fails. The same log with init at seq 1 is the control).
- [ ] **Step 2: Run** `go test ./internal/actionlog/ -count=1`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the tests. Expected: PASS.
- [ ] **Step 5: Commit** `feat(actionlog): add the init entry`.

### Task 4: Customer record, people signature and chain (`internal/trust`)

**Files:**
- Create: `internal/trust/record.go`, `internal/trust/peoplesig.go`,
  `internal/trust/chain.go`, `internal/trust/loginit.go`, and a test file for
  each.

**Interfaces:**
- Consumes: `sshsig.Verify`, `envelope.Seal/Open/Hash/KeyID`,
  `approval.LoadPeople`, `(*approval.People).SHA256`, `actionlog.Entry`,
  `actionlog.KindInit` (Task 3).
- Produces:
  - `const RecordFormat = "fiach.customer.v1"`, `RecordNamespace = "fiach-customer@oit-cyber"`,
    `PeopleSigFormat = "fiach.people-sig.v1"`, `PeopleDomain = "fiach/people/v1/"`,
    `MaxRecordBytes = 4 << 10`.
  - `type Record struct { Format string \`json:"format"\`; CustomerID string \`json:"customer_id"\`; CustomerName string \`json:"customer_name"\`; CustodianPublicKey string \`json:"custodian_public_key"\`; CustodianKeyID string \`json:"custodian_key_id"\`; IssuedAt time.Time \`json:"issued_at"\` }`
  - `func MakeRecord(id, name string, custodian ed25519.PublicKey, at time.Time) ([]byte, error)`:
    canonical bytes (deterministic encode), refuses a bad ID or name.
  - `func LoadRecord(raw, sig []byte, release ed25519.PublicKey) (Record, string, error)`:
    the record and the SHA-256 of `raw`.
  - `func SignPeople(people []byte, rec Record, custodian ed25519.PrivateKey, at time.Time) ([]byte, error)`:
    refuses a key that is not the record's custodian key.
  - `type Chain struct { People *approval.People; Customer Record; RecordSHA256 string }`
  - `func Load(people, peopleSig, record, recordSig []byte, release ed25519.PublicKey) (Chain, error)`
  - `type LogInit struct { CustomerID string \`json:"customer_id"\`; PeopleSHA256 string \`json:"people_sha256"\` }`
  - `func CheckInit(e actionlog.Entry, customerID string) error`: entry is
    seq 1, kind `init`, payload decodes strictly to `LogInit`, and the
    customer ID matches.
  - Errors: `ErrNoReleaseKey`, `ErrRecord`, `ErrPeopleSig`,
    `ErrPeopleChanged`, `ErrCustomerMismatch`, `ErrLogInit`.

- [ ] **Step 1: Write the failing tests.** Keys come from
  `ed25519.NewKeyFromSeed` with fixed seeds. Record signatures from
  `sshsigtest.Sign`.
  - `TestMakeRecord`: canonical bytes are stable. Bad ID (`Acme`, `a_b`,
    65 bytes, empty) and bad name (control byte, 129 bytes) refused.
  - `TestLoadRecord_Refuses`: unknown member, non-canonical spacing, wrong
    format, a `custodian_key_id` that does not match the key, a record over
    `MaxRecordBytes`, signature by another key, nil release key
    (`ErrNoReleaseKey`). A valid record is the positive control.
  - `TestLoadRecord_RefusesReleaseNamespace` (Review Focus 2): signed with
    `fiach-release@oit-cyber`: refused.
  - `TestSignPeople_RefusesOtherKey`: an operator key cannot sign.
  - `TestLoad_Chain`: valid chain loads. `Chain.Customer.CustomerID` and
    `Chain.People.SHA256()` are right.
  - `TestLoad_RefusesChangedPeopleBytes` (Review Focus 1): the signed list
    with `\n` changed to `\r\n`, and with one row added: `ErrPeopleChanged`.
  - `TestLoad_RefusesOtherCustomer`: a people signature for customer `b`
    with the record for `a`: `ErrCustomerMismatch`.
  - `TestLoad_RefusesOperatorSignedList`: a list signed by a key that is not
    the custodian: `ErrPeopleSig`.
  - `TestCheckInit`: seq 1 init for `a` passes. Another customer, seq 2,
    kind `proposal`, unknown payload member: `ErrLogInit`.
  - `FuzzLoadRecord` and `FuzzLoadPeopleSig`: no panic. An accepted input
    has record (or people) bytes equal to the valid seed's bytes.
- [ ] **Step 2: Run** `go test ./internal/trust/ -count=1`. Expected: FAIL.
- [ ] **Step 3: Implement** the four files.
- [ ] **Step 4: Run** the tests and both fuzz targets for 60 s. Expected: PASS.
- [ ] **Step 5: Commit** `feat(trust): verify the customer record and the custodian-signed people list`.

### Task 5: Bind the customer into plan, token and respond

**Files:**
- Modify: `internal/plan/plan.go`, `internal/approval/token.go`,
  `internal/respond/respond.go` and their tests.

**Interfaces:**
- Consumes: `trust.CheckInit`, `trust.LogInit`.
- Produces:
  - `plan.Body` and `plan.Input` gain `CustomerID string \`json:"customer_id"\``
    and `CustomerSHA256 string \`json:"customer_sha256"\``. `Read` checks
    the ID rule and 64 lowercase hex.
  - `approval.Request` and the token body gain the same two members.
    `(plan.Signed).Request` fills them.
  - `respond.Config` gains `CustomerID, CustomerSHA256 string`. `Execute`
    compares both with the plan body after the people and inventory hashes
    (`ErrHashMismatch`, naming `customer_id` or `customer_sha256`).
    `scanLog` calls `trust.CheckInit` on entry 1 and refuses a log without it
    (`ErrNoLogInit`).

- [ ] **Step 1: Write the failing tests**: `TestRead_RefusesBadCustomerFields`.
  `TestVerify_RefusesOtherCustomer` (token for customer `b` against a plan
  for `a`). `TestExecute_CustomerMismatch` (two cases, log bytes unchanged).
  `TestExecute_RefusesLogWithoutInit` and `TestExecute_RefusesForeignInit`.
  Update the existing test helpers to write an init entry first.
- [ ] **Step 2: Run** `go test ./internal/... -count=1`. Expected: FAIL on the
  new tests.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `make check`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(plan): bind the customer record into the plan, the token and respond`.

### Task 6: Custodian, customer and people commands (`cmd/fiach`)

**Files:**
- Create: `cmd/fiach/customer.go`, `cmd/fiach/people.go`,
  `cmd/fiach/chain.go`, tests for each.
- Modify: `cmd/fiach/keygen.go`, `cmd/fiach/main.go` (dispatch, usage, doc).

**Interfaces:**
- Consumes: `trust.MakeRecord`, `trust.SignPeople`, `trust.LoadRecord`,
  `trust.Load`, `release.PublicKey`, `approval.LoadPeople`.
- Produces, in `chain.go`:
  - `var releaseKey = release.PublicKey` (tests replace it).
  - `func loadRecord(customerPath string) (trust.Record, string, error)`
    and `func loadChain(peoplePath, customerPath string) (trust.Chain, error)`:
    each reads a file and its `.sig` once, with the size limits. A missing
    `.sig` is a refusal. `release.ErrNoKey` becomes the message
    `this build has no release key`.
- Produces (exact usage lines):
  - `fiach keygen -out K -custodian` prints `custodian_key,<64 hex>,<key id>`.
    It has no `-customer` flag (a change from the spec): the key binds to a
    customer only in the record, so the flag would do nothing.
  - `fiach customer make -id ID -name NAME -custodian-key HEX -out R`
  - `fiach people init -customer R -log-key HEX -out L`
  - `fiach people add -people L -key-id ID -person NAME -roles R -public-key HEX`
  - `fiach people sign -people L -customer R -key K`
  - `customer make` and `people init` write with `O_EXCL`. `people add`
    rewrites the list only after the new list passes `LoadPeople`, and
    refuses if `L.sig` exists (a signed list must not change). `people sign`
    writes `L.sig` with `O_EXCL`. `people init` and `people sign` need the
    record signature `R.sig` and verify it with the release key.

- [ ] **Step 1: Write the failing tests**: one test per command for success
  and its refusals: `customer make` with a bad ID. `people add` on a signed
  list. `people add` with a name that has two spaces (no change to `L`).
  `people sign` with an operator key. `keygen -custodian` with `-person`
  (usage error). `TestOnboarding_EndToEnd` runs the whole onboarding order
  from the spec's Keys section with the release seam (Task 7) and loads the
  result with `trust.Load`.
- [ ] **Step 2: Run** `go test ./cmd/fiach/ -count=1`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `make check`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(cmd/fiach): add the custodian, customer and people commands`.

### Task 7: Load the chain in plan, approve and respond

**Files:**
- Modify: `cmd/fiach/plan.go`, `cmd/fiach/approve.go`, `cmd/fiach/respond.go`,
  `cmd/fiach/main.go`, their tests, `cmd/fiach/respond_test.go` (lab test).

**Interfaces:**
- Consumes: `loadChain` and `releaseKey` (Task 6).
- Produces:
  - `plan`, `approve` (both forms) and `respond` require `-customer R`, load
    the chain before any other work, and pass the customer ID and record
    SHA-256 into `plan.Input`, the approval check and `respond.Config`.
    `approve -show` prints `Customer: <name> (<id>)` after the hashes.

- [ ] **Step 1: Write the failing tests**: `TestPlan_RefusesWithoutReleaseKey`
  (Review Focus 3: seam returns `ErrNoKey`. Exit 1, the exact message, no
  plan file, log bytes unchanged), `TestPlan_RefusesMissingPeopleSig`,
  `TestApprove_RefusesUnsignedPeople`, `TestRespond_RefusesOtherCustomer`.
  Rewrite `TestLab_ApprovedITAndRefusedOT` to onboard through the Task 6
  commands.
- [ ] **Step 2: Run** `go test ./cmd/fiach/ -count=1`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `make check`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(cmd/fiach): require the signed customer chain`.

### Task 8: Log init, log verify and the head line

**Files:**
- Create: `cmd/fiach/logcmd.go`, `cmd/fiach/logcmd_test.go`
- Modify: `cmd/fiach/plan.go`, `cmd/fiach/respond.go`, `cmd/fiach/main.go`, tests.

**Interfaces:**
- Consumes: `loadChain`, `actionlog.Lock/Open/Append/Verify`, `trust.LogInit`,
  `trust.CheckInit`.
- Produces:
  - `fiach log init -actionlog G -logkey J -people L -customer R`: refuses
    if `G` exists. Refuses a log key whose public half is not
    `People.LogKey()`. Appends `init` with `LogInit{CustomerID, PeopleSHA256}`.
    prints the head line.
  - `fiach log verify -actionlog G -people L -customer R [-head N:HASH]`:
    verifies with `People.LogKey()`, checks entry 1 with `trust.CheckInit`,
    prints `<kind> <count>` for each kind in a fixed order (init, proposal,
    intent, result) and the head line. With `-head`, uses
    `VerifyOptions.Checkpoint`. Exit 0 when it verifies, 1 otherwise.
  - `plan` refuses a log that does not exist (no more "missing means
    empty"), and checks entry 1 with `trust.CheckInit` under the log lock.
    `plan` and `respond` print the head line after their last append.

- [ ] **Step 1: Write the failing tests**: `TestLogInit_RefusesExisting`.
  `TestLogVerify_Counts`. `TestLogVerify_HeadMismatch` (a log cut by one
  entry, and a head hash with one byte changed: exit 1. The right head is
  the control). `TestPlan_RefusesMissingLog`. `TestPlan_RefusesForeignLog`
  (Review Focus 4: a log initialised for customer `b`). `TestPlan_PrintsHead`
  (the printed head equals `log verify`'s head).
- [ ] **Step 2: Run** `go test ./cmd/fiach/ -count=1`. Expected: FAIL.
- [ ] **Step 3: Implement.** Update the lab test to run `log init` once and
  `log verify` at the end.
- [ ] **Step 4: Run** `make check`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(cmd/fiach): add log init and log verify, and print the log head`.

### Task 9: Hard-link probe

**Files:**
- Create: `cmd/fiach/fsprobe.go`, `cmd/fiach/fsprobe_test.go`
- Modify: `cmd/fiach/main.go` (`assess`), `cmd/fiach/plan.go`

**Interfaces:**
- Produces: `func requireHardLinks(dir string) error`: creates a probe file
  with `O_EXCL` in `dir`, links it, removes both, and returns an error with
  the exact refusal text from Global Constraints when the link fails.
  `assess` and `plan` call it on the evidence store. `plan` also calls it on
  the folder of `-out`. Both run it before any write.

- [ ] **Step 1: Write the failing tests**: `TestRequireHardLinks_OK` (temp
  dir). `TestRequireHardLinks_LeavesNoFile` (Review Focus 5: the directory
  listing is equal before and after, on success and when the link fails).
  the link failure comes from an unexported seam
  `var linkFile = os.Link` that the test replaces. `TestPlan_RefusesNoHardLinks`
  (exit 1, the exact text, no plan file, log bytes unchanged).
- [ ] **Step 2: Run** `go test ./cmd/fiach/ -count=1`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `make check`. Expected: PASS. Then, if `mkfs.vfat` and
  a loop mount are not available, skip the manual FAT check and say so in the
  commit body.
- [ ] **Step 5: Commit** `feat(cmd/fiach): refuse a case folder without hard links`.

### Task 10: The release build (Linux collector)

**Files:**
- Modify: `go.mod` (add `toolchain go1.27.5`), `Makefile` (targets `release`,
  `release-check`, `sign`), `.gitignore` (`/dist/`)
- Create: `scripts/release.sh`, `scripts/release-check.sh`,
  `packaging/velociraptor.sha256`, `packaging/collector-linux.yaml.tmpl`,
  `packaging/README.txt`, `packaging/rules/lab-marker.yar`
- Modify: `docs/spikes/2026-12-13-home-lab-dry-run.md` (runbook: onboarding,
  `-customer`, `log init`, `log verify`, kit verify)

**Interfaces:**
- Consumes: the Velociraptor 0.77.4 Linux binary from `VR_CACHE`
  (environment variable, a folder outside the repo).
- Produces:
  - `make release VERSION=vX.Y.Z RULES=path VR_CACHE=dir` writes
    `dist/fiach-kit-vX.Y.Z/` with the layout of the spec (Windows collector
    absent until Task 11) and `SHA256SUMS` (relative paths, sorted, the
    `sha256sum` format).
  - `scripts/release.sh` refuses: a dirty tree. `VERSION` that is not the tag
    at `HEAD`. A Velociraptor binary whose SHA-256 differs from
    `packaging/velociraptor.sha256`.
  - `make release-check` makes two `git worktree add --detach` copies of
    the tag in two different temp folders, builds the three Fiach binaries
    in each, compares the bytes, and removes both worktrees. It then runs
    the collector build under `unshare -rn` and fails if it fails there. If
    `unshare -rn` cannot start (no user namespaces), the check fails with
    that reason. It never skips in silence.
  - `make sign` runs
    `ssh-keygen -Y sign -f "$RELEASE_KEY" -n fiach-release@oit-cyber dist/fiach-kit-$VERSION/SHA256SUMS`.
    `RELEASE_KEY` names the public key file, and the 1Password agent signs.
  - `packaging/velociraptor.sha256` lines:
    `890c1b8458276909cfbbfb2edad2e0b9c31672b95532e41516c39d2537925157  velociraptor-v0.77.4-linux-amd64.gz`
    and the SHA-256 of the unpacked binary
    `38adab21db7cd5850770ad9123061bd94375e1af85fbe826837ceb831e2ce01a  velociraptor-v0.77.4-linux-amd64`.
  - `packaging/README.txt`: the verify commands from the spec (Linux and
    macOS, and Windows with `ssh-keygen` and `certutil -hashfile`), and the
    short runbook.

- [ ] **Step 1: Verification first.** Run `make release-check` on the tree
  before the scripts exist. Expected: FAIL (no target).
- [ ] **Step 2: Implement** the files above. The collector spec template gets
  the rules file text indented under `Rules:`.
- [ ] **Step 3: Run** on a test tag in a scratch clone:
  `git tag v0.0.0-test && make release VERSION=v0.0.0-test RULES=packaging/rules/lab-marker.yar VR_CACHE=...`
  then `make release-check`. Expected: both pass. `sha256sum -c SHA256SUMS`
  in the kit folder passes. The second Fiach build has equal bytes.
- [ ] **Step 4: Run** the Linux collector from the kit on a marker folder (the
  spike's steps) and `fiach assess` on its zip. Expected: end row yes,
  identity verified.
- [ ] **Step 5: Run** `make check`. Expected: PASS. Delete the test tag.
- [ ] **Step 6: Commit** `feat(release): build a signed, reproducible kit`.

### Task 11: Windows collector (gated)

**Stop before this task.** It needs the Windows Velociraptor 0.77.4 binary.
Ask the user to approve the download. Do not download it without that
approval.

**Files:**
- Create: `packaging/collector-windows.yaml.tmpl`
- Modify: `packaging/velociraptor.sha256`, `scripts/release.sh`,
  `scripts/release-check.sh`

- [ ] **Step 1: After approval**, download
  `velociraptor-v0.77.4-windows-amd64.exe` with `gh release download` into
  `VR_CACHE`, compare it with the release digest, and add its SHA-256 to
  `packaging/velociraptor.sha256`.
- [ ] **Step 2: Add** the Windows collector to `release.sh` and to the
  `unshare -rn` check.
- [ ] **Step 3: Run** `make release` and `make release-check`. Expected:
  PASS, and the kit lists `collectors/fiach-collector-windows-amd64.exe`.
- [ ] **Step 4: Record** in the spike doc that the Windows collector run on a
  Windows host is still not verified (the lab run covers it).
- [ ] **Step 5: Commit** `feat(release): add the Windows collector`.
