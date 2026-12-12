# Spike: graphdb embedded with a Fiach-held tenant key

Date: 2026-12-12. graphdb commit `397fbe21efba95fa7e5e313844a43f528e5c470b`
(2026-11-30), Go 1.27.5. Time spent: under one hour. Spike code was throwaway
and is deleted; this file is the record.

## Question

Can Fiach embed graphdb as a library, one `GraphStorage` per tenant, with an
encryption engine that Fiach owns (not `ENCRYPTION_MASTER_KEY`), and get:

1. no plaintext marker anywhere in the data directory (WAL, snapshot,
   `rules.json`), after a clean close and after a crash;
2. refusal when reopened with an incorrect key;
3. full recovery when reopened with the correct key;
4. no data seen across two tenant stores with different keys?

## Method

A separate Go module (`replace github.com/dd0wney/graphdb => ../graphdb`)
built a custom AES-256-GCM `EncryptDecrypter`. It did not use graphdb's
`encryption.Engine`. It passed `StorageConfig.EncryptionEngine` and left
`KeyManager` nil. Random 24-character markers went into a label, a property key,
a property value, an edge type and a uniqueness-rule name. A scan read every
regular file for each marker in raw and base64 form.

Controls, so that a clean scan means something:

- Positive control: the same writes on an unencrypted store. The scan found all
  five marker kinds (7 hits).
- Instrument check: an "engine" that returns plaintext unchanged. The scan
  reported leaks in `snapshot.json`, `wal/wal.log` and `rules.json`. So the scan
  can see a leak through the envelope format.

## Findings

| # | Hypothesis | Result | Evidence |
|---|------------|--------|----------|
| 1 | No plaintext on disk | Confirmed | 0 hits, closed and crash cases. Files: `LOCK keycheck.json rules.json snapshot.json wal/wal.log`. |
| 2 | Wrong key refused | Confirmed | `ErrEncryptionKeyMismatch` at open, from `keycheck.json`. No key: `ErrEncryptionRequired`. |
| 3 | Right key recovers | Confirmed | Marker node found by `GetNodesByLabelForTenant` after reopen. |
| 4 | Tenant stores separate | Confirmed | Neither store sees the other's label. B's key on A's directory gives `ErrEncryptionKeyMismatch`. A's files hold no B marker. |
| 5 | Fail closed if `keycheck.json` is deleted | Confirmed | Wrong key or no key: the open fails at `rules.json`, snapshot or WAL decrypt (AEAD authentication). This holds with and without a uniqueness rule. No case opened an empty store. |

### Surprises

- `KeyManager` (`encryption.KeyProvider`) is stored but never called in
  `pkg/storage`. It is assigned in `storage.go:85` and `persistence.go:578` only.
  Fiach can leave it nil. The kickoff risk "KeyProvider returns raw KEK bytes"
  does not apply to the embedded path. The key lives only where Fiach's engine
  keeps it.
- An encrypted store writes `snapshot.json`, not `snapshot.mmap`. This confirms
  the documented mmap fallback (graphdb `CLAUDE.md`). Expect a slower open for
  large tenants. This is not measured.
- The no-key error text says "set ENCRYPTION_ENABLED=true". That is server
  wording, and it leaks to a library caller. Fiach must wrap the error.
- graphdb has its own stronger test for this:
  `pkg/storage/encryption_no_plaintext_test.go`
  (`TestEncryptedStore_WritesNoPlaintext`). It also covers WAL compression,
  batching and disk-backed edges. The spike did not repeat those modes.

### Limits

- The default config only. Fiach must use the default, or run graphdb's own
  test for any other mode it turns on.
- A base64 marker inside a larger base64 blob matches only at a 3-byte
  alignment. The plaintext control and the pass-through engine both showed hits,
  so the scan was not blind. But it is not exhaustive for every marker position.
- Edge property keys and values were not marked. graphdb's own test marks them.
- The key sits in process memory inside the AEAD. Software AES needs this. An
  HSM holds the wrapping key only.

## Recommendation

**Verdict: proceed** with embedded graphdb, one store and one data directory per
tenant.

- `internal/tenant` opens a store with a Fiach `EncryptDecrypter`. The engine
  gets a data key that lugh-keychain (or an interim key file that the customer
  supplies) unwraps. `KeyManager` stays nil.
- Port the marker-scan test, with both controls, into Fiach as a contract test on
  `internal/tenant`. It must run against the pinned graphdb commit on each
  upgrade.
- Pin graphdb by commit in `go.mod`. Wrap graphdb errors at the `graph.Store`
  boundary.

Open questions:

- Where does lugh-keychain live, and what is its unwrap API? (Not found on disk.)
- Open time for an encrypted JSON snapshot at a realistic tenant size.
