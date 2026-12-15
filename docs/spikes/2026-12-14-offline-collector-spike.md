# Spike: one-action offline collector (Linux)

Date: 2026-12-14. Throwaway. Answers the spike questions in
`docs/superpowers/specs/2026-12-14-offline-sink-design.md` for Linux.

Binary: `velociraptor-v0.77.4-linux-amd64` from the v0.77.4 GitHub release,
checked against both pinned SHA-256 values in `packaging/velociraptor.sha256`
(the `.gz` and the unpacked binary). Host: the Fedora lab machine, as an
ordinary user, not root. Targets: a `sleep` process and a test file that the
spike made itself. No isolation test: it cuts the host's network.

## Answers

| # | Question | Linux answer |
|---|---|---|
| 1 | Parameters baked into a collector for a custom artifact | Yes. A JSON spec works (the YAML parser reads it and checks a schema). |
| 1 | HostID and hostname on the host | Yes. `info()` gives `Hostname`, `HostID`, `OS`. `HostID` equals `client_info.json` of a collection from the same host. |
| 2 | Start time check, then `pskill` | Yes. A start time one second off killed nothing; the exact one killed the process. |
| 3 | Upload, hash, copy, verify, remove, no shell | Yes. `upload()`, `hash()`, `copy(permissions="0600")`, `rm()`. |
| 4 | X.509 output, decrypted offline | Yes, through VQL only (see below). |
| 5 | Isolation | Not tested. Lab VM only. |

Windows: nothing tested. The Windows binary is not downloaded yet.

## Rules the spike found

These go into the artifacts and the sink. Each one cost a failed run.

1. **Evaluate every check once, before any action.** A plain `LET x = expr`
   is lazy: it runs at each reference. In the first quarantine run the final
   row's `Acted` re-ran the target hash after the file was removed, so a
   check gave a different answer after the action than before it. Use
   `LET x <= expr` (eager) for every check and every action step.
2. **An action runs only if the result row references it.** A lazy `LET`
   that nothing references never runs: the copy step silently did nothing.
   With rule 1 this cannot happen, but each step still belongs in the row.
3. **`pslist()` gives `CreateTime` as text.** `CreateTime.Unix` is null.
   Compare `timestamp(epoch=CreateTime).Unix` with
   `timestamp(epoch=ProcessStart).Unix`.
4. **`upload()` returns `sha256` in lower case.** `up.Sha256` is null, so the
   check failed and the action did not run (it failed safe).
5. **Decrypt with the `collector` accessor, not `unzip`.** `velociraptor -c
   CFG unzip` fails with "zip: invalid password". A `query` with the same
   config reads every member through
   `pathspec(DelegatePath=ZIP)` and `accessor='collector'`.
6. **The case key pair is a Velociraptor config.** `EncryptionScheme: X509`
   with an empty `public_key` encrypts to the frontend certificate of the
   config that builds the collector; decryption needs that config's private
   key. So `fiach case keygen` runs `velociraptor config generate` and keeps
   the config (mode 0600) as the case key.
7. **Spec booleans are JSON booleans.** `"N"` fails the schema; the repo's
   YAML templates work only because YAML 1.1 reads `N` as false.
8. **Keep action artifacts in their own definitions folder.** `--definitions`
   loads every artifact in the folder, and the triage collector must never
   hold an action artifact.

## Results of the last quarantine collector

Three collectors, each with its parameters baked in:

| Case | Source file | Quarantine folder | Row |
|---|---|---|---|
| Wrong `HostID` | kept | empty | `host_ok` false, `Acted` false |
| `NotAfter` one minute past | kept | empty | `time_ok` false, `Acted` false |
| Correct | removed | one file, mode 0600, same SHA-256 | every check true, `Acted` true |

The upload of the file was in the encrypted output in each case where the
checks passed.

## Not answered

- Windows: all five questions.
- Isolation on either OS.
- Creating the quarantine folder and setting its owner and mode as root
  (the spike's folder existed and the run was not root).
- Whether `pskill` on Windows needs the start time check in the same query
  (Linux had no gap that the spike could observe).

The lab run covers these, with the user's approval for the Windows download.

## The spike artifact

```yaml
name: Custom.Spike.Quarantine
type: CLIENT
parameters:
  - name: Path
  - name: Want
  - name: DstDir
  - name: HostID
  - name: NotAfter
sources:
  - query: |
      LET me <= SELECT Hostname, HostID FROM info()
      LET host_ok <= me[0].HostID = HostID
      LET time_ok <= now() < timestamp(epoch=NotAfter).Unix
      LET h <= hash(path=Path).SHA256
      LET target_ok <= h = Want
      LET go <= host_ok AND time_ok AND target_ok
      LET up <= if(condition=go, then=upload(file=Path))
      LET up_ok <= go AND up.sha256 = Want
      LET dst <= DstDir + "/" + Want + ".quarantine"
      LET c <= if(condition=up_ok, then=copy(filename=Path, dest=dst, permissions="0600"))
      LET d_ok <= up_ok AND c = dst AND hash(path=dst).SHA256 = Want
      LET r <= if(condition=d_ok, then=rm(filename=Path))
      SELECT me[0].Hostname AS Hostname, me[0].HostID AS SeenHostID, host_ok, time_ok, target_ok, up.sha256 AS UploadSha256, d_ok AS DestOK, r AS Removed, go AND d_ok AND r AS Acted FROM scope()
```

The kill check (correction 2026-12-15: this form is unsafe; see the note
below it):

```sql
LET p <= SELECT Pid, CreateTime FROM pslist(pid=int(int=PID))
  WHERE timestamp(epoch=CreateTime).Unix = timestamp(epoch=START).Unix
SELECT Pid, CreateTime, pskill(pid=Pid) AS Killed FROM p
```

Correction 2026-12-15 (final review of the Linux action artifacts):
`pslist(pid=N)` lists every process when no process has PID N, or when N is
not a number. If the target exited before the run, the check above kills
every process that started in the same second. A `WHERE Pid = int(int=PID)`
does not help: VQL looks up names without regard to case, so inside the
pslist rows `PID` is the row's own `Pid`. `actions/Custom.Fiach.Kill.yaml`
checks that PID is a positive decimal number, binds it to `target_pid`
outside the subquery, and filters on `WHERE Pid = target_pid`.
