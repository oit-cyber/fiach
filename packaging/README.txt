FIACH TRIAGE KIT
================

This kit holds the Fiach tool and the collectors. Keep the stick read-only.
Work on an encrypted laptop disk that supports hard links (not FAT or exFAT).

Contents
--------
  SHA256SUMS, SHA256SUMS.sig   the hashes of every other file, and the signature
  bin/                         fiach for Linux, Windows and macOS (arm64)
  collectors/                  the offline collectors for Linux and Windows
  artifacts/                   the Velociraptor artifact that the collectors run
  rules/rules.yar              the YARA rules inside the collectors
  cve/                         a signed CVE bundle: every vulnerability result states the cvelistV5 commit date of that bundle

1. Verify the kit before you use it
-----------------------------------
The release key fingerprint is in your onboarding pack. Make a file named
allowed_signers with one line:

  fiach-release ssh-ed25519 <the public key from the onboarding pack>

Linux and macOS, in the kit folder:

  ssh-keygen -Y verify -f allowed_signers -I fiach-release \
    -n fiach-release@oit-cyber -s SHA256SUMS.sig < SHA256SUMS
  sha256sum -c SHA256SUMS          (macOS: shasum -a 256 -c SHA256SUMS)

Windows 10 or later. First check the signature, in a Command Prompt in the
kit folder (the "<" redirect works in Command Prompt, not in PowerShell):

  ssh-keygen -Y verify -f allowed_signers -I fiach-release -n fiach-release@oit-cyber -s SHA256SUMS.sig < SHA256SUMS

Then type "powershell" in the same folder and paste this loop. It reads
every line of SHA256SUMS, hashes the file that the line names, compares the
lowercase hash and prints each file that differs or is missing:

  $bad = 0
  foreach ($line in Get-Content SHA256SUMS) {
    $got = $null
    $hash, $file = $line -split '\s+', 2
    $file = $file.TrimStart('*')
    if (-not (Test-Path -LiteralPath $file)) { Write-Host "MISSING: $file"; $bad++; continue }
    $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash.ToLower()
    if ($got -ne $hash) { Write-Host "FAIL: $file"; $bad++ }
  }
  if ($bad -eq 0) { Write-Host "all files match" }

"all files match" is the only good result. The loop prints "MISSING: <file>"
for each listed file that is not there and counts it as a failure. Stop if
any check fails. Do not use the kit.

2. Collect (on the customer host)
---------------------------------
Run the collector for the host, as root (Linux) or Administrator (Windows).
Without it, Fiach cannot read process memory and marks the collection as
not admin. The collector reads the host and changes no file and no process.
It writes one zip and one .log file into its working folder. The kit stick is read-only, so
copy the collector to a writable folder on the host and run it from there.
Do not run it from the stick.

  Linux:
    mkdir -p /tmp/fiach-collect
    cp -p collectors/fiach-collector-linux-amd64 /tmp/fiach-collect/
    cd /tmp/fiach-collect
    sudo ./fiach-collector-linux-amd64
    ls -l *.zip

  Windows (Command Prompt as Administrator, in the kit folder):
    mkdir C:\fiach-collect
    copy collectors\fiach-collector-windows-amd64.exe C:\fiach-collect\
    cd /d C:\fiach-collect
    fiach-collector-windows-amd64.exe
    dir *.zip

Check that the zip exists. Velociraptor can exit 0 and write no zip. If
there is no zip, the collection failed: do not go on. Copy the zip to the
laptop. Record its SHA-256. Record the SHA-256 of the collector from
SHA256SUMS.

3. Assess and respond (on the laptop, offline)
----------------------------------------------
Run "fiach" with no argument for the full usage text.

  fiach assess -zip C.zip -asset-id ASSET -inventory inventory.csv \
    -evidence store -out report -collector-sha256 COLLECTOR_SHA

The report says "end row: yes" and "identity verified" when the collection
is complete. A missing end row means the collection was cut short.

The customer's custodian gives you three files: the signed customer record,
the signed people list and the signed inventory. The inventory comes with
its signature file, inventory.csv.sig. Only the custodian runs the signing
commands, with the custodian key:

  fiach inventory sign -inventory inventory.csv -customer customer.json -key custodian.key

Each inventory change needs a new signature by the custodian. plan, approve
and respond refuse an inventory with no valid signature, an inventory that
changed after signing, and an inventory signed for another customer.

The custodian does not change a signed inventory. The custodian writes the
changed inventory to a new file name (for example inventory-2026-12-15.csv),
signs that new file, and gives the new pair to the operator. Nobody deletes
or overwrites an old .sig file. fiach inventory sign refuses when the .sig
file exists. A plan made with the old inventory stays tied to the old file,
because the plan binds its SHA-256.

The inventory is an export of the customer's asset register. Its asset_id
column holds the asset ID of the customer's asset register, so the approver
can find each row in the register.

The signature stops an edited row. It does not stop an old signed pair,
because the custodian signed that pair too. The approver's asset register
check stops it (see the approver checks in the case steps below). For each
case, the custodian also writes the SHA-256 of the current inventory in the
change ticket (for example, from "sha256sum inventory.csv"), as a record.

The operator key, the approver key and the log key come from your team
vault, not from the custodian.

The action log and the signed people list live between cases in your
team's encrypted per-customer store, not on the kit stick and not on the
laptop. For each case:

  1. Copy the customer's action.log and the signed people list (people.csv
     and people.csv.sig) from the store into the case folder.
  2. Verify the log with the head from the last change ticket for this
     customer. Stop if it fails: the log was cut, changed or replaced.

       fiach log verify -actionlog action.log -people people.csv -customer customer.json -head N:HASH

  3. Run the case. plan and respond take -head N:HASH: the last head in
     the change ticket. Each refuses a log that does not hold that entry,
     so a log put back from an older copy cannot replay a used approval.

       fiach plan -evidence store -zip-sha256 ZIP_SHA -asset-id ASSET -inventory inventory.csv \
         -people people.csv -customer customer.json -key operator.key \
         -actionlog action.log -logkey log.key -head N:HASH -out plan.json
       fiach approve -show -plan plan.json -people people.csv -customer customer.json \
         -inventory inventory.csv -request REQ
       fiach approve -plan plan.json -key approver.key -people people.csv -customer customer.json \
         -inventory inventory.csv -request REQ -ticket CHG-1 -out token.json
       fiach respond -plan plan.json -approval token.json -people people.csv -customer customer.json \
         -inventory inventory.csv -actionlog action.log -logkey log.key -head N:HASH

     Before approving, the approver checks what approve -show prints:
     "Plan hash" must equal the value that fiach plan printed for the
     operator (get it by phone or another channel, not from the case
     folder), and "Evidence SHA-256" must name the finding in the report.

     Then the approver opens the customer's asset register and finds the
     asset that the "Asset register check" line names. Refuse to approve if
     the register does not hold that asset. The register must show the same
     class (IT), scope (in scope) and critical value, and the register must
     give the same host name as the fqdn on that line: an old inventory can
     give a register ID to a machine that has moved. Refuse to approve on
     any difference: the inventory may be an old signed pair, and the
     register is the copy the operator does not control.

     "Inventory SHA-256" is a record: compare it with the value in the
     change ticket, and report a difference to the custodian.

  4. After each command that writes the log, copy the line "Log head: N HASH"
     into the change ticket. Verify the log again with that head:

       fiach log verify -actionlog action.log -people people.csv -customer customer.json -head N:HASH

  5. Copy action.log back into the store. Keep the old log: never replace
     it with a new one.

Run "fiach log init" only for a new customer, because a new log starts a
new head chain and the old heads in the tickets no longer match it:

  fiach log init -actionlog action.log -logkey log.key -people people.csv -customer customer.json

A new people list that holds a new log key cannot verify the old log. Keep
the old people list and its .sig to verify the old log.

Action collectors (Linux). This kit does not carry them yet: respond is a
dry run. When it does, each approved item becomes one collector that acts on
one host only after it checks the host, the deadline and the target. Read
the result row, never the exit status: the collector exits 0 when it acts
on nothing.

  - Several items for one host: run kill, then quarantine, then isolate.
  - Quarantine moves the file to /var/lib/fiach/quarantine/<sha256>.quarantine
    (root, folder mode 0700, file mode 0600) and keeps a copy in the
    encrypted collector output.
  - Isolate blocks all traffic except loopback, with no allow list. It ends
    at a reboot, and root on the host can remove it, so also isolate the
    host at its switch port. Undo it on the host as root with:

      nft delete table inet fiach_isolate

4. Graph: attack paths into OT (on the laptop, offline)
-------------------------------------------------------
The graph joins the collections of one customer with the inventory, the
zone register and the declared conduits. It shows the paths from IT into
OT, the accounts that bridge IT and OT, the connections that no declared
conduit covers, and the known vulnerabilities on those paths. Fiach takes
no action from a graph report.

The store folder lives between cases in the same encrypted per-customer
store as the action log. The folder holds ciphertext, so the team store
may keep it. Each customer has one store folder and one store key (made
with "fiach keygen -store").

The customer's custodian holds the store key between cases, because the
store is the customer's data. This is not the rule for the log key, which
comes from your team vault. The store key is not on the kit stick and not
on the laptop between cases. Fetch it from the custodian for the case, and
delete the laptop copy at the end. Never put it in a ticket or in the
evidence store. The key file must have mode 0600. Copy the store folder
from the store at the start of a case, and copy it back at the end.

The store folder holds a tenant marker, fiach-store.v1. A wrong key and a
wrong customer give one refusal message and change nothing:

  the store folder belongs to another customer or key, or is not a Fiach
  store: use the store folder and key of this customer

Check the folder and the key before you try again. Never reuse a folder
for a second customer: make a new folder and a new key. If a crash leaves
an empty or short marker in a folder that holds no other file, delete the
marker and run again. Do not delete a marker in a folder that holds graph
files.

Run, in the case folder (fiach makes neither the keys folder nor the
report folder). KIT is the path of the kit folder: the CVE files stay in
its cve folder, not in the case folder.

  mkdir -p keys reports
  fiach keygen -store keys/store.key      (once for each customer)
  fiach graph load -people people.csv -customer customer.json \
    -storekey keys/store.key -store graph -inventory inventory.csv \
    -zones zones.csv -conduits conduits.csv -evidence store \
    -collections collections.csv \
    -cve KIT/cve/cve.jsonl.gz -cve-sig KIT/cve/cve.jsonl.gz.sig \
    -aliases KIT/cve/aliases.csv
  fiach graph paths -people people.csv -customer customer.json \
    -storekey keys/store.key -store graph -query reach-ot -out reports/reach

The queries are reach-ot, blast, credential, conduit and vuln. Each
writes FILE.json and FILE.md, and the coverage section comes first. A name
that exists is refused. If "graph paths" fails after it writes part of
FILE.md, delete FILE.md before you run it again.

"graph load" exits 3 when a collected host is not verified or has a gap:
read the "Attention:" lines. "graph paths" exits 0 on success, and a
result with paths is not an error.

Every vulnerability result cites the date of the CVE data (the cvelistV5
commit date of the signed bundle in cve/). A line that starts "CNA
solution:" or "CNA workaround:" quotes the text of the CNA. It is not a
Fiach statement. With no CVE data, the report says that the software was
not checked. It never says "not vulnerable".

Fiach never acts on an OT or unknown asset: it gives a recovery
recommendation only.
