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

1. Verify the kit before you use it
-----------------------------------
The release key fingerprint is in your onboarding pack. Make a file named
allowed_signers with one line:

  fiach-release ssh-ed25519 <the public key from the onboarding pack>

Linux and macOS, in the kit folder:

  ssh-keygen -Y verify -f allowed_signers -I fiach-release \
    -n fiach-release@oit-cyber -s SHA256SUMS.sig < SHA256SUMS
  sha256sum -c SHA256SUMS          (macOS: shasum -a 256 -c SHA256SUMS)

Windows 10 or later, in a Command Prompt in the kit folder:

  ssh-keygen -Y verify -f allowed_signers -I fiach-release -n fiach-release@oit-cyber -s SHA256SUMS.sig < SHA256SUMS
  certutil -hashfile bin\fiach-windows-amd64.exe SHA256
  certutil -hashfile collectors\fiach-collector-windows-amd64.exe SHA256

On Windows, compare each certutil hash with its line in SHA256SUMS.
Stop if any check fails. Do not use the kit.

2. Collect (on the customer host)
---------------------------------
Run the collector for the host, as root (Linux) or Administrator (Windows).
Without it, Fiach cannot read process memory and marks the collection as
not admin. The collector reads only. It changes no file and no process.

  Linux:    sudo ./collectors/fiach-collector-linux-amd64
  Windows:  collectors\fiach-collector-windows-amd64.exe

Copy the zip that it writes to the laptop. Record its SHA-256. Record the
SHA-256 of the collector from SHA256SUMS.

3. Assess and respond (on the laptop, offline)
----------------------------------------------
Run "fiach" with no argument for the full usage text.

  fiach assess -zip C.zip -asset-id ASSET -inventory inventory.csv \
    -evidence store -out report -collector-sha256 COLLECTOR_SHA

The report says "end row: yes" and "identity verified" when the collection
is complete. A missing end row means the collection was cut short.

The customer's custodian gives you three files: the signed customer record,
the signed people list and the inventory. Then:

  fiach log init -actionlog action.log -logkey log.key -people people.csv -customer customer.json
  fiach plan -evidence store -zip-sha256 ZIP_SHA -asset-id ASSET -inventory inventory.csv \
    -people people.csv -customer customer.json -key operator.key \
    -actionlog action.log -logkey log.key -out plan.json
  fiach approve -show -plan plan.json -people people.csv -customer customer.json \
    -inventory inventory.csv -request REQ
  fiach approve -plan plan.json -key approver.key -people people.csv -customer customer.json \
    -inventory inventory.csv -request REQ -ticket CHG-1 -out token.json
  fiach respond -plan plan.json -approval token.json -people people.csv -customer customer.json \
    -inventory inventory.csv -actionlog action.log -logkey log.key
  fiach log verify -actionlog action.log -people people.csv -customer customer.json

"log init" runs once for each customer, not for each case. Copy the line
"Log head: N HASH" into the change ticket after each write. Fiach never
acts on an OT or unknown asset: it gives a recovery recommendation only.
