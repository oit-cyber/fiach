# Fiach assessment

**Result:** 2 findings. Fiach took no action.

**Actions taken:** None. fiach assess is read-only.

Report format fiach.assess.v1, generated 2026-12-12T12:00:00Z by Fiach `"test"`.

## Host

- Host key: `"collection:da5d5336d7d4714561730a13e3e77b279eca33c3edd079b451545fd2c81af862"`
- Identity: verified as asset `"WS-OFF-17"`. Hostname, FQDN and HostID match the inventory.
- Class: IT. Critical: no. In scope: yes.
- Observed by the collector (written by the host itself):
  - Hostname: `"ws-off-17"`
  - FQDN: `"ws-off-17.corp.example"`
  - HostID: `"9e8d7c6b-5a49-4382-8170-6f5e4d3c2b1a"`
  - OS: `"windows"`
  - Administrator rights: yes

## Collection

- Zip SHA-256: da5d5336d7d4714561730a13e3e77b279eca33c3edd079b451545fd2c81af862 (1298 bytes)
- Collector SHA-256: c0ffee0000000000000000000000000000000000000000000000000000000000
- Session ID: `"F.FIXTURE01"`
- YARA rule set SHA-256: fcefd753a566908e582742b66bb28905469f8e7db9220d6d20df8a424ebfb54d
- Complete: yes
- Results files:
  - `"Custom.Fiach.YaraHits"`: SHA-256 9b7431c1521a34cb63cae2b929f55ce4bb5ce90c01e06322c42627bb253deb60, bytes: 375, rows: 2, end row: yes

## Findings

### Finding 1

- ID: 71edac197c084656c879e54bfe333f7846b079350b632441f2473c5ca26cb998
- Target: process 4242, started 2026-12-12T09:00:00Z
- Rule: `"Fiach_Benign_Test"`
- Confidence: 0
- Evidence SHA-256: 9a29910e7433cf7f62a625d546c626629ae8f969e6bc5bfdc9146ed208fe35c9
- Rule set SHA-256: fcefd753a566908e582742b66bb28905469f8e7db9220d6d20df8a424ebfb54d
- Observed at: 2026-12-12T11:17:34Z
- Record: line 2, offset 210, length 136 in results file 9b7431c1521a34cb63cae2b929f55ce4bb5ce90c01e06322c42627bb253deb60, record SHA-256 2766ad505182826f77fa7ebf1153678a63054ff9ac7aa02d00fe8ccf84d96a0c

### Finding 2

- ID: f7237b3fc1423f96c55cabd30ad9ca1f21958c52b173d0be4848785f8443cbac
- Target: file `"C:\\Users\\Public\\inv\u202etxt.exe"`
  - File SHA-256: abababababababababababababababababababababababababababababababab
- Rule: `"Fiach_Benign_Test"`
- Confidence: 0
- Evidence SHA-256: 87e286429957e03e58421f84db157e3f242ee9323abf62282d6b2afd5fe245c1
- Rule set SHA-256: fcefd753a566908e582742b66bb28905469f8e7db9220d6d20df8a424ebfb54d
- Observed at: 2026-12-12T11:17:34Z
- Record: line 1, offset 0, length 209 in results file 9b7431c1521a34cb63cae2b929f55ce4bb5ce90c01e06322c42627bb253deb60, record SHA-256 bea49447882d5f8a251bfa7803ed44e275a85551bf620550b5f5d3c4ab6fb092

## Coverage

- A clean live result rules out user-mode malware only; kernel, hypervisor and firmware compromise need the network, boot and offline checks listed.
- Network: compare the host's traffic in Zeek or Suricata records with what the host reports.
- Boot: check the Secure Boot state, the TPM measured boot log and the firmware hashes (for example with CHIPSEC).
- Hypervisor: inspect an ESXi host from the hypervisor itself (VIBs and acceptance levels), not from a guest.
- Offline: analyse a memory image away from the host, with tools that the host cannot reach.
