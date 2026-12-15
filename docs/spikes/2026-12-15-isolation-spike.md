# Spike: network isolation (spike question 5)

Date: 2026-12-15. Throwaway. Answers question 5 of
`docs/superpowers/specs/2026-12-14-offline-sink-design.md` for Linux, and
reads the built-in Windows artifact. Nothing on Windows was run.

Binary: `velociraptor-v0.77.4-linux-amd64` from the v0.77.4 GitHub release,
checked against both pinned SHA-256 values in `packaging/velociraptor.sha256`.
Host: the Fedora lab machine (nftables v1.1.6), as an ordinary user.

Every isolation run was inside `unshare -rn`: a user and network namespace
of its own, so `nft` changed only that namespace and the host kept its
network. A nested namespace joined by a veth pair held a listener at
10.9.9.2:9. The probe dials that peer and a loopback listener. With no
live peer the probe proves nothing (a dummy interface times out both before
and after isolation), so the peer is the positive control.

## Answers

| Question | Linux answer |
|---|---|
| What blocks all traffic except loopback | One nftables table, `inet fiach_isolate`, with input, output and forward base chains, `policy drop`, and `iif "lo" accept` / `oif "lo" accept`. Fixed text, no values. |
| Does it work | Yes. Before: peer connected. Isolated: peer timed out, loopback connected. After `nft delete table inet fiach_isolate`: peer connected. |
| Can another table undo it | No. A second table with `accept` rules at priority -400 left the peer blocked: a drop in any base chain is final. |
| Does it run from an artifact with no shell | Yes. `tempfile(data=<fixed text>)` then `execve(argv=[NftPath, "-f", file])`. `nft -f` applies the whole file in one transaction. |
| Can the artifact see the live result | Yes. `nft -j list table inet fiach_isolate`, read with `parse_json`, gives each chain's hook and policy. |
| Is a re-run safe | Yes. A second run exits 0 and changes nothing; a run after a chain was removed by hand puts the chain back. |
| Is the built-in `Linux.Remediation.Quarantine` a base | Not as it is: it runs about ten separate `nft` commands (a failure part way leaves a partial rule set) and allows DNS, DHCP and the server, which the offline design does not want. Its `execve(argv=...)` use is the pattern to keep. |

## Rules the spike found

1. **Velociraptor exits 0 when `nft` is missing.** With `NftPath` set to a
   path that does not exist, `execve` gave return code 1 and "no such file
   or directory", and the collection still exited 0. `acted` must come from
   the readback (three chains, each `policy drop`), never from an exit code.
2. **Read back, do not trust the apply.** `nft -f` exit 0 says the
   transaction applied. Only the listed table says the rules are live.
3. **Isolation ends at a reboot, and root can remove it** (`nft flush
   ruleset` removed it in the test). The README must say so, and must tell
   the responder to isolate the host at the switch as well. Fiach isolation
   is a fast first step, not the only one.
4. **Use a fixed path for `nft`** (a parameter with a default of
   `/usr/sbin/nft`, which is a link to `/usr/bin/nft` on Fedora), never a
   `PATH` search on a compromised host.
5. **A host with no nftables** (an old host with `iptables` only) cannot be
   isolated this way. The artifact reports that rule and acts on nothing.

## Windows (read only, not run)

`Windows.Remediation.Quarantine` uses `netsh ipsec static` policy through
`execve`. Two of its rules do not fit Fiach:

- It removes the policy again when it cannot reach the Velociraptor server
  after it applies it. An offline collector never reaches a server, so the
  isolation would undo itself.
- Its own text says a local IPsec policy cannot apply when a domain IPsec
  policy is assigned.

So the Windows artifact needs its own design (IPsec static policy with no
allow list and no server test, or Windows Firewall), tested on a Windows lab
host. The Windows binary is in the cache; no Windows host was used.

## Not answered

- Windows, all of it: the lab run.
- Whether a host's own firewall service (firewalld, a reload of
  `nftables.service`) flushes the table. A full `flush ruleset` does.
- Isolation on a host where Velociraptor runs in a container.

## The spike artifact (final form)

```yaml
name: Custom.Fiach.Spike.Isolate
required_permissions:
  - EXECVE
parameters:
  - name: NftPath
    default: /usr/sbin/nft
sources:
  - query: |
      LET rules <= tempfile(extension=".nft", data='''table inet fiach_isolate {
        chain input { type filter hook input priority -300; policy drop; iif "lo" accept; }
        chain output { type filter hook output priority -300; policy drop; oif "lo" accept; }
        chain forward { type filter hook forward priority -300; policy drop; }
      }
      ''')
      LET applied <= SELECT ReturnCode, Stderr FROM execve(argv=[NftPath, "-f", rules], length=10000)
      LET listed <= SELECT ReturnCode, Stdout FROM execve(argv=[NftPath, "-j", "list", "table", "inet", "fiach_isolate"], length=1000000)
      LET chains <= SELECT chain.hook AS hook, chain.policy AS policy
        FROM foreach(row=parse_json(data=listed[0].Stdout).nftables)
        WHERE chain
      SELECT applied[0].ReturnCode AS apply_rc, applied[0].Stderr AS apply_err,
             listed[0].ReturnCode AS list_rc, chains
      FROM scope()
```
