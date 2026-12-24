# Kit: Net-SNMP snmpd builds lacking netlink/route/addr.h → unauth SNMP SET to EXTEND-MIB = command exec (CVE-2026-151973)

Defensive kit for **CVE-2026-151973** (NVD, published 2026-12-14, CVSS 9.3,
CWE-862, **not** in CISA KEV): on Linux builds of Net-SNMP where
`netlink/route/addr.h` is absent (build environment lacked the libnl-route
development packages), the agent **silently drops the mibII VACM access
control module at compile time**. Unauthenticated remote attackers can then
send SNMPv1/v2c GET/SET with **any community string**; a SET to
`NET-SNMP-EXTEND-MIB` `nsExtendConfigTable` executes arbitrary commands as the
`snmpd` user.

- Affected: Net-SNMP **5.10.pre2 through 5.10.rc1** (per GHSA-6wr7-vrc6-9j96;
  no official full releases in that range).
- Fixed: **5.10.rc2** (released 2026-12-11 per the advisory).
- Exploit status: public PoC repository exists
  (github.com/googlesky/CVE-2026-151973); NVD `known_exploited: false`; not in
  CISA KEV. **In-the-wild exploitation not confirmed.**
- Distro advisories: **none found** for RH/Debian/Ubuntu/SUSE as of 2026-12-14.
  Distro packages outside the vulnerable version range (e.g. Debian's
  5.9.4+dfsg) still deserve a build-flag check — the bug class is "security
  module silently dropped at build time".

## Who is exposed

1. Anyone running a **source/custom-built** snmpd 5.10.pre2 or 5.10.rc1 on
   Linux where the build environment lacked `libnl-route` headers
   (`libnl-route-3-dev` / `net-snmp-libs`-route-devel equivalents).
2. Any snmpd reachable from untrusted networks on UDP 161 — the attack needs
   no credentials, and the vulnerable builds accept any community string.
3. Hosts with `extend` entries in snmpd.conf are the highest-value targets:
   the EXTEND-MIB write path turns any reachable vulnerable agent into RCE as
   the `snmpd` user.

## Files

### `check_exposure.sh` — read-only exposure check for THIS machine
Locates snmpd binaries, reports version vs the vulnerable range, looks for
VACM strings, `--with-out-mib-modules` exclusion, `extend`/rw-community
config, `agentaddress` binding, and UDP 161/162 listeners. Prints a verdict.
`--json` for fleet ingestion. Makes no changes, contacts no other host.

```bash
./check_exposure.sh          # human-readable verdict
./check_exposure.sh --json   # machine-readable findings
```

### `mitigate.sh` — hardening, DRY-RUN by default
Prints what it would change; only touches the system with `--apply`.
Steps: firewall UDP 161/162 (ufw/nft/firewalld detection; `--allow-from CIDR`
for your monitoring hosts, `--local-only` to block entirely), comment out
`extend` and `rwcommunity`/`rwuser` lines in snmpd.conf (with backup), pin
`agentaddress` to localhost, restart snmpd, and reminds you to upgrade to
5.10.rc2+ if applicable.

```bash
sudo ./mitigate.sh --allow-from 10.0.0.5/32    # dry-run, shows the plan
sudo ./mitigate.sh --apply --allow-from 10.0.0.5/32
```

### `detection/` — detection content
- `snmp_extend_set_sigma.yml` — Sigma: SNMP SET/write traffic to UDP/161
  (coarse; pair with Zeek/Suricata SNMP decoding for OID-level precision).
- `snmpd_spawns_shell_sigma.yml` — Sigma: snmpd spawning a shell
  (on-host exploitation signal; works with Sysmon for Linux / auditd /
  EDR process-creation feeds).
- `cve-2026-151973_snmp.rules` — Suricata tripwires (sid 20261501-03): SNMP
  from untrusted zones, traps inbound, scan-volume threshold. Syntax-checked
  with `suricata -T`.
- `cve-2026_151973.yar` — YARA to fingerprint snmpd binaries and snmpd.conf
  files containing `extend` entries (triage aid; version/VACM analysis is
  check_exposure.sh's job).

### `hunt.md` — hunt queries
Splunk SPL, Microsoft KQL, Zeek/Suricata-EVE and plain grep/jq/ausearch
queries, plus the extend-MIB OID table (nsExtendConfigTable =
1.3.6.1.4.1.2021.100.5.3) and a behavioral canary that proves whether VACM
is actually filtering on your agents.

## Class-wide lesson (zero/negative-day)

The flaw is not "a bad SNMP config" — it is a **build-time dependency failure
that silently disables a security module**. The same pattern exists wherever
optional libraries gate security features: TLS backends, auth modules, SELinux
apparmor hooks, audit logging. Actions:

- Diff configure/build logs across your artifact pipeline: flag any build
  where a security-relevant module was skipped ("silently" is the keyword —
  look for configure output that *warns but continues*).
- In CI, fail the build (not warn) when a declared security module is absent.
- Upstream fix 4a8bcc4 adds a configure-time warning when VACM is explicitly
  excluded via `--with-out-mib-modules`; treat that warning as a build error
  in your pipeline.
- Behavior-based defenses (this kit's snmpd-spawns-shell rule, firewall
  restriction of 161/162, VACM canary in hunt.md §5) catch the whole class
  even when a build audit misses it.

## Testing performed on this machine (Debian 13)

- `check_exposure.sh` and `mitigate.sh` run against locally installed
  net-snmp 5.9.4+dfsg-2+deb13u1 (outside the vulnerable range) — see kit
  notes / chat report for actual output.
- Sigma rules validated with PyYAML parse + required-field schema check (title/detection/logsource).
- Suricata rules validated with `suricata -T -c /etc/suricata/suricata.yaml`.
- YARA rules compiled and run with yara-python 4.5.4: matches the local
  /usr/sbin/snmpd and libnetsnmpmibs.so.40, does NOT match /bin/ls.
- Suricata rules: `suricata -T` config test passed, and an end-to-end run over
  a synthetic pcap (25 benign SNMP GET packets, scapy-generated on localhost)
  fired sid 20261501 on all 25 packets.
- mitigate.sh --apply verified in a /tmp sandbox with a sample snmpd.conf:
  extend/rw lines commented, agentaddress pinned, backup created; the real
  /etc/snmp/snmpd.conf was verified unchanged (md5) after dry-run.
- Kit .venv and temp test artifacts deleted after testing (per disk-tidy rule).
