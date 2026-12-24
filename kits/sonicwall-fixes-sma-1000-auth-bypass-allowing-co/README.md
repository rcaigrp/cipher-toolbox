# Kit: SonicWall SMA 1000 management REST API auth bypass (CVE-2026-152654 / SNWLID-2026-0024)

Defensive detection + hardening kit for SonicWall SMA 1000 Series appliances running firmware
12.4.x affected by an authentication bypass in the management console REST API.

## What this is

The management console REST API of affected appliances can be reached by a remote, unauthenticated
attacker. The attacker can read the appliance configuration and change security-relevant settings.
Where SSH is reachable, the attacker may be able to take control of the underlying operating system
(per the vendor advisory and NVD record). This kit gives a defending team:

1. Network and log detection rules for suspicious access to the management interface.
2. Hunt queries to find suspicious management access in existing logs.
3. A read-only exposure check for THIS machine.
4. A dry-run-by-default mitigation script based on the management-access hardening guidance.

## Who is exposed (per SonicWall advisory SNWLID-2026-0024 and the CVE record)

| Item | Detail |
|---|---|
| CVE | CVE-2026-152654 (NVD, published 2026-12-17, status "Awaiting Analysis") |
| Vendor advisory | SNWLID-2026-0024 — https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2026-0024 |
| CWE | CWE-288 (Authentication Bypass Using an Alternate Path or Channel) |
| CVSS | Not in the NVD record yet. The security-week report cites SonicWall's CVSS v3 9.8 (vendor figure; treat as vendor-stated, not independently scored here). |
| Affected | SMA 1000 Series models **6210, 7210, 8200v** on **12.4.3-03670 (platform-hotfix) and older** |
| Not affected | Models on **12.5.0-03082 or 12.5.\* earlier versions**; SMA 100 Series; SSL-VPN on SonicWall firewalls |
| Exploitation | SonicWall is aware of **suspected exploitation attempts**; customer compromise **unconfirmed**. No CISA KEV listing at time of writing. No public PoC confirmed in the material reviewed. |
| Fix | Upgrade to the fixed release SonicWall identifies in SNWLID-2026-0024. **The fixed version was not visible in the advisory excerpt available at writing — check the advisory page for the exact build before you plan the upgrade.** |

Key risk driver: the **management interface** (not the SSL-VPN user portal) is the attack surface.
Any SMA 1000 on 12.4.x whose management console is reachable from untrusted networks should be
treated as an incident candidate until proven otherwise.

## Files

### `detection/suricata-sma-mgmt-access.rules`
Suricata rules: alerts on unauthenticated-looking requests to the SMA management API endpoint
namespace, oversized/unusual access to the admin console, and known-baseline-violation patterns
(mgmt port hit from a non-allowlisted source). Tune the source lists to your environment before
enabling. Not a signature match for the bypass itself (no PoC signature is public) — it flags
*suspicious access to the vulnerable surface*.

### `detection/sigma-sma-mgmt-auth-bypass.yml`
Sigma rules for SIEM: management-interface access from unexpected sources, spikes of management
console traffic, and config-read patterns in appliance/syslog feeds forwarded to your SIEM.
Field names are generic; map them to your parser before use. `sigma convert` against your own
backend's pipeline is recommended.

### `detection/yara-sma-mgmt-artifacts.yar`
YARA rules for host/memory artifacts that could indicate post-exploitation after a management-API
takeover: suspicious new files dropped in web root style paths and unexpected listening services
records. These are generic hunting rules for the *class* (post-auth-bypass persistence), not
vendor-specific IoCs — none were published with the advisory in the material available.

### `hunt.md`
Hunt queries (Splunk SPL, Microsoft 365/Kusto KQL, plain grep/jq) to search existing firewall,
proxy, VPN and appliance logs for suspicious management-plane access: unexpected source IPs,
odd user-agents, config-download endpoints, off-hours admin sessions.

### `check_exposure.py`
Read-only check of THIS machine: shows whether this host looks like an SMA-1000 management
endpoint (listening on management ports), any local firmware version hints, whether the mgmt
ports are exposed beyond loopback, and prints a clear verdict. It does not touch any other host.
Run: `python3 check_exposure.py` (no arguments, no changes made).

### `mitigate.py`
Hardening steps derived from the vendor guidance (restrict management access, review sessions).
**Dry-run by default**: prints exactly what it would change. Only with `--apply` does it act.
It only edits files it owns under this kit and prints commands for router/firewall mgmt-ACL
changes it cannot safely automate. Run `python3 mitigate.py` first, review, then
`python3 mitigate.py --apply`.

### `tests/`
Sample log lines and fixture data used to verify the detection rules and scripts on this machine.

## How to use today

1. **Inventory**: find every SMA 1000 (6210/7210/8200v) and its firmware version. Anything on
   12.4.x ≤ 12.4.3-03670 is in scope.
2. **Run** `python3 check_exposure.py` on any management workstation/jump host you use for these
   appliances; read-only.
3. **Deploy** the Suricata rules on the segment carrying mgmt traffic (tuned), import the Sigma
   rules into your SIEM after field mapping, and run the `hunt.md` queries over 30–90 days of logs.
4. **Harden now**: restrict the management interface to trusted admin paths/allowlisted sources
   per the advisory (the `mitigate.py` dry run shows the plan).
5. **Patch**: upgrade to the fixed release named in SNWLID-2026-0024 as soon as it is available to
   you; until then, treat exposure of the mgmt interface as the primary control.
6. **If you find suspicious mgmt access**: preserve logs, rotate admin credentials and review
   changed security-relevant settings (the attacker class can modify them), and check for
   unexpected OS-level accounts if SSH was reachable.

## Sources read at time of writing
- https://www.securityweek.com/sonicwall-fixes-sma-1000-flaw-after-suspected-attacks/
- https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2026-0024
- NVD record for CVE-2026-152654 (checked via CVE lookup tool)

Unknowns to re-check: exact fixed build number, researcher credit, PoC status, vendor IoCs, and
the advisory's full workaround text (excerpt was cut off).