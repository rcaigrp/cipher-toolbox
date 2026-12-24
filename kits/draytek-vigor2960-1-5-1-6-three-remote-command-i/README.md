# DrayTek Vigor2960 1.5.1.6 — `mainfunction.cgi` command-injection trio

Defensive kit for the three authenticated OS command-injection flaws in the DrayTek
Vigor2960 `/cgi-bin/mainfunction.cgi` handler. Detection rules, hunt queries, a read-only
exposure check, and a dry-run-by-default hardening script.

**Threat status (confirmed vs unconfirmed).** See [STATUS.md](STATUS.md) for the evidence
trail. Short version:

| CVE | Component / arg | Function | NVD CVSS | CWE | Fixed in |
|-----|-----------------|----------|----------|-----|----------|
| CVE-2026-155181 | `apmupload` handler | `doAPMUpload` | 8.6 HIGH | CWE-74/77 | 1.5.1.7 |
| CVE-2026-155182 | `cvmupload` component | unknown fn | 8.6 HIGH | CWE-77/78 | 1.5.1.7 |
| CVE-2026-155183 | `mac_addr` arg (`toswitch`) | `sub_14914` | 8.5 HIGH | CWE-74/77 | 1.5.1.7 |

All three are **authenticated** (require admin login first). NVD says the exploits are public
(researcher PoC in the Yike Security repo), **not** on CISA KEV, and `known_exploited: false`.
There is **no confirmed in-the-wild exploitation** in the sources. The unauthenticated
sibling (DRV2960-0002, auth-bypass on a hidden APM upload path) has **no CVE** and the vendor
declined to fix it in firmware — treat it as an open risk that must be worked around with ACLs.

## Who is exposed

- DrayTek **Vigor2960 running firmware 1.5.1.6 or earlier**. 1.5.1.7 is the fixed release.
- The precondition is an **authenticated admin session**. Highest real-world risk is any device
  whose admin UI (LAN or WAN) is reachable, or where an admin credential is phished/guessed.
- Because the same CGI-parameter→command pattern recurs across many handlers (ping, sysenv,
  wlc, vpn, set_web_auth, set_table per the research catalog), treat the whole
  `mainfunction.cgi` attack surface as hostile, not just the three named fields.

## Files in this kit

```
README.md            this file
STATUS.md            confirmed facts, sources, and open/unknown items
detection/
  vuln-sigma-cgi-injection.yml   Sigma: SIEM detection of injection in mainfunction.cgi params
  vuln-sigma-router-admin-web.yml Sigma: SIEM detection of suspicious admin-UI access / config writes
  vuln-yara-cgi-artifacts.yar    YARA: strings/marker scan of config dumps or captured request artifacts
  vuln-suricata-mainfunction.rules Suricata/Snort: network detection of the injection patterns
hunt/
  hunt.md            Splunk SPL, Microsoft KQL, and plain grep/jq hunt queries
check_exposure.sh    READ-ONLY: assess THIS host (is it/does it front a Vigor? local exposure)
mitigate.sh          HARDENING: prints the steps it would take; only changes with --apply
tests/
  sample-cgi-request.log   benign sample used to exercise the grep/jq hunts and rules
```

## How to use each file

### detection/vuln-sigma-cgi-injection.yml
Sigma rule for a SIEM that ingests web-server / CGI access logs from the router's admin
interface or from a reverse-proxy/WAF in front of it. Fires on shell-metacharacter /
command-substitution syntax in query or body parameters of `/cgi-bin/mainfunction.cgi`,
specifically the `apmupload`, `cvmupload`, and `mac_addr`/`toswitch` handlers. Convert with
`sigma convert` for your backend (Splunk, Elastic, Sentinel).

### detection/vuln-sigma-router-admin-web.yml
Sigma rule for admin-UI access anomalies: unexpected source reaching the router admin, or
config-write endpoints being hit (the `set_table` / `set_web_auth` sibling injection paths that
leave attacker-writable config). Use to catch post-exploitation and unauthorized admin access.

### detection/vuln-yara-cgi-artifacts.yar
YARA rule to scan **config dumps, exported backup files, or captured HTTP request artifacts**
(for threat-hunting after the fact, not on live traffic) for the command-injection marker
strings and the specific CGI parameter names. Read-only file scan.

### detection/vuln-suricata-mainfunction.rules
Suricata/Snort content rules matching the injection pattern against `mainfunction.cgi`
requests. Target the class (metacharacter/command-substitution in CGI query+body on admin
endpoints), not only the three literal field names. Load into Suricata's rules dir; validate
with `suricata -T`.

### hunt/hunt.md
Ready-to-run hunt queries for the three backends (Splunk SPL, Microsoft Sentinel KQL, and
plain grep/jq over raw access logs) plus a post-exploitation checklist for config audit
(rogue admin accounts, unexpected static routes, changed web-auth settings).

### check_exposure.sh
Read-only. Run on the admin workstation (or the router itself if you have shell). Checks:
whether this host appears to be a Vigor2960, whether the admin UI is bound to a WAN-facing
interface locally, and the firmware version if a local version file is present. Prints a clear
verdict. **It does not scan or connect to any other machine.**

### mitigate.sh
Dry-run by default: prints exactly which hardening steps it *would* take (remove WAN admin,
restrict management to a VLAN/VPN, apply the ACL workaround for the un-fixed auth-bypass path,
audit config for rogue accounts/routes). Only makes changes with `--apply`. Defensive only.