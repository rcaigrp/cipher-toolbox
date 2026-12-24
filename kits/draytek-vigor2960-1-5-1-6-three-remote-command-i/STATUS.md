# Status — DrayTek Vigor2960 `mainfunction.cgi` command-injection trio

Prepared 2026-12-17. Facts below were checked against NVD (via the CVE registry tool) on the
date above. Anything not listed here is **unknown** and must not be stated as fact.

## Confirmed (from NVD records)

| CVE | Component / argument | Function | CVSS | Severity | CWE | Fixed | KEV | known_exploited |
|-----|----------------------|----------|------|----------|-----|-------|-----|-----------------|
| CVE-2026-155181 | `apmupload` handler | `doAPMUpload` in `mainfunction.cgi` | 8.6 | HIGH | CWE-74, CWE-77 | 1.5.1.7 | not listed | false |
| CVE-2026-155182 | `cvmupload` component | unknown fn in `mainfunction.cgi` | 8.6 | HIGH | CWE-77, CWE-78 | 1.5.1.7 | not listed | false |
| CVE-2026-155183 | `mac_addr` argument (`toswitch`) | `sub_14914` in `/cgi-bin/mainfunction.cgi` | 8.5 | HIGH | CWE-74, CWE-77 | 1.5.1.7 | not listed | false |

- NVD status: **Deferred** for all three. Published **2026-12-18**.
- NVD references point to: the DrayTek firmware dir `fw.draytek.com.tw/Vigor2960/Firmware/v1.5.1.7/`,
  the Yike Security research repo cases `DRV2960-0029` (apmupload), `DRV2960-0030` (cvmupload),
  `DRV2960-0031` (toswitch/mac_addr), VulDB records, and the VulDB submissions.
- NVD descriptions for all three state the exploit is public / released and may be used. That
  means a **researcher PoC exists**; it does **not** mean a weaponized kit or in-the-wild use.
- Vendor line quoted in NVD for all three: *"1.5.1.6 isn't the latest version of 2960, the latest
  version fixes many security issues."*

## Authentication precondition

The three CVE'd flaws are **authenticated** command injection — an attacker needs an admin
login first. "Remote unauthenticated RCE" is **not** confirmed for these three. The
unauthenticated risk in the same product is the auth-bypass case (DRV2960-0002), which has
**no CVE** and, per the research catalog, the vendor declined to fix in firmware (ACL
workaround only). Treat that as an open risk to be worked around, not patched.

## Unknown / not confirmed — do not assert

- **No IoCs**: no attacker IPs, hashes, C2, or filenames are given in the sources.
- **No confirmed in-the-wild exploitation** of these three.
- The exact CVE list in the **1.5.1.7 release-notes PDF was not opened/verified**.
- Whether a **formal DrayTek security advisory** exists beyond the email/vendor confirmation.
- The full case count / non-CVE'd siblings in the research repo are **not independently
  re-verified here** — they are referenced as the class-level context, treat as reported.

## Sources actually consulted

- NVD records via the CVE registry tool: https://nvd.nist.gov/vuln/detail/CVE-2026-155181
  (and the CVE.org/NVD records for CVE-2026-155182, CVE-2026-155183).
- NVD references: `fw.draytek.com.tw/Vigor2960/Firmware/v1.5.1.7/`, the Yike Security repo case
  dirs DRV2960-0029/0030/0031, and VulDB records (as listed in the NVD reference arrays).

Nothing in this kit was obtained by attacking, scanning, or downloading exploit code.PR:H confirmed on 155183; case dir DRV2960-0031-authenticated-toswitch
