# class-ip-normalization — IP-address normalization / differential parsing

**Class:** applications that make access-control decisions (allow/deny lists,
SSRF egress filters, SSO trusted networks, admin-plane restrictions) from IP
addresses or CIDR strings parsed inconsistently between the filter, the
consumer, and the OS network stack. Non-canonical textual forms — leading-zero
octets, hex IPv4, trailing dots, whitespace, uppercase IPv6 hex, IPv4-mapped
and NAT64 addresses — flip those decisions.

Confirmed anchor cases (verified against NVD/CVE.org, 2026-12-25):

- Perl **Net::Netmask**, 13 CVEs fixed in 3.000 (CPANSec, oss-security
  2026-12-24): CVE-2021-4483, CVE-2026-157853/54/55/56, CVE-2026-158686/87/88/89,
  CVE-2026-159640, CVE-2026-159642. Includes deny-rule bypass (uppercase IPv6),
  family confusion, mapped-hex `match()` acceptance, and two DoS classes.
- JS **ip-address** 10.1.1–10.2.0: CVE-2026-54272 (GHSA-2phc-4vqw-jqff), CVSS
  6.9 — IPv4-mapped/NAT64 misclassified as global unicast → SSRF guard bypass;
  fixed in 10.2.1 / 6.7.1.
- Perl **Lemonldap::NG::Portal**, 14 CVEs (oss-security 2026-12-23), incl.
  CVE-2026-129499 SSRF via OIDC dynamic client registration URLs.

## Contents

- `FORESIGHT.md` — the pattern, why more is coming, variant analysis, early
  warning signs, what to do now.
- `check_exposure.py` — read-only exposure check (version pins, decision-key
  code patterns, non-canonical IP literals, config IP lists). No network, no
  writes. Exit 0 = clean, 1 = findings, 2 = usage error.
- `detection/ip-noncanonical-input.yml` — Sigma rule for non-canonical IP text
  in request lines/headers (validated: YAML parses, all 6 regexes match sample
  bypass payloads, no false positives on canonical inputs).
- `detection/ip-noncanonical.rules` — 6 Suricata rules (validated with
  `suricata -T`, Suricata 7.0.10, exit 0).
- `detection/ip_noncanonical.yar` — 2 YARA rules for repos/configs (validated
  with yara 4.5.2; fires on `tests/fixtures/access.cfg`, exit 0).
- `hunt.md` — log-hunt queries (proxy, SSO/IdP, egress, code inventory).
- `tests/` — smoke test + fake fixtures (fake data only).

## Usage

```bash
python3 check_exposure.py /path/to/repos /etc        # scan trees
python3 tests/test_check_exposure.py                 # run smoke test
suricata -T -c /etc/suricata/suricata.yaml -S detection/ip-noncanonical.rules
yara detection/ip_noncanonical.yar /path/to/repos
```

## Notes

- The check script skips its own kit files (`check_exposure.py`,
  `FORESIGHT.md`, `README.md`, `hunt.md`) and `detection/` so the rule
  definitions themselves are not reported as exposure.
- All fixture data is fake; no real credentials anywhere in the kit.
- Tested on this computer 2026-12-25: Python 3.13.5, yara 4.5.2,
  Suricata 7.0.10.
