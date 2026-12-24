# mailauth-check

Read-only DNS audit of a domain's mail-authentication posture (SPF / DMARC / DKIM / CAA / MX).
Answers the first question of any phishing or BEC response: **"can an attacker send mail that
looks like it comes from our domain?"**

Part of the anti-phishing beat (spoofable domains are the precondition for phishing waves,
BEC, and fake-app/fake-brand campaigns that ride a trusted domain). Class-wide, not CVE-specific.

## What it checks

| Check | How | Findings |
|---|---|---|
| SPF | TXT `v=spf1` at apex | missing (HIGH), `+all` (HIGH), multiple records = RFC 7208 permerror (HIGH), >10 declared DNS lookups (MEDIUM), softfail-only `~all`/`?all` (LOW) |
| DMARC | TXT at `_dmarc.<domain>` | missing (HIGH), `p=none` (MEDIUM), no `p=` tag (HIGH), no `rua=` reporting (LOW) |
| DKIM | TXT at `<sel>._domainkey.<domain>` for each `--dkim-selector` | not-found under checked selectors is **LOW + explicitly labelled inconclusive** — absence of a probe hit is not proof of no DKIM |
| CAA / MX | TXT-style inventory | informational (who may issue certs; does the domain take mail at all) |
| compound | no SPF **and** no DMARC | `SPOOF_FULL_EXPOSURE` (HIGH) — both envelope and display address forgeable |

Posture grades: `GOOD` (SPF `-all` + DMARC `reject`/`quarantine`, no HIGH/MEDIUM),
`ACCEPTABLE`, `WEAK`, `ERROR`.

## Install

Python 3 standard library only — no venv needed. Copy `mailauth_check.py` anywhere.

## Usage

```
./mailauth_check.py example.com                    # audit one domain
./mailauth_check.py corp.example.org brand.example # several at once
./mailauth_check.py --domains-file domains.txt     # fleet list (# comments ok)
./mailauth_check.py example.com --json             # machine-readable
./mailauth_check.py example.com --resolver 1.1.1.1:53 --timeout 3
./mailauth_check.py example.com --dkim-selector selector1 --dkim-selector k1
```

Defaults: resolvers from `/etc/resolv.conf` (else 1.1.1.1), 13 common DKIM selectors,
4 s per-query timeout.

Exit codes (fail-closed): **0** posture good, **1** weaknesses found, **2** audit could not
complete (DNS failure) — unknown is reported as unknown, never as safe.

## Examples (real output, 2026-12-19, from this machine)

```
$ ./mailauth_check.py --resolver 1.1.1.1:53 example.com
== example.com — posture: GOOD ==
  SPF:   present (all=-all, 0 lookups declared)
  DMARC: present (p=reject, pct=None, rua=None)
  DKIM:  key found under selectors: default, google, selector1, selector2, k1, k2, dkim, mail, email, s1, s2, zoho, mx
  MX records: 1   CAA: none
  [LOW   ] DMARC_NO_RUA                 no rua= reporting address — you cannot see who fails your policy
exit=0
```

Note the DKIM result above: example.com publishes a **wildcard** DKIM record
(`*_domainkey` returns `v=DKIM1; p=` for every selector, including random ones —
verified with both this tool and `dig`). Empty `p=` means no key, so the honest
reading is "no usable DKIM under any common selector"; the tool reports what it
probed, not a guarantee. Wildcard DKIM is why selector-guessing alone can never
prove absence — always ask the mail vendor for its selector.

```
$ ./mailauth_check.py --resolver 1.1.1.1:53 github.com
== github.com — posture: WEAK ==
  SPF:   MISSING
  DMARC: present (p=quarantine, pct=100, rua=dmarc@github.com)
  DKIM:  key found under selectors: google, selector1, k1, k2
  MX records: 1   CAA: present
  [HIGH  ] SPF_MISSING  no SPF record: envelope-from senders are unauthenticated...
exit=1
```

## Limitations (read before trusting a verdict)

- DNS-only. It reads what the world's DNS says; it never verifies a sending server,
  never tests deliverability, never sends mail.
- DKIM selector coverage is a guess; `--dkim-selector` with the vendor's real selector
  is the accurate check.
- A resolver that blocks or filters public DNS (seen on this box: the local tailnet
  resolver 100.100.100.100 returns SERVFAIL for every public TXT query) is skipped and
  the next resolver in `/etc/resolv.conf` is tried. The audit fails closed with exit 2
  only when *every* resolver fails. If your local resolver filters public DNS, pass
  `--resolver 1.1.1.1:53` to be explicit.
- `pct<100` DMARC records are reported in the detail line but not separately graded;
  treat partial enforcement as weaker than full.

## Tests

```
python3 test_mailauth_check.py   # 28 tests, fully offline
```

Covers: DNS wire encode/decode round-trips on synthetic packets (question, TXT/MX/CAA
rdata, NXDOMAIN, compression-free), SPF all-mechanism qualifiers and lookup counting
(RFC 7208 §4.6.4 semantics), multiple-record permerror, DMARC policy/rua parsing,
DKIM inconclusive wording, compound no-SPF/no-DMARC exposure, finding sort order,
posture grading, plus regression tests for three review bugs (SERVFAIL resolver
fall-through, `--domains-file` trailing comments, bad `--resolver` handling). All 28
pass on this machine. Live smoke test against example.com / github.com matched `dig`
output.

Defensive only: queries public DNS (TXT/CAA/MX) exactly like a mail client resolving a
name; no mail is sent, no server is connected, no host is scanned.