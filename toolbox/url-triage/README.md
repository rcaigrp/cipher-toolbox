# url-triage

Offline triage of URLs found in phishing waves, AI-generated docs/READMEs,
agent transcripts and web logs. Answers "is this URL structurally sketchy?"
in one pass, per URL, with a reason code — for triage queues, not for
blocking on its own.

**Defensive, read-only, offline.** It never fetches a URL and never queries
DNS unless you explicitly pass `--resolve` (then it is only a plain DNS
A/AAAA lookup — still no HTTP). No third-party dependencies: Python 3 stdlib.

## Checks

| Code | Meaning |
|---|---|
| `IDN-HOMOGRAPH` | mixed Latin + Cyrillic/Greek/Armenian chars, or a known confusable codepoint (U+0430-style `а`) in a Latin-looking host |
| `PUNYCODE` | `xn--` label present; decode before trusting |
| `RAW-IP` | host is a bare IPv4/IPv6 address |
| `BAD-TLD` | TLD over-represented in abuse (`.top`, `.xyz`, `.click`, `.zip`, `.mov`, `.icu`, …) |
| `CRED-IN-URL` | `user:password@` embedded in the URL |
| `SHORTENER` | known shortener service (`bit.ly`, `tinyurl.com`, …) — resolve the final target before judging |
| `BRAND-IMPERSONATION` | registrable domain within edit distance 1–2 of a brand domain, or a brand-like label on an unrelated domain (`paypal.com.checkout-secure.link`) |
| `WEIRD-HOST` | very long host, or a high-entropy random-looking label |
| `LONG-URL` | URL > 200 chars |
| `FRAGMENT-HOST` | `@` after the path start (some parsers take the last `@` as host separator) |
| `INFO` | non-standard port / DNS result — informational, never counted as suspicious |

Brand list: a small built-in demo list (16 well-known brand domains) so the
tool is useful out of the box; supply your own with `--brands file.txt`
(one brand domain per line, `#` comments allowed) — replace it in real use.

## Install

None (Python ≥ 3.8, stdlib only).

```
python3 url_triage.py --help
```

## Usage

```
python3 url_triage.py URL [URL ...]                  # triage explicit URLs
python3 url_triage.py --file agent_transcript.log    # extract http(s) URLs from a file (repeatable)
python3 url_triage.py --file page.html --json        # machine-readable
python3 url_triage.py --brands brands.txt URL        # custom brand list
python3 url_triage.py --resolve URL                  # OPT-IN DNS existence check only
```

Exit codes: `0` = no suspicious findings, `1` = suspicious findings,
`2` = usage error (no URLs, unreadable file/brands).

## Examples

```
$ python3 url_triage.py "http://paypa1-secure.top/signin" "http://paypa1.com/x"
http://paypa1-secure.top/signin
  [!BAD-TLD] TLD .top over-represented in abuse
http://paypa1.com/x
  [!BRAND-IMPERSONATION] domain 'paypa1.com' is edit-distance 1 from brand 'paypal.com'

url-triage: 2 URL(s), 2 suspicious finding(s)     # exit 1
```

Pipe-friendly JSON:

```
python3 url_triage.py --file ioc_dump.txt --json | jq '.urls[] | select(.suspicious>0) | .url'
```

## Where it fits on the beat

- Phishing-wave triage: paste a block of extracted URLs, get ranked
  structural findings in seconds, no sandbox needed.
- AI-output review: agent transcripts and AI-generated docs love raw-IP
  endpoints and lookalike domains (see `kits/ai-slopsquat-guard` for the
  package-name half of the same class).
- SOC enrichment: run over proxy/DNS logs for a batch of suspicious hosts.
- Complements `kits/*/rules` (network detection) — this is the analyst-side
  "quick structural read", not a detector.

## Limitations (be specific, be skeptical)

- Structural only. A clean result does **not** mean safe; a finding does
  **not** mean malicious (raw IPs are normal in internal tooling, `.info`
  is a legit TLD for some orgs — tune `BAD_TLDS` in the source for your
  environment).
- Edit-distance brand matching is coarse by design (false positives like
  `paypa1.com` are intended; misses on sophisticated homoglyphs that aren't
  in the confusables map are the known gap).
- The built-in brand list is a demo, not a threat-intel feed.

## Tests

`python3 tests/test_url_triage.py` — 15 unittest cases on fictional fixture
URLs (RFC 5737 documentation IPs, invented domains): each check fires on a
planted sample and stays quiet on the clean file; exit-code contract 0/1/2;
`--json` schema; offline-by-default (no DNS without `--resolve`).

`python3 tests/test_regressions.py` — 12 cases locking down behaviour found
during review: `FRAGMENT-HOST` for an `@` in the query, no false
`CRED-IN-URL` from an `@` deep in a redirect query, brand labels earlier in
the host, a literal (not per-character) `www.` strip in `--brands`, and the
short brand-lookalike case (`paypal.work`) reported as `BRAND-IMPERSONATION`
without also blaming the TLD.

Both suites pass on this machine (2026-12-13).