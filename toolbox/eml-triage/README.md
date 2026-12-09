# eml-triage

Offline, read-only triage of suspicious `.eml` files for phishing and
impersonation signal classes. Point it at copies of suspicious mail you have
collected (saved as `.eml`, or a mailbox export folder); it scores each message
and explains every point it found.

No CVE-specific logic: this covers the **class** of business-email-compromise /
phishing lures — auth failures, sender/Reply-To mismatch, lookalike and
punycode domains, raw-IP and shortened URLs, dangerous or double-extension
attachments, urgency lures, and ClickFix-style "paste into a terminal"
instructions. Works for any wave, before any IOC list exists.

Standard library only (Python 3.9+). Never sends mail, never fetches URLs,
never modifies anything. Use only on mail you are authorised to analyse.

## Install

No dependencies:

```
python3 eml_triage.py --help
```

## Usage

```
python3 eml_triage.py message.eml                 # human-readable report
python3 eml_triage.py ./collected_emls --json     # directory scan, JSON out
python3 eml_triage.py phish.eml --indicators iocs.txt
python3 eml_triage.py ./collected --min-score 8   # exit 1 if anything scores >= 8
```

Optional indicator file (`--indicators`), one per line, `#` comments allowed;
`ip:`/`domain:`/`url:`/`hash:`/`text:` prefixes supported, bare values also
work. Matches are reported as `indicator_match` findings.

## Verdicts and scoring

Each finding has a severity (high=5, medium=2, low=1). Total score maps to:

| Verdict | Condition |
|---|---|
| `SUSPICIOUS` | score >= 8 or >= 2 high findings |
| `REVIEW` | score >= 3 or >= 1 high finding |
| `LOW` | score 1–2 |
| `BENIGN` | score 0 |
| `ERROR` | message could not be parsed (run continues with other files) |

Exit codes: 0 = ran (use `--min-score` to make it a gate), 2 = bad input.
Thresholds are heuristic starting points, not ground truth — tune to your mail.

## Signal classes checked

- **Auth**: SPF/DKIM/DMARC `fail`/`softfail` in `Authentication-Results`; missing auth header; missing `Received` chain.
- **Sender spoofing**: Reply-To domain != From domain; display name containing address/domain text; MIME-encoded display names decoded.
- **URLs** (from HTML `href`/`src`/`action` and plain-text links): raw-IP hosts, punycode (`xn--`) domains, known shorteners, percent-encoding, indicator matches.
- **Attachments**: executable extensions (`.exe .scr .bat .js .vbs .lnk .iso .hta ...`), double-extension tricks (`invoice.pdf.exe`), script-capable types (`.html .svg .xml`), content-type mismatches.
- **Body lures**: urgency/24-48h/account-suspension/verify-account/payment-fraud/invoice wording; ClickFix patterns (Win+R, "paste this into", encoded/hidden PowerShell, `mshta`/`rundll32`/`cscript`).

## Tested

`python3 test_eml_triage.py` — 8 tests, all pass: synthetic auth-fail+ClickFix
phish → `SUSPICIOUS` with 9 expected signals; double-extension attachment phish
→ `SUSPICIOUS`; clean internal mail → `BENIGN` (score 0); garbage bytes → handled
without crash; missing file → exit 2; directory scan with `--min-score` gating;
indicator-file matching; `--help`. Samples are created in a temp dir by the test.