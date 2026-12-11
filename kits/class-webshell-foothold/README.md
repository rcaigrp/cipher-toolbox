# Kit: class-webshell-foothold

Detection and hunt kit for the **webshell foothold class**: one internet-facing web
service in, a persistent implant file out. The class is not one CVE - any flaw that turns
a request path into code execution or an arbitrary file write under a web root ends the
same way, so the detections below key on the *shape* of that step, not on a payload hash.

Read `FORESIGHT.md` first: the pattern, why this class keeps working after patches,
variant analysis, early-warning signs and the pre-CVE checklist.

**Defensive only.** The samples are inert text markers (no live exec sink, nothing that
connects anywhere); the Suricata and Sigma rules are detection content an analyst reads.

## Contents

| File | What it is |
|---|---|
| `FORESIGHT.md` | Class analysis, variant list, early-warning signs, triage runbook |
| `detections/webshell_foothold.yml` | Sigma, 5 rules: web-service process spawns a shell; script interpreter spawns a shell under a web root; new/changed file in a web root; 404 bursts on script extensions; request params carrying exec markers |
| `detections/webshell.yar` | YARA, 3 rules for common webshell *shapes* (triage accelerator only - see the caveats in the file) |
| `detections/webshell_foothold.rules` | Suricata, 7 rules (sid 8100001-8100007): command-channel markers in query strings, HTTP PUT of script files, WebDAV probes |
| `hunt_webshell.md` | Hunt queries (Splunk SPL, Elastic KQL, `find`/`stat` on-host) plus the triage runbook |
| `tests/test_detections.py` | Self-contained test for all three detection files + the fixture web root |
| `tests/fixtures/webroot/` | Sample served files: one webshell-shaped, one obfuscation-shaped benign file (known false positive), one clean file, one `.png` that is really PHP |

There is no scanner script in this kit: the on-host half of the class is the hunt in
`hunt_webshell.md` (section A), which is copy-paste `find`/`stat`/`dpkg` commands.

## Tests

```bash
python3 tests/test_detections.py          # summary
python3 tests/test_detections.py -v       # shows the yara hits / conversion counts
python3 tests/test_detections.py --json   # machine-readable
```

Exit 0 = all three suites pass, 1 = at least one failure. What each suite does:

- **yara** - compiles `detections/webshell.yar` with the real `yara` binary
  (`yara -w` / `-w2`, warnings treated as failures), checks every declared rule is
  compiled (`yara -l`), then scans `tests/fixtures/webroot/` and compares against the
  expected hit set: `upload_2026.php` matches `Webshell_Generic_CodeExec_Sink` and
  `Webshell_RequestParam_Controlled`; `legit_obfuscated_look.php` matches
  `Webshell_Obfuscation_Helpers` (a deliberate, documented false positive - it proves the
  rule fires *and* that we are honest about its precision); `clean.php` and `logo.png`
  match nothing.
- **sigma** - parses `detections/webshell_foothold.yml` with `yaml.safe_load_all` and
  converts **every** rule with pySigma's Splunk backend, so a rule that only parses but
  cannot be converted (deprecated pipe syntax, unsupported modifier) fails here instead of
  in the SIEM. Also checks each rule `id` is a real UUID.
- **suricata** - structural only: every non-comment line is an `alert` rule with `msg`,
  unique `sid` and `rev`, balanced parentheses and quotes. `suricata -T` was **not** run
  (no suricata binary on this host), so treat the sids as draft until load-tested.

## Usage

```bash
# YARA over a web root you have already found or suspect (read-only)
yara -r detections/webshell.yar /var/www

# Suricata: drop into your rules dir, start alert-only, baseline before blocking
# Sigma: convert to your SIEM's syntax, e.g.
#   sigma convert -d detections/webshell_foothold.yml -p splunk
```

## Notes and limits

- The Sigma rules are class detections and need site tuning: baseline the web root, and
  allow-list deploy identities, upload endpoints and your own scanners. Rule 0004 keeps
  `timeframe: 5m` and states the count threshold (>15 hits per 5m) in a comment, because
  pySigma rejects the `selection | count() >= 15` pipe syntax - apply the threshold in
  the SIEM/SPL as the comment says.
- YARA is triage, not confirmation: a renamed or lightly edited webshell will not match.
  The behavioural Sigma rules (web service -> shell, file written into a web root) are the
  primary detector; YARA is the accelerator for files you already have.
- When an alert fires: **preserve first, patch second** - copy the file and its
  timestamps, capture parent process and connections, then remove. Patching without
  removing the file just means the next request creates a new one.