# class-checkout-skimmer — detection & exposure kit for the Magecart/formjacking class

**Class:** attackers compromise a third-party script your checkout page
already trusts (tag manager, tag vendor, CDN, widget) and steal payment data
from the page. Live example at time of writing: the **QuickFetch** campaign
(Sansec, 2026-12-22) — skimmers on DigiCert's cart and a changed script on
Barnes & Noble's site; earlier victims reported include Fandango, Gap,
Lowe's, Spectrum.

Read `FORESIGHT.md` first: pattern, variant analysis, early-warning signs,
what to do now.

## Files

| Path | What it is |
|---|---|
| `FORESIGHT.md` | The class: why more is coming, variants, early signs, NOW actions |
| `scan.py` | Read-only exposure check for a checkout page (SRI/CSP/form/heuristics) |
| `mitigate.py` | Dry-run-by-default mitigation planner (SRI snippets + CSP + GTM containment) |
| `rules/skimmer_exfil_url_shape.yml` | Sigma: exfil-shaped URLs / skimmer-TLD hosts |
| `rules/skimmer_js_markers.yar` | YARA: generic skimmer JS building blocks |
| `rules/skimmer_network.rules` | Suricata: egress TLD/path/card-shape detection (4 rules) |
| `hunt/hunt_queries.md` | 7 behaviour-based hunt queries (script-hash drift, CSP spikes, …) |
| `tests/` | Fixtures + unit tests for scan.py |

## Usage

```bash
# Exposure check — local files (no network):
python3 scan.py --dir tests/samples

# Exposure check — a page you own/operate (read-only GET):
python3 scan.py https://your-shop.example/checkout --json result.json

# Mitigation plan (dry run by default; --apply writes a LOCAL file only):
python3 mitigate.py https://your-shop.example/checkout
python3 mitigate.py --file page.html --apply --out plan.txt

# Tests:
python3 -m unittest discover -s tests -v
```

Exit codes: `scan.py` → 0 no HIGH findings, 1 ≥1 HIGH, 2 usage error.

## Testing performed on this computer (2026-12-23)

- `python3 -m unittest discover -s tests` → **Ran 9 tests … OK**
  (clean fixture: no HIGH; compromised fixture: NO-CSP, SCRIPT-NO-SRI,
  TAG-MANAGER-PRESENT, HEUR-OBFUSCATION, HEUR-KEYLOGGER, HEUR-EXFIL-HOST-SHAPE,
  PAY-FIELDS-ON-PAGE, INLINE-SCRIPT-PRESENT; bad dir/offline/private-host
  refusals; JSON output).
- YARA: `yara -w rules/skimmer_js_markers.yar tests/samples/skimmer_fixture.js`
  → match (exit 0); `clean_js.js` → no match.
- Suricata 7.0.10 test mode (`suricata -T`): **4 rules successfully loaded,
  0 rules failed**.
- Sigma YAML parses (`yaml.safe_load` OK); rule not loaded into a SIEM here.
- `mitigate.py` dry run prints plan and writes nothing; `--apply` writes only
  the local output file.

## Safety

Defensive only. `scan.py` performs read-only GETs and refuses private/internal
hosts (localhost allowed for self-test). `mitigate.py` never modifies remote
systems; `--apply` writes a local text file only. No credentials anywhere;
fixtures contain fake hosts/fields only.