# class-edge-gateway-foothold

Detection kit for the **edge-gateway compromise → persistent admin-account foothold** class:
internet-facing VPN/firewall/WAF gateways exploited via management-plane flaws, then
persisted with rogue admin accounts / admin certs / config theft that survive patching.

Evidence base (Dec 2026): FortiWeb CVE-2026-142383 (KEV 2026-12-16), Cisco ASA/FTD
CVE-2026-131524 (CVSS 10.0, silent Sep hardening fix, Dec advisory), Ivanti ICS
CVE-2026-104935 (+ 2 chained CVEs), F5 BIG-IP APM CVE-2026-145717. Details, variant
analysis and uncertainty notes: `FORESIGHT.md`.

## Contents

- `FORESIGHT.md` — the pattern, why it recurs, variant analysis, early-warning signs, what to do now.
- `detection/edge_gateway_admin_persistence.yml` — 4 Sigma rules (admin-account persistence,
  role elevation, config export / cert enrollment, auth-bypass-shaped request bursts).
- `detection/suricata-edge-gateway.rules` — 6 Suricata rules; rule 8100006 (mgmt-VLAN reach)
  is commented out by default because it needs a `MGMT_NET` variable. Set `HOME_NET` before
  enabling. Validated with `suricata -T` (exit 0).
- `detection/hunt_queries.md` — Splunk / KQL / EQL hunt queries for the same behaviours.
- `check_exposure.py` — **read-only** exposure check:
  - `--inventory asset.csv` — flags gateways in known-affected ranges (FortiWeb version
    ranges from the NVD record; ASA/FTD/ICS/BIG-IP-APM flagged for confirmation since the
    public records give no version boundary) that are internet-exposed.
  - default — read-only local listener scan (wildcard-bound services).
  - `--probe-file urls.txt` — opt-in; one benign unauthenticated GET per URL to see whether
    an admin path is reachable from where you run it. **Only point this at systems you own
    or operate.** No brute force, no traversal payloads, nothing destructive.
  - Exit codes: 0 clean, 1 findings, 2 usage error.
- `samples/asset_inventory_sample.csv` — fake sample inventory for tests.
- `tests/test_check_exposure.py` — offline unit tests (mocked HTTP; no network contact).

## Usage

```
python3 -m unittest discover -s tests          # 18 tests, all offline
python3 check_exposure.py --inventory samples/asset_inventory_sample.csv
sigma check detection/edge_gateway_admin_persistence.yml   # needs pySigma installed
suricata -T -l /tmp -S detection/suricata-edge-gateway.rules \
    --set HOME_NET='[10.0.0.0/8]' --set EXTERNAL_NET='!$HOME_NET'
# to exercise the commented-out mgmt-VLAN rule, uncomment it and add --set MGMT_NET='192.168.99.0/24'
```

## Limitations (read before trusting output)

- The watch-list version ranges are only verified for FortiWeb (NVD record). ASA/FTD,
  Ivanti ICS and BIG-IP APM entries are wildcard "flag and confirm" because the records I
  saw do not publish version boundaries.
- Sigma rules use generic field names (`event_type`, `action`, `target_role`, ...); map them
  to your device log schema before deploying.
- Suricata rules match behaviour shapes; expect tuning. Rule 8100003 keys on scriptable
  user agents to cut false positives.
- `check_exposure.py` inventory results are only as good as your CSV; it cannot tell you a
  device is patched, only that its recorded version is in a risky range.