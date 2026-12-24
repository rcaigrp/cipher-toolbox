# class-wifi-ap-stack

Defence kit for the **Wi-Fi AP-stack class**: products that run 802.11 association /
auth / SAE / WPS state machines inside vendor blobs or kernel drivers (MediaTek
`mt_wifi`, Broadcom `wl`, similar), outside the audited hostapd/mt76/mac80211 path.

Trigger: oss-security post 2026-12-12 (seclists.org/oss-sec/2026/q4/1132) reporting
WPA2/WPA3 authentication bypass, SAE key recovery and pre-auth DoS against MediaTek's
proprietary `mt_wifi` AP driver (seen on GL.iNet GL-MT6000 fw 4.11.4), published without
prior coordination.

## Contents
- `FORESIGHT.md` — the pattern, past CVEs of the class (verified via NVD/CVE.org),
  variant analysis, early-warning signs, and what to do NOW.
- `check_exposure.py` — read-only exposure check for THIS machine: wireless interfaces,
  loaded Wi-Fi modules (vendor blob vs open stack), AP daemons. Read-only; no network.
  Env overrides (`CHECK_EXPOSURE_PROC_MODULES`, `CHECK_EXPOSURE_SYS_CLASS_NET`,
  `CHECK_EXPOSURE_PROC_PID_DIR`) allow fixture-based testing.
- `detections/`
  - `sigma_wifi_ap_driver_crash.yml` — kernel oops / crash naming a Wi-Fi AP driver.
  - `sigma_wifi_auth_anomaly_burst.yml` — deauth/EAPOL/SAE burst (handshake-abuse behaviour).
  - `suricata_wifi_ap_class.rules` — behavioural rules for monitor-mode/wired-edge sensors.
  - `mt_wifi_firmware.yar` — firmware-inventory rule to find devices still shipping the blob.
  - `hunts.md` — EQL/Splunk hunt queries + inventory questions.
- `tests/test_check_exposure.py` — fixture-based tests (exit-code assertions).

## Tested
- `python3 tests/test_check_exposure.py` → `TESTS: PASS` (exit 0): clean host fixture
  exit 0, blob fixture exit 1 with `VENDOR BLOB` finding, blob+hostapd fixture exit 1
  with `AP mode active ON A VENDOR BLOB` finding; real host run exits 0 (no wireless
  interfaces on this machine; iwlwifi loaded, treated as open stack).
- Sigma files parse with PyYAML (`sigma YAML OK`).
- YARA rule compiles and functionally matches a synthetic blob-marker sample and
  not a clean sample (verified 2026-12-13 with system yara 4.2.3; the file needed
  a trailing newline to compile — fixed).
- Suricata not installed on this machine — rules not syntax-checked (`suricata -T`);
  noted as unverified in FORESIGHT.md.

Defensive only. No exploit code, no scanning, no traffic.