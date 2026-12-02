# websocket-driver draft75/76 — unauth remote DoS / duplicate-message corruption (defensive kit)

## What it is
Critical unauthenticated remote DoS/corruption in websocket-driver draft75/76 handshake handling
(CVE-2026-140004 — npm < 0.8.0, CVSS 9.1; CVE-2026-140016 — Ruby gem < 0.9.0). A crafted or
duplicate-message sequence crashes the process or emits duplicate application records. The advisory
(GHSA-v36f-rjg3-3v46) includes a working payload — do NOT reproduce it outside your lab.
RFC 6455 connections are unaffected (different parser). Not in CISA KEV; no exploitation in the wild reported.

## Who is exposed
Any service using npm websocket-driver < 0.8.0 or Ruby websocket-driver < 0.9.0 with draft support reachable
from the network. Patched versions disable draft support by default (opt-in via allowDrafts / allow_drafts).

## Files
- `detection/sigma_websocket_draft_upgrade.yml` — Sigma rule for `Upgrade: websocket` lacking Sec-WebSocket-Version 13.
- `detection/yara_websocket_driver.yar` — YARA rule for draft75/76 strings in binaries/source.
- `detection/websocket_draft_handshake.rules` — Suricata/Snort alert for the suspicious handshake.
- `hunt.md` — Splunk SPL, KQL, and grep/jq hunt queries + correlation guidance.
- `check_exposure.sh` — READ-ONLY local check: installed npm/Ruby versions vs fixed versions, listeners.
- `mitigate.sh` — DRY-RUN by default; prints the hardening steps. Pass `--apply` to confirm intent (still
  does not mutate package managers or edge config automatically).

## How to use
1. Run `./check_exposure.sh` on each host. Non-zero exit => upgrade required.
2. Deploy detection rules; hunt `hunt.md` queries against proxy/app logs.
3. Apply `./mitigate.sh` steps: upgrade to npm >= 0.8.0 / Ruby >= 0.9.0, deny draft handshakes at the edge,
   do not enable draft support unless needed, alert on crashes/restarts.

## Not included
No exploit code, no payloads. Advisory payload text is quoted only as reference; never copy it into tests.
