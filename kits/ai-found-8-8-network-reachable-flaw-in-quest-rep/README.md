# ZDI-CAN-34047 — Quest CVSS 8.8 network-reachable flaw (AI-found, unpatched)

**Threat:** ZDI upcoming advisory (reported 2026-12-04). Vendor: Quest. CVSS 8.8. Discovered by an AI model (Opus 4.8). Deadline for public disclosure 2027-04-03. No public details, CVE, PoC or IOCs yet.

**Who is exposed:** any environment running a Quest product/service that is reachable over the network. No affected-version list exists yet — assume risk.

**Files:**
- `check_exposure.sh` — read-only check of THIS machine: installed Quest-ish packages, network-listening sockets, risky config. Prints verdict.
- `mitigate.sh` — dry-run by default hardening steps (firewall/bind-address guidance). `--apply` prints the exact commands but does NOT run them silently.
- `detection/*.yml` (Sigma), `detection/*.yar` (YARA), `detection/*.rules` (Suricata/Snort syntax) — defensive detection ideas. Signatures are heuristic because no IOCs exist; treat as starting points, not confirmed detections.
- `hunt.md` — Splunk/KQL/grep hunt queries.
