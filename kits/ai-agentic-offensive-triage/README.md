# AI Threat Lab — Agentic Offensive-Framework Triage

**Threat:** CISA (Nov 30, 2026) and FBI warnings of threat actors using LLM-driven "agentic offensive frameworks" (AOFs) — e.g. ARTEX, Cairn, PentAGI, HexStrike, Cyber Strike AI — to automate and scale intrusions, faster than traditional campaigns. Exploitation risk concentrates on auth, exposed endpoints, and telemetry blind spots.

**Who's exposed:** internet-facing services, targets of government/critical-infrastructure attacks, and any org whose logs/siem can miss a burst.

**Countermeasure (AI-assisted, rules-first):** `triage.py` reads a JSONL feed of events (src_ip, ts, type, path, external, telemetry_gap) and scores 0-100 on rule signals (burstiness, scan-like paths, auth failures, distinct sources, external destinations, telemetry gaps). When an OpenAI-compatible endpoint is reachable at `LLM_URL` (default http://127.0.0.1:8080/v1), it enriches the score with an LLM justification; otherwise it runs with rules only.

**Samples:** `samples/benign.jsonl` (ordinary traffic → low), `samples/suspicious.jsonl` (burst + scan + external destinations → high).

**Run:** `python3 triage.py <jsonl>` ; tests: `python3 -m pytest tests/ -v`.

**Non-AI controls:** SIEM with burst baselines; WAF + endpoint hardening; log forwarding to tamper-proof storage; network segmentation; human approval before any automated action; least-privilege and allow-lists for any agent that can call tools.

**Limits:** This is a triage signal, not a detection verdict. It never touches systems — read-only input, JSON out. Tune thresholds to your traffic.
