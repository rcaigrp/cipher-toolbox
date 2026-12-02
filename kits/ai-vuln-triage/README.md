# AI-assisted vulnerability-evidence triage
Threat: AI-driven automated vulnerability discovery (LLM agents finding/validating CVEs) is flooding the feed with low-signal reports and possibly hallucinated advisories; humans triage too slowly and inconsistently.
This kit triages a vulnerability report (from a feed or advisory page) with rules plus an optional OpenAI-compatible LLM (LLM_URL, default http://127.0.0.1:8080/v1). Rules-only output always works.

Use:
  python3 triage.py <report.txt>
  python3 test_triage.py

It prints severity hint, score, signals. It does NOT exploit or attack anything.

Non-AI controls: verify every finding against official records (CVE/CISA KEV), human approval before escalation, feed allow-lists, and never act on triage alone.
