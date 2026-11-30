# Voice / Deepfake Fraud Triage Kit

Threat: AI voice cloning / deepfake video and email used to impersonate executives, family, or vendors
to move money or seize access. Public cases (2024-2026): the Arup HK CFO video-call scam (~USD 25M, Feb 2024),
FBI-reported AI voice-scam losses (~$893M in 2025), and contact-center deepfake impersonation campaigns.
Always verify current figures before citing.

Countermeasure: `triage.py` scans inbound transcripts/messages/requests for fraud signals (impersonation,
urgency, secrecy, payment/credential requests, voice/video claims). An optional OpenAI-compatible LLM
(endpoint from `LLM_URL`, default `http://127.0.0.1:8080/v1`) adds a verdict; rules alone work offline
(`--no-llm`).

Usage:
  python3 triage.py --input sample-inputs/benign.txt
  LLM_URL=http://127.0.0.1:8080/v1 python3 triage.py --input sample-inputs/malicious.txt
  python3 tests/test_triage.py

Output is JSON: rule_signals, rule_risk, llm verdict (or "skipped"/"unavailable"), final verdict.

Non-AI controls: out-of-band verification for payment changes (callback to a known number), callback
allow-lists, human approval for new-account/wire, recording + review, least privilege for agent tool-use.
