# Voice / Deepfake Fraud Triage Kit

Threat: AI voice cloning and deepfake video/email used to impersonate executives, family, or vendors
to move money or seize access. Real cases (2024-2026): the Arup Hong Kong CFO video-call scam (~USD 25M,
Feb 2024), AI-written phishing, FBI-reported AI voice scam losses ~$893M in 2025, and contact-center
deepfake impersonation campaigns. Only the public figures are cited here; always verify current numbers.

Countermeasure: `triage.py` scans inbound transcripts/messages/requests for fraud signals (impersonation,
urgency, secrecy, gift-card/wire/credential requests, voice/video claims). An optional OpenAI-compatible
LLM (LLM_URL, default http://127.0.0.1:8080/v1) adds a verdict; rules alone work offline.

Non-AI controls: out-of-band verification for payment changes (callback to known number), callback allow-lists,
human approval for any new-account/wire, recording + review, least privilege for agent tool-use.

Usage:
  python3 triage.py --input sample-inputs/benign.txt
  LLM_URL=http://127.0.0.1:8080/v1 python3 triage.py --input sample-inputs/malicious.txt
  python3 tests/test_triage.py
