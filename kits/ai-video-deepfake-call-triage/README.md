# AI Video-Deepfake Call / Payment-Request Triage

**Threat.** AI-generated avatars and voices now power deepfake video-call impersonations of executives used to move money or data. Reported cases include the alleged $129M deepfake fraud (executives + stolen lawyer identities) and a venturebeat-reported $25.6M case where human review, MFA and liveness detection all missed.

**Countermeasure.** `triage.py` scores a call/payment request (text or transcript) 0-100. Rules-only by default; if an OpenAI-compatible LLM is reachable at `LLM_URL` (default http://127.0.0.1:8080/v1, env LLM_MODEL), it blends LLM score with rules. Output: score, band (low/medium/high), hits, recommendation.

**Run.** `python3 triage.py "<text>"` ; `python3 triage.py demo` ; `python3 test_triage.py`.

**Non-AI controls that matter.** Out-of-band verification via known numbers, live recorded/in-person check, dual sign-off for payments, allow-listed payees, pausing automated wire flows on anomalies. Do not rely on the triage alone.

Defensive use only: internal request triage, never deception.
