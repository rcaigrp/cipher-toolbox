# AI-powered automated abuse triage

Threat: Attackers use AI to generate templated, high-volume abusive traffic or
abuse reports at scale (e.g., the American Bar Association describing "a high
volume of AI-powered malicious activity" leaving its website offline ~10 days;
"vibe hacking" lowers the bar for tinkerers and attackers). Distinguishing
AI-driven automated abuse from ordinary traffic manually is slow and error-prone.

Countermeasure: a triage script. Given a batch of alerts/requests (JSON lines or
CSV), it scores them for AI-driven automation patterns and flags
high-confidence anomalies for human review, with an optional local LLM
(OpenAI-compatible endpoint via LLM_URL, default http://127.0.0.1:8080/v1) for
a final verdict. Works with rules alone when no model answers.

Defensive only: input is read, never executed.

## Run
    python3 triage.py sample_input.jsonl
    python3 tests/test_triage.py

Sample inputs (benign + suspicious-looking) are included.

## Non-AI controls
Rate limiting, WAF/bot management, CAPTCHA, throttling, anomaly monitoring,
human review of flagged events, escalation runbook.
