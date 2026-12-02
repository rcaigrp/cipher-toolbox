# AI-assisted phishing triage

Threat: AI-written phishing (perfect grammar, personalized lures, scale).
Triage script scores an email and flags phishing/suspicious/benign.

## How it works
- Rule-based scoring (urgency, credential lure, links, reward lure, deadlines, impersonal greetings, suspicious-looking domains, CTA, social pressure).
- Optional LLM (OpenAI-compatible endpoint via `LLM_URL`, default http://127.0.0.1:8080/v1) for final verdict. Works with rules alone when no model answers.

## Run
    python3 triage.py "email text here"
    echo "text" | python3 triage.py -
    python3 tests/test_triage.py

## Non-AI controls
Allow/deny lists, SPF/DKIM/DMARC, attachment sandboxing, human approval for outbound actions, least privilege.
