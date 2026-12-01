# AI voice-clone / deepfake BEC triage

**Threat:** Attackers use AI voice cloning and deepfake video to impersonate executives and pressure staff into
wire transfers or credential/data handovers. Legitimate-sounding calls/videos with urgency and authority create
high-risk payouts with minimal evidence.

**Exposure:** Finance, legal, HR and executive-assistant teams; any role that approves payments or shares data.

**Countermeasure:** `triage.py` flags inbound requests combining urgency + authority impersonation + financial
action + verification bypass + new payee + secrecy. Rules run standalone; an optional pluggable LLM (OpenAI-compatible,
`LLM_URL`, default `http://127.0.0.1:8080/v1`) adds a classification. Returns `LOW`, `REVIEW`, or `SUSPICIOUS`
(exit code 1 on SUSPICIOUS).

**Run:**
```
python3 triage.py --text "<message>"           # rule-based (default)
LLM_URL=http://127.0.0.1:8080/v1 python3 triage.py --text "<message>"
python3 test_triage.py
```

**Non-AI controls:** out-of-band callback/verification on any payment change, dual authorization, callback to a
known number (never the one in the message), out-of-band confirmation for new payees, and manager/HR sign-off for
CEO-sounding requests.

**Limits:** triage flags risk, not truth; a benign message may flag and a well-crafted attack may not. Do not act
on verdicts alone — humans must verify.
