# AI Voice-Clone & BEC Call Triage Kit

Triage transcripts of suspicious calls/texts for the social-engineering patterns
used in AI voice-clone fraud and business email compromise (BEC), with a
pluggable LLM assist and a rules-only fallback.

## The threat

Consumer-grade voice cloning plus AI voice conversion turns a few seconds of
public audio (earnings calls, podcasts, conference talks, social media) into a
usable impersonation of an executive. Attackers pair it with open-source-intel
context ("I'm stuck in meetings, handle the invoice") so the call sounds like
the real person under plausible pressure. The goal is almost always a payment,
a credential, or a channel switch that removes the victim's ability to verify.

Confirmed real cases and official warnings (from public sources I read):

- **FBI / IC3 PSA I-051525-PSA, May 15, 2025** (read directly at
  ic3.gov/PSA/2025/PSA250515): since April 2025, actors impersonated senior US
  officials with smishing texts and **AI-generated voice messages** to build
  rapport, then sent links "to transition to a separate messaging platform".
  The stated goal is access to officials' accounts to pivot to more officials.
  This is voice-clone fraud used as an account-compromise and lateral-movement
  vector, not just a one-off wire scam.
- **Arup deepfake video-call fraud, reported 2024**: a finance employee at the
  engineering firm Arup was reportedly walked through ~HK$200M (~$25M) in
  transfers in a video conference where participants were deepfaked. I saw
  this in secondary reporting (e.g. sigilith.com write-up), not a primary
  vendor/FBI filing — treat specifics as reported, not verified by me.
- **NIST, Dec 2026**: NIST announced an effort to help distinguish deepfakes
  from real evidence (nist.gov news, Dec 2026). Detection research is still
  early; process controls (below) remain the primary defense.
- MITRE ATLAS documents AI-related adversary techniques broadly; voice cloning
  maps to its AI-enabled social-engineering material (atlas.mitre.org).

## Who is exposed

- Anyone who can be reached by phone/video by someone claiming to be internal:
  finance/AP staff, helpdesks, executives' assistants, small-business owners.
- Organizations where a single voice or "the CEO said so" is treated as
  authorization for a payment or account change.
- Public officials and their contacts (the FBI PSA's target set).

## The countermeasure

`triage.py` takes a transcript (call notes, voicemail text, SMS, chat log) and:

1. Runs 9 rule families tuned to voice-clone/BEC call scripts: manufactured
   urgency, payment instructions, verification-skip requests, channel switches
   to unverified platforms, pre-loaded private context, concealment requests,
   credential/MFA/remote-access requests, and voice-as-proof phrasing.
2. Assigns risk LOW → CRITICAL from the worst finding, with concrete actions
   (hang up, out-of-band callback on a number you already have, bank recall,
   SOC report, colleague correlation).
3. **Optional AI pass**: if `LLM_URL` (default `http://127.0.0.1:8080/v1`,
   OpenAI-compatible `/chat/completions`) answers, the model adds a semantic
   verdict (`benign` / `suspicious` / `likely_fraud`) plus reasoning. If the
   endpoint is down, the tool says `llm_used: false` and still returns the
   rule-based risk and actions. Model name via `LLM_MODEL` (default `local`).

### Run it

```bash
cd kits/ai-voice-clone-bec-triage
python3 triage.py samples/voiceclone_urgent_transfer.txt   # markdown report
python3 triage.py --dir samples/ --json                    # batch, JSON
python3 triage.py --transcript "..."                       # inline text
python3 test_triage.py                                     # offline tests
```

Exit codes: 0 = all LOW, 1 = a MEDIUM, 2 = a HIGH/CRITICAL. Useful for piping
call-desk intake into a ticketing system.

No dependencies beyond the Python 3 standard library; no network calls unless
`LLM_URL` is reachable.

## Test results (2026-12-27, this machine, offline rules-only mode)

`python3 test_triage.py` → **ALL TESTS PASSED**, exit 0:

- 3 malicious samples (voice-clone urgent transfer, senior-official smishing
  modeled on the FBI PSA, helpdesk MFA-bypass call) → CRITICAL, expected rule
  ids fired; exit code 2.
- 2 benign samples: normal work request → LOW, no findings, exit code 0;
  routine vendor email → MEDIUM with one `R-CONTACT-SWAP` flag (an
  informational "contact number changed" note) and exit code 1. Neither gets
  escalation actions.
- `--json` output parses; `rule_scan` unit check passes.

Samples are fictional transcripts I wrote; none contain real people, numbers
or links (defanged `hxxps://…[.]icu` only).

## Non-AI controls that matter more than detection

- **Voice is not an authentication factor.** No payment, account change or
  credential action on the basis of a voice or video call alone. Require a
  second factor out-of-band: callback on a number from your directory, an
  in-person confirm, or an in-tool approval flow.
- **Pre-agreed code words** for family/exec-assistant "voice emergency" calls.
- **Payment change policy**: any change of bank details or vendor contact
  number requires verbal confirmation through a channel not included in the
  request, plus a callback to the known contact.
- **Least privilege**: AP/finance staff should not be able to be pressured
  into single-person approvals; enforce dual approval and anomaly alerts on
  new-payee + first-payment combinations.
- **Call filtering / carrier controls**: block or flag international and
  spoofed-number calls to finance roles; disable "answer from any number"
  habits in helpdesks.
- **Report channels**: get transcripts to the SOC fast; the same script across
  colleagues means a campaign, per the FBI PSA's multi-target pattern.

## Known limits

- Rules catch English phrasing patterns; translation, heavy slang or pure
  audio (no transcript) are out of scope — this triages text, not audio.
- Low-severity false positives happen by design (e.g. an "urgent" mention);
  the tool advises verification, it never blocks.
- The LLM pass is advisory only; risk level comes from rules regardless.