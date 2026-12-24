# ai-fake-candidate-guard — LLM-assisted triage for fake / AI-impersonated job candidates

Defensive only. It reads text you paste or point it at (interview transcripts,
recruiter notes, take-home submissions) and produces a **risk read + verification
tasks**. It never contacts candidates, never deceives anyone, never runs anything
it reads.

## Why this topic

Most AI-impersonation coverage is about *outbound* fraud: a cloned voice or a
deepfake video of your CFO asking a controller to wire money. The other side of
the same coin is **inbound**: an attacker who needs *inside* access pretends to
be a person, gets hired or contractors in, and works from there.

### Real cases confirmed in tool results (this session)

* **1Password breach via a fake interview** (Dark Reading, "1Password Breach
  Illustrates the Dangers of Fake Interviews", Rob Wright, **December 21, 2026**).
  From the page text: a developer was given a **phony "live coding challenge"**;
  attackers moved from a personal device to the corporate network "in just a few
  steps"; 1Password disclosed **last month** (November 2026) that an attacker
  stole **source code and some customer data** after compromising an **employee
  GitHub account**; the actor "did not obtain customer vault" data (sentence cut
  off in what was captured — treat the exact scope as vendor-stated).
* **North Korean IT worker infiltration**, US State Dept / FBI IC3 alert
  **260731** (ic3.gov/CSA/2026/260731.pdf, listed in search results as
  "Alert to Countries, Companies, and Other Entities Regarding North Korean IT
  Workers", July 2026, with a matching state.gov release). The alert body is a
  PDF I opened but did not fully read — treat specifics as unconfirmed here.
* From the same session's search-result set: reporting that North Korean IT
  workers use **real-time deepfakes to beat hiring checks** (TechTimes,
  2026-08-02) — headline only, article not read.

### Not confirmed / unknown

* Whether 1Password's attacker used AI-generated face or voice synthesis is
  **not stated** in what I captured. The confirmed part is a fake interview /
  fake assessment leading to a compromised developer account.
* I did not confirm any figure for how many companies were hit by NK IT workers;
  the FBI alert text needs reading before quoting a number.

### The class of bug (why one CVE-style fix will not help)

The failure is not a missing patch; it is an **identity-trust assumption in a
human process**: "a person on video / a person who passed our technical screen is
who they say they are." Every step of hiring re-uses that assumption:

| Step | What it proves | What it does not prove |
|---|---|---|
| Resume + screening call | self-report | nothing about the person |
| Live coding / take-home | can solve a task | that the solver is the applicant |
| Video interview | a face/voice on screen | that face is that person (or a person) |
| Offer + onboarding | an accepted package | access scoping (usually over-scoped on day 1) |
| First week | — | device trust, SSO scope, repo scope |

An AI-generated persona attacks **all five rows at once** and is cheaper to
produce than a real contractor network. So the defense must be class-wide:
verify out-of-band, minimise day-one access, and watch the first 30 days.

## Who is exposed

* Any company that hires remotely, contracts contractors, or uses staffing
  agencies — especially security vendors, crypto/wallet firms, and anything with
  source code and cloud credentials in a developer's hands.
* Recruiting teams and hiring managers who run take-homes on **personal
  machines** and hand out "assessment" repos or links.
* SOC/IT that onboard contractors quickly (day-one VPN + SSO + repo access).
* Also the downstream risk: a fake candidate who lands inside becomes a
  persistence and supply-chain position (see `kits/ai-agent-supply-chain/`,
  `kits/ai-coding-agent-rulescan/` — a planted contributor or a planted
  `AGENTS.md`/`.cursorrules` is the natural follow-on).

## The countermeasure

`guard.py` turns the raw material you already have into a scored triage record:

1. **Parse** one or more candidates from JSON, or from Markdown/CSV-ish blocks
   (`key: value`, blank line between candidates). Fields it understands:
   `name, role, source, video_interview, camera_off, profile_photo, audio_quality,
   interview_notes, take_home, github, email_domain, refs_verified, background_check,
   location, request`.
2. **Score** with transparent rules (no model needed): missing/odd video, photo
   mismatches, muffled or studio-clean audio, take-home submitted from a fresh or
   mismatched account, email domain vs claimed location vs stated availability,
   unverifiable references, request for early high-privilege access, recruiter
   pressure to waive a step. Each finding carries a weight and a reason.
3. **AI layer (pluggable)**: if an OpenAI-compatible endpoint answers at
   `LLM_URL` (default `http://127.0.0.1:8080/v1`), the candidate record is sent
   for a short JSON risk read (verdict, confidence, likely impersonation vector,
   recommended out-of-band checks). If the model is unreachable, slow, or returns
   junk, the tool **falls back to rules only** and says so in the output.
4. **Output**: per-candidate score/level (`INFO`, `REVIEW`, `HIGH`), findings,
   a generated **verification task list** (what to check out-of-band and by whom),
   and JSON/markdown output for your ticket system. Exit code 1 if anything is
   `HIGH`.

The AI is an advisor, not an oracle: the score never depends on the model being
up, and the model never sees more than the record you gave it.

## How to run

```bash
cd kits/ai-fake-candidate-guard
python3 guard.py samples/candidates.json          # rules + LLM if available
python3 guard.py samples/candidates.md --no-llm   # rules only
python3 guard.py samples/candidates.json --json out.json
python3 guard.py samples/candidates.json --format md -o report.md
python3 test_guard.py                             # self-test (rules + fallback)
```

Environment: `LLM_URL` (default `http://127.0.0.1:8080/v1`), `LLM_MODEL`
(default `local-model`), `LLM_TIMEOUT` (default 20). Python 3.8+, standard
library only — no packages, no venv needed.

Samples in `samples/` are **invented test data** (fake names, fake domains,
fake transcripts). They are not real people and not real incidents.

## Non-AI controls that matter more than any detector

1. **Out-of-band identity verification** on every hire: a scheduled video call
   with a second interviewer, a callback to a number you found independently, and
   a government-ID + liveness check done by a trusted verifier, not the recruiter
   who is under quota pressure.
2. **Assessment hygiene**: never run take-homes on the candidate's machine with
   your tooling; use a sandboxed, throwaway environment with no live secrets and
   no access to your repos. Publish the exact assessment URL and treat any
   "I got a different link" as an incident.
3. **Least privilege on day one**: contractor accounts get no production, no
   customer data, no prod credentials; repo access scoped to the task; SSO and
   VPN behind short-lived, approved grants. The 1Password path (personal device →
   network → employee account) is short because day-one access was broad.
4. **Device trust + phishing-resistant MFA**: no conditional access that accepts
   "managed-ish" personal devices; require attested/compliant devices for
   anything that can touch source code.
5. **30-day behaviour monitoring for new joiners**: odd hours, impossible travel,
   new device + new repo access, mass clones, new SSH keys, GitHub account
   changes. This is where a planted insider is caught, not in the interview.
6. **Human approval for exceptions**: waiving a background check, skipping a
   step, or "urgent start date" needs a named second approver.
7. **Report**: suspected fake candidates go to law enforcement / your national
   NCSC (in the US, the FBI alert above is the channel), not just to an internal
   ticket.

## Limits

* Text triage cannot see a deepfake. It flags *process* anomalies; a well-run
  operation with a good resume, good references and a clean record scores low.
* Scores are triage priors, not decisions. Never use this output to reject a
  person — use it to decide which checks to run before access.
* The LLM layer can be wrong or fooled; it is advisory only and disabled with
  `--no-llm`.
