#!/usr/bin/env python3
"""Voice-clone / BEC call triage for security teams.

Analyzes a call or message transcript (as text) for the social-engineering
patterns typical of voice-clone fraud and business email compromise, and
scores it. The AI part is pluggable: if LLM_URL (default
http://127.0.0.1:8080/v1) answers an OpenAI-compatible /chat/completions
endpoint, the model adds a semantic verdict; otherwise the tool still works
on rules alone and says so.

Defensive use only: triage of incidents you already received. It never
places calls or sends messages.

Usage:
    python3 triage.py samples/urgent_transfer.txt
    python3 triage.py --transcript "..." --json
    python3 triage.py --dir samples/           # scan a folder of transcripts
Exit codes: 0 = all LOW, 1 = at least one MEDIUM, 2 = at least one HIGH/CRITICAL, 3 = error.
"""

import argparse
import json
import os
import re
import sys
import urllib.request

# ---------------------------------------------------------------- rules ----
# Each rule: (id, human name, severity, [patterns], explanation)
RULES = [
    ("R-URGENCY", "Manufactured urgency / time pressure", "HIGH",
     [r"\b(right now|immediately|asap|within the hour|before (the )?(close|bank opens))\b",
      r"\bcan'?t (talk|go into detail)\b", r"\bdo not (tell|mention|discuss)\b",
      r"\burgently need\b"],
     "Pressure and secrecy are the core of vishing: victims under time pressure skip verification."),
    ("R-MONEY", "Payment / transfer / gift-card instruction", "CRITICAL",
     [r"\b(wire|transfer|send|move)\b[^.]{0,40}\b(funds|money|payment|invoice)\b",
      r"\bgift ?cards?\b", r"\b(urgently )?need (this |it )?(by|before)\b[^.]{0,30}\b(pay|vendor)\b",
      r"\baccount number\b.{0,60}\b(transfer|move)\b",
      r"\bwire\b[^.]{0,30}\b(funds|money|payment)\b"],
     "Voice-clone and BEC fraud almost always ends in a payment. Treat any in-call payment request as hostile until verified."),
    ("R-VERIFY-SKIP", "Asked to skip or bypass verification / approvals", "CRITICAL",
     [r"\bskip\b.{0,30}\b(process|steps?|verification|approvals?)\b",
      r"\b(this time\b.{0,40}(exception|only))\b", r"\bno need to (cc|loop in|confirm)\b",
      r"\bconfidential\b.{0,40}\b(handle|deal)\b.{0,30}\bmyself\b",
      r"\bdo ?n'?t (loop in|tell|involve)\b[^.]{0,40}\b(finance|legal|procurement|your manager)\b"],
     "Legitimate approvals have a second person or system check. Being told to bypass it is the attack."),
    ("R-CHANNEL", "Channel switch away from verified contact", "HIGH",
     [r"\blet'?s (move|continue|switch) (to|over)\b.{0,30}\b(whatsapp|signal|telegram|text|sms)\b",
      r"\b(message|text|contact|reach) me (back )?(on|at)\b",
      r"\b(text|message|call) me (on|at)\b", r"\bnew (number|phone|contact)\b",
      r"\bthis (is my )?(new|personal) (phone|number|line)\b"],
     "FBI PSA I-051525-PSA (May 2025) documents actors moving targets to messaging platforms after AI voice messages. Channel switches break your ability to verify the caller."),
    ("R-CONTACT-SWAP", "Vendor/contact number changed; new number given for urgent use", "MEDIUM",
     [r"\b(new|changed|different)\b[^.]{0,30}\b(phone|phone number|contact|number)\b",
      r"\bcontact\b[^.]{0,20}\bchanged\b",
      r"\buse this (new )?(number|phone|contact)\b"],
     "Vendor/BEC fraud often starts with 'our contact changed, use this new number' so later fraud calls appear to come from the vendor."),
    ("R-OVERSHARED", "Attacker already knows private context", "MEDIUM",
     [r"\byour (boss|manager|ceo|cfo)\b.{0,40}\b(told|asked) me\b",
      r"\bwe (just )?(closed|signed|won)\b.{0,30}\b(the )?(deal|contract)\b",
      r"\bI'?m (stuck|in a meeting|driving)\b"],
     "Small talk that pre-loads plausible context is classic impersonation setup; real callers rarely need it to ask for money."),
    ("R-SECRECY", "Active concealment", "HIGH",
     [r"\bkeep this (between us|quiet|off record)\b",
      r"\b(hush|hush-hush|off the record|don'?t put (this|it) (in|on)\b)",
      r"\bdelete\b.{0,20}\b(this )?(message|thread|email)\b",
      r"\bsecret(ly)?\b.{0,40}\b(hire|project|pay)\b"],
     "Secrecy requests protect the fraud from the very people who would verify it."),
    ("R-CRED", "Credential / MFA / account access request", "CRITICAL",
     [r"\b(read me|give me)\b.{0,30}\b(otp|code|passcode|pin|password)\b",
      r"\b(turn off|disable|suspend)\b.{0,30}\b(mfa|2fa|two[- ]factor)\b",
      r"\bclick (this link|the link)\b.{0,40}\b(to (reset|verify|log ?in))\b",
      r"\b(remote (access|desktop)|anydesk|teamviewer)\b.{0,30}\b(install|run|download)\b"],
     "Nobody legitimate asks for OTPs, asks you to disable MFA over a call, or installs remote access on request."),
    ("R-BIOMETRIC", "Voice-based identity used as proof", "MEDIUM",
     [r"\b(it'?s me|this is)\b.{0,20}\b(your|the)\b.{0,20}\b(voice)\b",
      r"\bcan you hear (me|how my voice sounds)\b",
      r"\byou know my voice\b",
      r"\b(as always|you know me|your trusted)\b.{0,30}\b(manager|assistant|colleague|ceo)\b"],
     "Voice is not an authentication factor. Pre-loaded familiarity ('you know me') is how cloners open the call."),
]

SEVERITY_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


def rule_scan(text):
    findings = []
    lowered = text.lower()
    for rid, name, sev, patterns, why in RULES:
        hits = []
        for pat in patterns:
            m = re.search(pat, lowered)
            if m:
                hits.append(m.group(0).strip())
        if hits:
            findings.append({"id": rid, "name": name, "severity": sev,
                             "why": why, "evidence": hits[:3]})
    return findings


# ------------------------------------------------------------------ LLM ----

def llm_verdict(text, findings):
    """Optional semantic pass via an OpenAI-compatible endpoint.
    Returns (verdict_dict, used_llm_bool). Never raises."""
    url = os.environ.get("LLM_URL", "http://127.0.0.1:8080/v1").rstrip("/")
    prompt = (
        "You are a fraud-triage assistant for a corporate security team. "
        "You are analyzing a transcript of a phone call or message that a "
        "reporter suspects may be voice-clone fraud or business email "
        "compromise. Rules already flagged: "
        + ", ".join(f["id"] for f in findings) + ".\n\n"
        "Transcript:\n---\n" + text[:8000] + "\n---\n\n"
        "Reply in JSON with keys: verdict (benign|suspicious|likely_fraud), "
        "confidence (0-1), reasoning (one or two sentences), "
        "recommended_action (one sentence)."
    )
    body = json.dumps({
        "model": os.environ.get("LLM_MODEL", "local"),
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0,
    }).encode()
    try:
        req = urllib.request.Request(
            url + "/chat/completions", data=body,
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=20) as r:
            data = json.load(r)
        content = data["choices"][0]["message"]["content"]
        # tolerate code fences around JSON
        content = re.sub(r"^```(json)?|```$", "", content.strip(), flags=re.M).strip()
        return json.loads(content), True
    except Exception as exc:  # noqa: BLE001 - fallback is by design
        return {"verdict": "unavailable", "reason": str(exc)}, False


# ---------------------------------------------------------------- report ----

def analyze(text, source):
    findings = rule_scan(text)
    worst = max((SEVERITY_ORDER[f["severity"]] for f in findings), default=0)
    if not findings:
        level = "LOW"
    elif worst >= 3:
        level = "CRITICAL"
    elif worst == 2:
        level = "HIGH"
    else:
        level = "MEDIUM"
    verdict, used_llm = llm_verdict(text, findings)
    return {
        "source": source,
        "risk": level,
        "findings": findings,
        "llm": verdict,
        "llm_used": used_llm,
        "actions": recommended_actions(level, findings),
    }


def recommended_actions(level, findings):
    ids = {f["id"] for f in findings}
    actions = []
    if level in ("HIGH", "CRITICAL"):
        actions.append("HANG UP / stop the conversation. Do NOT act on anything asked in it.")
        if "R-CRED" in ids or "R-CHANNEL" in ids:
            actions.append("Report to SOC immediately; rotate any credentials, OTPs or sessions involved.")
        if "R-MONEY" in ids or "R-VERIFY-SKIP" in ids:
            actions.append("If any payment was started, contact the bank's verified number and ask for a recall/freeze.")
        actions.append("Verify out-of-band: call the person back on a number you already have, or confirm in person. Never the number/channel they gave you.")
        actions.append("Check whether colleagues received the same call/text (same script = campaign).")
    elif level == "MEDIUM":
        actions.append("Treat as suspicious: verify identity out-of-band before acting on any request.")
        actions.append("Keep the transcript; report to SOC for correlation.")
    else:
        actions.append("No manipulation patterns matched. Keep the transcript if the context was unusual.")
    return actions


def render_markdown(report):
    lines = [f"# Triage report: {report['source']}",
             f"Risk: **{report['risk']}**  |  LLM assist: {'yes' if report['llm_used'] else 'no (rules only)'}", ""]
    if report["findings"]:
        lines.append("## Rule findings")
        for f in report["findings"]:
            lines.append(f"- **{f['id']} ({f['severity']})** {f['name']}")
            lines.append(f"  - why: {f['why']}")
            lines.append(f"  - evidence: {f['evidence']}")
    else:
        lines.append("No rule patterns matched.")
    lines.append("")
    lines.append("## LLM verdict")
    lines.append("```json")
    lines.append(json.dumps(report["llm"], indent=2))
    lines.append("```")
    lines.append("")
    lines.append("## Actions")
    for a in report["actions"]:
        lines.append(f"- {a}")
    return "\n".join(lines)


def exit_code(report):
    if report["risk"] in ("HIGH", "CRITICAL"):
        return 2
    if report["risk"] == "MEDIUM":
        return 1
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("paths", nargs="*", help="transcript file(s)")
    ap.add_argument("--dir", help="folder of transcript files to scan")
    ap.add_argument("--transcript", help="inline transcript text")
    ap.add_argument("--json", action="store_true", help="JSON output")
    args = ap.parse_args(argv)

    jobs = []
    if args.transcript:
        jobs.append(("inline", args.transcript))
    if args.dir:
        if not os.path.isdir(args.dir):
            print(f"error: --dir {args.dir} is not a directory", file=sys.stderr)
            return 3
        for name in sorted(os.listdir(args.dir)):
            p = os.path.join(args.dir, name)
            if os.path.isfile(p):
                with open(p, encoding="utf-8", errors="replace") as fh:
                    jobs.append((name, fh.read()))
    for p in args.paths:
        if not os.path.isfile(p):
            print(f"error: no such transcript file: {p}", file=sys.stderr)
            return 3
        with open(p, encoding="utf-8", errors="replace") as fh:
            jobs.append((p, fh.read()))
    if not jobs:
        ap.error("give a file, --transcript or --dir")

    reports = [analyze(text, src) for src, text in jobs]
    if args.json:
        print(json.dumps(reports if len(reports) > 1 else reports[0], indent=2))
    else:
        print("\n\n".join(render_markdown(r) for r in reports))
    worst = max((exit_code(r) for r in reports), default=0)
    return worst


if __name__ == "__main__":
    sys.exit(main())