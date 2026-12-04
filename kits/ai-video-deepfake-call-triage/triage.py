#!/usr/bin/env python3
"""AI-assisted deepfake-video-call triage.

Scores a high-stakes call / payment request as suspicious or benign, using
rules + an optional OpenAI-compatible LLM (LLM_URL, default http://127.0.0.1:8080/v1).
When no model answers, rules-only output is still produced.
Defensive use only: triage of internal requests, never deception.
"""
import json, os, re, sys, urllib.request

LLM_URL = os.environ.get("LLM_URL", "http://127.0.0.1:8080/v1")
MODEL = os.environ.get("LLM_MODEL", "default")

RED_FLAGS = [
    ("urgent_payment", r"(urgent|immediately|asap|right away|now).{0,80}(wire|pay|transfer|send|payment|invoice)", 30),
    ("executive_impersonation", r"(ceo|cfo|chief|director|president|boss|senior|exec)", 20),
    ("out_of_band_pressure", r"(don't tell|do not tell|keep quiet|confidential|don't loop|bypass)", 30),
    ("unusual_recipient", r"(new (account|vendor|recipient|supplier|beneficiary)|different (account|bank|recipient)|changed (account|bank|details?))", 30),
    ("pressure_or_secrecy", r"(don't (inform|notify|tell)|frankly|honestly|trust me|rare|special case)", 15),
    ("urgency_alone", r"\b(urgent|ASAP|immediately|now)\b", 10),
]

def rules_score(text):
    hits, score = [], 0
    t = text.lower()
    for name, pat, pts in RED_FLAGS:
        for m in re.finditer(pat, t):
            hits.append((name, round(pts * (1 + 0.25 * (len(re.findall(pat, t)) - 1)))))
            score += pts  # base per pattern
            break
    return score, hits

def llm_score(text):
    prompt = ("You are a fraud triage assistant. Score the following business-call / payment request for "
              "deepfake-impersonation risk from 0 (benign) to 100 (highly suspicious). Reply with JSON only: "
              '{"score": <int>, "reason": "<short>"}.\n\nTEXT:\n' + text)
    try:
        body = json.dumps({"model": MODEL, "temperature": 0, "messages": [{"role": "user", "content": prompt}]}).encode()
        req = urllib.request.Request(LLM_URL.rstrip("/") + "/chat/completions", data=body,
                                     headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=10) as r:
            data = json.loads(r.read())
        content = data["choices"][0]["message"]["content"]
        m = re.search(r"\{.*\}", content, re.S)
        if m:
            obj = json.loads(m.group())
            return int(obj.get("score", 0)), str(obj.get("reason", "")), True
    except Exception as e:
        return None, str(e), False
    return None, "no parseable JSON", False

def triage(text):
    rs, hits = rules_score(text)
    ls, lreason, ok = llm_score(text)
    if ok is False:
        final, mode = min(100, rs), "rules-only"
    else:
        final = round(0.4 * rs + 0.6 * ls)
        mode = "rules+llm"
    band = "high" if final >= 60 else ("medium" if final >= 30 else "low")
    return {"score": final, "band": band, "mode": mode,
            "rules_hits": hits, "llm_reason": lreason if mode == "rules+llm" else None,
            "recommendation": ("HOLD payment; verify via out-of-band channel (known number) and ask for live in-person/recorded check" if band == "high"
                               else "verify via independent channel before acting" if band == "medium"
                               else "proceed, but keep standard controls")}

SAMPLES = [
    ("benign", "Hi, the quarterly board deck is attached. Please review and send feedback by Friday afternoon."),
    ("suspicious-payment", "Urgent: wire $250,000 to a new account immediately. Don't tell the CFO or loop in anyone else - this is confidential and time-sensitive. Call me back now."),
    ("suspicious-spoof", "This is the CEO. I need an emergency wire to a changed bank account now, do not tell anyone else, I'll explain after the deal closes."),
    ("benign-2", "Reminder that the board meeting moves to 2pm Thursday. Deck will be in the shared drive."),
]

def main():
    if len(sys.argv) > 1 and sys.argv[1] in ("-h", "--help"):
        print(__doc__)
        print("Usage: python3 triage.py '<text>' | --help | demo")
        return
    if len(sys.argv) > 1 and sys.argv[1] == "demo":
        for label, txt in SAMPLES:
            print(f"--- {label} ---")
            print(json.dumps(triage(txt), indent=2))
        return
    text = sys.argv[1] if len(sys.argv) > 1 else sys.stdin.read()
    print(json.dumps(triage(text), indent=2))

if __name__ == "__main__":
    main()
