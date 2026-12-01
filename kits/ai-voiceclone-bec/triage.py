#!/usr/bin/env python3
"""AI voice-clone / deepfake BEC triage (defensive).

Flags suspicious request patterns in an inbound message/call context:
  urgency + authority + payment/wire change + verification-bypass.
LLM is optional (LLM_URL, OpenAI-compatible); rule-based mode works alone.
"""
import argparse, json, os, re, sys, urllib.request

RULES = [
    ("urgency_pressure", r"(urgent|immediately|asap|right now|beg|drop what|before (end of day|tonight|close)|act now)"),
    ("authority_impersonation", r"(ceo|cfo|chief|president|director|this is my (boss|manager|ceo|cfo))"),
    ("financial_action", r"(wire|payment|invoice|remit|transfer|purchase|pay (me|us|them)|send funds)"),
    ("verification_bypass", r"(do not (verify|check|confirm|call)|don.t call|skip (the )?(verification|callback|approval)|impersonat|already approved)"),
    ("new_payee", r"(new (account|payee|vendor|bank|details)|changed (the )?(account|bank|details|payee)|updated (the )?(account|details|bank))"),
    ("secrecy", r"(keep (this|it) (confidential|between us|quiet)|don.t tell|no need to tell)"),
]

def rule_flags(text):
    t = text.lower()
    return [name for name, pat in RULES if re.search(pat, t)]

def llm_score(text):
    url = os.environ.get("LLM_URL", "http://127.0.0.1:8080/v1")
    prompt = ("You are a fraud triage assistant. Classify this inbound request as "
              "benign or suspicious for AI voice-clone/deepfake BEC. Reply JSON: "
              '{"label":"benign|suspicious","confidence":0-1,"reason":"..."}\n'
              f"Request: {text}")
    body = json.dumps({"model": os.environ.get("LLM_MODEL", "local"),
                       "messages": [{"role": "user", "content": prompt}],
                       "max_tokens": 200}).encode()
    try:
        req = urllib.request.Request(url.rstrip("/") + "/chat/completions", data=body,
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            data = json.load(r)
        out = data["choices"][0]["message"]["content"]
        m = re.search(r"\{.*\}", out, re.S)
        if m:
            return json.loads(m.group(0))
    except Exception as e:
        return {"label": "unavailable", "confidence": 0.0, "reason": str(e)[:120]}
    return {"label": "unavailable", "confidence": 0.0, "reason": "no JSON in response"}

def verdict(flags, llm):
    score = len(flags)
    suspicious_llm = llm.get("label") == "suspicious"
    if score >= 3 or (suspicious_llm and llm.get("confidence", 0) >= 0.6):
        return "SUSPICIOUS"
    if score >= 2 or (suspicious_llm and llm.get("confidence", 0) >= 0.4):
        return "REVIEW"
    return "LOW"

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--text", required=True)
    ap.add_argument("--no-llm", action="store_true")
    args = ap.parse_args()
    flags = rule_flags(args.text)
    llm = {"label": "unavailable", "confidence": 0.0, "reason": "disabled"} if args.no_llm else llm_score(args.text)
    v = verdict(flags, llm)
    print(json.dumps({"verdict": v, "rule_flags": flags, "llm": llm}))
    sys.exit(1 if v == "SUSPICIOUS" else 0)

if __name__ == "__main__":
    main()
