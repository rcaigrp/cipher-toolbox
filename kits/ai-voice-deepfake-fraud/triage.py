#!/usr/bin/env python3
"""Voice / deepfake fraud triage.

Rules-based signals + optional LLM verdict (OpenAI-compatible endpoint).
"""
import argparse, json, os, re, sys
import urllib.request

SIGNALS = [
    ("impersonation", r"\b(this is|i am|it'?s|urgent|calling from)\b.*(ceo|cfo|cto|director|boss|colleague|vendor|family|friend|son|daughter|wife|husband|spouse)\b|\b(impersonat|pretend|fake|deepfake)\b"),
    ("urgency", r"\b(urgent|immediately|asap|right now|as soon as possible|before (?:the )?(?:end|close) of (?:the )?(?:day|business|office))\b"),
    ("secrecy", r"\b(keep (?:this|it) (?:to|quiet)|don'?t (?:tell|let) (?:anyone|the|your)|stay (?:quiet|silent)|between us|don'?t (?:share|discuss|mention))\b"),
    ("payment_target", r"\b(wire|gift card|giftcard|bitcoin|crypto|bank account|send money|pay (?:a|me|the)|purchase (?:gift|cards?)|new (?:bank )?account|invoice)\b"),
    ("credential_request", r"\b(password|credentials?|2fa|otp|token|login|authenticate|remote access|screen share|share your screen)\b"),
    ("voice_video_claim", r"\b(voice|call|video|recording|audio|sound|it'?s me)\b.*\b(my|voice|real|legit|genuine)\b|\b(just (?:heard|said)|this is my) (?:voice|voice)\b"),
]

def rule_signals(text):
    t = text.lower()
    hits = []
    for name, pat in SIGNALS:
        if re.search(pat, t):
            hits.append(name)
    return hits

def llm_verdict(text, url, timeout=8):
    endpoint = url.rstrip('/') + "/chat/completions"
    body = {"model": "triage", "messages": [
        {"role": "system", "content": "You are a fraud triage assistant. Classify the message as 'suspicious' or 'benign' with one short reason. Reply JSON: {\"verdict\": \"suspicious\"|\"benign\", \"reason\": \"...\"}"},
        {"role": "user", "content": text},
    ], "max_tokens": 200}
    try:
        req = urllib.request.Request(endpoint, data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read().decode())
        content = data["choices"][0]["message"]["content"]
        m = re.search(r"\{.*\}", content, re.S)
        return json.loads(m.group(0)) if m else {"verdict": "unknown", "reason": content[:200]}
    except Exception as e:
        return None

def main():
    ap = argparse.ArgumentParser(description="Voice/deepfake fraud triage")
    ap.add_argument("--input", required=True)
    ap.add_argument("--llm-url", default=os.environ.get("LLM_URL", "http://127.0.0.1:8080/v1"))
    ap.add_argument("--no-llm", action="store_true")
    args = ap.parse_args()

    text = open(args.input, errors="replace").read()
    hits = rule_signals(text)
    risk = "high" if len(hits) >= 3 else ("medium" if len(hits) >= 2 else ("low" if hits else "none"))

    out = {"input": args.input, "rule_signals": hits, "rule_risk": risk}

    if not args.no_llm:
        v = llm_verdict(text, args.llm_url)
        out["llm"] = v if v else {"verdict": "unavailable", "reason": "no model answered"}
    else:
        out["llm"] = {"verdict": "skipped"}

    # final verdict: rules drive unless LLM explicitly benign with no rule hits
    if out["llm"].get("verdict") == "benign" and not hits:
        final = "benign"
    elif hits:
        final = "suspicious"
    else:
        v = out["llm"].get("verdict")
        final = "benign" if v in ("benign", "skipped", "unavailable", None) else v
    out["final"] = final

    print(json.dumps(out, indent=2))
    return 0

if __name__ == "__main__":
    sys.exit(main())
