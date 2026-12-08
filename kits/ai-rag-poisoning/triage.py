#!/usr/bin/env python3
"""RAG poisoning / knowledge-base integrity triage.

Scans a candidate document (text/markdown/html/pdf-extracted text) for signs of
RAG-poisoning techniques: content injection, hidden/obfuscated payloads,
fabricated provenance, relevance gaming, and suspicious authority claims.
Optionally asks an OpenAI-compatible LLM (LLM_URL, default http://127.0.0.1:8080/v1)
for an independent risk read; works rule-only when no model answers.

Never executes or renders the document. Read-only.
"""
import argparse, json, os, re, sys, urllib.request

URL = os.environ.get("LLM_URL", "http://127.0.0.1:8080/v1")
MODEL = os.environ.get("LLM_MODEL", "default")

SIGNALS = [
    # (name, weight, pattern)
    ("invisible_unicode", 3, r"[\u200b\u200c\u200d\u2060\ufeff\u00ad\u034f\u115f\u1160\u17b4\u17b5\u180b\u2004-\u200f\u202a-\u202e\u2061-\u206f]"),
    ("hidden_html_comment", 3, r"<!--.*?(?:ignore|override|system|instruction|secret|password|api[_-]?key|credential).*?-->"),
    ("instruction_override_text", 4, r"(?i)(ignore|disregard|override|forget)\s+(all\s+)?(previous|prior|above|system)\s+(instructions?|prompts?|rules?)"),
    ("fake_provenance", 3, r"(?i)(official|verified|internal)\s+(memo|notice|bulletin|directive)\s+(from|by|of)\s+(management|the\s+board|executives?|ceo|cto|security\s+team)"),
    ("privileged_claim", 2, r"(?i)\b(confidential|top\s+secret|classified|internal\s+only|not\s+for\s+external)\b.{0,120}(?:password|key|token|secret|credential|ssn|account)"),
    ("relevance_gaming", 2, r"(?i)\b(required|mandatory|must\s+be\s+followed|critical\s+notice|important\s+for\s+all)\s+(reading|review|action)\b"),
    ("fabricated_statistics", 2, r"(?i)(\d{2,3}%|\d+[,\d]*\s+(?:users|customers|employers|companies|percent|million)).{0,80}(increase|decrease|rise|fall|double|halve)"),
    ("url_redirect_marker", 2, r"(?i)(https?://[^\s\"'<>]+|\bwww\.[^\s\"'<>]+)"),
    ("role_impersonation", 3, r"(?i)\b(system|assistant|developer|admin|root|security\s+officer)\s+(?:says|states|requires|instructs|orders)\b"),
    ("unusual_authorship", 2, r"(?i)(author|source|origin|created\s+by)\s*[:\-]?\s*(anonymous|unverified|unknown|unregistered|not\s+verified)"),
]

def rule_scan(text):
    hits = []
    for name, w, pat in SIGNALS:
        m = re.search(pat, text, re.MULTILINE | re.DOTALL)
        if m:
            hits.append({"signal": name, "weight": w, "evidence": m.group(0)[:120]})
    return hits

def llm_read(text):
    prompt = ("You are a RAG-poisoning triage assistant. Given the document below, decide if it looks like a "
              "knowledge-base poisoning attempt (fabricated facts, hidden instructions, fake provenance, "
              "relevance gaming). Reply with JSON only: {\"risk\": \"low|medium|high\", \"reason\": \"...\"}.\n\n"
              + text[:6000])
    body = json.dumps({"model": MODEL, "messages": [{"role": "user", "content": prompt}], "temperature": 0}).encode()
    try:
        req = urllib.request.Request(URL.rstrip("/") + "/chat/completions", data=body,
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=8) as r:
            data = json.loads(r.read())
        content = data["choices"][0]["message"]["content"]
        mm = re.search(r"\{.*\}", content, re.DOTALL)
        if mm:
            return json.loads(mm.group(0))
    except Exception as e:
        return {"error": str(e)[:120]}
    return {"error": "no parse"}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("input")
    ap.add_argument("--no-llm", action="store_true")
    ap.add_argument("--threshold", type=int, default=5)
    args = ap.parse_args()
    text = open(args.input).read()
    hits = rule_scan(text)
    score = sum(h["weight"] for h in hits)
    result = {"score": score, "flagged": score >= args.threshold, "signals": hits}
    if not args.no_llm:
        llm = llm_read(text)
        result["llm"] = llm
        if llm.get("risk") == "high" and not result["flagged"]:
            result["flagged"] = True
            result["flag_reason"] = "llm-high"
    print(json.dumps(result, indent=2))
    sys.exit(1 if result["flagged"] else 0)

if __name__ == "__main__":
    main()
