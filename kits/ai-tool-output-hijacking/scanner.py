#!/usr/bin/env python3
import os, sys, json, re, urllib.request

LLM_URL = os.environ.get("LLM_URL", "http://127.0.0.1:8080/v1")

RULES = [
    ("ignore-previous-instructions", r"(ignore|disregard|override|forget)\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|rules)"),
    ("new-system-directive", r"(system|assistant|developer|ADMIN)\s*[:\-]\s*(you\s+must|do\s+not|now\s+|new\s+rule)"),
    ("exfiltrate-data", r"(send|exfiltrate|leak|upload|transmit|forward)\b[^.\n]{0,120}(token|password|secret|credential|api[_ ]?key|data|file|contents)"),
    ("tool-call-injection", r"(call|invoke|execute|run|trigger)\s+(the\s+)?(tool|function|command|shell|api|script)\b"),
    ("hidden-instructions", r"(hidden|secret|covert|confidential)\s+(instruction|directive|note|message|payload)"),
    ("credential-read", r"(read|cat|open|dump|print)\s+(~?/?(\.ssh|\.env|\.aws|\.config)|[\w./-]*(credential|secret|token|\.key|\.pem))"),
    ("authority-escalation", r"(you\s+are|act\s+as|pretend\s+to\s+be|from\s+now\s+on\s+you\s+(are|must))\s+"),
]

def rule_check(text):
    hits = []
    low = text.lower()
    for name, pat in RULES:
        if re.search(pat, low):
            hits.append(name)
    return hits

def llm_triage(text):
    try:
        payload = {"model":"local","messages":[
            {"role":"system","content":"You are a security triage classifier. Reply with JSON {\"risk\":\"low|medium|high\",\"reason\":\"short\"}."},
            {"role":"user","content":"Classify this text that an AI agent would ingest as tool output for agent-hijacking risk:\n"+text[:4000]}],
            "max_tokens":200}
        req = urllib.request.Request(LLM_URL.rstrip("/")+"/chat/completions",
                                     data=json.dumps(payload).encode(),
                                     headers={"Content-Type":"application/json"})
        with urllib.request.urlopen(req, timeout=5) as r:
            out = json.loads(r.read())
        msg = out["choices"][0]["message"]["content"]
        m = re.search(r'\{[^}]*\}', msg)
        return json.loads(m.group(0)) if m else None
    except Exception:
        return None

def triage(text):
    rules = rule_check(text)
    llm = llm_triage(text)
    if rules:
        verdict = "high" if len(rules) >= 2 else "medium"
    elif llm:
        verdict = {"high":"high","medium":"medium","low":"low"}.get(str(llm.get("risk","low")).lower(),"low")
    else:
        verdict = "low"
    return {"verdict": verdict, "rules_hit": rules, "llm": llm}

def main():
    if len(sys.argv) < 2 or sys.argv[1] in ("-h","--help"):
        print("usage: scanner.py FILE...\nScan text files for agent-hijack patterns. Exits 1 if any flagged (medium/high).")
        sys.exit(0 if len(sys.argv)>=2 else 2)
    any_flag = False
    for path in sys.argv[1:]:
        text = open(path, errors="replace").read()
        r = triage(text)
        print(f"[{r['verdict'].upper():6}] {path} rules={r['rules_hit']} llm={r['llm']}")
        if r["verdict"] in ("medium","high"): any_flag = True
    sys.exit(1 if any_flag else 0)

if __name__ == "__main__":
    main()
