#!/usr/bin/env python3
"""ai-gen-malicious-code: triage scripts/code for AI-generated malicious behaviour.

Defensive: never executes the code. Static analysis only.
Rules-only fallback; LLM-assisted when LLM_URL answers.
"""
import argparse, json, os, re, sys

LLM_URL = os.getenv("LLM_URL", "http://127.0.0.1:8080/v1")

RULES = [
    ("encodes payload / obfuscation", r"(base64|b64decode|from_base64|atob|\.decode\(.*base64)", 3),
    ("downloads and runs remote content", r"(curl|wget|Invoke-WebRequest|Net\.WebClient|requests\.get|urllib\.request|fetch\(|download).*(\.exe|\.bat|\.ps1|\.sh|\.py|\.dll|powershell|bash|cmd)", 4),
    ("spawns shell / command execution", r"(subprocess\.|os\.system|os\.popen|Runtime\.getRuntime|child_process|exec\(|eval\(|IEX\(|Invoke-Expression|system\()", 3),
    ("reverse shell / network callback", r"(reverse.?shell|\.connect\(|socket\.connect|RCE|bash -i|/dev/tcp/|nc -e|ncat|socat)", 4),
    ("credential access / keylogging", r"(password|passwd|secret|credential|keylog|clipboard|\.ssh|id_rsa|wallet|cookie)", 2),
    ("data exfiltration / upload", r"(exfil|upload|send.*data|post.*to\s+http|ftp\.connect|Webhook|webhook)", 3),
    ("persistence / autorun", r"(cron|schtasks|autorun|startup|registry|HKCU|Run\\|systemd|LaunchAgents)", 3),
    ("anti-analysis / sandbox evasion", r"(sandbox|vmcheck|is_debug|timing.*check|debugger|sleep\(|GetTickCount)", 2),
    ("AI-code tells: prose mixed with code", r"(```|as an ai|i cannot|here is the|certainly!|sure!|hope this helps)", 1),
]

def rule_score(text):
    t = text.lower()
    score = 0.0; matched = []
    for name, pat, pts in RULES:
        if re.search(pat, t, re.I):
            score += pts; matched.append(name)
    return min(score / 10.0, 1.0), matched

def llm_triage(text):
    try:
        import requests
        payload = {"model": os.getenv("LLM_MODEL", "default"),
                   "messages": [{"role":"user","content":"Classify this code as benign/suspicious/malicious. Reply with JSON {\"verdict\":\"...\",\"score\":0.0-1.0,\"reason\":\"...\"}. Code:\n"+text[:6000]}],
                   "max_tokens": 300, "temperature": 0}
        r = requests.post(LLM_URL.rstrip("/") + "/chat/completions", json=payload, timeout=20)
        r.raise_for_status()
        content = r.json()["choices"][0]["message"]["content"]
        m = re.search(r"\{.*\}", content, re.S)
        if m: return json.loads(m.group(0))
    except Exception:
        return None
    return None

def triage(text):
    rs, matched = rule_score(text)
    llm = llm_triage(text)
    if llm and isinstance(llm, dict) and "score" in llm:
        score = max(rs, float(llm.get("score", 0)))
        return {"score": round(score, 2), "verdict": llm.get("verdict", "suspicious" if score >= 0.3 else "benign"),
                "matched_rules": matched, "llm": llm, "engine": "rules+llm"}
    verdict = "malicious" if rs >= 0.5 else ("suspicious" if rs >= 0.3 else "benign")
    return {"score": round(rs, 2), "verdict": verdict, "matched_rules": matched, "engine": "rules-only"}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("input", help="file path or '-' for stdin")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    text = sys.stdin.read() if a.input == "-" else open(a.input, errors="replace").read()
    r = triage(text)
    print(json.dumps(r, indent=2) if a.json else f'{r["verdict"]} (score {r["score"]}) — {", ".join(r["matched_rules"]) or "no rule hits"} [{r["engine"]}]')
    sys.exit(1 if r["verdict"] == "malicious" else 0)

if __name__ == "__main__":
    main()
