#!/usr/bin/env python3
"""LLM-assisted triage for risky/AI-authored package artifacts (PyPI-style).

Reads a sample manifest/setup-like file, flags dangerous patterns with rules,
and optionally asks an OpenAI-compatible LLM for a second opinion.
Never executes package code. Rules alone work offline.
"""
import argparse, json, os, re, sys
from urllib import request

RULES = [
    ("install-time-network", re.compile(r"(pip|setup|install).*(requests|urllib|urlopen|http|socket|connect|download|fetch)", re.I), "network use in install path"),
    ("hardcoded-endpoint", re.compile(r"https?://[a-z0-9.-]+\.[a-z]{2,}", re.I), "hardcoded external endpoint"),
    ("credential-harvest", re.compile(r"(ssh|" + r"id_rsa|api[_-]?key|token|password|secret|credential|\.env|credentials\.json)", re.I), "credential-shaped access"),
    ("obfuscation", re.compile(r"(base64|exec\(|eval\(|b64decode|codecs\.decode|\.encode\(['\"]base64)", re.I), "obfuscated/executable payload"),
    ("env-exfil", re.compile(r"(os\.environ|getenv\(|environ\[)", re.I), "environment variable access (secret-shaped exfil risk)"),
    ("filesystem-outside-pkg", re.compile(r"(/home/|/etc/|\.ssh|AppData|Library/|\.aws)", re.I), "touches home/system dirs"),
]

def rule_triage(text):
    hits = []
    for name, rx, why in RULES:
        m = rx.search(text)
        if m: hits.append({"rule": name, "why": why, "snippet": m.group(0)[:120]})
    return hits

def llm_triage(text, url, timeout=20):
    prompt = ("You are a supply-chain security analyst. Assess this package/setup snippet for "
              "signs of malicious behavior (credential theft, obfuscation, install-time exfiltration). "
              "Reply with strict JSON: {\"risk\": \"low|medium|high\", \"findings\": [str]}.\n\n" + text[:6000])
    body = json.dumps({"model": os.environ.get("LLM_MODEL","local"),
                       "messages":[{"role":"user","content":prompt}],"temperature":0}).encode()
    req = request.Request(url.rstrip('/')+"/chat/completions", data=body,
                          headers={"Content-Type":"application/json"})
    try:
        with request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read())
        content = data["choices"][0]["message"]["content"]
        m = re.search(r"\{.*\}", content, re.S)
        return json.loads(m.group(0)) if m else {"risk":"unknown","findings":[content[:500]]}
    except Exception as e:
        return {"risk":"unknown","findings":["LLM unavailable: %s" % e]}

def main():
    ap = argparse.ArgumentParser(description="Triage a package/setup snippet for malicious patterns")
    ap.add_argument("file"); ap.add_argument("--no-llm", action="store_true")
    ap.add_argument("--llm-url", default=os.environ.get("LLM_URL","http://127.0.0.1:8080/v1"))
    args = ap.parse_args()
    text = open(args.file).read()
    hits = rule_triage(text)
    out = {"file": args.file, "rule_hits": hits, "verdict": "review" if hits else "clean-ish"}
    if not args.no_llm:
        out["llm"] = llm_triage(text, args.llm_url)
    print(json.dumps(out, indent=2))

if __name__ == "__main__":
    main()
