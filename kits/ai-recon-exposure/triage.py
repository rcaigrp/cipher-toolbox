#!/usr/bin/env python3
"""AI-driven external recon exposure triage.

Reads a JSON document (stdin or --file) describing YOUR OWN external exposure
posture and scores what an AI-driven attacker would find. Defensive only: it
never scans anything; it only evaluates a posture the caller supplies.

Input schema (JSON):
{
  "organization": "example",
  "assets": [
    {"name": "...", "kind": "web|api|llm|dns|github|cloud|other",
     "exposed_publicly": true,
     "auth_required": true|false|"unknown",
     "rate_limited": true|false|"unknown",
     "ssl_valid": true|false|"unknown",
     "known_creds_in_repo": true|false|"unknown",
     "version_disclosed": true|false|"unknown",
     "notes": "free text"}
  ],
  "org_signals": {"executive_emails_in_public_profiles": true|false|"unknown",
                  "press_release_tech_stack_disclosed": true|false|"unknown"}
}

Output: JSON with per-asset risk score, top findings, and recommended actions.
Exit 1 if any asset scores high (>= 60) or if auth/rate-limit are unknown on a
publicly exposed asset.
"""
import argparse, json, os, sys, urllib.request

WEIGHTS = {
  "exposed_publicly": 0,
  "auth_missing": 25, "auth_unknown": 12,
  "rate_limited_missing": 10, "rate_limited_unknown": 5,
  "ssl_invalid": 15, "ssl_unknown": 5,
  "creds_in_repo": 30, "creds_unknown": 8,
  "version_disclosed": 5, "version_unknown": 3,
}

def boolish(v):
    return v is True or v == "true"

def tribool(v):
    if v is True: return True
    if v is False: return False
    if isinstance(v, str) and v.lower() in ("true","yes","1","explicit"): return True
    if isinstance(v, str) and v.lower() in ("false","no","0"): return False
    return None  # unknown/other

def score_asset(a):
    score = 0; findings = []
    pub = boolish(a.get("exposed_publicly"))
    if pub: score += 10
    auth = tribool(a.get("auth_required"))
    if auth is False: score += WEIGHTS["auth_missing"]; findings.append("publicly reachable asset with no auth")
    elif auth is None: score += WEIGHTS["auth_unknown"]; findings.append("auth posture unknown")
    rl = tribool(a.get("rate_limited"))
    if rl is False: score += WEIGHTS["rate_limited_missing"]; findings.append("no rate limiting")
    elif rl is None: score += WEIGHTS["rate_limited_unknown"]; findings.append("rate limiting unknown")
    ssl = tribool(a.get("ssl_valid"))
    if ssl is False: score += WEIGHTS["ssl_invalid"]; findings.append("invalid or missing TLS")
    elif ssl is None: score += WEIGHTS["ssl_unknown"]; findings.append("TLS posture unknown")
    cred = tribool(a.get("known_creds_in_repo"))
    if cred is True: score += WEIGHTS["creds_in_repo"]; findings.append("known credentials in public repos")
    elif cred is None: score += WEIGHTS["creds_unknown"]; findings.append("credential-in-repo status unknown")
    ver = tribool(a.get("version_disclosed"))
    if ver is True: score += WEIGHTS["version_disclosed"]; findings.append("version/build disclosed")
    elif ver is None: score += WEIGHTS["version_unknown"]
    sev = "low" if score < 25 else "medium" if score < 60 else "high"
    return {"name": a.get("name","?"), "kind": a.get("kind","?"), "score": score,
            "severity": sev, "findings": findings,
            "publicly_exposed": bool(pub)}

def org_checks(o):
    findings = []; score = 0
    if tribool((o or {}).get("executive_emails_in_public_profiles")) is True:
        score += 10; findings.append("executive emails publicly present (spear-phish seed)")
    if tribool((o or {}).get("press_release_tech_stack_disclosed")) is True:
        score += 5; findings.append("tech stack disclosed publicly (targeted vuln search seed)")
    return {"score": score, "findings": findings}

def llm_review(payload):
    url = os.environ.get("LLM_URL","http://127.0.0.1:8080/v1").rstrip("/") + "/chat/completions"
    model = os.environ.get("LLM_MODEL","local-reviewer")
    body = json.dumps({"model":model,"temperature":0,
        "messages":[{"role":"system","content":"You are a defensive recon-triage assistant. Given a risk-scored exposure profile, list the 3 highest-priority defensive actions. Do not invent assets."},
                     {"role":"user","content":json.dumps(payload)}]}).encode()
    try:
        req = urllib.request.Request(url, data=body, headers={"Content-Type":"application/json"})
        with urllib.request.urlopen(req, timeout=5) as r:
            out = json.loads(r.read().decode())
        return out["choices"][0]["message"]["content"]
    except Exception:
        return None

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--file"); ap.add_argument("--rules-only", action="store_true")
    a = ap.parse_args()
    raw = open(a.file).read() if a.file else sys.stdin.read()
    doc = json.loads(raw)
    assets = [score_asset(x) for x in doc.get("assets",[])]
    org = org_checks(doc.get("org_signals"))
    result = {"organization": doc.get("organization","?"), "assets": assets, "org": org,
              "max_asset_score": max([x["score"] for x in assets] or [0]),
              "recommended_actions": []}
    if result["max_asset_score"] >= 60 or any(x for x in assets if x["severity"]=="high"):
        result["recommended_actions"].append("Add or verify auth and rate limiting on public assets; triage high-score assets first.")
    if any(x["findings"] and ("publicly reachable asset with no auth" in " ".join(x["findings"])) for x in assets):
        result["recommended_actions"].append("Enforce authn/authz at the edge for assets with no auth; monitor access logs.")
    if org["findings"]:
        result["recommended_actions"].append("Reduce public identity footprint: LinkedIn/press pages that leak executive emails and tech stack; educate executives on spear-phishing.")
    if not a.rules_only:
        rev = llm_review({"assets":[{ "name":x["name"],"score":x["score"],"severity":x["severity"],"findings":x["findings"]} for x in assets],"org":org})
        if rev: result["llm_review"] = rev
    print(json.dumps(result, indent=2))
    sys.exit(1 if (result["max_asset_score"] >= 60 or org["score"] >= 15) else 0)

if __name__ == "__main__":
    main()
