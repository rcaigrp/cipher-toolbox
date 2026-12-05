#!/usr/bin/env python3
"""agentic_triage.py — triage for agentic offensive framework (AOF)–style bursts.

Reads a JSONL feed of events (auth failures, HTTP 4xx/5xx, scan-ish patterns,
external connections) and scores risk using rule-based signals, optionally
enriched by an OpenAI-compatible LLM endpoint (LLM_URL, default
http://127.0.0.1:8080/v1). Works with rules alone when no model answers.

Defensive only: reads local/feed data, never touches other systems.
"""
import json, os, re, sys, urllib.request
from datetime import datetime, timezone

RISK_HIGH, RISK_MED, RISK_LOW = "high", "medium", "low"

SCAN_PATHS = re.compile(r"(/(wp-admin|admin|login|api/v\d|\.env|\.git|debug|phpmyadmin|xmlrpc)|/\.|/vendor/|/cgi-bin|/backup)")

def load_events(path):
    events = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line: continue
            try: events.append(json.loads(line))
            except json.JSONDecodeError: continue
    return events

def rule_signals(events):
    """Return (findings, score). score 0-100."""
    findings = []; score = 0
    if not events: return findings, 0

    # burstiness: events/minute window
    times = []
    for e in events:
        t = e.get("ts")
        try:
            times.append(datetime.fromisoformat(str(t).replace("Z","+00:00")))
        except Exception: pass
    times.sort()
    if len(times) >= 10 and (times[-1] - times[0]).total_seconds() < 300:
        findings.append("High-volume burst: %d events in <5 min" % len(times)); score += 30
    if len(times) >= 50 and (times[-1] - times[0]).total_seconds() < 600:
        findings.append("Very high volume: %d events in <10 min" % len(times)); score += 20

    # scan-like paths / endpoints
    scan = sum(1 for e in events if isinstance(e.get("path"), str) and SCAN_PATHS.search(e["path"]))
    if scan >= 5:
        findings.append("Scan-like endpoint access: %d events hit sensitive paths" % scan); score += 25

    # auth failures
    auth = sum(1 for e in events if e.get("type") == "auth_failure")
    if auth >= 10:
        findings.append("Auth-failure burst: %d failures" % auth); score += 20
    elif auth >= 3:
        findings.append("Auth failures: %d" % auth); score += 8

    # distinct source IPs
    ips = {e.get("src_ip") for e in events if e.get("src_ip")}
    if len(ips) >= 20:
        findings.append("Many distinct sources: %d" % len(ips)); score += 15
    elif len(ips) >= 5:
        findings.append("Multiple distinct sources: %d" % len(ips)); score += 8

    # external/unknown destination
    ext = sum(1 for e in events if e.get("external") is True or e.get("dst_domain"))
    if ext:
        findings.append("External/unknown destination connections: %d events" % ext); score += min(20, 5*ext)

    # disabled/absent telemetry flag on host
    silent = sum(1 for e in events if e.get("telemetry_gap"))
    if silent:
        findings.append("Telemetry gaps / disabled monitoring: %d events" % silent); score += 15

    return findings, min(100, score)

def llm_enrich(findings, score, events, llm_url):
    try:
        payload = {
            "model": "triage",
            "messages": [
                {"role":"system","content":"You are a security triage assistant. Score the events 0-100 for agentic offensive framework–style intrusion and list 1-3 justifications. Respond with JSON only: {\"score\": int, \"reason\": \"...\"}"},
                {"role":"user","content":"events (first 20):\n" + json.dumps(events[:20]) + "\nrule findings: " + json.dumps(findings) + "\nrule score: " + str(score)},
            ],
            "temperature": 0, "max_tokens": 300,
        }
        req = urllib.request.Request(llm_url.rstrip("/") + "/chat/completions",
                                     data=json.dumps(payload).encode(),
                                     headers={"Content-Type":"application/json"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read())
        txt = data["choices"][0]["message"]["content"]
        m = re.search(r"\{.*\}", txt, re.S)
        parsed = json.loads(m.group()) if m else {}
        return float(parsed.get("score", score)), parsed.get("reason",""), "llm"
    except Exception:
        return None, None, "rules-only"

def classify(score):
    return RISK_HIGH if score >= 60 else (RISK_MED if score >= 30 else RISK_LOW)

def triage(path, llm_url=None):
    events = load_events(path)
    findings, score = rule_signals(events)
    llm_url = llm_url or os.environ.get("LLM_URL", "http://127.0.0.1:8080/v1")
    llm_score, reason, mode = llm_enrich(findings, score, events, llm_url)
    if llm_score is not None:
        final = max(score, llm_score)
        if reason: findings.append("LLM: " + reason)
    else:
        final = score
    return {"events": len(events), "score": round(final,1), "risk": classify(final),
            "mode": mode, "findings": findings}

def usage():
    print("Usage: python3 triage.py <events.jsonl>", file=sys.stderr)
    print("Reads a JSONL feed (src_ip, ts, type, path, external, telemetry_gap) and prints a risk-triage JSON report.", file=sys.stderr)
    print("Env: LLM_URL (default http://127.0.0.1:8080/v1); rules-only if unreachable.", file=sys.stderr)

if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help"):
        usage()
        sys.exit(0 if (len(sys.argv) >= 2 and sys.argv[1] in ("-h","--help")) else 2)
    print(json.dumps(triage(sys.argv[1]), indent=2))
