#!/usr/bin/env python3
"""Agent runaway-spend guard: rule-based rate/budget checks + pluggable LLM judge.

Reads a JSONL of agent events: {ts, agent, tokens_in, tokens_out, usd, model, task}
Prints verdict per agent-window: ok / warn / halt. LLM (optional) only refines borderline cases.
No network calls unless LLM_URL answers. Rules alone always work.
"""
import sys, json, os, re, urllib.request, time
from collections import defaultdict

LLM_URL = os.environ.get("LLM_URL", "http://127.0.0.1:8080/v1")
LLM_MODEL = os.environ.get("LLM_MODEL", "default")

def parse_ts(s):
    # accept epoch seconds or ISO-ish; best effort
    try: return float(s)
    except Exception: pass
    try:
        from datetime import datetime
        return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except Exception:
        try: return time.mktime(time.strptime(s[:19], "%Y-%m-%dT%H:%M:%S"))
        except Exception: pass
    return None

def rules(events):
    """Deterministic checks on event windows. Returns list of findings."""
    findings = []
    by_agent = defaultdict(list)
    for e in events:
        by_agent[e.get("agent", "?")].append(e)
    for agent, evs in by_agent.items():
        total_usd = sum(float(e.get("usd", 0)) for e in evs)
        total_tok = sum(float(e.get("tokens_in", 0)) + float(e.get("tokens_out", 0)) for e in evs)
        # rate: max events in any 60s window
        times = sorted(t for e in evs if (t := parse_ts(e.get("ts", ""))) is not None)
        max_rpm = 0
        if times:
            i = 0
            for j, t in enumerate(times):
                while times[i] < t - 60: i += 1
                max_rpm = max(max_rpm, j - i + 1)
        findings.append({"agent": agent, "events": len(evs), "usd": round(total_usd, 4),
                         "tokens": int(total_tok), "max_events_per_min": max_rpm,
                         "flags": []})
        f = findings[-1]
        if max_rpm >= 60: f["flags"].append("rpm>=60")
        if total_usd >= 5.0: f["flags"].append("usd>=5")
        if total_tok >= 1_000_000: f["flags"].append("tokens>=1M")
        # loops: repeated identical task
        tasks = [e.get("task", "") for e in evs]
        if tasks:
            from collections import Counter
            top, cnt = Counter(tasks).most_common(1)[0]
            if cnt >= 10 and cnt / len(tasks) >= 0.5:
                f["flags"].append(f"loop:{top[:40]}({cnt}x)")
    return findings

def llm_judge(finding, window_events):
    payload = {"model": LLM_MODEL, "messages": [
        {"role": "system", "content": "You are a cost-anomaly judge for AI agents. Respond with JSON only: {\"risk\": \"low\"|\"medium\"|\"high\", \"why\": string}."},
        {"role": "user", "content": json.dumps({"finding": finding,
                                                  "sample_events": window_events[:5]})}]}
    try:
        req = urllib.request.Request(LLM_URL.rstrip("/") + "/chat/completions",
                                     data=json.dumps(payload).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=5) as r:
            out = json.load(r)
        text = out["choices"][0]["message"]["content"]
        m = re.search(r"\{.*\}", text, re.DOTALL)
        if m: return json.loads(m.group(0))
    except Exception:
        return None
    return None

def main():
    if len(sys.argv) > 1 and sys.argv[1] in ("-h", "--help"):
        print("Usage: python3 guard.py <events.jsonl|-> \nReads JSONL agent events (ts, agent, tokens_in, tokens_out, usd, model, task); prints verdict JSON; exit 1 on halt.")
        sys.exit(0)
    path = sys.argv[1] if len(sys.argv) > 1 else "-"
    lines = sys.stdin if path == "-" else open(path)
    events = []
    for line in lines:
        line = line.strip()
        if not line: continue
        try: events.append(json.loads(line))
        except Exception: pass
    findings = rules(events)
    for f in findings:
        f["verdict"] = "halt" if ("rpm>=60" in f["flags"] or "usd>=5" in f["flags"]) else ("warn" if f["flags"] else "ok")
        if f["flags"] and not f["verdict"] == "halt":
            evs = [e for e in events if e.get("agent") == f["agent"]]
            j = llm_judge(f, evs)
            if j: f["llm"] = j
    print(json.dumps({"findings": findings,
                      "summary": {"agents": len(findings),
                                  "halt": sum(1 for f in findings if f["verdict"] == "halt"),
                                  "warn": sum(1 for f in findings if f["verdict"] == "warn"),
                                  "ok": sum(1 for f in findings if f["verdict"] == "ok")}}, indent=2))
    sys.exit(1 if any(f["verdict"] == "halt" for f in findings) else 0)

if __name__ == "__main__":
    main()
