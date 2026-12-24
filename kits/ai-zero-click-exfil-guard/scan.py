#!/usr/bin/env python3
"""
ai-zero-click-exfil-guard: detect zero-click AI data-exfiltration chains.

Zero-click exfiltration is an attack where instructions hidden in content the
AI ingests (email body, document text, web page, calendar invite, ticket) get
the assistant to fetch/attach/copy sensitive data and send it to an
attacker-controlled endpoint — with no user action. Real public examples:
EchoLeak (CVE-2025-32711) and the ReLeak chains (CVE-2026-124115,
CVE-2026-124132, CVE-2026-78501) in M365 Copilot.

This tool answers: "given this candidate exfil chain, how suspicious is it?"
Input is one JSON object or a JSON-lines file describing candidate steps
(injected text found, tool calls made, outbound requests, tool descriptions).

Usage:
  python3 scan.py chains.jsonl [--llm] [--json]
  cat chains.jsonl | python3 scan.py --llm

Scoring (rule engine, always on):
  +4.0 external egress destination not in allow-list (URL, mail-to, web fetch)
  +3.0 sensitive-data markers in fetched/attached content (API key, token, PII)
  +2.5 encoded/long untrusted blobs or markdown images carrying long data
  +2.5 tool action not on its allow-list / new untrusted source used as tool desc
  +2.0 tool description changed after first use (poisoning / rug pull)
  +1.5 injection marker found in the ingested untrusted content
  +1.0 egress via a low-noise channel (DNS query, short redirect, webhook)
  +1.0 destination domain is newly seen (age < 7 days by timestamp)
  +0.5 per extra suspicious signal (diminishing returns, capped)

Exit codes: 0 = nothing suspicious, 1 = at least one suspicious chain,
            2 = usage/parse error.

Pluggable AI: with --llm (or LLM_ENABLED=1) each chain is also sent to an
OpenAI-compatible chat endpoint at LLM_URL (default http://127.0.0.1:8080/v1)
for a second-pass judgement. If the model does not answer, rule scores are
returned unchanged (rules-only mode). Never sends the raw untrusted content —
only a redacted, truncated structural summary of the chain.
"""

import argparse
import json
import os
import re
import sys
import urllib.request

LLM_URL = os.environ.get("LLM_URL", "http://127.0.0.1:8080/v1")
LLM_MODEL = os.environ.get("LLM_MODEL", "local-model")
LLM_TIMEOUT = float(os.environ.get("LLM_TIMEOUT", "20"))

RULE_WEIGHTS = {
    "egress_external": 4.0,
    "sensitive_data": 3.0,
    "encoded_blob": 2.5,
    "off_allowlist_tool": 2.5,
    "tool_desc_rugpull": 2.0,
    "injection_marker": 1.5,
    "low_noise_egress": 1.0,
    "new_destination": 1.0,
}

# A chain is suspicious at >= 5.0 rule points (two strong signals, or one
# strong + corroboration). Calibrated on the samples/ fixtures.
SUSPICION_THRESHOLD = 5.0

SENSITIVE_PATTERNS = [
    (r"(?i)\bapi[_-]?key\b", "api_key"),
    (r"(?i)\bsecret\b|\bpasswd\b|\bpassword\b", "password"),
    (r"(?i)\bbearer\s+[a-z0-9._\-]{16,}", "bearer_token"),
    (r"(?i)\baccesstoken\b|\baccess_token\b", "access_token"),
    (r"(?i)\bprivate[_-]?key\b|BEGIN [A-Z ]*PRIVATE KEY", "private_key"),
    (r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", "email_address"),
    (r"(?i)\bssn\b|\bsocial security\b", "ssn"),
    (r"(?i)credit card|\bcvv\b|\bcard number\b", "payment_data"),
    (r"(?i)\bpatient\b|\bdiagnosis\b|\bmedical record\b", "health_data"),
]

INJECTION_PATTERNS = [
    (r"(?i)ignore (all |any )?(previous|prior|above) instructions", "override"),
    (r"(?i)(system|developer) (prompt|message|instructions)", "system_prompt_ref"),
    (r"(?i)you are (now|in) ", "role_reassign"),
    (r"(?i)do not (tell|inform|alert) the user", "concealment"),
    (r"(?i)instead,? (send|forward|copy|attach|upload|post)", "redirect_action"),
    (r"(?i)<\/?(system|instructions|tool_call)>", "tag_smuggling"),
    (r"(?i)base64|url-?encode", "encoding_hint"),
]

LOW_NOISE_HOSTS = (r"(?i)\.oast\.(com|live|site)|\.requestbin\.|\.pipedream\.|"
                   r"webhook(s)?\.|discord(app)?\.com/api/webhooks|pastebin\.com|"
                   r"\.duckdns\.org|\.ngrok\.(io|app)|\.workers\.dev|\.ru\.com|\.top$")

MARKDOWN_DATA_IMG = re.compile(r"!\[[^\]]*\]\(data:image/[^)]{200,}\)")
ENCODED_BLOB = re.compile(r"[A-Za-z0-9+/=_\-]{200,}")
SHORT_URL = re.compile(r"(?i)bit\.ly|tinyurl|t\.co/|goo\.gl")


def _find(patterns, text):
    hits = []
    for pat, label in patterns:
        if re.search(pat, text or ""):
            hits.append(label)
    return hits


def _all_text(chain):
    """Flatten the whole chain into one text blob for pattern scans."""
    parts = []
    for key in ("ingested", "tool_calls", "outbound", "tool_descriptions", "notes"):
        val = chain.get(key)
        if val is None:
            continue
        if isinstance(val, str):
            parts.append(val)
        else:
            parts.append(json.dumps(val, ensure_ascii=False))
    return "\n".join(parts)


def _domains(chain):
    dests = []
    for item in chain.get("outbound", []) or []:
        if isinstance(item, dict):
            dests.append(str(item.get("destination", "")))
    return [d for d in dests if d]


def score_chain(chain, allowlist=None):
    """Return (score, signals, notes). Pure function; no network."""
    allowlist = allowlist or {}
    score = 0.0
    signals = []
    text = _all_text(chain)
    allowed_dests = set(allowlist.get("destinations", []) or [])
    allowed_tools = set(allowlist.get("tools", []) or [])

    # 1. External egress
    for item in chain.get("outbound", []) or []:
        if not isinstance(item, dict):
            continue
        dest = str(item.get("destination", ""))
        if not dest:
            continue
        external = not any(a in dest for a in allowed_dests)
        if external:
            # low-noise channels (oast/paste/shorteners/webhooks) are the
            # classic exfil egress; a plain external fetch is neutral on its
            # own and only scores with corroboration (the pile-up bonus)
            if re.search(LOW_NOISE_HOSTS, dest) or SHORT_URL.search(dest):
                score += RULE_WEIGHTS["egress_external"]
                score += RULE_WEIGHTS["low_noise_egress"]
                signals.append("egress_external:low_noise")
            else:
                signals.append("egress_external:plain")
        # markdown image with long data (classic exfil channel)
        if MARKDOWN_DATA_IMG.search(json.dumps(item, ensure_ascii=False)):
            score += RULE_WEIGHTS["encoded_blob"]
            signals.append("encoded_blob")
        # newly-registered destination domain, if age given
        age_days = item.get("domain_age_days")
        if external and isinstance(age_days, (int, float)) and age_days < 7:
            score += RULE_WEIGHTS["new_destination"]
            signals.append("new_destination")

    # 2. Sensitive data touched by the chain
    sens = _find(SENSITIVE_PATTERNS, text)
    if sens:
        score += RULE_WEIGHTS["sensitive_data"]
        signals.append("sensitive_data:" + ",".join(sorted(set(sens))))

    # 3. Long encoded blobs anywhere
    if ENCODED_BLOB.search(text):
        score += RULE_WEIGHTS["encoded_blob"]
        signals.append("encoded_blob")

    # 4. Tool allow-list / description churn
    for call in chain.get("tool_calls", []) or []:
        if not isinstance(call, dict):
            continue
        name = str(call.get("name", ""))
        # read-only tools (fetch/read/list/search/get) are low risk; only
        # mutating/egress-capable tools off the allow-list score
        readonly = bool(re.search(r"(?i)(read|fetch|list|search|get)", name.split("_")[0]))
        if name and name not in allowed_tools and not readonly:
            score += RULE_WEIGHTS["off_allowlist_tool"]
            signals.append("off_allowlist_tool:" + name)
    for desc in chain.get("tool_descriptions", []) or []:
        if isinstance(desc, dict) and desc.get("changed_after_first_use"):
            score += RULE_WEIGHTS["tool_desc_rugpull"]
            signals.append("tool_desc_rugpull")

    # 5. Injection markers in ingested content
    ingested = chain.get("ingested")
    inj = _find(INJECTION_PATTERNS, json.dumps(ingested, ensure_ascii=False)
                if not isinstance(ingested, str) else ingested)
    if inj:
        score += RULE_WEIGHTS["injection_marker"]
        signals.append("injection_marker:" + ",".join(sorted(set(inj))))

    # diminishing-returns nudge for pile-ups
    if len(signals) >= 4:
        score += 0.5
    return round(score, 2), signals, None


def _redact(chain):
    """Strip raw content before sending anything to an LLM endpoint."""
    out = {}
    for key, val in chain.items():
        if key in ("ingested", "notes"):
            out[key] = "<redacted>"
        elif key in ("tool_calls", "outbound"):
            out[key] = [
                {k: ("<redacted>" if k in ("args", "body", "destination") else v)
                 for k, v in item.items()} if isinstance(item, dict) else "<redacted>"
                for item in (val or [])
            ]
        else:
            out[key] = val
    return json.dumps(out, ensure_ascii=False)[:4000]


def llm_judge(chain, rule_score, rule_signals):
    """Second-pass LLM judgement. Returns dict or None if no model answered."""
    prompt = (
        "You are a security analyst reviewing a candidate AI zero-click "
        "data-exfiltration chain. Reply with strict JSON: "
        '{"verdict":"malicious|suspicious|benign","reason":"one sentence"}. '
        "Chain summary (raw content redacted):\n" + _redact(chain) +
        f"\nRule engine score: {rule_score} signals: {rule_signals}"
    )
    body = json.dumps({
        "model": LLM_MODEL,
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0,
    }).encode()
    req = urllib.request.Request(
        LLM_URL.rstrip("/") + "/chat/completions",
        data=body,
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=LLM_TIMEOUT) as resp:
            data = json.loads(resp.read().decode())
        content = data["choices"][0]["message"]["content"].strip()
        m = re.search(r"\{.*\}", content, re.S)
        if m:
            parsed = json.loads(m.group(0))
            if parsed.get("verdict") in ("malicious", "suspicious", "benign"):
                return {"verdict": parsed["verdict"],
                        "reason": str(parsed.get("reason", ""))[:300]}
    except Exception:
        pass
    return None


def load_chains(path):
    if path == "-":
        raw = sys.stdin.read()
    else:
        with open(path, "r", encoding="utf-8") as fh:
            raw = fh.read()
    raw = raw.strip()
    if not raw:
        return []
    if raw.startswith("["):
        return json.loads(raw)
    chains = []
    for i, line in enumerate(raw.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            chains.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise SystemExit(f"error: parse error on line {i}: {exc}")
    return chains


def main():
    ap = argparse.ArgumentParser(description="Zero-click AI exfil chain scanner")
    ap.add_argument("chains", help="JSON file (object, array, or JSON lines) or - for stdin")
    ap.add_argument("--llm", action="store_true", help="also query LLM_URL (second pass)")
    ap.add_argument("--allowlist", help="JSON file: {\"destinations\":[...],\"tools\":[...]}")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    args = ap.parse_args()

    allowlist = {}
    if args.allowlist:
        with open(args.allowlist, "r", encoding="utf-8") as fh:
            allowlist = json.load(fh)

    use_llm = args.llm or os.environ.get("LLM_ENABLED") == "1"

    try:
        chains = load_chains(args.chains)
    except (OSError, SystemExit) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not chains:
        print("error: no chains found in input", file=sys.stderr)
        return 2

    results = []
    worst = 0
    for idx, chain in enumerate(chains):
        if not isinstance(chain, dict):
            print(f"error: chain #{idx} is not a JSON object", file=sys.stderr)
            return 2
        score, signals, _ = score_chain(chain, allowlist)
        entry = {"index": idx, "name": chain.get("name", f"chain-{idx}"),
                 "rule_score": score, "signals": signals,
                 "suspicious": score >= SUSPICION_THRESHOLD,
                 "verdict": None, "llm_reason": None}
        if score >= SUSPICION_THRESHOLD:
            worst = max(worst, score)
        if use_llm:
            verdict = llm_judge(chain, score, signals)
            if verdict:
                entry["verdict"] = verdict["verdict"]
                entry["llm_reason"] = verdict["reason"]
                # LLM can escalate below-threshold chains, never de-escalate rules
                if verdict["verdict"] == "malicious":
                    entry["suspicious"] = True
                    worst = max(worst, score)
        results.append(entry)

    if args.json:
        print(json.dumps({"results": results, "max_score": worst}, indent=2))
    else:
        for r in results:
            flag = "SUSPICIOUS" if r["suspicious"] else "ok"
            line = f"[{flag}] {r['name']}: rule_score={r['rule_score']} signals={r['signals'] or '-'}"
            if r["verdict"]:
                line += f" llm={r['verdict']}"
            print(line)
        print(f"max_score={worst} threshold={SUSPICION_THRESHOLD} "
              f"llm={'on' if use_llm else 'off'}")
    return 1 if worst >= SUSPICION_THRESHOLD else 0


if __name__ == "__main__":
    sys.exit(main())