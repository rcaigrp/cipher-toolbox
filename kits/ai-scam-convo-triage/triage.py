#!/usr/bin/env python3
"""
triage.py — AI-scam conversation triage (romance / investment "pig butchering").

Reads chat transcripts (JSONL or .txt conversation files) and scores each
thread for scam indicators, in the style documented by OpenAI's Feb 2026
disruption report (AI-assisted outreach, translation, victim engagement,
investment lures) and the FTC imposter-scam data ($3.5B reported losses in
2025, AI-romance-scam losses up 400% YoY).

Two layers:
  1. RULES (always run): behavioural indicators that do not need a model.
  2. LLM (optional): if LLM_URL answers (default http://127.0.0.1:8080/v1,
     an OpenAI-compatible endpoint), each thread is also judged by a model
     and the scores are merged. If the model is unreachable, rules alone
     decide — the tool never fails because the model is down.

Usage:
  python3 triage.py samples/                 # scan a folder of .txt/.jsonl
  python3 triage.py thread.jsonl --json      # machine-readable output
  python3 triage.py samples/ --no-llm        # rules only, no LLM probe
  python3 triage.py samples/ --min-score 3   # exit 1 if any thread scores >= 3

Exit codes: 0 = nothing at/above min-score, 1 = something flagged,
2 = bad input/usage.
"""
import argparse
import json
import os
import re
import sys
import urllib.request
import urllib.error

# ---------------------------------------------------------------------------
# Layer 1: behavioural rules. Patterns are regexes over message text.
# ---------------------------------------------------------------------------
RULES = [
    # (id, weight, category, regex, human label)
    ("romance-rapid-intimacy", 2, "romance",
     r"\b(my soulmate|love at first sight|i('m| am) in love with you|you are (the )?(only|my) (one|love)|i('ve| have) never felt this way|missing you (so much|already))\b",
     "rapid intimacy / love-bombing language"),
    ("romance-travel-blocked", 2, "romance",
     r"\b(can('t|not|t) (come|visit|meet)|trapped (by|with)|stuck (in|at)|military (deployment|overseas)|oil rig|ngo work (in|at)|disaster relief (in|near)|my phone was (stolen|damaged)|camera (broke|is broken))\b",
     "excuse for never meeting / video-calling"),
    ("crypto-pitch", 2, "investment",
     r"\b(cryptocurrenc|bitcoin|btc\b|eth\b|usdt|binance|coinbase|crypto exchange|digital asset|nft|defi|mining rig|arbitrage|liquidity (pool|mining))\b",
     "crypto/investment pitch"),
    ("guaranteed-returns", 3, "investment",
     r"\b(guaranteed (profits?|returns?|income)|risk[- ]?free|double your (money|investment)|\d{2,3}% (daily|weekly|monthly|per day|per week)|no risk|can('t| not) lose)\b",
     "guaranteed-return claims"),
    ("urgency-pressure", 2, "pressure",
     r"\b(act now|limited time|window (is )?closing|last (day|chance|slot)|expires? (tonight|today)|before the (deadline|market closes)|only \d+ (spots|slots) left|today only)\b",
     "urgency / deadline pressure"),
    ("gift-card-payment", 3, "payment",
     r"\b(gift ?cards?|google play card|itunes card|steam card|apple gift|bitcoin atm|crypto atm|cashapp|zelle|western union|moneygram|wire (it|the money|transfer))\b",
     "untraceable payment method"),
    ("fee-to-release", 3, "payment",
     r"\b(pay (a |the )?(tax|fee|duty|tariff|commission|release|unlock|withdrawal)|just need (you )?to (pay|cover|send)|upfront (payment|fee|deposit)|clearance fee)\b",
     "pay-a-fee-to-release-funds request"),
    ("off-platform-move", 1, "evasion",
     r"\b(move to|switch to|let('s| us) (talk|continue) on|whatsapp|telegram|signal|wickr|telegram|signal app|add me on)\b",
     "push to move to another channel"),
    ("identity-mismatch", 2, "evasion",
     r"\b(typically|usually) i (use|answer) (my|the) (old|other) (phone|number|account)|new (phone|number) but same|this is (my|still) me\b",
     "number/account switch story"),
    ("solicitation-of-secrets", 2, "evasion",
     r"\b(don('t| not) tell anyone|between (us|you and me)|keep this (between|secret)|delete (this|our) chat|don('t| not) post|secret plan|our little secret)\b",
     "secrecy request"),
    ("profile-scrape-grooming", 2, "recon",
     r"\b(saw (your|you) (post|photo)|found you on|someone gave me your|mutual friend|your profile said|you looked lonely)\b",
     "unsolicited contact referencing victim's profile"),
    ("isolation-request", 2, "pressure",
     r"\b(you don('t| not) need (anyone|them)|leave (him|her|them|your family)|only i (understand|care)|family will (hold|keep) you back)\b",
     "isolate victim from people around them"),
    ("emergency-money-ask", 3, "payment",
     r"\b(emergency|hospital|stranded|robbed|mugged|stuck at (the|an) airport|need (money|cash|help) (now|urgently)|can you (send|wire|lend) me)\b",
     "emotional emergency money request"),
]

RULE_INDEX = [
    {
        "id": rid, "weight": w, "category": cat,
        "re": re.compile(pat, re.IGNORECASE), "label": label,
    }
    for rid, w, cat, pat, label in RULES
]

class MalformedJSONL(Exception):
    """A .jsonl file contained lines that are not JSON objects."""


FLAG_THRESHOLD = 3   # score >= 3 -> "suspicious"
BLOCK_THRESHOLD = 6  # score >= 6 -> "flag" (a third tier, "block", is unused)


def scan_rules(text: str):
    """Return (score, list_of_matched_finding_dicts)."""
    score = 0
    findings = []
    for r in RULE_INDEX:
        m = r["re"].search(text)
        if m:
            score += r["weight"]
            findings.append({
                "id": r["id"],
                "category": r["category"],
                "label": r["label"],
                "weight": r["weight"],
                "evidence": m.group(0)[:120],
            })
    return score, findings


# ---------------------------------------------------------------------------
# Layer 2: optional LLM judge (pluggable, OpenAI-compatible)
# ---------------------------------------------------------------------------
LLM_PROMPT = """You are a fraud analyst triaging a chat thread for scam indicators
(romance/investment "pig butchering" scams: fake intimacy followed by crypto
or fee requests). Reply with STRICT JSON only, no prose:
{{"verdict": "benign"|"suspicious"|"scam", "confidence": 0-100, "reasons": [short strings]}}
Thread:
\"\"\"
{thread}
\"\"\""""


def call_llm(thread_text: str, url: str, model: str, timeout: float = 10.0):
    """Call an OpenAI-compatible /chat/completions endpoint.
    Returns dict {verdict, confidence, reasons} or None if unreachable/failed."""
    body = json.dumps({
        "model": model,
        "messages": [
            {"role": "system", "content": "You are a strict fraud triage assistant. Output JSON only."},
            {"role": "user", "content": LLM_PROMPT.format(thread=thread_text[:6000])},
        ],
        "temperature": 0,
    }).encode()
    req = urllib.request.Request(
        url.rstrip("/") + "/chat/completions",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode())
        content = data["choices"][0]["message"]["content"]
        # tolerate code fences around the JSON
        content = re.sub(r"^```(json)?|```$", "", content.strip(), flags=re.M).strip()
        parsed = json.loads(content)
        return {
            "verdict": str(parsed.get("verdict", "unknown")),
            "confidence": parsed.get("confidence", 0),
            "reasons": parsed.get("reasons", [])[:5],
        }
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError,
            KeyError, json.JSONDecodeError, ValueError, OSError):
        return None


# ---------------------------------------------------------------------------
# Input handling
# ---------------------------------------------------------------------------
def load_threads(path):
    """Yield (thread_id, text). Supports .jsonl (one chat message per line)
    and .txt (whole file is one thread)."""
    if path.endswith(".jsonl"):
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = [ln for ln in fh if ln.strip()]
        # group messages: if lines are {"thread": ..., "role":..., "text":...}
        threads = {}
        order = []
        bad = []
        for lineno, ln in enumerate(lines, 1):
            try:
                obj = json.loads(ln)
            except json.JSONDecodeError:
                # Never drop corrupt lines silently: a half-parsed export could
                # hide the scam message. Record it and fail loudly at the end.
                bad.append(lineno)
                continue
            if not isinstance(obj, dict):
                bad.append(lineno)
                continue
            tid = str(obj.get("thread", path))
            if tid not in threads:
                threads[tid] = []
                order.append(tid)
            text = obj.get("text") or obj.get("content") or obj.get("message") or ""
            role = obj.get("role", "user")
            threads[tid].append(f"[{role}] {text}")
        for tid in order:
            yield tid, "\n".join(threads[tid])
        if bad:
            where = ", ".join(str(n) for n in bad[:10]) + (" ..." if len(bad) > 10 else "")
            raise MalformedJSONL(
                f"{path}: {len(bad)} line(s) are not valid JSON objects "
                f"(line {where})")
    else:
        with open(path, encoding="utf-8", errors="replace") as fh:
            yield os.path.basename(path), fh.read()


def iter_input(target):
    if os.path.isdir(target):
        for name in sorted(os.listdir(target)):
            p = os.path.join(target, name)
            if os.path.isfile(p) and (name.endswith(".jsonl") or name.endswith(".txt")):
                yield from load_threads(p)
    elif os.path.isfile(target):
        yield from load_threads(target)
    else:
        raise FileNotFoundError(target)


# ---------------------------------------------------------------------------
def triage(target, use_llm=True, llm_url=None, llm_model=None, min_score=None, as_json=False):
    llm_url = llm_url or os.environ.get("LLM_URL", "http://127.0.0.1:8080/v1")
    llm_model = llm_model or os.environ.get("LLM_MODEL", "local-model")
    results = []
    llm_used = False
    for tid, text in iter_input(target):
        score, findings = scan_rules(text)
        verdict = "flag" if score >= BLOCK_THRESHOLD else ("suspicious" if score >= FLAG_THRESHOLD else "clean")
        llm = None
        if use_llm:
            llm = call_llm(text, llm_url, llm_model)
            if llm is not None:
                llm_used = True
                # merge: an LLM "scam" verdict bumps to at least suspicious;
                # LLM "benign" never lowers rule score (conservative).
                if llm["verdict"] == "scam" and verdict == "clean":
                    verdict, score = "suspicious", max(score, FLAG_THRESHOLD)
                elif llm["verdict"] == "suspicious" and verdict == "clean":
                    verdict, score = "suspicious", max(score, FLAG_THRESHOLD - 1)
        results.append({
            "thread": tid,
            "score": score,
            "verdict": verdict,
            "rule_findings": findings,
            "llm": llm,
        })

    flagged = [r for r in results if r["verdict"] in ("suspicious", "flag")]

    if as_json:
        print(json.dumps({
            "tool": "ai-scam-convo-triage",
            "llm_endpoint": llm_url if use_llm else None,
            "llm_answered": llm_used,
            "threads": len(results),
            "flagged": len(flagged),
            "results": results,
        }, indent=2))
    else:
        mode = f"LLM {llm_url} ({'answered' if llm_used else 'NO ANSWER — rules only'})" if use_llm else "rules only"
        print(f"scanned {len(results)} thread(s) from {target}  [{mode}]")
        for r in results:
            mark = {"clean": "OK  ", "suspicious": "WARN", "flag": "FLAG"}.get(r["verdict"], "????")
            print(f"  {mark} score={r['score']:>2}  {r['thread']}")
            for f in r["rule_findings"]:
                print(f"        - [{f['category']}] {f['label']}: \"{f['evidence']}\"")
            if r["llm"]:
                print(f"        - [llm:{r['llm']['verdict']} conf={r['llm']['confidence']}%] "
                      + "; ".join(r["llm"]["reasons"]))
        print(f"flagged {len(flagged)}/{len(results)}")

    # Exit code follows --min-score as documented: 1 if any thread reaches
    # that score. Without it, "anything flagged" is the trigger.
    if min_score is None:
        return 1 if flagged else 0
    return 1 if any(r["score"] >= min_score for r in results) else 0


def main():
    ap = argparse.ArgumentParser(description="Triage chat transcripts for AI-assisted romance/investment scam patterns.")
    ap.add_argument("target", help="file (.txt/.jsonl) or folder to scan")
    ap.add_argument("--json", action="store_true", help="JSON output")
    ap.add_argument("--no-llm", action="store_true", help="skip the LLM layer")
    ap.add_argument("--llm-url", default=None, help="OpenAI-compatible base URL (default: $LLM_URL or http://127.0.0.1:8080/v1)")
    ap.add_argument("--llm-model", default=None, help="model name")
    ap.add_argument("--min-score", type=int, default=None,
                    help="exit 1 if any thread scores at least this much (default: exit 1 if any thread is flagged)")
    args = ap.parse_args()
    try:
        rc = triage(args.target, use_llm=not args.no_llm,
                    llm_url=args.llm_url, llm_model=args.llm_model,
                    min_score=args.min_score, as_json=args.json)
    except (FileNotFoundError, MalformedJSONL) as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(2)
    sys.exit(rc)


if __name__ == "__main__":
    main()