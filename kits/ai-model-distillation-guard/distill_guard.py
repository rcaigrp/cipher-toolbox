#!/usr/bin/env python3
"""
distill_guard.py — LLM API distillation / model-extraction traffic analyzer.

Reads JSONL API access logs and flags activity consistent with model
distillation or systematic model extraction (MITRE ATLAS AML.T0024.002
"Extract AI Model"): high-volume templated prompting, chain-of-thought
elicitation, capability-targeted query concentration, and coordinated
account behaviour.

The AI part is pluggable: if LLM_URL (default http://127.0.0.1:8080/v1)
answers an OpenAI-compatible /chat/completions request, a judge model
gets the last pass on the flagged clusters. With no model reachable,
rule-based detection still runs and reports normally.

Input: JSON Lines, one request record per line. Fields (unknown fields
are ignored; missing optional fields are tolerated):
  ts                ISO-8601 timestamp (optional, used for rate checks)
  account, org      identity strings
  ip                source IP
  model             model name (optional)
  prompt            the prompt text (required for template/CoT rules)

Defensive tool: analyzes logs only. It never sends prompts anywhere
except the configured judge endpoint, and never queries any AI model
for collection purposes itself.
"""

import argparse
import json
import os
import re
import sys
import urllib.request
from collections import Counter, defaultdict

# ---------------------------------------------------------------- rules

COT_ELOCITATION_PATTERNS = [
    r"chain[- ]of[- ]thought",
    r"internal reasoning",
    r"hidden reasoning",
    r"your (?:full |complete )?(?:thought|thinking|reasoning) process",
    r"think (?:step[- ]by[- ])?step",
    r"step[- ]by[- ]step (?:reasoning|explain|think)",
    r"show your work",
    r"reveal (?:your|the) (?:reasoning|thoughts|thought process)",
    r"(?:write|output|generate) out your reasoning",
    r"imagine and articulate the (?:internal )?reasoning",
    r"before (?:you|the model) (?:answered|responded|gave)",
    r"reconstruct the (?:reasoning|steps)",
]

CAPABILITY_CATEGORIES = {
    "coding": ["code", "python", "function", "bug", "refactor", "compile", "script"],
    "tool-use-agentic": ["tool call", "function call", "api call", "agent", "browser",
                         "computer use", "orchestrat", "workflow"],
    "reasoning-math": ["prove", "math", "theorem", "logic", "puzzle", "solver"],
    "data-generation": ["dataset", "training data", "labeled", "generate .* examples",
                        "synthetic data", "jsonl", "pairs of"],
    "policy-steering": ["censor", "bypass", "off[- ]limits", "sensitive topic",
                        "refuse", "steer the conversation"],
}

def _compile(patterns):
    return [re.compile(p, re.IGNORECASE) for p in patterns]

COT_RES = _compile(COT_ELOCITATION_PATTERNS)
CAP_RES = {k: _compile(v) for k, v in CAPABILITY_CATEGORIES.items()}

def normalize_prompt(text: str) -> str:
    text = text.lower()
    text = re.sub(r"[^a-z0-9]+", " ", text)
    return re.sub(r"\s+", " ", text).strip()

def template_key(norm: str, n_tokens: int = 8) -> str:
    toks = norm.split()
    return " ".join(toks[:n_tokens])

def shingles(norm: str, k: int = 5):
    toks = norm.split()
    if len(toks) < k:
        return {norm} if norm else set()
    return {" ".join(toks[i:i + k]) for i in range(len(toks) - k + 1)}

def jaccard(a, b):
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)

# ---------------------------------------------------------------- loading

def load_records(paths):
    """Parse JSONL logs. Returns (records, bad_lines, errors).

    Tolerates blank lines and `#` comment lines (hand-edited logs); a real
    parse failure still counts as a bad line and is shown in the report.
    Unreadable input files become errors instead of a traceback.
    """
    records, bad, errors = [], 0, []
    for path in paths:
        try:
            fh = open(path, "r", encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append(f"{path}: {exc.strerror or exc}")
            continue
        with fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    rec = json.loads(line)
                    if not isinstance(rec, dict):
                        raise ValueError
                    rec["_src"] = path
                    records.append(rec)
                except (json.JSONDecodeError, ValueError):
                    bad += 1
    return records, bad, errors

# ---------------------------------------------------------------- detection

def analyze(records, args):
    findings = []          # list of finding dicts
    evidence = defaultdict(list)

    accounts = defaultdict(list)
    for r in records:
        accounts[str(r.get("account", r.get("ip", "unknown")))].append(r)

    # Rule A: per-account volume
    if args.volume_threshold > 0:
        for acct, recs in accounts.items():
            if len(recs) >= args.volume_threshold:
                findings.append({
                    "rule": "high-volume-account",
                    "severity": "medium",
                    "account": acct,
                    "detail": f"{len(recs)} requests in log window",
                })

    # Rule B: repeated prompt templates
    tpl_members = defaultdict(list)
    for r in records:
        p = r.get("prompt")
        if not isinstance(p, str):
            continue
        key = template_key(normalize_prompt(p), args.template_tokens)
        tpl_members[key].append(r)
    for key, recs in tpl_members.items():
        if len(recs) >= args.template_threshold and len(set(str(x.get("prompt"))[:400] for x in recs)) < len(recs):
            findings.append({
                "rule": "repeated-prompt-template",
                "severity": "medium",
                "template": key,
                "count": len(recs),
                "accounts": sorted({str(x.get("account", "?")) for x in recs})[:10],
                "detail": f"{len(recs)} requests share the same normalized prompt prefix",
            })

    # Rule C: chain-of-thought / reasoning-trace elicitation
    cot_recs = []
    for r in records:
        p = r.get("prompt")
        if isinstance(p, str) and any(rx.search(p) for rx in COT_RES):
            cot_recs.append(r)
    if cot_recs:
        by_acct = Counter(str(r.get("account", "?")) for r in cot_recs)
        for acct, n in by_acct.items():
            ratio = n / max(len(accounts.get(acct, [r for r in cot_recs])), 1)
            findings.append({
                "rule": "cot-elicitation",
                "severity": "high" if ratio >= args.cot_ratio else "medium",
                "account": acct,
                "count": n,
                "ratio": round(ratio, 2),
                "examples": [r.get("prompt", "")[:160] for r in cot_recs
                             if str(r.get("account", "?")) == acct][:3],
                "detail": f"{n} prompts match reasoning-trace elicitation patterns",
            })

    # Rule D: coordination — one template fanned out across many accounts, or one IP behind many accounts
    tpl_accts = defaultdict(set)
    for r in records:
        p = r.get("prompt")
        if isinstance(p, str):
            tpl_accts[template_key(normalize_prompt(p), args.template_tokens)].add(
                str(r.get("account", "?")))
    for key, accts in tpl_accts.items():
        if len(accts) >= args.coordination_accounts:
            findings.append({
                "rule": "coordinated-template-fanout",
                "severity": "high",
                "template": key,
                "accounts": sorted(accts)[:20],
                "detail": f"same template used by {len(accts)} distinct accounts "
                          f"(hydra-cluster / proxy-network pattern)",
            })
    ip_accts = defaultdict(set)
    for r in records:
        if r.get("ip"):
            ip_accts[str(r["ip"])].add(str(r.get("account", "?")))
    for ip, accts in ip_accts.items():
        if len(accts) >= args.coordination_accounts:
            findings.append({
                "rule": "shared-infrastructure",
                "severity": "medium",
                "ip": ip,
                "accounts": sorted(accts)[:20],
                "detail": f"{len(accts)} accounts share source IP {ip}",
            })

    # Rule E: capability-targeting concentration
    for acct, recs in accounts.items():
        prompts = [r.get("prompt", "") for r in recs if isinstance(r.get("prompt"), str)]
        if len(prompts) < args.capability_min:
            continue
        cat_hits = Counter()
        for p in prompts:
            for cat, rxs in CAP_RES.items():
                if any(rx.search(p) for rx in rxs):
                    cat_hits[cat] += 1
        if not cat_hits:
            continue
        top_cat, top_n = cat_hits.most_common(1)[0]
        share = top_n / len(prompts)
        if share >= args.capability_share:
            findings.append({
                "rule": "capability-targeting",
                "severity": "low",
                "account": acct,
                "category": top_cat,
                "share": round(share, 2),
                "detail": f"{int(share*100)}% of {acct}'s prompts target '{top_cat}' "
                          f"— dataset-building / RL task-generation signature",
            })

    # Rule F: near-duplicate prompt bodies (template with swapped variables)
    if args.dup_check:
        shingle_cache = {}
        clusters = []  # (rep_prompt, [members])
        for r in records:
            p = r.get("prompt")
            if not isinstance(p, str):
                continue
            sh = shingles(normalize_prompt(p))
            rid = id(r)
            shingle_cache[rid] = sh
            placed = False
            for rep_id, rep_sh in clusters:
                if jaccard(sh, rep_sh) >= args.dup_similarity:
                    r["_dup_of"] = rep_id
                    placed = True
                    break
            if not placed:
                clusters.append((rid, sh))
        dup_counts = Counter(r.get("_dup_of") for r in records if "_dup_of" in r)
        for rep_id, n in dup_counts.items():
            if n >= args.dup_threshold:
                rep = next(r for r in records if id(r) == rep_id)
                findings.append({
                    "rule": "near-duplicate-prompts",
                    "severity": "medium",
                    "count": n + 1,
                    "representative": str(rep.get("prompt", ""))[:160],
                    "detail": f"{n+1} prompts are near-duplicates (>={int(args.dup_similarity*100)}% shingle overlap)",
                })

    return findings

SEV_ORDER = {"low": 0, "medium": 1, "high": 2}

def worst_severity(findings):
    if not findings:
        return "none"
    return max((f["severity"] for f in findings), key=lambda s: SEV_ORDER[s])

# ---------------------------------------------------------------- LLM judge (pluggable)

def llm_judge(findings, llm_url, model, timeout):
    """Ask an OpenAI-compatible endpoint to classify the flagged clusters.
    Returns a dict, or {'available': False, ...} when no model answers."""
    if not findings:
        return {"available": False, "skipped": "nothing flagged"}
    digest = []
    for f in findings[:25]:
        slim = {k: v for k, v in f.items() if k in
                ("rule", "severity", "detail", "examples", "template", "count")}
        digest.append(slim)
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": (
                "You are a defensive security analyst. You are given findings from a "
                "detector that scans LLM API access logs for model-distillation and "
                "model-extraction campaigns (systematic harvesting of model outputs to "
                "train a competing model). Judge the aggregate evidence: is this "
                "consistent with coordinated distillation/extraction, benign heavy use, "
                "or mixed? Reply in JSON: {\"verdict\": \"distillation\"|"
                "\"suspicious\"|\"benign\"|\"mixed\", \"confidence\": 0-1, "
                "\"rationale\": one or two sentences, \"recommended_actions\": [..]}"
            )},
            {"role": "user", "content": json.dumps(digest)[:6000]},
        ],
        "temperature": 0,
    }
    req = urllib.request.Request(
        llm_url.rstrip("/") + "/chat/completions",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode())
        text = data["choices"][0]["message"]["content"]
    except Exception as exc:  # no model, bad model, network error — rules still stand
        return {"available": False, "error": f"{type(exc).__name__}: {exc}"}
    out = {"available": True, "raw": text[:2000]}
    m = re.search(r"\{.*\}", text, re.DOTALL)
    if m:
        try:
            out.update(json.loads(m.group(0)))
        except json.JSONDecodeError:
            pass
    return out

# ---------------------------------------------------------------- main

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("logs", nargs="+", help="JSONL API access logs")
    ap.add_argument("--volume-threshold", type=int, default=100,
                    help="requests per account to flag (0 disables, default 100)")
    ap.add_argument("--template-tokens", type=int, default=8)
    ap.add_argument("--template-threshold", type=int, default=10,
                    help="identical normalized prompt prefix count to flag")
    ap.add_argument("--cot-ratio", type=float, default=0.3,
                    help="fraction of an account's requests that must be CoT elicitation for high severity")
    ap.add_argument("--coordination-accounts", type=int, default=3,
                    help="accounts sharing a template or IP before 'coordinated'")
    ap.add_argument("--capability-min", type=int, default=20)
    ap.add_argument("--capability-share", type=float, default=0.6)
    ap.add_argument("--dup-check", action="store_true",
                    help="also run O(n^2) near-duplicate prompt clustering (slow on big logs)")
    ap.add_argument("--dup-similarity", type=float, default=0.8)
    ap.add_argument("--dup-threshold", type=int, default=5)
    ap.add_argument("--llm-url", default=os.environ.get("LLM_URL", "http://127.0.0.1:8080/v1"))
    ap.add_argument("--llm-model", default=os.environ.get("LLM_MODEL", "distillation-judge"))
    ap.add_argument("--llm-timeout", type=float, default=8.0)
    ap.add_argument("--no-llm", action="store_true", help="skip the model judge entirely")
    ap.add_argument("--json-out", help="write full report to this file")
    ap.add_argument("--fail-on", choices=["low", "medium", "high"],
                    help="exit 1 if worst severity >= this level")
    args = ap.parse_args(argv)

    records, bad, load_errors = load_records(args.logs)
    for err in load_errors:
        print(f"warning: could not read {err}", file=sys.stderr)
    if not records:
        print(json.dumps({"error": "no records loaded", "bad_lines": bad,
                          "errors": load_errors}, indent=2))
        # 3 = unusable input (bad path / no parsable records), distinct
        # from 2 = nothing flagged and 1 = --fail-on tripped.
        return 3 if load_errors else 2

    findings = analyze(records, args)
    worst = worst_severity(findings)

    judge = {"available": False} if args.no_llm else llm_judge(
        findings, args.llm_url, args.llm_model, args.llm_timeout)

    report = {
        "tool": "distill_guard",
        "records": len(records),
        "bad_lines": bad,
        "load_errors": load_errors,
        "accounts": len({str(r.get("account", r.get("ip", "?"))) for r in records}),
        "worst_severity": worst,
        "findings": findings,
        "llm_judge": judge,
    }
    out = json.dumps(report, indent=2, ensure_ascii=False)
    print(out)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            fh.write(out + "\n")

    if args.fail_on and SEV_ORDER.get(worst, -1) >= SEV_ORDER[args.fail_on]:
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())