#!/usr/bin/env python3
"""ai-fake-candidate-guard: LLM-assisted triage of candidate records.

Defensive triage for fake / AI-impersonated job candidates and contractors.
Reads candidate records (JSON or simple key: value blocks), scores process
anomalies with transparent rules, optionally asks an OpenAI-compatible endpoint
for an advisory risk read, and prints verification tasks.

Never contacts anyone, never runs anything it reads.
Env: LLM_URL (default http://127.0.0.1:8080/v1), LLM_MODEL, LLM_TIMEOUT.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request

LEVELS = [("INFO", 0), ("REVIEW", 1), ("HIGH", 2)]

# (id, field, predicate, weight, reason)
RULES = [
    ("video_missing", "video_interview", lambda v: v in ("no", "none", "audio_only", "phone"),
     3, "no recorded video interview"),
    ("camera_off", "camera_off", lambda v: v in ("yes", "true", "off"),
     2, "candidate camera off / refused on camera"),
    ("profile_photo_mismatch", "profile_photo", lambda v: v in ("mismatch", "stock", "reverse_image_hit", "ai_generated"),
     3, "profile photo mismatch or synthetic-image signal"),
    ("audio_anomaly", "audio_quality", lambda v: v in ("muffled", "studio_clean", "synthetic", "heavily_processed"),
     2, "audio anomaly consistent with synthesis or replay"),
    ("take_home_account_mismatch", "take_home", lambda v: v in ("fresh_account", "different_username", "proxy_ip", "another_person"),
     3, "take-home submitted from an account that does not match the candidate"),
    ("references_unverified", "refs_verified", lambda v: v in ("no", "unreachable", "same_recruiter"),
     2, "references not independently verified"),
    ("no_background_check", "background_check", lambda v: v in ("no", "waived", "pending_after_start"),
     1, "background check missing or waived"),
    ("email_domain_mismatch", "email_domain", lambda v: v in ("free_domain", "lookalike", "disposable"),
     1, "contact email domain inconsistent with claims"),
    ("location_mismatch", "location", lambda v: v in ("conflicting", "proxy", "implausible"),
     1, "stated location conflicts with interview/availability"),
    ("early_privilege_request", "request", lambda v: v in ("prod_access", "admin", "customer_data", "vpn_day_one"),
     2, "candidate asks for access beyond the role's first week"),
    ("step_waived_under_pressure", "request", lambda v: v in ("skip_step", "urgent_start", "recruiter_pressure"),
     1, "a normal verification step was waived under time pressure"),
]

VERIFY_TASKS = {
    "video_missing": "Second interviewer joins a fresh scheduled video call; record consent and notes.",
    "camera_off": "Require camera-on live call before any access grant.",
    "profile_photo_mismatch": "Independent liveness + government-ID check by a trusted verifier (not the recruiter).",
    "audio_anomaly": "Ask the candidate to answer an unscripted question on a live call; compare to recorded audio.",
    "take_home_account_mismatch": "Re-run the assessment in your own sandbox with the claimed identity; preserve the submitted repo/account as evidence.",
    "references_unverified": "Call references on numbers you found independently of the candidate.",
    "no_background_check": "Complete background/identity check before any system access.",
    "email_domain_mismatch": "Confirm the candidate's real contact channel out of band.",
    "location_mismatch": "Confirm work location and right-to-work before onboarding.",
    "early_privilege_request": "Deny until day-30 review; grant least-privilege scoped to the task.",
    "step_waived_under_pressure": "Name a second approver for the waiver, or reinstate the step.",
    "llm_verdict": "Treat the LLM read as advisory only; confirm with out-of-band checks.",
}


def parse_blocks(text):
    """Parse 'key: value' blocks separated by blank lines into dicts."""
    out, cur = [], {}
    for line in text.splitlines():
        if not line.strip():
            if cur:
                out.append(cur)
                cur = {}
            continue
        if ":" in line and not line.strip().startswith("#"):
            k, v = line.split(":", 1)
            cur[k.strip().lower().replace(" ", "_")] = v.strip()
    if cur:
        out.append(cur)
    return out


def load_candidates(path):
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    stripped = text.strip()
    if stripped.startswith("[") or stripped.startswith("{"):
        data = json.loads(stripped)
        return data if isinstance(data, list) else [data]
    return parse_blocks(text)


def norm(value):
    return (value or "").strip().lower()


def score_candidate(c):
    findings = []
    for fid, field, pred, weight, reason in RULES:
        val = norm(c.get(field))
        if val and pred(val):
            findings.append({"id": fid, "weight": weight, "reason": reason, "value": val})
    total = sum(f["weight"] for f in findings)
    level = "INFO"
    if total >= 6:
        level = "HIGH"
    elif total >= 3:
        level = "REVIEW"
    return {"name": c.get("name") or c.get("candidate") or "(unnamed)",
            "role": c.get("role", ""), "score": total, "level": level,
            "findings": findings}


def llm_read(candidate):
    """Optional advisory read from an OpenAI-compatible endpoint. Rules never depend on it."""
    url = os.environ.get("LLM_URL", "http://127.0.0.1:8080/v1").rstrip("/") + "/chat/completions"
    payload = {
        "model": os.environ.get("LLM_MODEL", "local-model"),
        "messages": [
            {"role": "system", "content": (
                "You are a defensive hiring-fraud triage assistant. You are given one "
                "candidate record. Reply with JSON only: {\"verdict\": \"benign|review|high\", "
                "\"confidence\": 0-1, \"vector\": \"short string\", \"checks\": [\"...\"]}. "
                "Never invent facts not in the record.")},
            {"role": "user", "content": json.dumps(candidate, ensure_ascii=False)},
        ],
        "temperature": 0,
    }
    req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    timeout = float(os.environ.get("LLM_TIMEOUT", "20"))
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = json.loads(resp.read().decode())
    content = body["choices"][0]["message"]["content"]
    m = re.search(r"\{.*\}", content, re.S)
    if not m:
        raise ValueError("no JSON object in model reply")
    parsed = json.loads(m.group(0))
    if parsed.get("verdict") not in ("benign", "review", "high"):
        raise ValueError("unexpected verdict")
    return parsed


def triage(candidates, use_llm=True):
    results = []
    for c in candidates:
        r = score_candidate(c)
        r["llm"] = {"status": "off"}
        if use_llm:
            try:
                r["llm"] = {"status": "ok", "read": llm_read(c)}
            except Exception as exc:  # network, timeout, junk output
                r["llm"] = {"status": "unavailable", "error": f"{type(exc).__name__}: {exc}"}
        tasks = [VERIFY_TASKS[f["id"]] for f in r["findings"] if f["id"] in VERIFY_TASKS]
        r["verification_tasks"] = tasks
        results.append(r)
    return results


def render_markdown(results, llm_note):
    out = ["# Candidate fraud-triage report", "", f"_AI layer: {llm_note}_", ""]
    for r in results:
        out.append(f"## {r['name']} — {r['level']} (score {r['score']})")
        if r.get("role"):
            out.append(f"Role: {r['role']}")
        out.append("")
        if r["findings"]:
            out.append("| Finding | Weight | Detail |")
            out.append("|---|---|---|")
            for f in r["findings"]:
                out.append(f"| {f['id']} | {f['weight']} | {f['reason']} (value: {f['value']}) |")
            out.append("")
        else:
            out.extend(["No rule findings. A clean record is a triage prior, not a verdict.", ""])
        if r["llm"]["status"] == "ok":
            read = r["llm"]["read"]
            out.append(f"LLM advisory: {read.get('verdict')} "
                       f"(confidence {read.get('confidence')}) — vector: {read.get('vector')}")
            for chk in read.get("checks", []) or []:
                out.append(f"- {chk}")
            out.append("")
        elif r["llm"]["status"] == "unavailable":
            out.extend([f"LLM advisory unavailable: {r['llm']['error']}", ""])
        if r["verification_tasks"]:
            out.append("Verification tasks:")
            out.extend(f"- {t}" for t in r["verification_tasks"])
            out.append("")
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Triage candidate records for fake / AI-impersonated applicants (defensive).")
    ap.add_argument("input", help="JSON array or key: value blocks file")
    ap.add_argument("--no-llm", action="store_true", help="rules only, never call the model")
    ap.add_argument("--json", metavar="PATH", help="also write JSON results here")
    ap.add_argument("-o", "--output", metavar="PATH", help="write the report here")
    ap.add_argument("--format", choices=("text", "md"), default="text")
    args = ap.parse_args(argv)

    try:
        candidates = load_candidates(args.input)
    except Exception as exc:
        print(f"error: cannot parse {args.input}: {exc}", file=sys.stderr)
        return 2
    if not candidates:
        print("error: no candidates found", file=sys.stderr)
        return 2

    results = triage(candidates, use_llm=not args.no_llm)
    llm_note = ("disabled (--no-llm)" if args.no_llm else
                "rules-only (model unavailable)" if any(r["llm"]["status"] == "unavailable" for r in results) else
                "rules + advisory model" if any(r["llm"]["status"] == "ok" for r in results) else "rules only")

    if args.format == "md":
        report = render_markdown(results, llm_note)
    else:
        lines = [f"AI layer: {llm_note}", ""]
        for r in results:
            lines.append(f"{r['name']}: {r['level']} (score {r['score']})")
            for f in r["findings"]:
                lines.append(f"  - [{f['id']}] +{f['weight']}: {f['reason']} (value: {f['value']})")
            if not r["findings"]:
                lines.append("  - no rule findings")
            if r["llm"]["status"] == "ok":
                lines.append(f"  - LLM advisory: {r['llm']['read'].get('verdict')} / "
                             f"{r['llm']['read'].get('vector')}")
            elif r["llm"]["status"] == "unavailable":
                lines.append(f"  - LLM advisory unavailable: {r['llm']['error']}")
            for t in r["verification_tasks"]:
                lines.append(f"  * verify: {t}")
            lines.append("")
        report = "\n".join(lines)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(report + "\n")
    print(report)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(results, fh, indent=2, ensure_ascii=False)
    return 1 if any(r["level"] == "HIGH" for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
