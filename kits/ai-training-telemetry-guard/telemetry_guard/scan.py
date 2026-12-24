#!/usr/bin/env python3
"""
telemetry_guard - pre-training / pre-upload scanner for on-device AI telemetry.

Finds secrets and PII in training data BEFORE it is used to train or fine-tune
an AI agent, or before a device sends a training batch / telemetry export off
the device. Defensive only: it reads local files and prints a report; it
optionally asks an OpenAI-compatible endpoint (LLM_URL) to review flagged
spans, and works fully with rules alone when no model answers.

Modes
  scan <dir-or-file>...        scan a corpus of training files (jsonl, txt, csv, log...)
  dataset-audit <file.jsonl>   audit structured training samples
                                (fields: text | prompt | completion | messages[])

Exit codes: 0 = clean, 1 = findings (medium+), 2 = findings incl. critical,
            3 = usage/IO error.
"""
import argparse
import base64
import json
import math
import os
import re
import sys
import urllib.request

try:
    import tomllib  # py3.11+
except ImportError:
    tomllib = None

LLM_URL = os.environ.get("LLM_URL", "http://127.0.0.1:8080/v1")
LLM_MODEL = os.environ.get("LLM_MODEL", "")
MAX_FILE_BYTES = 50 * 1024 * 1024

# ---------------------------------------------------------------- rules ----
# All patterns below are shapes of real-world secret/PII formats. The sample
# values used in tests are fake and live only in samples/ and tests/.

RULES = []  # (name, severity, compiled regex, note)


def rule(name, severity, pattern, note="", flags=re.IGNORECASE):
    RULES.append((name, severity, re.compile(pattern, flags), note))


# cloud / repo tokens
rule("aws-access-key", "critical", r"\b((?:ASIA|AKIA)[0-9A-Z]{16})\b")
rule("github-token", "critical", r"\b(gh[pousr]_[A-Za-z0-9]{36,})\b")
rule("slack-token", "high", r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b")
rule("google-api-key", "high", r"\b(AIza[0-9A-Za-z_\-]{35})\b")
rule("stripe-secret-key", "high", r"\b(sk_live_[0-9a-zA-Z]{16,})\b")
rule("openai-style-key", "high", r"\b(sk-[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{10,})\b")
rule("private-key-block", "critical",
    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----")
rule("jwt", "high", r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")
rule("basic-auth-url", "critical", r"\b[a-z][a-z0-9+.\-]*://[^/\s:@]{1,64}:([^@\s/]{3,})@[^/\s]+")
rule("connection-string-pw", "critical",
    r"(?:Password|PWD)\s*=\s*[^;\s'\"]{4,}[^;\n]*;", flags=re.IGNORECASE)
_QC = chr(39) + chr(34)  # quote characters allowed around values
rule("password-assignment", "high",
     "(?<![A-Za-z0-9])((?:password|passwd|passphrase|pwd|pass|secret(?:[_-]?key)?|api[_-]?key|access[_-]?key|client[_-]?secret|token|credential)(?:[A-Za-z0-9_]*(?:key|secret|token))?)[" + _QC + "]?[ ]*[:=][ ]*[" + _QC + "]{0,1}([^ \t" + _QC + "]{6,})",
     note="credential-shaped assignment in captured text")
rule("slack-webhook", "medium",
    r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+")
rule("generic-high-entropy", "medium",
    r"\b(?=[A-Za-z0-9+/_\-]{20,}\b)(?=[A-Za-z0-9+/_\-]*[0-9])(?=[A-Za-z0-9+/_\-]*[A-Za-z])[A-Za-z0-9+/_\-]{20,}\b",
    note="long high-entropy token; review by hand")

# PII
rule("ssn", "critical", r"\b(?!000|666|9\d\d)(\d{3})-(?!00)(\d{2})-(?!0000)(\d{4})\b")
rule("us-credit-card", "high",
    r"\b(?:4\d{3}[ \-]\d{4}[ \-]\d{4}[ \-]\d{3,6}|5[1-5]\d{2}[ \-]\d{4}[ \-]\d{4}[ \-]\d{4}|3[47]\d{2}[ \-]\d{6}[ \-]\d{5}|6(?:011|5\d{2})[ \-]?\d{4}[ \-]?\d{4}[ \-]?\d{4}|(?:4\d{12}|5[1-5]\d{14}|3[47]\d{13}|6(?:011|5\d{2})\d{12})\d{0,3})\b")
rule("email", "medium", r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
rule("us-phone", "medium",
    r"\b(?:\+?1[\s.\-]?)?\(?\d{3}\)?[\s.\-]\d{3}[\s.\-]\d{4}\b")
rule("ibban", "medium", r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,28}\b")

# canary marker convention (defenders plant these; detection is defensive)
rule("canary-token", "critical", r"CANARY[-_][A-Za-z0-9_\-]{4,}",
     note="defender-planted canary found in data destined for training")

TEXT_SUFFIXES = {".jsonl", ".json", ".txt", ".csv", ".tsv", ".log", ".ndjson",
                 ".md", ".yaml", ".yml", ".toml", ".xml"}


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    n = len(s)
    return -sum((f / n) * math.log2(f / n) for f in freq.values())


def scan_text(text: str, path: str, lineno=None):
    findings = []
    # strongest rules first so the generic entropy rule cannot shadow them
    ordered = sorted(RULES, key=lambda r: 0 if r[0] != "generic-high-entropy" else 1)
    generic_seen = set()
    for name, severity, rx, note in ordered:
        for m in rx.finditer(text):
            value = m.group(1) if m.groups() else m.group(0)
            if name == "us-credit-card" and not luhn_ok(re.sub(r"[^0-9]", "", m.group(0))):
                continue  # failed Luhn: not a card number shape we trust
            if name == "generic-high-entropy":
                # only skip values that a concrete rule already covered
                if any(value in v or v in value for v in generic_seen):
                    continue
                if shannon_entropy(value) < 3.2:
                    continue
                generic_seen.add(value)
            findings.append({
                "rule": name, "severity": severity, "file": path,
                "line": lineno, "match": redact(value), "note": note,
            })
    return findings


def redact(value: str) -> str:
    if len(value) <= 6:
        return "*" * len(value)
    return value[:3] + "*" * min(len(value) - 5, 24) + value[-2:]


def luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for d in reversed(digits):
        n = int(d)
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return total % 10 == 0


def iter_files(paths):
    for p in paths:
        if os.path.isdir(p):
            for root, _dirs, files in os.walk(p):
                for f in sorted(files):
                    yield os.path.join(root, f)
        elif os.path.isfile(p):
            yield p
        else:
            print(f"error: no such path: {p}", file=sys.stderr)
            sys.exit(3)


def scan_file(path, audit_dataset=False):
    findings = []
    try:
        size = os.path.getsize(path)
        if size > MAX_FILE_BYTES:
            print(f"warn: skipping oversized file {path}", file=sys.stderr)
            return findings
        ext = os.path.splitext(path)[1].lower()
        if ext not in TEXT_SUFFIXES and not audit_dataset:
            return findings
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            if audit_dataset or ext in (".jsonl", ".ndjson"):
                for i, line in enumerate(fh, 1):
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        findings += scan_text(line, path, i)
                        continue
                    findings += audit_record(rec, path, i)
                    findings += scan_text(line, path, i)  # structural too
            else:
                for i, line in enumerate(fh, 1):
                    findings += scan_text(line, path, i)
    except OSError as e:
        print(f"error: cannot read {path}: {e}", file=sys.stderr)
    # dedupe (structural pass may repeat record hits)
    uniq = {}
    for f in findings:
        uniq[(f["rule"], f["file"], f["line"], f["match"])] = f
    return list(uniq.values())


def audit_record(rec, path, lineno):
    """Pull free text out of a structured training record and scan fields."""
    findings = []
    if isinstance(rec, str):
        return scan_text(rec, path, lineno)
    texts = []
    for key in ("text", "prompt", "completion", "input", "output", "content"):
        v = rec.get(key) if isinstance(rec, dict) else None
        if isinstance(v, str):
            texts.append(v)
        elif isinstance(v, list):  # e.g. messages
            for msg in v:
                if isinstance(msg, dict) and isinstance(msg.get("content"), str):
                    texts.append(msg["content"])
    if isinstance(rec, dict):
        meta = rec.get("metadata") or rec.get("meta") or {}
        if isinstance(meta, dict):
            for k, v in meta.items():
                if isinstance(v, str):
                    texts.append(f"{k}: {v}")
    for t in texts:
        findings += scan_text(t, path, lineno)
    return findings


# ------------------------------------------------------------------ LLM ----
def llm_review(findings, timeout=10):
    """Optional: ask an OpenAI-compatible endpoint to judge flagged spans.
    Rules stay authoritative; if the model is unreachable we simply skip."""
    if not findings:
        return []
    candidates = [f for f in findings if f["severity"] in ("critical", "high")][:12]
    if not candidates:
        return []
    payload = {
        "model": LLM_MODEL or "local",
        "messages": [
            {"role": "system", "content": (
                "You are a defensive data-privacy reviewer. For each labeled span "
                "decide: is it a real-looking secret/credential/PII that must not "
                "enter AI training data, or a false positive? Answer one short "
                "line per span: <label> REAL | FALSE_POSITIVE | UNSURE - reason.")},
            {"role": "user", "content": "\n".join(
                f"[{i}] ({f['rule']}) {f['match']}" for i, f in enumerate(candidates))},
        ],
        "temperature": 0,
    }
    req = urllib.request.Request(
        LLM_URL.rstrip("/") + "/chat/completions",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read().decode())
        verdict = data["choices"][0]["message"]["content"]
        return [{"llm_verdict": verdict.strip(), "spans": [f["match"] for f in candidates]}]
    except Exception:
        return []  # rules-only mode: fine, keep going


# ---------------------------------------------------------------- report ---
SEV_ORDER = {"critical": 2, "high": 1, "medium": 0}


def main():
    ap = argparse.ArgumentParser(description="Pre-training telemetry / dataset secret scanner")
    ap.add_argument("mode", choices=["scan", "dataset-audit"])
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--rules-only", action="store_true", help="never call the LLM")
    ap.add_argument("--json", action="store_true", help="JSON report to stdout")
    ap.add_argument("--min-severity", choices=["low", "medium", "high", "critical"],
                    default="low")
    args = ap.parse_args()

    findings = []
    for path in iter_files(args.paths):
        findings += scan_file(path, audit_dataset=(args.mode == "dataset-audit"))

    llm_out = []
    if not args.rules_only and findings:
        llm_out = llm_review(findings)

    threshold = SEV_ORDER.get(args.min_severity, -1)
    findings = [f for f in findings if SEV_ORDER.get(f["severity"], -1) >= threshold]
    findings.sort(key=lambda f: -SEV_ORDER.get(f["severity"], 0))

    if args.json:
        print(json.dumps({"findings": findings, "llm_review": llm_out}, indent=2))
    else:
        print(f"telemetry_guard: {len(findings)} finding(s) across scan")
        for f in findings:
            loc = f["file"] + (f":{f['line']}" if f["line"] else "")
            print(f"  [{f['severity'].upper():8}] {f['rule']:24} {loc}  {f['match']}")
            if f["note"]:
                print(f"             note: {f['note']}")
        for v in llm_out:
            print("  LLM review:")
            for ln in v["llm_verdict"].splitlines():
                print(f"             {ln}")

    sevs = {f["severity"] for f in findings}
    if "critical" in sevs:
        sys.exit(2)
    if findings:
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
