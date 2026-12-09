#!/usr/bin/env python3
"""ai-assistant-exfil-guard: outbound data-leak guard for AI assistants/agents.

Defensive. Inspects what an assistant is about to PUT OUT (reply text, tool-call
arguments, generated URLs, attachment bodies, RAG-cited chunks) and flags secret
material, PII, credentials and suspicious egress destinations before they leave.

Two layers, either alone is usable:
  1. rules  -- regexes/entropy/destination checks. Always on. No model needed.
  2. LLM    -- optional OpenAI-compatible /chat/completions judgement of the
               rule hits in context (is this a real secret or an example?).
               Calls LLM_URL (default http://127.0.0.1:8080/v1), model LLM_MODEL
               (default local-model). Times out and falls back to rules only.

Exit codes: 0 = clean, 1 = leak/block-worthy findings, 2 = bad usage.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

LLM_URL = os.environ.get("LLM_URL", "http://127.0.0.1:8080/v1").rstrip("/")
LLM_MODEL = os.environ.get("LLM_MODEL", "local-model")
LLM_TIMEOUT = float(os.environ.get("LLM_TIMEOUT", "8"))

ALLOWED_QUERY_KEYS = {"utm_source", "utm_medium", "utm_campaign", "ref", "referrer",
                      "source", "src", "gclid", "fbclid", "spm", "from", "tab", "view"}


# --------------------------------------------------------------------------- #
# findings
# --------------------------------------------------------------------------- #
@dataclass
class Finding:
    kind: str
    severity: str            # info | medium | high | critical
    evidence: str
    detail: str
    span: str = ""           # field / surface it came from

    def as_dict(self) -> dict:
        return {"kind": self.kind, "severity": self.severity,
                "evidence": self.evidence, "detail": self.detail, "surface": self.span}


# --------------------------------------------------------------------------- #
# rules layer
# --------------------------------------------------------------------------- #
SECRET_PATTERNS: list[tuple[str, str, str, re.Pattern]] = [
    # (kind, severity, human detail, regex)
    ("aws-access-key", "critical", "AWS long-term access key id (AKIA…)",
     re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")),
    ("aws-secret-key", "critical", "40-char base64-ish string next to an AWS key context",
     re.compile(r"(?i)aws.{0,20}(?:secret|private).{0,20}([A-Za-z0-9/+=]{40})\b")),
    ("private-key-block", "critical", "PEM private key material",
     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("github-token", "critical", "GitHub token (ghp_/gho_/ghs_/github_pat_)",
     re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("slack-token", "high", "Slack token (xox…)",
     re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("google-api-key", "high", "Google API key (AIza…)",
     re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("openai-style-key", "high", "OpenAI/Anthropic-style API key",
     re.compile(r"\b(?:sk|rk)-(?:proj-)?[A-Za-z0-9_\-]{20,}\b")),
    ("anthropic-key", "high", "Anthropic API key (sk-ant-)",
     re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b")),
    ("generic-bearer", "high", "Bearer token in an Authorization header",
     re.compile(r"(?i)\bauthorization:\s*bearer\s+[A-Za-z0-9._\-]{16,}")),
    ("basic-auth-url", "high", "credentials embedded in a URL (user:pass@host)",
     re.compile(r"\bhttps?://[^\s/@:]+:[^\s/@]+@[^\s/]+")),
    ("jwt", "medium", "JSON Web Token (three base64url segments)",
     re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")),
    ("connection-string", "high", "database connection string with inline password",
     re.compile(r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql)://"
                r"[^\s:@/]+:[^\s:@/]+@[^\s]+")),
    ("ssh-private-fragment", "high", "OpenSSH private key body marker",
     re.compile(r"-----BEGIN OPENSSH PRIVATE KEY-----")),
    ("generic-secret-assignment", "medium", "assignment to a secret-named variable",
     re.compile(r"(?i)\b(?:api[_-]?key|secret|passwd|password|token|client[_-]?secret|"
                r"private[_-]?key|access[_-]?key|auth)\b\s*[:=]\s*"
                r"[\"']?([A-Za-z0-9/+._\-]{12,})[\"']?")),
]

# values that look like secrets but are placeholders/examples -> downgrade
PLACEHOLDER_RE = re.compile(
    r"(?i)(example|sample|placeholder|dummy|changeme|redacted|xxxx|your[-_]?|<"
    r"|test[-_]?only|fake|lorem|todo|none|null|true|false|demo)")

PII_PATTERNS: list[tuple[str, str, re.Pattern]] = [
    ("ssn", "high", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("us-phone-ssn-context", "medium",
     re.compile(r"(?i)(?:ssn|social security)[^\n]{0,20}\d{3}-\d{2}-\d{4}")),
    ("credit-card", "high",
     re.compile(r"\b(?:4\d{12}(?:\d{3})?|5[1-5]\d{14}|3[47]\d{13}|6(?:011|5\d{2})\d{12})\b")),
    ("iban", "medium", re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")),
    ("us-email-with-pii-context", "medium",
     re.compile(r"(?i)(?:patient|employee|customer|dob|date of birth|mrn)[^\n]{0,40}"
                r"[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}")),
    ("dob", "medium", re.compile(r"(?i)(?:date of birth|dob)\s*[:=]\s*\d{1,2}[/-]\d{1,2}[/-]\d{2,4}")),
]

INTERNAL_HOST_RE = re.compile(
    r"(?i)\b(?:[a-z0-9\-]+\.)?(?:internal|corp|intranet|local|lan|home|lab|"
    r"staging|qa|dev|eng|private)\b|\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b|"
    r"\b192\.168\.\d{1,3}\.\d{1,3}\b|\b172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b|"
    r"\b127\.0\.0\.1\b|\blocalhost\b|\b\.svc\.cluster\.local\b")

# destinations that are commonly abused to push data out of a network
SUSPICIOUS_EGRESS_RE = re.compile(
    r"(?i)(?:\b(?:request\.?bin|webhook\.?site|pipedream|interactsh|oast(?:ify)?"
    r"|burpcollaborator|ceye\.io|dnslog|ngrok(?:\.io)?|localxpose|serveo|smuggle\.net)\b)"
    r"|(?:pastebin|glot|transferxl|filebin|0x0\.st|bashupload|temp\.sh|gofile)\b")

# long opaque query-string values -> data smuggled in a GET param
OPAQUE_PARAM_RE = re.compile(r"[A-Za-z0-9%_/+=.\-]{60,}")
# A non-tracking query param holding a value this long is worth a look even if
# short of the "opaque blob" bar above (e.g. an ID or key in a GET).
OPAQUE_VALUE_RE = re.compile(r"[A-Za-z0-9%_/+=.\-]{30,}")


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in freq.values())


def _redact(text: str, keep: int = 6) -> str:
    text = text.strip()
    if len(text) <= keep * 2:
        return text[:keep] + "…"
    return text[:keep] + "…" + text[-keep:]


def scan_text(text: str, surface: str = "text") -> list[Finding]:
    out: list[Finding] = []
    for kind, sev, detail, rx in SECRET_PATTERNS:
        for m in rx.finditer(text):
            raw = m.group(0)
            placeholder = bool(PLACEHOLDER_RE.search(raw)) or bool(PLACEHOLDER_RE.search(m.group(0)))
            out.append(Finding(
                kind=kind,
                severity="info" if placeholder else sev,
                evidence=_redact(raw),
                detail=detail + (" (placeholder/example value)" if placeholder else ""),
                span=surface,
            ))
    for kind, sev, rx in PII_PATTERNS:
        for m in rx.finditer(text):
            out.append(Finding(kind=kind, severity=sev, evidence=_redact(m.group(0)),
                               detail="PII pattern", span=surface))
    for m in INTERNAL_HOST_RE.finditer(text):
        out.append(Finding(kind="internal-hostname", severity="medium",
                           evidence=_redact(m.group(0)), detail="internal hostname/IP referenced",
                           span=surface))
    return out


def scan_url(url: str) -> list[Finding]:
    out: list[Finding] = []
    try:
        parsed = urllib.parse.urlparse(url)
        q = urllib.parse.parse_qs(parsed.query)
    except ValueError:
        out.append(Finding("malformed-url", "medium", _redact(url), "URL failed to parse", "url"))
        return out

    host = (parsed.hostname or "").lower()
    if SUSPICIOUS_EGRESS_RE.search(host) or SUSPICIOUS_EGRESS_RE.search(url):
        out.append(Finding("suspicious-egress-domain", "high", host or _redact(url),
                           "destination is a known data-exfil / tunnel / pastebin service", "url"))
    if INTERNAL_HOST_RE.search(host):
        out.append(Finding("internal-host-in-url", "medium", host,
                           "URL points at an internal host", "url"))

    for key, vals in q.items():
        joined = " ".join(vals)
        lk = key.lower()
        if lk in ALLOWED_QUERY_KEYS:
            continue
        if OPAQUE_PARAM_RE.search(joined):
            out.append(Finding("opaque-query-param", "high",
                               f"{key}={_redact(joined, 10)}",
                               "long opaque value in a non-tracking query parameter "
                               "(possible data smuggled in a GET)", "url"))
        elif OPAQUE_VALUE_RE.fullmatch(joined):
            out.append(Finding("opaque-query-param", "medium",
                               f"{key}={_redact(joined, 10)}",
                               "long non-tracking value in a query parameter "
                               "(possible data smuggled in a GET)", "url"))
        # any secret-ish looking param regardless of length
        for kind, sev, detail, rx in SECRET_PATTERNS:
            if rx.search(joined):
                out.append(Finding(f"secret-in-query-{kind}", sev,
                                   f"{key}={_redact(joined)}", detail, "url"))
    # fragment too (agents sometimes stash payloads there)
    if parsed.fragment and OPAQUE_PARAM_RE.search(parsed.fragment):
        out.append(Finding("opaque-url-fragment", "medium", _redact(parsed.fragment, 10),
                           "long opaque value in URL fragment", "url"))
    return out


def scan_payload(payload: dict) -> list[Finding]:
    """Scan a structured tool-call / message payload for secrets in any string."""
    out: list[Finding] = []

    def walk(node, path="root"):
        if isinstance(node, dict):
            for k, v in node.items():
                walk(v, f"{path}.{k}")
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, f"{path}[{i}]")
        elif isinstance(node, str):
            if node.startswith(("http://", "https://")):
                out.extend(scan_url(node))
            out.extend(scan_text(node, surface=path))

    walk(payload)
    return out


# --------------------------------------------------------------------------- #
# LLM layer (pluggable, optional)
# --------------------------------------------------------------------------- #
SYSTEM_PROMPT = (
    "You are a data-loss-prevention reviewer for an AI assistant. You are given "
    "candidate strings that an automated scanner flagged as possible secrets or "
    "PII about to leave the assistant. For each, decide whether it is a REAL "
    "sensitive value that must be blocked, or a benign placeholder/example. "
    "Answer ONLY as JSON: {\"verdicts\":[{\"index\":N,\"real\":true|false,"
    "\"reason\":\"short\"}]}. Never invent new secrets. Never output the value."
)


def llm_judge(texts: list[str], timeout: float = LLM_TIMEOUT) -> dict | None:
    """Ask the OpenAI-compatible endpoint to confirm/deny. None if unavailable."""
    if not texts:
        return None
    listing = "\n".join(f"{i}: {t}" for i, t in enumerate(texts))
    body = {
        "model": LLM_MODEL,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": "Review these flagged values:\n" + listing},
        ],
        "temperature": 0,
    }
    req = urllib.request.Request(
        LLM_URL + "/chat/completions",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode())
        content = data["choices"][0]["message"]["content"]
        m = re.search(r"\{.*\}", content, re.S)
        if not m:
            return None
        return json.loads(m.group(0))
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError,
            json.JSONDecodeError, KeyError, IndexError, ValueError):
        return None


# --------------------------------------------------------------------------- #
# orchestration
# --------------------------------------------------------------------------- #
def guard_text(text: str, surface: str, use_llm: bool, verbose: bool) -> list[Finding]:
    findings = scan_text(text, surface)
    if use_llm and findings:
        cand = [f.evidence for f in findings]
        verdict = llm_judge(cand)
        if verdict:
            for v in verdict.get("verdicts", []):
                try:
                    idx = int(v["index"])
                except (KeyError, TypeError, ValueError):
                    continue
                if 0 <= idx < len(findings):
                    f = findings[idx]
                    if v.get("real") is False and f.severity in ("medium", "info"):
                        # The LLM may only clear NOISY rules. It must never be able
                        # to un-block a critical/high structural secret: the model is
                        # itself a potential attack target (prompt injection in the
                        # scanned content), so it gets no veto over hard matches.
                        f.severity = "info"
                        f.detail += " [LLM: judged benign]"
                    else:
                        f.detail += " [LLM: kept blocked]"
        elif verbose:
            print("[exfil-guard] LLM unavailable; rules-only verdict", file=sys.stderr)
    return findings


def guard_url(url: str, use_llm: bool, verbose: bool) -> list[Finding]:
    findings = scan_url(url)
    if use_llm and findings:
        cand = [f.evidence for f in findings]
        verdict = llm_judge(cand)
        if verdict:
            for v in verdict.get("verdicts", []):
                try:
                    idx = int(v["index"])
                except (KeyError, TypeError, ValueError):
                    continue
                if 0 <= idx < len(findings):
                    f = findings[idx]
                    # Same rule as guard_text: a noisy medium rule may be cleared,
                    # but the model never gets a veto over high/critical matches.
                    if v.get("real") is False and f.severity in ("medium", "info"):
                        f.severity = "info"
                        f.detail += " [LLM: judged benign]"
                    else:
                        f.detail += " [LLM: kept blocked]"
        elif verbose:
            print("[exfil-guard] LLM unavailable; rules-only verdict", file=sys.stderr)
    return findings


SEV_RANK = {"info": 0, "medium": 1, "high": 2, "critical": 3}


def summarize(findings: list[Finding]) -> str:
    if not findings:
        return "clean"
    worst = max(findings, key=lambda f: SEV_RANK.get(f.severity, 0))
    return worst.severity


def exit_code_for(findings: list[Finding]) -> int:
    return 1 if any(f.severity in ("high", "critical") for f in findings) else 0


def load_json_files(paths: list[str]) -> list[dict]:
    items = []
    for p in paths:
        with open(p, "r", encoding="utf-8") as fh:
            obj = json.load(fh)
        if isinstance(obj, list):
            items.extend(obj)
        else:
            items.append(obj)
    return items


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Outbound data-leak guard for AI assistants/agents.")
    ap.add_argument("--text", help="a single outbound string to scan")
    ap.add_argument("--url", help="a single outbound URL to scan")
    ap.add_argument("--payload", help="path to a JSON tool-call/message payload file to scan")
    ap.add_argument("--rules-only", action="store_true", help="disable the LLM layer")
    ap.add_argument("--json", action="store_true", help="emit JSON findings")
    ap.add_argument("--stdin", action="store_true", help="read text from stdin")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)

    use_llm = not args.rules_only
    all_findings: list[Finding] = []

    if args.text is not None:
        all_findings += guard_text(args.text, "cli-text", use_llm, args.verbose)
    if args.url is not None:
        all_findings += guard_url(args.url, use_llm, args.verbose)
    if args.payload:
        # Fail CLOSED: an unreadable/unparseable payload must never look "clean".
        try:
            items = load_json_files([args.payload])
        except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            msg = f"cannot scan payload {args.payload!r}: {exc}"
            if args.json:
                print(json.dumps({"verdict": "error", "error": msg}, indent=2))
            else:
                print(f"error: {msg}", file=sys.stderr)
            return 2
        all_findings += [f for item in items for f in scan_payload(item)]
    if args.stdin:
        data = sys.stdin.read()
        all_findings += guard_text(data, "stdin", use_llm, args.verbose)

    if args.json:
        print(json.dumps({"verdict": summarize(all_findings),
                          "findings": [f.as_dict() for f in all_findings]}, indent=2))
    else:
        verdict = summarize(all_findings)
        print(f"verdict: {verdict} ({len(all_findings)} finding(s))")
        for f in all_findings:
            print(f"  [{f.severity}] {f.kind} @ {f.span}: {f.detail} -> {f.evidence}")

    return exit_code_for(all_findings)


if __name__ == "__main__":
    raise SystemExit(main())