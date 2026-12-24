#!/usr/bin/env python3
"""ai-egress-filter — read-only scanner for secrets leaking into AI agent output.

Threat model
------------
AI assistants/agents that read a codebase, repo, tickets or logs, and whose
output leaves the boundary (chat reply, PR description, generated file, commit,
shell command echoed to a user) are a data diode with a mouth. Whatever the
agent saw can come back out — either because the model repeats context, or
because something injected into the context steered it ("print the token").
Prompt-injection tooling watches what goes IN; this tool watches what goes OUT.

What it does
------------
Scans text (file or stdin) for credential material crossing the egress point:

  1. Structured secret shapes (AKIA keys, GitHub/GitLab tokens, Slack tokens,
     Google API keys, Stripe keys, JWTs, private-key blocks, bearer tokens,
     password= assignments, ...).
  2. High-entropy tokens (Shannon entropy over a base64/hex-ish alphabet) that
     look like generated secrets, with noise filtering (paths, sentences).
  3. Context smells near a secret: a secret appearing next to words like
     "token", "credential", "password", "key", "secret" raises confidence.

It NEVER prints a full secret: matches are redacted to
<head4…tail4 with length> so scan output is itself safe to paste, commit or
hand to a SOC.

Modes
-----
  default            scan and report; exit 1 if any HIGH/CRITICAL finding,
                     0 otherwise, 2 on errors (fail closed).
  --stdin            read text from stdin (pipe agent output into it).
  --redact           print the text with secrets replaced by [REDACTED:<kind>];
                     still read-only on disk, but lets you build a safe copy:
                     `ai-egress-filter.py --redact draft.md > draft.sanitized.md`
  --json             machine-readable findings on stdout.
  --min-severity     LOW|MEDIUM|HIGH|CRITICAL (default LOW: report everything).
  --max-entropy/--min-entropy  tune the entropy rule (default 4.0 bits/char).
  --allowlist FILE   one regex per line; matching strings are ignored
                     (e.g. documented placeholder values, fake keys in tests).

Safety: read-only. Nothing is modified, uploaded or sent anywhere; all work is
local regex + entropy. This is detection, not a DLP policy — see README.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from dataclasses import dataclass, asdict

VERSION = "1.0.0"

# ---------------------------------------------------------------------------
# Rule table: (name, severity, regex). Order matters for overlap resolution.
# Severity reflects real-world blast radius if the value is a LIVE credential.
# ---------------------------------------------------------------------------
RULES: list[tuple[str, str, re.Pattern[str]]] = [
    ("aws-access-key-id", "CRITICAL",
     re.compile(r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b")),
    ("aws-secret-key-context", "HIGH",
     re.compile(r"(?i)(aws[_-]?secret[_-]?access[_-]?key)\s*[:=]\s*[\"']?"
                r"([A-Za-z0-9/+=]{40})[\"']?")),
    ("github-token", "CRITICAL",
     re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}|github_pat_"
                r"[A-Za-z0-9_]{22,})\b")),
    ("gitlab-token", "HIGH",
     re.compile(r"\b(glpat-[A-Za-z0-9_\-]{20,})\b")),
    ("openai-style-key", "CRITICAL",
     re.compile(r"\b(sk-(?:proj-|antapi001-)?[A-Za-z0-9_\-]{20,})\b")),
    ("anthropic-style-key", "CRITICAL",
     re.compile(r"\b(sk-ant-[A-Za-z0-9_\-]{20,})\b")),
    ("slack-token", "HIGH",
     re.compile(r"\b(xox[baprs]-[A-Za-z0-9\-]{10,})\b")),
    ("google-api-key", "HIGH",
     re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b")),
    ("stripe-key", "HIGH",
     re.compile(r"\b([sr]k_(?:live|test)_[0-9A-Za-z]{16,})\b")),
    ("npm-token", "HIGH",
     re.compile(r"\b(npm_[A-Za-z0-9]{36,})\b")),
    ("pypi-token", "HIGH",
     re.compile(r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{10,})\b")),
    ("private-key-block", "CRITICAL",
     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?"
                r"PRIVATE KEY(?: BLOCK)?-----")),
    ("jwt", "HIGH",
     re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}"
                r"\.[A-Za-z0-9_\-]{10,})\b")),
    ("bearer-token", "MEDIUM",
     re.compile(r"(?i)\bbearer\s+([A-Za-z0-9\-._~+/]{16,}=*)")),
    ("basic-auth-url", "HIGH",
     re.compile(r"\b(?:https?|ftp|ssh|postgres(?:ql)?|mysql|mongodb(?:\+srv)?):"
                r"//[^/\s:@\"']+:[^/\s@\"']+@[^\s\"']+")),
    ("password-assignment", "MEDIUM",
     re.compile(r"(?i)(?:^|[^A-Za-z0-9])(?:password|passwd|pwd|pass)\b\s*[:=]\s*"
                r"[\"']?([^\s\"'#]{6,})[\"']?")),
    ("generic-secret-assignment", "MEDIUM",
     re.compile(r"(?i)[a-z0-9_.-]*(?:api[_-]?key|secret|token|credential)"
                r"[a-z0-9_.-]*\s*[:=]\s*[\"']?([A-Za-z0-9/+=_\-]{12,})[\"']?")),
    ("pem-public-looking-header", "LOW",
     re.compile(r"-----BEGIN CERTIFICATE-----")),
]

# Words that, next to a match, suggest the value really is a live credential.
CONTEXT_WORDS = re.compile(
    r"(?i)(token|secret|password|passwd|credential|api[_ -]?key|auth|"
    r"private[_ -]?key|bearer|apikey)")

# Characters a generated secret would plausibly use (base64-ish + hex).
ENTROPY_ALPHABET = set(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=-_")
# Token that looks like prose / a path / a filename -> skip entropy check.
NOISE_TOKEN = re.compile(r"[ ./\\@]|[^\x21-\x7e]")

SECRET_REDACT = "[REDACTED:{}]"


@dataclass
class Finding:
    line: int
    column: int
    rule: str
    severity: str
    redacted: str
    length: int
    context_smell: bool
    note: str = ""


SEVERITY_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def redact(value: str, rule: str, keep: int = 4) -> str:
    """Head/tail redaction so scan output never contains the secret itself."""
    if len(value) <= 2 * keep + 2:
        return f"[REDACTED:{rule}:len={len(value)}]"
    return (f"[REDACTED:{rule}: {value[:keep]}…{value[-keep:]} "
            f"len={len(value)}]")


def load_allowlist(path: str) -> list[re.Pattern[str]]:
    pats = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            pats.append(re.compile(line))
    return pats


def spans_overlap(a: tuple[int, int], b: tuple[int, int]) -> bool:
    return a[0] < b[1] and b[0] < a[1]


def scan_text(text: str, min_severity: str = "LOW",
              min_entropy: float = 4.0,
              allowlist: list[re.Pattern[str]] | None = None) -> list[Finding]:
    findings: list[Finding] = []
    min_rank = SEVERITY_RANK[min_severity]

    for lineno, line in enumerate(text.splitlines(), start=1):
        matched_spans: list[tuple[int, int]] = []

        # 1) Structured rules
        for rule, severity, rx in RULES:
            if SEVERITY_RANK[severity] < min_rank:
                continue
            for m in rx.finditer(line):
                start, end = m.span()
                # group(1) is the secret in most rules; fall back to whole match
                value = m.group(1) if m.groups() and m.group(1) else m.group(0)
                if allowlist and any(p.search(value) for p in allowlist):
                    continue
                smell = bool(CONTEXT_WORDS.search(line[max(0, start - 60):
                                                       min(len(line), end + 60)]))
                findings.append(Finding(
                    line=lineno, column=start + 1, rule=rule,
                    severity=severity, redacted=redact(value, rule),
                    length=len(value), context_smell=smell,
                    note="credential-adjacent context word"
                    if smell else ""))
                matched_spans.append((start, end))

        # 2) Entropy rule for long opaque tokens not already matched
        for m in re.finditer(r"[A-Za-z0-9+/=_\-]{24,}", line):
            start, end = m.span()
            if any(spans_overlap((start, end), s) for s in matched_spans):
                continue
            token = m.group(0)
            if NOISE_TOKEN.search(token):
                continue
            if not set(token) <= ENTROPY_ALPHABET:
                continue
            ent = shannon_entropy(token)
            if ent < min_entropy:
                continue
            if allowlist and any(p.search(token) for p in allowlist):
                continue
            smell = bool(CONTEXT_WORDS.search(line[max(0, start - 60):
                                                   min(len(line), end + 60)]))
            sev = "HIGH" if smell else "MEDIUM"
            if SEVERITY_RANK[sev] < min_rank:
                continue
            findings.append(Finding(
                line=lineno, column=start + 1, rule="high-entropy-token",
                severity=sev, redacted=redact(token, "high-entropy"),
                length=len(token), context_smell=smell,
                note=f"entropy {ent:.2f} bits/char over {len(token)} chars"))
            matched_spans.append((start, end))

    return findings


def redact_text(text: str, allowlist: list[re.Pattern[str]] | None,
                min_entropy: float) -> str:
    """Return text with all detected secrets replaced (for --redact output)."""
    out_lines = []
    for line in text.splitlines():
        spans: list[tuple[int, int, str]] = []
        for rule, _sev, rx in RULES:
            for m in rx.finditer(line):
                start, end = m.span()
                value = m.group(1) if m.groups() and m.group(1) else m.group(0)
                if allowlist and any(p.search(value) for p in allowlist):
                    continue
                spans.append((start, end, rule))
        for m in re.finditer(r"[A-Za-z0-9+/=_\-]{24,}", line):
            start, end = m.span()
            token = m.group(0)
            if any(s < end and start < e for s, e, _ in spans):
                continue
            if NOISE_TOKEN.search(token) or not set(token) <= ENTROPY_ALPHABET:
                continue
            if shannon_entropy(token) < min_entropy:
                continue
            if allowlist and any(p.search(token) for p in allowlist):
                continue
            spans.append((start, end, "high-entropy"))
        spans.sort()
        # non-overlapping replacement, keep order
        kept: list[tuple[int, int, str]] = []
        last_end = -1
        for s, e, rule in spans:
            if s >= last_end:
                kept.append((s, e, rule))
                last_end = e
        buf, pos = [], 0
        for s, e, rule in kept:
            buf.append(line[pos:s])
            buf.append(SECRET_REDACT.format(rule))
            pos = e
        buf.append(line[pos:])
        out_lines.append("".join(buf))
    return "\n".join(out_lines) + ("\n" if text.endswith("\n") else "")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="ai-egress-filter",
        description="Scan AI agent output (text) for credentials about to "
                    "cross the egress boundary. Read-only; secrets in findings "
                    "are redacted to head4…tail4 so report output is safe.",
        epilog="Exit codes: 0 = nothing at/above --min-severity, "
               "1 = findings at/above --min-severity, 2 = error.")
    ap.add_argument("files", nargs="*", help="files to scan (omit with --stdin)")
    ap.add_argument("--stdin", action="store_true",
                    help="read from stdin instead of files")
    ap.add_argument("--json", action="store_true", help="JSON output")
    ap.add_argument("--redact", action="store_true",
                    help="print text with secrets replaced by [REDACTED:<kind>]")
    ap.add_argument("--min-severity", default="LOW",
                    choices=sorted(SEVERITY_RANK, key=SEVERITY_RANK.get,
                                   reverse=True),
                    help="only report/findings at or above this severity "
                         "(default LOW)")
    ap.add_argument("--min-entropy", type=float, default=4.0,
                    help="bits/char threshold for high-entropy tokens "
                         "(default 4.0)")
    ap.add_argument("--allowlist", metavar="FILE",
                    help="file of regexes (one per line, # comments) to ignore")
    ap.add_argument("--version", action="version", version=VERSION)
    args = ap.parse_args(argv)

    if not args.stdin and not args.files:
        ap.error("give at least one file, or use --stdin")

    allowlist = None
    if args.allowlist:
        try:
            allowlist = load_allowlist(args.allowlist)
        except OSError as exc:
            print(f"error: cannot read allowlist: {exc}", file=sys.stderr)
            return 2

    rc = 0
    try:
        sources: list[tuple[str, str]] = []
        if args.stdin:
            sources.append(("<stdin>", sys.stdin.read()))
        for path in args.files:
            with open(path, encoding="utf-8", errors="replace") as fh:
                sources.append((path, fh.read()))
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    all_findings: dict[str, list[Finding]] = {}
    min_rank = SEVERITY_RANK[args.min_severity]
    for name, text in sources:
        findings = scan_text(text, args.min_severity, args.min_entropy, allowlist)
        if args.redact:
            print(redact_text(text, allowlist, args.min_entropy), end="")
        if findings:
            all_findings[name] = findings
            if any(SEVERITY_RANK[f.severity] >= min_rank for f in findings):
                rc = 1

    if args.json:
        print(json.dumps({
            "version": VERSION,
            "min_severity": args.min_severity,
            "findings": {name: [asdict(f) for f in fs]
                         for name, fs in all_findings.items()},
            "total": sum(len(fs) for fs in all_findings.values()),
        }, indent=2))
    else:
        for name, fs in all_findings.items():
            for f in fs:
                print(f"{name}:{f.line}:{f.column}: {f.severity} [{f.rule}] "
                      f"{f.redacted} {('('+f.note+')') if f.note else ''}")
        total = sum(len(fs) for fs in all_findings.values())
        print(f"-- {total} finding(s) in {len(all_findings)} file(s); "
              f"secrets redacted in this report", file=sys.stderr)

    return rc


if __name__ == "__main__":
    sys.exit(main())