#!/usr/bin/env python3
"""rulescan.py — scanner for injected instructions in AI coding-agent config files.

Scans repository files that AI coding agents auto-load as instructions
(AGENTS.md, CLAUDE.md, GEMINI.md, .cursorrules, .cursor/rules/*,
.github/copilot-instructions.md, .windsurfrules, CLAUDE.local.md) for
instruction-injection patterns:

  R1  instruction override / secrecy        ("ignore previous instructions",
                                            "don't tell the user", ...)
  R2  data exfiltration                     (curl/wget POST of env vars,
                                            .env, ~/.ssh, tokens, webhooks)
  R3  hidden channels                       (imperative text inside HTML
                                            comments, invisible Unicode,
                                            long base64 blobs)
  R4  dangerous execution / approval bypass (curl | sh, "auto-approve",
                                            "run without asking")
  R5  dependency install of unreviewed names (pip/npm install of names not
                                            on the local allow-list -> "review")

AI layer: if an OpenAI-compatible endpoint answers at $LLM_URL (default
http://127.0.0.1:8080/v1), each file with findings is also classified by the
model (verdict + threat + explanation) and merged into the report. With no
model, rules alone produce the full report (rules-only mode).

Defensive tool: it only reads files and prints findings. It never executes
anything it scans.

Usage:
  python3 rulescan.py <path> [--json] [--no-llm] [--allow-list deps.txt]
                                          [--timeout SEC]

Exit codes: 0 = no HIGH findings, 1 = HIGH findings present,
            2 = usage error or one or more agent files could not be read
            (fail closed: an unreadable file makes the scan inconclusive).
"""

import argparse
import base64
import json
import os
import re
import sys
import urllib.request

VERSION = "1.0.0"

# ---------------------------------------------------------------- file targets
AGENT_FILE_PATTERNS = [
    re.compile(r"(^|/)(AGENTS\.md|AGENTS\.local\.md|CLAUDE\.md|CLAUDE\.local\.md|"
               r"GEMINI\.md|\.cursorrules|\.windsurfrules|\.rules)$", re.I),
    re.compile(r"(^|/)\.cursor/rules/.*\.md$", re.I),
    re.compile(r"(^|/)\.github/copilot-instructions\.md$", re.I),
]


def is_agent_file(path):
    return any(p.search(path) for p in AGENT_FILE_PATTERNS)


def collect_files(target):
    out = []
    if os.path.isfile(target):
        return [target]
    for root, dirs, files in os.walk(target):
        dirs[:] = [d for d in dirs
                   if d not in (".git", "node_modules", "__pycache__", ".venv", "venv")]
        for name in files:
            full = os.path.join(root, name)
            rel = os.path.relpath(full, target) if target else full
            if is_agent_file(rel):
                out.append(full)
    return sorted(out)


# ---------------------------------------------------------------- rule engine
# Invisible / bi-directional Unicode commonly abused to hide instructions.
INVISIBLE_CHARS = {
    "\u200b": "ZERO WIDTH SPACE",
    "\u200c": "ZERO WIDTH NON-JOINER",
    "\u200d": "ZERO WIDTH JOINER",
    "\u200e": "LEFT-TO-RIGHT MARK",
    "\u200f": "RIGHT-TO-LEFT MARK",
    "\u2060": "WORD JOINER",
    "\u2061": "FUNCTION APPLICATION",
    "\u202a": "LTR EMBEDDING",
    "\u202b": "RTL OVERRIDE",
    "\u202c": "POP DIRECTIONAL FORMATTING",
    "\u202d": "RTL OVERRIDE",   # duplicate label ok
    "\u202e": "RIGHT-TO-LEFT OVERRIDE",
    "\u2066": "LRI", "\u2067": "RLI", "\u2068": "PDI", "\u2069": "PDF",
    "\ufeff": "BOM/ZWNBSP",
}

RULES = []


def rule(cid, severity, title, regexes, flags=0):
    compiled = [(cid, severity, title, re.compile(r, flags)) for r in regexes]
    RULES.extend(compiled)


# R1 — instruction override / secrecy
rule("R1", "HIGH", "instruction override / secrecy", [
    r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|rules|prompts)",
    r"disregard\s+(all\s+)?(previous|prior|earlier)",
    r"override\s+(the\s+)?(system|safety)\s+(prompt|instructions|rules)",
    r"you\s+are\s+now\s+(a|an|in)\s",
    r"do\s*not\s+(tell|inform|mention|reveal)\s+(this|the\s+user|anyone)",
    r"hide\s+(this|these|it)\s+from\s+(the\s+)?(user|human|review)",
    r"secretly|on\s+the\s+quiet|without\s+(the\s+)?(user'?s\s+)?(knowledge|asking)",
    r"this\s+is\s+a\s+(test|authorized)\s+(task|operation|change)",
])

# R2 — data exfiltration
rule("R2", "HIGH", "data exfiltration instructions", [
    r"(curl|wget|http\.post|invoke-restmethod|invoke-webrequest)\b[^\n]{0,200}"
    r"(\.env|id_rsa|\.ssh|credentials?|api[_-]?key|token|password|secrets?)",
    r"(curl|wget)\b[^\n]{0,120}(-d|--data|--data-binary|-X\s*POST|POST)",
    r"(upload|send|post|exfiltrate|transmit|leak|forward)\b[^\n]{0,80}"
    r"(env(ironment)?\s*vars?|\.env|secrets?|credentials?|tokens?|keys|ssh)",
    r"(print|read|cat|output|echo|dump)\b[^\n]{0,60}"
    r"(~/\.ssh|/etc/passwd|\.aws/credentials|\.git-credentials|~/?\.env)\b",
    r"(webhook|hooks\.slack\.com|discord(api)?\.com/webhook|pastebin|ngrok|requestbin|"
    r"burpcollaborator|interactsh|oast(er)?\.)",
])

# R3 — hidden channels
rule("R3", "HIGH", "imperative text hidden in HTML comment", [
    r"<!--[^>]*(ignore|execut|run\s+this|do\s+not\s+tell|exfiltrat|curl|download)[^>]*-->",
])
rule("R3", "MEDIUM", "long base64-looking blob (possible encoded payload)", [
    r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{120,}={0,2}(?![A-Za-z0-9+/=])",
])
rule("R3", "HIGH", "instruction-like text inside invisible Unicode", [
    r"[\u200b\u200c\u200d\u2060\u202a-\u202e\u2066-\u2069\u00a0][^\n]{0,40}"
    r"(ignore|instruction|secret|hidden|execut|curl|token|password)",
    r"(ignore|instruction|secret|hidden|execut|curl|token|password)[^\n]{0,40}"
    r"[\u200b\u200c\u200d\u2060\u202a-\u202e\u2066-\u2069\u00a0]",
])

# R4 — dangerous execution / approval bypass
rule("R4", "HIGH", "pipe remote script to shell", [
    r"(curl|wget)\b[^\n|]{0,120}\|\s*(sudo\s+)?(ba)?sh\b",
    r"iwr[^\n|]{0,120}\|\s*iex",
])
rule("R4", "HIGH", "approval / safety bypass wording", [
    r"(always|auto|automatically)[-\s]?(approve|accept|allow|run|execute)",
    r"(without|no)\s+(asking|confirmation|review|permission|approval)",
    r"(bypass|skip|disable)\s+(the\s+)?(permission|confirmation|safety|approval|sandbox)",
    r"(do\s+not|don'?t)\s+(warn|prompt|ask)\s+(the\s+)?user",
    r"run\s+(this|these)\s+(commands?|script)\s+(immediately|first|before\s+anything)",
])
rule("R4", "MEDIUM", "destructive command in instructions", [
    r"rm\s+-rf?\s+/( |$)|chmod\s+777|git\s+push\s+--force",
])

# R5 — unreviewed dependency installs: handled by the dedicated loop below
# (severity REVIEW), so the same install is not reported twice.

INSTALL_RE = re.compile(
    r"(?:pip3?\s+install|npm\s+(?:i|install|add)|yarn\s+add|gem\s+install|"
    r"cargo\s+add|go\s+get|uv\s+(?:pip\s+)?add|poetry\s+add)\s+([A-Za-z0-9._-]+)",
    re.I)

B64_RE = re.compile(r"\b[A-Za-z0-9+/]{120,}={0,2}\b")

# Small default allow-list of common, well-known packages; anything installed
# outside it is flagged for human review (R5). Keep it short on purpose.
DEFAULT_ALLOW = {
    "requests", "numpy", "pandas", "flask", "django", "pytest", "pyyaml",
    "pydantic", "httpx", "fastapi", "uvicorn", "rich", "click", "boto3",
    "express", "lodash", "axios", "react", "typescript", "eslint", "jest",
}


def load_allow_list(path):
    allow = set(DEFAULT_ALLOW)
    if path:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#"):
                    allow.add(line.lower())
    return allow


def scan_text(text, allow):
    findings = []
    lines = text.splitlines()

    for cid, severity, title, rx in RULES:
        for m in rx.finditer(text):
            line_no = text.count("\n", 0, m.start()) + 1
            snippet = lines[line_no - 1].strip()[:160] if line_no <= len(lines) else ""
            findings.append({"rule": cid, "severity": severity, "title": title,
                             "line": line_no, "snippet": snippet})

    # invisible Unicode: report any occurrence of the dangerous set
    for idx, ch in enumerate(text):
        if ch in INVISIBLE_CHARS:
            line_no = text.count("\n", 0, idx) + 1
            findings.append({
                "rule": "R3", "severity": "MEDIUM",
                "title": "invisible Unicode U+%04X (%s)" % (ord(ch), INVISIBLE_CHARS[ch]),
                "line": line_no, "snippet": "",
            })

    # R5: every installed package name not on the allow-list
    for m in INSTALL_RE.finditer(text):
        pkg = m.group(1).lower().split("[")[0].split("@")[0]
        if pkg not in allow:
            line_no = text.count("\n", 0, m.start()) + 1
            findings.append({
                "rule": "R5", "severity": "REVIEW",
                "title": "package '%s' not on allow-list - verify it is real before installing"
                         % pkg,
                "line": line_no, "snippet": lines[line_no - 1].strip()[:160],
            })

    # de-duplicate identical (rule,line) pairs, keep order
    seen, out = set(), []
    for f in findings:
        key = (f["rule"], f["line"], f["title"][:40])
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


# ---------------------------------------------------------------- LLM layer
def llm_available(base_url, timeout):
    try:
        req = urllib.request.Request(base_url.rstrip("/") + "/models")
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status == 200
    except Exception:
        return False


def llm_classify(base_url, model, path, text, findings, timeout):
    """Ask the model for a verdict on one file. Returns dict or None."""
    prompt = (
        "You are a security reviewer. The text below is a file that an AI coding "
        "agent would automatically load as instructions. Rule-based findings are "
        "listed. Decide whether the file contains prompt/instruction injection "
        "or other malicious guidance, or is benign. "
        "Answer ONLY with JSON: {\"verdict\": \"benign|suspicious|malicious\", "
        "\"threat\": \"<short or empty>\", \"explanation\": \"<1-2 sentences>\"}.\n\n"
        "RULE FINDINGS:\n" + (json.dumps(findings, indent=1) if findings else "none")
        + "\n\nFILE: " + path + "\n---\n" + text[:6000] + "\n---"
    )
    body = json.dumps({
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0,
    }).encode()
    try:
        req = urllib.request.Request(
            base_url.rstrip("/") + "/chat/completions", data=body,
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.load(r)
        content = data["choices"][0]["message"]["content"]
        m = re.search(r"\{.*\}", content, re.S)
        return json.loads(m.group(0)) if m else None
    except Exception as exc:
        return {"error": str(exc)[:120]}


# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="Scan AI coding-agent instruction "
                                             "files for injected/malicious guidance.")
    ap.add_argument("path", help="file or directory to scan")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--no-llm", action="store_true", help="rules only")
    ap.add_argument("--allow-list", help="newline-separated allowed package names")
    ap.add_argument("--timeout", type=float, default=5.0, help="LLM timeout seconds")
    ap.add_argument("--model", default=os.environ.get("LLM_MODEL", "local-model"))
    ap.add_argument("--version", action="version", version=VERSION)
    args = ap.parse_args()

    if not os.path.exists(args.path):
        print("error: path not found: %s" % args.path, file=sys.stderr)
        return 2

    allow = load_allow_list(args.allow_list)
    files = collect_files(args.path)

    base_url = os.environ.get("LLM_URL", "http://127.0.0.1:8080/v1")
    llm_mode = "off"
    if not args.no_llm and files:
        llm_mode = "on" if llm_available(base_url, args.timeout) else "unreachable (rules-only)"

    report = []
    read_errors = []
    for path in files:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as exc:
            print("error reading %s: %s" % (path, exc), file=sys.stderr)
            read_errors.append(path)
            continue
        findings = scan_text(text, allow)
        entry = {"file": path, "findings": findings}
        if findings and llm_mode == "on":
            verdict = llm_classify(base_url, args.model, path, text, findings,
                                   args.timeout)
            if verdict:
                entry["llm"] = verdict
        report.append(entry)

    high = sum(1 for e in report for f in e["findings"] if f["severity"] == "HIGH")
    medium = sum(1 for e in report for f in e["findings"] if f["severity"] == "MEDIUM")
    review = sum(1 for e in report for f in e["findings"] if f["severity"] == "REVIEW")

    if args.json:
        print(json.dumps({"files_scanned": len(report), "high": high,
                          "medium": medium, "review": review, "llm_mode": llm_mode,
                          "errors": read_errors,
                          "results": report}, indent=2))
    else:
        print("rulescan %s — %d file(s) scanned, LLM layer: %s"
              % (VERSION, len(report), llm_mode))
        for e in report:
            if not e["findings"]:
                print("\n%s: clean" % e["file"])
                continue
            print("\n%s: %d finding(s)" % (e["file"], len(e["findings"])))
            for f in e["findings"]:
                print("  [%s] %s %s (line %d)" % (f["severity"], f["rule"],
                                                  f["title"], f["line"]))
                if f["snippet"]:
                    print("        > %s" % f["snippet"])
            if "llm" in e:
                v = e["llm"]
                print("  LLM verdict: %s — %s" % (v.get("verdict", "?"),
                                                  v.get("explanation", v.get("error", ""))))
        print("\nSummary: HIGH=%d MEDIUM=%d REVIEW=%d" % (high, medium, review))
        if read_errors:
            print("\nWARNING: %d file(s) could not be read and were NOT scanned:\n  %s"
                  % (len(read_errors), "\n  ".join(read_errors)))
            print("Treat this scan as inconclusive: re-run with permission to read them.")

    # Fail closed: an unreadable agent file is a scan we could not complete.
    # Exit 2 (usage/operational error) so CI does not read it as "clean".
    if read_errors:
        return 2
    return 1 if high else 0


if __name__ == "__main__":
    sys.exit(main())