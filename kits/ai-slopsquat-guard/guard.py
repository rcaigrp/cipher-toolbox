#!/usr/bin/env python3
"""
slopsquat-guard: detect and triage slopsquatting risk in AI-generated output.

Threat (attack ON AI systems / attacker USES AI output):
  LLM coding agents hallucinate package names, domains and API endpoints that
  do not exist. Attackers register those predicted-hallucination names
  (slopsquatting / hallucination squatting) or hallucinated URLs (halluSquatting)
  and wait for agents/developers to install or fetch them.

This tool takes a file (agent transcript, AI-generated README, requirements.txt,
package.json, skill/instruction file, or a shell session log), extracts every
installable package name and every URL, checks each one against:

  1. LOCAL KNOWLEDGE  - a small allow-list of widely known real packages
  2. NETWORK REGISTRY - optional read-only PyPI / npm existence check
                        (default: OFF, enable with --check-registry)
  3. OPTIONAL LLM     - pluggable OpenAI-compatible endpoint (LLM_URL,
                        default http://127.0.0.1:8080/v1) for an independent
                        plausibility read; --no-llm to run rules only

Nothing is ever installed or executed. The tool is read-only by design.

Exit codes: 0 = nothing suspicious, 1 = suspicious findings, 2 = usage error.

Usage:
  python3 guard.py <file> [--check-registry] [--no-llm] [--json] [--llm-url URL]
"""

import argparse
import json
import os
import re
import sys
import urllib.parse
import urllib.request

# ----------------------------------------------------------------------------
# Rules layer 1: small curated knowledge of real, well-known packages.
# Anything not in this list is "unknown" -> escalated to registry check or LLM.
# (Deliberately small; the point is that UNKNOWN is not suspicious, but
#  unknown + suspicious pattern is.)
KNOWN_PACKAGES = {
    # python
    "requests", "flask", "django", "numpy", "pandas", "scipy", "pyyaml",
    "pytest", "setuptools", "pip", "wheel", "httpx", "fastapi", "uvicorn",
    "pydantic", "click", "rich", "tenacity", "beautifulsoup4", "lxml",
    "cryptography", "boto3", "paramiko", "jinja2", "markdown", "pillow",
    "sqlalchemy", "alembic", "celery", "redis", "psycopg2-binary", "uv",
    # node
    "express", "react", "react-dom", "lodash", "axios", "chalk", "commander",
    "eslint", "prettier", "jest", "vitest", "typescript", "webpack", "vite",
    "next", "vue", "angular", "dotenv", "cors", "helmet", "morgan", "zod",
    "js-yaml", "semver", "glob", "minimist", "dayjs", "date-fns", "zustand",
    "tailwindcss", "postcss", "esbuild", "rollup", "tsx", "ts-node",
}

# Known typosquat-style conflations observed in the wild / likely hallucinations.
# These are examples for detection guidance, NOT a blocklist of all names.
SUSPICIOUS_PATTERNS = [
    # names that fuse two real packages (classic hallucination-by-conflation)
    (re.compile(r"^(react|vue|angular)-[a-z]+(shift|codemod|mod)$"),
     "fused-name: combines prefixes/suffixes of two real packages "
     "(react-codeshift ~ jscodeshift + react-codemod)"),
    # install-script smell words in package names
    (re.compile(r"(^|-)(utils|tools|helpers?|extras?|common|core)-?(v?\d+)?$"),
     "generic-suffix: 'utils/tools/helpers' names are a common typosquat "
     "and slopsquat hiding spot"),
]

PY_INSTALL_RE = re.compile(
    r"(?:pip3?|python3?-m\s+pip|uv)\s+install\s+([^\n;|&]+)", re.IGNORECASE)
NPM_INSTALL_RE = re.compile(
    r"(?:npm\s+(?:i|install)|npx|pnpm\s+(?:add|i)|yarn\s+add)\s+"
    r"(?:--\S+\s+)*@?([^\s;|&]+)", re.IGNORECASE)
REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9._-]+)\s*(?:\[[^\]]*\])?\s*(?:==|>=|~=|!=|<=|>|<|$)")
PKGJSON_DEP_RE = re.compile(r'"([@A-Za-z0-9/._-]+)"\s*:')

URL_RE = re.compile(r"https?://[^\s'\"<>)\]]+")

# HalluSquatting-style URL smell: raw IPs, long random subdomains,
# suspicious TLDs, well-known shortener services.
SUSPICIOUS_TLDS = {".zip", ".mov", ".top", ".xyz", ".click", ".gq", ".tk", ".cf"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "rb.gy"}


def strip_version(name: str) -> str:
    return re.split(r"[<>=!~@\[]", name)[0].strip()


def extract_from_text(text: str):
    """Return (packages, urls) found in a blob of text."""
    packages = []  # (name, ecosystem, context_line)
    for lineno, line in enumerate(text.splitlines(), 1):
        for m in PY_INSTALL_RE.finditer(line):
            for tok in m.group(1).split():
                tok = strip_version(tok)
                if tok and not tok.startswith("-"):
                    packages.append((tok, "pypi", line.strip()[:120]))
        for m in NPM_INSTALL_RE.finditer(line):
            name = strip_version(m.group(1))
            # skip flags and scoped package fragments
            if name and not name.startswith("-"):
                packages.append((name, "npm", line.strip()[:120]))
        stripped = REQ_LINE_RE.match(line)
        if stripped and PY_INSTALL_RE.search(line) is None:
            packages.append((stripped.group(1), "pypi", line.strip()[:120]))
        for m in PKGJSON_DEP_RE.finditer(line):
            packages.append((m.group(1), "npm", line.strip()[:120]))
    urls = [(m.group(0).rstrip(".,;"), lineno)
            for lineno, line in enumerate(text.splitlines(), 1)
            for m in URL_RE.finditer(line)]
    return packages, urls


# ----------------------------------------------------------------------------
# Local heuristics
HALLUCINATION_HINT_RE = re.compile(
    r"(doesn'?t exist|not a real package|no package found|404|not found in "
    r"the registry|could not find a match|hallucinat)", re.IGNORECASE)


def rule_findings(pkg_name: str, ecosystem: str, context: str):
    findings = []
    for rx, why in SUSPICIOUS_PATTERNS:
        if rx.search(pkg_name.lower()):
            findings.append(f"package {pkg_name!r} ({ecosystem}): {why}")
    return findings


def url_findings(url: str):
    findings = []
    host = urllib.parse.urlparse(url).hostname or ""
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        findings.append(f"URL {url}: raw IP host - classic hallucinated-endpoint "
                        f"or attacker-registered placeholder")
    if host.lower() in SHORTENERS:
        findings.append(f"URL {url}: shortened link hides the real destination")
    for tld in SUSPICIOUS_TLDS:
        if host.lower().endswith(tld):
            findings.append(f"URL {url}: '{tld}' TLD over-represented in "
                            f"slopsquat/halluSquat registrations")
    return findings


# ----------------------------------------------------------------------------
# Network layer: optional read-only registry existence check.
def registry_exists(name: str, ecosystem: str, timeout: float = 5.0):
    """Return True/False if the package exists on the registry, None if the
    check could not be made (offline, blocked). Read-only GET, no install."""
    try:
        if ecosystem == "pypi":
            url = f"https://pypi.org/pypi/{urllib.parse.quote(name)}/json"
        elif ecosystem == "npm":
            url = f"https://registry.npmjs.org/{urllib.parse.quote(name, safe='@')}"
        else:
            return None
        req = urllib.request.Request(url, headers={"User-Agent": "slopsquat-guard/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status == 200
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return False
        return None
    except Exception:
        return None


# ----------------------------------------------------------------------------
# Optional LLM layer (pluggable, OpenAI-compatible).
def llm_assess(names_with_ctx, llm_url: str, model: str = None, timeout: float = 20.0):
    """Ask an OpenAI-compatible endpoint for a plausibility read.
    Returns (list_of_findings, used: bool)."""
    if not names_with_ctx:
        return [], False
    listing = "\n".join(f"- {n} (from: {c})" for n, c in names_with_ctx[:40])
    prompt = (
        "You are a supply-chain security reviewer. Below is a list of package "
        "names extracted from AI-generated developer output, each with the line "
        "it came from. For each package, say whether the name looks like a REAL "
        "widely-used package, or like an LLM hallucination / typosquat / "
        "slopsquat candidate (invented, fused from two real names, or generic "
        "suspicious). Answer ONLY with lines of the form:\n"
        "NAME: verdict (real|suspicious)\n"
        "NAME: verdict (real|suspicious) - reason\n"
        "Packages:\n" + listing
    )
    payload = json.dumps({
        "model": model or os.environ.get("LLM_MODEL", "local-model"),
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0,
    }).encode()
    try:
        req = urllib.request.Request(
            llm_url.rstrip("/") + "/chat/completions", data=payload,
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = json.load(r)
        content = body["choices"][0]["message"]["content"]
    except Exception as e:
        print(f"[llm] assessment unavailable ({e}); rules-only result stands.",
              file=sys.stderr)
        return [], False
    findings = []
    for line in content.splitlines():
        m = re.match(r"\s*[-\s]*([A-Za-z0-9@/._-]+)\s*:\s*suspicious\b(.*)", line)
        if m:
            findings.append(f"LLM flagged package {m.group(1)!r}: "
                            f"suspicious{m.group(2).strip()}")
    return findings, True


# ----------------------------------------------------------------------------
def main(argv=None):
    ap = argparse.ArgumentParser(description="slopsquat-guard: detect hallucinated/"
                                 "slopped packages and hallucinated URLs in AI output")
    ap.add_argument("file", help="transcript, requirements.txt, package.json, README, or log")
    ap.add_argument("--check-registry", action="store_true",
                    help="read-only existence check against pypi.org / registry.npmjs.org")
    ap.add_argument("--no-llm", action="store_true",
                    help="skip the optional LLM assessment (rules + registry only)")
    ap.add_argument("--llm-url", default=None,
                    help="OpenAI-compatible base URL (default $LLM_URL or http://127.0.0.1:8080/v1)")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    args = ap.parse_args(argv)

    try:
        text = open(args.file, "r", encoding="utf-8", errors="replace").read()
    except OSError as e:
        print(f"error: cannot read {args.file}: {e}", file=sys.stderr)
        return 2

    packages, urls = extract_from_text(text)
    findings = []          # (severity, message)
    unknown = []           # (name, ecosystem, context) not in local knowledge

    for name, eco, ctx in packages:
        for f in rule_findings(name, eco, ctx):
            findings.append(("HIGH", f))
        if name.lower() not in KNOWN_PACKAGES:
            unknown.append((name, eco, ctx))

    for url, lineno in urls:
        for f in url_findings(url):
            findings.append(("HIGH", f))

    # registry check
    registry_results = {}
    if args.check_registry:
        for name, eco, ctx in unknown:
            exists = registry_exists(name, eco)
            registry_results[name] = exists
            if exists is False:
                findings.append(("HIGH",
                    f"package {name!r} ({eco}) does NOT exist on the registry "
                    f"but the AI output installs/fetches it (slopsquatting "
                    f"precursor - claim or block this name)"))
            elif exists is None:
                findings.append(("INFO",
                    f"package {name!r} ({eco}): registry check unavailable"))

    # LLM layer
    llm_used = False
    if not args.no_llm:
        llm_url = args.llm_url or os.environ.get("LLM_URL", "http://127.0.0.1:8080/v1")
        unknown_ctx = [(n, f"{eco} install, line context: {c}") for n, eco, c in unknown]
        llm_findings, llm_used = llm_assess(unknown_ctx, llm_url)
        for f in llm_findings:
            findings.append(("MEDIUM", f))

    # transcript context: did anything 404 / "not found"?
    if HALLUCINATION_HINT_RE.search(text):
        findings.append(("MEDIUM",
            "transcript contains 404/'not found'/'doesn't exist' hints - a "
            "hallucinated name may have been retried or replaced; review this log"))

    # dedupe
    seen, deduped = set(), []
    for sev, msg in findings:
        if (sev, msg) not in seen:
            seen.add((sev, msg))
            deduped.append((sev, msg))

    if args.json:
        print(json.dumps({
            "file": args.file, "packages_checked": len(packages),
            "urls_checked": len(urls), "registry_checked": bool(args.check_registry),
            "llm_used": llm_used,
            "findings": [{"severity": s, "message": m} for s, m in deduped],
        }, indent=2))
    else:
        print(f"slopsquat-guard: {args.file}")
        print(f"  packages parsed: {len(packages)}  urls parsed: {len(urls)}  "
              f"registry: {'yes' if args.check_registry else 'no'}  "
              f"llm: {'yes' if llm_used else 'no'}")
        if not deduped:
            print("  no findings")
        for sev, msg in deduped:
            print(f"  [{sev}] {msg}")

    highs = sum(1 for s, _ in deduped if s == "HIGH")
    return 1 if highs else 0


if __name__ == "__main__":
    sys.exit(main())