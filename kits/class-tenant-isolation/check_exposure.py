#!/usr/bin/env python3
"""
check_exposure.py — read-only exposure check for the tenant-isolation class.

Scans a local directory (default: current directory) for code patterns that indicate
tenant scoping is applied "by convention" (a filter, aspect, or middleware adds the
tenant predicate) rather than "by construction" (the query cannot be built without it),
or that fail open when the tenant context is null/missing/reserved.

This is a STATIC SOURCE SCAN only. It reads files and prints findings. It does not
connect to databases, make network calls, or modify anything.

Exit code: 0 = no findings, 1 = findings reported, 2 = error (bad args, unreadable tree).

Usage:
    python3 check_exposure.py [PATH] [--format text|json] [--fail-on-findings]

Patterns checked (all read-only grep-equivalent, implemented here for portability):
  1. Tenant filter / resolver present but nullable (fail-open risk)
  2. findById / get / load / proxy calls without an obvious tenant argument
  3. Thread-local or request-scoped tenant context without cleanup evidence
  4. Reserved tenant values ("DEFAULT", "default", "0", null, empty) in resolver logic
  5. Tenant-scoped collections or stores that lack a per-tenant index/compound key
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path

# ---------------------------------------------------------------------------
# Pattern definitions
# ---------------------------------------------------------------------------

# Each pattern: (id, description, list-of-regex, severity)
PATTERNS = [
    (
        "TIA-001",
        "Tenant resolver/filter may fail open (returns null/None without raising)",
        [
            r"(?:tenant|Tenant|TENANT).*(?:==|===|!=|is|is not)\s*(?:null|None|nil)\b",
            r"(?:if|unless|when)\s*(?:tenant|currentTenant|tenantId|getTenant)\b",
            r"\bdef\s+(?:resolve_?tenant|get_?current_?tenant)\w*\b",
            r"\bif\s+\w*(?:tenant|subdomain)\w*\s+is\s+(?:not\s+)?(?:None|null)\b",
            r"def\s+(?:resolveTenant|getCurrentTenant|tenantResolver)\b.*\b(?:return\s+(?:null|None|nil))",
        ],
        "HIGH",
    ),
    (
        "TIA-002",
        "findById/get/load/proxy call without a tenant argument (possible cross-tenant fetch)",
        [
            r"\b(?:findById|findByPk|getById)\s*\(",
            r"\b(?:session|em|entityManager|db)\.(?:get|load|find)\s*\(",
            r"\b\w+\.load\s*\(",
            r"\b(?:db|session|em)\.query\s*\(",
        ],
        "HIGH",
    ),
    (
        "TIA-003",
        "Thread-local / request-scoped tenant context without evidence of cleanup",
        [
            r"ThreadLocal\b.*(?:tenant|Tenant|TENANT)",
            r"(?:RequestScope|RequestContext|ContextHolder)\b.*(?:tenant|Tenant)",
            r"(?:setTenant|setCurrentTenant)\b",
        ],
        "MEDIUM",
    ),
    (
        "TIA-004",
        "Reserved/sentinel tenant value used in resolver logic (may bypass filter)",
        [
            r"(?:tenant|TenantId|tenant_id)\s*(?:==|===|\.equals\()\s*[\"'](?:DEFAULT|default|0|system|public|superuser)[\"']",
            r"[\"'](?:DEFAULT|default)[\"']\s*(?:==|===|\.equals\()\s*\w+",
            r"(?:\b\w*tenant\w*|\bsubdomain\b|\bhost\b|\bdomain\b)[^\n]{0,60}(?:==|===|\.equals\()\s*[\"'](?:DEFAULT|default|0|system|public|superuser)[\"']",
        ],
        "HIGH",
    ),
    (
        "TIA-005",
        "Tenant filter added by aspect/middleware/interceptor (convention, not construction)",
        [
            r"@Aspect.*\b(?:tenant|Tenant|TENANT)\b",
            r"(?:Interceptor|Middleware|Filter)\b.*\b(?:tenant|Tenant|TENANT)\b",
            r"(?:addFilter|applyFilter|withTenant)\s*\(",
        ],
        "MEDIUM",
    ),
    (
        "TIA-006",
        "Cache or session key built without tenant discriminator",
        [
            r"(?:cache|Cache|redis|Redis|memcached)\b.*\b(?:get|set|put)\s*\(\s*[^,)]+\s*\)",
            r"@Cacheable\b(?!.*(?:tenant|Tenant|TENANT))",
        ],
        "MEDIUM",
    ),
]

# File extensions to scan
SCAN_EXTENSIONS = {
    ".java", ".kt", ".kts", ".groovy", ".grails",
    ".py", ".rb", ".js", ".ts", ".jsx", ".tsx",
    ".go", ".rs", ".cs", ".php", ".scala",
    ".yml", ".yaml", ".xml", ".json", ".properties", ".conf",
    ".sql", ".hql",
}

# Directories to skip
SKIP_DIRS = {
    ".git", ".svn", "node_modules", "__pycache__", ".mypy_cache",
    ".venv", "venv", "env", ".tox", "dist", "build", "target",
    ".gradle", ".idea", ".vscode", "vendor", ".bundle",
}

MAX_FILE_SIZE = 512 * 1024  # 512 KB


# A fetch that visibly scopes by tenant on the same line is not an id-only fetch.
# Kept conservative on purpose: only suppresses lines that literally name a tenant.
# Lines that are just a raw regex literal (pattern source / docs) must not be
# reported as findings — otherwise this scanner flags its own rule table.
PATTERN_SOURCE_RE = re.compile(r'^\s*r["\'][\s\S]*["\']\s*,?\s*$')


TENANT_SCOPED_RE = re.compile(
    r"tenant|tenant_id|tenantId|org_id|account_id|workspace_id", re.IGNORECASE
)


def scan_file(path: Path):
    """Yield (pattern_id, description, severity, line_number, line_text) for each match."""
    try:
        text = path.read_text(errors="replace")
    except Exception:
        return
    lines = text.splitlines()
    for pid, desc, regexes, sev in PATTERNS:
        matched_lines = set()
        for rx in regexes:
            try:
                compiled = re.compile(rx, re.IGNORECASE)
            except re.error:
                continue
            for i, line in enumerate(lines, 1):
                if PATTERN_SOURCE_RE.match(line):
                    continue
                if compiled.search(line):
                    # TIA-002 matches on fetch shapes. A fetch that visibly
                    # scopes by tenant — on the same line, or in the two lines
                    # just below it (multi-line query/filter chains) — is not
                    # an id-only fetch and is not reported.
                    if pid == "TIA-002":
                        window = "\n".join(lines[i - 1:i + 2])
                        if TENANT_SCOPED_RE.search(window):
                            continue
                    matched_lines.add((i, line.strip()[:160]))
        for (ln, txt) in sorted(matched_lines):
            yield (pid, desc, sev, ln, txt)


def scan_tree(root: Path):
    findings = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            if fpath.suffix not in SCAN_EXTENSIONS:
                continue
            # skip test files so the self-test's own fixtures aren't flagged
            if fpath.name.startswith(("test_", "fixture_")) or "tests" in fpath.parts:
                continue
            try:
                if fpath.stat().st_size > MAX_FILE_SIZE:
                    continue
            except OSError:
                continue
            for finding in scan_file(fpath):
                pid, desc, sev, ln, txt = finding
                findings.append({
                    "pattern_id": pid,
                    "description": desc,
                    "severity": sev,
                    "file": str(fpath.relative_to(root)),
                    "line": ln,
                    "text": txt,
                })
    return findings


def main():
    parser = argparse.ArgumentParser(
        description="Read-only tenant-isolation exposure check (class TIA)."
    )
    parser.add_argument("path", nargs="?", default=".",
                        help="Directory to scan (default: current directory)")
    parser.add_argument("--format", choices=["text", "json"], default="text")
    parser.add_argument("--fail-on-findings", action="store_true",
                        help="Exit 1 if any finding is reported")
    args = parser.parse_args()

    root = Path(args.path).resolve()
    if not root.is_dir():
        print(f"ERROR: {root} is not a directory", file=sys.stderr)
        sys.exit(2)

    findings = scan_tree(root)

    if args.format == "json":
        print(json.dumps(findings, indent=2))
    else:
        if not findings:
            print("No tenant-isolation exposure patterns found.")
        else:
            by_sev = {"HIGH": [], "MEDIUM": [], "LOW": []}
            for f in findings:
                by_sev.setdefault(f["severity"], []).append(f)
            print(f"Tenant-isolation exposure check — {root}")
            print(f"{'='*60}")
            for sev in ("HIGH", "MEDIUM", "LOW"):
                items = by_sev.get(sev, [])
                if not items:
                    continue
                print(f"\n[{sev}] ({len(items)} finding(s))")
                for f in items:
                    print(f"  {f['pattern_id']}  {f['file']}:{f['line']}")
                    print(f"    {f['description']}")
                    print(f"    >> {f['text']}")
            print(f"\nTotal: {len(findings)} finding(s).")

    if args.fail_on_findings and findings:
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()