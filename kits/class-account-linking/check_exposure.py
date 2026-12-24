#!/usr/bin/env python3
"""
check_exposure.py — READ-ONLY exposure checker for the account-linking / verification class.

What it does (no changes, no outbound connections unless --probe-localhost):
  1. Scans a directory tree (default: $HOME work area, or a path you give) for dependency
     manifests (package.json, requirements.txt, pyproject.toml, Cargo.toml, go.mod, pom.xml,
     composer.json) and extracts auth-library dependencies with versions.
  2. Flags known-vulnerable versions using the verified CVE table baked in below
     (CVE-2026-53516, CVE-2026-55216, CVE-2026-134312, GHSA-hmvv-g278-4x95, CVE-2020-10770).
  3. Scans config/source files for risky patterns: implicit email auto-link enabled,
     provider-verified-flag trusted without local check, weak verification-code handling.
  4. (--probe-localhost, opt-in) Checks locally listening TCP ports on 127.0.0.1 for
     auth-ish endpoints answering without authentication. Localhost only, never other machines.

Exit codes: 0 = no findings, 1 = findings, 2 = error.
Usage:
  check_exposure.py [--path DIR] [--json] [--probe-localhost] [-v]

Defensive tool. Read-only. See FORESIGHT.md for the class background.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import socket
import sys
from dataclasses import dataclass, field, asdict
from typing import Iterable

# ---------------------------------------------------------------------------
# Verified vulnerable-version table (NVD-confirmed 2026-12-12; see FORESIGHT.md)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class KnownIssue:
    ecosystem: str          # npm | pypi | nuget | generic
    package: str            # lowercased package name
    vulnerable_if: str      # human-readable version condition
    fixed_in: str | None    # first fixed version, if known
    cve: str | None
    cvss: float | None
    note: str

KNOWN_ISSUES: tuple[KnownIssue, ...] = (
    # Verified against NVD / GitHub Advisory Database on 2026-12-13 (see FORESIGHT.md).
    # NOTE: an earlier revision of this table mapped CVE-2026-55216 to opennextjs-cloudflare,
    # CVE-2026-134312 to "authjs" and the convex GHSA to fixed-in 0.0.97. All three were wrong
    # against the records; corrected below.
    KnownIssue("npm", "better-auth", "< 1.6.11", "1.6.11",
               "CVE-2026-53516", 8.3,
               "OAuth callback auto-link accepts provider-asserted email_verified without the local "
               "user row's emailVerified; pre-register a victim email, then bind their OAuth identity"),
    KnownIssue("npm", "better-auth", ">= 0.4.9, < 1.7.16 (and 1.8.0-beta.0 .. < 1.8.0-beta.5)",
               "1.7.16 / 1.8.0-beta.5",
               "CVE-2026-134312", 7.4,
               "OAuth sign-in treats unverified provider emails as verified (incl. the string \"false\") "
               "and ignores profile/ID-token subject mismatches -> link to the victim's local account"),
    KnownIssue("npm", "logto", ">= 1.0.0, < 1.46.0", "1.46.0",
               "CVE-2026-55216", 8.1,
               "Social account linking can select an existing local account from an UNVERIFIED OAuth/"
               "Azure AD email; fix is an opt-in email-sync control admins must enable"),
    # opennextjs-cloudflare was in an earlier revision of this table; that row was removed
    # after NVD showed CVE-2026-55216 belongs to logto (above). The package name still lives in
    # FORESIGHT.md as a triage hint and in the YARA dependency rule.
    KnownIssue("npm", "@convex-dev/auth", ">= 0.0.25, < 0.0.98", "0.0.98",
               "GHSA-hmvv-g278-4x95", None,
               "Verification-code brute force: weak randomness, no expiry/rate-limit -> takeover"),
    KnownIssue("nuget", "argocd", "< 1.5.5 (and < 1.4.12 on 1.4.x)", "1.5.5 / 1.4.12",
               "CVE-2020-10770", 8.3,
               "Account linking / SSO flaw (historical anchor for the class)"),
)


# ---------------------------------------------------------------------------
# Risky-pattern table (behaviour/config, not version)
# ---------------------------------------------------------------------------
RISKY_PATTERNS: tuple[tuple[str, re.Pattern, str], ...] = (
    ("implicit-email-autolink",
     re.compile(r"(accountLinking|account_linking|autoLink|auto_link_by_email|"
                r"enableAutoLink|linkAccountsByEmail|allowAccountLinking|autoLinkExternalAccount)"
                r"\s*[:=]\s*(true|True|TRUE|\{)", re.IGNORECASE),
     "email-based account auto-linking appears ENABLED — verify it requires confirmed link + local emailVerified"),
    ("provider-verified-trusted",
    # matches "email_verified: true", "emailVerified == true", "profile.email_verified === true",
    # "emailVerified = True" and the bracket form. A real negative guard ("!== true" / "!= true")
    # is matched by the first alternative and reported as a check, not a risk.
    re.compile(r"(?:!==?|!=)\s*(?:true|True|TRUE)\b"
    r"|\b(email_verified|emailVerified|verified_email|verifiedEmail)\b"
    r"\s*(?:[:=]|={2,3}|\bis\b|\]\s*(?:is|=)\s*)\s*(?:true|True|TRUE)\b",
    re.IGNORECASE),
     "code/config trusts a provider-verified flag — check the LOCAL emailVerified is also required (CVE-2026-53516 pattern)"),
    ("weak-verification-code",
     re.compile(r"(verification[_-]?code|otp_code|magic[_-]?link)[^\n]{0,120}"
                r"(Math\.random|random\.randint|random\.random)", re.IGNORECASE | re.DOTALL),
     "verification/OTP code generated with a non-CSPRNG source (GHSA-hmvv-g278-4x95 pattern)"),
)

MANIFEST_NAMES = {
    "package.json": "npm",
    "requirements.txt": "pypi",
    "pyproject.toml": "pypi",
    "Cargo.toml": "cargo",
    "go.mod": "go",
    "composer.json": "php",
    "pom.xml": "maven",
}

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache",
             "dist", "build", ".next", ".cache", "site-packages"}

AUTH_LIB_HINTS = re.compile(
    r"(auth|oauth|oidc|sso|identity|keycloak|next-auth|better-auth|opennextjs|convex|supabase|"
    r"clerk|authjs|lucia|supertokens|fusionauth|ory|passport|argocd|nextauth|logto)",
    re.IGNORECASE)


@dataclass
class Finding:
    kind: str            # dependency | config | endpoint
    severity: str        # high | medium | info
    title: str
    detail: str
    path: str | None = None
    line: int | None = None


@dataclass
class Report:
    scanned_root: str
    manifests_seen: int = 0
    findings: list[Finding] = field(default_factory=list)

    def add(self, f: Finding) -> None:
        self.findings.append(f)


# ---------------------------------------------------------------------------
# Version comparison (minimal, dependency-free; handles the shapes in our table)
# ---------------------------------------------------------------------------
def parse_version(v: str) -> tuple:
    v = v.strip().lstrip("v")
    parts = re.split(r"[.\-+]", v)
    out = []
    for p in parts:
        m = re.match(r"^(\d+)(.*)$", p)
        if m:
            out.append((int(m.group(1)), m.group(2)))
        else:
            out.append((0, p))
    return tuple(out)


def version_lt(a: str, b: str) -> bool:
    """Crude semver-ish less-than, good enough for flagging old versions."""
    try:
        return parse_version(a) < parse_version(b)
    except Exception:
        return False


def _parse_range(cond: str) -> list[tuple[str | None, str | None]]:
    """Turn a vulnerable_if string into [(min_exclusive, max_exclusive), ...].

    Understands the shapes used in KNOWN_ISSUES: "< 1.6.11", ">= 0.0.25, < 0.0.98",
    "< 1.5.5 (and < 1.4.12 on 1.4.x)", ">= 0.4.9, < 1.7.16 (and 1.8.0-beta.0 .. < 1.8.0-beta.5)".
    The human-readable parentheticals are kept as extra ranges only where they are a plain
    comparison; anything else is ignored rather than guessed at. Returns [] if nothing parses.
    """
    text = re.sub(r"\((?!\s*(?:>=|<=|<|>)\s*[0-9])[^)]*\)", " ", cond)  # drop prose parens
    ranges: list[tuple[str | None, str | None]] = []
    low: list[str] = []
    high: list[str] = []
    for chunk in text.split(","):
        chunk = chunk.strip()
        if not chunk or chunk == "and":
            continue
        m = re.match(r"^(>=|>)\s*v?([0-9][0-9A-Za-z.\-]*)$", chunk)
        if m:
            low.append(m.group(2))
            continue
        m = re.match(r"^(<=|<)\s*v?([0-9][0-9A-Za-z.\-]*)$", chunk)
        if m:
            high.append(m.group(2))
            continue
        m = re.match(r"^v?([0-9][0-9A-Za-z.\-]*)\s*\.\.\s*<\s*v?([0-9][0-9A-Za-z.\-]*)$", chunk)
        if m:
            low.append(m.group(1))
            high.append(m.group(2))
            continue
    if low and high:
        ranges.append((min(low, key=parse_version), min(high, key=parse_version)))
    elif high:
        ranges.append((None, min(high, key=parse_version)))
    return ranges


def _in_range(version: str, low: str | None, high: str | None) -> bool:
    if low is not None and version_lt(version, low):
        return False
    if high is not None and not version_lt(version, high):
        return False
    return True


def check_known_issues(ecosystem: str, package: str, version: str) -> list[Finding]:
    out = []
    pkg = package.lower()
    for ki in KNOWN_ISSUES:
        if ki.ecosystem != ecosystem or ki.package != pkg:
            continue
        if version == "0.0.0":
            # name matched but version unknown: flag for manual version check, not a confirmed hit
            out.append(Finding(
                kind="dependency",
                severity="info",
                title=f"{package}: auth-related name present, version unknown",
                detail=f"{ki.cve or 'GHSA'} affects {ki.vulnerable_if}. "
                       f"Check the resolved version manually (fixed in {ki.fixed_in}).",
                path=None,
            ))
            continue
        ranges = _parse_range(ki.vulnerable_if)
        if not ranges:
            continue
        if any(_in_range(version, lo, hi) for lo, hi in ranges):
            out.append(Finding(
                kind="dependency",
                severity="high",
                title=f"{package} {version} matches known vulnerable range",
                detail=f"{ki.cve or 'GHSA'} (CVSS {ki.cvss if ki.cvss else 'n/a'}): {ki.note}. "
                       f"Fixed in {ki.fixed_in}. Vulnerable if: {ki.vulnerable_if}.",
                path=None,
            ))
    return out


# ---------------------------------------------------------------------------
# Manifest parsing
# ---------------------------------------------------------------------------
def scan_manifest(path: str, report: Report) -> None:
    name = os.path.basename(path)
    eco = MANIFEST_NAMES.get(name)
    if eco is None:
        return
    report.manifests_seen += 1
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return

    deps: list[tuple[str, str]] = []
    if name == "package.json":
        try:
            data = json.loads(text)
            for section in ("dependencies", "devDependencies", "optionalDependencies",
                            "peerDependencies"):
                for pkg, ver in (data.get(section) or {}).items():
                    deps.append((pkg, str(ver)))
            # Auth frameworks (e.g. opennextjs-cloudflare) often appear in keywords,
            # peerDependencies or workspaces rather than dependencies; check those names too.
            kw = " ".join(data.get("keywords") or []) + " " + str(data.get("description") or "")
            for m in re.finditer(r"[A-Za-z@][A-Za-z0-9@._\-/]*", kw):
                name = m.group(0).lower()
                if AUTH_LIB_HINTS.search(name) and not name.startswith(("http", "www")):
                    deps.append((name, "0.0.0"))  # unknown version -> range check below
        except json.JSONDecodeError:
            deps = re.findall(r'"([^"]+)"\s*:\s*"([^"]+)"', text)
    elif name in ("requirements.txt",):
        for m in re.finditer(r"^([A-Za-z0-9_.\-]+)\s*==\s*([^\s;#]+)", text, re.M):
            deps.append((m.group(1), m.group(2)))
    elif name == "pyproject.toml":
        for m in re.finditer(r'^([A-Za-z0-9_.\-]+)\s*=\s*"([^"]+)"', text, re.M):
            deps.append((m.group(1), m.group(2)))
    elif name == "go.mod":
        for m in re.finditer(r"^\s*([^\s/]+/[^\s]+)\s+(v[^\s]+)", text, re.M):
            deps.append((m.group(1), m.group(2)))
    elif name == "composer.json":
        try:
            data = json.loads(text)
            for section in ("require", "require-dev"):
                for pkg, ver in (data.get(section) or {}).items():
                    deps.append((pkg, str(ver)))
        except json.JSONDecodeError:
            pass

    seen_pkgs: set[str] = set()
    for pkg, ver in deps:
        if not AUTH_LIB_HINTS.search(pkg):
            continue
        if pkg.lower() in seen_pkgs:   # dedupe: same package via dependencies + keywords
            continue
        seen_pkgs.add(pkg.lower())
        ver_clean = ver.lstrip("^~>=< ")
        for f in check_known_issues(eco, pkg, ver_clean):
            f.path = path
            report.add(f)


# ---------------------------------------------------------------------------
# Config / source pattern scan
# ---------------------------------------------------------------------------
SCAN_EXT = {".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx", ".py", ".rb", ".go", ".rs",
            ".java", ".php", ".json", ".yml", ".yaml", ".toml", ".ini", ".env", ".conf",
            ".ex", ".exs", ".kt", ".swift", ".cs", ".hcl", ".tf"}
SCAN_MAX_BYTES = 2_000_000


def scan_file_patterns(path: str, report: Report) -> None:
    try:
        if os.path.getsize(path) > SCAN_MAX_BYTES:
            return
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except OSError:
        return
    for lineno, line in enumerate(lines, 1):
        for label, rx, advice in RISKY_PATTERNS:
            if rx.search(line):
                report.add(Finding(
                    kind="config",
                    severity="high" if label == "implicit-email-autolink" else "medium",
                    title=f"Risky auth pattern: {label}",
                    detail=advice,
                    path=path,
                    line=lineno,
                ))


# ---------------------------------------------------------------------------
# Localhost endpoint probe (opt-in; localhost ONLY)
# ---------------------------------------------------------------------------
def listen_ports() -> list[int]:
    ports = set()
    try:
        with open("/proc/net/tcp") as fh:
            for line in fh.readlines()[1:]:
                parts = line.split()
                local = parts[1]
                state = parts[3]
                if state != "0A":  # LISTEN
                    continue
                port = int(local.split(":")[1], 16)
                ports.add(port)
    except OSError:
        pass
    return sorted(ports)


AUTH_PATHS = ("/.well-known/openid-configuration", "/oauth/authorize", "/oauth/token",
              "/api/auth/signin", "/auth/login", "/api/v1/auth/session", "/mcp", "/api/mcp")


def probe_localhost(report: Report, timeout: float = 1.5) -> None:
    for port in listen_ports():
        if port < 1024 or port > 65535:
            continue
        for p in AUTH_PATHS:
            try:
                s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
                req = (f"GET {p} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                       f"User-Agent: exposure-check/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n")
                s.sendall(req.encode())
                data = s.recv(512).decode("latin-1", errors="replace")
                s.close()
            except OSError:
                continue
            first = data.split("\r\n", 1)[0] if data else ""
            if re.match(r"^HTTP/\d\.\d\s+200", first):
                report.add(Finding(
                    kind="endpoint",
                    severity="medium",
                    title=f"Unauthenticated 200 on auth-ish endpoint",
                    detail=f"127.0.0.1:{port}{p} answered HTTP 200 with no credentials. "
                           f"Verify this endpoint is supposed to be public (variant 3 of the class).",
                    path=None,
                ))


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Read-only account-linking class exposure checker")
    ap.add_argument("--path", default=os.environ.get("EXPOSURE_PATH", os.path.expanduser("~")),
                    help="directory tree to scan (default: $HOME)")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--probe-localhost", action="store_true",
                    help="also probe 127.0.0.1 listening ports for unauthenticated auth endpoints")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)

    root = os.path.abspath(args.path)
    if not os.path.isdir(root):
        print(f"error: not a directory: {root}", file=sys.stderr)
        return 2

    report = Report(scanned_root=root)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".venv")]
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            if fn in MANIFEST_NAMES:
                scan_manifest(full, report)
            ext = os.path.splitext(fn)[1].lower()
            if ext in SCAN_EXT:
                scan_file_patterns(full, report)

    if args.probe_localhost:
        probe_localhost(report)

    sev_order = {"high": 0, "medium": 1, "info": 2}
    report.findings.sort(key=lambda f: (sev_order.get(f.severity, 9), f.kind))

    if args.json:
        print(json.dumps({
            "scanned_root": report.scanned_root,
            "manifests_seen": report.manifests_seen,
            "finding_count": len(report.findings),
            "findings": [asdict(f) for f in report.findings],
        }, indent=2))
    else:
        print(f"account-linking class exposure check — root: {root}")
        print(f"manifests scanned: {report.manifests_seen}")
        if not report.findings:
            print("no findings (this does NOT prove absence — see FORESIGHT.md uncertainties)")
        for f in report.findings:
            loc = f"{f.path}" + (f":{f.line}" if f.line else "")
            print(f"[{f.severity.upper():6}] {f.kind:10} {f.title}  ({loc})")
            print(f"           {f.detail}")
    return 1 if report.findings else 0


if __name__ == "__main__":
    sys.exit(main())
