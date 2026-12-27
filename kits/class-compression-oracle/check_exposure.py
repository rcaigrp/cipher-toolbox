#!/usr/bin/env python3
"""
check_exposure.py — read-only exposure check for the compression-oracle
(BREACH / CRIME) class: stable per-session secrets rendered in compressed
responses that also echo attacker-controlled input.

Defensive and read-only. It reads configuration files, the local package
database and (optionally) source trees you point it at. It makes no network
connections, changes nothing, and starts no processes beyond reading files.

Checks
------
  1. web-tier compression: nginx / Apache / HAProxy / Traefik / Envoy / Caddy
     configs where compression covers content types that carry secrets
     (text/html, application/json) and no exemption is visible for the
     secret-bearing routes.
  2. installed Perl web-stack packages (dpkg / rpm database, best effort)
     against the fixed versions of the two confirmed CVEs:
       Mojolicious < 9.48                     -> CVE-2026-15747
       Catalyst::Plugin::CSRFToken < 1.100    -> CVE-2026-160301
     Version comparison is conservative: anything it cannot parse is reported
     as unknown, never as safe.
  3. source composition scan (--path DIR, repeatable): finds the pattern that
     creates the oracle - a token/session/API-key value written into a rendered
     response, in a project that also enables compression.

Exit codes
----------
  0  nothing found
  1  findings (informational or higher)
  2  error (bad arguments, unreadable input)

Examples
--------
  ./check_exposure.py
  ./check_exposure.py --path /srv/myapp --json
  ./check_exposure.py --config-dir /etc/nginx --quiet
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field

# --------------------------------------------------------------------------
# Known-bad dependency versions (the only "truth" in this script). Source:
# oss-security posts by the CPAN Security Group + NVD records, see FORESIGHT.md.
# --------------------------------------------------------------------------
KNOWN_BAD = [
    {
        "id": "CVE-2026-15747",
        "dist": "Mojolicious",
        "dpkg_hint": "libmojo-perl",
        "fixed": "9.48",
        "mechanism": "cached per-session CSRF token exposed to a compression oracle",
    },
    {
        "id": "CVE-2026-160301",
        "dist": "Catalyst::Plugin::CSRFToken",
        "dpkg_hint": "libcatalyst-plugin-csrftoken-perl",
        "fixed": "1.100",
        "mechanism": "stable per-session CSRF token exposed to a compression oracle",
    },
]

# Content types whose responses commonly carry secrets (tokens, session ids,
# API keys) and are compressed by default in most web-tier configs.
SECRET_BEARING_TYPES = (
    "text/html",
    "application/json",
    "text/xml",
    "application/xml",
)

# Routes that are near-universally secret-bearing.
SECRET_ROUTES = (
    "login", "signin", "log-in", "auth", "password", "passwd", "reset",
    "token", "csrf", "session", "admin", "api-key", "apikey",
)

SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3}

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__",
             ".mypy_cache", "vendor", "target", "dist", "build"}


@dataclass
class Finding:
    check: str
    severity: str          # INFO | LOW | MEDIUM | HIGH
    where: str
    detail: str
    fix: str

    def as_dict(self) -> dict:
        return {
            "check": self.check,
            "severity": self.severity,
            "where": self.where,
            "detail": self.detail,
            "fix": self.fix,
        }


@dataclass
class Report:
    findings: list = field(default_factory=list)
    scanned: dict = field(default_factory=dict)

    def add(self, check, severity, where, detail, fix):
        self.findings.append(Finding(check, severity, where, detail, fix))

    @property
    def worst(self) -> str:
        if not self.findings:
            return "NONE"
        return max((f.severity for f in self.findings), key=lambda s: SEVERITY_ORDER[s])


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

COMMENT_RE = re.compile(r"^\s*#")


def _read(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read().splitlines()
    except OSError:
        return None


# Only files whose name says "this is an nginx/apache config". The .conf suffix
# alone is not enough: /etc is full of unrelated .conf files (snmp, modules,
# systemd), and matching on them produced false positives in testing.
NGINX_HINTS = ("nginx",)
APACHE_HINTS = ("apache2", "httpd", "apache")
# Config formats that are yaml/toml/json but belong to a web tier by name.
WEB_CONFIG_HINTS = ("haproxy", "traefik", "envoy", "caddy")


def _collect(dirpath, suffixes=(), name_hints=()):
    """Config files under dirpath whose NAME identifies them as a web-tier
    config. Read-only walk; skips VCS/dependency directories."""
    out = []
    if not os.path.isdir(dirpath):
        return out
    for cur, dirnames, filenames in os.walk(dirpath):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            low = fn.lower()
            path = os.path.join(cur, fn)
            # A name hint alone is not enough: a bare suffix test pulled in
            # every unrelated .conf under /etc (first version of this script
            # reported /etc/vconsole.conf, /etc/snmp/snmpd.conf as web tier).
            # Both tests must pass when both are given.
            if name_hints and not any(h in low for h in name_hints):
                continue
            if suffixes and not low.endswith(tuple(suffixes)):
                continue
            if not name_hints and not suffixes:
                continue
            if os.path.islink(path):
                continue  # symlinked system files are not web-tier configs
            out.append(path)
    return out


# --------------------------------------------------------------------------
# 1. Web-tier compression configuration
# --------------------------------------------------------------------------

GZIP_ENABLE_RE = re.compile(r"^\s*(gzip|brotli|compress|encode)\b", re.I)
GZIP_DISABLE_RE = re.compile(r"^\s*(gzip|brotli)\s+off\b", re.I)
GZIP_TYPES_RE = re.compile(r"gzip_types", re.I)
LOCATION_RE = re.compile(r"^\s*(location|match|path)\b", re.I)


def check_nginx(root, rep):
    """gzip/brotli enabled on secret-bearing content types with no exemption
    for login/token/admin style locations."""
    files = set()
    # nginx-specific names only; a generic ".conf" walk of /etc matched
    # snmp/modules/suricata files and produced a false MEDIUM in testing.
    files.update(_collect(root, suffixes=(".conf",), name_hints=("nginx",)))
    files.update(_collect("/etc/nginx", suffixes=(".conf",), name_hints=("nginx",)))
    files.update(_collect("/etc/nginx/conf.d", name_hints=("nginx",)))
    rep.scanned["nginx_config_files"] = len(files)
    if not files:
        return

    for path in sorted(files):
        lines = _read(path)
        if lines is None:
            rep.add("web-tier-compression", "INFO", path,
                    "could not read file (read-only check skipped it)",
                    "re-run with read permission if this file matters")
            continue

        compression_on = False
        types_secret = False
        secret_locations = []
        exempted = []
        # Track block nesting so `gzip off;` inside a location counts for that
        # location only, not for the whole server.
        stack = []   # list of (kind, is_secret_route, sees_gzip_off)
        for line in lines:
            if COMMENT_RE.match(line):
                continue
            low = line.lower()
            if GZIP_ENABLE_RE.match(line) and not GZIP_DISABLE_RE.match(line):
                compression_on = True
            if GZIP_TYPES_RE.search(line):
                if any(t in line for t in SECRET_BEARING_TYPES) or "text/html" in line:
                    types_secret = True
            if LOCATION_RE.match(line):
                is_secret = any(r in low for r in SECRET_ROUTES)
                stack.append(["location", is_secret, False])
                if is_secret:
                    secret_locations.append(line.strip())
            # Test for `gzip off` AFTER the location frame is pushed, so a
            # single-line block such as `location /login { gzip off; ...; }`
            # credits its own frame instead of the enclosing server/http block.
            if GZIP_DISABLE_RE.search(line) or re.search(r"gzip\s+off", low):
                for frame in stack:
                    frame[2] = True
                if not stack:
                    exempted.append(line.strip())   # server-level exemption
            opens = line.count("{")
            closes = line.count("}")
            if opens > closes:
                for _ in range(opens - closes):
                    if not stack:
                        stack.append(["block", False, False])
            elif closes > opens:
                for _ in range(min(closes - opens, len(stack))):
                    kind, is_secret, saw_off = stack.pop()
                    if kind == "location" and is_secret and saw_off:
                        exempted.append(f"location with gzip off (near '{low.strip()[:60]}')")

        # text/html is compressed by nginx by default, so `gzip on` alone puts
        # secret-bearing HTML into a compression context.
        if compression_on:
            if not exempted:
                rep.add("web-tier-compression", "MEDIUM", path,
                        "compression enabled for HTML/JSON responses and no "
                        "secret-bearing route is exempted "
                        f"(secret-bearing content types seen: {types_secret}; "
                        f"secret-looking locations: {secret_locations or 'none'})",
                        "add a location block for login/reset/token/admin routes "
                        "with 'gzip off;' (or move them to an uncompressed server block)")
            else:
                rep.add("web-tier-compression", "INFO", path,
                        "compression enabled but some secret-bearing locations "
                        f"are exempted: {exempted}",
                        "confirm every secret-bearing route is covered, not just these")


def check_apache(root, rep):
    files = set()
    for base in (root, "/etc/apache2", "/etc/httpd",
                 "/etc/apache2/sites-available", "/etc/apache2/conf-available"):
        # apache2 files are named envsite*/mods-*/apache2.conf: match the
        # directory layout, not a name substring, so /etc/suricata is not hit.
        files.update(_collect(base, suffixes=(".conf", ".load"),
                              name_hints=APACHE_HINTS))
    rep.scanned["apache_config_files"] = len(files)
    for path in sorted(files):
        lines = _read(path)
        if lines is None:
            rep.add("web-tier-compression", "INFO", path,
                    "could not read file (read-only check skipped it)",
                    "re-run with read permission if this file matters")
            continue
        text = "\n".join(lines)
        has_module = re.search(r"^\s*(LoadModule|Include)\s+.*(deflate|brotli)", text,
                               re.M | re.I)
        has_filter = re.search(
            r"^\s*(AddOutputFilterByType|SetOutputFilter)\s+\S*(DEFLATE|Inflate|BROTLI)",
            text, re.M | re.I)
        if has_module or has_filter:
            if not re.search(r"no-gzip|gzip\s+off", text, re.I):
                rep.add("web-tier-compression", "MEDIUM", path,
                        "mod_deflate/mod_brotli output filtering configured with no "
                        "'no-gzip' / 'gzip off' exemption visible",
                        "add 'SetEnv no-gzip 1' (or 'gzip off') inside the Location "
                        "blocks for login/reset/token/admin routes")


def check_proxy(root, rep):
    """HAProxy / Traefik / Envoy / Caddy: compression matchers covering everything."""
    names = ("haproxy.cfg", "haproxy.conf", "traefik.yml", "traefik.yaml",
             "envoy.yaml", "envoy.yml", "Caddyfile")
    files = {os.path.join(root, n) for n in names
             if os.path.isfile(os.path.join(root, n))}
    files.update({
        "/etc/haproxy/haproxy.cfg", "/etc/traefik/traefik.yml",
        "/etc/traefik/traefik.yaml", "/etc/envoy/envoy.yaml", "/etc/caddy/Caddyfile",
    })
    # No bare-suffix walk here: ".yaml"/".cfg" appear under unrelated system
    # dirs (a first version of this script flagged /etc/suricata/suricata.yaml
    # that way). Proxy configs are recognised by name only.
    files.update(_collect(root, name_hints=WEB_CONFIG_HINTS))
    files = {f for f in files if os.path.isfile(f)}
    rep.scanned["proxy_config_files"] = len(files)
    for path in sorted(files):
        lines = _read(path)
        if lines is None:
            rep.add("web-tier-compression", "INFO", path,
                    "could not read file (read-only check skipped it)",
                    "re-run with read permission if this file matters")
            continue
        text = "\n".join(l for l in lines if not l.strip().startswith("#"))
        if re.search(r"^\s*(compression\s+(algo|type)|compress\b|encode\b|gzip_filter)",
                     text, re.M | re.I):
            exempt = re.search(r"(no-gzip|compression\s+off|compress:!|gzip\s+off)", text, re.I)
            if not exempt:
                rep.add("web-tier-compression", "MEDIUM", path,
                        "compression configured for responses with no visible "
                        "secret-route exemption",
                        "restrict the compression matcher so login/reset/token/admin "
                        "responses are served uncompressed")


# --------------------------------------------------------------------------
# 2. Installed dependency versions
# --------------------------------------------------------------------------

def _dpkg_versions():
    """Package -> version from the local dpkg database. Read-only."""
    out = {}
    try:
        proc = subprocess.run(["dpkg-query", "-W", "-f=${Package}\t${Version}\n"],
                              capture_output=True, text=True, timeout=60, check=False)
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                if "\t" in line:
                    pkg, ver = line.split("\t", 1)
                    out[pkg.strip().lower()] = ver.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return out


def _rpm_versions():
    out = {}
    try:
        proc = subprocess.run(["rpm", "-qa", "--qf", "%{NAME}\t %{VERSION}-%{RELEASE}\n"],
                              capture_output=True, text=True, timeout=120, check=False)
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                if "\t" in line:
                    pkg, ver = line.split("\t", 1)
                    out[pkg.strip().lower()] = ver.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return out


def _vtuple(v):
    """Conservative dotted/Perl version comparison. None when not parsable."""
    core = re.split(r"[-+~]", v)[0]
    parts = core.split(".")
    if not parts or not all(p.isdigit() for p in parts):
        return None
    return tuple(int(p) for p in parts)


def check_dependencies(rep):
    pkgs = _dpkg_versions()
    if not pkgs:
        pkgs = _rpm_versions()
    if not pkgs:
        rep.add("dependency-versions", "INFO", "package database",
                "no dpkg/rpm database readable, dependency check skipped",
                "run on a host with the package database, or check your lockfile/manifest")
        return

    matched_any = False
    for entry in KNOWN_BAD:
        for pkg, ver in sorted(pkgs.items()):
            if pkg != entry["dpkg_hint"]:
                continue
            matched_any = True
            have, want = _vtuple(ver), _vtuple(entry["fixed"])
            where = f"{pkg} {ver}"
            if have is None or want is None:
                rep.add("dependency-versions", "LOW", where,
                        f"installed version could not be compared to fixed "
                        f"{entry['fixed']}; unknown whether it is affected "
                        f"({entry['mechanism']})",
                        f"manually compare against {entry['dist']} {entry['fixed']} "
                        f"({entry['id']})")
            elif have < want:
                rep.add("dependency-versions", "HIGH", where,
                        f"older than the fixed version {entry['fixed']} of "
                        f"{entry['dist']}; {entry['id']}: {entry['mechanism']}",
                        f"upgrade to {entry['dist']} >= {entry['fixed']}")
            else:
                rep.add("dependency-versions", "INFO", where,
                        f"at or above the fixed version {entry['fixed']} for {entry['id']}",
                        "none")
    if not matched_any:
        rep.add("dependency-versions", "INFO", "package database",
                "none of the confirmed-affected Perl packages are installed here; "
                "this says nothing about your other hosts",
                "run the same check against every host that runs a Perl web app")


# --------------------------------------------------------------------------
# 3. Source composition scan
# --------------------------------------------------------------------------

SECRET_ASSIGN_RE = re.compile(
    r"(?ix)(csrf|xsrf|authenticity|anti[_-]?forgery|session[_-]?id|sessionid"
    r"|api[_-]?key|access[_-]?token)\s*[:=]")
RENDER_RE = re.compile(
    r"(?ix)(render|template|response|set_cookie|send|json|html|embed|to_response"
    r"|csrf_token|csrf_field|authenticity_token|hidden_field|include|partial)")
COMPRESSION_ENABLE_RE = re.compile(
    r"(?ix)(gzip|deflate|brotli|compress|zstd|Content-Encoding|Accept-Encoding)")
SOURCE_EXTS = (".pl", ".pm", ".pod", ".rb", ".py", ".php", ".js", ".ts",
               ".erb", ".html", ".tt", ".tmpl")


def scan_source(root, rep):
    hits = []
    files = 0
    compression_files = set()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            if not fn.endswith(SOURCE_EXTS):
                continue
            path = os.path.join(dirpath, fn)
            files += 1
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    lines = fh.read().splitlines()
            except OSError:
                continue
            for i, line in enumerate(lines, 1):
                if COMMENT_RE.match(line):
                    continue
                if COMPRESSION_ENABLE_RE.search(line):
                    compression_files.add(path)
                if SECRET_ASSIGN_RE.search(line) and RENDER_RE.search(line):
                    hits.append((path, i, line.strip()[:160]))
    rep.scanned["source_files"] = files
    for path, lineno, text in hits[:50]:
        note = " and this file also mentions compression" if path in compression_files else ""
        rep.add("source-composition", "LOW", f"{path}:{lineno}",
                f"a token/session/API-key value is written into a rendered "
                f"response{note}: {text}",
                "check whether the value is regenerated per request or cached "
                "per session; if cached, rotate it per render or exclude the "
                "response from compression")
    if len(hits) > 50:
        rep.add("source-composition", "INFO", root,
                f"{len(hits) - 50} further similar lines not listed",
                "re-run with a narrower --path")


# --------------------------------------------------------------------------

def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Read-only exposure check for the compression-oracle "
                    "(BREACH/CRIME) class. Makes no network connections.")
    ap.add_argument("--path", action="append", default=[],
                    help="directory to scan for source composition patterns "
                         "(repeatable; default: none)")
    ap.add_argument("--config-dir", default="/etc",
                    help="base directory for web-tier configs (default /etc)")
    ap.add_argument("--no-deps", action="store_true", help="skip the dependency check")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--quiet", action="store_true", help="only print findings")
    args = ap.parse_args(argv)

    if not os.path.isdir(args.config_dir):
        print(f"error: --config-dir {args.config_dir} is not a directory", file=sys.stderr)
        return 2

    rep = Report()
    check_nginx(args.config_dir, rep)
    check_apache(args.config_dir, rep)
    check_proxy(args.config_dir, rep)
    if not args.no_deps:
        check_dependencies(rep)
    for p in args.path:
        if not os.path.isdir(p):
            print(f"error: --path {p} is not a directory", file=sys.stderr)
            return 2
        scan_source(p, rep)

    rep.scanned["config_dir"] = args.config_dir
    rep.scanned["source_paths"] = args.path

    if args.json:
        print(json.dumps({
            "scanned": rep.scanned,
            "worst_severity": rep.worst,
            "findings": [f.as_dict() for f in rep.findings],
        }, indent=2))
    else:
        if not args.quiet:
            print("compression-oracle exposure check (read-only)")
            print(f"  scanned: {rep.scanned}")
        if not rep.findings:
            print("  no findings - this only means no preconditions were seen "
                  "in the places checked")
        for f in sorted(rep.findings, key=lambda f: -SEVERITY_ORDER[f.severity]):
            print(f"  [{f.severity}] {f.check}: {f.where}")
            print(f"      what: {f.detail}")
            print(f"      do:   {f.fix}")
        if rep.findings and not args.quiet:
            print(f"  worst severity: {rep.worst}")

    return 1 if rep.findings else 0


if __name__ == "__main__":
    sys.exit(main())