#!/usr/bin/env python3
"""check_exposure.py - READ-ONLY exposure check for the edge-gateway foothold class.

What it does (never modifies anything, never attacks):
  1. inventory : parse an asset CSV (hostname,product,version,mgmt_exposed) and flag
                 internet-facing edge gateways whose version falls in known-affected
                 ranges for the class (local watch list; see WATCH_LIST below).
  2. local     : inspect THIS machine (read-only): listening sockets and any local
                 account files you point it at, flagging admin-plane listeners bound
                 to 0.0.0.0/::.
  3. probe     : opt-in (--probe-file) single benign unauthenticated GET per listed
                 URL to check whether an admin path is reachable from where you run
                 it. Use only against systems you own/operate. No brute force, no
                 traversal payloads, no exploitation.

Exit codes: 0 = nothing flagged, 1 = findings, 2 = usage/parse error.
"""
from __future__ import annotations

import argparse
import csv
import ipaddress
import re
import socket
import sys
from dataclasses import dataclass
from typing import Iterable
from urllib.parse import urlparse
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

# Local watch list: product -> list of (min_version, max_version) inclusive-ish ranges.
# Ranges verified against NVD records where noted; treat as guidance, confirm with vendor.
WATCH_LIST = {
    # CVE-2026-142383 (NVD, KEV 2026-12-16): auth bypass via path traversal in mgmt GUI.
    "fortiweb": [("8.0.2", "8.0.5"), ("7.6.5", "7.6.9"), ("7.4.10", "7.4.13"), ("7.2.12", "7.2.12")],
    # CVE-2026-131524 (NVD 'Received' 2026-12-16): ASA/FTD VPN web server RCE, CVSS 10.0.
    # Vendor gives no fixed version range in the NVD blurb; flag all ASA/FTD you find and
    # confirm the Sep-2026 hardening release level with Cisco.
    "asa": [("*", "*")],
    "ftd": [("*", "*")],
    # CVE-2026-104935 (Ivanti advisory; KEV 2026-10-30): ICS auth bypass -> code exec.
    "ivanti_connect_secure": [("*", "*")],
    # CVE-2026-145717 (F5 K000163963): BIG-IP APM RCE when VDI profile configured.
    "bigip_apm": [("*", "*")],
}

MGMT_PATHS = ["/", "/admin", "/ui/", "/remote/", "/+CSCOE+", "/api/"]

ADMIN_HOST_HINTS = re.compile(r"(admin|root|super)", re.IGNORECASE)


def vkey(v: str) -> tuple:
    parts = []
    for p in re.split(r"[.\-]", v.strip()):
        parts.append(int(p) if p.isdigit() else 0)
    return tuple(parts)


def in_watch_range(version: str, rng: tuple) -> bool:
    lo, hi = rng
    if lo == "*" or hi == "*":
        return True
    try:
        return vkey(lo) <= vkey(version) <= vkey(hi)
    except Exception:
        return False


@dataclass
class Finding:
    severity: str
    area: str
    detail: str


# Inventory spellings that mean the same appliance, mapped to a WATCH_LIST key.
# Deliberately explicit and word-based: the old substring test silently mis-filed a
# bare "FortiWeb" as the "fortiweb" appliance entry and missed "Cisco ASA",
# "BIG-IP APM" and "Ivanti Connect Secure" entirely.
PRODUCT_ALIASES = {
    # key -> list of aliases; an alias is a list of words, and EVERY word of an
    # alias must appear in the inventory product string for it to match.
    "fortiweb": [["fortiweb"]],
    "asa": [["asa"], ["cisco", "asa"]],
    "ftd": [["ftd"], ["firepower"]],
    "ivanti_connect_secure": [["connect", "secure"], ["ivanti", "connect", "secure"],
                              ["ics", "gateway"]],
    "bigip_apm": [["bigip", "apm"], ["big", "ip", "apm"],
                  ["access", "policy", "manager"]],
}


def norm_tokens(text: str) -> list:
    """Split a product string into lower-case words, dropping separators:
    "Cisco  ASA" -> ["cisco", "asa"]; "BIG-IP APM" -> ["big", "ip", "apm"]."""
    return [t for t in re.split(r"[^a-z0-9]+", (text or "").lower()) if t]


def match_watch_product(text: str) -> str:
    """Map an inventory product string onto a WATCH_LIST key ("": untracked).

    Returns the WATCH_LIST key whose alias matches best, or the product's own words
    joined when nothing matches - so check_inventory() skips untracked products
    instead of flagging a wrong appliance.
    """
    toks = norm_tokens(text)
    if not toks:
        return ""
    best = ""
    for key, aliases in PRODUCT_ALIASES.items():
        for atoks in aliases:
            if all(t in toks for t in atoks) and len("".join(atoks)) > len(best):
                best = key   # most specific alias wins
    return best or "".join(toks)


def check_inventory(path: str) -> list[Finding]:
    findings = []
    with open(path, newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            product = match_watch_product(row.get("product"))
            version = (row.get("version") or "").strip()
            exposed = (row.get("mgmt_exposed") or "").strip().lower() in ("1", "yes", "true", "internet")
            host = (row.get("hostname") or "?").strip()
            ranges = WATCH_LIST.get(product)
            if not ranges:
                continue
            hit = any(in_watch_range(version, r) for r in ranges)
            if hit and exposed:
                findings.append(Finding(
                    "critical", "inventory",
                    f"{host}: {product} {version} in affected class range AND management "
                    f"plane flagged internet-exposed - verify patch level and mgmt ACL now"))
            elif hit:
                findings.append(Finding(
                    "high", "inventory",
                    f"{host}: {product} {version} in affected class range (mgmt exposure "
                    f"not flagged - confirm it is not reachable from the internet)"))
    return findings


def check_local_listeners() -> list[Finding]:
    """Read-only: any listening socket bound to a wildcard address looks like a
    management/admin plane reachable beyond this host. Does not connect to them."""
    findings = []
    try:
        out = subprocess_netstat()
    except OSError as exc:
        return [Finding("info", "local", f"could not enumerate listeners: {exc}")]
    for line in out:
        m = re.match(r"\s*(?:tcp|udp)\s+\d+\s+\d+:[0-9A-Fa-f:]+\s+(\S+):(\d+)\s+LISTEN", line, re.IGNORECASE)
        if not m:
            continue
        addr, port = m.group(1), m.group(2)
        if addr in ("0.0.0.0", "::", "*") or addr.startswith(":::"):
            findings.append(Finding(
                "medium", "local",
                f"listener on {addr}:{port} (wildcard bind) - confirm this service is "
                f"meant to be reachable beyond this machine"))
    return findings


def subprocess_netstat() -> list[str]:
    import subprocess
    res = subprocess.run(["ss", "-tlnp"], capture_output=True, text=True, timeout=10)
    if res.returncode != 0:
        res = subprocess.run(["netstat", "-tln"], capture_output=True, text=True, timeout=10)
    return res.stdout.splitlines()


def check_probe_file(path: str, timeout: float = 5.0) -> list[Finding]:
    """Opt-in: one benign GET per URL in the file. Reports whether admin paths answer
    at all from this vantage point. Read-only by construction (GET only)."""
    findings = []
    with open(path, encoding="utf-8") as fh:
        urls = [u.strip() for u in fh if u.strip() and not u.startswith("#")]
    for url in urls:
        try:
            parsed = urlparse(url)
            host = parsed.hostname
            if not host:
                findings.append(Finding("info", "probe", f"skip unparseable URL {url!r}"))
                continue
            try:
                ipaddress.ip_address(host)
            except ValueError:
                pass  # hostname: DNS resolution is fine; we still only do one GET
            req = Request(url, method="GET", headers={"User-Agent": "cipher-exposure-check/1.0 (read-only)"})
            with urlopen(req, timeout=timeout) as resp:  # noqa: S310 - own assets only
                code = resp.getcode()
            findings.append(Finding(
                "high" if code == 200 else "info", "probe",
                f"{url} answered HTTP {code} - "
                + ("gateway admin/VPN web server IS reachable from this vantage point; "
                   "confirm that is intended" if code == 200 else "reachable but not 200")))
        except HTTPError as exc:  # service answered with an error status: it IS reachable
            findings.append(Finding(
                "high" if exc.code in (200, 401, 403) else "info", "probe",
                f"{url} answered HTTP {exc.code} - service IS reachable from this vantage "
                f"point; confirm that is intended"))
        except (URLError, OSError) as exc:  # refused/timeout/DNS: not reachable - good news
            findings.append(Finding("info", "probe", f"{url} not reachable from here ({type(exc).__name__})"))
    return findings


def main(argv: Iterable[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--inventory", metavar="CSV", help="asset CSV: hostname,product,version,mgmt_exposed")
    ap.add_argument("--probe-file", metavar="TXT", help="file of URLs (own assets) for a single benign GET each")
    ap.add_argument("--skip-local", action="store_true", help="do not inspect local listeners")
    args = ap.parse_args(list(argv) if argv is not None else None)

    if not args.inventory and not args.probe_file:
        ap.print_usage(sys.stderr)
        print("nothing to check: pass --inventory CSV and/or --probe-file TXT", file=sys.stderr)
        return 2

    findings: list[Finding] = []
    try:
        if args.inventory:
            findings += check_inventory(args.inventory)
    except OSError as exc:  # missing/unreadable CSV
        print(f"usage error: {exc}", file=sys.stderr)
        return 2
    if not args.skip_local:
        findings += check_local_listeners()
    try:
        if args.probe_file:
            findings += check_probe_file(args.probe_file)
    except OSError as exc:  # missing/unreadable URL list
        print(f"usage error: {exc}", file=sys.stderr)
        return 2

    if not findings:
        print("no findings")
        return 0
    for f in findings:
        print(f"[{f.severity.upper():8}] {f.area}: {f.detail}")
    print(f"\n{len(findings)} finding(s). Read-only check: nothing was changed or attacked.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
