#!/usr/bin/env python3
"""Read-only exposure check for the OAuth 2.0 Device Authorization Grant class.

Default mode is DRY-RUN / read-only: this script never contacts an IdP, never
writes anything, and never changes configuration. It reads local files you
point it at (exported IdP client manifests, conditional-access exports, CLI
help text) and reports:

  1. IdP clients that can use the device authorization grant (RFC 8628).
  2. Consent / redirect configuration that widens the blast radius.
  3. Tooling on this host that offers a "no browser / enter code" sign-in path.
  4. Whether your local log samples contain device-code events (telemetry check).

Usage:
  check_exposure.py                       # scan the default local paths, read-only
  check_exposure.py --idp-dir DIR         # scan exported client manifests in DIR
  check_exposure.py --log-glob GLOB       # glob of sign-in log JSONL samples
  check_exposure.py --json                # machine readable output
  check_exposure.py --help

Exit codes: 0 = nothing notable, 1 = findings, 2 = usage error.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import shutil
import sys
from dataclasses import dataclass, field

# Markers that indicate a device authorization grant is enabled/possible.
DEVICE_GRANT_MARKERS = (
    "device_code",
    "devicecode",
    "device code",
    "urn:ietf:params:oauth:grant-type:device_code",
    "authorization_pending",
    "verification_uri",
    "user_code",
)

# OAuth grant types that are NOT the device grant but often sit next to it.
OTHER_GRANTS = ("authorization_code", "refresh_token", "client_credentials", "password")

# Configuration keys whose presence widens token blast radius.
RISKY_KEYS = {
    "offline_access": "offline_access scope requested -> refresh tokens issued",
    "redirect_uris": "redirect URIs present -> check they are HTTPS and exact-match",
    "public_client": "public client -> no client secret, token bound to user consent",
    "service_principal": "service principal / app role present -> tokens may be admin-scoped",
}

# CLI tools with a device-code style sign-in path (name -> sign-in flag).
HEADLESS_SIGNIN_TOOLS = {
    "az": "--use-device-code",
    "azcopy": "login (browser or device code)",
    "gcloud": "--no-launch-browser",
    "gh": "device flow prompt",
    "aws": "sso login (browser based)",
    "kubectl": "oidc login (browser based)",
    "azcmagent": "connect (device code onboarding)",
}

# Log field names that carry the protocol / operation name in IdP logs.
LOG_PROTOCOL_FIELDS = (
    "Protocol", "protocol", "AuthenticationProtocol",
    "OperationName", "operation", "operationName", "event_type", "eventType",
)


@dataclass
class Finding:
    severity: str          # critical / high / medium / info
    category: str
    detail: str
    evidence: str = ""
    action: str = ""


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def add(self, severity, category, detail, evidence="", action=""):
        self.findings.append(Finding(severity, category, detail, evidence, action))

    def note(self, text):
        self.notes.append(text)


def scan_text_file(path: str, report: Report) -> None:
    """Look for device-grant markers in a config/manifest file."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            blob = fh.read()
    except OSError as exc:
        report.note(f"could not read {path}: {exc}")
        return

    low = blob.lower()
    hits = [m for m in DEVICE_GRANT_MARKERS if m.lower() in low]
    if not hits:
        return

    report.add(
        "high",
        "device-grant-enabled",
        f"{os.path.basename(path)} contains device authorization grant markers",
        evidence=", ".join(hits[:6]),
        action="Confirm this client genuinely needs the device grant; if not, "
               "disable it in the IdP and allow-list only documented cases.",
    )

    for key, why in RISKY_KEYS.items():
        if key.lower() in low:
            report.add(
                "medium",
                "blast-radius-config",
                f"{os.path.basename(path)}: {why}",
                evidence=key,
                action="Review scope and role assignment for this client.",
            )


def scan_idp_dir(idp_dir: str, report: Report) -> int:
    """Scan exported IdP client manifests / conditional access exports."""
    if not os.path.isdir(idp_dir):
        report.note(f"idp dir not present: {idp_dir} (skipped)")
        return 0
    files = sorted(glob.glob(os.path.join(idp_dir, "**", "*"), recursive=True))
    scanned = 0
    for path in files:
        if not os.path.isfile(path):
            continue
        if os.path.getsize(path) > 5 * 1024 * 1024:
            continue
        scan_text_file(path, report)
        scanned += 1
    report.note(f"scanned {scanned} file(s) under {idp_dir}")
    return scanned


def scan_log_samples(log_glob: str, report: Report) -> int:
    """Check whether local sign-in log samples actually carry device-code events.

    This answers the telemetry question: if your log source never shows a
    device-code protocol value, you cannot alert on it.
    """
    paths = sorted(glob.glob(log_glob, recursive=True)) if log_glob else []
    if not paths:
        report.note(f"no log samples matched {log_glob!r} (telemetry check skipped)")
        return 0

    total = 0
    device_code_events = 0
    for path in paths:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(event, dict):
                    continue
                total += 1
                for field_name in LOG_PROTOCOL_FIELDS:
                    value = event.get(field_name)
                    if isinstance(value, str) and "device" in value.lower() and "code" in value.lower():
                        device_code_events += 1
                        break
    report.note(f"log samples: {total} event(s) parsed, {device_code_events} device-code event(s)")
    if total and device_code_events == 0:
        report.add(
            "high",
            "telemetry-gap",
            "Log samples parsed but none contained a device-code protocol/operation value",
            action="Verify your IdP log source actually emits device-code events "
                   "(Entra: SigninLogs Protocol == 'DeviceCode') and that they are ingested.",
        )
    elif total:
        report.add(
            "info",
            "telemetry-present",
            f"Device-code events are present in ingested samples ({device_code_events})",
            action="Confirm an alert exists for device-code sign-ins outside your allow-list.",
        )
    return total


def scan_local_tooling(report: Report) -> None:
    """Check this host for CLIs with a device-code style sign-in path."""
    found = []
    for tool, flag in HEADLESS_SIGNIN_TOOLS.items():
        path = shutil.which(tool)
        if path:
            found.append((tool, flag, path))
    for tool, flag, path in found:
        report.add(
            "info",
            "headless-signin-tool",
            f"{tool} present ({path}) — sign-in path: {flag}",
            action="These are the flows attackers impersonate in support scams. "
                   "Tell staff a real IT call never asks them to type a code.",
        )
    if not found:
        report.note("no known headless sign-in CLIs found on PATH")


def render(report: Report, as_json: bool) -> int:
    order = {"critical": 0, "high": 1, "medium": 2, "info": 3}
    findings = sorted(report.findings, key=lambda f: (order.get(f.severity, 9), f.category))

    if as_json:
        print(json.dumps({
            "mode": "dry-run/read-only",
            "notes": report.notes,
            "findings": [f.__dict__ for f in findings],
        }, indent=2))
    else:
        print("OAuth device code flow — read-only exposure check (dry-run)")
        print("=" * 62)
        for note in report.notes:
            print(f"note: {note}")
        print()
        if not findings:
            print("No findings. Nothing in the scanned paths indicates a device "
                  "authorization grant surface.")
        else:
            for f in findings:
                print(f"[{f.severity.upper():8}] {f.category}")
                print(f"           {f.detail}")
                if f.evidence:
                    print(f"           evidence: {f.evidence}")
                if f.action:
                    print(f"           action:   {f.action}")
                print()
        print("This check is read-only. It did not contact any IdP or modify "
              "anything.")

    worst = min((order.get(f.severity, 9) for f in findings), default=3)
    return 1 if worst <= 2 else 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--idp-dir", default="./idp-export",
                        help="directory of exported IdP client manifests / CA exports "
                             "(default: ./idp-export)")
    parser.add_argument("--log-glob", default="tests/events_*.jsonl",
                        help="glob of sign-in log JSONL samples to check telemetry")
    parser.add_argument("--scan-tools", dest="scan_tools", action="store_true", default=True,
                        help="check this host for headless sign-in CLIs (default: on)")
    parser.add_argument("--no-scan-tools", dest="scan_tools", action="store_false",
                        help="skip the local CLI tooling check")
    parser.add_argument("--json", action="store_true", help="JSON output")
    args = parser.parse_args(argv)

    report = Report()
    scan_idp_dir(args.idp_dir, report)
    scan_log_samples(args.log_glob, report)
    if args.scan_tools:
        scan_local_tooling(report)
    return render(report, args.json)


if __name__ == "__main__":
    sys.exit(main())
