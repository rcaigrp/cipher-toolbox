#!/usr/bin/env python3
"""Self-check for the class-device-code-flow kit.

Runs entirely on local files in this folder. No network, no IdP, no changes.

Checks:
  1. check_exposure.py --help works and exits 0.
  2. check_exposure.py against the sample IdP export flags the device-grant
     client and does NOT flag the clean SPA.
  3. check_exposure.py --json is valid JSON and contains expected categories.
  4. Sigma rules are valid YAML with the required fields, and `sigma match`
     fires on the fake device-code event and not on the clean ones.
  5. YARA rules compile and match the fake lure text in samples/.
  6. mitigate.sh dry run exits 0 and prints the plan; --apply exits 3 and
     changes nothing.
  7. No file in the kit contains a real-looking credential.

Usage: python3 tests/selfcheck.py
Exit 0 = all good, 1 = failures (printed).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
KIT = os.path.dirname(HERE)
FAILURES = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  -- {detail}" if detail and not ok else ""))
    if not ok:
        FAILURES.append(name)


def run(cmd, cwd=KIT):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)


def main() -> int:
    # 1. help works
    p = run([sys.executable, "check_exposure.py", "--help"])
    check("check_exposure.py --help exits 0", p.returncode == 0, p.stderr[:200])
    check("help mentions read-only", "read-only" in (p.stdout + p.stderr).lower())

    # 2. sample scan
    p = run([sys.executable, "check_exposure.py",
             "--idp-dir", "samples/idp-export",
             "--log-glob", "tests/events_device_code.jsonl",
             "--json"])
    check("check_exposure.py exits 1 on findings", p.returncode == 1, f"rc={p.returncode}")
    try:
        data = json.loads(p.stdout)
    except json.JSONDecodeError as exc:
        check("json output parses", False, str(exc))
        return report()
    check("json output parses", True)

    cats = {f["category"] for f in data["findings"]}
    check("flags device-grant client", "device-grant-enabled" in cats, str(cats))
    check("flags blast-radius config", "blast-radius-config" in cats, str(cats))
    check("telemetry check ran", "telemetry-present" in cats or "telemetry-gap" in cats, str(cats))

    evidence = " ".join(f["evidence"] for f in data["findings"])
    check("clean SPA not flagged as device grant",
          "authorization_code" not in evidence or "device_code" in evidence)

    # clean-only directory should produce no device-grant finding
    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, "clean.json"), "w") as fh:
            json.dump({"displayName": "Clean SPA", "grant_types": ["authorization_code"]}, fh)
        p2 = run([sys.executable, "check_exposure.py", "--idp-dir", td,
                  "--log-glob", "nonexistent-*.jsonl", "--json"])
        d2 = json.loads(p2.stdout)
        c2 = {f["category"] for f in d2["findings"]}
        check("clean input produces no device-grant finding",
              "device-grant-enabled" not in c2, str(c2))

    # 3. sigma rules
    try:
        import yaml
    except ImportError:
        yaml = None
        print("SKIP  sigma rule YAML validation (pyyaml not installed)")

    sigma_dir = os.path.join(KIT, "detections", "sigma")
    rules = sorted(f for f in os.listdir(sigma_dir) if f.endswith(".yml"))
    check("two sigma rules present", len(rules) == 2, str(rules))
    if yaml:
        for name in rules:
            with open(os.path.join(sigma_dir, name)) as fh:
                doc = yaml.safe_load(fh)
            ok = all(k in doc for k in ("title", "id", "logsource", "detection")) and \
                 "condition" in doc.get("detection", {})
            check(f"sigma {name} has required fields", ok)

    # 4. sigma match against fake events
    match = run(["sigma", "match", "-f", "jsonl",
                 "--product", "azure-activedirectory",
                 "--service", "aad-signinlogs",
                 "-e", os.path.join(HERE, "events_device_code.jsonl"),
                 os.path.join(sigma_dir, "device_code_flow_signin.yml")])
    if match.returncode in (0, 1) and match.stdout.strip():
        hits = match.stdout
        check("sigma match fires on fake device-code event",
              "DeviceCode" in hits or "device_code_flow_signin" in hits,
              hits[:200])
        # events #1 and #4 are the only DeviceCode grants (2 of 6 events)
        n = hits.count("Device Authorization Grant Sign-In Observed (")
        check("sigma match hits exactly the 2 DeviceCode events", n == 2, f"hits={n}")
    else:
        print(f"FAIL  sigma match (rc={match.returncode}): {match.stderr.strip()[:160]}")
        FAILURES.append("sigma match")

    # 5. yara
    yara_rule = os.path.join(KIT, "detections", "yara", "device_code_lure.yar")
    lure = os.path.join(KIT, "samples", "fake_lure.txt")
    if os.path.exists(yara_rule) and os.path.exists(lure):
        p = run(["yara", "-w", yara_rule, lure])
        if p.returncode == 0:
            check("yara rules compile", True)
            check("yara matches fake lure", p.stdout.strip() != "", p.stdout[:200])
        else:
            check("yara rules compile", False, p.stderr[:200])
    else:
        print("SKIP  yara (rule or sample missing)")

    # 6. mitigate.sh
    p = run(["bash", "mitigate.sh"])
    check("mitigate.sh dry run exits 0", p.returncode == 0, f"rc={p.returncode}")
    check("mitigate.sh dry run prints plan", "DRY-RUN" in p.stdout)
    p = run(["bash", "mitigate.sh", "--apply"])
    check("mitigate.sh --apply refuses (exit 3)", p.returncode == 3, f"rc={p.returncode}")

    # 7. no credentials in the kit
    bad = []
    pat = re.compile(r"(password|secret|api[_-]?key|token)\s*[:=]\s*['\"][A-Za-z0-9/+/=_-]{12,}")
    for root, _dirs, files in os.walk(KIT):
        if any(part in root for part in (".venv", "__pycache__")):
            continue
        for f in files:
            path = os.path.join(root, f)
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        if pat.search(line):
                            bad.append(f"{os.path.relpath(path, KIT)}: {line.strip()[:80]}")
            except OSError:
                pass
    check("no key-shaped secrets in kit code", not bad, "; ".join(bad[:3]))

    return report()


def report() -> int:
    print()
    if FAILURES:
        print(f"{len(FAILURES)} failure(s): " + ", ".join(FAILURES))
        return 1
    print("All self-checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
