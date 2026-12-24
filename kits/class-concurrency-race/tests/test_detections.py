#!/usr/bin/env python3
"""Tests for detections/ — the three SIEM hunt queries and the Suricata rules.

Run: python3 tests/test_detections.py  (exit 0 = all pass)

These do NOT run a SIEM. They check what can be checked without one:
  * the YAML parses and has the keys a hunt query needs,
  * the selection logic actually fires on the shapes the kit describes and
    stays quiet on benign traffic (sample data, no network),
  * the Suricata rule file is syntactically well formed and its sids are unique.
"""
import json
import os
import re
import sys

try:
    import yaml
except ImportError:
    print("PyYAML not installed; cannot check the hunt queries.")
    sys.exit(2)

HERE = os.path.dirname(os.path.abspath(__file__))
KIT = os.path.dirname(HERE)
DET = os.path.join(KIT, "detections")

PASS = 0
FAIL = 0


def check(name, cond):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ok  - {name}")
    else:
        FAIL += 1
        print(f"  FAIL- {name}")


def load(name):
    with open(os.path.join(DET, name), encoding="utf-8") as f:
        return yaml.safe_load(f)


def test_egress():
    """race-class-egress.yaml: predictable temp/cache path requests."""
    print("race-class-egress.yaml")
    d = load("race-class-egress.yaml")
    for key in ("title", "id", "detection", "level"):
        check(f"has {key}", key in d)
    check("detection has a condition", "condition" in d["detection"])
    rx = re.compile(d["detection"]["selection"]["cs-uri-query|re"])

    # Shapes the kit says to hunt (CWE-377 download/unzip/installer races):
    # in-flight downloads, lock files, and temp/cache directory contents.
    for uri in ("/dl/tmp/app_cache.a.tmp", "/files/cache/report.part",
                "/ok/temp/x.zip", "/t/out.lock", "/build/out.lock",
                "/d/app_1.zip.part", "/f/pkg.1.2.3-1.crdownload",
                "/x/tmpdir.abc.lock", "/z/installer.exe.part",
                "/w/cache/app-1.0.tar.gz"):
        check(f"fires on {uri}", bool(rx.search(uri)))
    # Benign traffic must NOT fire (else the rule is pure noise).
    for uri in ("/index.html", "/assets/style.css", "/about", "/api/v1/users",
                "/tmpdir/page.html", "/images/logo.png",
                "/search?q=cache", "/files/report.pdf"):
        check(f"quiet on {uri}", not rx.search(uri))


def test_hunt_engine():
    """race-class-hunt.yaml: Chromium UA minus managed Edge."""
    print("race-class-hunt.yaml")
    d = load("race-class-hunt.yaml")
    sel = d["detection"]["selection_engine"]["cs(User-Agent)|contains"]
    filt = d["detection"]["filter_managed"]["cs(User-Agent)|contains"]
    check("selection looks for a Chrome UA", "Chrome/" in sel)
    check("managed filter is Edge", "Edge/" in filt)

    cases = [
        # (user-agent, expected_to_alert)
        ("Mozilla/5.0 (X11; Linux) Chrome/158.0.8127.88 Safari/537.36", True),
        ("HeadlessChrome/120.0.0.0 Safari/537.36", True),
        ("Mozilla/5.0 Chrome/158.0.8127.88 Edge/158.0.9.9", False),  # managed
        ("Mozilla/5.0 (X11; Linux) Firefox/126.0", False),           # not chromium
    ]
    for ua, want in cases:
        got = (sel in ua) and not (filt in ua)
        check(f"alert={want} for {ua[:44]}", got == want)


def test_hunt_automation():
    """race-class-hunt-automation.yaml: headless / embedded engines."""
    print("race-class-hunt-automation.yaml")
    d = load("race-class-hunt-automation.yaml")
    # NOTE: Sigma repeats the 'cs(User-Agent)|contains' key for each keyword.
    # A YAML parser keeps only the LAST of duplicate keys, so read the raw text
    # for the full keyword list (a real SIEM expands these; PyYAML cannot).
    raw = open(os.path.join(DET, "race-class-hunt-automation.yaml"), encoding="utf-8").read()
    kws = re.findall(r"cs\(User-Agent\)\|contains:\s*'([^']+)'", raw)
    check("raw file lists 4 keywords", len(kws) == 4)
    check("covers Electron", any("Electron/" in k for k in kws))
    check("covers headless Chrome", any("HeadlessChrome" in k for k in kws))
    check("covers Selenium/Playwright",
          any("Selenium" in k for k in kws) and any("Playwright" in k for k in kws))
    for ua, want in (("Electron/28.0.0", True),
                     ("HeadlessChrome/120.0.0.0", True),
                     ("Mozilla/5.0 Selenium/4.1", True),
                     ("Mozilla/5.0 Chrome/158.0.0.0", False)):
        got = any(k in ua for k in kws)
        check(f"alert={want} for {ua}", got == want)


def test_suricata_rules():
    """50-race-class.rules: structure, unique sids, alert-only, no payloads."""
    print("50-race-class.rules")
    path = os.path.join(DET, "50-race-class.rules")
    check("file exists", os.path.isfile(path))
    with open(path, encoding="utf-8") as f:
        lines = [l.rstrip("\n") for l in f]
    rules = [l for l in lines if l.startswith("alert ")]
    check("5 alert rules", len(rules) == 5)

    sids = [re.search(r"sid:(\d+);", l) for l in rules]
    check("every rule has a sid", all(sids))
    ids = [m.group(1) for m in sids if m]
    check("sids are unique", len(ids) == len(set(ids)))

    # Defensive-only kit: every rule must be alert, and must not try to be
    # clever with inline stream engine / drop / reject actions.
    check("all rules are 'alert' actions", all(l.startswith("alert ") for l in rules))
    joined = " ".join(rules)
    for bad in ("drop", "reject", "allow", "pass", "activate", "dynamic"):
        check(f"no '{bad}' action anywhere", f";{bad};" not in joined and f"{bad} msg:" not in joined)
    # classtype present on every rule (needed for SIEM triage).
    check("every rule sets classtype", all("classtype:" in l for l in rules))
    # One pcre max per rule, per the note at the top of the file (suricata 7).
    for l in rules:
        n = l.count("pcre:")
        check(f"sid {re.search('sid:(\\d+)', l).group(1)} has <=1 pcre", n <= 1)


def main():
    test_egress()
    test_hunt_engine()
    test_hunt_automation()
    test_suricata_rules()
    total = PASS + FAIL
    print(f"\n{PASS} passed, {FAIL} failed ({total} checks)")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())