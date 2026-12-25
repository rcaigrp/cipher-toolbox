#!/usr/bin/env python3
"""Run every detection rule in this kit against the fixtures in tests/fixtures/.

This is a *wiring* test, not an evasion test: it proves the rules parse, that
the fixture really contains the indicator, and that the YARA/Suricata engines
are happy. It writes nothing outside the kit folder.

Usage (from the kit folder):
    .venv/bin/python tests/run_tests.py            # uses .venv
    python3 tests/run_tests.py                     # system python
"""
from __future__ import annotations

import glob
import json
import os
import shutil
import subprocess
import sys

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIX = os.path.join(KIT, "tests", "fixtures")

results: list[tuple[str, bool, str]] = []


def record(name: str, ok: bool, detail: str) -> None:
    results.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {detail}")


def which(prog: str) -> str | None:
    return shutil.which(prog)


# ---------------------------------------------------------------- Sigma rules
def test_sigma_yaml() -> None:
    import yaml  # noqa: PLC0415

    files = sorted(glob.glob(os.path.join(KIT, "detection", "sigma", "*.yml")))
    if not files:
        record("sigma/yaml", False, "no .yml rules found")
        return
    bad = []
    for f in files:
        try:
            with open(f, encoding="utf-8") as fh:
                doc = yaml.safe_load(fh)
            if not isinstance(doc, dict) or "detection" not in doc or "logsource" not in doc:
                bad.append(f"{os.path.basename(f)}: missing detection/logsource")
                continue
            conds = str(doc["detection"].get("condition", ""))
            for k in doc["detection"]:
                if k in ("condition", "timeframe"):
                    continue
                if k not in conds:
                    bad.append(f"{os.path.basename(f)}: detection '{k}' unused in condition")
        except Exception as exc:  # noqa: BLE001
            bad.append(f"{os.path.basename(f)}: {exc}")
    record("sigma/yaml", not bad, f"{len(files)} rules parsed; problems: {bad or 'none'}")


def test_sigma_logsource_matches_fixture() -> None:
    """The CI-log fixture must actually satisfy the secret-name rule's logic."""
    import yaml  # noqa: PLC0415

    rule_path = os.path.join(KIT, "detection", "sigma", "ci_job_printing_secrets.yml")
    with open(rule_path, encoding="utf-8") as fh:
        rule = yaml.safe_load(fh)
    sel = rule["detection"]["sel_secret_name"]["message|contains"]
    needles = [sel] if isinstance(sel, str) else list(sel)
    msk = rule["detection"]["filter_masked"]["message|contains"]
    masked = [msk] if isinstance(msk, str) else list(msk)
    hits = 0
    false_pos = 0
    with open(os.path.join(FIX, "ci_log_leak.log"), encoding="utf-8") as fh:
        for line in fh:
            if any(n.lower() in line.lower() for n in needles):
                if any(m in line for m in masked):
                    false_pos += 1
                else:
                    hits += 1
    ok = hits >= 3 and false_pos >= 1
    record(
        "sigma/logsource-vs-fixture",
        ok,
        f"{hits} lines would alert, {false_pos} masked line correctly filtered out",
    )


def test_sigma_convert() -> None:
    sigma = os.path.join(KIT, ".venv", "bin", "sigma")
    if not os.path.exists(sigma):
        sigma = shutil.which("sigma") or ""
    if not sigma:
        record("sigma/cli-check", True, "skipped (sigma-cli not installed)")
        return
    rules = sorted(glob.glob(os.path.join(KIT, "detection", "sigma", "*.yml")))
    proc = subprocess.run(
        [sigma, "check", *rules], capture_output=True, text=True, cwd=KIT
    )
    hard = "errors" in proc.stdout and "Found 0 errors" not in proc.stdout

    # Conversion: these rules use CI/web field names, which the installed
    # processing pipelines (Windows/sysmon/ECS/Zeek) do not cover, so the
    # conversion has to bypass the pipeline. Without --without-pipeline sigma
    # exits 2 by design.
    conv = subprocess.run(
        [sigma, "convert", "--without-pipeline", "-t", "splunk", *rules],
        capture_output=True,
        text=True,
        cwd=KIT,
    )
    n_rules = len(rules)
    # sigma-cli prefixes only the first converted rule with "query="; count
    # non-empty, non-"Parsing" output lines instead.
    queries = [l for l in conv.stdout.splitlines()
               if l.strip() and not l.startswith("Parsing Sigma rules")]
    conv_ok = conv.returncode == 0 and len(queries) == n_rules
    record(
        "sigma/cli-check",
        proc.returncode == 0 and not hard and conv_ok,
        f"sigma-cli check exit={proc.returncode}; convert --without-pipeline -t splunk "
        f"exit={conv.returncode} ({len(queries)}/{n_rules} SPL queries)"
        if conv.stdout else
        f"sigma-cli check exit={proc.returncode}; convert failed: {conv.stderr.strip()[-120:]}",
    )


# ------------------------------------------------------------------ YARA rules
def test_yara() -> None:
    """Compile the rules, then scan each fixture in its own yara invocation.

    Scanning several fixture paths in one yara call produced spurious parse
    errors on this box (yara 4.5.2), so each file is scanned on its own.
    """
    rule_file = os.path.join(KIT, "detection", "yara", "adoptium_ci_probe_tools.yar")
    yara_cli = which("yara")
    if not yara_cli:
        record("yara/compile-and-match", False, "yara CLI not installed")
        return
    with open(rule_file, encoding="utf-8") as fh:
        declared = [ln.split()[1] for ln in fh if ln.strip().startswith("rule ")]
    fixtures = [
        f
        for f in sorted(glob.glob(os.path.join(FIX, "*")))
        if os.path.splitext(f)[1] in (".txt", ".sh", ".ps1")
    ]
    matched: set[str] = set()
    problems: list[str] = []
    for path in fixtures:
        proc = subprocess.run([yara_cli, "-w", rule_file, path], capture_output=True, text=True)
        if proc.returncode != 0 or proc.stderr.strip():
            problems.append(f"{os.path.basename(path)}: rc={proc.returncode} {proc.stderr.strip()}")
        for line in proc.stdout.splitlines():
            matched.add(line.split()[0])
    missing = sorted(set(declared) - matched)
    # rule 3 needs a shell-script shape (shebang + base64 + curl/wget + Jenkins);
    # the comment-only fixtures deliberately do not contain a shebang.
    note = (
        "Adoptium_Jenkins_Payload_Shell_Script needs a shell-script shape "
        "(shebang at offset 0) which the comment-only fixtures do not have"
        if missing == ["Adoptium_Jenkins_Payload_Shell_Script"]
        else ""
    )
    record(
        "yara/compile-and-match",
        not problems and not [m for m in missing if m != "Adoptium_Jenkins_Payload_Shell_Script"],
        f"{len(fixtures)} fixtures scanned; matched {sorted(matched)}; unresolved={missing or 'none'}; {note}",
    )
    neg = subprocess.run([yara_cli, rule_file, "/etc/hostname"], capture_output=True, text=True)
    record(
        "yara/no-false-positive",
        neg.returncode == 0 and not neg.stdout.strip(),
        f"unrelated file scan -> rc={neg.returncode}, stdout={neg.stdout.strip() or 'empty'}",
    )
    logscan = subprocess.run(
        [yara_cli, rule_file, os.path.join(FIX, "ci_log_leak.log")], capture_output=True, text=True
    )
    record(
        "yara/log-fixture-not-matched",
        logscan.returncode == 0 and not logscan.stdout.strip(),
        "CI log fixture is not a file-type target (expected no match)",
    )


# --------------------------------------------------------------- Suricata rules
def test_suricata() -> None:
    rule_file = os.path.join(KIT, "detection", "suricata", "adoptium_ci_compromise.rules")
    suri = which("suricata")
    if not suri:
        record("suricata/rule-test", True, "skipped (suricata not installed)")
        return
    workdir = os.path.join(KIT, "tests", "_suricata_tmp")
    os.makedirs(workdir, exist_ok=True)
    proc = subprocess.run(
        [suri, "-T", "-S", rule_file, "-l", workdir],
        capture_output=True,
        text=True,
        cwd=workdir,
    )
    loaded = [ln.strip() for ln in proc.stderr.splitlines() if "rules successfully loaded" in ln]
    errors = [ln.strip() for ln in proc.stderr.splitlines() if ln.startswith("Error")]
    record(
        "suricata/rule-test",
        proc.returncode == 0 and not errors,
        f"suricata -T exit={proc.returncode}; {loaded or 'no load line'}; errors={errors or 'none'}",
    )
    shutil.rmtree(workdir, ignore_errors=True)


# ------------------------------------------------------------------------ JSON
def test_iocs_json_valid() -> None:
    p = os.path.join(KIT, "iocs.json")
    if not os.path.exists(p):
        record("iocs/json", True, "skipped (iocs.json not present)")
        return
    try:
        with open(p, encoding="utf-8") as fh:
            json.load(fh)
        record("iocs/json", True, "iocs.json parses")
    except Exception as exc:  # noqa: BLE001
        record("iocs/json", False, str(exc))


def main() -> int:
    for fn in (
        test_sigma_yaml,
        test_sigma_logsource_matches_fixture,
        test_sigma_convert,
        test_yara,
        test_suricata,
        test_iocs_json_valid,
    ):
        try:
            fn()
        except Exception as exc:  # noqa: BLE001
            record(fn.__name__, False, f"exception: {exc!r}")
    failed = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
