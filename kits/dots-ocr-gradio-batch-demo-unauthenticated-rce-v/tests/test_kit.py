#!/usr/bin/env python3
"""Tests for the CVE-2026-160205 kit (dots.ocr batch Gradio demo).

Everything here runs on this machine, reads files, and never executes the
sample code and never touches the network.

Run:
    .venv/bin/python tests/test_kit.py          # everything
    .venv/bin/python tests/test_kit.py -k yara  # filter by name

Covers:
  * YARA rules compile and match / don't match the right samples
  * Sigma rules parse and convert to Splunk SPL (pySigma)
  * check_exposure.py: clean host -> exit 0; planted vulnerable copy -> exit 1
    and the right findings; never mutates anything
  * mitigate.sh: dry-run mutates nothing; --apply rebinds both server_name
    literals and writes a restorable backup; --revert restores it
  * bash syntax of mitigate.sh
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

KIT = Path(__file__).resolve().parent.parent
VENV_PY = KIT / ".venv" / "bin" / "python"
PY = str(VENV_PY) if VENV_PY.exists() else sys.executable

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, fn):
    try:
        detail = fn() or ""
        RESULTS.append((name, True, detail))
        print(f"  PASS  {name}  {detail}")
    except AssertionError as e:
        RESULTS.append((name, False, str(e)))
        print(f"  FAIL  {name}: {e}")
    except Exception as e:  # noqa: BLE001
        RESULTS.append((name, False, f"{type(e).__name__}: {e}"))
        print(f"  ERROR {name}: {type(e).__name__}: {e}")


# --------------------------------------------------------------- fixtures

def write_vulnerable_demo(dirpath: Path, bind: str = "0.0.0.0") -> Path:
    """A minimal stand-in with the same shape as the upstream file."""
    p = dirpath / "demo_gradio_batch.py"
    p.write_text(textwrap.dedent(f"""\
        import io
        from pathlib import Path

        def _safe_builtins():
            base = __builtins__ if isinstance(__builtins__, dict) else {{}}
            allow = ["len", "str", "print"]
            return {{k: base[k] for k in allow if k in base}}

        def run_user_script(script_code: str):
            ns = {{
                "__builtins__": _safe_builtins(),
                "Path": Path,
                "io": io,
            }}
            exec(script_code or "", ns, ns)

        def launch_demo(app, port):
            app.launch(
                server_name="{bind}",
                server_port=port,
            )
            app.launch(
                server_name="{bind}",
                server_port=port + 1,
            )
        """), encoding="utf-8")
    return p


def write_clean_demo(dirpath: Path, name: str = "demo_gradio_batch.py") -> Path:
    p = dirpath / name
    p.write_text(textwrap.dedent("""\
        import io
        from pathlib import Path

        def run_job(path: str) -> str:
            return Path(path).read_text()

        def launch_demo(app, port):
            app.launch(server_name="127.0.0.1", server_port=port)
        """), encoding="utf-8")
    return p


# ------------------------------------------------------------------- YARA

def test_yara():
    import yara
    rule_file = KIT / "detection" / "yara" / "dots_ocr_gradio_batch.yar"
    rules = yara.compile(filepath=str(rule_file))

    ref = KIT / "samples" / "demo_gradio_batch_unpatched_reference.py.txt"
    if ref.exists():
        data = ref.read_bytes()
        hits = {m.rule for m in rules.match(data=data)}
        assert "dots_ocr_gradio_batch_demo_unpatched" in hits, f"reference file did not match; got {hits}"
        assert "restricted_builtins_exec_pattern" in hits, f"pattern rule missed reference; got {hits}"

    fixture = KIT / "samples" / "restricted_builtins_pattern.py"
    hits = {m.rule for m in rules.match(filepath=str(fixture))}
    assert "restricted_builtins_exec_pattern" in hits, f"fixture did not match pattern rule; got {hits}"

    # a clean python file must not match anything
    clean = tempfile.NamedTemporaryFile(suffix=".py", delete=False)
    clean.write(b"def add(a, b):\n    return a + b\n\nprint(add(1, 2))\n")
    clean.close()
    try:
        assert not rules.match(filepath=clean.name), "clean file matched a rule"
    finally:
        os.unlink(clean.name)
    return f"(compiled, reference sha256={hashlib.sha256(ref.read_bytes()).hexdigest()[:12] if ref.exists() else 'n/a'})"


# ------------------------------------------------------------------ SIGMA

def test_sigma_parses():
    from sigma.collection import SigmaCollection
    from sigma.backends.splunk import SplunkBackend
    backend = SplunkBackend()
    files = sorted((KIT / "detection" / "sigma").glob("*.yml"))
    assert files, "no sigma rules found"
    ids = set()
    for f in files:
        coll = SigmaCollection.from_yaml(f.read_text())
        splunk = backend.convert(coll)
        assert splunk, f"{f.name} converted to an empty query"
        for r in coll.rules:
            assert r.id not in ids, f"duplicate rule id {r.id}"
            ids.add(r.id)
            assert r.level, f"{f.name}: rule {r.id} has no level"
    return f"({len(files)} rules -> {len(ids)} unique ids, Splunk SPL generated)"


def test_sigma_matches_intent():
    """Feed synthetic events through the converted rules' logic by eye-free
    assertion: the child-process rule must fire on a demo-spawned shell and
    stay quiet on an unrelated shell."""
    import yaml
    f = KIT / "detection" / "sigma" / "linux_python_demo_child_process_rce.yml"
    doc = yaml.safe_load(f.read_text())
    det = doc["detection"]
    conds = det["condition"]
    assert "sel_demo_parent_cmdline" in conds and "sel_python_parent" in conds
    assert "filter_own_kit" in conds and "not filter_own_kit" in conds

    def fires(event: dict) -> bool:
        def field_matches(spec_key, value):
            spec = det[spec_key]
            for field, needles in spec.items():
                fname, _, mod = field.partition("|")
                if mod == "contains":
                    needles = needles if isinstance(needles, list) else [needles]
                    if not any(n in (event.get(fname) or "") for n in needles):
                        return False
                elif mod == "endswith":
                    needles = needles if isinstance(needles, list) else [needles]
                    if not any((event.get(fname) or "").endswith(n) for n in needles):
                        return False
                else:
                    raise AssertionError(f"unsupported modifier {mod} in {spec_key}")
            return True

        a = field_matches("sel_demo_parent_cmdline", event)
        b = field_matches("sel_python_parent", event)
        c = (field_matches("sel_shell_child", event)
             or field_matches("sel_downloader_child", event)
             or field_matches("sel_cred_access_child", event))
        d = field_matches("filter_own_kit", event)
        # condition is: (a or b) and c and not d
        return (a or b) and c and not d

    bad = {"ParentCommandLine": "python3 demo_gradio_batch.py",
           "ParentImage": "/usr/bin/python3", "Image": "/bin/bash"}
    good = {"ParentCommandLine": "/usr/bin/make", "ParentImage": "/usr/bin/make",
            "Image": "/bin/bash"}
    kit_self = {"ParentCommandLine": "python3 check_exposure.py --json",
                "ParentImage": "/usr/bin/python3", "Image": "/bin/sh"}
    assert fires(bad), "rule did not fire on a demo-spawned shell"
    assert not fires(good), "rule fired on an unrelated shell"
    assert not fires(kit_self), "rule fires on this kit's own scripts (self-alert)"
    return "(logic evaluated against 3 synthetic events)"


# --------------------------------------------------------- check_exposure

def test_check_exposure_clean():
    with tempfile.TemporaryDirectory() as td:
        empty = Path(td) / "empty"
        empty.mkdir()
        proc = subprocess.run(
            [PY, str(KIT / "check_exposure.py"), "--json",
             "--search-root", str(empty)],
            capture_output=True, text=True, timeout=180)
        assert proc.returncode == 0, f"exit {proc.returncode} on an empty root: {proc.stderr[:300]}"
        data = json.loads(proc.stdout)
        assert data["demo_files_found"] == 0
        assert data["findings"] == [], f"unexpected findings: {data['findings']}"
    return "(exit 0, no findings on an empty search root)"


def test_check_exposure_detects():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "repo"
        (root / "demo").mkdir(parents=True)
        (Path(td) / "clean").mkdir()
        bad = write_vulnerable_demo(root / "demo")
        good = write_clean_demo(Path(td) / "clean", name="demo_gradio_batch_clean.py")
        before = {p: hashlib.sha256(p.read_bytes()).hexdigest()
                  for p in (bad, good)}
        proc = subprocess.run(
            [PY, str(KIT / "check_exposure.py"), "--json",
             "--search-root", str(Path(td))],
            capture_output=True, text=True, timeout=300)
        after = {p: hashlib.sha256(p.read_bytes()).hexdigest()
                 for p in (bad, good)}
        assert before == after, "check_exposure.py modified a file (must be read-only)"
        assert proc.returncode == 1, f"expected exit 1 with a planted copy, got {proc.returncode}"
        data = json.loads(proc.stdout)
        sev = {f["file"]: f["severity"] for f in data["findings"]}
        assert any("CRITICAL" == s for s in sev.values()), f"no CRITICAL finding: {sev}"
        joined = json.dumps(data)
        assert "__builtins__" in joined or "Path" in joined, "analysis did not record the namespace signal"
        # the clean copy must not be reported CRITICAL
        assert any("clean/demo_gradio_batch_clean.py" in d["file"] for d in data["demo_files"]), \
            "the clean copy was not scanned at all"
        clean_findings = [f for f in data["findings"] if "clean/demo_gradio_batch_clean.py" in f["file"]]
        for f in clean_findings:
            assert f["severity"] in ("INFO", "LOW", "MEDIUM"), f"clean copy flagged {f['severity']}"
    return "(exit 1, vulnerable copy flagged CRITICAL, clean copy not, files unmodified)"


def test_check_exposure_human_output():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "x"
        root.mkdir()
        write_vulnerable_demo(root)
        proc = subprocess.run(
            [PY, str(KIT / "check_exposure.py"), "--search-root", str(root)],
            capture_output=True, text=True, timeout=300)
        assert "VERDICT" in proc.stdout, "human output has no VERDICT line"
        assert proc.returncode == 1
    return "(human-readable verdict printed)"


# ------------------------------------------------------------- mitigate.sh

def test_mitigate_syntax():
    proc = subprocess.run(["bash", "-n", str(KIT / "mitigate.sh")],
                          capture_output=True, text=True)
    assert proc.returncode == 0, f"bash -n failed: {proc.stderr}"
    return "(bash -n clean)"


def test_mitigate_dry_run_changes_nothing():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "repo"
        (root / "demo").mkdir(parents=True)
        target = write_vulnerable_demo(root / "demo")
        before = target.read_text()
        proc = subprocess.run(
            ["bash", str(KIT / "mitigate.sh"), "--file", str(target),
             "--backup-dir", str(Path(td) / "bk")],
            capture_output=True, text=True, timeout=300)
        assert proc.returncode == 0, f"exit {proc.returncode}: {proc.stderr[:400]}"
        assert target.read_text() == before, "DRY RUN modified the file"
        assert not (Path(td) / "bk").exists(), "DRY RUN created a backup dir"
        assert "DRY-RUN" in proc.stdout, "no DRY-RUN marker in output"
    return "(file byte-identical, no backup written)"


def test_mitigate_apply_and_revert():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        root = td / "repo"
        (root / "demo").mkdir(parents=True)
        target = write_vulnerable_demo(root / "demo")
        before = target.read_text()

        proc = subprocess.run(
            ["bash", str(KIT / "mitigate.sh"), "--file", str(target),
             "--backup-dir", str(td / "bk"), "--apply"],
            capture_output=True, text=True, timeout=300)
        assert proc.returncode == 0, f"apply exit {proc.returncode}: {proc.stderr[:400]}"
        after = target.read_text()
        assert after != before, "--apply did not change the file"
        assert 'server_name="0.0.0.0"' not in after, "0.0.0.0 literal still present after --apply"
        assert after.count('server_name="127.0.0.1"') == 2, \
            f"expected BOTH launch sites rebound, got {after.count('127.0.0.1')}"
        # only the bind lines should differ
        diff = [(a, b) for a, b in zip(before.splitlines(), after.splitlines()) if a != b]
        assert all("server_name" in a for a, b in diff), f"unexpected lines changed: {diff}"

        backups = sorted((td / "bk").glob("demo_gradio_batch.py.*"))
        assert backups, "no backup written"
        assert backups[0].read_text() == before, "backup does not match the original"

        # re-check: the patched file should no longer be flagged CRITICAL for binding
        proc2 = subprocess.run(
            [PY, str(KIT / "check_exposure.py"), "--json", "--search-root", str(td)],
            capture_output=True, text=True, timeout=300)
        data = json.loads(proc2.stdout)
        binds = [d for d in data["demo_files"] if d["file"].endswith(str(target))]
        assert binds and binds[0]["analysis"]["binds_non_loopback"] is False, \
            f"checker still sees a non-loopback bind: {binds[:1]}"

        # revert
        rel_backup = os.path.relpath(str(backups[0]), str(td))
        proc3 = subprocess.run(
            ["bash", str(KIT / "mitigate.sh"), "--revert", rel_backup,
             "--backup-dir", "bk"],
            capture_output=True, text=True, timeout=120, cwd=str(td))
        assert proc3.returncode == 0, f"revert exit {proc3.returncode}: {proc3.stderr[:300]}"
        assert target.read_text() == before, "--revert did not restore the original"

        # explicit --target form, from an unrelated cwd
        subprocess.run(["bash", str(KIT / "mitigate.sh"), "--file", str(target),
                        "--backup-dir", str(td / "bk"), "--apply"],
                       capture_output=True, text=True, timeout=300, cwd="/")
        assert 'server_name="0.0.0.0"' not in target.read_text(), "second --apply did nothing"
        backups2 = sorted((td / "bk").glob("demo_gradio_batch.py.*"))
        proc4 = subprocess.run(
            ["bash", str(KIT / "mitigate.sh"), "--revert", str(backups2[-1]),
             "--target", str(target)],
            capture_output=True, text=True, timeout=120, cwd="/")
        assert proc4.returncode == 0, f"--target revert exit {proc4.returncode}: {proc4.stderr[:300]}"
        assert target.read_text() == before, "--target revert did not restore the original"

        # a backup with no discoverable target must fail loudly, not silently
        proc5 = subprocess.run(
            ["bash", str(KIT / "mitigate.sh"), "--revert", str(backups2[-1]),
             "--target", str(td / "does-not-exist.py")],
            capture_output=True, text=True, timeout=120, cwd="/")
        assert proc5.returncode == 2, f"bad --target should exit 2, got {proc5.returncode}"
    return "(apply rebinds both sites; backup restores byte-for-byte via both --revert forms; checker agrees)"


def test_mitigate_no_credentials():
    """The kit must never write credentials into source, and must not contain
    anything that looks like a real key."""
    txt = (KIT / "mitigate.sh").read_text() + (KIT / "MITIGATE.md").read_text()
    low = txt.lower()
    assert "password=" not in low.replace(" ", ""), "mitigate.sh appears to set a password"
    # Prefixes only -- never spell out a full key-shaped string here.
    banned = ["AKIA", "sk-proj-", "ghp_", "xoxb-"]
    for b in banned:
        assert b not in txt, f"kit contains a key-like string {b!r}"
    assert "never writes credentials" in txt or "never invents credentials" in txt.lower() \
        or "never write credentials" in txt, "credential policy not stated in mitigate docs"
    return "(no credentials written or embedded)"


def test_no_unreadable_files_left():
    """Kit hygiene: no chmod-000 leftovers, no stray venvs outside .venv."""
    bad = []
    for p in KIT.rglob("*"):
        if p.is_file():
            try:
                if p.stat().st_mode & 0o444 == 0:
                    bad.append(str(p))
            except OSError:
                bad.append(str(p))
    assert not bad, f"unreadable files left in kit: {bad}"
    return "(no chmod-000 files in the kit)"


def test_check_exposure_real_machine():
    """Run the checker against this actual box (read-only) and check the output
    is well-formed JSON with the documented keys and a valid exit code."""
    proc = subprocess.run(
        [PY, str(KIT / "check_exposure.py"), "--json"],
        capture_output=True, text=True, timeout=600)
    assert proc.returncode in (0, 1), f"unexpected exit {proc.returncode}: {proc.stderr[:300]}"
    data = json.loads(proc.stdout)
    for key in ("checked_at", "cve", "scope", "search_roots", "demo_files_found",
                "demo_files", "demo_like_processes", "listeners",
                "dots_ocr_packages", "findings"):
        assert key in data, f"missing key {key} in check_exposure.py --json output"
    sev = {f.get("severity") for f in data["findings"]}
    assert sev <= {"CRITICAL", "HIGH", "MEDIUM", "INFO"}, f"odd severities: {sev}"
    for f in data["demo_files"]:
        assert f.get("file") and "analysis" in f and "git" in f, f"bad demo record: {f}"
    return (f"exit {proc.returncode}, {data['demo_files_found']} demo copy(ies) on this box, "
            f"{len(data['findings'])} finding(s)")


def test_hunt_queries_reference_existing_files():
    """hunt.md and README.md must not point at files that are not in the kit."""
    import re
    missing = []
    for rel in ("README.md", "hunt.md"):
        path = KIT / rel
        if not path.exists():
            missing.append(rel + " (absent)")
            continue
        for ref in set(re.findall(r"`([A-Za-z0-9_./-]+\.(?:py|sh|md|yml|yar|rules|txt))`",
                                  path.read_text())):
            # Upstream repo paths and the upstream file name refer to the
            # vulnerable product, not to a file in this kit.
            if ref.startswith(("http", "/", "demo/")) or ref == "demo_gradio_batch.py":
                continue
            # Docs may name a file bare ("test_kit.py") or with its directory
            # ("detection/sigma/x.yml"); accept either if the kit holds it.
            if (KIT / ref).exists():
                continue
            if any(q.name == ref.rsplit("/", 1)[-1] for q in KIT.rglob("*") if q.is_file()
                   and ".venv" not in q.parts):
                continue
            missing.append(f"{rel}: {ref}")
    assert not missing, "docs reference files that do not exist: " + ", ".join(missing)
    return "(README.md and hunt.md reference only files present in the kit)"


def test_suricata_rules_validate():
    """Run tests/test_rules.sh (suricata -T). Accepts exit 2 as SKIP when
    suricata is not installed; any other non-zero exit is a failure."""
    script = KIT / "tests" / "test_rules.sh"
    assert script.exists(), "tests/test_rules.sh is missing"
    proc = subprocess.run(["bash", str(script)], capture_output=True, text=True,
                          timeout=300)
    if proc.returncode == 2:
        return "(SKIP: suricata not installed on this machine)"
    assert proc.returncode == 0, f"rule validation failed: {(proc.stdout + proc.stderr)[-400:]}"
    return "(suricata -T loaded the rules with no parse errors)"


# ------------------------------------------------------------------- main

def main() -> int:
    only = sys.argv[sys.argv.index("-k") + 1] if "-k" in sys.argv else None
    tests = [
        ("yara rules compile and match", test_yara),
        ("sigma rules parse + Splunk SPL", test_sigma_parses),
        ("sigma rule logic (synthetic events)", test_sigma_matches_intent),
        ("check_exposure clean host -> 0", test_check_exposure_clean),
        ("check_exposure detects planted copy", test_check_exposure_detects),
        ("check_exposure human output", test_check_exposure_human_output),
        ("mitigate.sh bash -n", test_mitigate_syntax),
        ("mitigate.sh dry-run is inert", test_mitigate_dry_run_changes_nothing),
        ("mitigate.sh --apply + --revert", test_mitigate_apply_and_revert),
        ("no credentials in the kit", test_mitigate_no_credentials),
        ("check_exposure on the real machine", test_check_exposure_real_machine),
        ("docs reference real files", test_hunt_queries_reference_existing_files),
        ("suricata rules validate", test_suricata_rules_validate),
        ("kit hygiene", test_no_unreadable_files_left),
    ]
    print(f"kit: {KIT}")
    print(f"python: {PY}\n")
    for name, fn in tests:
        if only and only not in name:
            continue
        check(name, fn)

    failed = [n for n, ok, _ in RESULTS if not ok]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    if failed:
        print("FAILED: " + ", ".join(failed))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
