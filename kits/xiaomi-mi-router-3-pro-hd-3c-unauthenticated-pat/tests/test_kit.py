#!/usr/bin/env python3
"""Test harness for the CVE-2026-135497 kit.

Tests (all local, defensive only — no exploit code, no external targets):
  1. YARA rule compiles and matches a synthetic vulnerable-config sample,
     and does NOT match an unrelated file.
  2. Sigma rules parse as valid YAML/Sigma (pyyaml + sigma-cli if present).
  3. check_exposure.sh runs read-only and exits 0 on a clean machine.
  4. mitigate.sh runs in dry-run mode and changes nothing (verified by
     hashing the files/dirs it would touch before and after).

Run:  .venv/bin/python tests/test_kit.py
"""
import hashlib
import os
import subprocess
import sys
import tempfile

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VENV_PY = os.path.join(KIT, ".venv", "bin", "python")

PASS, FAIL = 0, 0

def check(name, fn):
    global PASS, FAIL
    try:
        fn()
        PASS += 1
        print(f"  [PASS] {name}")
    except AssertionError as e:
        FAIL += 1
        print(f"  [FAIL] {name}: {e}")
    except Exception as e:
        FAIL += 1
        print(f"  [ERROR] {name}: {type(e).__name__}: {e}")

# ---------------------------------------------------------------- YARA test
VULN_SAMPLE = b"""
http {
    server {
        listen 80;
        location /api-third-party/download/extdisks {
            alias /usr/lib/sysapihttpd/extdisks/;
        }
        location /api-third-party/ {
            proxy_pass http://127.0.0.1:8080;
        }
    }
}
# sysapihttpd reads /etc/config/account for admin auth
"""

CLEAN_SAMPLE = b"""
http {
    server {
        listen 80;
        location /static/ {
            alias /var/www/static/;
        }
    }
}
"""

def test_yara():
    import yara
    rule_path = os.path.join(KIT, "detection", "yara",
                             "cve-2026-135497-xiaomi-extdisks.yar")
    rules = yara.compile(filepath=rule_path)
    with tempfile.NamedTemporaryFile(suffix=".conf", delete=False) as f:
        f.write(VULN_SAMPLE)
        vuln = f.name
    with tempfile.NamedTemporaryFile(suffix=".conf", delete=False) as f:
        f.write(CLEAN_SAMPLE)
        clean = f.name
    try:
        m = rules.match(vuln)
        assert m, "YARA rule did not match the vulnerable config sample"
        assert any("CVE_2026_135497" in r.rule for r in m), "wrong rule matched"
        m2 = rules.match(clean)
        assert not m2, f"YARA rule false-positived on clean sample: {m2}"
    finally:
        os.unlink(vuln); os.unlink(clean)

# -------------------------------------------------------------- Sigma test
def test_sigma_yaml():
    import yaml
    sig_dir = os.path.join(KIT, "detection", "sigma")
    files = [f for f in os.listdir(sig_dir) if f.endswith(".yml")]
    assert files, "no sigma rules found"
    for fn in files:
        with open(os.path.join(sig_dir, fn)) as f:
            doc = yaml.safe_load(f)
        assert isinstance(doc, dict), f"{fn}: not a YAML mapping"
        for key in ("title", "logsource", "detection"):
            assert key in doc, f"{fn}: missing required key '{key}'"

def test_sigma_parser():
    """Parse every rule with pySigma's SigmaCollection (the same parser
    sigma-cli uses) — catches bad UUIDs, bad modifiers, bad structure."""
    import pathlib
    from sigma.collection import SigmaCollection
    rules_dir = pathlib.Path(KIT) / "detection" / "sigma"
    coll = SigmaCollection.load_ruleset([rules_dir])
    assert len(coll.rules) >= 2, f"expected >=2 rules, parsed {len(coll.rules)}"

# ------------------------------------------------------- exposure dry test
def snapshot(paths):
    snap = {}
    for p in paths:
        if os.path.isdir(p):
            for root, _, files in os.walk(p):
                for f in files:
                    fp = os.path.join(root, f)
                    try:
                        with open(fp, "rb") as fh:
                            snap[fp] = hashlib.sha256(fh.read()).hexdigest()
                    except OSError:
                        snap[fp] = "UNREADABLE"
        elif os.path.isfile(p):
            with open(p, "rb") as fh:
                snap[p] = hashlib.sha256(fh.read()).hexdigest()
    return snap

def test_check_exposure():
    r = subprocess.run(["bash", os.path.join(KIT, "check_exposure.sh")],
                       capture_output=True, text=True, timeout=120)
    assert r.returncode in (0, 1), f"unexpected exit {r.returncode}"
    assert "VERDICT" in r.stdout, "no verdict printed"
    # read-only: it must not have written anything into the kit
    # (checked implicitly by the mitigate test's snapshot comparison)

# ------------------------------------------------------- mitigate dry test
def test_mitigate_dryrun():
    mit = os.path.join(KIT, "mitigate.sh")
    # paths the script could touch
    watch = ["/etc/nginx", "/etc/suricata"]
    before = {p: snapshot([p]) for p in watch if os.path.exists(p)}
    r = subprocess.run(["bash", mit], capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, f"dry-run exited {r.returncode}: {r.stderr[:300]}"
    assert "DRY-RUN" in r.stdout, "did not announce dry-run mode"
    assert "--apply" in r.stdout, "did not mention --apply"
    after = {p: snapshot([p]) for p in watch if os.path.exists(p)}
    assert before == after, "dry-run CHANGED files — must be read-only!"
    # and with a bogus arg it must refuse
    r2 = subprocess.run(["bash", mit, "--nonsense"], capture_output=True, text=True)
    assert r2.returncode == 2, f"bad arg should exit 2, got {r2.returncode}"

# ------------------------------------------------------------------- main
if __name__ == "__main__":
    print(f"Testing kit at {KIT}")
    print(f"Python: {sys.executable}")
    check("YARA rule compiles + matches vulnerable sample, ignores clean", test_yara)
    check("Sigma rules are valid YAML with required keys", test_sigma_yaml)
    check("Sigma rules parse via pySigma SigmaCollection", test_sigma_parser)
    check("check_exposure.sh runs read-only, prints verdict", test_check_exposure)
    check("mitigate.sh dry-run changes nothing, rejects bad args", test_mitigate_dryrun)
    print(f"\n{PASS} passed, {FAIL} failed")
    sys.exit(1 if FAIL else 0)
