"""Tests for kits/class-account-linking — run with:
   cd /home/mind/bots/cipher && .venv/bin/python -m pytest kits/class-account-linking/tests -q
"""
import json
import os
import subprocess
import sys

import pytest
import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
KIT = os.path.dirname(HERE)
CHECKER = os.path.join(KIT, "check_exposure.py")
SAMPLES = os.path.join(HERE, "samples")
PY = sys.executable


# ---------------------------------------------------------------- Sigma
def test_sigma_yaml_parses():
    with open(os.path.join(KIT, "detection", "class-account-linking.yml")) as fh:
        docs = list(yaml.safe_load_all(fh))
    assert len(docs) >= 5, "expected at least the 5 behaviour rules"
    titles = [d.get("title", "") for d in docs if d]
    assert any("Link Burst" in t for t in titles)
    assert any("Brute Force" in t for t in titles)
    assert any("Pre-Registration" in t for t in titles)
    assert any("Identity Collision" in t for t in titles)
    for d in docs:
        if d and d.get("title"):
            assert "description" in d and "logsource" in d


# ---------------------------------------------------------------- YARA
def test_yara_rules_compile_and_match_sample():
    import yara
    rules = yara.compile(filepath=os.path.join(KIT, "detection", "account-link-anomalies.yar"))
    # The risky sample config enables accountLinking and uses Math.random for a code:
    matches = rules.match(os.path.join(SAMPLES, "risky-auth-config.yml"))
    names = {m.rule for m in matches}
    assert "AuthLib_Implicit_Email_AutoLink_Enabled" in names
    assert "Verification_Code_Weak_Handling" in names
    # Clean sample must not trip the auto-link rule:
    clean = rules.match(os.path.join(SAMPLES, "clean-auth-config.yml"))
    assert "AuthLib_Implicit_Email_AutoLink_Enabled" not in {m.rule for m in clean}


# ---------------------------------------------------------------- checker
def test_checker_flags_vulnerable_manifest():
    out = subprocess.run(
        [PY, CHECKER, "--path", SAMPLES, "--json"],
        capture_output=True, text=True, timeout=60)
    assert out.returncode == 1, "checker should exit 1 when findings exist"
    data = json.loads(out.stdout)
    kinds = {(f["kind"], f["title"]) for f in data["findings"]}
    titles = " | ".join(t for _, t in kinds)
    assert "better-auth" in titles.lower(), f"better-auth 1.6.5 should be flagged: {titles}"
    assert "logto" in titles.lower(), f"logto 1.45.0 (CVE-2026-55216) should be flagged: {titles}"
    assert "@convex-dev/auth" in titles.lower()
    # CVE-2026-55216 is logto's, not opennextjs-cloudflare's (corrected 2026-12-13); the
    # sample's opennextjs keyword must NOT produce a dependency finding any more.
    assert not any(f["kind"] == "dependency" and "opennextjs" in f["title"].lower()
                   for f in data["findings"])
    # express/lodash are not auth libs — must not appear
    assert "express" not in titles.lower()
    assert "lodash" not in titles.lower()
    # config patterns
    cfg = [f for f in data["findings"] if f["kind"] == "config"]
    labels = {f["title"] for f in cfg}
    assert any("implicit-email-autolink" in l for l in labels)
    assert any("weak-verification-code" in l for l in labels)


def test_checker_clean_tree_exits_zero():
    import tempfile, shutil
    tmp = tempfile.mkdtemp(prefix="al-clean-")
    try:
        shutil.copy(os.path.join(SAMPLES, "clean-auth-config.yml"), tmp)
        out = subprocess.run([PY, CHECKER, "--path", tmp, "--json"],
                             capture_output=True, text=True, timeout=60)
        assert out.returncode == 0, f"clean tree should exit 0, got {out.returncode}\n{out.stdout}"
        data = json.loads(out.stdout)
        assert data["finding_count"] == 0
    finally:
        shutil.rmtree(tmp)


def test_checker_version_logic():
    import importlib.util
    spec = importlib.util.spec_from_file_location("ce", CHECKER)
    ce = importlib.util.module_from_spec(spec)
    sys.modules["ce"] = ce  # dataclasses introspection needs the module registered
    spec.loader.exec_module(ce)
    assert ce.version_lt("1.6.5", "1.6.11")
    assert not ce.version_lt("1.6.11", "1.6.11")
    assert not ce.version_lt("1.7.0", "1.6.11")
    # known-issue table sanity
    assert any(k.cve == "CVE-2026-53516" for k in ce.KNOWN_ISSUES)
    assert any(k.cve == "GHSA-hmvv-g278-4x95" for k in ce.KNOWN_ISSUES)


# ---------------------------------------------------------------- mitigate
def test_mitigate_dry_run_changes_nothing():
    out = subprocess.run(["bash", os.path.join(KIT, "mitigate.sh")],
                         capture_output=True, text=True, timeout=30)
    assert out.returncode == 0
    assert "DRY RUN" in out.stdout
    assert "nothing changed" in out.stdout.lower()


def test_mitigate_apply_edits_only_named_key():
    import tempfile, shutil
    tmp = tempfile.mkdtemp(prefix="al-mit-")
    try:
        f = os.path.join(tmp, "cfg.yml")
        shutil.copy(os.path.join(SAMPLES, "risky-auth-config.yml"), f)
        before = open(f).read()
        out = subprocess.run(["bash", os.path.join(KIT, "mitigate.sh"), "--apply", f, "accountLinking"],
                             capture_output=True, text=True, timeout=30)
        assert out.returncode == 0
        after = open(f).read()
        assert after != before
        assert "# mitigated-by-account-linking-kit" in after
        # other lines untouched
        assert "requireEmailVerification: false" in after
        assert os.path.exists(f + ".bak")
    finally:
        shutil.rmtree(tmp)


# ---------------------------------------------------------------- docs
def test_foresight_cites_only_verified_cves():
    text = open(os.path.join(KIT, "FORESIGHT.md")).read()
    for cve in ("CVE-2026-53516", "CVE-2026-55216", "CVE-2026-134312",
                "GHSA-hmvv-g278-4x95", "CVE-2020-10770"):
        assert cve in text
    # unconfirmed items must be explicitly marked
    assert "unconfirmed" in text.lower()
    assert "CVE-2026-102482" in text  # present but flagged unverified
