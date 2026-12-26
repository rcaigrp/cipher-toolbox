#!/usr/bin/env python3
"""Tests for the ai-model-supply-chain guard. Run: python3 tests/test_scan.py"""
import json
import subprocess
import sys
from pathlib import Path

KIT = Path(__file__).resolve().parent.parent
GUARD = KIT / "guard.py"
SAMPLES = KIT / "samples"


def run(*args):
    return subprocess.run([sys.executable, str(GUARD), *args, "--json"],
                          capture_output=True, text=True)


def test_malicious_pickle_flags_critical():
    r = run(SAMPLES / "evil_model.pt")
    out = json.loads(r.stdout)
    rules = {f["rule"] for f in out["findings"]}
    assert "pickle-rce-global" in rules, out
    assert r.returncode == 2, r.returncode


def test_benign_pickle_no_rce():
    r = run(SAMPLES / "benign_model.pt")
    out = json.loads(r.stdout)
    rules = {f["rule"] for f in out["findings"]}
    assert "pickle-rce-global" not in rules
    assert "pickle-dangerous-module" not in rules
    assert r.returncode == 0, out


def test_evil_safetensors_flags():
    r = run(SAMPLES / "evil_model.safetensors")
    out = json.loads(r.stdout)
    rules = {f["rule"] for f in out["findings"]}
    assert "safetensors-module-tag" in rules, out
    assert r.returncode == 2, r.returncode


def test_benign_safetensors_clean():
    r = run(SAMPLES / "benign_model.safetensors")
    out = json.loads(r.stdout)
    bad = [f for f in out["findings"]
           if f["severity"] in ("high", "critical", "medium")]
    assert bad == [], out
    assert r.returncode == 0, out


def test_gguf_stub_ok():
    r = run(SAMPLES / "benign_model.gguf")
    out = json.loads(r.stdout)
    rules = {f["rule"] for f in out["findings"]}
    assert "gguf-bad-magic" not in rules, out


def test_sha256_mismatch():
    good = json.loads(run(SAMPLES / "benign_model.pt").stdout)
    # pass a wrong hash for a single file
    r = subprocess.run(
        [sys.executable, str(GUARD), str(SAMPLES / "benign_model.pt"),
         "--json", "--sha256", "0" * 64],
        capture_output=True, text=True)
    out = json.loads(r.stdout)
    rules = {f["rule"] for f in out["findings"]}
    assert "sha256-mismatch" in rules, out
    assert r.returncode == 2, r.returncode


def test_llm_flag_without_server_still_works():
    # No model should be listening in CI; rules-only verdict must hold.
    r = subprocess.run(
        [sys.executable, str(GUARD), str(SAMPLES / "evil_model.pt"),
         "--json", "--llm"],
        capture_output=True, text=True, timeout=60)
    out = json.loads(r.stdout)
    rules = {f["rule"] for f in out["findings"]}
    assert "pickle-rce-global" in rules, out
    assert r.returncode == 2, r.returncode


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns:
        fn()
        print(f"PASS {fn.__name__}")
    print(f"OK: {len(fns)} tests passed")