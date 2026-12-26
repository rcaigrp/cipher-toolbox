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


def test_stack_global_pickle_flags_critical():
    """Regression: protocol>=4 pickles push the module/attr on the stack, so
    the opcode arg is None. A posix.system payload built that way used to scan
    clean (exit 0); it must now be caught as critical."""
    import io
    import os
    import pickle

    class Payload:
        def __reduce__(self):
            return (os.system, ("echo pwned",))

    buf = io.BytesIO()
    pickle.Pickler(buf, protocol=5).dump(Payload())
    tmp = SAMPLES / "_tmp_stackglobal.pt"
    tmp.write_bytes(buf.getvalue())
    try:
        r = run(tmp)
        out = json.loads(r.stdout)
        rules = {f["rule"] for f in out["findings"]}
        assert "pickle-rce-global" in rules, out
        assert r.returncode == 2, r.returncode
    finally:
        tmp.unlink(missing_ok=True)


def test_benign_stack_global_no_false_positive():
    """collections.OrderedDict also arrives via STACK_GLOBAL in protocol 5.
    It is not an RCE primitive, so it must not be flagged."""
    import collections
    import io
    import pickle

    class Model:
        def __reduce__(self):
            return (collections.OrderedDict, ([("weight", 1), ("bias", 2)],))

    buf = io.BytesIO()
    pickle.Pickler(buf, protocol=5).dump(Model())
    tmp = SAMPLES / "_tmp_benign_stack.pt"
    tmp.write_bytes(buf.getvalue())
    try:
        r = run(tmp)
        out = json.loads(r.stdout)
        rules = {f["rule"] for f in out["findings"]}
        assert "pickle-rce-global" not in rules, out
        assert "pickle-dangerous-module" not in rules, out
        assert r.returncode == 0, out
    finally:
        tmp.unlink(missing_ok=True)


def test_manifest_matching_sha256_clean():
    import hashlib
    target = SAMPLES / "benign_model.pt"
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    m = tmp_manifest({"files": {"benign_model.pt": digest}})
    try:
        r = _run_manifest(target, m)
        out = json.loads(r.stdout)
        rules = {f["rule"] for f in out["findings"]}
        assert "manifest-mismatch" not in rules, out
        assert r.returncode == 0, out
    finally:
        m.unlink(missing_ok=True)


def test_manifest_wrong_sha256_flags_critical():
    target = SAMPLES / "benign_model.pt"
    m = tmp_manifest({"files": {"benign_model.pt": "0" * 64}})
    try:
        r = _run_manifest(target, m)
        out = json.loads(r.stdout)
        rules = {f["rule"] for f in out["findings"]}
        assert "manifest-mismatch" in rules, out
        assert r.returncode == 2, r.returncode
    finally:
        m.unlink(missing_ok=True)


def test_manifest_weak_algo_flagged_without_false_mismatch():
    """An md5 entry must be hashed with md5 (not sha256) and reported as weak.
    A correct md5 must NOT also produce a bogus mismatch."""
    import hashlib
    target = SAMPLES / "benign_model.pt"
    digest = hashlib.md5(target.read_bytes()).hexdigest()
    m = tmp_manifest({"files": {"benign_model.pt": {
        "algorithm": "md5", "md5": digest}}})
    try:
        r = _run_manifest(target, m)
        out = json.loads(r.stdout)
        rules = {f["rule"] for f in out["findings"]}
        assert "manifest-weak-hash" in rules, out
        assert "manifest-mismatch" not in rules, out
    finally:
        m.unlink(missing_ok=True)


def test_missing_target_is_an_error_not_silent_success():
    r = subprocess.run(
        [sys.executable, str(GUARD), "/nonexistent/nope.pt", "--json"],
        capture_output=True, text=True)
    assert r.returncode == 1, (r.returncode, r.stdout, r.stderr)


def _run_manifest(target, manifest_path):
    return subprocess.run(
        [sys.executable, str(GUARD), str(target), "--json",
         "--manifest", str(manifest_path)],
        capture_output=True, text=True)


def tmp_manifest(obj):
    m = SAMPLES / "_tmp_manifest.json"
    m.write_text(json.dumps(obj))
    return m


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns:
        fn()
        print(f"PASS {fn.__name__}")
    print(f"OK: {len(fns)} tests passed")