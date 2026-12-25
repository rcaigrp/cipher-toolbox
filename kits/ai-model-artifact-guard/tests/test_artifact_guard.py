#!/usr/bin/env python3
"""Regression test for ai-model-artifact-guard. Runs on this computer only."""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
GUARD = os.path.join(ROOT, "artifact_guard.py")
SAMPLES = os.path.join(ROOT, "samples")
EDGE = os.path.join(ROOT, "edge")

EXPECTED = {
    "benign_model.bin": "clean",
    "malicious_model.bin": "malicious",
    "benign_bundle.zip": "clean",
    "trojan_bundle.zip": "malicious",
    "malicious_model.pkl.gz": "malicious",
    "benign_model.safetensors": "clean",
    "risky_config.bin": "suspicious",
}

# Corrupt / odd containers: the tool must report on them, never crash.
# "malicious" here means "flagged for review", which is the safe answer for a
# container that cannot be parsed.
EDGE_EXPECTED = {
    "trunc.zip": "malicious",     # PK magic, unparseable -> malformed-zip
    "trunc.gz": "malicious",      # truncated gzip -> malformed-gzip (used to crash)
    "empty.zip": "suspicious",    # valid but empty
    "slip.zip": "malicious",      # member escapes its directory -> zip-slip
}


def main():
    # Regenerate samples so the test is self-contained.
    subprocess.run([sys.executable, os.path.join(ROOT, "make_samples.py")], check=True)
    subprocess.run([sys.executable, os.path.join(ROOT, "make_edge_samples.py")], check=True)

    out = subprocess.run([sys.executable, GUARD, SAMPLES, "--format", "json"],
                         capture_output=True, text=True)
    results = json.loads(out.stdout)
    by_name = {os.path.basename(r["file"]): r for r in results}

    failures = []
    for name, want in EXPECTED.items():
        got = by_name.get(name, {}).get("verdict")
        status = "ok" if got == want else "FAIL"
        if status == "FAIL":
            failures.append(name)
        print(f"[{status}] {name}: want={want} got={got}")

    # Exit code should be 2 because at least one malicious sample is present.
    print(f"exit code: {out.returncode} (want 2)")
    if out.returncode != 2:
        failures.append("exit-code")

    # Rules-only mode: no LLM_URL set -> must not crash and must say unavailable.
    env = dict(os.environ, LLM_URL="http://127.0.0.1:1/v1")
    out2 = subprocess.run([sys.executable, GUARD, os.path.join(SAMPLES, "malicious_model.bin"), "--llm"],
                          capture_output=True, text=True, env=env)
    if "unavailable" not in out2.stdout and "Unreachable" not in out2.stdout:
        failures.append("llm-fallback")
        print(f"[FAIL] llm fallback text missing:\n{out2.stdout}")
    else:
        print("[ok] llm fallback handled gracefully when no model answers")

    # Edge cases: corrupt and odd containers must be reported, not crash.
    out3 = subprocess.run([sys.executable, GUARD, EDGE, "--format", "json"],
                          capture_output=True, text=True)
    if out3.returncode != 0 and not out3.stdout.strip():
        failures.append("edge-crash")
        print(f"[FAIL] edge-case run crashed (exit {out3.returncode}):\n{out3.stderr.strip()[-400:]}")
    else:
        edge_by_name = {os.path.basename(r["file"]): r for r in json.loads(out3.stdout)}
        for name, want in EDGE_EXPECTED.items():
            got = edge_by_name.get(name, {}).get("verdict")
            status = "ok" if got == want else "FAIL"
            if status == "FAIL":
                failures.append("edge-" + name)
            print(f"[{status}] edge/{name}: want={want} got={got}")

        # The zip-slip member name must be called out by its own rule.
        rules = [f["rule"] for f in edge_by_name.get("slip.zip", {}).get("findings", [])]
        if "path-traversal-in-archive" in rules:
            print("[ok] path-traversal-in-archive rule fires on a zip-slip member")
        else:
            failures.append("edge-slip-rule")
            print(f"[FAIL] zip-slip rule did not fire, rules={rules}")

    # An unreadable path must be reported, not raise a traceback.
    missing = os.path.join(EDGE, "does_not_exist.bin")
    out4 = subprocess.run([sys.executable, GUARD, missing, "--format", "json"],
                          capture_output=True, text=True)
    if out4.returncode == 3 and "Traceback" not in out4.stderr:
        r = json.loads(out4.stdout)[0]
        if r["verdict"] == "error" and r["findings"][0]["rule"] == "unreadable-file":
            print("[ok] unreadable path reported as error with exit 3, no traceback")
        else:
            failures.append("unreadable-verdict")
            print(f"[FAIL] unreadable path gave {r['verdict']}: {r}")
    else:
        failures.append("unreadable-crash")
        print(f"[FAIL] unreadable path exit={out4.returncode}: {out4.stderr.strip()[-300:]}")

    if failures:
        print("FAILURES:", failures)
        return 1
    print("ALL TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())