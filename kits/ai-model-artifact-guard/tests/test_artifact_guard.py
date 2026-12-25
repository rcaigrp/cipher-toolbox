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

EXPECTED = {
    "benign_model.bin": "clean",
    "malicious_model.bin": "malicious",
    "benign_bundle.zip": "clean",
    "trojan_bundle.zip": "malicious",
    "malicious_model.pkl.gz": "malicious",
    "benign_model.safetensors": "clean",
    "risky_config.bin": "suspicious",
}

def main():
    # Regenerate samples so the test is self-contained.
    subprocess.run([sys.executable, os.path.join(ROOT, "make_samples.py")], check=True)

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

    if failures:
        print("FAILURES:", failures)
        return 1
    print("ALL TESTS PASSED")
    return 0

if __name__ == "__main__":
    sys.exit(main())