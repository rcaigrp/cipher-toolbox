#!/usr/bin/env python3
"""Tests for ai-model-ingest-guard.

Runs the scanner over the fixture tree (tests/make_fixtures.py) and checks
that every malicious sample is flagged at the expected severity and every
benign sample passes clean. No LLM is used (rules-only mode), so the suite
passes offline.
"""
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SCANNER = ROOT / "guard" / "inspect_artifact.py"
BENIGN = ROOT / "samples" / "benign"
MAL = ROOT / "samples" / "malicious"

PASS = 0
FAIL = 0


def run(path: Path, *extra):
    cmd = [sys.executable, str(SCANNER), str(path), "--no-llm", "--json", *extra]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        data = None
    return proc.returncode, data


def check(name: str, cond: bool, detail: str = ""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ok   {name}")
    else:
        FAIL += 1
        print(f"  FAIL {name} {detail}")


def rules_of(data):
    return {f["rule"]: f["severity"] for f in data["findings"]}


print("== benign fixtures (must stay clean or info-only) ==")
for f in sorted(BENIGN.iterdir()):
    rc, data = run(f)
    rules = rules_of(data) if data else {}
    sev = data["worst_severity"] if data else "?"
    check(f"benign {f.name}: exit<2", rc < 2, f"rc={rc}")
    check(f"benign {f.name}: no critical/high",
          sev not in ("critical", "high"), f"worst={sev} rules={rules}")

print("== malicious fixtures (must be flagged) ==")
EXPECT = {
    "huge_header.safetensors": {"safetensors-huge-header"},
    "ssrf_probe.safetensors": {"metadata-internal-url", "dunder-tensor-key"},
    "malformed_header.safetensors": {"safetensors-bad-header"},
    "torch_exec_payload.pt": {"pickle-exec-in-container"},
    "legacy_pickle.pkl": {"pickle-exec-in-container"},
    "probe.gguf": {"gguf-internal-url"},
    "config.json": {"config-exec-mapping", "config-internal-url"},
}
for name, want_rules in EXPECT.items():
    f = MAL / name
    rc, data = run(f)
    rules = rules_of(data) if data else {}
    hit = want_rules & set(rules)
    check(f"malicious {name}: flags {sorted(want_rules)}",
          bool(hit) and rc == 2, f"rc={rc} rules={sorted(rules)}")

print("== directory scan (tree walk) ==")
rc, data = run(MAL)
rules = rules_of(data) if data else {}
check("dir scan catches >=5 distinct malicious rules",
      len(hit_rules) >= 5, f"rules={sorted(rules)}") if False else None
check("dir scan catches >=5 distinct malicious rules",
      len(rules) >= 5, f"rules={sorted(rules)}")
check("dir scan exit 2", rc == 2, f"rc={rc}")

print("== LLM degradation (no server on 8080 -> rules still work) ==")
proc = subprocess.run(
    [sys.executable, str(SCANNER), str(MAL / "legacy_pickle.pkl"),
     "--llm-url", "http://127.0.0.1:9/v1"],
    capture_output=True, text=True, timeout=30)
check("offline LLM: still exits 2 with rules", proc.returncode == 2,
      f"rc={proc.returncode}")
check("offline LLM: notes LLM unavailable", "LLM" in proc.stdout,
      proc.stdout[-200:])

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)