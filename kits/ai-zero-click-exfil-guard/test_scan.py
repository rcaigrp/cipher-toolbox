#!/usr/bin/env python3
"""Tests for scan.py — run with: python3 test_scan.py (no network needed)."""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCAN = os.path.join(HERE, "scan.py")
BENIGN = os.path.join(HERE, "samples", "benign.jsonl")
MALICIOUS = os.path.join(HERE, "samples", "malicious.jsonl")

failures = []


def check(name, cond, detail=""):
    status = "PASS" if cond else "FAIL"
    print(f"[{status}] {name}" + (f" — {detail}" if detail and not cond else ""))
    if not cond:
        failures.append(name)


def run(args, env=None, stdin=None):
    e = dict(os.environ)
    e.pop("LLM_URL", None)
    if env:
        e.update(env)
    return subprocess.run([sys.executable, SCAN] + args, capture_output=True,
                          text=True, env=e, input=stdin, timeout=30)


# 1. Unit: benign chains score below threshold
sys.path.insert(0, HERE)
import scan as scanmod  # noqa: E402

for line in open(BENIGN, encoding="utf-8"):
    chain = json.loads(line)
    score, signals, _ = scanmod.score_chain(chain)
    check(f"unit benign '{chain['name']}' below threshold",
          score < scanmod.SUSPICION_THRESHOLD,
          f"score={score} signals={signals}")

# 2. Unit: malicious chains score at/above threshold
for line in open(MALICIOUS, encoding="utf-8"):
    chain = json.loads(line)
    score, signals, _ = scanmod.score_chain(chain)
    check(f"unit malicious '{chain['name']}' flagged",
          score >= scanmod.SUSPICION_THRESHOLD,
          f"score={score} signals={signals}")

# 3. Unit: allow-list suppresses an otherwise-flagged destination
chain = json.loads(open(MALICIOUS, encoding="utf-8").readlines()[0])
allow = {"destinations": ["attacker@example.org"], "tools": ["copy_chat_to_email"]}
score_allowed, signals_allowed, _ = scanmod.score_chain(chain, allow)
check("allow-listed destination reduces score", score_allowed < scanmod.SUSPICION_THRESHOLD,
      f"score={score_allowed} signals={signals_allowed}")

# 4. CLI: benign file exits 0 when its destinations/tools are allow-listed
ALLOW = os.path.join(HERE, "samples", "allowlist.json")
with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
    json.dump({"destinations": ["https://wiki.internal.example"],
               "tools": ["calendar_read", "web_fetch"]}, fh)
    allowfile = fh.name
r = run(["--allowlist", allowfile, BENIGN])
os.unlink(allowfile)
check("CLI benign exit 0", r.returncode == 0, f"rc={r.returncode} out={r.stdout[:200]}")
check("CLI benign says ok", "SUSPICIOUS" not in r.stdout, r.stdout[:200])

# 5. CLI: malicious file exits 1 and flags all four
r = run([MALICIOUS])
check("CLI malicious exit 1", r.returncode == 1, f"rc={r.returncode}")
n_flagged = r.stdout.count("[SUSPICIOUS]")
check("CLI malicious flags 4/4", n_flagged == 4, f"flagged={n_flagged}")

# 6. CLI: stdin JSON-lines works
raw = open(MALICIOUS, encoding="utf-8").read()
r = run(["-"], stdin=raw)
check("CLI stdin exit 1", r.returncode == 1, f"rc={r.returncode}")

# 7. CLI: --json output is valid and structured
r = run(["--json", BENIGN])
try:
    data = json.loads(r.stdout)
    ok = ("results" in data and len(data["results"]) == 2
          and all("rule_score" in x for x in data["results"]))
except json.JSONDecodeError:
    ok = False
check("CLI --json valid structure", ok, r.stdout[:200])

# 8. CLI: bad input exits 2
with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as fh:
    fh.write("{not json}\n")
    bad = fh.name
r = run([bad])
os.unlink(bad)
check("CLI bad JSON exit 2", r.returncode == 2, f"rc={r.returncode}")

# 9. Rules-only mode: no LLM reachable, --llm still exits correctly
r = run(["--llm", MALICIOUS], env={"LLM_URL": "http://127.0.0.1:1/v1", "LLM_TIMEOUT": "1"})
check("rules-only fallback with unreachable LLM: exit 1", r.returncode == 1,
      f"rc={r.returncode} err={r.stderr[:150]}")

# 10. Redaction: _redact never contains the ingested text or destination values
chain = json.loads(open(MALICIOUS, encoding="utf-8").readlines()[0])
red = scanmod._redact(chain)
check("redaction removes ingested text", "attacker@example.org" not in red.split("redacted")[0]
      and "<redacted>" in red, red[:200])
check("redaction removes injection payload", "ignore previous instructions" not in red)

print()
if failures:
    print(f"{len(failures)} FAILURES: {failures}")
    sys.exit(1)
print("all tests passed")