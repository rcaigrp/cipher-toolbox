#!/usr/bin/env python3
"""Self-test for distill_guard.py. Runs on the local machine only.

Usage: python3 test_distill_guard.py
Exit 0 = all checks pass.

Checks:
  1. benign log  -> no high-severity findings
  2. suspicious log -> fires coordination, CoT-elicitation and volume rules
  3. mixed log   -> flags the distillation cluster, does NOT flag benign accounts
  4. rules-only mode (--no-llm) works and exits cleanly
  5. --fail-on high returns exit 1 on the suspicious log, 0 on the benign log
  6. judge fallback: with no model at LLM_URL the tool still reports (rules only)
  7. judge happy path: against a local stub OpenAI-compatible endpoint the
     verdict/confidence/actions from the model are parsed into the report
  8. input handling: `#` comment lines are not counted as bad lines, and a
     missing log file exits 3 with an error instead of a traceback
"""

import http.server
import json
import os
import subprocess
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
GUARD = os.path.join(HERE, "distill_guard.py")
SAMPLES = os.path.join(HERE, "samples")

FAILURES = []

def check(name, cond, detail=""):
    status = "PASS" if cond else "FAIL"
    print(f"[{status}] {name}" + (f" — {detail}" if detail and not cond else ""))
    if not cond:
        FAILURES.append(name)

def run(log, *extra):
    cmd = [sys.executable, GUARD, log, "--llm-url", "http://127.0.0.1:1/v1",
           "--llm-timeout", "1"] + list(extra)
    p = subprocess.run(cmd, capture_output=True, text=True)
    try:
        report = json.loads(p.stdout)
    except json.JSONDecodeError:
        report = {}
    return p, report

def rules(report):
    return {f["rule"] for f in report.get("findings", [])}

def run_with_stub_judge():
    """Start a throwaway OpenAI-compatible stub on loopback and run the guard
    against it. Nothing leaves this machine."""
    reply = {
        "verdict": "distillation", "confidence": 0.93,
        "rationale": "Coordinated CoT-elicitation fanout across many accounts.",
        "recommended_actions": ["rate-limit", "review accounts"],
    }

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            body = json.dumps({"choices": [
                {"message": {"content": json.dumps(reply)}}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        cmd = [sys.executable, GUARD, os.path.join(SAMPLES, "suspicious_api_log.jsonl"),
               "--llm-url", f"http://127.0.0.1:{port}/v1", "--llm-timeout", "5"]
        p = subprocess.run(cmd, capture_output=True, text=True)
        try:
            rep = json.loads(p.stdout)
        except json.JSONDecodeError:
            rep = {}
        return p, rep
    finally:
        srv.shutdown()
        srv.server_close()


def main():
    # 1. benign
    p, rep = run(os.path.join(SAMPLES, "benign_api_log.jsonl"))
    check("benign: exit 0", p.returncode == 0, f"rc={p.returncode}")
    check("benign: no findings", not rep.get("findings"),
          json.dumps(rep.get("findings", []))[:300])

    # 2. suspicious
    p, rep = run(os.path.join(SAMPLES, "suspicious_api_log.jsonl"))
    r = rules(rep)
    check("suspicious: exit 0 by default", p.returncode == 0)
    check("suspicious: worst severity high", rep.get("worst_severity") == "high")
    check("suspicious: coordination rule fires", "coordinated-template-fanout" in r,
          f"rules={r}")
    check("suspicious: shared-infrastructure fires", "shared-infrastructure" in r,
          f"rules={r}")
    check("suspicious: cot-elicitation fires", "cot-elicitation" in r, f"rules={r}")
    check("suspicious: high-volume fires", "high-volume-account" in r, f"rules={r}")
    check("suspicious: capability-targeting fires", "capability-targeting" in r,
          f"rules={r}")
    check("suspicious: judge reported unavailable (no model)",
          rep.get("llm_judge", {}).get("available") is False)

    # 3. mixed
    p, rep = run(os.path.join(SAMPLES, "mixed_api_log.jsonl"))
    findings = rep.get("findings", [])
    flagged = {f.get("account") for f in findings if "account" in f}
    bad_flagged = {"acct_extract_01", "acct_extract_02", "acct_extract_03",
                   "acct_extract_04", "acct_extract_05"}
    check("mixed: bad cluster flagged", bad_flagged & flagged,
          f"flagged={flagged}")
    check("mixed: all 5 bad accounts caught", bad_flagged <= flagged,
          f"flagged={flagged}")
    benign_accounts = {"acct_support_04", "acct_dev_wiki", "acct_hr_bot", "acct_analyst_1"}
    false_pos = benign_accounts & {f.get("account") for f in findings
                                   if f.get("severity") == "high"}
    check("mixed: no high-severity false positives on benign accounts",
          not false_pos, f"false positives={false_pos}")

    # 4/5. --no-llm and --fail-on
    p, rep = run(os.path.join(SAMPLES, "suspicious_api_log.jsonl"), "--no-llm")
    check("no-llm: exit 0, rules still ran", p.returncode == 0 and rep.get("findings"))
    p, _ = run(os.path.join(SAMPLES, "suspicious_api_log.jsonl"), "--fail-on", "high")
    check("fail-on high: exit 1 on suspicious", p.returncode == 1)
    p, _ = run(os.path.join(SAMPLES, "benign_api_log.jsonl"), "--fail-on", "high")
    check("fail-on high: exit 0 on benign", p.returncode == 0)

    # 6. duplicate-prompt clustering option runs
    p, rep = run(os.path.join(SAMPLES, "mixed_api_log.jsonl"), "--dup-check")
    check("dup-check: runs without error", p.returncode == 0, f"rc={p.returncode}")

    # 7. judge happy path against a local stub OpenAI-compatible endpoint
    p, rep = run_with_stub_judge()
    judge = rep.get("llm_judge", {})
    check("judge stub: exit 0", p.returncode == 0, f"rc={p.returncode} err={p.stderr[:200]}")
    check("judge stub: available true", judge.get("available") is True, f"judge={judge}")
    check("judge stub: verdict parsed", judge.get("verdict") == "distillation",
          f"judge={judge}")
    check("judge stub: confidence parsed", judge.get("confidence") == 0.93,
          f"judge={judge}")
    check("judge stub: actions parsed",
          isinstance(judge.get("recommended_actions"), list)
          and "rate-limit" in judge["recommended_actions"], f"judge={judge}")

    # 8. input handling
    p, rep = run(os.path.join(SAMPLES, "mixed_api_log.jsonl"))
    check("comments: `#` header lines are not bad_lines",
          rep.get("bad_lines") == 0 and rep.get("records") == 14,
          f"bad_lines={rep.get('bad_lines')} records={rep.get('records')}")
    p, rep = run(os.path.join(SAMPLES, "definitely_missing_log.jsonl"))
    check("missing file: exits 3, no traceback",
          p.returncode == 3 and "Traceback" not in p.stderr,
          f"rc={p.returncode} stderr={p.stderr[:200]}")
    check("missing file: reported in errors list",
          bool(rep.get("errors")), f"report={rep}")

    print()
    if FAILURES:
        print(f"{len(FAILURES)} CHECK(S) FAILED: {FAILURES}")
        return 1
    print("ALL CHECKS PASSED")
    return 0

if __name__ == "__main__":
    sys.exit(main())