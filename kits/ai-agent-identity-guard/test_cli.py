#!/usr/bin/env python3
"""CLI + fail-closed regression tests for AI Agent Identity Guard.

Covers the paths the other two tests do not:
  * --help / --version / no-args / unknown-option exit codes
  * --no-model and --quiet behaviour
  * a malformed input file must NOT be reported as CLEAR
  * merge() fail-closed: an unintelligible model answer escalates to REVIEW and
    never downgrades a worse rule verdict

Exit code 0 = all pass, 1 = failures.
"""
import os
import sys
import json
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
GUARD = os.path.join(HERE, "identity_guard.py")

# Rules-only by default: dead port, short timeout.
ENV = dict(os.environ, LLM_URL="http://127.0.0.1:9/v1", GUARD_TIMEOUT="0.5")

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond), detail))


def run(args, env=None, files=None):
    e = dict(ENV)
    if env:
        e.update(env)
    return subprocess.run([sys.executable, GUARD] + args,
                          capture_output=True, text=True, timeout=60, env=e,
                          input=files)


def main():
    # --- --help / --version ---------------------------------------------------
    r = run(["--help"])
    check("--help exits 0", r.returncode == 0, f"got {r.returncode}")
    check("--help prints usage", "usage: identity_guard.py" in r.stdout)
    check("--help lists the rules", "permission_drift" in r.stdout
          and "human_agent_blur" in r.stdout)

    r = run(["--version"])
    check("--version exits 0", r.returncode == 0, f"got {r.returncode}")

    # --- usage errors ---------------------------------------------------------
    r = run([])
    check("no args exits 3", r.returncode == 3, f"got {r.returncode}")

    r = run(["--bogus-option"])
    check("unknown option exits 3", r.returncode == 3, f"got {r.returncode}")

    # --- malformed input must not read as CLEAR -------------------------------
    with tempfile.TemporaryDirectory() as d:
        bad = os.path.join(d, "bad.json")
        with open(bad, "w") as f:
            f.write('{"profile": {}')
        r = run([bad])
        check("malformed json exits 3 (not CLEAR/0)", r.returncode == 3,
              f"got {r.returncode}")
        check("malformed json reports the error", "ERROR loading" in r.stdout)

    # --- verdict exit codes on the shipped samples ----------------------------
    benign = os.path.join(HERE, "samples", "benign-employee-account.json")
    agent = os.path.join(HERE, "samples", "impersonating-agent.json")
    r = run([benign])
    check("benign sample exits 0 (CLEAR)", r.returncode == 0, f"got {r.returncode}")
    r = run([agent])
    check("impersonating agent exits 2 (MALICIOUS)", r.returncode == 2,
          f"got {r.returncode}")

    # --- --no-model and --quiet -----------------------------------------------
    r = run(["--no-model", agent])
    check("--no-model exits 2", r.returncode == 2, f"got {r.returncode}")
    check("--no-model uses rules", "model=unavailable" in r.stdout)

    r = run(["--no-model", "-q", agent])
    check("--quiet prints only the verdict", r.stdout.strip() == "MALICIOUS",
          f"stdout={r.stdout.strip()!r}")
    check("--quiet exits 2", r.returncode == 2, f"got {r.returncode}")

    # --- merge(): unit-level fail-closed --------------------------------------
    sys.path.insert(0, HERE)
    import identity_guard as ig

    check("merge(CLEAR, None) -> CLEAR, model unused",
          ig.merge("CLEAR", None) == ("CLEAR", False))
    check("merge(CLEAR, gibberish) -> REVIEW (fail closed)",
          ig.merge("CLEAR", {"verdict": "", "reason": "blah"}) == ("REVIEW", True))
    check("merge(MALICIOUS, gibberish) -> MALICIOUS (no downgrade)",
          ig.merge("MALICIOUS", {"verdict": "", "reason": "blah"}) == ("MALICIOUS", True))
    check("merge(CLEAR, model CLEAR) -> CLEAR",
          ig.merge("CLEAR", {"verdict": "CLEAR"}) == ("CLEAR", True))
    check("merge(CLEAR, model MALICIOUS) -> MALICIOUS (harsher wins)",
          ig.merge("CLEAR", {"verdict": "MALICIOUS"}) == ("MALICIOUS", True))
    check("merge(MALICIOUS, model CLEAR) -> MALICIOUS (no downgrade)",
          ig.merge("MALICIOUS", {"verdict": "CLEAR"}) == ("MALICIOUS", True))

    # --- live mock server: unintelligible answer escalates ---------------------
    class Gibberish(BaseHTTPRequestHandler):
        def do_POST(self):
            n = int(self.headers.get("Content-Length", 0))
            self.rfile.read(n)
            payload = json.dumps({"choices": [{"message": {"content":
                        "I cannot help with that."}}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), Gibberish)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        ig.LLM_URL = f"http://127.0.0.1:{port}/v1"
        ig.LLM_MODEL = "mock-gibberish"
        res = ig.triage(ig.load_profile(benign))
        check("gibberish model escalates a clean profile to REVIEW",
              res["verdict"] == "REVIEW", f"got {res['verdict']}")
        check("gibberish model still counted as used", res["model_used"] is True)
    finally:
        srv.shutdown()

    # --- report ---------------------------------------------------------------
    failed = 0
    for name, ok, detail in CHECKS:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  <- {detail}" if not ok and detail else ""))
        if not ok:
            failed += 1
    print(f"\n{len(CHECKS) - failed}/{len(CHECKS)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())