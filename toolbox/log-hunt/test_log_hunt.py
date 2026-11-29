import json, subprocess, sys
from pathlib import Path
HERE = Path(__file__).parent
def main():
    r = subprocess.run([sys.executable, str(HERE/"log_hunt.py"), str(HERE/"tests"/"sample.log"), "--json"],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    data = json.loads(r.stdout)
    assert data["total_lines"] == 11, data
    counts = data["counts"]
    for k in ["auth_failure","path_traversal","sqli","cmd_injection","xss","scanner_probe","suspicious_ua"]:
        assert counts.get(k, 0) >= 1, f"missing pattern {k}: {counts}"
    print("log-hunt test OK")
if __name__ == "__main__":
    main()
