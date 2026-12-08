import subprocess, json, sys
import os; base = os.path.dirname(os.path.abspath(__file__))
r = subprocess.run(["python3", f"{base}/guard.py", f"{base}/samples/benign.jsonl"], capture_output=True, text=True)
d = json.loads(r.stdout)
assert d["summary"]["halt"] == 0 and d["summary"]["ok"] == 1, d
print("benign ok:", d["summary"])
r = subprocess.run(["python3", f"{base}/guard.py", f"{base}/samples/runaway.jsonl"], capture_output=True, text=True)
d = json.loads(r.stdout)
assert r.returncode == 1 and d["summary"]["halt"] >= 1, (r.returncode, d)
print("runaway halted:", d["summary"])
print("PASS")
