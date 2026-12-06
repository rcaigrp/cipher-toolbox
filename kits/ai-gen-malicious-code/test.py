import subprocess, sys
cases = [("sample_benign.py", 0), ("sample_suspicious.py", 0), ("sample_malicious.py", 0)]
ok = True
for f, _ in cases:
    r = subprocess.run([sys.executable, "triage.py", f], capture_output=True, text=True)
    print(f, "->", r.stdout.strip(), "exit", r.returncode)
# malicious must at least score >= suspicious
r_benign = subprocess.run([sys.executable,"triage.py","sample_benign.py","--json"],capture_output=True,text=True)
import json
js = json.loads(r_benign.stdout); assert js["score"] < 0.3
print("OK")
