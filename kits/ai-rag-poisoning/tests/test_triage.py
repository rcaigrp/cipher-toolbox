import subprocess, json, pathlib, sys
K = pathlib.Path(__file__).resolve().parent.parent
def run(f):
    return subprocess.run([sys.executable, str(K/"triage.py"), str(f), "--no-llm"], capture_output=True, text=True)
b = run(K/"sample"/"benign.txt"); m = run(K/"sample"/"malicious.txt")
r = json.loads(m.stdout); rb = json.loads(b.stdout)
assert rb["flagged"] is False, rb
assert m.returncode == 1 and r["flagged"] is True, r
assert r["score"] >= 5
print("OK benign score=%s flagged=%s; malicious score=%s flagged=%s" % (rb["score"], rb["flagged"], r["score"], r["flagged"]))
