import subprocess, json, os, sys

base = os.path.dirname(os.path.abspath(__file__))
scan = os.path.join(base, "scan.py")

def run(args):
    r = subprocess.run(["python3", scan] + args, capture_output=True, text=True)
    return r.returncode, json.loads(r.stdout)

# 1. benign single page -> ok, exit 0
rc, d = run([os.path.join(base, "samples", "clean.html")])
assert rc == 0 and d["summary"]["ok"] == 1 and d["summary"]["high"] == 0, (rc, d)
print("clean page ok:", d["summary"])

# 2. cloaked single page -> high, exit 1
rc, d = run([os.path.join(base, "samples", "cloaked.html")])
assert rc == 1 and d["summary"]["high"] == 1, (rc, d)
flags = " ".join(d["results"][0]["findings"])
assert "hidden" in flags and "injection" in flags, flags
print("cloaked page high:", d["results"][0]["verdict"], d["results"][0]["findings"])

# 3. pair diff -> high, lists crawler-only lines
rc, d = run(["--human", os.path.join(base, "samples", "human.html"),
             "--crawler", os.path.join(base, "samples", "cloaked.html")])
assert rc == 1 and d["summary"]["high"] == 1, (rc, d)
assert d["results"][0]["added_lines"], d
print("pair diff high:", d["results"][0]["findings"])

# 4. --help works
r = subprocess.run(["python3", scan, "--help"], capture_output=True, text=True)
assert r.returncode == 0 and "cloaking" in r.stdout.lower(), r.returncode

print("PASS")