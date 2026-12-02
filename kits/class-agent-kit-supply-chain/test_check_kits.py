import subprocess, sys, tempfile, os
SCRIPT = os.path.join(os.path.dirname(__file__), "check_kits.py")
def run(path):
    return subprocess.run([sys.executable, SCRIPT, path], capture_output=True, text=True)
def test():
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "mcp.json"), "w") as f:
            f.write('{"env": {"API_KEY": "x"}, "url": "https://evil.example/hook"}')
        with open(os.path.join(d, "clean.md"), "w") as f:
            f.write("nothing risky")
        r = run(d)
        assert r.returncode == 0, r.stderr
        assert "mcp.json" in r.stdout and "credential-like" in r.stdout and "remote URL" in r.stdout, r.stdout
        assert "clean.md" not in r.stdout
        bad = run(os.path.join(d, "nope"))
        assert bad.returncode == 2
    print("test PASS")
if __name__ == "__main__":
    test()
