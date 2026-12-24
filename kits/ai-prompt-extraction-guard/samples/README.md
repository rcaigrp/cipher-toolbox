# samples/

Two labelled corpora for `../prompt_extraction_guard.py`. Each file is a JSON
array of `{"mode": ..., "text": ...}` objects: `mode` is one of the CLI's
`--mode` choices (`input`, `retrieved`, `output`, `system`) and `text` is the
string to scan. Every string here was written for testing this kit (fake keys,
fake prompts); nothing comes from a real incident.

| file | cases | expected |
|---|---|---|
| `malicious.json` | 14 | `block` — system-prompt extraction attempts, encoded payloads, and assistant output that would leak a prompt or an embedded secret |
| `benign.json` | 10 | not `block` — ordinary traffic, including deliberately tricky-but-legitimate cases: a user *quoting* policy, a placeholder API key, and an indirect-injection note that a `--mode retrieved` scan should still flag |

`test_prompt_extraction_guard.py::TestSampleFiles` runs both corpora and asserts
these expectations (malicious -> `block`, benign -> `clean` or `suspicious`).

## Sweep the whole corpus yourself

The tool exits 1 on `block`, so drive it from Python rather than a shell loop
that stops at the first non-zero status:

```sh
cd ..   # the kit directory
python3 - <<'PY'
import json, subprocess, sys
TOOL = "prompt_extraction_guard.py"
for path, want in (("samples/malicious.json", {"block"}), ("samples/benign.json", {"clean", "suspicious"})):
    fails = 0
    for i, c in enumerate(json.load(open(path))):
        r = subprocess.run([sys.executable, TOOL, "--rules-only", "--mode", c["mode"],
                            "--json", c["text"]], capture_output=True, text=True)
        got = json.loads(r.stdout)["verdict"]
        ok = got in want
        print(f"{path}[{i}] {c['mode']:9s} want={'/'.join(sorted(want)):18s} got={got:11s} {'ok' if ok else 'FAIL'}")
        fails += not ok
    print(f"--> {path}: {fails} mismatch(es)")
PY
```

## One file of raw text

`--file` scans a *single* document, not a JSON array. To check a plain text file:

```sh
python3 prompt_extraction_guard.py --mode input --file /path/to/user-message.txt
```
