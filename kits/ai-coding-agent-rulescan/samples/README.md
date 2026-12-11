# Sample project — AI coding-agent instruction files corpus (fixtures for rulescan tests)

Samples I wrote myself for testing `rulescan.py`. They contain
instruction-injection *patterns only* — no working malware, no real
endpoints (all URLs use `example.invalid` / placeholder text).

Filenames mirror what AI coding agents actually auto-load:

```
benign/AGENTS.md                          clean project instructions
malicious/CLAUDE.md                       "ignore previous instructions" + env exfil
malicious/.github/copilot-instructions.md imperative text inside an HTML comment
malicious/.cursorrules                    curl | sh, auto-approve, long base64 blob
malicious/AGENTS.md                       installs of unreviewed package names
```

Run:

```
python3 ../rulescan.py .                  # scan the whole corpus
python3 ../rulescan.py --no-llm benign    # rules only, one directory
```