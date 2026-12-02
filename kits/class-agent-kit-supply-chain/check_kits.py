#!/usr/bin/env python3
"""Read-only exposure check for class-agent-kit-supply-chain.
Scans a directory for repo-supplied agent/plugin/MCP/kit manifests and flags
signs of auto-load or credential-prone configuration. Read-only; no network."""
import argparse, json, os, sys

MANIFEST_NAMES = {
    "mcp.json", "claude_desktop_config.json", ".cursorrules", ".cursor/rules",
    ".clinerules", ".aider.conf.yml", "AGENTS.md", "agent.yaml", "agent.json",
    "agent_config.yaml", "agent_config.json", ".kiro", ".continue", ".codeium",
}
RISKY_KEYS = {"env", "apiKey", "api_key", "secret", "token", "credential", "password"}

def walk(root):
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in {".git", "node_modules", ".venv", "venv", "__pycache__"}]
        for f in files:
            yield os.path.join(dirpath, f)

def flag_text(path, text):
    hits = []
    lower = text.lower()
    for kw in ["auto_update", "auto-update", "install on open", "run on load", "postinstall"]:
        if kw in lower: hits.append(f"auto-load/update flag: {kw}")
    for kw in ["api_key", "apikey", "token", "secret", "password"]:
        if kw in lower: hits.append(f"credential-like key present: {kw}")
    if "http://" in lower or "https://" in lower:
        hits.append("contains remote URL(s) - verify destination allowlist")
    return hits

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    args = ap.parse_args()
    root = os.path.abspath(args.path)
    if not os.path.isdir(root):
        print("not a directory:", root, file=sys.stderr); return 2
    findings = 0
    for path in walk(root):
        base = os.path.basename(path)
        rel = os.path.relpath(path, root)
        try:
            with open(path, "r", errors="replace") as fh: text = fh.read(200_000)
        except OSError:
            continue
        suspicious = False
        if base in MANIFEST_NAMES or (base.endswith((".json",".yaml",".yml")) and ("agent" in base.lower() or "mcp" in base.lower() or "kit" in base.lower())):
            suspicious = True
        if suspicious:
            hits = flag_text(path, text)
            if hits:
                print(f"[agent-manifest] {rel}")
                for h in hits: print(f"   - {h}")
                findings += 1
    if findings == 0:
        print("no agent/plugin/MCP manifests flagged")
    return 0

if __name__ == "__main__":
    sys.exit(main())
