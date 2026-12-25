#!/usr/bin/env python3
"""
ai-model-artifact-guard — content triage for downloaded ML model artifacts.

Threat: a model file (the .pt/.pth/.bin/.ckpt/.pkl/.joblib a team pulled from a
public hub) carries malicious code that executes the moment the pipeline loads
it. The dangerous formats are the pickle-family containers: pickle, torch.save
zip archives, joblib. This tool triages such files BEFORE they are loaded, and
reports what a scanner would miss.

It never executes, unpickles, imports, or loads the artifact. It only parses the
container (zip / gzip / raw) and inspects bytes + structure.

Two jobs:
  1. Deterministic triage (always works, no model needed):
     - detect the container/format (pickle opcode, zip archive, gzip, safetensors header)
     - scan for classic malicious-opcode markers in the pickle stream
       (GLOBAL/STACK_GLOBAL references to os/subprocess/shutil/socket/pty/etc.)
     - inside zip containers, list members and scan each .py/.pth/.bin payload
     - flag the "hidden file inside a zip" trick (a .py/.exe stashed among weights)
     - flag trust_remote_code / custom head config markers
  2. Optional LLM-assisted review (pluggable, OpenAI-compatible at LLM_URL,
     default http://127.0.0.1:8080/v1). When no model answers, the tool still
     returns the deterministic verdict and says the LLM review was unavailable.

Exit codes: 2 = malicious/high findings, 1 = suspicious (needs review), 0 = clean.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import struct
import sys
import urllib.request
import zipfile

# ---------------------------------------------------------------------------
# Pickle opcode markers for classic deserialization RCE.
# pickle encodes a module/function reference as GLOBAL <module>\n<name>\n,
# and STACK_GLOBAL (PROTO>=2) as a shorter variant. If the module or attribute
# resolves to a dangerous symbol, unpickling it can run code.
# ---------------------------------------------------------------------------
DANGEROUS_SYMBOLS = [
    b"subprocess", b"os.system", b"posix", b"nt", b"pty", b"socket",
    b"builtins.eval", b"builtins.exec", b"__import__", b"__builtins__",
    b"__reduce__", b"__setstate__", b"__getstate__", b"shutil", b"tempfile",
    b"urllib", b"requests", b"http.client", b"telnetlib", b"ctypes",
    b"multiprocessing", b"pickle.load", b"code.InteractiveInterpreter",
    b"types.FunctionType", b"types.CodeType",
]

# File extensions that should NOT appear inside a model's weight archive.
SUSPECT_PAYLOAD_EXTS = [".py", ".pyc", ".pth", ".sh", ".exe", ".dll", ".so", ".bin.py"]

# torch.save / joblib config keys that turn on code execution.
TRUST_REMOTE_CODE_MARKERS = [b"trust_remote_code", b"auto_map", b"custom", b"__reduce__"]


def _hash(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def _read(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def _find_symbols(data: bytes) -> list:
    """Return the dangerous pickle symbols present in raw bytes."""
    found = []
    low = data
    for sym in DANGEROUS_SYMBOLS:
        if sym in low:
            found.append(sym.decode())
    return found


def classify(path: str) -> dict:
    """Deterministic triage. Returns a finding dict; never executes the file."""
    data = _read(path)
    sha = _hash(path)
    findings = []
    notes = []
    verdict = "clean"

    container = "unknown"
    payload_members = []

    if data[:4] == b"PK\x03\x04":
        container = "zip"
        try:
            with zipfile.ZipFile(path) as zf:
                payload_members = [i.filename for i in zf.infolist()]
                for name in payload_members:
                    if any(name.lower().endswith(e) for e in SUSPECT_PAYLOAD_EXTS):
                        findings.append({
                            "rule": "hidden-executable-in-archive",
                            "detail": f"archive member {name!r} looks like an executable/script payload",
                            "severity": "high",
                        })
                    try:
                        inner = zf.read(name)
                    except Exception:
                        continue
                    syms = _find_symbols(inner)
                    if syms:
                        findings.append({
                            "rule": "dangerous-pickle-symbol-in-member",
                            "detail": f"{name}: {', '.join(syms[:5])}",
                            "severity": "high",
                        })
        except zipfile.BadZipFile:
            notes.append("PK magic but BadZipFile: possibly a crafted/ZIP-bomb-like container")
            findings.append({"rule": "malformed-zip", "detail": "PK header but zip parse failed", "severity": "high"})
    elif data[:2] == b"\x1f\x8b":
        container = "gzip"
        try:
            inner = gzip.decompress(data)
            syms = _find_symbols(inner)
            if syms:
                findings.append({"rule": "dangerous-pickle-symbol-gzip", "detail": ", ".join(syms[:5]), "severity": "high"})
        except OSError:
            notes.append("gzip header but decompress failed")
    elif data[:2] in (b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05"):
        container = "pickle"
        syms = _find_symbols(data)
        if syms:
            findings.append({"rule": "dangerous-pickle-symbol", "detail": ", ".join(syms[:5]), "severity": "high"})
    elif data[:1] == b"\x80":
        container = "pickle-unknown-proto"
        notes.append(f"pickle-like header, protocol byte {data[1]:#x}")
    else:
        # Could be safetensors (JSON header) or a raw weights blob.
        try:
            # safetensors starts with an 8-byte little-endian header length then JSON
            if len(data) > 8:
                hdr_len = struct.unpack("<Q", data[:8])[0]
                if 0 < hdr_len < 1_000_000 and len(data) >= 8 + hdr_len:
                    head = data[8:8 + hdr_len]
                    json.loads(head)
                    container = "safetensors"
        except Exception:
            pass

    if container == "unknown":
        findings.append({"rule": "unknown-container", "detail": "could not identify format; treat as untrusted", "severity": "medium"})

    for marker in TRUST_REMOTE_CODE_MARKERS:
        if marker in data:
            findings.append({"rule": "remote-code-config", "detail": f"config marker {marker.decode()!r}", "severity": "medium"})

    if verdict == "clean" and findings:
        sev = [f["severity"] for f in findings]
        if "high" in sev:
            verdict = "malicious"
        else:
            verdict = "suspicious"

    return {
        "file": path,
        "sha256": sha,
        "size": len(data),
        "container": container,
        "members": payload_members[:50],
        "findings": findings,
        "notes": notes,
        "verdict": verdict,
    }


# ---------------------------------------------------------------------------
# Optional LLM-assisted review (pluggable; OpenAI-compatible chat completions).
# ---------------------------------------------------------------------------
def llm_review(result: dict, llm_url: str, timeout: float) -> str | None:
    """Send a compact summary to an OpenAI-compatible endpoint. Returns the
    model's verdict text, or None if no model answers (rules still stand)."""
    prompt = (
        "You are a model-artifact security reviewer. Given the deterministic "
        "triage of a downloaded ML model file, give a one-paragraph risk verdict "
        "(safe / needs-review / malicious) and what to do. Do not invent facts.\n\n"
        + json.dumps({k: result[k] for k in ("container", "findings", "notes", "verdict")}, default=str)
    )
    body = json.dumps({
        "model": "local",
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": 400,
        "temperature": 0,
    }).encode()
    req = urllib.request.Request(llm_url.rstrip("/") + "/chat/completions", data=body,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            resp = json.loads(r.read())
        return resp["choices"][0]["message"]["content"]
    except Exception as e:
        return None


def main() -> int:
    ap = argparse.ArgumentParser(description="Triage a downloaded ML model artifact before loading it.")
    ap.add_argument("paths", nargs="+", help="model artifact files or directories to scan")
    ap.add_argument("--llm", action="store_true", help="also request an LLM review from LLM_URL")
    ap.add_argument("--format", choices=["text", "json"], default="text")
    ap.add_argument("--timeout", type=float, default=20.0)
    args = ap.parse_args()

    llm_url = os.environ.get("LLM_URL", "http://127.0.0.1:8080/v1")
    targets = []
    for p in args.paths:
        if os.path.isdir(p):
            for root, _, files in os.walk(p):
                for fn in files:
                    targets.append(os.path.join(root, fn))
        else:
            targets.append(p)

    overall = 0
    results = []
    for t in targets:
        r = classify(t)
        if args.llm:
            r["llm_review"] = llm_review(r, llm_url, args.timeout)
        results.append(r)
        if r["verdict"] == "malicious":
            overall = max(overall, 2)
        elif r["verdict"] == "suspicious" and overall < 1:
            overall = 1

    if args.format == "json":
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            print(f"== {r['file']}  [{r['verdict'].upper()}]")
            print(f"   sha256={r['sha256']}  size={r['size']}  container={r['container']}")
            if r["members"]:
                print(f"   members: {', '.join(r['members'])}")
            for f in r["findings"]:
                print(f"   [{f['severity']}] {f['rule']}: {f['detail']}")
            for n in r["notes"]:
                print(f"   note: {n}")
            if "llm_review" in r:
                print("   LLM: " + (r["llm_review"] if r["llm_review"] else "unavailable (rules-only verdict)"))
    return overall


if __name__ == "__main__":
    sys.exit(main())