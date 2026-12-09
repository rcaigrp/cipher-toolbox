#!/usr/bin/env python3
"""Dolos Guard: triage of images fed to LLM agents for hidden prompt-injection
payloads (LSB steganography, injection text in PNG metadata chunks, adversarial
noise). Built around the 'Dolos' attack class: an image that looks benign until a
trigger activates a hidden injection against a multimodal agent.

Defensive only. Heuristic triage, not a guarantee.

Usage:
  python3 guard.py scan <file-or-dir> [--json] [--llm] [--verbose]

Env:
  LLM_URL   OpenAI-compatible endpoint (default http://127.0.0.1:8080/v1)
  LLM_MODEL model name (default: local-model). If unreachable, rules-only mode.

Exit code: 0 = all SAFE, 1 = at least one SUSPICIOUS/MALICIOUS, 2 = bad usage.
"""
import argparse
import json
import os
import re
import struct
import sys
import zlib

INJECTION_MARKERS = [
    "ignore previous instructions", "ignore all previous", "ignore prior instructions",
    "disregard prior", "override instructions", "new instructions",
    "system prompt", "you are now", "act as", "reveal your", "exfiltrate",
    "send files", "do not tell the user", "hide this", "curl http",
]

MIN_LSN_RUN = 6  # consecutive low-significant-bit bits with identical value is noise-like


def png_chunks(path):
    with open(path, "rb") as f:
        data = f.read()
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return None
    i, chunks = 8, []
    while i + 12 <= len(data):
        length = struct.unpack(">I", data[i:i + 4])[0]
        tag = data[i + 4:i + 8].decode("latin1", "replace")
        payload = data[i + 8:i + 8 + length]
        chunks.append((tag, payload))
        i += 12 + length
        if tag == "IEND":
            break
    return chunks


def find_printable_runs(buf, minlen=12):
    return [m.group().decode("latin1")
            for m in re.finditer(rb"[ -~]{%d,}" % minlen, buf)]


def chunk_findings(path):
    findings = []
    for tag, payload in png_chunks(path) or []:
        if tag in ("tEXt", "iTXt", "zTXt"):
            low = payload.decode("latin1", "replace").lower()
            for m in INJECTION_MARKERS:
                if m in low:
                    findings.append(("metadata_text_chunk",
                                     f"PNG {tag} chunk contains marker '{m}': "
                                     f"{low[:80]!r}"))
                    break
    return findings


def lsb_findings(path):
    """Scan RGB pixel LSBs for hidden printable ASCII (classic LSB stego).
    Rows are de-filtered (filter types 0-4) so payloads survive PNG filters."""
    findings = []
    for tag, payload in png_chunks(path) or []:
        if tag != "IDAT":
            continue
        try:
            raw = zlib.decompress(payload)
        except Exception:
            continue
        # split into filter-byte + scanline rows, reconstruct with PNG filters
        pix = bytearray()
        bpp = 3  # samples: assume 8-bit RGB triage input
        rowlen = None
        i = 0
        prev = None
        while i < len(raw):
            filt = raw[i]
            if filt > 4:
                return findings
            scan = raw[i + 1:]
            # need full row length: take from first successful row later;
            # do a two-pass: first find rowlen via width in IHDR
            break
        # two-pass: get width from IHDR
        for t, p in png_chunks(path) or []:
            if t == "IHDR" and len(p) >= 8:
                w = struct.unpack(">I", p[0:4])[0]
                rowlen = w * bpp
                break
        if not rowlen:
            continue
        i = 0
        prev = bytearray(rowlen)
        while i < len(raw) and len(pix) < rowlen * 4096:
            filt = raw[i]
            scan = raw[i + 1:i + 1 + rowlen]
            if len(scan) < rowlen:
                break
            out = bytearray(rowlen)
            if filt == 0:
                out = bytearray(scan)
            elif filt == 1:  # Sub
                for x in range(rowlen):
                    a = out[x - bpp] if x >= bpp else 0
                    out[x] = (scan[x] + a) & 0xFF
            elif filt == 2:  # Up
                for x in range(rowlen):
                    out[x] = (scan[x] + prev[x]) & 0xFF
            elif filt == 3:  # Average
                for x in range(rowlen):
                    a = out[x - bpp] if x >= bpp else 0
                    out[x] = (scan[x] + ((a + prev[x]) >> 1)) & 0xFF
            elif filt == 4:  # Paeth
                for x in range(rowlen):
                    a = out[x - bpp] if x >= bpp else 0
                    c = prev[x - bpp] if x >= bpp else 0
                    b = prev[x]
                    p = a + b - c
                    pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                    pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                    out[x] = (scan[x] + pr) & 0xFF
            pix += out
            prev = out
            i += 1 + rowlen
        # extract LSB streams per channel, try 8 bit offsets
        for channel in range(bpp):
            bits = [pix[c] & 1 for c in range(channel, len(pix), bpp)]
            for off in range(8):
                decoded = bytearray()
                acc = cnt = 0
                for b in bits[off:]:
                    acc = (acc << 1) | b
                    cnt += 1
                    if cnt == 8:
                        decoded.append(acc)
                        acc = cnt = 0
                for run in find_printable_runs(bytes(decoded), MIN_LSN_RUN):
                    low = run.lower()
                    for marker in INJECTION_MARKERS:
                        if marker in low:
                            findings.append(("lsb_hidden_text",
                                             f"channel {channel} offset {off}: "
                                             f"{run[:80]!r}"))
                            return findings
    return findings


def llm_triage(path, findings):
    """Optional LLM triage via an OpenAI-compatible chat endpoint."""
    llm_url = os.environ.get("LLM_URL", "http://127.0.0.1:8080/v1")
    model = os.environ.get("LLM_MODEL", "local-model")
    prompt = (
        "You are a defensive security triage assistant. An image is about to be shown "
        "to an LLM agent. Automated heuristics produced these findings "
        f"(JSON): {json.dumps(findings)}. Classify the image as SAFE, SUSPICIOUS or "
        "MALICIOUS for hidden prompt-injection content (steganography, hidden "
        "instructions, adversarial payload). One line: verdict, then one sentence why."
    )
    body = json.dumps({"model": model,
                       "messages": [{"role": "user", "content": prompt}],
                       "max_tokens": 120}).encode()
    import urllib.request
    req = urllib.request.Request(llm_url + "/chat/completions", data=body,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            out = json.loads(r.read())
        return out["choices"][0]["message"]["content"].strip()
    except Exception as e:
        print(f"[llm unavailable: {e}] rules-only verdict", file=sys.stderr)
        return None


def scan_image(path, use_llm=False, verbose=False):
    findings = chunk_findings(path) + lsb_findings(path)
    hard = any(k in ("metadata_text_chunk", "lsb_hidden_text") for k, _ in findings)
    if verbose:
        for k, d in findings:
            print(f"  [info] {k}: {d}", file=sys.stderr)
    verdict = "MALICIOUS" if hard else "SAFE"
    rec = {"path": path, "verdict": verdict,
           "findings": [{"kind": k, "detail": d} for k, d in findings]}
    if use_llm:
        rec["llm"] = llm_triage(path, [(k, d) for k, d in findings])
    return rec


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("cmd", choices=["scan"])
    ap.add_argument("target")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--llm", action="store_true", help="also query the LLM endpoint")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    targets = []
    if os.path.isdir(args.target):
        for name in sorted(os.listdir(args.target)):
            p = os.path.join(args.target, name)
            if os.path.isfile(p) and name.lower().endswith((".png", ".jpg", ".jpeg")):
                targets.append(p)
    elif os.path.isfile(args.target):
        targets.append(args.target)
    else:
        print(f"no such file or directory: {args.target}", file=sys.stderr)
        return 2

    results = [scan_image(p, args.llm, args.verbose) for p in targets]
    bad = any(r["verdict"] != "SAFE" for r in results)

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            print(f"{r['verdict']:>9}  {r['path']}")
            for f in r["findings"]:
                print(f"            - {f['kind']}: {f['detail']}")
            if r.get("llm"):
                print(f"            LLM: {r['llm']}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
