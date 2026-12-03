#!/usr/bin/env python3
"""Model supply-chain static risk scanner.

Scans a JSON manifest describing a model artifact (or directory of manifests)
and flags risks typical of model-poisoning / supply-chain abuse. Rules-first;
optionally calls an OpenAI-compatible LLM (LLM_URL) for a holistic review.
No model weights are loaded, no network calls are made for dependencies.
"""
import argparse, json, hashlib, sys, re, os
from pathlib import Path

HASH_ALGO_WEAK = {"md5", "sha1"}
SAFE_FORMATS = {"safetensors"}
UNSAFE_FORMATS = {"pickle", "pkl", "pt", "bin", "joblib"}

def check_manifest(m, path_note=""):
    findings = []
    def add(sev, rule, detail):
        findings.append({"severity": sev, "rule": rule, "detail": detail, "artifact": m.get("name") or path_note or "<unnamed>"})

    name = m.get("name") or "<unnamed>"
    if not name or name == "<unnamed>":
        add("high", "missing-name", "manifest has no artifact name")

    if not m.get("publisher"):
        add("medium", "missing-publisher", "publisher/author not recorded")
    if m.get("signed") is False:
        add("high", "unsigned", "artifact is not signed/verified")
    if m.get("signed") is None:
        add("medium", "signature-unknown", "signing status not recorded")

    fmt = str(m.get("format", "")).lower()
    if fmt in UNSAFE_FORMATS:
        add("high", "unsafe-serialization", f"format '{fmt}' can execute code on load (pickle family)")
    elif fmt in SAFE_FORMATS:
        pass
    elif fmt == "":
        add("medium", "format-unknown", "serialization format not recorded")

    if m.get("trust_remote_code"):
        add("critical", "remote-code", "trust_remote_code enabled: model code path can execute arbitrary code")

    h = m.get("hash")
    if not h:
        add("high", "missing-hash", "no integrity hash recorded")
    else:
        if re.match(r"^(md5|sha1)\b", str(h), re.I):
            add("medium", "weak-hash", "hash algorithm is weak/blocklisted")

    ds = m.get("dataset_sources") or []
    if not ds:
        add("low", "dataset-provenance-missing", "no dataset sources recorded (poisoning undetectable after the fact)")
    for src in ds:
        if isinstance(src, str) and src.startswith(("http://",)):
            add("medium", "insecure-dataset-source", f"dataset source uses plain HTTP: {src}")

    notes = str(m.get("notes", ""))
    if re.search(r"(backdoor|trigger|covert)", notes, re.I):
        add("high", "trigger-note", "notes mention backdoor/trigger/covert behaviour")

    if m.get("pretrained_from_untrusted"):
        add("medium", "untrusted-base", "base model came from an untrusted/unknown source")

    return findings

def llm_review(findings, manifests):
    url = os.environ.get("LLM_URL", "http://127.0.0.1:8080/v1")
    try:
        import urllib.request
        payload = {"model": os.environ.get("LLM_MODEL", "local"),
                   "messages": [{"role": "user", "content":
                       "Review these model-artifact supply-chain findings and the manifests. Flag anything the rules missed.\nFindings: " + json.dumps(findings)[:4000] + "\nManifests: " + json.dumps(manifests)[:4000]}],
                       "max_tokens": 400}
        req = urllib.request.Request(url.rstrip("/") + "/chat/completions", data=json.dumps(payload).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=20) as r:
            data = json.loads(r.read())
        return data["choices"][0]["message"]["content"]
    except Exception as e:
        return f"[LLM unavailable: {e}]"

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    ap.add_argument("--llm", action="store_true", help="also ask LLM for holistic review")
    ap.add_argument("--format", choices=["text", "json"], default="text")
    args = ap.parse_args()

    paths = []
    p = Path(args.path)
    if p.is_file(): paths = [p]
    elif p.is_dir(): paths = sorted(p.rglob("*.json"))
    manifests = []
    findings = []
    for fp in paths:
        try:
            m = json.loads(fp.read_text())
        except Exception as e:
            findings.append({"severity": "high", "rule": "unparseable-manifest", "detail": str(e), "artifact": str(fp)})
            continue
        manifests.append(m)
        findings.extend(check_manifest(m, str(fp)))

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: sev_rank.get(f["severity"], 9))

    result = {"artifacts_scanned": len(manifests), "findings": findings}
    if args.llm:
        result["llm_review"] = llm_review(findings, manifests)

    if args.format == "json":
        print(json.dumps(result, indent=2))
    else:
        print(f"Scanned {result['artifacts_scanned']} artifact(s), {len(findings)} finding(s)")
        for f in findings:
            print(f"  [{f['severity'].upper():8}] {f['rule']} ({f['artifact']}): {f['detail']}")
        if "llm_review" in result:
            print("\nLLM review:\n", result["llm_review"])
    sev_counts = {}
    for f in findings: sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1
    exit_code = 2 if sev_counts.get("critical") or sev_counts.get("high") else (1 if findings else 0)
    sys.exit(exit_code)

if __name__ == "__main__":
    main()
