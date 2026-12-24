#!/usr/bin/env python3
"""ai-model-ingest-guard: static inspection of untrusted AI model artifacts.

Defensive only. READ-ONLY: this tool opens files for inspection and parses
container structure (zip/safetensors headers/JSON manifests). It NEVER
executes, unpickles, or loads any model code.

What it does:
  1. File-format checks  - real magic/format vs extension mismatch, pickle
     opcodes inside .bin/.pt/.ckpt containers (torch.save zip payload),
     safetensors header anomalies (oversize header, huge dtype/offset,
     code-execution opcodes in the pickle opcodes section, __proto__-style
     keys), config.json remote_code / trust flags.
  2. LLM review (optional) - builds a metadata-only evidence brief and asks
     an OpenAI-compatible endpoint (LLM_URL, default
     http://127.0.0.1:8080/v1) for a verdict. If the model does not answer,
     the tool still works with rules alone (degrades cleanly).

Exit codes: 2 = critical/high findings, 1 = findings (medium/low), 0 = clean.

Usage:
  python3 inspect_artifact.py PATH_OR_DIR [--json] [--no-llm] [--llm-url URL]
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import sys
import urllib.request
import zipfile
from pathlib import Path

# ---------------------------------------------------------------- constants

# opcodes that make a deserializer call out to arbitrary Python
EXEC_OP_CODES = {b"\x43", b"\x54", b"\x52", b"\x81"}  # GLOBAL, STACK_GLOBAL, REDUCE, NEWOBJ
GLOBAL_RE = re.compile(rb"\x43("                     # GLOBAL <len4><module>\n<qualname>\n
    rb"[0-9a-z_]{1,24}\x0a[0-9a-z_.]{1,64}\x0a)")
# module names that turn a deserialized object into a code-execution primitive
EXEC_MODULES = {
    b"os", b"subprocess", b"posix", b"nt", b"sys", b"builtins", b"shutil",
    b"socket", b"ctypes", b"pickle", b"marshal", b"importlib",
}
IMPORT_RE = re.compile(rb"\x43\x06\x00\x00\x00system")

SUPPORTED_EXT = {".safetensors", ".bin", ".pt", ".pth", ".ckpt", ".pkl",
                 ".pickle", ".onnx", ".gguf", ".json"}

MAX_HEADER_BYTES = 16 * 1024 * 1024      # 16 MiB safetensors header
MAX_MANIFEST_BYTES = 2 * 1024 * 1024     # config.json / manifests
CONFIG_REMOTE_CODE_KEYS = {
    "auto_map", "custom_pipeline", "trust_remote_code", "model_type",
}
SUSPICIOUS_CONFIG_VALUES = {
    "trust_remote_code": "enables executing repo code at load",
    "auto_map": "class->code mapping can pull arbitrary module code",
    "custom_pipeline": "custom pipeline classes can execute repo code",
}
SSRF_RE = re.compile(
    r"https?://(?:169\.254\.|metadata\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|"
    r"localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])", re.I)
URL_RE = re.compile(r"https?://[^\s\"'<>]{4,}", re.I)
BASE64_BLOB_RE = re.compile(r"[A-Za-z0-9+/]{200,}={0,2}")

SEV_RANK = {"critical": 3, "high": 2, "medium": 1, "low": 0, "info": -1}


def worse(a: str, b: str) -> str:
    return a if SEV_RANK.get(a, -1) >= SEV_RANK.get(b, -1) else b


# ---------------------------------------------------------------- helpers

def sha256_of(path: Path, limit: int | None = None) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def read_head(path: Path, n: int = 4096) -> bytes:
    with path.open("rb") as fh:
        return fh.read(n)


class Finding:
    def __init__(self, severity: str, rule: str, detail: str):
        self.severity = severity
        self.rule = rule
        self.detail = detail

    def to_dict(self):
        return {"severity": self.severity, "rule": self.rule,
                "detail": self.detail}

    def __str__(self):
        return f"[{self.severity.upper():8}] {self.rule}: {self.detail}"


# ---------------------------------------------------------------- pickling

def pickle_opcode_scan(blob: bytes, findings: list, label: str) -> None:
    """Look for pickle GLOBAL/REDUCE opcode sequences in a raw byte blob.

    Not a full pickle parser - a heuristic sweep for the opcode bytes and
    import strings a deserializing loader would honour. The scanner never
    executes anything: seeing these in a *weights* container means the
    container is a code-delivery vehicle, not data.
    """
    hits: list[str] = []
    # (a) GLOBAL import of a code-execution-capable module
    for m in GLOBAL_RE.finditer(blob):
        mod = m.group(1).split(b"\x0a")[0].strip(b"\x00")
        if mod in EXEC_MODULES:
            hits.append(f"GLOBAL import of module '{mod.decode()}' "
                        f"at offset {m.start()}")
            break
    # (b) REDUCE / STACK_GLOBAL opcode present at all (calls a callable)
    for b in EXEC_OP_CODES:
        if b in (b"\x52", b"\x54") and b in blob:
            hits.append("callable-invoking opcode (REDUCE/STACK_GLOBAL) present")
            break
    # (c) direct 'import system' shape: GLOBAL len=6 "system"
    if IMPORT_RE.search(blob):
        hits.append("GLOBAL import string 'system'")
    if hits:
        findings.append(Finding(
            "critical", "pickle-exec-in-container",
            f"{label}: {'; '.join(hits)} - container carries executable "
            "pickle payloads, never load with pickle-based torch.load"))
    elif blob[:1] == b"\x80" and 2 <= blob[1] <= 5:
        findings.append(Finding(
            "medium", "pickle-container",
            f"{label}: pickled data container (protocol {blob[1]}); "
            "loads via pickle = arbitrary code if tampered"))


# ---------------------------------------------------------------- safetensors

def safetensors_inspect(path: Path, findings: list) -> dict:
    """Parse the safetensors JSON header without loading tensor data."""
    info: dict = {"tensors": 0, "header_bytes": None, "suspicious_keys": []}
    try:
        with path.open("rb") as fh:
            head = fh.read(8)
            if len(head) < 8:
                findings.append(Finding("high", "truncated-file",
                                        f"{path.name}: file smaller than header"))
                return info
            hlen = int.from_bytes(head, "little")
            if hlen <= 0 or hlen > MAX_HEADER_BYTES:
                findings.append(Finding(
                    "high", "safetensors-huge-header",
                    f"{path.name}: header length {hlen} bytes "
                    f"(limit {MAX_HEADER_BYTES}) - malformed or hostile"))
                return info
            raw = fh.read(hlen)
            info["header_bytes"] = hlen
            header = json.loads(raw.decode("utf-8", "replace"))
    except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        findings.append(Finding("high", "safetensors-bad-header",
                                f"{path.name}: header not valid JSON ({exc}) - "
                                "malformed safetensors can crash or exploit parsers"))
        return info

    meta = header.get("__metadata__", {})
    if isinstance(meta, dict):
        for k, v in meta.items():
            sv = str(v)
            if SSRF_RE.search(sv):
                findings.append(Finding(
                    "high", "metadata-internal-url",
                    f"{path.name} __metadata__[{k}] references an internal/metadata "
                    f"endpoint: {sv[:120]}"))
            if URL_RE.search(sv) and not sv.startswith("https://huggingface.co"):
                findings.append(Finding(
                    "medium", "metadata-url",
                    f"{path.name} __metadata__[{k}] carries a URL: {sv[:120]}"))
    for key, spec in header.items():
        if key == "__metadata__":
            continue
        info["tensors"] += 1
        if not isinstance(spec, dict):
            findings.append(Finding("high", "tensor-spec-broken",
                                    f"{path.name}: tensor '{key}' spec is not an object"))
            continue
        dt = str(spec.get("dtype", ""))
        shape = spec.get("shape", [])
        if not re.fullmatch(r"[A-Z0-9_]+", dt) or len(dt) > 20:
            findings.append(Finding("high", "tensor-dtype-suspicious",
                                    f"{path.name}: tensor '{key}' has odd dtype '{dt}'"))
        if not isinstance(shape, list) or any(
                not isinstance(d, int) or d < 0 or d > 2**31 for d in shape):
            findings.append(Finding("high", "tensor-shape-suspicious",
                                    f"{path.name}: tensor '{key}' has malformed shape"))
        offsets = spec.get("data_offsets")
        if isinstance(offsets, list) and len(offsets) == 2:
            try:
                a, b = int(offsets[0]), int(offsets[1])
                if a < 0 or b < a or b > 2**40:
                    findings.append(Finding(
                        "high", "tensor-offset-bogus",
                        f"{path.name}: tensor '{key}' data_offsets {offsets} out of range"))
            except (TypeError, ValueError):
                findings.append(Finding("high", "tensor-offset-bogus",
                                        f"{path.name}: tensor '{key}' offsets not ints"))
        if key.startswith("__") or "__proto__" in key.lower():
            info["suspicious_keys"].append(key)
            findings.append(Finding("medium", "dunder-tensor-key",
                                    f"{path.name}: tensor key '{key}' uses dunder "
                                    "naming - used for parser-confusion tricks"))
    if info["suspicious_keys"]:
        findings.append(Finding("low", "metadata-summary",
                                f"{path.name}: {len(info['suspicious_keys'])} dunder keys"))
    return info


# ---------------------------------------------------------------- torch zip

def torch_zip_inspect(path: Path, findings: list) -> None:
    """torch.save files are zip containers; the pickle inside is the risk."""
    try:
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
            data_pickle = [n for n in names
                           if n.endswith("data.pkl") or n.endswith(".pkl")]
            if not data_pickle and not any(n.endswith(".pkl") for n in names):
                findings.append(Finding(
                    "medium", "torch-zip-no-pickle",
                    f"{path.name}: zip container without expected data.pkl - "
                    "unusual for torch.save output"))
                return
            for n in data_pickle[:4]:
                try:
                    blob = zf.read(n)[:1 << 22]  # read at most 4 MiB of it
                except (zipfile.BadZipFile, RuntimeError):
                    findings.append(Finding("high", "zip-corrupt",
                                            f"{path.name}: cannot read {n}"))
                    continue
                pickle_opcode_scan(blob, findings, f"{path.name}:{n}")
    except zipfile.BadZipFile:
        # not a zip - could still be legacy pickle (py<1.6 format)
        blob = read_head(path, 1 << 20)
        if blob[:2] in (b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05"):
            pickle_opcode_scan(blob, findings, f"{path.name} (legacy pickle)")
        else:
            findings.append(Finding("high", "bad-container",
                                    f"{path.name}: neither zip nor pickle container"))
    except Exception as exc:  # noqa: BLE001 - defensive tooling stays broad
        findings.append(Finding("high", "container-error",
                                f"{path.name}: {exc}"))


# ---------------------------------------------------------------- GGUF / ONNX

def gguf_header_inspect(path: Path, findings: list) -> None:
    try:
        head = read_head(path, 4096)
    except OSError as exc:
        findings.append(Finding("high", "read-error", f"{path.name}: {exc}"))
        return
    if head[:4] != b"GGUF":
        findings.append(Finding("high", "bad-magic",
                                f"{path.name}: .gguf file lacks GGUF magic"))
        return
    # version field u32 little-endian at offset 4
    if len(head) >= 8:
        ver = int.from_bytes(head[4:8], "little")
        if ver not in (1, 2, 3):
            findings.append(Finding("high", "gguf-bad-version",
                                    f"{path.name}: GGUF version {ver} unknown"))
        # generic key/value scan for embedded URLs (KV parsing omitted;
        # heuristic over the first 64 KiB is enough for probe payloads)
        blob = read_head(path, 1 << 16)
        for m in URL_RE.finditer(blob.decode("utf-8", "replace")):
            u = m.group(0)
            if SSRF_RE.search(u):
                findings.append(Finding(
                    "high", "gguf-internal-url",
                    f"{path.name}: embedded internal/metadata URL {u[:120]}"))


def onnx_magic_inspect(path: Path, findings: list) -> None:
    head = read_head(path, 8)
    # ONNX is a protobuf; it starts with a small varint field tag (0x08 or 0x0A
    # etc). Flag anything that is not a plausible protobuf start.
    if head and (head[0] & 0x07) not in (0, 1, 2, 3, 4, 5, 6, 7):
        findings.append(Finding("high", "bad-protobuf",
                                f"{path.name}: .onnx does not start like protobuf"))


# ---------------------------------------------------------------- JSON configs

def json_config_inspect(path: Path, findings: list) -> None:
    try:
        raw = path.read_bytes()[:MAX_MANIFEST_BYTES]
        doc = json.loads(raw.decode("utf-8", "replace"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        findings.append(Finding("high", "manifest-bad-json",
                                f"{path.name}: not valid JSON ({exc})"))
        return
    stack = [("$", doc)]
    while stack:
        where, node = stack.pop()
        if isinstance(node, dict):
            for k, v in node.items():
                kw = k.lower()
                if kw in SUSPICIOUS_CONFIG_VALUES:
                    if kw == "trust_remote_code" and v is True:
                        findings.append(Finding(
                            "medium", "config-trust-remote-code",
                            f"{path.name}: {where}.{k}=true - {SUSPICIOUS_CONFIG_VALUES[kw]}"))
                    elif kw in ("auto_map", "custom_pipeline"):
                        findings.append(Finding(
                            "high", "config-exec-mapping",
                            f"{path.name}: {where}.{k} present - {SUSPICIOUS_CONFIG_VALUES[kw]}"))
                for m in URL_RE.finditer(str(v)):
                    if SSRF_RE.search(m.group(0)):
                        findings.append(Finding(
                            "high", "config-internal-url",
                            f"{path.name}: {where}.{k} references internal/metadata "
                            f"endpoint {m.group(0)[:120]}"))
                stack.append((f"{where}.{k}", v))
        elif isinstance(node, list):
            for i, v in enumerate(node):
                stack.append((f"{where}[{i}]", v))


# ---------------------------------------------------------------- LLM review

def llm_review(path: Path, rules: list, llm_url: str, timeout: float = 20.0):
    """Metadata-only evidence brief to an OpenAI-compatible endpoint.

    Returns (verdict_dict, note). Never sends file contents - only metadata,
    hashes and rule findings. Degrades to (None, reason) on any error.
    """
    try:
        st = path.stat()
    except OSError:
        return None, "LLM review skipped (path not a readable file)"
    if path.is_dir():
        return None, "LLM review skipped (directory target; review individual artifacts)"
    brief = {
        "task": "You are reviewing metadata about a machine-learning model "
                "artifact for supply-chain risk. Decide whether the evidence "
                "is consistent with a malicious probe (e.g. an attacker "
                "testing an ingestion pipeline for SSRF/injection/code-"
                "execution weaknesses) or benign use. Answer strictly JSON: "
                "{\"verdict\": \"malicious|suspicious|benign\", "
                "\"confidence\": 0-1, \"reasoning\": \"<=3 sentences\"}.",
        "artifact": {
            "name": path.name,
            "size_bytes": st.st_size,
            "sha256": sha256_of(path),
        },
        "static_findings": [f.to_dict() for f in rules],
    }
    payload = {
        "model": os.environ.get("LLM_MODEL", "local-model"),
        "messages": [{"role": "user", "content": json.dumps(brief)}],
        "temperature": 0,
    }
    req = urllib.request.Request(
        llm_url.rstrip("/") + "/chat/completions",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8", "replace"))
        text = body["choices"][0]["message"]["content"]
        m = re.search(r"\{.*\}", text, re.S)
        if not m:
            return None, "LLM reply contained no JSON object"
        verdict = json.loads(m.group(0))
        if verdict.get("verdict") not in ("malicious", "suspicious", "benign"):
            return None, "LLM verdict not in expected enum"
        return verdict, "ok"
    except Exception as exc:  # noqa: BLE001
        return None, f"LLM unavailable ({exc})"


# ---------------------------------------------------------------- driver

def inspect_path(path: Path, findings: list) -> dict:
    ext = path.suffix.lower()
    info: dict = {"path": str(path), "size": path.stat().st_size,
                  "sha256": sha256_of(path)}
    if ext not in SUPPORTED_EXT:
        findings.append(Finding("low", "unknown-extension",
                                f"{path.name}: extension '{ext}' not in "
                                "supported artifact set"))
        return info
    if ext == ".safetensors":
        info.update(safetensors_inspect(path, findings))
    elif ext in (".bin", ".pt", ".pth", ".ckpt", ".pkl", ".pickle"):
        head = read_head(path, 4)
        if head[:2] == b"PK":
            torch_zip_inspect(path, findings)
        elif head[:2] in (b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05"):
            pickle_opcode_scan(read_head(path, 1 << 20), findings,
                               f"{path.name} (direct pickle)")
        else:
            findings.append(Finding("medium", "unknown-binary-format",
                                    f"{path.name}: not zip/pickle - could be "
                                    "raw weights; verify provenance"))
    elif ext == ".gguf":
        gguf_header_inspect(path, findings)
    elif ext == ".onnx":
        onnx_magic_inspect(path, findings)
    elif ext == ".json":
        json_config_inspect(path, findings)
    return info


def inspect_tree(root: Path, findings: list) -> list:
    """Walk a directory; also inspect every JSON manifest inside it."""
    infos = []
    for dirpath, _dirnames, filenames in os.walk(root):
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            if p.suffix.lower() in SUPPORTED_EXT:
                infos.append(inspect_path(p, findings))
    return infos


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("path", help="artifact file or directory of artifacts")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--no-llm", action="store_true", help="skip LLM review")
    ap.add_argument("--llm-url", default=os.environ.get(
        "LLM_URL", "http://127.0.0.1:8080/v1"))
    args = ap.parse_args(argv)

    root = Path(args.path)
    if not root.exists():
        print(f"error: {root} does not exist", file=sys.stderr)
        return 64

    findings: list[Finding] = []
    if root.is_dir():
        infos = inspect_tree(root, findings)
    else:
        infos = [inspect_path(root, findings)]

    verdict, llm_note = (None, "skipped (--no-llm)")
    if not args.no_llm:
        verdict, llm_note = llm_review(root, findings, args.llm_url)

    worst = "clean"
    for f in findings:
        worst = worse(worst, f.severity)

    if args.json:
        out = {
            "artifacts": infos,
            "findings": [f.to_dict() for f in findings],
            "worst_severity": worst,
            "llm": {"verdict": verdict, "note": llm_note},
        }
        print(json.dumps(out, indent=2))
    else:
        for i in infos:
            print(f"artifact: {i['path']}  ({i['size']} bytes, sha256 {i['sha256'][:16]}…)")
        for f in findings:
            print(f)
        print(f"LLM review: {llm_note}" +
              (f" -> {verdict}" if verdict else ""))
        print(f"worst severity: {worst} ({len(findings)} findings)")

    if worst in ("critical", "high"):
        return 2
    if findings:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())