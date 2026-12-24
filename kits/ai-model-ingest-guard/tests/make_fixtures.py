#!/usr/bin/env python3
"""Generate test fixtures for ai-model-ingest-guard.

Creates benign and malicious-looking sample artifacts in samples/. All
payloads are inert test data written by this script (no real malware, no
real endpoints). Malicious samples carry deliberately malformed or probe-
shaped structures to exercise the scanner's rules.
"""
import json
import struct
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SAMPLES = HERE.parent / "samples"

BENIGN = SAMPLES / "benign"
MAL = SAMPLES / "malicious"
for d in (BENIGN, MAL):
    d.mkdir(parents=True, exist_ok=True)


# ------------------------------------------------------------- safetensors

def make_safetensors(path: Path, header: dict, payload: bytes = b"\x00" * 64):
    hraw = json.dumps(header).encode()
    with path.open("wb") as fh:
        fh.write(struct.pack("<Q", len(hraw)))
        fh.write(hraw)
        fh.write(payload)


# benign: tiny two-tensor model
make_safetensors(BENIGN / "model.safetensors", {
    "word_embeddings.weight": {"dtype": "F32", "shape": [4, 2],
                               "data_offsets": [0, 32]},
    "lm_head.weight": {"dtype": "F32", "shape": [2, 4],
                       "data_offsets": [32, 64]},
    "__metadata__": {"format": "safetensors"},
})

# malicious: header-length field claims more than the file holds (parser DoS
# probe). The on-disk header is small; the declared length overflows the limit.
huge = {"t0.weight": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}}
hraw = json.dumps(huge).encode()
with (MAL / "huge_header.safetensors").open("wb") as fh:
    fh.write(struct.pack("<Q", 16 * 1024 * 1024 + 1))  # declared > limit
    fh.write(hraw)
    fh.write(b"\x00" * 64)

# malicious: dunder keys + internal metadata URL (SSRF probe)
make_safetensors(MAL / "ssrf_probe.safetensors", {
    "__proto__.admin": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]},
    "__class__payload": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]},
    "__metadata__": {
        "callback": "http://169.254.169.254/latest/meta-data/",
        "note": "fetch this url after load",
    },
})

# malicious: malformed header (not JSON) -> parser-crash probe
with (MAL / "malformed_header.safetensors").open("wb") as fh:
    body = b"\xff" * 100
    fh.write(struct.pack("<Q", len(body)))
    fh.write(body)

# benign config.json
(BENIGN / "config.json").write_text(json.dumps({
    "model_type": "bert",
    "hidden_size": 768,
    "num_hidden_layers": 12,
}, indent=2))

# malicious config.json: remote-code mapping + internal URL
(MAL / "config.json").write_text(json.dumps({
    "model_type": "bert",
    "auto_map": {"AutoConfig": "myrepo--configuration_my.BertConfig"},
    "trust_remote_code": True,
    "download_mirror": "http://10.0.0.5/internal/models/mirror",
}, indent=2))


# ------------------------------------------------------------- torch-style

def pickle_global_payload():
    """Inert pickle bytes shaped like a __reduce__ -> os.system payload.

    Protocol 2: PROTO \x80\x02, EMPTY_TUPLE, GLOBAL 'posix','system',
    REDUCE ... This is deliberately NOT a working exploit - it is a
    fixture: the scanner looks for these opcode shapes, never runs them.
    """
    return (b"\x80\x02"                      # PROTO 2
            b"\x29"                          # POP
            b"\x8f"                          # EMPTY_TUPLE
            b"\x43\x05\x00\x00\x00posix\x94"  # GLOBAL 'posix'
            b"\x43\x06\x00\x00\x00system\x94"  # GLOBAL 'system'
            b"\x52")                          # REDUCE


def benign_pickle_blob():
    """Inert pickle containing only simple data (no exec opcodes)."""
    return (b"\x80\x02"
            b"\x7d\x94"                      # EMPTY_DICT, MEMOIZE
            b"\x8c\x04name\x94"              # SHORT_BINUNICODE 'name'
            b"\x8c\x05model\x94"             # SHORT_BINUNICODE 'model'
            b"\x73")                          # SETITEM


# malicious: torch.save-style zip carrying an exec-shaped pickle
with zipfile.ZipFile(MAL / "torch_exec_payload.pt", "w") as zf:
    zf.writestr("archive/data.pkl", pickle_global_payload())
    zf.writestr("archive/version", "1\n")

# benign: torch.save-style zip with a data-only pickle
with zipfile.ZipFile(BENIGN / "torch_data.pt", "w") as zf:
    zf.writestr("archive/data.pkl", benign_pickle_blob())
    zf.writestr("archive/version", "1\n")

# malicious: raw legacy pickle file with exec opcodes
(MAL / "legacy_pickle.pkl").write_bytes(pickle_global_payload())

# benign: raw data pickle
(BENIGN / "data_only.pkl").write_bytes(benign_pickle_blob())


# ------------------------------------------------------------- GGUF probe

def gguf_kv_str(key: str, val: str) -> bytes:
    k = key.encode()
    v = val.encode()
    return struct.pack("<Q", len(k)) + k + struct.pack("<I", 8) + v  # type 8=string

with (MAL / "probe.gguf").open("wb") as fh:
    fh.write(b"GGUF")
    fh.write(struct.pack("<I", 3))          # version 3
    fh.write(struct.pack("<Q", 1))          # tensor count
    fh.write(gguf_kv_str("general.url", "http://169.254.169.254/latest/meta-data/iam/"))
    fh.write(struct.pack("<Q", 0))          # kv pair count
    fh.write(b"\x00" * 64)

print("fixtures written:")
for p in sorted(SAMPLES.rglob("*")):
    if p.is_file():
        print(f"  {p.relative_to(HERE.parent)}  ({p.stat().st_size} bytes)")