#!/usr/bin/env python3
"""Generate test fixtures for ai-model-artifact-guard. All samples are synthetic:
they contain only marker strings and structure, never working exploit code."""
import gzip
import os
import struct
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, "samples")
os.makedirs(SAMPLES, exist_ok=True)

# 1. benign pickle-looking blob (no dangerous symbols)
benign = b"\x80\x04\x95\x00\x00\x00\x00\x00\x00\x00}\x94("  # proto-4 empty dict-ish
with open(os.path.join(SAMPLES, "benign_model.bin"), "wb") as f:
    f.write(benign + b"\x00" * 64)

# 2. malicious pickle-looking blob with a dangerous symbol reference
mal = b"\x80\x04\x95" + b"\x00" * 8
mal += b"\x8c\x08nt.system\x94\x8c\x03cmd\x94\x85\x94R\x94"  # GLOBAL nt.system + cmd
with open(os.path.join(SAMPLES, "malicious_model.bin"), "wb") as f:
    f.write(mal)

# 3. benign zip container: just a weights member
with zipfile.ZipFile(os.path.join(SAMPLES, "benign_bundle.zip"), "w") as zf:
    zf.writestr("data.pkl", benign)
    zf.writestr("weights.bin", b"\x01\x02\x03\x04")

# 4. malicious zip container: a weights member + a hidden script payload
with zipfile.ZipFile(os.path.join(SAMPLES, "trojan_bundle.zip"), "w") as zf:
    zf.writestr("data.pkl", benign)
    zf.writestr("weights.bin", b"\x01\x02\x03\x04")
    zf.writestr("assets/helper.py", b"import subprocess\n# marker only, not a payload\n")

# 5. gzip-compressed pickle with a dangerous symbol
with gzip.open(os.path.join(SAMPLES, "malicious_model.pkl.gz"), "wb") as f:
    f.write(mal)

# 6. safetensors-style file: 8-byte LE header length + JSON header + raw
header = b'{"t0": {"dtype": "F32", "shape": [2,2], "data_offsets": [0,16]}}'
data = b"\x00" * 16
st = struct.pack("<Q", len(header)) + header + data
with open(os.path.join(SAMPLES, "benign_model.safetensors"), "wb") as f:
    f.write(st)

# 7. trust_remote_code config marker (medium finding)
with open(os.path.join(SAMPLES, "risky_config.bin"), "wb") as f:
    f.write(benign + b'"trust_remote_code": true' + b"\x00" * 16)

print("samples written to", SAMPLES)