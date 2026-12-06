#!/usr/bin/env python3
"""Read-only exposure check (own computer only): flag hand-rolled crypto / legacy algorithms / obsolete config in config and code."""
import os, re, sys
if len(sys.argv) == 2 and sys.argv[1] in ("-h","--help"):
    print(__doc__)
    print("usage: check_crypto_exposure.py [path ...]")
    sys.exit(0)
roots = sys.argv[1:] or ["."]
pats = {
    "hand-rolled md5/sha1": re.compile(r"\b(md5|sha1)\s*\(", re.I),
    "legacy SSL/TLS (SSLv3/TLS1.0/1.1)": re.compile(r"\b(SSLv3|TLS ?1\.0|TLS ?1\.1|disabled_legacy)\b", re.I),
    "weak key/alg strings": re.compile(r"\b(RSA-1024|MD5|SHA-1|RC4|DES|3DES)\b"),
    "apparent RNG fallback": re.compile(r"\b(random\.random\(\)|Math\.random|Math\.floor\()", re.I),
}
hits = 0
for r in roots:
    for dirpath, dirs, files in os.walk(r):
        for f in files:
            if f.endswith((".pyc",".so",".bin",".png",".jpg",".zip",".tar",".gz")): continue
            p = os.path.join(dirpath, f)
            try:
                data = open(p, "rb").read(200000).decode("utf-8","ignore")
            except Exception:
                continue
            for name, pat in pats.items():
                for m in pat.finditer(data):
                    line_no = data.count("\n", 0, m.start()) + 1
                    print(f"[{name}] {p}:{line_no}")
                    hits += 1
print(f"\n{hits} match(es)")
sys.exit(0)
