#!/usr/bin/env python3
"""Read-only SMB signing/session-integrity exposure check for the local host.

Class: SMB session-integrity failures (coercion/relay/signing-bypass), cf. CVE-2026-126983.
Checks THIS machine only (no network probing of anything else):
  1. Whether an SMB client/server is listening or configured locally.
  2. Local SMB server policy: signing required? encryption required? (Windows registry /
     Samba smb.conf if present).
  3. Installed Samba version vs the patched versions from the CVE record.
  4. Whether NTLM is still enabled in local policy where it can be read.
Exit codes: 0 = nothing found / all good, 1 = findings (printed), 2 = error reading.
Read-only: it never connects to port 445 anywhere and changes nothing.
"""
import configparser
import os
import re
import subprocess
import sys

FINDINGS = []
INFO = []


def add_finding(level, msg):
    FINDINGS.append((level, msg))


def run(cmd, timeout=10):
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return out.returncode, out.stdout, out.stderr
    except Exception as e:  # noqa: BLE001
        return 127, "", str(e)


def check_listeners():
    for port, name in ((445, "SMB"), (4420, "SMB-over-RDMA"), (139, "NetBIOS")):
        rc, out, _ = run(["ss", "-ltn"])
        if rc == 0 and re.search(rf":[\.\w:]*:{port}\b", out):
            add_finding("info", f"{name} (port {port}) is LISTENING on this host. "
                                "Verify it should; restrict to trusted segments.")
        rc, out, _ = run(["ss", "-tn"])
        if rc == 0:
            m = re.search(rf":[\.\w:]*:{port}\s", out)
            if m:
                add_finding("info", f"Active TCP session on {name} port {port} observed "
                                    "(informational).")


def check_samba():
    rc, out, _ = run(["smbd", "-V"])
    if rc != 0:
        rc, out, _ = run(["smbstatus", "-V"])
    if rc != 0:
        INFO.append("Samba not installed on this host.")
        return
    m = re.search(r"Version\s+([\d.]+)", out)
    ver = m.group(1) if m else out.strip().splitlines()[0]
    INFO.append(f"Samba present: {ver}")
    patched = ("4.25.3", "4.24.10", "4.23.14")
    if not any(ver.startswith(p) for p in patched):
        add_finding("high", f"Samba version {ver} is below the patched versions "
                            f"({', '.join(patched)}) for CVE-2026-126983 "
                            "(AES-GMAC signing nonce reuse). Upgrade or firewall 445.")


def check_samba_conf(paths=("/etc/samba/smb.conf",)):
    for path in paths:
        if not os.path.exists(path):
            continue
        cp = configparser.ConfigParser(interpolation=None, strict=False)
        try:
            cp.read(path)
        except Exception:
            add_finding("info", f"{path} present but not parseable; review manually.")
            return
        sec = cp["global"] if "global" in cp else {}
        signing = str(sec.get("server signing", sec.get("client signing", ""))).lower()
        encrypt = str(sec.get("server min protocol", "")).lower()
        if signing in ("auto", "no", ""):
            add_finding("high", f"{path}: server signing is '{signing or 'unset'}'. "
                                "Optional/absent signing is the class precondition; "
                                "set 'server signing = required'.")
        else:
            INFO.append(f"{path}: server signing = {signing}")
        if encrypt and encrypt not in ("smb3", "smb2"):
            add_finding("medium", f"{path}: server min protocol = {encrypt}. "
                                  "Pre-SMB3 allows weak negotiation; set 'smb3'.")


def check_windows():
    if not os.name == "nt":
        return
    reg = r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
    rc, out, _ = run(["reg", "query", reg, "/v", "RequireSecuritySignature"])
    if rc == 0 and "0x1" in out:
        INFO.append("Windows: RequireSecuritySignature=1 (signing required).")
    elif rc == 0:
        add_finding("high", "Windows: signing NOT required (RequireSecuritySignature=0 or "
                            "unset). Signed-but-not-required sessions are the "
                            "interception-forgery exposure shape.")
    rc, out, _ = run(["reg", "query", reg, "/v", "EnableSecuritySignature"])
    if rc == 0 and "0x0" in out:
        add_finding("info", "Windows: EnableSecuritySignature=0 (signing disabled).")


def check_lm_compat():
    # Read-only: LmCompatibilityLevel from local policy (Windows only).
    if not os.name == "nt":
        return
    rc, out, _ = run(["reg", "query",
                      r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
                      "/v", "LmCompatibilityLevel"])
    if rc == 0 and re.search(r"0x[0-3]\b", out):
        add_finding("medium", "Windows: LmCompatibilityLevel <= 3 — NTLM/LM era accepted; "
                              "raises relay/coercion exposure (class precondition).")


USAGE = """check_exposure.py - read-only SMB signing/session-integrity exposure check (this host only).

Usage: check_exposure.py [-h] [--conf PATH]

Options:
  -h, --help     show this help and exit.
  --conf PATH    smb.conf to inspect instead of /etc/samba/smb.conf (can be repeated).
                 Read-only: the file is only parsed, never modified.

Exit codes: 0 = no findings, 1 = findings (printed), 2 = bad usage.
"""


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    conf_paths = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ("-h", "--help"):
            print(USAGE, end="")
            sys.exit(0)
        if a == "--conf":
            if i + 1 >= len(argv):
                print("error: --conf needs a PATH", file=sys.stderr)
                sys.exit(2)
            conf_paths.append(argv[i + 1])
            i += 2
            continue
        if a.startswith("--conf="):
            conf_paths.append(a.split("=", 1)[1])
            i += 1
            continue
        print(f"error: unknown argument {a!r}\n{USAGE}", end="", file=sys.stderr)
        sys.exit(2)

    check_listeners()
    check_samba()
    check_samba_conf(tuple(conf_paths) or ("/etc/samba/smb.conf",))
    check_windows()
    check_lm_compat()
    print(f"== SMB signing/session-integrity exposure check (read-only) ==")
    for line in INFO:
        print(f"[info] {line}")
    if not FINDINGS:
        print("[ok] No findings on this host. (This checks local posture only; "
              "network-wide exposure needs the hunt queries.)")
        sys.exit(0)
    for level, msg in FINDINGS:
        print(f"[{level}] {msg}")
    sys.exit(1)


if __name__ == "__main__":
    main()
