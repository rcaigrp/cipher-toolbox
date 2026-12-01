#!/usr/bin/env python3
"""Read-only Linux host hardening check.

Checks common defensive postures and prints a JSON report. Never changes
anything. Stdlib only.
"""
import argparse, json, os, re, shutil, subprocess, sys
from pathlib import Path

CHECKS = []

def check(name, category, status, detail, weight=1):
    CHECKS.append({"id": name, "category": category, "status": status,
                   "detail": detail, "weight": weight})

def run(cmd, timeout=5):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.stdout.strip(), p.returncode
    except Exception:
        return "", 1

def file_text(p):
    try:
        return Path(p).read_text(errors="replace")
    except Exception:
        return ""

def check_ssh():
    ssh_txt = file_text("/etc/ssh/sshd_config") + "\n" + file_text("/etc/ssh/sshd_config.d/50-cloud-init.conf")
    if not ssh_txt.strip():
        check("ssh_config", "access", "unknown", "no sshd_config found")
        return
    lower = ssh_txt.lower()
    dis = re.search(r"^\s*permitrootlogin\s+(\S+)", lower, re.M)
    pw = re.search(r"^\s*passwordauthentication\s+(\S+)", lower, re.M)
    permit_root = dis.group(1) if dis else "not set"
    pw_auth = pw.group(1) if pw else "not set"
    status = "pass" if permit_root in ("no","prohibit-password") and pw_auth in ("no",) else "fail"
    check("ssh_config", "access", status,
          f"PermitRootLogin={permit_root}, PasswordAuthentication={pw_auth}")

def check_firewall():
    for fw in ("ufw","iptables","nft"):
        out, rc = run(["which", fw])
        if out:
            if fw == "ufw":
                out, rc = run(["ufw", "status"])
                active = "status: active" in out.lower() or "active" in out.lower()
                check("firewall", "network", "pass" if active else "fail", f"ufw: {out.strip().splitlines()[0] if out.strip() else 'unknown'}")
                return
            out, rc = run([fw, "-L"])
            active = rc == 0 and out.strip() != ""
            check("firewall", "network", "pass" if active else "fail", f"{fw} rule output present (rc={rc})")
            return
    check("firewall", "network", "unknown", "no ufw/iptables/nft found")

def check_listening():
    out, rc = run(["ss", "-tln"])
    if not out:
        check("listening_services", "network", "unknown", "ss unavailable")
        return
    public = []
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 4:
            addr = parts[-2] if ":" in parts[-1] else ""
            # parse local address
            m = re.search(r"(\S+):(\d+)\s*$", line.strip())
            if m:
                host, port = m.group(1), m.group(2)
                if host in ("0.0.0.0","::","[::]",""):
                    public.append(f"{port}")
    check("listening_services", "network", "warn" if public else "pass",
          f"public-facing listeners: {', '.join(sorted(set(public))) or 'none'}")

def check_shadow():
    p = Path("/etc/shadow")
    if not p.exists():
        check("shadow_perms", "access", "unknown", "no /etc/shadow")
        return
    try:
        st = p.stat()
        mode = oct(st.st_mode & 0o777)
        import pwd, grp
        try: gid = st.st_gid
        except Exception: gid = None
        group_ok = False
        try:
            group_ok = grp.getgrgid(st.st_gid).gr_name == "shadow"
        except Exception:
            group_ok = False
        ok = (st.st_mode & 0o007) == 0 and group_ok
        check("shadow_perms", "access", "pass" if ok else "fail", f"/etc/shadow mode={mode}")
    except PermissionError:
        check("shadow_perms", "access", "unknown", "no permission to stat /etc/shadow")

def check_unattended():
    if Path("/etc/apt/apt.conf.d").exists():
        found = False
        for f in Path("/etc/apt/apt.conf.d").glob("*"):
            if "unattended" in f.name.lower() or "unattended" in file_text(f).lower():
                found = True
                break
        check("unattended_upgrades", "patch", "pass" if found else "fail",
              "unattended-upgrade config found" if found else "no unattended-upgrade config in /etc/apt/apt.conf.d")
    else:
        check("unattended_upgrades", "patch", "unknown", "no apt config dir")

def check_sysctls():
    wanted = {"net.ipv4.ip_forward": "0", "net.ipv4.conf.all.rp_filter": "1", "kernel.dmesg_restrict": "1"}
    missing = []
    for key, want in wanted.items():
        val, rc = run(["sysctl", "-n", key])
        if rc != 0:
            missing.append(f"{key} (unreadable)")
        elif val.strip() != want:
            missing.append(f"{key}={val.strip()} (want {want})")
    check("sysctls", "network", "pass" if not missing else "warn",
          "ok" if not missing else "; ".join(missing))

def check_suid():
    out, rc = run(["find", "/usr/bin", "/usr/sbin", "/bin", "/sbin", "-perm", "-4000", "-type", "f"])
    n = len(out.splitlines()) if out else 0
    check("suid_binaries", "access", "warn" if n > 50 else "pass", f"{n} SUID binaries in common dirs")

def run_all():
    CHECKS.clear()
    for fn in (check_ssh, check_firewall, check_listening, check_shadow, check_unattended, check_sysctls, check_suid):
        try:
            fn()
        except Exception as e:
            check(fn.__name__, "unknown", "unknown", f"error: {e}")
    return CHECKS

def main():
    ap = argparse.ArgumentParser(description="Read-only Linux host hardening check (JSON).")
    ap.add_argument("--json", action="store_true", help="print JSON (default)")
    ap.add_argument("--no-json", action="store_true", help="print human-readable instead")
    ap.add_argument("--fail-on", default="fail", help="exit 1 if any check is this status or worse (fail|warn)")
    args = ap.parse_args()
    checks = run_all()
    total = len(checks); passed = sum(1 for c in checks if c["status"] == "pass")
    failed = sum(1 for c in checks if c["status"] == "fail")
    warned = sum(1 for c in checks if c["status"] == "warn")
    report = {"checks": checks, "summary": {"total": total, "pass": passed, "fail": failed, "warn": warned,
                                             "unknown": total - passed - failed - warned}}
    if not args.no_json:
        print(json.dumps(report, indent=2))
    else:
        for c in checks:
            print(f"[{c['status'].upper():7}] {c['id']:24} {c['detail']}")
        print(f"\n{passed}/{total} pass, {failed} fail, {warned} warn")
    sev_order = {"unknown": 0, "pass": 1, "warn": 2, "fail": 3}
    if any(sev_order.get(c["status"],0) >= sev_order.get(args.fail_on,2) for c in checks):
        sys.exit(1)

if __name__ == "__main__":
    main()
