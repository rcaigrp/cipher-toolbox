#!/usr/bin/env python3
"""
check_exposure.py — read-only exposure check for the kernel sysfs/configfs
attribute-handler UAF / double-free class.

The class: kernel sysfs/configfs attribute show/store handlers that read, free
or reassign a heap pointer without holding the subsystem lock (and kernfs does
not serialise concurrent writes to the same attribute). Examples: rpmsg
driver_override (CVE-2025-71274), f2fs critical_task_priority (CVE-2026-89831),
nvmet-auth DH-HMAC-CHAP (CVE-2026-99441), and the NVMe DH-HMAC-CHAP sysfs
double-free reported to Full Disclosure 2026-12-22 (unconfirmed CVE).

This script ONLY inspects the current machine. It never opens a sysfs attribute
for writing, never scans or touches another machine, and contains no exploit or
race-trigger code. It answers three questions:
  1. Does this host expose the vulnerable surface (nvmet target, NVMe-oF fabric,
     the class's sysfs/configfs attributes)?
  2. Is the precondition reachable (writable /sys or configfs, CAP_SYS_ADMIN)?
  3. Is the kernel in a version line the reporter named, and is hardening on?

Usage:
  python3 check_exposure.py            # run checks, print report
  python3 check_exposure.py --json     # machine-readable
  python3 check_exposure.py --help
"""
import argparse
import glob
import json
import os
import re
import sys

# Attribute-name fragments that mark this bug class (read-only stat/exists only).
CLASS_ATTR_GLOBS = {
    "nvmet_configfs_tls_chap": "/sys/kernel/config/nvmet*/**/*psk*",
    "nvme_dhchap_sysfs": "/sys/class/nvme/*/dhchap*",
    "f2fs_tunables": "/sys/fs/f2fs/*/*priority*",
    # Bounded, non-recursive patterns: a full recursive walk of /sys is too slow.
    "driver_override": "/sys/bus/*/devices/*/driver_override",
    "gpio_aggregator": "/sys/bus/gpio/devices/gpio-aggregator*",
}

# Kernel version lines named by the Full Disclosure report 2026-12-22
# (<=7.3.10, <=6.18.69, <=6.12.123, <=6.6.166, <=6.1.196). Advisory only.
REPORTED_FIXED_LINES = ["7.3.10", "6.18.69", "6.12.123", "6.6.166", "6.1.196"]

HARDENING = ["SLAB_FREELIST_HARDENED", "SLAB_FREELIST_RANDOM",
             "HARDENED_USERCOPY", "STATIC_USERMODEHELPER", "RANDSTRUCT"]


def read_file(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def kernel_version():
    return os.uname().release


def running_nvmet_target():
    """nvmet loaded? configfs nvmet dir present? nvmeof service?"""
    mods = read_file("/proc/modules")
    nvmet_loaded = bool(re.search(r"^nvmet(?:[_\-\s])", mods, re.M)) or "nvmet" in mods
    cfg_dir = glob.glob("/sys/kernel/config/nvmet*")
    return {
        "nvmet_module_loaded": nvmet_loaded,
        "nvmet_configfs_present": bool(cfg_dir),
        "nvmet_configfs_paths": cfg_dir,
    }


def class_attributes_present():
    found = {}
    for name, pat in CLASS_ATTR_GLOBS.items():
        try:
            hits = glob.glob(pat, recursive=True)
        except Exception:
            hits = []
        found[name] = {"count": len(hits), "sample": hits[:5]}
    return found


def sysfs_writable():
    """Is /sys or configfs mounted read-write in this namespace? Read-only mount."""
    mounts = read_file("/proc/mounts")
    rw = []
    for line in mounts.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        target, fstype, opts = parts[1], parts[2], parts[3]
        if fstype == "sysfs" and "rw" in opts.split(","):
            rw.append(target)
        if fstype == "configfs" and "rw" in opts.split(","):
            rw.append(target + " (configfs)")
    return {"writable_mounts": rw, "exposed": bool(rw)}


def effective_caps():
    """Does THIS process hold CAP_SYS_ADMIN (cap bitmask from /proc/self/status)?"""
    status = read_file("/proc/self/status")
    m = re.search(r"^CapEff:\s*([0-9a-fA-F]+)", status, re.M)
    if not m:
        return {"cap_eff_hex": None, "has_cap_sys_admin": None}
    try:
        val = int(m.group(1), 16)
    except ValueError:
        return {"cap_eff_hex": m.group(1), "has_cap_sys_admin": None}
    # CAP_SYS_ADMIN is bit 21 on Linux.
    return {"cap_eff_hex": m.group(1), "has_cap_sys_admin": bool(val & (1 << 21))}


def kernel_config_hardening():
    rel = kernel_version()
    cfg_paths = glob.glob(f"/boot/config-{rel}") + glob.glob(f"/proc/config.gz")
    if not cfg_paths:
        return {"config_found": False, "checked": {}}
    raw = ""
    p = cfg_paths[0]
    if p.endswith(".gz"):
        import gzip
        try:
            raw = gzip.open(p, "rt", errors="replace").read()
        except OSError:
            raw = ""
    else:
        raw = read_file(p)
    checked = {c: (f"CONFIG_{c}=y" in raw) for c in HARDENING}
    return {"config_found": bool(raw), "config_path": p, "checked": checked}


def version_in_reported_lines(rel):
    """Crude: is our kernel at or below any named fixed line? Advisory only."""
    def parse(v):
        nums = re.findall(r"\d+", v.split("-")[0])
        return tuple(int(x) for x in nums[:3]) if nums else (0, 0, 0)
    cur = parse(rel)
    hits = []
    for line in REPORTED_FIXED_LINES:
        if cur <= parse(line):
            hits.append(line)
    return {"current": rel, "at_or_below_reported_fixed_lines": hits}


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--json", action="store_true", help="emit JSON")
    args = ap.parse_args()

    report = {
        "kernel": kernel_version(),
        "nvmet_target": running_nvmet_target(),
        "class_attributes": class_attributes_present(),
        "sysfs_configfs_writable": sysfs_writable(),
        "process_caps": effective_caps(),
        "hardening": kernel_config_hardening(),
        "version_check": version_in_reported_lines(kernel_version()),
    }

    exposed_attrs = [k for k, v in report["class_attributes"].items() if v["count"]]
    high_exposure = (report["nvmet_target"]["nvmet_module_loaded"]
                     or report["nvmet_target"]["nvmet_configfs_present"]
                     or "nvmet_configfs_tls_chap" in exposed_attrs
                     or "nvme_dhchap_sysfs" in exposed_attrs)
    precondition = report["sysfs_configfs_writable"]["exposed"] or \
        report["process_caps"].get("has_cap_sys_admin") is True

    report["assessment"] = {
        "class_surface_present": bool(exposed_attrs) or high_exposure,
        "precondition_reachable_here": precondition,
        "note": "Read-only check on THIS host. Presence of attributes or a "
                "writable /sys is not itself a vulnerability; it marks where to "
                "audit the source for the unlocked show/store pattern. See FORESIGHT.md.",
    }

    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    print("=== class-kernel-attr-uaf exposure check (READ-ONLY) ===")
    print(f"Kernel: {report['kernel']}")
    print(f"NVMe-oF target: nvmet loaded={report['nvmet_target']['nvmet_module_loaded']} "
          f"configfs present={report['nvmet_target']['nvmet_configfs_present']}")
    print("Class attributes found:")
    for k, v in report["class_attributes"].items():
        print(f"  {k}: {v['count']}" + (f" e.g. {v['sample']}" if v["sample"] else ""))
    print(f"Writable /sys or configfs: {report['sysfs_configfs_writable']['exposed']} "
          f"{report['sysfs_configfs_writable']['writable_mounts']}")
    print(f"This process holds CAP_SYS_ADMIN: {report['process_caps'].get('has_cap_sys_admin')}")
    hc = report["hardening"]
    if hc["config_found"]:
        print("Hardening: " + ", ".join(f"{k}={'y' if v else 'NO'}" for k, v in hc["checked"].items()))
    else:
        print("Hardening: kernel config not readable on this host (check /boot/config-*)")
    vc = report["version_check"]
    print(f"Version (crude semver guess) vs reported fixed lines: "
          f"at/below {vc['at_or_below_reported_fixed_lines'] or 'none'} "
          f"(HEURISTIC ONLY — compare the full kernel release against the "
          f"published advisory; do not trust this line)")
    a = report["assessment"]
    print(f"\nAssessment: class surface present = {a['class_surface_present']}, "
          f"precondition reachable here = {a['precondition_reachable_here']}")
    print(a["note"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
