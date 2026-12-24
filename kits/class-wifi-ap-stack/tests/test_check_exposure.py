#!/usr/bin/env python3
"""Tests for check_exposure.py — uses synthetic fixtures via env vars only."""
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
CHECK = os.path.join(HERE, "..", "check_exposure.py")

MODULES_CLEAN = """\
mt76 327680 0
mt7921e 98304 0
cfg80211 1064960 3 mt76,mt7921e,mac80211
"""
MODULES_BLOB = """\
mt_wifi 2097152 0
cfg80211 1064960 1 mt_wifi
"""


def run(env_extra, label):
    env = dict(os.environ)
    env.update(env_extra)
    p = subprocess.run([sys.executable, CHECK], env=env,
                       capture_output=True, text=True)
    print(f"--- {label}: exit {p.returncode} ---")
    print(p.stdout.strip())
    return p


def make_net(root, ifaces, drivers=None):
    base = os.path.join(root, "net")
    for name in ifaces:
        d = os.path.join(base, name, "wireless")
        os.makedirs(d, exist_ok=True)
    return base


def main():
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        # Fixture 1: no wireless, no modules -> exit 0
        mods = os.path.join(tmp, "modules_clean")
        open(mods, "w").write(MODULES_CLEAN)
        net = make_net(tmp, [])
        p = run({"CHECK_EXPOSURE_PROC_MODULES": mods,
                 "CHECK_EXPOSURE_SYS_CLASS_NET": net,
                 "CHECK_EXPOSURE_PROC_PID_DIR": "/proc"}, "clean host (mt76, no AP)")
        if p.returncode != 0:
            failures += 1
            print("FAIL: expected exit 0")

        # Fixture 2: vendor blob loaded + no ifaces -> exit 1
        mods_blob = os.path.join(tmp, "modules_blob")
        open(mods_blob, "w").write(MODULES_BLOB)
        p = run({"CHECK_EXPOSURE_PROC_MODULES": mods_blob,
                 "CHECK_EXPOSURE_SYS_CLASS_NET": net,
                 "CHECK_EXPOSURE_PROC_PID_DIR": "/proc"}, "vendor blob loaded")
        if p.returncode != 1:
            failures += 1
            print("FAIL: expected exit 1")
        if "VENDOR BLOB" not in p.stdout:
            failures += 1
            print("FAIL: expected VENDOR BLOB finding")

        # Fixture 3: wireless iface + fake hostapd comm -> check iface detection
        net2 = make_net(tmp + "_2", ["wlan0"])
        piddir = os.path.join(tmp, "pids", "1234")
        os.makedirs(piddir)
        with open(os.path.join(piddir, "comm"), "w") as f:
            f.write("hostapd\n")
        p = run({"CHECK_EXPOSURE_PROC_MODULES": mods_blob,
                 "CHECK_EXPOSURE_SYS_CLASS_NET": net2,
                 "CHECK_EXPOSURE_PROC_PID_DIR": os.path.join(tmp, "pids")},
                "blob + hostapd process")
        if p.returncode != 1 or "AP mode active ON A VENDOR BLOB" not in p.stdout:
            failures += 1
            print("FAIL: expected AP-mode-on-blob finding")

        # Real machine run
        p = subprocess.run([sys.executable, CHECK], capture_output=True, text=True)
        print(f"--- real host run: exit {p.returncode} ---")
        print(p.stdout.strip())

    print("TESTS:", "PASS" if failures == 0 else f"FAIL ({failures})")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())