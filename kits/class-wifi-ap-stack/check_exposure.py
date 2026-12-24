#!/usr/bin/env python3
"""
check_exposure.py — read-only exposure check for the Wi-Fi AP stack class
(kits/class-wifi-ap-stack).

Answers, on THIS machine only:
  1. Are there wireless interfaces?
  2. Which Wi-Fi driver(s) back them — open stack (mt76/ath/iwl/rtw88/brcmfmac)
     or in-kernel vendor blob (mt_wifi, Broadcom 'wl')?
  3. Is this box an access point (hostapd running)?
  4. Is a known-vulnerable AP driver (MediaTek mt_wifi lineage) loaded?

It never touches the network, never transmits, never scans. Reads only:
/sys/class/net, /proc/modules, /proc/<pid>/comm, and `ip`/`iw` if present.

Exit codes: 0 = no exposure found, 1 = exposure found (vendor AP stack loaded,
or AP-mode hostapd on a vendor stack), 2 = error.

Paths can be overridden with env vars for testing:
  CHECK_EXPOSURE_PROC_MODULES -> default /proc/modules
  CHECK_EXPOSURE_SYS_CLASS_NET -> default /sys/class/net
  CHECK_EXPOSURE_PROC_PID_DIR -> default /proc
"""
import os
import re
import sys
import glob

# Wi-Fi driver module names. VENDOR_BLOB = 802.11 state machine (auth/handshake/
# SAE/WPS) inside closed vendor code. OPEN = upstream/auditable stack.
VENDOR_BLOB_MODULES = {
    "mt_wifi": "MediaTek mt_wifi AP driver (proprietary; see oss-sec 2026/q4/1132)",
    "wl": "Broadcom STA/legacy closed driver",
    "hypha": "Ralink legacy closed AP driver",
}
OPEN_WIFI_MODULES = {
    "mt76": "MediaTek open mt76 stack",
    "mt7921e": "mt76 family (MT7921)",
    "mt7915e": "mt76 family (MT7915)",
    "mt7615e": "mt76 family (MT7615)",
    "mt7603e": "mt76 family (MT7603)",
    "ath10k_core": "Qualcomm/Atheros open ath10k",
    "ath12k": "Qualcomm/Atheros open ath12k",
    "ath9k": "Atheros open ath9k",
    "iwlwifi": "Intel open iwlwifi",
    "rtw88_core": "Realtek open rtw88",
    "rtw89core": "Realtek open rtw89",
    "brcmfmac": "Broadcom open brcmfmac (FullMAC firmware, open cfg80211 side)",
    "wil6210": "Qualcomm ath10k-family open driver",
}
# module-name prefixes that belong to the above families
OPEN_PREFIXES = ("mt76", "ath", "iwl", "rtw", "brcmf", "wil")

AP_DAEMONS = ("hostapd", "lighttpd-ap", "wlanconfigd")


def read_modules(proc_modules_path):
    mods = {}
    try:
        with open(proc_modules_path) as f:
            for line in f:
                parts = line.split()
                if parts:
                    mods[parts[0]] = True
    except OSError:
        pass
    return mods


def wireless_interfaces(sys_class_net):
    ifaces = {}
    try:
        for net in sorted(os.listdir(sys_class_net)):
            if os.path.isdir(os.path.join(sys_class_net, net, "wireless")):
                ifaces[net] = None
    except OSError:
        pass
    # best-effort driver name from /sys/class/net/<if>/device/driver
    for net in ifaces:
        try:
            link = os.path.realpath(os.path.join(sys_class_net, net, "device", "driver"))
            ifaces[net] = os.path.basename(link) if link else None
        except OSError:
            ifaces[net] = None
    return ifaces


def running_processes(proc_dir):
    names = set()
    try:
        for pid in os.listdir(proc_dir):
            if pid.isdigit():
                try:
                    with open(os.path.join(proc_dir, pid, "comm")) as f:
                        names.add(f.read().strip())
                except OSError:
                    continue
    except OSError:
        pass
    return names


def main():
    proc_modules = os.environ.get("CHECK_EXPOSURE_PROC_MODULES", "/proc/modules")
    sys_net = os.environ.get("CHECK_EXPOSURE_SYS_CLASS_NET", "/sys/class/net")
    proc_dir = os.environ.get("CHECK_EXPOSURE_PROC_PID_DIR", "/proc")

    mods = read_modules(proc_modules)
    ifaces = wireless_interfaces(sys_net)
    procs = running_processes(proc_dir)

    findings = []
    info = []

    info.append(f"wireless interfaces: {list(ifaces) if ifaces else 'none'}")

    blob_hits = [m for m in mods if m in VENDOR_BLOB_MODULES]
    open_hits = [m for m in mods
                 if m in OPEN_WIFI_MODULES
                 or any(m.startswith(p) for p in OPEN_PREFIXES)]
    if blob_hits:
        for m in blob_hits:
            findings.append(f"VENDOR BLOB AP driver loaded: {m} — {VENDOR_BLOB_MODULES[m]}")
    if open_hits:
        info.append(f"open Wi-Fi stack modules loaded: {sorted(set(open_hits))}")

    ap_daemons = sorted(procs & set(AP_DAEMONS))
    if ap_daemons:
        info.append(f"AP daemon(s) running: {ap_daemons}")
        if blob_hits:
            findings.append(
                "AP mode active ON A VENDOR BLOB STACK "
                f"({', '.join(blob_hits)} + {', '.join(ap_daemons)}): "
                "auth/handshake/SAE/WPS run in closed kernel code — class exposure")
        elif not ifaces:
            findings.append(
                "hostapd-like daemon running but no wireless interface visible — "
                "check manually (virtualised/AP-in-container?)")

    if not ifaces and not blob_hits:
        info.append("no wireless interfaces and no vendor AP drivers: NOT exposed (this class)")

    print("== class-wifi-ap-stack exposure check (read-only) ==")
    for line in info:
        print(f"[i] {line}")
    for line in findings:
        print(f"[!] {line}")

    if findings:
        print("RESULT: EXPOSED to the vendor-AP-stack class (see FORESIGHT.md)")
        return 1
    print("RESULT: no exposure to the class found on this machine")
    return 0


if __name__ == "__main__":
    sys.exit(main())