#!/usr/bin/env python3
"""Read-only exposure check for PLC-like online-service components on this host.
Reads local config/processes/ports only. No scanning, no network."""
import subprocess, socket, pathlib

def ports():
    try:
        out = subprocess.check_output(['ss','-ltn'], text=True)
        return out
    except Exception as e:
        return f"ss failed: {e}"

def proc():
    try:
        out = subprocess.check_output(['ps','-eo','pid,user,comm'], text=True)
        hits = [l for l in out.splitlines() if 'codesys' in l.lower() or 'plc' in l.lower() or 'runtime' in l.lower()]
        return hits
    except Exception: return []

print("== listening ports (local) ==")
print(ports())
print("\n== PLC/runtime-like processes ==")
for h in proc(): print(h)
print("\n== notes ==")
print("This is read-only. It identifies local exposure surface only; it does not scan the network.")
print("Check your inventory for PLC/SCADA runtimes (CODESYS Control, Siemens, Schneider, etc.) and whether any")
print("runtime online/engineering ports are reachable from non-engineering networks.")
