#!/bin/bash
# Read-only audit of this machine for Cobalt Strike exposure.
set -u
echo "=== Cobalt Strike exposure audit (this machine only) ==="
found=0

# 1. Locate CS artifacts
hits=$(find / -xdev \( -iname 'cobaltstrike*' -o -iname 'teamserver*' -o -iname 'beacon*' \) -not -path '/proc/*' -not -path '/sys/*' -not -path '*/.venv/*' -not -path '/usr/*' -not -path '/etc/*' -not -path '*/kits/fortra-revoked-all-cobalt-strike-license-keys-af/*' 2>/dev/null | head -50)
if [ -n "$hits" ]; then echo "FOUND CS-like files:"; echo "$hits"; found=1; else echo "No Cobalt Strike-like files found."; fi

# 2. Running processes
procs=$(ps -eo pid,comm,args 2>/dev/null | grep -iE 'cobaltstrike|teamserver|/beacon' | grep -v grep)
if [ -n "$procs" ]; then echo "RUNNING CS processes:"; echo "$procs"; found=1; else echo "No running CS processes."; fi

# 3. Listening listeners (typical teamserver ports / all TCP)
listeners=$(ss -tln 2>/dev/null | head -30)
echo "--- Listening TCP (first 30) ---"; echo "$listeners"

# 4. Installed packages
pkgs=$(dpkg -l 2>/dev/null | grep -iE '^(ii|rc|un)\s+(cobalt|fortra-cobalt|cobalt-strike)' || true)
if [ -n "$pkgs" ]; then echo "INSTALLED packages:"; echo "$pkgs"; found=1; else echo "No Cobalt/Fortra packages installed."; fi

# 5. Notes
echo "--- Notes ---"
echo "- Fixed/replacement version 4.13.1 not yet available/verified: treat ALL 4.13 keys as untrusted."
echo "- Re-validate with Fortra before any Cobalt Strike use; confirm license status."
if [ "$found" -eq 1 ]; then echo "VERDICT: EXPOSED — unauthorized/unvalidated Cobalt Strike artifacts found. Do NOT use until re-validated."; exit 2; else echo "VERDICT: CLEAN — no CS artifacts/processes found, but keys/services still untrusted until Fortra re-validates."; exit 0; fi
