#!/bin/bash
# Read-only exposure check for CVE-2026-145672 on THIS machine.
set -u
FIXED="1.103.10 1.104.8 1.105.6 1.106.5"
echo "== LiteLLM exposure check (CVE-2026-145672) =="
ver=""
if command -v litellm >/dev/null 2>&1; then
  V=$(litellm --version 2>/dev/null | grep -iE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
  ver="$V"
fi
if [ -z "$ver" ] && python3 -c "import litellm,sys;print(litellm.__version__)" 2>/dev/null | grep -qE '[0-9]'; then
  ver=$(python3 -c "import litellm;print(litellm.__version__)")
fi
if [ -n "$ver" ]; then
  echo "Installed LiteLLM version: $ver"
  lower_fixed=""
  case "$ver" in
    1.103.*) lower_fixed="1.103.10";;
    1.104.*) lower_fixed="1.104.8";;
    1.105.*) lower_fixed="1.105.6";;
    1.106.*) lower_fixed="1.106.5";;
  esac
  if [ -n "$lower_fixed" ]; then
    if python3 -c "import sys;from distutils.version import LooseVersion as L;exit(0 if L('$ver')>=L('$lower_fixed') else 1)" 2>/dev/null; then
      echo "VERDICT: version appears PATCHED (>= $lower_fixed)"
    else
      echo "VERDICT: version $ver is BELOW fixed $lower_fixed - EXPOSED"
    fi
  else
    echo "VERDICT: untested major/minor line; ensure you are on 1.103.10+ / 1.104.8+ / 1.105.6+ / 1.106.5+"
  fi
else
  echo "No LiteLLM install detected locally."
  echo "VERDICT: cannot verify locally - treat host as NOT known-safe if it runs an Enterprise proxy."
fi
# Local listening services (informational only)
echo "--- local listening ports ---"
ss -tlnp 2>/dev/null | head -20 || netstat -tlnp 2>/dev/null | head -20 || echo "(no ss/netstat)"
# Env / config hints
echo "--- env hints (read-only) ---"
env | grep -iE 'LITELLM|ENTERPRISE' | sed -E 's/(KEY|SECRET|TOKEN|PASSWORD)=.*/\1=REDACTED/I' || echo "(none found)"
