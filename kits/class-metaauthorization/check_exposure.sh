#!/bin/bash
# Read-only exposure check for catalog/metadata-service authorization posture.
# Runs entirely on the local machine; touches nothing external.
set -u
fail=0
report(){ printf '[%s] %s\n' "$1" "$2"; }
report "INFO" "Read-only local check (no network, no services touched)"

# Check for Polaris-like config files / env hints
for f in /etc/polaris /etc/polaris.yaml /etc/polaris.yml /opt/polaris /usr/local/etc/polaris; do
  if [ -e "$f" ]; then report "REVIEW" "Found Polaris-like config at $f - verify overlap validation + sibling checks are not disabled"; fail=1; else report "OK" "No Polaris-like config at $f"; fi
done

# Env sanity
[ -n "${POLARIS_CONFIG:-}" ] && report "REVIEW" "POLARIS_CONFIG set to $POLARIS_CONFIG" || report "OK" "POLARIS_CONFIG not set"

# Listening ports commonly used by metadata services (local only)
ss -ltn 2>/dev/null | grep -E ':(8181|8080|9000|15002|15003)\b' | while read -r line; do report "REVIEW" "Local listener on: $line"; fail=1; done

report "INFO" "If a catalog/lakehouse service is deployed, confirm: fixed versions, overlap validation enabled, least-privilege table/ns creation, cleanup path validation, metadata integrity checks."
exit $fail
