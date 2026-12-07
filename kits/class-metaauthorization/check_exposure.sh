#!/bin/bash
# Read-only exposure check for catalog/metadata-service authorization posture.
# Runs entirely on the local machine; touches nothing external.
set -u
report(){ printf '[%s] %s\n' "$1" "$2"; }

if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
  cat <<'HELP'
Usage: check_exposure.sh [--help]
Read-only local check for Polaris-like/catalog metadata-service exposure.
Exit 0 = nothing suspicious found; exit 1 = something to review.
HELP
  exit 0
fi

fail=0
report "INFO" "Read-only local check (no network, no services touched)"

# Check for Polaris-like config files / env hints
for f in /etc/polaris /etc/polaris.yaml /etc/polaris.yml /opt/polaris /usr/local/etc/polaris; do
  if [ -e "$f" ]; then report "REVIEW" "Found Polaris-like config at $f - verify overlap validation + sibling checks are not disabled"; fail=1; else report "OK" "No Polaris-like config at $f"; fi
done

# Env sanity
if [ -n "${POLARIS_CONFIG:-}" ]; then report "REVIEW" "POLARIS_CONFIG set to $POLARIS_CONFIG"; fail=1; else report "OK" "POLARIS_CONFIG not set"; fi

# Listening ports commonly used by metadata services (local only)
listeners=$(ss -ltn 2>/dev/null | grep -E ':(8181|8080|9000|15002|15003)\b' || true)
if [ -n "$listeners" ]; then
  while IFS= read -r line; do report "REVIEW" "Local listener on: $line"; done <<< "$listeners"
  fail=1
else
  report "OK" "No metadata-service listeners on common ports (8181,8080,9000,15002,15003)"
fi

report "INFO" "If a catalog/lakehouse service is deployed, confirm: fixed versions, overlap validation enabled, least-privilege table/ns creation, cleanup path validation, metadata integrity checks."
exit $fail
