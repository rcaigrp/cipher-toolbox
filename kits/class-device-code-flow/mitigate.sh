#!/usr/bin/env bash
# Mitigation helper for the OAuth 2.0 Device Authorization Grant class.
#
# DRY-RUN BY DEFAULT. Without --apply this script prints what it WOULD do and
# changes nothing. It never contacts an IdP and never modifies anything itself:
# every action is a command you run in your own tenant, printed for review.
#
# Usage:
#   ./mitigate.sh                 # dry run: print the plan
#   ./mitigate.sh --apply         # not implemented: refuses, see below
#   ./mitigate.sh --help
#
# Why --apply does nothing: changing Conditional Access / app registrations is a
# production identity change. This script deliberately stops at the plan so a
# human reviews each step. That is the point of a dry-run-by-default mitigation.

set -euo pipefail

APPLY=0
for arg in "$@"; do
  case "$arg" in
    --apply) APPLY=1 ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

run() {
  if [ "$APPLY" -eq 1 ]; then
    echo "APPLY mode is intentionally not implemented."
    echo "Review the plan below, then run each step yourself in a change window."
    exit 3
  fi
  echo "DRY-RUN  $*"
}

echo "=== Device code flow mitigation plan (dry-run by default) ==="
echo

echo "--- 1. Inventory: find every client that can use the device grant ---"
run "Entra admin center -> Enterprise applications -> all clients -> review grant configuration"
run "PowerShell: Get-MgServicePrincipal -Filter \"servicePrincipalTypes/any(t:t eq 'Confirmed')\" | select displayName, appId, oauth2PermissionScopes"
run "Graph: GET /v1.0/servicePrincipals?\$select=displayName,appId,oauth2PermissionScopes,preventDuplicateConsent"
echo

echo "--- 2. Block the flow tenant-wide, allow-list documented cases ---"
run "Create Conditional Access policy: Grant -> Block access; Target: all users, all cloud apps"
run "Add client app exclusion ONLY for allow-listed app IDs (record owner + ticket per exclusion)"
run "Set policy state to Report-only first, watch sign-in logs, then enforce"
echo

echo "--- 3. Verify the block actually fires (do not trust the config) ---"
run "Test sign-in with a non-privileged account using a device-code-capable CLI"
run "Confirm the sign-in log shows the CA policy applied (not report-only, not excluded)"
echo

echo "--- 4. Reduce blast radius of a stolen token ---"
run "Set refresh token lifetime to the shortest value your apps tolerate"
run "Enable token protection / CA sessions where available"
run "Review app roles: remove standing Global Administrator / privileged role assignments"
run "Alert on mailbox rule creation (inbox rules used for exfiltration)"
echo

echo "--- 5. Detection ---"
run "Ship detections/sigma/device_code_flow_signin.yml to your SIEM"
run "Ship detections/sentinel/device_code_flow_hunting.kql query 1 and 5 as scheduled analytics"
run "Alert on device-code sign-ins from non-corporate IP ranges"
echo

echo "--- 6. Rehearse the response ---"
run "Runbook: revoke refresh tokens -> revoke sessions -> reset password -> review MFA methods"
run "Note: existing access tokens may remain valid up to ~1 hour after revocation"
echo

if [ "$APPLY" -eq 1 ]; then
  echo "Apply requested but not implemented on purpose (see --help)."
  exit 3
fi
echo "Dry run complete. Nothing was changed. Re-run with --apply after review."
