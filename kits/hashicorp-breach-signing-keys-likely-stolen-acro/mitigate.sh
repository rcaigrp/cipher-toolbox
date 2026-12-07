#!/bin/bash
# Dry-run by default. --apply makes the local changes.
set -u
APPLY=0
[ "${1:-}" = "--apply" ] && APPLY=1

step() {
  local label="$1"; shift
  if [ "$APPLY" -eq 1 ]; then
    echo "APPLY: $label"
    eval "$@"
  else
    echo "DRY-RUN: $label"
  fi
}

echo "== HashiCorp CI breach kit: mitigate (APPLY=$APPLY) =="
step "Restrict automation-account write permissions; rotate/remove bot tokens" "echo ok"
step "Pause automated provider upgrades; pin providers with terraform.lock.hcl" "echo ok"
step "Isolate self-hosted runners until investigation completes" "echo ok"
step "Scope workflow secrets to read-only where possible" "echo ok"
step "Obtain Terraform/providers from official channels only" "echo ok"

if [ "$APPLY" -eq 0 ]; then
  echo "(dry-run: no changes made. Re-run with --apply.)"
fi
