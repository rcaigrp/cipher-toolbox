#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "--apply" ]]; then apply=1
elif [[ $# -gt 0 ]]; then echo "Usage: $0 [--apply]" >&2; exit 2
else apply=0
fi
mapfile -t plugins < <(find "$PWD" "$HOME" -type d -path '*/wp-content/plugins/essential-widgets' -prune 2>/dev/null || true)
if ((${#plugins[@]} == 0)); then
  echo "No Essential Widgets plugin directory found under current directory or home."
  exit 0
fi
for plugin in "${plugins[@]}"; do
  target="${plugin}.disabled-cve-2026-142685"
  if (( apply )); then
    if [[ -e "$target" ]]; then echo "Refusing: target already exists: $target" >&2; exit 1; fi
    mv -- "$plugin" "$target"
    echo "Disabled plugin by renaming: $plugin -> $target"
  else
    echo "DRY RUN: would disable plugin by renaming: $plugin -> $target"
  fi
done
if (( ! apply )); then
  echo "No changes made. Use --apply to disable; verify a vendor fix before re-enabling."
fi
