#!/bin/bash
# Mitigation / hardening steps for CVE-2026-120166. DRY-RUN by default.
# Use --apply to apply safe, idempotent changes (nothing destructive).
set -euo pipefail
APPLY=0
for a in "$@"; do [ "$a" = "--apply" ] && APPLY=1; done
say(){ printf '%s\n' "$*"; }
say "=== Mitigation plan (CVE-2026-120166) — mode: $([ $APPLY = 1 ] && echo APPLY || echo DRY-RUN) ==="
say "1. Inventory codegen pipelines using @sap/cloud-sdk-js >=1.41.0 <4.9.2"
say "2. Upgrade to >=4.9.2 (npm install @sap/cloud-sdk-js@^4.9.2) — REQUIRED; no workaround exists"
say "3. Treat any untrusted/downloaded OpenAPI spec as hostile: do not run the generator on it in CI with credentials in scope"
say "4. Diff generated JS output in CI; fail the build on unexplained pathPattern interpolation"
say "5. Validate specs with schema + sanity checks (reject specs containing JS metacharacters in pathPattern)"
if [ $APPLY = 1 ]; then
  say "Applying safe step: write a project-level guard file .openapi-generator-guard.md (idempotent)"
  cat > .openapi-generator-guard.md << 'GUARD'
# OpenAPI generator guard (CVE-2026-120166)
- Never run the SAP Cloud SDK JS OpenAPI Generator on untrusted specs.
- Specs must be pinned, versioned and reviewed before codegen.
- Upgrade @sap/cloud-sdk-js to >=4.9.2. Diff generated output in CI.
GUARD
  say "  wrote .openapi-generator-guard.md"
  say "Manual steps 1-3 require Ryan's sign-off; not automated."
else
  say "DRY-RUN: no files changed. Re-run with --apply to write the guard note."
fi
