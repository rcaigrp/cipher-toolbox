#!/bin/bash
# Small smoke test on sample data (read-only).
set -u
cd "$(dirname "$0")/.."
fail=0
echo "[1] check_exposure.sh runs"
bash check_exposure.sh >/dev/null 2>&1 && echo ok || { echo FAIL; fail=1; }
echo "[2] mitigate.sh dry-run"
bash mitigate.sh | grep -q "dry-run" && echo ok || { echo FAIL; fail=1; }
echo "[3] YARA: flags exfil sample, ignores clean sample"
YARA=$(command -v yara || echo .venv/bin/yara)
$YARA detection/secret-exfil-files.yar tests/sample/exfil.yml >/dev/null 2>&1 && \
  ! $YARA detection/secret-exfil-files.yar tests/sample/clean.yml 2>/dev/null | grep -q SecretExfil && echo ok || { echo FAIL; fail=1; }
echo "[4] Sigma rules parse"
./.venv/bin/sigma check detection/ci-suspicious-activity.yml >/dev/null 2>&1 && echo ok || { echo FAIL; fail=1; }
exit $fail
