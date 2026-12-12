# class-limit-bypass — foresight kit for the "limit that isn't enforced" class

Resource-limit bypass in parsing/upload paths: products have size/depth/ratio limits but
don't enforce them on every code path (chunked transfer, missing entry point, client-side
decompression, sibling resource types).

Confirmed anchor CVEs (verified in NVD during this session): CVE-2025-46728 (cpp-httplib
chunked size-limit bypass), CVE-2025-69223 (aiohttp request zip bomb), CVE-2026-21441
(urllib3 decompression bomb vs clients), CVE-2014-0075 (Tomcat chunked), CVE-2026-61455
(Grav unguarded archive extraction).

## Contents
- `FORESIGHT.md` — the pattern, variant analysis, early-warning signs, what to do now.
- `check_exposure.py` — READ-ONLY static scan of a code tree for archive-extraction /
  decompression / document-conversion / request-limit call sites lacking a size/depth/ratio/
  count guard nearby. Exit 0 clean, 1 findings, 2 usage error. `--json`, `--verbose`.
- `detection/suricata.rules` — class-behavior rules (chunked upload anomalies, oversized
  multipart boundary, length-less large bodies, unterminated chunked streams). NOTE: not
  runtime-tested here (no Suricata on this box); validate syntax before deploying.
- `detection/sigma_limits_audit.yml` — OOM-kill and upload-spike behavior detections
  (YAML syntax validated).
- `detection/hunt_queries.md` — SIEM/Splunk/prom queries for the behavior.
- `tests/` — fixtures + `test_check_exposure.py` (3/3 passing locally).

## Usage
    python3 check_exposure.py <dir>            # human output
    python3 check_exposure.py <dir> --json     # for pipelines
    python3 tests/test_check_exposure.py       # self-test

Defensive only. The scanner only reads/greps; it never executes or parses scanned code.
