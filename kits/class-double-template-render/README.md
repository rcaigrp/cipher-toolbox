# Kit: class-double-template-render

Defensive security kit for the vulnerability class **"double template
rendering / second-pass template injection in workflow orchestrators and
automation platforms"** — the pattern where a parameter that looks like config
(a conn-id, dataset/table id, bucket, file name) is Jinja/template-rendered a
second time, at render time, in a context holding cloud creds or a shell.

**Defensive only.** This kit contains NO exploit code and no payloads that
execute commands. Template delimiters (`{{`, `{%`) and strings like
`{{ dag_run.conf }}` appear strictly as *detection patterns*.

## Files

| File | What it is |
|------|------------|
| `FORESIGHT.md` | The pattern, why more variants are coming, variant analysis with confidence levels, early-warning signs, what to do now. Includes CVE verification caveats (CVE-2020-11978 confirmed via NVD, KEV 2022-01-18; the CVE numbers the brief attributed to n8n/Superset did NOT match NVD at time of writing — verify before citing). |
| `detection_rules/sigma/airflow_double_render.yml` | Sigma rule: POST to `/api/v1/dags/.../dagRuns` whose captured request body contains `{{` / `{%`. |
| `detection_rules/sigma/n8n_expression_injection.yml` | Sigma rule (clearly marked heuristic, level: low): n8n process-log lines combining expression syntax (`{{`, `{%`, `$json[`) with webhook/expression-node context. |
| `detection_rules/suricata/double_render_http.rules` | 3 Suricata rules: Airflow dagRuns POSTs with `{{` or `{%` in body; n8n `/webhook/` POSTs with `{{`. |
| `check_exposure.sh` | Read-only local exposure checker (no network at all): load_examples config, DAG-dir template_fields grep (informational), n8n workflow grep, log grep for delimiters in dagRun POSTs. `--json` option. Exits 0 even when airflow/n8n are absent. |
| `hunt_queries.md` | Splunk SPL, Elasticsearch/KQL, and psql (metadata DB `dag_run.conf`) hunt queries. |
| `tests/test_checks.sh` | Runs `check_exposure.sh`, asserts exit 0 and expected output lines, and runs a grep self-test of the detector pattern against a fake log line. |

## Running check_exposure.sh

```bash
cd kits/class-double-template-render
./check_exposure.sh                 # human-readable, exits 0
./check_exposure.sh --json          # JSON findings array
./check_exposure.sh --logs /var/log/airflow/webserver.log myaccess.log
./check_exposure.sh --dags-dir /opt/airflow/dags --airflow-cfg /opt/airflow/airflow.cfg --n8n-dir /data/.n8n
```

On a machine without airflow/n8n installed every check prints `N/A` and the
script exits 0 — it is purely informational and touches no network.

## Tests

```bash
bash tests/test_checks.sh
```

Asserts: exit code 0, expected output lines, valid `--json` output, and that
the detector grep inside `check_exposure.sh` matches a synthetic malicious
log line (`tests/fake_webserver.log`) and ignores clean lines.

## Validation status (what was actually tested)

- `shellcheck check_exposure.sh` — clean (exit 0).
- `check_exposure.sh` run on this machine (no airflow/n8n): all N/A, exit 0;
  `--json` output validates with `python3 -m json.tool`.
- `tests/test_checks.sh` — see its output in the kit delivery report.
- Sigma rules: YAML-parsed and structurally sanity-checked with Python.
- Suricata rules: **could not be validated with `suricata -T`** — the
  `suricata` package has no installation candidate on this Debian bookworm
  host. They were checked with a Python rule-syntax sanity validator
  (balanced quotes, required keywords, valid option names) instead. Re-run
  `suricata -T -c suricata.yaml -l /tmp --set rules` style validation on a
  host that has Suricata before deploying.

## Disclaimer

All detections in this kit are **heuristics**. Template delimiters appear in
legitimate pipeline traffic; expect false positives and tune (allowlists,
baseline counts, host restrictions) before production alerting. The Sigma and
Suricata rules assume your log/proxy topology captures request bodies — field
names must be adapted. This kit is defensive research tooling, not a
supported product; verify every CVE attribution against NVD/vendor advisories
before publishing externally.