# Foresight: Double Template Rendering / Second-Pass Template Injection

**Audience:** security teams operating workflow orchestrators and automation platforms.
**Scope:** defensive. Everything here is detection/hardening guidance — no exploit code.
Detection strings like `{{ dag_run.conf['x'] }}` and Jinja delimiters appear only as detection patterns.

---

## 1. The pattern

A parameter that *looks like configuration* (a connection id, a table name, a bucket, a
dataset path, a shell argument) is not treated as data. It is **rendered as template syntax a
second time**, at render time, in a context that holds cloud credentials or a shell.

Mechanism:

1. **First pass.** The webserver/trigger API takes user input — `dag_run.conf`, a webhook
   body, a REST payload — and stores or partially renders it. Anything that looks like a
   template delimiter (`{{ ... }}`, `{% ... %}`) at this point is a red flag by itself.
2. **Second pass.** An operator/node later passes that *same* string back into a Jinja (or
   equivalent) renderer — typically because the operator's `template_fields` lists it, or
   because an automation node evaluates expressions on incoming data — so the injected
   expression is evaluated **again**, now inside a worker that holds cloud creds and can
   exec.

Concrete shape of the Airflow provider pattern (the class this kit is named for):

- An operator declares a parameter in `template_fields` that "should" only ever hold an
  identifier or connection id — e.g. a provider renders a `dest_aws_conn_id` parameter, or
  a BigQuery→MySQL operator renders `dataset_id` / `table_id` — so whatever the user put in
  `dag_run.conf` for those fields gets Jinja-evaluated at task time. A conf value that is
  itself template syntax is therefore evaluated in a privileged context.
- The provider bug is that the field was **never expected to be attacker-controlled**; the
  vulnerability class is that the platform lets attacker-controlled data flow into a field
  that is template-rendered, sometimes twice.

The class is bigger than any one operator: **any API boundary that feeds untrusted input into
something that templates it again** — orchestrator conf, expression nodes, SQL macros,
pipeline-config templating.

### Historical precedent (verified)

- **CVE-2020-11978** — Apache Airflow ≤ 1.10.10: example DAG allowed an authenticated user
  to run arbitrary commands as the worker/scheduler user. **Confirmed via NVD; in CISA KEV
  since 2022-01-18.** NVD description explicitly notes disabling examples
  (`load_examples=False`) removes exposure. This is the canonical "template/example content
  reaches execution with worker privileges" precedent for this class.

### CVE caveats — read before citing

- The task brief attributed **CVE-2022-36051** to n8n expression injection and
  **CVE-2021-42341** to Superset Jinja macros. **Both attributions could NOT be confirmed —
  and as of the check for this kit, NVD shows different products:** CVE-2022-36051 is a
  ZITADEL authorization issue, CVE-2021-42341 is an OpenRC issue. **Do not cite either
  number as an n8n or Superset CVE until you have verified it against a primary source
  (vendor advisory + NVD).** n8n and Superset *do* have expression/macro-injection
  history — cite their GitHub Security Advisories (GHSA) directly instead of guessing ids.
- Any 2026-era Airflow provider CVE ids floating around for this class: **not yet visible
  in NVD as of this writing — treat as unconfirmed.**

---

## 2. Why more of these are coming

- **Provider surface area.** Airflow providers ship *thousands* of operators across many
  packages; `template_fields` were designed for human-authored convenience and were never
  audited as an untrusted-input sink. Every new operator version widens the surface.
- **AI-generated DAGs.** LLM-generated pipelines routinely stuff user data, file names and
  trigger payloads into operator parameters without asking whether the parameter is a
  template sink. Generated code ships faster than it is audited.
- **Trigger APIs everywhere.** Webhooks, REST `dagRuns` endpoints, event-driven triggers and
  queue payloads all feed `conf`-shaped blobs into pipelines. The perimeter now *is* the
  orchestrator.
- **Automation platforms normalize expression evaluation** (`$json`, expression nodes,
  Jinja-in-SQL, run-conf in ops), making "config that evaluates" a normal design choice
  rather than an accident.

---

## 3. Variant analysis — likely next products/components

| # | Product / component | What to watch | Confidence |
|---|---------------------|---------------|------------|
| 1 | **Apache Airflow providers** (all provider packages) | Operators whose `template_fields` include conn-ids, dataset/table paths, bucket names, shell args — rendered again at task time from `dag_run.conf` | **high** |
| 2 | **n8n community nodes / expression nodes** | `{{ }}` / `$json` / expression-evaluation nodes evaluating attacker-controlled webhook or item data; community nodes shipped without review | **high** (mechanism), medium (specific advisories — verify GHSA ids, do not trust the CVE numbers above) |
| 3 | **Apache Superset** | Jinja macros embedded in SQL executed on the DB with the dataset owner's credentials | **high** (mechanism); advisory id unverified |
| 4 | **Dagster** | run-conf values interpolated into ops/resources without sanitization | **medium** |
| 5 | **Prefect** | parameterized flows/tasks rendering user strings through template engines | **medium** |
| 6 | **Temporal** | payload templates / search-attribute interpolation in workflow payloads | **speculative** |
| 7 | **Jenkins shared libraries** | user-controlled values interpolated into Groovy pipeline steps | **medium** |
| 8 | **CI systems with templated pipeline configs** (e.g. a CircleCI MCP server whose `run_evaluation_tests` interpolates `promptFiles[].fileName` into pipeline YAML per its GHSA advisory context) | file names / prompts interpolated into YAML that then executes | **medium** (advisory context reported, verify before citing) |

---

## 4. Early-warning signs

- **apache-airflow security / announce mailing lists** (`security@airflow.apache.org`,
  users list) — provider fixes land here first.
- **Provider release notes**: silent "fix unsafe template rendering" / "do not pass user
  input to X" commits with no CVE attached. Diff provider changelogs for `template_fields`
  removals or sanitization code.
- **ZDI "upcoming"** and vendor PSIRT pre-notices.
- **oss-security** and GitHub Security Advisories (GHSA) databases for n8n/Superset/Dagster
  — search by mechanism ("expression injection", "Jinja", "template") not by CVE number.

---

## 5. What a team should do NOW

1. **Example-DAG hygiene:** `load_examples = False` in `airflow.cfg` (the exact control NVD
   cites for CVE-2020-11978). Purge `example_dags`/`example_bash_operator` content from any
   dags folder that gets deployed.
2. **Treat trigger conf as untrusted input.** Validate/allowlist keys and reject values
   containing template delimiters at the API edge (the webserver/REST layer), before they
   are persisted.
3. **Restrict who can trigger DAGs / hit webhook endpoints.** Least-privilege RBAC on
   `dags:run`, separate credentials for machine triggers, rate limits.
4. **Egress-restrict workers.** Workers should only reach the specific cloud APIs they need;
   deny-by-default egress makes second-pass eval much less useful.
5. **Audit operators for template sinks on identifier parameters.** Grep provider code for
   `template_fields` entries that include `conn_id`, `dataset_id`, `table_id`,
   `bucket`, or any parameter that receives trigger conf.
6. **Log raw `dag_run.conf`.** If the DB/log only has post-render values you cannot detect
   the injection; capture the raw submitted conf.
7. **Sandbox workers with least-privilege cloud roles.** Assume second-pass eval is possible
   and cap the blast radius: per-DAG service accounts, no admin keys on workers, short-lived
   creds.

This kit operationalizes items 1, 2 (partial), 5 and 6 with `check_exposure.sh` plus Sigma /
Suricata / hunt queries for items 2 and 6.

---

*Prepared 2025-12 by Patch (defensive kit). All CVE attributions above reflect what NVD
returned at time of writing; re-verify anything before publishing externally.*