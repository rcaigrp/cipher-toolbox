# LiteLLM Enterprise proxy unauthenticated file read — defensive kit

Threat: CVE-2026-145672 / GHSA-w4c7-34wj-hqm8 — unauthenticated file read on
Enterprise-licensed LiteLLM proxies. Callback params (e.g. `gcs_path_service_account`,
`standard_callback_dynamic_params`, `callbacks`, `success_callback`, `failure_callback`)
in LLM-route requests can make the proxy read a local file (e.g. `/proc/self/environ`)
and send it to an attacker-chosen URL. Can expose `LITELLM_MASTER_KEY` and provider API keys;
config-dependent arbitrary Python execution as root. CVSS 10.0, CWE-73, patched in 1.103.10 / 1.104.8 / 1.105.6 / 1.106.5.

Who is exposed: Enterprise-licensed LiteLLM proxy deployments running versions before the fixed releases. Open-source unlicensed deployments are not affected per the advisory.

Contents:
- `check_exposure.sh` — read-only: checks installed LiteLLM version(s) vs fixed versions, listens on local ports, checks for callback-key-bearing env references. Prints verdict.
- `mitigate.sh` — hardening steps (filter/strip callback keys at the edge, restrict egress, rotate keys). Dry-run by default; `--apply` to change.
- `detect.yml`, `detect.yar`, `detect.rules` — Sigma (proxy logs), YARA (text/config), Suricata (HTTP body keys) detection rules.
- `hunt.md` — Splunk SPL / KQL / grep / jq hunt queries.

Use: run `check_exposure.sh` on each proxy host. Route everything, apply mitigate.sh --apply after patching. Do not deploy rules to a gateway without testing.
