# Kit: Kargo generic `/v1beta1/resources` privilege escalation (CVE-2026-77624)

**Threat class:** coarse permission check on a generic write endpoint + server-identity credentials.
Kargo's earlier Role-management fix (GHSA-wp4p-hr79-q4g8) added per-request escalation checks, but
`POST/PUT /v1beta1/resources` (and the legacy gRPC equivalents) backing `kargo create -f` /
`kargo apply -f` were never routed through that layer. They check only a coarse create/update
permission on the resource kind, then write Kubernetes RBAC objects using the Kargo API server's own
broadly privileged credentials.

## Confirmed facts (NVD record for CVE-2026-77624, published 2026-12-09, and OSV mirror of GHSA-xx8h-gw9m-m95p)

- **CVSS 9.3 CRITICAL**, CWE-269 (improper privilege management). Not in CISA KEV; no known exploitation.
- **Affected:** `github.com/akuity/kargo` 0.1.0 through **1.9.10, 1.10.9, 1.11.12, 1.12.0** (per NVD; OSV
  semver ranges: `introduced 0.1.0 / fixed 1.9.10`, `introduced 1.10.0 / fixed 1.10.9`,
  `introduced 1.11.0 / fixed 1.11.12`). **The NVD and OSV "fixed" fields disagree with the NVD prose
  (which lists those versions as affected), so the exact fixed releases are UNVERIFIED — confirm on
  https://github.com/akuity/kargo/releases and in the advisory before trusting any specific patch number.**
  Fix PR/commits referenced by the advisory: akuity/kargo#8207 and commits
  `07183012e350cf8c3921574c26aeda8e6dd944ec`, `30fe13615e2a826b4d1d3dd3452737644ceb14a9`,
  `61a0cb831366ffc96594863bc9b1d8acf899d3da`, `fdacc01420b24878eabf54ba7a9ee8d6b8b2e900`.
- **Escalation chains an authenticated user with delegated RBAC-management rights can perform:**
  1. create/replace `Role` rules granting otherwise-unavailable permissions;
  2. create/update a `RoleBinding` pointing at a more powerful Role/ClusterRole;
  3. create/update `ServiceAccount` OIDC claim annotations matching `rbac.kargo.akuity.io/claim.*`
     to map identities onto an already-privileged account.
- The generic path does **not** require Kargo's "manageable" annotation — the annotation gate that
  protects the dedicated Role-management endpoints is bypassed.
- Project-scoped delegation yields Project-administrator access, **including Secrets/credentials**.
- **No public PoC was confirmed either way** in this research pass (browser unreachable for
  Exploit-DB/GitHub search). Treat "no known PoC" as *unconfirmed absence*, not absence.

## Who is exposed

- Any Kargo deployment in the affected version range where users can hold **custom/delegated
  project roles with RBAC-management rights** and reach `POST/PUT /v1beta1/resources` (the Kargo API
  is reachable from outside the admin group).
- Highest blast radius: anyone able to obtain Project-admin in a project that stores deploy
  credentials (Secrets) — assume credential exposure and rotate.
- Variant hunting: any Kargo-adjacent "apply arbitrary manifest" API that writes cluster objects with
  server credentials has the same bug class (see `hunt.md`, §Bug-class variant hunting).

## Files

| File | What it is | How to use |
|---|---|---|
| `detection/sigma/cve-2026-77624-kargo-rbac-write.yml` | Sigma rules on K8s audit logs: RBAC writes via Kargo API server identity, unannotated Role/RoleBinding writes, `rbac.kargo.akuity.io/claim.*` annotation writes | Convert with your Sigma pipeline (pysigma, sigma-cli, granian). Feed from the K8s audit log. |
| `detection/yara/kargo_rbac_privesc_artifacts.yar` | YARA rules for exported RBAC manifests / Kargo state files containing the escalation artifacts (claim annotations, Role/RoleBinding writes) | Scan exported GitOps directories, `kubectl get -o yaml` dumps, and forensic disks. Not a malware scanner. |
| `detection/suricata/cve-2026-77624-kargo-generic-resources.rules` | Suricata rules for `POST`/`PUT` `/v1beta1/resources` against the Kargo API, incl. RBAC object types in the body | Deploy at the ingress/API path to Kargo. Alert + optional block (dry-run in `mitigate.sh`). |
| `detection/hunt.md` | Hunt queries: Splunk SPL, Microsoft KQL, grep/jq, kubectl | Run against your audit log / SIEM. Includes the variant-hunt checklist. |
| `check_exposure.py` | Read-only check of THIS machine: Kargo CLI/binary versions, local listeners, RBAC-shaped artifacts on disk | `python3 check_exposure.py` — prints a verdict. Safe: no cluster calls, no changes. |
| `mitigate.sh` | Vendor-guidance hardening: version check, network-layer restriction of the generic endpoints (generated snippets), audit + rotation checklist | `./mitigate.sh` = DRY RUN, prints every command. Only `--apply` changes anything, and nothing here is auto-applied to a cluster. |
| `samples/` | Synthetic, non-sensitive fixtures for testing (fake audit lines, fake manifest) | Used by `tests/`. Safe to keep; no real credentials. |
| `tests/` | Self-tests for every file in the kit (`run_all.sh` + `make_test_pcap.py`, the latter builds the synthetic scapy pcap the Suricata replay uses) | `bash tests/run_all.sh` |

## What to do now (order of operations)

1. **Inventory Kargo versions** against 0.1.0–1.9.10 / 1.10.9 / 1.11.12 / 1.12.0; upgrade to the
   newest release on each affected branch and verify the fix release from the akuity/kargo releases
   page (the numeric patch version is unverified in this kit — do not guess).
2. **Until patched, gate `POST/PUT /v1beta1/resources`** and the legacy gRPC equivalents at your
   ingress/API layer to the admin group. `kargo create/apply -f` is not needed by most users.
   `mitigate.sh` prints the exact snippets (Suricata block rule, nginx location deny).
3. **Audit** recent Role/RoleBinding/ServiceAccount writes (hunt.md queries), especially anything
   carrying `rbac.kargo.akuity.io/claim.*` or written by the Kargo API server identity.
4. **Rotate** anything a Project-admin could have reached (Secrets, deploy credentials) if audit
   shows unexplained RBAC writes.
5. **Variant-hunt** the bug class elsewhere (generic/CRUD-proxy endpoints writing cluster objects
   with server credentials) — checklist in `hunt.md`.

## Testing status

Run everything with:

```
bash tests/run_all.sh
```

13 assertions, last verified on this machine (Debian, non-root) with
`RESULTS: 13 passed, 0 failed`:

1. `bash -n mitigate.sh` (syntax).
2. `./mitigate.sh` dry run: exit 0 and writes nothing.
3. `./mitigate.sh --apply`: writes the 3 snippets under `mitigate-output/`.
4. `python3 check_exposure.py`: read-only, exits 0 or 1 and prints a verdict.
5. YARA (`yara` binary): rule file compiles, `samples/fake_serviceaccount_claim.yaml`
   matches `Kargo_OIDC_Claim_Annotation`, `samples/fake_clean_serviceaccount.yaml`
   matches nothing.
6. Sigma (`python3` + `pyyaml`): the 4-document rule file parses and every
   document has `title`/`logsource`/`detection.condition`.
7. Suricata (`jasonish/suricata:latest` docker image): `suricata -T` loads all 4
   rules (0 failed), then the synthetic TEST-NET pcap built by
   `tests/make_test_pcap.py` (scapy in the local `tests/.venv`) is replayed and
   sids 2026001-2026004 fire on the malicious flows while the benign
   `/v1beta1/stages` POST stays silent.
8. `jq` queries from `detection/hunt.md` run against
   `samples/fake_audit_events.jsonl` plus a malformed line (missing
   `objectRef`/`user`): exactly the 1 synthetic malicious event matches and
   `jq` does not abort (exit 0).
9. `toolbox/rule-linter`: 3 rule files scanned, 0 errors.

Checks 5-7 print `SKIP` when `yara`, the docker image, or jq is absent; the rest
always run.

