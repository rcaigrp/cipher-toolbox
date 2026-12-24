# k8s-manifest-audit

Read-only scanner for **risky patterns in Kubernetes manifest YAML** — the
bug class of misconfiguration that turns a workload or a namespace into a
host-escape / cluster-privilege-escalation vector. It is not about one CVE:
the same handful of design mistakes (`privileged: true`, `hostPath: /`,
`capabilities: [SYS_ADMIN]`, wildcard RBAC verbs, bindings to
`system:anonymous`, unpinned images) shows up across every cluster's manifests
and is the precondition for most container-breakout and OLMv0-style RBAC
escalations.

Companion to `toolbox/workflow-scan` (CI side): this covers the K8s side.

## Rules

| Rule | Severity | What it catches |
|------|----------|-----------------|
| K1 | HIGH | `privileged: true` container |
| K2 | HIGH/MED | `hostPath` mount; HIGH for sensitive host paths (`/`, `/etc`, `/proc`, `/sys`, `/dev`, `/var/run`, runtime sockets `docker.sock`/`containerd.sock`, `/var/lib/kubelet`, `/var/lib/etcd`, …) |
| K3 | HIGH/MED | `hostPID` / `hostIPC` true (HIGH), `hostNetwork` true (MEDIUM) |
| K4 | HIGH/MED | dangerous capabilities added — HIGH: `ALL, SYS_ADMIN, SYS_MODULE, SYS_PTRACE, SYS_RAWIO, BPF, DAC_READ_SEARCH, MAC_ADMIN, MAC_OVERRIDE`; MEDIUM: `DAC_OVERRIDE, SETFCAP, FOWNER, FSETID, CHOWN, SETUID, SETGID, NET_ADMIN, NET_RAW` |
| K5 | MEDIUM | plaintext secret-looking value in `env:` (name matches password/secret/token/api-key/credential/… and value is a literal, not `valueFrom`) — heuristic, review before trusting |
| K6 | MEDIUM | `allowPrivilegeEscalation: true` |
| K7 | HIGH/MED | `runAsUser: 0` (HIGH), `runAsNonRoot: false` (MEDIUM) |
| K8 | HIGH/MED | image not digest-pinned: `:latest` or untagged (HIGH), mutable tag (MEDIUM); `@sha256:` is clean |
| K9 | HIGH/MED | RBAC: `verbs: ["*"]` (HIGH); `resources: ["*"]` with write verbs (HIGH) or read-only (MEDIUM); `escalate`/`bind`/`impersonate` verbs (MEDIUM) |
| K10 | HIGH | ClusterRoleBinding/RoleBinding granting to `system:anonymous` / `system:unauthenticated` |
| K11 | LOW | container with no (non-empty) `securityContext` |
| K12 | MEDIUM | secret volume `defaultMode` group/world-writable (`mode & 0o022`) |
| K13 | MEDIUM | `procMount: Unmasked` |

## Safety

- **Read-only.** Parses YAML, prints findings. Never executes anything,
  never contacts a cluster or the network, never writes files. There is
  deliberately **no `--apply` mode** — nothing here changes a cluster.
- **Fail closed.** Unreadable file, bad YAML, or a path that does not exist
  → exit 2 (never a silent "clean"). Exit codes: `0` clean, `1` findings,
  `2` errors.
- Pure Python + **PyYAML only** (no kubernetes client, no cluster creds).
  Runs in any directory; does not need kubeconfig.

## Install

```sh
cd toolbox/k8s-manifest-audit
uv venv .venv && uv pip install --python .venv/bin/python pyyaml
```

## Usage

```sh
.venv/bin/python k8s_manifest_audit.py PATH [PATH ...]   # files and/or dirs
.venv/bin/python k8s_manifest_audit.py --stdin           # one manifest on stdin
```

Options: `--json` (machine output), `--min-severity LOW|MEDIUM|HIGH`,
`--version`. Directories are walked recursively for `*.yaml`/`*.yml`;
hidden directories are skipped. Multi-document YAML (`---` streams) is
handled. Findings carry file, line, object kind and a JSONPath-ish location
(`spec.template.spec.containers[0].securityContext`).

## Examples

```sh
# Audit a whole gitops repo directory
.venv/bin/python k8s_manifest_audit.py ./manifests/

# Only HIGH findings, JSON for a pipeline gate
.venv/bin/python k8s_manifest_audit.py --min-severity HIGH --json ./manifests/

# Pipe a manifest from a PR diff / kubectl output
kubectl get deploy web -o yaml | .venv/bin/python k8s_manifest_audit.py --stdin
```

Sample output:

```
tests/fixtures/dirty.yaml
  [HIGH  ] K1   privileged container (Pod)
           line 13  spec.containers[0].securityContext
           privileged: true grants ~all host capabilities and device access; ...
  [HIGH  ] K2   hostPath mount (Pod)
           line 27  spec.volumes[0].hostPath.path
           hostPath '/' exposes the host filesystem to the container (sensitive path)
  ...
scanned 1 file(s); VERDICT: FINDINGS (6 high, 4 medium, 0 low)
```

## Tests

```sh
.venv/bin/python tests/test_k8s_manifest_audit.py
```

35 unittest cases over fictional fixtures in `tests/fixtures/`
(`dirty.yaml`, `clean.yaml`, `rbac_dirty.yaml`, `edge_cases.yaml`,
`list_bundle.yaml`):
rule-by-rule detection and severity, clean-file silence, multi-doc streams,
v1 `List` bundles (kind-specific rules applied to each item under `items[]`),
bad-YAML fail-closed, stdin mode, directory walk, `--min-severity` filter,
JSON schema, and CLI exit codes (0/1/2). All pass on this box.

## Learnings / limits

- PyYAML's `compose_all` gives you node trees with line numbers — that is
  what makes file+line reporting possible without a full schema parse.
  `MappingNode.value` is a list of `(key_node, value_node)` **tuples**, not
  two flat lists; zip them directly.
- RBAC rules with both `verbs: ["*"]` and `resources: ["*"]` report as two
  findings (they are distinct misconfigurations), not one.
- K5 is a name heuristic on purpose: a literal `value:` under a
  secret-shaped env name is suspicious, but a non-secret env var called
  `TOKEN_HINT` would false-positive. Treat K5 as "review", not "proof".
- This audits manifests as written; it does not know cluster admission
  plugins (PodSecurity, Gatekeeper/Kyverno) that may already block some of
  these. Run it against what you actually deploy, and against what you
  *plan* to deploy (gitops PRs) — the latter is where it earns its keep.