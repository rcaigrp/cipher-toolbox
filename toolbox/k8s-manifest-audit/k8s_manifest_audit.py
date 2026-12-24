#!/usr/bin/env python3
"""k8s-manifest-audit — read-only audit of Kubernetes manifest YAML for
attack-surface / misconfiguration patterns (container-escape and
privilege-escalation bug classes, not one CVE).

Scans files and/or directories of *.yaml/*.yml (multi-document aware),
reports findings with file + line + severity, and exits:
  0 = clean, 1 = findings present, 2 = parse/read errors (fail closed).

Safety: read-only. Parses YAML, prints findings. Never executes anything,
never contacts a cluster or the network, never writes files. There is
deliberately no --apply mode.

Rules (severity in brackets):
  K1  [HIGH]   privileged: true container
  K2  [HIGH/MED] hostPath mount; HIGH for sensitive host paths
                (/, /etc, /proc, /sys, /dev, /var/lib/kubelet, container
                runtime sockets, ...)
  K3  [HIGH/MED] hostPID / hostIPC true (HIGH), hostNetwork true (MEDIUM)
  K4  [HIGH/MED] dangerous capabilities added (SYS_ADMIN, SYS_MODULE,
                SYS_PTRACE, SYS_RAWIO, BPF, DAC_READ_SEARCH, MAC_ADMIN,
                MAC_OVERRIDE, ALL -> HIGH; DAC_OVERRIDE, SETFCAP, FOWNER,
                FSETID, CHOWN, SETUID, SETGID, NET_ADMIN, NET_RAW -> MEDIUM)
  K5  [MEDIUM] plaintext secret-looking value in env: (name matches
                password/secret/token/api-key/... and value is a literal,
                not valueFrom) — heuristic, review before trusting
  K6  [MEDIUM] allowPrivilegeEscalation: true
  K7  [HIGH/MED] container runs as root: runAsUser: 0 (HIGH),
                runAsNonRoot: false (MEDIUM)
  K8  [HIGH/MED] image not digest-pinned: :latest or no tag (HIGH),
                mutable tag (MEDIUM)
  K9  [HIGH/MED] RBAC wildcards / escalation verbs: verbs ["*"] (HIGH),
                resources ["*"] with write verbs (HIGH) or read-only (MEDIUM),
                escalate/bind/impersonate verbs (MEDIUM)
  K10 [HIGH]   ClusterRoleBinding/RoleBinding granting to
               system:anonymous or system:unauthenticated
  K11 [LOW]    container has no (non-empty) securityContext
  K12 [MEDIUM] secret volume defaultMode is group/world-writable (mode & 0o022)
  K13 [MEDIUM] procMount: Unmasked
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from typing import Any

try:
    import yaml  # PyYAML
except ImportError:  # pragma: no cover
    print(
        "ERROR: PyYAML is required. Rebuild the tool venv:\n"
        "  cd toolbox/k8s-manifest-audit && uv venv .venv "
        "&& uv pip install --python .venv/bin/python pyyaml",
        file=sys.stderr,
    )
    sys.exit(2)

VERSION = "1.0.0"

SEV_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}

CONTAINER_KEYS = {"containers", "initContainers", "ephemeralContainers"}

SENSITIVE_HOST_PATH_EXACT = {
    "/", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/proc",
    "/root", "/run", "/sbin", "/sys", "/usr", "/var",
}
SENSITIVE_HOST_PATH_PREFIXES = (
    "/etc/", "/var/lib/docker", "/var/lib/kubelet", "/var/lib/etcd",
    "/var/run/", "/run/", "/usr/", "/boot/",
)
SENSITIVE_HOST_PATH_SUBSTRINGS = (
    "docker.sock", "containerd.sock", "crio.sock", "containerd",
    "docker", "kubelet", "/shadow", "/sudoers", ".ssh",
)

CAPS_HIGH = {
    "ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "SYS_RAWIO", "BPF",
    "DAC_READ_SEARCH", "MAC_ADMIN", "MAC_OVERRIDE",
}
CAPS_MEDIUM = {
    "DAC_OVERRIDE", "SETFCAP", "FOWNER", "FSETID", "CHOWN", "SETUID",
    "SETGID", "NET_ADMIN", "NET_RAW",
}
ESCALATION_VERBS = {"escalate", "bind", "impersonate"}
WRITE_VERBS = {
    "create", "update", "patch", "delete", "deletecollection", "*",
    "escalate", "bind", "impersonate",
}
READ_VERBS = {"get", "list", "watch"}

SECRET_NAME_RE = re.compile(
    r"(?i)(pass(word)?|pwd|secret|token|api[_-]?key|credential|auth|"
    r"private[_-]?key|access[_-]?key|client[_-]?key)"
)

UNAUTH_SUBJECTS = {"system:anonymous", "system:unauthenticated"}


class Finding(dict):
    """One finding: rule, severity, title, detail, file, line, kind, path."""


def _key_text(key_node: Any) -> str:
    if isinstance(key_node, yaml.ScalarNode):
        return str(key_node.value)
    return str(key_node)


def _scalar_value(node: Any) -> Any:
    if isinstance(node, yaml.ScalarNode):
        return node.value
    return None


def _line(node: Any) -> int:
    mark = getattr(node, "start_mark", None)
    return (mark.line + 1) if mark is not None else 0


def _path_str(path: tuple) -> str:
    out = ""
    for part in path:
        if isinstance(part, int):
            out += f"[{part}]"
        else:
            out += ("." if out and not out.endswith("]") else ".") + str(part)
            if out.startswith("."):
                out = out[1:]
    return out or "<root>"


def _add(findings: list, rule: str, severity: str, title: str, detail: str,
         source: str, node: Any, kind: str, path: tuple) -> None:
    findings.append(Finding(
        rule=rule, severity=severity, title=title, detail=detail,
        file=source, line=_line(node), kind=kind, path=_path_str(path),
    ))


def _host_path_severity(p: str) -> str:
    if p in SENSITIVE_HOST_PATH_EXACT:
        return "HIGH"
    for pre in SENSITIVE_HOST_PATH_PREFIXES:
        if p.startswith(pre):
            return "HIGH"
    low = p.lower()
    for sub in SENSITIVE_HOST_PATH_SUBSTRINGS:
        if sub in low:
            return "HIGH"
    return "MEDIUM"


def _kind_of(doc: Any) -> str:
    """Top-level `kind:` of a manifest mapping ("" when absent)."""
    if isinstance(doc, yaml.MappingNode):
        for k, v in doc.value:
            if _key_text(k) == "kind":
                return str(_scalar_value(v) or "")
    return ""


def audit_document(doc: yaml.Node, source: str, doc_index: int,
                   base_path: tuple = (), base_kind: str = "") -> list:
    """Audit one manifest document. `base_path`/`base_kind` are non-empty
    only for objects nested under a v1 List's `items:` (see below)."""
    findings: list = []
    kind = _kind_of(doc)

    if kind == "List" and isinstance(doc, yaml.MappingNode):
        # A v1 List bundles whole objects under `items:`. Audit every item as
        # its own manifest so the kind-specific checks (K9 RBAC, K10
        # subjects) run on them with the item's own kind.
        items_v = None
        for k, v in doc.value:
            if _key_text(k) == "items" and isinstance(v, yaml.SequenceNode):
                items_v = v
                break
        if items_v is not None:
            for i, item in enumerate(items_v.value):
                if not isinstance(item, yaml.MappingNode):
                    continue
                findings.extend(
                    audit_document(item, source, doc_index,
                                   base_path=("items", i),
                                   base_kind=_kind_of(item))
                )
        return findings

    def visit(node: Any, path: tuple, in_container: bool) -> None:
        if isinstance(node, yaml.MappingNode):
            pairs = {_key_text(k): v for k, v in node.value}

            # K1 privileged
            if "privileged" in pairs:
                v = pairs["privileged"]
                if _scalar_value(v) in ("true", "True", "yes", "1"):
                    _add(findings, "K1", "HIGH", "privileged container",
                         "privileged: true grants ~all host capabilities and "
                         "device access; container escape is one syscall away",
                         source, v, kind, path)

            # K2 hostPath
            if "hostPath" in pairs:
                v = pairs["hostPath"]
                hp = ""
                if isinstance(v, yaml.MappingNode):
                    for hk, hv in v.value:
                        if _key_text(hk) == "path":
                            hp = str(_scalar_value(hv) or "")
                            sev = _host_path_severity(hp)
                            _add(findings, "K2", sev, "hostPath mount",
                                 f"hostPath {hp!r} exposes the host filesystem "
                                 "to the container" +
                                 (" (sensitive path)" if sev == "HIGH" else
                                  " (review necessity)"),
                                 source, hv, kind, path + ("hostPath", "path"))
                            break
                elif hp:
                    _add(findings, "K2", "MEDIUM", "hostPath mount",
                         f"hostPath {hp!r}", source, v, kind, path)

            # K3 host namespaces
            for hk, sev, what in (("hostPID", "HIGH", "PID namespace"),
                                  ("hostIPC", "HIGH", "IPC namespace"),
                                  ("hostNetwork", "MEDIUM", "network namespace")):
                if hk in pairs:
                    v = pairs[hk]
                    if _scalar_value(v) in ("true", "True", "yes", "1"):
                        _add(findings, "K3", sev, f"{hk} shares host {what}",
                             f"{hk}: true lets the pod see/touch host {what}s",
                             source, v, kind, path + (hk,))

            # K4 capabilities
            if "capabilities" in pairs:
                v = pairs["capabilities"]
                if isinstance(v, yaml.MappingNode):
                    for ck, cv in v.value:
                        if _key_text(ck) == "add" and isinstance(cv, yaml.SequenceNode):
                            for i, item in enumerate(cv.value):
                                cap = str(_scalar_value(item) or "").upper()
                                if cap in CAPS_HIGH:
                                    _add(findings, "K4", "HIGH",
                                         f"dangerous capability added: {cap}",
                                         f"capabilities.add includes {cap}",
                                         source, item, kind,
                                         path + ("capabilities", "add", i))
                                elif cap in CAPS_MEDIUM:
                                    _add(findings, "K4", "MEDIUM",
                                         f"powerful capability added: {cap}",
                                         f"capabilities.add includes {cap}",
                                         source, item, kind,
                                         path + ("capabilities", "add", i))

            # K6 allowPrivilegeEscalation
            if "allowPrivilegeEscalation" in pairs:
                v = pairs["allowPrivilegeEscalation"]
                if _scalar_value(v) in ("true", "True", "yes", "1"):
                    _add(findings, "K6", "MEDIUM",
                         "allowPrivilegeEscalation: true",
                         "setuid binaries in the image can then escalate; "
                         "set to false unless required",
                         source, v, kind, path)

            # K7 root user
            if "runAsUser" in pairs:
                v = pairs["runAsUser"]
                if str(_scalar_value(v)).strip() == "0":
                    _add(findings, "K7", "HIGH",
                         "container runs as root (runAsUser: 0)",
                         "container processes run as uid 0 — a container "
                         "escape or writable mount is root on the host",
                         source, v, kind, path)
            if "runAsNonRoot" in pairs:
                v = pairs["runAsNonRoot"]
                if _scalar_value(v) in ("false", "False", "no", "0"):
                    _add(findings, "K7", "MEDIUM", "runAsNonRoot explicitly false",
                         "runAsNonRoot: false permits root containers",
                         source, v, kind, path)

            # K8 image pinning
            if "image" in pairs:
                v = pairs["image"]
                img = str(_scalar_value(v) or "")
                if img:
                    last = img.rsplit("/", 1)[-1]
                    if "@sha256:" in img:
                        pass  # digest-pinned: OK
                    elif last.endswith(":latest") or ":" not in last:
                        _add(findings, "K8", "HIGH", "image not pinned",
                             f"image {img!r} is :latest or untagged — "
                             "mutable content, no reproducibility",
                             source, v, kind, path)
                    elif ":" in last:
                        _add(findings, "K8", "MEDIUM", "image tag is mutable",
                             f"image {img!r} uses a tag; pin by digest "
                             "(@sha256:...) for integrity",
                             source, v, kind, path)

            # K12 secret volume defaultMode
            if "secret" in pairs and in_container is False:
                v = pairs["secret"]
                if isinstance(v, yaml.MappingNode):
                    for sk, sv in v.value:
                        if _key_text(sk) == "defaultMode":
                            try:
                                # defaultMode is an octal literal in k8s
                                # manifests. PyYAML 6 resolves an unquoted
                                # 0644/0777 to the int it denotes, so reading
                                # the raw text as base-8 is equivalent here;
                                # it also keeps a quoted "0644" working.
                                raw = str(_scalar_value(sv) or "").strip()
                                if not raw or raw[0] in '-+xX"\'':
                                    raise ValueError("not an octal literal")
                                mode = int(raw, 8)
                            except (TypeError, ValueError):
                                mode = None
                            if mode is not None and (mode & 0o022):
                                _add(findings, "K12", "MEDIUM",
                                     "world/group-writable secret volume",
                                     f"secret volume defaultMode "
                                     f"{oct(mode)} is group/world-writable",
                                     source, sv, kind,
                                     path + ("secret", "defaultMode"))

            # K13 procMount
            if "procMount" in pairs:
                v = pairs["procMount"]
                if str(_scalar_value(v) or "") == "Unmasked":
                    _add(findings, "K13", "MEDIUM", "procMount: Unmasked",
                         "Unmasked hides kernel security features (e.g. hides "
                         "the PID namespace from /proc); avoid unless needed",
                         source, v, kind, path)

            # K5 env plaintext secret (heuristic)
            if "name" in pairs and "value" in pairs and "valueFrom" not in pairs:
                name_v = pairs["name"]
                val_v = pairs["value"]
                name = str(_scalar_value(name_v) or "")
                val = _scalar_value(val_v)
                if name and val is not None and str(val) != "" \
                        and SECRET_NAME_RE.search(name):
                    _add(findings, "K5", "MEDIUM",
                         "plaintext secret in env",
                         f"env {name!r} carries a literal value; use "
                         "valueFrom.secretKeyRef or a secrets manager "
                         "(heuristic: name looks secret-shaped)",
                         source, val_v, kind, path)

            # K9 RBAC rule entry (verbs + resources siblings)
            if "verbs" in pairs and "resources" in pairs:
                verbs_v = pairs["verbs"]
                res_v = pairs["resources"]
                verbs = set()
                if isinstance(verbs_v, yaml.SequenceNode):
                    verbs = {str(_scalar_value(x) or "") for x in verbs_v.value}
                resources = set()
                if isinstance(res_v, yaml.SequenceNode):
                    resources = {str(_scalar_value(x) or "") for x in res_v.value}
                if "*" in verbs:
                    _add(findings, "K9", "HIGH", "RBAC wildcard verbs",
                         "verbs: [\"*\"] grants every verb on the listed "
                         "resources — full control",
                         source, verbs_v, kind, path + ("verbs",))
                if "*" in resources:
                    sev = "HIGH" if verbs & WRITE_VERBS else "MEDIUM"
                    _add(findings, "K9", sev, "RBAC wildcard resources",
                         f"resources: [\"*\"] with verbs "
                         f"{sorted(verbs & (WRITE_VERBS | READ_VERBS)) or sorted(verbs)}",
                         source, res_v, kind, path + ("resources",))
                esc = verbs & ESCALATION_VERBS
                if esc:
                    _add(findings, "K9", "MEDIUM",
                         "privilege-escalation verbs granted",
                         f"verbs include {sorted(esc)} — these let the "
                         "holder grant permissions beyond their own",
                         source, verbs_v, kind, path + ("verbs",))

            # descend (preserve original key order for stable paths)
            for k, v in zip((_key_text(k) for k, _ in node.value),
                             (v for _, v in node.value)):
                # A v1 List's own `items:` was already audited item-by-item
                # above; skip it so nothing is reported twice. Only at the
                # item root, so an unrelated nested `items:` key is still
                # walked.
                if (base_path and len(path) == len(base_path)
                        and k == "items"):
                    continue
                if k in CONTAINER_KEYS and isinstance(v, yaml.SequenceNode):
                    for i, item in enumerate(v.value):
                        # K11: container mapping with no securityContext
                        if isinstance(item, yaml.MappingNode):
                            ikeys = {_key_text(kk) for kk, _ in item.value}
                            if "securityContext" not in ikeys:
                                nm = ""
                                for kk, kv in item.value:
                                    if _key_text(kk) == "name":
                                        nm = str(_scalar_value(kv) or "")
                                        break
                                _add(findings, "K11", "LOW",
                                     "container has no securityContext",
                                     f"container {nm!r} declares no "
                                     "securityContext — no runAsNonRoot / "
                                     "capability drop / "
                                     "readOnlyRootFilesystem",
                                     source, item, kind, path + (k, i))
                        visit(item, path + (k, i), True)
                else:
                    visit(v, path + (k,), in_container)

        elif isinstance(node, yaml.SequenceNode):
            for i, item in enumerate(node.value):
                visit(item, path + (i,), in_container)

    visit(doc, base_path, False)

    # K10: binding to anonymous/unauthenticated subjects
    binding_kind = base_kind or kind
    if (binding_kind in ("ClusterRoleBinding", "RoleBinding")
            and isinstance(doc, yaml.MappingNode)):
        subj_pairs = {_key_text(k): v for k, v in doc.value}
        if "subjects" in subj_pairs:
            subj_v = subj_pairs["subjects"]
            if isinstance(subj_v, yaml.SequenceNode):
                for i, s in enumerate(subj_v.value):
                    if not isinstance(s, yaml.MappingNode):
                        continue
                    sname = svals = None
                    for k, v in s.value:
                        if _key_text(k) == "name":
                            sname = str(_scalar_value(v) or "")
                        if _key_text(k) == "kind":
                            svals = str(_scalar_value(v) or "")
                    if sname in UNAUTH_SUBJECTS:
                        _add(findings, "K10", "HIGH",
                             "binding grants access to an unauthenticated "
                             "identity",
                             f"{binding_kind} binds this role to subject "
                             f"{sname!r} — "
                             "anyone unauthenticated inherits it",
                             source, s, binding_kind,
                             base_path + ("subjects", i, "name"))
    return findings


def audit_text(text: str, source: str) -> tuple[list, list]:
    """Return (findings, errors) for one YAML stream (may be multi-doc)."""
    findings: list = []
    errors: list = []
    try:
        for i, doc in enumerate(yaml.compose_all(text)):
            if doc is None:
                continue  # empty document in a --- stream
            findings.extend(audit_document(doc, source, i))
    except yaml.YAMLError as exc:
        errors.append(f"{source}: YAML parse error: {exc}")
    return findings, errors


def iter_input_files(paths: list) -> tuple[list, list]:
    """Return (files, errors); a path that does not exist is an error
    (fail closed: we must not silently skip input the user asked to scan)."""
    files: list = []
    errors: list = []
    for p in paths:
        if os.path.isdir(p):
            for root, dirs, names in os.walk(p):
                dirs[:] = sorted(d for d in dirs if not d.startswith("."))
                for n in sorted(names):
                    if n.endswith((".yaml", ".yml")):
                        files.append(os.path.join(root, n))
        elif os.path.isfile(p):
            files.append(p)
        else:
            errors.append(f"{p}: no such file or directory")
    return files, errors


def read_text(path: str) -> str | None:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError as exc:
        print(f"ERROR: cannot read {path}: {exc}", file=sys.stderr)
        return None


def main(argv: list | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="k8s-manifest-audit",
        description="Read-only audit of Kubernetes manifest YAML for "
                    "container-escape / privilege-escalation misconfiguration "
                    "patterns (K1-K13). No cluster access, no network, no "
                    "writes.",
    )
    ap.add_argument("paths", nargs="*",
                    help="manifest files and/or directories to scan "
                         "(directories are walked recursively for "
                         "*.yaml/*.yml; hidden dirs are skipped)")
    ap.add_argument("--stdin", action="store_true",
                    help="read one manifest from stdin instead of paths")
    ap.add_argument("--json", action="store_true", help="JSON output")
    ap.add_argument("--min-severity", choices=["LOW", "MEDIUM", "HIGH"],
                    default="LOW",
                    help="only report findings at or above this severity "
                         "(default LOW = report everything)")
    ap.add_argument("--version", action="version", version=VERSION)
    args = ap.parse_args(argv)

    if not args.stdin and not args.paths:
        ap.print_help()
        return 2

    all_findings: list = []
    errors: list = []
    scanned = 0

    if args.stdin:
        text = sys.stdin.read()
        scanned = 1
        f, e = audit_text(text, "<stdin>")
        all_findings.extend(f)
        errors.extend(e)
    else:
        files, path_errors = iter_input_files(args.paths)
        errors.extend(path_errors)
        for path in files:
            text = read_text(path)
            if text is None:
                errors.append(f"{path}: unreadable")
                continue
            scanned += 1
            f, e = audit_text(text, path)
            all_findings.extend(f)
            errors.extend(e)

    threshold = SEV_ORDER[args.min_severity]
    kept = [f for f in all_findings if SEV_ORDER[f["severity"]] >= threshold]
    kept.sort(key=lambda f: (-SEV_ORDER[f["severity"]], f["file"], f["line"]))

    counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in kept:
        counts[f["severity"]] += 1

    if args.json:
        print(json.dumps({
            "tool": "k8s-manifest-audit",
            "version": VERSION,
            "files_scanned": scanned,
            "errors": errors,
            "findings": [dict(f) for f in kept],
            "summary": counts,
            "verdict": ("ERRORS" if errors else
                        "FINDINGS" if kept else "CLEAN"),
        }, indent=2))
    else:
        current = None
        for f in kept:
            if f["file"] != current:
                current = f["file"]
                print(f"\n{current}")
            loc = f"line {f['line']}" if f["line"] else "line ?"
            kind = f" ({f['kind']})" if f["kind"] else ""
            print(f"  [{f['severity']:<6}] {f['rule']:<4} {f['title']}{kind}")
            print(f"           {loc}  {f['path']}")
            print(f"           {f['detail']}")
        for e in errors:
            print(f"\nERROR: {e}", file=sys.stderr)
        n = len(kept)
        if errors:
            verdict = "ERRORS"
        elif n:
            verdict = f"FINDINGS ({counts['HIGH']} high, " \
                      f"{counts['MEDIUM']} medium, {counts['LOW']} low)"
        else:
            verdict = "CLEAN"
        print(f"\nscanned {scanned} file(s); VERDICT: {verdict}")

    if errors:
        return 2
    return 1 if kept else 0


if __name__ == "__main__":
    sys.exit(main())