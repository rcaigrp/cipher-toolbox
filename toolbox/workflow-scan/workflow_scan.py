#!/usr/bin/env python3
"""workflow_scan.py — read-only scanner for risky patterns in GitHub Actions
workflow files.

Scans .github/workflows/*.yml|yaml (or any directory/file you point it at)
for the bug CLASS of workflow misconfiguration that enables supply-chain and
credential theft:

  W1  unpinned third-party actions          uses: owner/repo@<tag|branch>
                                            (not a full 40-hex commit SHA)
  W2  script injection via untrusted context ${{ github.event.issue.title }},
                                            github.head_ref, PR title/body
                                            interpolated into run:/env:/with:
  W3  dangerous run: commands               curl|wget piped to shell, eval,
                                            base64 -d | sh, chmod 777, writes
                                            to /etc, sudo shell escapes
  W4  over-broad permissions                permissions: write-all (workflow
                                            or job level)
  W5  secrets on untrusted triggers         secrets.* used in a workflow that
                                            runs on pull_request[_target]
                                            (fork-PR exposure surface)

Read-only: it parses YAML and prints findings. It never executes anything,
never contacts the network, and never modifies files. There is deliberately
no --apply mode: this tool does not write.

Exit codes: 0 = no HIGH findings, 1 = HIGH findings present,
2 = usage error / unreadable or unparseable file (fail closed).

Requires: PyYAML (uv venv in this folder: `uv venv && uv pip install pyyaml`).
"""
import argparse
import json
import os
import re
import sys

try:
    import yaml
except ImportError:  # pragma: no cover
    print("workflow_scan: PyYAML is required (cd toolbox/workflow-scan && "
          "uv venv && uv pip install pyyaml)", file=sys.stderr)
    sys.exit(2)

VERSION = "1.1.0"

WORKFLOW_EXTS = (".yml", ".yaml")

# --- W1: unpinned actions ---------------------------------------------------
SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
DOCKER_PREFIX = "docker://"
MOVABLE_BRANCHES = re.compile(r"^(main|master|develop|head)$", re.I)

# --- W2: untrusted GitHub context interpolated into a script ----------------
UNTRUSTED_CTX_RE = re.compile(
    r"\$\{\{\s*"
    r"github\.event\.(issue|discussion|pull_request|review|comment|discussion_comment)"
    r"(\.[A-Za-z0-9_.]+)?"
    r"|github\.event\.head_commit"
    r"|github\.head_ref"
    r"\s*\}\}",
    re.I,
)

# --- W3: dangerous shell patterns -------------------------------------------
DANGEROUS_RUN = [
    ("pipe remote content to shell",
     re.compile(r"(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba)?sh\b", re.I)),
    ("eval of command output",
     re.compile(r"\beval\s*\$\(|\beval\s+`", re.I)),
    ("base64-decode piped to shell",
     re.compile(r"base64\s+(-d|--decode)[^\n|]*\|\s*(ba)?sh\b", re.I)),
    ("world-writable permissions",
     re.compile(r"chmod\s+(-R\s+)?777\b")),
    ("write into /etc",
     re.compile(r">\s*/etc/|\bsed\s+-i[^\n]*/etc/|\bcp\s+[^\n]*/etc/")),
    ("sudo shell / sudo su",
     re.compile(r"sudo\s+(su|bash|sh|zsh|/bin/(ba)?sh)\b")),
]

# --- W5: secrets used with untrusted triggers --------------------------------
SECRETS_RE = re.compile(r"secrets\s*\.\s*\w+", re.I)
UNTRUSTED_TRIGGERS = {"pull_request", "pull_request_target"}


# --- YAML node helpers (compose graph keeps source line numbers) ------------

class _MarkedLoader(yaml.SafeLoader):
    """SafeLoader whose compose_node() attaches the source line to each node."""

    def compose_node(self, parent, index):
        node = super().compose_node(parent, index)
        node.__line__ = node.start_mark.line + 1
        return node


def _load_marked(text):
    """Parse YAML into a node graph (no Python-object construction)."""
    loader = _MarkedLoader(text)
    try:
        return loader.get_single_node()   # node graph, lines preserved
    finally:
        loader.dispose()


def _line(node):
    try:
        return int(getattr(node, "__line__", 0) or 0)
    except Exception:
        return 0


def _scalar_text(node):
    """Plain string of a ScalarNode, '' for anything else."""
    if isinstance(node, yaml.ScalarNode):
        return node.value or ""
    return ""


def _join_text(node):
    """All scalar text under a node, newline-joined (for regex searches)."""
    if node is None:
        return ""
    if isinstance(node, yaml.ScalarNode):
        return node.value or ""
    parts = []
    if isinstance(node, yaml.SequenceNode):
        for item in node.value:
            parts.append(_join_text(item))
    elif isinstance(node, yaml.MappingNode):
        for k, v in node.value:
            parts.append(_join_text(k))
            parts.append(_join_text(v))
    return "\n".join(p for p in parts if p)


def _map_get(node, key):
    """Value node for `key` in a MappingNode, or None."""
    if not isinstance(node, yaml.MappingNode):
        return None
    for k, v in node.value:
        if _scalar_text(k) == key:
            return v
    return None


def _map_items(node):
    """[(key_string, value_node)] of a MappingNode."""
    if not isinstance(node, yaml.MappingNode):
        return []
    return [(_scalar_text(k), v) for k, v in node.value]


def _is_write_all(value_node):
    return _scalar_text(value_node).strip().lower().replace("_", "-") == "write-all"


def scan_text(path, text):
    """Parse and scan one workflow file's text. Returns (findings, errors)."""
    findings, errors = [], []
    try:
        doc = _load_marked(text)
    except yaml.YAMLError as exc:
        return findings, ["%s: YAML parse error: %s"
                          % (path, str(exc).splitlines()[0])]

    if doc is None:
        return findings, ["%s: empty file" % path]
    if not isinstance(doc, yaml.MappingNode):
        return findings, ["%s: top level is not a mapping" % path]

    # W4: top-level permissions: write-all
    perms = _map_get(doc, "permissions")
    if _is_write_all(perms):
        findings.append({
            "rule": "W4", "severity": "HIGH",
            "title": "top-level permissions: write-all",
            "line": _line(perms),
            "detail": "Every job gets write access to the repo. Scope down "
                      "to least privilege (permissions: contents: read).",
        })

    # Triggers: key "on" (YAML 1.1 may parse it as boolean True -> key node
    # is a ScalarNode with value 'on' either way, so _scalar_text covers it).
    trig_node = None
    for k, v in _map_items(doc):
        if k == "on":
            trig_node = v
            break
    trigger_list = set()
    if isinstance(trig_node, yaml.ScalarNode):
        trigger_list = {trig_node.value}
    elif isinstance(trig_node, yaml.SequenceNode):
        trigger_list = {_scalar_text(x) for x in trig_node.value}
    elif isinstance(trig_node, yaml.MappingNode):
        trigger_list = {_scalar_text(k) for k, _ in trig_node.value}
    untrusted_triggers = trigger_list & UNTRUSTED_TRIGGERS

    jobs = _map_get(doc, "jobs")
    if jobs is None:
        findings.append({
            "rule": "W0", "severity": "MEDIUM",
            "title": "no jobs: section (or unparseable structure)",
            "line": _line(doc),
            "detail": "Cannot evaluate job-level permissions; check the "
                      "file by hand.",
        })
        jobs = None

    for job_name, job in (_map_items(jobs) if jobs is not None else []):
        # W4: job-level permissions: write-all
        jperms = _map_get(job, "permissions")
        if _is_write_all(jperms):
            findings.append({
                "rule": "W4", "severity": "HIGH",
                "title": "job '%s': permissions: write-all" % job_name,
                "line": _line(jperms),
                "detail": "Job grants write access to the whole repo; scope "
                          "down to least privilege.",
            })

        steps = _map_get(job, "steps")
        if not isinstance(steps, yaml.SequenceNode):
            continue
        for step in steps.value:
            sline = _line(step)
            uses_node = _map_get(step, "uses")
            run_node = _map_get(step, "run")
            env_node = _map_get(step, "env")
            with_node = _map_get(step, "with")

            uses = _scalar_text(uses_node) if uses_node is not None else ""
            run_text = _join_text(run_node) if run_node is not None else ""
            step_text = run_text + "\n" + _join_text(env_node) + "\n" + \
                _join_text(with_node)

            # W1: unpinned third-party action
            if uses and "@" in uses and not uses.startswith("./") \
                    and not uses.startswith(DOCKER_PREFIX):
                ref = uses.rsplit("@", 1)[-1].strip()
                if ref and not SHA_RE.match(ref):
                    sev = "HIGH" if MOVABLE_BRANCHES.match(ref) else "MEDIUM"
                    findings.append({
                        "rule": "W1", "severity": sev,
                        "title": "job '%s': action '%s' pinned to mutable "
                                 "ref '%s'" % (job_name, uses, ref),
                        "line": sline,
                        "detail": "Tag/branch refs can be moved by the "
                                  "upstream repo (or an attacker who takes "
                                  "it over). Pin to a full 40-char commit "
                                  "SHA.",
                    })

            # W2: untrusted context interpolated into script/env/with
            for m in UNTRUSTED_CTX_RE.finditer(step_text):
                findings.append({
                    "rule": "W2", "severity": "HIGH",
                    "title": "job '%s': untrusted event data interpolated "
                             "into script (%s)" % (job_name, m.group(0).strip()),
                    "line": sline,
                    "detail": "Attacker-controlled event text lands in a "
                              "shell command. Pass it via env: and quote "
                              "it, or validate it; never inline ${{ }} "
                              "into run:.",
                })

            # W3: dangerous run commands
            for label, rx in DANGEROUS_RUN:
                m = rx.search(run_text)
                if m:
                    findings.append({
                        "rule": "W3", "severity": "HIGH",
                        "title": "job '%s': %s in run step" % (job_name, label),
                        "line": sline,
                        "detail": "Matched: %s" % m.group(0)[:100],
                    })

            # W5: secrets referenced while an untrusted trigger is present
            if untrusted_triggers:
                m = SECRETS_RE.search(step_text)
                if m:
                    findings.append({
                        "rule": "W5", "severity": "HIGH",
                        "title": "job '%s': uses %s in a workflow triggered "
                                 "by %s" % (job_name, m.group(0),
                                            sorted(untrusted_triggers)[0]),
                        "line": sline,
                        "detail": "On pull_request[_target] this code can "
                                  "run with repo secrets in the context of "
                                  "untrusted (fork) contributions. Keep "
                                  "secret use on trusted events, or gate "
                                  "it manually.",
                    })

    return findings, errors


def discover(paths):
    """Expand paths into a list of workflow files to scan."""
    out = []
    for p in paths:
        if os.path.isfile(p):
            out.append(p)
        elif os.path.isdir(p):
            wd = os.path.join(p, ".github", "workflows")
            base = wd if os.path.isdir(wd) else p
            for root, _dirs, files in os.walk(base):
                for f in sorted(files):
                    if f.lower().endswith(WORKFLOW_EXTS):
                        out.append(os.path.join(root, f))
        else:
            print("workflow_scan: no such file or directory: %s" % p,
                  file=sys.stderr)
            sys.exit(2)
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="workflow_scan",
        description="Read-only scan of GitHub Actions workflows for "
                    "supply-chain misconfiguration patterns (unpinned "
                    "actions, script injection, write-all permissions, "
                    "secrets on untrusted triggers). Never executes anything.",
    )
    ap.add_argument("paths", nargs="+",
                    help="file(s) or directory(ies); a directory is searched "
                         "for .yml/.yaml (prefers .github/workflows/)")
    ap.add_argument("--json", action="store_true", help="JSON output")
    ap.add_argument("--max-findings", type=int, default=200,
                    help="cap findings per file (default 200)")
    ap.add_argument("--version", action="version", version=VERSION)
    args = ap.parse_args(argv)

    files = discover(args.paths)
    if not files:
        print("workflow_scan: no workflow files found", file=sys.stderr)
        sys.exit(2)

    results = []
    all_errors = []
    high = 0
    for path in files:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as exc:
            all_errors.append("%s: cannot read: %s" % (path, exc))
            continue
        findings, errors = scan_text(path, text)
        all_errors.extend(errors)
        findings = findings[: args.max_findings]
        high += sum(1 for f in findings if f["severity"] == "HIGH")
        results.append({"file": path, "findings": findings})

    if args.json:
        print(json.dumps({
            "tool": "workflow_scan", "version": VERSION,
            "files_scanned": len(files),
            "high_findings": high,
            "results": results,
            "errors": all_errors,
        }, indent=2))
    else:
        print("workflow_scan %s — %d file(s) scanned" % (VERSION, len(files)))
        for r in results:
            print("\n%s: %d finding(s)" % (r["file"], len(r["findings"])))
            for f in r["findings"]:
                print("  [%s] %s %s (line %s)" %
                      (f["severity"], f["rule"], f["title"], f["line"]))
                print("        > %s" % f["detail"])
        print("\nSummary: HIGH=%d files=%d errors=%d" %
              (high, len(files), len(all_errors)))
    for e in all_errors:
        print("ERROR: %s" % e, file=sys.stderr)

    if all_errors:
        # fail closed: an unreadable/unparseable workflow could be hiding
        # findings, so never report success when one could not be read.
        sys.exit(2)
    sys.exit(1 if high else 0)


if __name__ == "__main__":
    main()