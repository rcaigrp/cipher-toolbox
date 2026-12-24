#!/usr/bin/env python3
"""ci-config-audit — read-only audit of CI/CD pipeline configuration for
dangerous patterns (supply-chain / credential-theft risk classes).

Scans:
  * GitHub Actions workflows  (.github/workflows/*.yml|.yaml)
  * GitLab CI                 (.gitlab-ci.yml)
  * Jenkinsfiles              (Jenkinsfile*, *.jenkins — Groovy, line rules only)

GitHub rules:
  PRT001  pull_request_target + checkout of the PR head   (classic PR supply-chain footgun)
  PRT002  pull_request_target job with access: write
  PRT003  pull_request_target workflow references secrets.*
  ACT001  third-party action (not owner == repo owner, not ./) not pinned to a commit SHA
  ACT002  third-party mutable-tag pin (e.g. @v3)
  ACT003  third-party action pinned to a full commit SHA (informational)
  RUN001  self-hosted runner + pull_request trigger
  RUN002  self-hosted runner + non-`fork` pull_request_target (informational)
  WFR001  workflow_run trigger + uses: secrets.* (credential relay into follow-up workflow)
  SHL001  untrusted input (${{ github.event.* }}) interpolated into `run:` shell
  BASH01  unbounded bash history file (attacker-run commands persist in job logs)
  PERM001 no top-level `permissions:` block (token gets default permissions)

GitLab rules:
  GL001   external project (no `include:` at all) pulls remote YAML and runs jobs
  GL002   job runs inside a fork pipeline (`rule:`/`rules:` mentions merge_request_event/fork)
  GL003   job passes CI secrets as job variables

Jenkins rules (line-based Groovy heuristics):
  JK001   `credentials(...)` bound into a `sh`/`bat` step
  JK002   checkout from a SCM source other than the job's own SCM

Read-only: never executes, fetches, or modifies anything scanned.
Exit codes: 0 = no findings, 1 = findings, 2 = error.
"""

import argparse
import json
import re
import sys
from pathlib import Path

try:
    import tomllib  # Python >= 3.11
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None


def finding(rule, severity, title, location, detail):
    return {
        "rule": rule,
        "severity": severity,
        "title": title,
        "location": str(location),
        "detail": detail,
    }


# --------------------------------------------------------------------------
# GitHub Actions
# --------------------------------------------------------------------------

ACTION_REF_RE = re.compile(
    r"^\s*(?P<line>[^\n#]*?)uses:\s*(?P<ref>[A-Za-z0-9._/-]+)@(?P<pin>\S+)\s*$"
)
SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
PRT_TRIGGER_RE = re.compile(r"(^|[\s,\-])pull_request_target([\s,\-]|$)")


def _walk_loads(node):
    """Yield every mapping in a parsed YAML structure."""
    if isinstance(node, dict):
        yield node
        for v in node.values():
            yield from _walk_loads(v)
    elif isinstance(node, list):
        for v in node:
            yield from _walk_loads(v)


def _iter_workflow_files(path):
    if path.is_file():
        yield path
        return
    wf = path / ".github" / "workflows"
    if wf.is_dir():
        for p in sorted(wf.iterdir()):
            if p.suffix in (".yml", ".yaml") and p.is_file():
                yield p
    else:  # allow pointing directly at a workflows dir or repo root without .github
        for p in sorted(path.rglob("*.y*ml")):
            if "workflows" in p.parts and p.is_file():
                yield p


def _strip_comment(line):
    """Remove a trailing YAML comment (naive: ignores '#' inside quotes)."""
    inq = None
    for i, ch in enumerate(line):
        if inq:
            if ch == inq:
                inq = None
        elif ch in "\"'":
            inq = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i]
    return line


def _scalar(text):
    text = text.strip()
    if text in ("", "~", "null"):
        return None
    if text in ("true", "True", "yes"):
        return True
    if text in ("false", "False", "no"):
        return False
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1]
    return text


def parse_simple_yaml(text):
    """Tiny indentation-based YAML subset parser (mappings, lists, scalars,
    block sequences of scalars). No anchors, flow collections, or multi-line
    scalars beyond block lists — enough for the structural checks in this
    audit, so the tool works with Python stdlib only."""
    root = {}
    stack = [(-1, root)]  # (indent, container)
    pending_list_key = None  # (container, key) awaiting list items
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i]
        i += 1
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        line = _strip_comment(raw.rstrip())
        if not line.strip():
            continue
        content = line[indent:]
        while stack and indent <= stack[-1][0]:
            stack.pop()
        if not stack:
            stack = [(-1, root)]
        parent = stack[-1][1]
        if content.startswith("- "):
            item = content[2:].strip()
            if isinstance(parent, dict):
                continue  # sequence under unknown key: skip safely
            if ":" in item and not item.startswith(("\"", "'")):
                sub = {}
                k, _, v = item.partition(":")
                sub[k.strip()] = _scalar(v) if v.strip() else {}
                parent.append(sub)
                stack.append((indent, sub))
            else:
                parent.append(_scalar(item))
            continue
        m = re.match(r"^([A-Za-z0-9_.\"'/-]+):(.*)$", content)
        if not m:
            continue
        key, rest = m.group(1).strip("\"'"), m.group(2)
        if not isinstance(parent, dict):
            continue
        if rest.strip() == "":
            # nested mapping (or list on following lines)
            nxt = lines[i] if i < len(lines) else ""
            nxt_indent = len(nxt) - len(nxt.lstrip(" ")) if nxt.strip() else -1
            if nxt.strip().startswith("- "):
                child = []
            else:
                child = {}
            parent[key] = child
            stack.append((indent, child))
        else:
            parent[key] = _scalar(rest)
    return root


def parse_yaml(path):
    text = path.read_text(encoding="utf-8", errors="replace")
    try:
        import yaml  # type: ignore
        try:
            return yaml.safe_load(text), "pyyaml"
        except Exception:
            return parse_simple_yaml(text), "builtin"
    except ModuleNotFoundError:
        return parse_simple_yaml(text), "builtin"


def audit_github(path, repo_owner, out):
    data, parser = parse_yaml(path)
    if data is None:
        out.append(finding("PARSE", "info",
                           "workflow not parsed (no usable YAML parser)", path,
                           "Install PyYAML to audit GitHub workflows; skipped."))
        return
    text = path.read_text(encoding="utf-8", errors="replace")
    has_top_permissions = "permissions:" in text.split("\n", 5)[:6][0] or \
        any(isinstance(k, str) and k == "permissions"
            for k in (text and _first_level_keys(text) or []))
    # crude but sufficient top-level check without a YAML lib:
    has_top_permissions = re.search(r"^permissions:", text, re.M) is not None

    # triggers
    prt_jobs = []
    wf_run_secret = False
    for node in _walk_loads(data):
        if not isinstance(node, dict):
            continue
        for key in ("on", "true", True):  # PyYAML maps YAML `on:` to boolean True
            trig = node.get(key)
            if trig is None:
                continue
            names = trig.keys() if isinstance(trig, dict) else (
                trig if isinstance(trig, list) else [])
            names = [str(n) for n in names]
            if "workflow_run" in names and re.search(r"secrets\.", text):
                wf_run_secret = True

    # find jobs with pull_request_target trigger
    on_node = None
    if isinstance(data, dict):
        for key in ("on", True, "true"):
            if key in data:
                on_node = data[key]
                break
    triggers = set()
    if isinstance(on_node, dict):
        triggers = {str(k) for k in on_node}
    elif isinstance(on_node, list):
        triggers = {str(x) for x in on_node}
    if "pull_request_target" in triggers or "pull_request" in triggers:
        jobs = data.get("jobs") if isinstance(data, dict) else None
        if isinstance(jobs, dict):
            for jname, jbody in jobs.items():
                prt_jobs.append((jname, jbody))

    for jname, jbody in prt_jobs or []:
        jtext = _extract_job_text(text, jname)
        if "pull_request_target" in triggers and re.search(r"actions/checkout", jtext):
            m = re.search(r"with:\s*\n(?:.*\n)*?\s*ref:\s*\$\{\{\s*github\.event\.pull_request",
                          jtext)
            if m:
                out.append(finding(
                    "PRT001", "critical",
                    "pull_request_target checks out PR code (head context)", path,
                    "Job '%s' runs with base-repo privileges but checks out the "
                    "attacker-controlled PR head. Use pull_request (read-only, no "
                    "secrets) or never execute PR code with elevated context." % jname))
        if "pull_request_target" in triggers:
            if re.search(r"access:\s*write", jtext):
                out.append(finding(
                    "PRT002", "critical",
                    "pull_request_target job has write access", path,
                    "Job '%s' combines pull_request_target with access: write." % jname))
            if re.search(r"secrets\.", jtext):
                out.append(finding(
                    "PRT003", "high",
                    "pull_request_target job references secrets", path,
                    "Job '%s' is triggered by pull_request_target and references "
                    "secrets.* — attacker code runs with these exposed." % jname))
            if re.search(r"runs-on:[^\n]*self-hosted", jtext):
                sev = "critical" if re.search(
                    r"pull_request_target.*fork", text) else "high"
                out.append(finding(
                    "RUN001" if sev == "critical" else "RUN002", sev,
                    "self-hosted runner with pull_request_target", path,
                    "Job '%s' runs on a self-hosted runner under "
                    "pull_request_target — attacker code executes on persistent "
                    "infrastructure." % jname))
        if "pull_request" in triggers and re.search(r"runs-on:[^\n]*self-hosted", jtext):
            out.append(finding(
                "RUN001", "high", "self-hosted runner with pull_request trigger", path,
                "Job '%s' runs on a self-hosted runner under a pull_request "
                "trigger." % jname))

    # actions pinning
    for m in ACTION_REF_RE.finditer(text):
        ref, pin = m.group("ref"), m.group("pin")
        line_no = text[:m.start()].count("\n") + 1
        loc = "%s:%d" % (path, line_no)
        owner = ref.split("/")[0] if "/" in ref else ""
        is_action = ref.startswith("actions/") or ref.startswith("docker/")
        if ref.startswith("./"):
            continue
        if owner and repo_owner and owner.lower() == repo_owner.lower():
            continue  # first-party
        if SHA_RE.match(pin):
            out.append(finding("ACT003", "info",
                               "third-party action SHA-pinned (good)", loc,
                               "%s@%s" % (ref, pin)))
        else:
            mutable = not re.match(r"^v?\d+(\.\d+)*$", pin)
            sev = "high" if mutable else "medium"
            rid = "ACT002" if mutable else "ACT001"
            title = ("third-party action pinned to mutable tag @%s" % pin
                     if mutable else
                     "third-party action not pinned to a commit SHA")
            out.append(finding(rid, sev, title, loc,
                               "%s@%s — pin to a full commit SHA." % (ref, pin)))

    # untrusted input into run:
    if re.search(r"run:\s*[^\n]*\$\{\{\s*github\.event\.(comment|issue|review|discussion)",
                 text):
        out.append(finding(
            "SHL001", "high", "untrusted event input interpolated into run:", path,
            "github.event.comment/issue/review/discussion text is attacker "
            "controlled; never interpolate it into a shell command."))

    if re.search(r"--history-file", text):
        out.append(finding("BASH01", "low",
                           "bash started with unbounded history file", path,
                           "History file lets attacker-run commands persist into "
                           "logs; pass --history-file /dev/null or don't source."))

    if wf_run_secret:
        out.append(finding(
            "WFR001", "high",
            "workflow_run trigger combined with secrets", path,
            "A workflow_run-triggered job that uses secrets.* runs with the "
            "default branch token — verify nothing attacker-controlled reaches it."))

    if not has_top_permissions:
        out.append(finding(
            "PERM001", "medium", "no top-level permissions: block", path,
            "Add a minimal top-level `permissions: {}` and grant per-job; "
            "otherwise jobs inherit the token's default permissions."))


def _first_level_keys(text):
    return [m.group(1) for m in re.finditer(r"^([A-Za-z_][\w-]*):", text, re.M)]


def _extract_job_text(text, job_name):
    """Best-effort: text of the job block (indented under `jobs:`)."""
    m = re.search(r"^  %s:\n" % re.escape(job_name), text, re.M)
    if not m:
        return ""
    start = m.start()
    rest = text[m.end():]
    nxt = re.search(r"^  [A-Za-z_][\w-]*:\n", rest, re.M)
    return text[start:start + m.end() + (nxt.start() if nxt else len(rest))]


# --------------------------------------------------------------------------
# GitLab CI (regex heuristics; YAML structure optional)
# --------------------------------------------------------------------------

def audit_gitlab(path, out):
    text = path.read_text(encoding="utf-8", errors="replace")
    if not re.search(r"include:", text):
        # external project with remote YAML: flag when jobs also exist
        if re.search(r"^\w[\w-]*:\s*$", text, re.M) and \
           re.search(r"script:", text):
            out.append(finding(
                "GL001", "medium",
                "GitLab CI has jobs but no include: block", path,
                "If this file is loaded from an external project "
                "(include: project/remote), the external YAML fully controls "
                "your pipelines. Vendor it or pin the remote source."))
    if re.search(r"merge_request_event|\bfork\b", text):
        out.append(finding(
            "GL002", "low", "rules mention merge_request_event/fork", path,
            "Jobs triggered from forks run untrusted code — verify no secrets "
            "or protected variables are exposed to those jobs."))
    if re.search(r"variables:\s*\n(?:[ \t]*[\w-]+:\s*)?[^\n]*\$?(CI_)?(SECRET|TOKEN|PASSWORD)",
                 text, re.I) and "script:" in text:
        out.append(finding(
            "GL003", "medium", "secret-looking value passed as job variable", path,
            "Passing secrets via job variables leaks them into job metadata; "
            "prefer masked/protected CI variables scoped to the job."))


# --------------------------------------------------------------------------
# Jenkinsfile (line-based Groovy heuristics)
# --------------------------------------------------------------------------

def audit_jenkins(path, out):
    for i, line in enumerate(path.read_text(
            encoding="utf-8", errors="replace").splitlines(), 1):
        s = line.strip()
        if re.search(r"\bsh\s*[\(']", s) or re.search(r"\bbat\s*[\(']", s):
            if "credentials(" in s:
                out.append(finding(
                    "JK001", "high", "credentials() bound in a shell step",
                    "%s:%d" % (path, i),
                    "Credential binding in a sh/bat step exposes the value to "
                    "anything the step runs; use withCredentials + env binding."))
        if re.search(r"\$\{\{?\s*GIT_", s) or "checkout(" in s and "script" not in s:
            out.append(finding(
                "JK002", "medium", "checkout from non-job SCM source",
                "%s:%d" % (path, i),
                "Checking out a SCM other than the job's own source lets that "
                "repo control the pipeline; review the source and ref."))


# --------------------------------------------------------------------------

def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="ci-config-audit",
        description="Read-only audit of CI/CD config (GitHub Actions, GitLab "
                    "CI, Jenkinsfiles) for dangerous patterns. Defensive only; "
                    "never executes or fetches anything it scans.")
    ap.add_argument("--path", default=".",
                    help="repo root or workflow dir (default: .)")
    ap.add_argument("--repo-owner", default="",
                    help="GitHub org/user that owns first-party actions "
                         "(they are exempt from pinning rules)")
    ap.add_argument("--json", metavar="FILE", help="write JSON report here")
    ap.add_argument("--fail-on", choices=["low", "medium", "high", "critical"],
                    default="low",
                    help="exit 1 only if a finding at/above this severity "
                         "(default: low)")
    ap.add_argument("--strict", action="store_true",
                    help="exit 1 if any finding at all (ignores --fail-on)")
    args = ap.parse_args(argv)

    root = Path(args.path)
    if not root.exists():
        print("error: path not found: %s" % root, file=sys.stderr)
        return 2

    out = []
    scanned = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        parts = set(p.parts)
        if ".git" in parts:
            continue
        if p.name in (".gitlab-ci.yml",) and p.parent == root:
            scanned.append(p)
            audit_gitlab(p, out)
        elif "workflows" in parts and p.suffix in (".yml", ".yaml"):
            scanned.append(p)
            audit_github(p, args.repo_owner, out)
        elif p.name.startswith("Jenkinsfile") or p.suffix == ".jenkins":
            scanned.append(p)
            audit_jenkins(p, out)

    sev_rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    threshold = 0 if args.strict else sev_rank[args.fail_on]

    print("ci-config-audit: %d file(s) scanned, %d finding(s)"
          % (len(scanned), len(out)))
    for f in out:
        print("[%s] %-7s %s — %s" % (f["severity"].upper(), f["rule"],
                                     f["location"], f["title"]))
        print("    %s" % f["detail"])

    if args.json:
        try:
            Path(args.json).write_text(json.dumps(
                {"scanned": [str(s) for s in scanned], "findings": out},
                indent=2), encoding="utf-8")
        except OSError as e:
            print("warning: could not write JSON: %s" % e, file=sys.stderr)

    hit = any(sev_rank[f["severity"]] >= threshold and f["severity"] != "info"
              for f in out) if not args.strict else bool(out)
    return 1 if hit else 0


if __name__ == "__main__":
    sys.exit(main())