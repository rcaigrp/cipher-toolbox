#!/usr/bin/env python3
"""ci-config-audit — read-only audit of CI/CD pipeline configuration for
dangerous patterns (supply-chain / credential-theft risk classes).

Scans:
  * GitHub Actions workflows  (any */workflows/*.yml|*.yaml, typically
    .github/workflows/)
  * GitLab CI                 (<repo-root>/.gitlab-ci.yml)
  * Jenkinsfiles              (Jenkinsfile*, *.jenkins — line heuristics)

GitHub rules:
  PRT001  pull_request_target + checkout of the PR head (ref: github.event.
         pull_request...) — the classic PR supply-chain footgun
  PRT002  pull_request_target job with access: write
  PRT003  pull_request_target workflow references secrets.*
  ACT001  third-party action pinned to a mutable tag (e.g. @v3, @main)
  ACT002  third-party action not pinned to a commit SHA (branch or major tag)
  ACT003  third-party action pinned to a full commit SHA (informational)
  RUN001  self-hosted runner under a pull_request* trigger
  WFR001  workflow_run trigger combined with secrets.* in the same file
  SHL001  untrusted event input (github.event.comment/issue/review/
         discussion) interpolated into a run: step
  BASH01  bash started with an unbounded history file
  PERM001 no top-level permissions: block (token gets default permissions)

GitLab rules:
  GL001   jobs defined but no include: block (remote/external YAML control)
  GL002   rules mention merge_request_event/fork (untrusted-code jobs)
  GL003   secret-looking value passed as a job variable

Jenkins rules (line-based Groovy heuristics):
  JK001   credentials(...) bound inside a sh/bat step line
  JK002   checkout( referencing a non-local $GIT_* variable

Read-only: never executes, fetches, or modifies anything it scans.
Exit codes: 0 = no findings (or only info), 1 = findings, 2 = error.
"""

import argparse
import json
import re
import sys
from pathlib import Path

SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

ACTION_LINE_RE = re.compile(
    r"^\s*(?P<line>[^\n#]*?)uses:\s*(?P<ref>[A-Za-z0-9._/-]+)@(?P<pin>\S+)\s*$",
    re.MULTILINE)
SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")


def finding(rule, severity, title, location, detail):
    return {"rule": rule, "severity": severity, "title": title,
            "location": str(location), "detail": detail}


# --------------------------------------------------------------------------
# Minimal YAML subset parser (stdlib fallback when PyYAML is absent)
# --------------------------------------------------------------------------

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
    """Tiny indentation-based YAML subset parser: nested mappings, block
    sequences (of scalars or single-line maps), scalars. No anchors, flow
    collections or multi-line scalars — enough for the structural checks
    here, so the tool runs on a stock Python 3 install."""
    root = {}
    stack = [(-1, root)]  # (indent, container)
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
            if isinstance(parent, list):
                if ":" in item and not item.startswith(('"', "'")):
                    sub = {}
                    k, _, v = item.partition(":")
                    sub[k.strip()] = _scalar(v) if v.strip() else {}
                    parent.append(sub)
                    stack.append((indent, sub))
                else:
                    parent.append(_scalar(item))
            continue
        m = re.match(r"^([A-Za-z0-9_./'-]+):(.*)$", content)
        if not m or not isinstance(parent, dict):
            continue
        key, rest = m.group(1).strip("\"'"), m.group(2)
        if rest.strip() == "":
            nxt = lines[i] if i < len(lines) else ""
            is_list = nxt.strip().startswith("- ") if nxt.strip() else False
            child = [] if is_list else {}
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
            return yaml.safe_load(text)
        except Exception:
            return parse_simple_yaml(text)
    except ModuleNotFoundError:
        return parse_simple_yaml(text)


def _trigger_names(on_node):
    if isinstance(on_node, dict):
        return {str(k) for k in on_node}
    if isinstance(on_node, list):
        return {str(x) for x in on_node}
    return set()


def _extract_job_text(text, job_name):
    """Best-effort text of one job block (2-space-indented under `jobs:`)."""
    m = re.search(r"^  %s:\s*$" % re.escape(job_name), text, re.M)
    if not m:
        return ""
    start = m.start()
    rest = text[m.end():]
    nxt = re.search(r"^  [A-Za-z_][\w-]*:\s*$", rest, re.M)
    end = m.end() + (nxt.start() if nxt else len(rest))
    return text[start:end]


# --------------------------------------------------------------------------
# GitHub Actions
# --------------------------------------------------------------------------

def audit_github(path, repo_owner, out):
    text = path.read_text(encoding="utf-8", errors="replace")
    data = parse_yaml(path)
    if not isinstance(data, dict):
        out.append(finding("PARSE", "info", "workflow not parsed", path,
                           "File did not parse as a mapping; text rules "
                           "(actions pinning, shell interpolation) still ran."))
        data = {}

    on_node = data.get("on", data.get(True, data.get("true")))
    triggers = _trigger_names(on_node)
    jobs = data.get("jobs") if isinstance(data.get("jobs"), dict) else {}
    prt_jobs = [(n, b) for n, b in jobs.items()
                if "pull_request_target" in triggers or "pull_request" in triggers]

    for jname, _ in prt_jobs:
        jtext = _extract_job_text(text, jname)
        if "pull_request_target" in triggers:
            if re.search(r"actions/checkout", jtext) and re.search(
                    r"ref:\s*\$\{\{\s*github\.event\.pull_request", jtext):
                out.append(finding(
                    "PRT001", "critical",
                    "pull_request_target checks out the PR head", path,
                    "Job '%s' runs with base-repo privileges but checks out "
                    "attacker-controlled PR code. Use the pull_request "
                    "trigger (read-only token, no secrets) or never execute "
                    "PR code in an elevated context." % jname))
            if re.search(r"access:\s*write", jtext):
                out.append(finding(
                    "PRT002", "critical",
                    "pull_request_target job has write access", path,
                    "Job '%s' combines pull_request_target with "
                    "permissions/access: write." % jname))
            if re.search(r"secrets\.", jtext):
                out.append(finding(
                    "PRT003", "high",
                    "pull_request_target job references secrets", path,
                    "Job '%s' is triggered by pull_request_target and "
                    "references secrets.* — attacker code can run with "
                    "these exposed." % jname))
        if re.search(r"runs-on:[^\n]*self-hosted", jtext):
            out.append(finding(
                "RUN001", "high",
                "self-hosted runner under a pull_request* trigger", path,
                "Job '%s' runs on a self-hosted runner while "
                "%s-triggered — untrusted code executes on persistent "
                "infrastructure shared with other jobs."
                % (jname, "pull_request_target" if "pull_request_target"
                   in triggers else "pull_request")))

    if "workflow_run" in triggers and re.search(r"secrets\.", text):
        out.append(finding(
            "WFR001", "high",
            "workflow_run trigger combined with secrets", path,
            "A workflow_run-triggered job that uses secrets.* runs with the "
            "default-branch token; verify nothing attacker-controlled "
            "(artifacts, env, checkout ref) reaches it."))

    # action pinning (text rules — independent of YAML parsing)
    for m in ACTION_LINE_RE.finditer(text):
        ref, pin = m.group("ref"), m.group("pin")
        if ref.startswith("./"):
            continue
        owner = ref.split("/")[0] if "/" in ref else ""
        if repo_owner and owner and owner.lower() == repo_owner.lower():
            continue  # first-party actions
        line_no = text[:m.start()].count("\n") + 1
        loc = "%s:%d" % (path, line_no)
        if SHA_RE.match(pin):
            out.append(finding("ACT003", "info",
                               "third-party action SHA-pinned (good)", loc,
                               "%s@%s" % (ref, pin)))
            continue
        if re.match(r"^v?\d+(\.\d+)*$", pin):
            out.append(finding(
                "ACT002", "medium",
                "third-party action pinned to a floating major tag", loc,
                "%s@%s — a floating tag can be re-pointed by the author; "
                "pin to a full commit SHA." % (ref, pin)))
        else:
            out.append(finding(
                "ACT001", "high",
                "third-party action pinned to a mutable ref @%s" % pin, loc,
                "%s@%s is a branch or moving tag — anyone who compromises "
                "the action repo controls your pipeline on the next run. "
                "Pin to a full commit SHA." % (ref, pin)))

    if re.search(r"run:\s*[^\n]*\$\{\{\s*github\.event\."
                 r"(comment|issue|review|discussion|pages|body)", text):
        out.append(finding(
            "SHL001", "high",
            "untrusted event input interpolated into a run: step", path,
            "github.event.comment/issue/review/discussion text is "
            "attacker-controlled; never interpolate it into a shell command "
            "(script injection). Pass it via env: instead."))

    if re.search(r"--history-file", text):
        out.append(finding(
            "BASH01", "low", "bash started with an unbounded history file",
            path,
            "A history file lets attacker-run commands persist into job "
            "logs; use --history-file /dev/null or disable history."))

    if not re.search(r"^permissions:", text, re.M):
        out.append(finding(
            "PERM001", "medium", "no top-level permissions: block", path,
            "Add a minimal top-level `permissions: {}` and grant per-job; "
            "otherwise jobs inherit the token's default (often write) "
            "permissions."))


# --------------------------------------------------------------------------
# GitLab CI (heuristic text rules)
# --------------------------------------------------------------------------

def audit_gitlab(path, out):
    text = path.read_text(encoding="utf-8", errors="replace")
    if not re.search(r"include:", text) and re.search(r"script:", text):
        out.append(finding(
            "GL001", "medium",
            "GitLab CI defines jobs but has no include: block", path,
            "If this file is loaded from an external/remote project, that "
            "source fully controls your pipelines. Vendor the YAML or pin "
            "the remote source."))
    if re.search(r"merge_request_event|\bfork\b", text):
        out.append(finding(
            "GL002", "low", "rules mention merge_request_event/fork", path,
            "Jobs triggered from forks run untrusted code — verify no "
            "secrets or protected variables are exposed to those jobs."))
    if re.search(r"(SECRET|TOKEN|PASSWORD)\w*\s*[:=]", text, re.I) \
            and re.search(r"variables:", text):
        out.append(finding(
            "GL003", "medium", "secret-looking value in job variables", path,
            "Passing secrets via job variables can leak them into job "
            "metadata; prefer masked/protected CI variables scoped to the "
            "job."))


# --------------------------------------------------------------------------
# Jenkinsfile (line-based Groovy heuristics)
# --------------------------------------------------------------------------

def audit_jenkins(path, out):
    for i, line in enumerate(path.read_text(
            encoding="utf-8", errors="replace").splitlines(), 1):
        s = line.strip()
        loc = "%s:%d" % (path, i)
        if (re.search(r"\b(sh|bat)\s*[\({'\"]", s)
                and re.search(r"credentials\s*[:(]", s)):
            out.append(finding(
                "JK001", "high", "credentials() bound inside a shell step",
                loc,
                "Credential binding in a sh/bat step exposes the value to "
                "anything the step runs; use withCredentials { } around the "
                "step and bind to env instead."))
        if "checkout(" in s and re.search(r"\$GIT_\w+", s):
            out.append(finding(
                "JK002", "medium",
                "checkout() driven by a $GIT_* variable", loc,
                "Checking out a SCM from a variable lets that source "
                "control the pipeline; pin the URL and ref."))


# --------------------------------------------------------------------------

def p_name_is_gitlab_ci(p):
    return p.name == ".gitlab-ci.yml"


def audit_path(root, repo_owner):
    out, scanned = [], []
    if root.is_file():  # single-file mode: audit it regardless of name
        scanned.append(root)
        if p_name_is_gitlab_ci(root):
            audit_gitlab(root, out)
        elif "workflows" in root.parts and root.suffix in (".yml", ".yaml"):
            audit_github(root, repo_owner, out)
        elif (root.name.startswith("Jenkinsfile") or root.suffix == ".jenkins"
              or root.name == ".gitlab-ci.yml"):
            audit_jenkins(root, out)
        else:
            audit_github(root, repo_owner, out)  # best effort
        return scanned, out
    for p in sorted(root.rglob("*")):
        if not p.is_file() or ".git" in p.parts:
            continue
        if p.name == ".gitlab-ci.yml" and p.parent == root:
            scanned.append(p)
            audit_gitlab(p, out)
        elif "workflows" in p.parts and p.suffix in (".yml", ".yaml"):
            scanned.append(p)
            audit_github(p, repo_owner, out)
        elif (p.name.startswith("Jenkinsfile") or p.suffix == ".jenkins"
              or p.name == ".gitlab-ci.yml"):
            scanned.append(p)
            audit_jenkins(p, out)
    return scanned, out


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="ci-config-audit",
        description="Read-only audit of CI/CD config (GitHub Actions, "
                    "GitLab CI, Jenkinsfiles) for dangerous patterns. "
                    "Defensive only; never executes or fetches anything "
                    "it scans.")
    ap.add_argument("--path", default=".",
                    help="repo root to scan (default: .)")
    ap.add_argument("--repo-owner", default="",
                    help="GitHub org/user owning first-party actions "
                         "(exempt from pinning rules)")
    ap.add_argument("--json", metavar="FILE", help="write JSON report here")
    ap.add_argument("--fail-on",
                    choices=["low", "medium", "high", "critical"],
                    default="low",
                    help="exit 1 only on findings at/above this severity "
                         "(default: low; info never fails the run)")
    ap.add_argument("--strict", action="store_true",
                    help="exit 1 if there is any finding at all")
    args = ap.parse_args(argv)

    root = Path(args.path)
    if not root.exists():
        print("error: path not found: %s" % root, file=sys.stderr)
        return 2

    scanned, out = audit_path(root, args.repo_owner)

    print("ci-config-audit: %d file(s) scanned, %d finding(s)"
          % (len(scanned), len(out)))
    for f in sorted(out, key=lambda f: -SEV_RANK[f["severity"]]):
        print("[%s] %-7s %s - %s" % (f["severity"].upper(), f["rule"],
                                     f["location"], f["title"]))
        print("    %s" % f["detail"])

    if args.json:
        try:
            Path(args.json).write_text(json.dumps(
                {"scanned": [str(s) for s in scanned], "findings": out},
                indent=2), encoding="utf-8")
        except OSError as e:
            print("warning: could not write JSON: %s" % e, file=sys.stderr)

    if args.strict:
        return 1 if out else 0
    threshold = SEV_RANK[args.fail_on]
    return 1 if any(SEV_RANK[f["severity"]] >= threshold for f in out) else 0


if __name__ == "__main__":
    sys.exit(main())