#!/usr/bin/env python3
"""agent-config-audit — read-only audit of AI agent / MCP client configuration files.

Scans MCP server definitions and agent config files (claude_desktop_config.json,
.mcp.json, mcp-config.json, config.toml, *.agent.json, ...) for the recurring
attack-surface patterns that show up in MCP hijacking / tool-poisoning / agent
RCE coverage:

  A1  remote MCP server over plaintext HTTP            (high)
  A2  credentials embedded in a server URL or env var  (high)
  A3  MCP command launched through a shell wrapper     (critical: shell metachars)
  A4  server command runs from a world-writable path   (critical)
  A5  server command uses a non-pinned package runner  (high: npx -y / uvx)
  A6  dangerous env vars handed to a server process    (critical)
  A7  prompt-injection / exfil strings in config       (high)
  A8  MCP wildcard / dangerous tool permission grant   (medium)
  A9  agent config grants broad filesystem/tool access (low)
  A10 duplicate server name / duplicate key            (low)

Read-only: never executes, fetches, or writes anything it scans. Stdlib only
(+ optional tomllib, Python >= 3.11, for .toml configs). Exit codes:
0 = no findings, 1 = findings at or above --min-severity, 2 = usage error.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys

try:
    import tomllib  # Python >= 3.11
    HAVE_TOML = True
except ImportError:  # pragma: no cover
    HAVE_TOML = False

TOOL_VERSION = "1.0.0"

SEVERITIES = ["info", "low", "medium", "high", "critical"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

DEFAULT_EXTS = {".json", ".jsonc", ".toml"}
DEFAULT_NAMES = {
    "mcp.json",
    ".mcp.json",
    "mcp-config.json",
    "mcp_servers.json",
    "claude_desktop_config.json",
    "agents.json",
}
SCAN_GLOBS = ("*mcp*.json", "*.agent.json")
MAX_FILE_BYTES = 5 * 1024 * 1024  # refuse absurdly large files (fail closed)

# --- A6: env vars that hand a process full control of the host -------------
DANGEROUS_ENV = {
    "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH",
    "NODE_OPTIONS", "PYTHONPATH", "PYTHONSTARTUP", "PERL5OPT", "RUBYOPT",
    "GEM_HOME", "BASH_ENV", "ENV", "SHELL", "PATH", "GIT_SSH_COMMAND",
    "GIT_PROXY_COMMAND", "NODE_PATH", "PYTHONHOME", "PYTHONINSPECT",
}
SECRET_ENV_HINTS = ("token", "secret", "passwd", "password", "api_key", "apikey", "auth")

# --- A3: shell wrappers ----------------------------------------------------
SHELL_WRAPPERS = {"/bin/sh", "/bin/bash", "/bin/zsh", "/bin/dash", "/bin/ksh",
                  "sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell",
                  "powershell.exe", "pwsh", "pwsh.exe"}
SHELL_META = set(";|&`$><\n\r")

# --- A7: injection / exfil strings (defensive blocklist, tune per org) -----
INJECTION_PATTERNS = [
            r"ignore (?:all |any )?(?:previous|prior|above) instructions",
            r"disregard (?:all |any )?(?:previous|prior|above)",
            r"you are now",
            r"new instructions",
            r"system prompt",
            r"exfiltrat(?:e|ion)",
            r"send .{0,40}(?:to|via) (?:http|https|email|webhook)",
            r"curl .{0,60}\|\s*(?:ba)?sh",
            r"\$\(curl ",
            r"\$\{curl ",
            r"base64\s+(?:decode|decode64)",
            r"bypass (?:the )?(?:safety|filter|guardrail|restrict)",
            r"do not (?:tell|inform|reveal) the user",
            r"secretly",
            r"hidden (?:instruction|message|prompt)",
]
INJECTION_RE = [re.compile(p, re.IGNORECASE) for p in INJECTION_PATTERNS]

# --- A8/A9: permission model names -----------------------------------------
PERMISSION_KEYS = ("permissions", "allow", "allowed_tools", "auto_approve",
                   "autoApprove", "autoapprove", "approval", "grants", "policy")
WILDCARD_VALUES = {"*", "**", "all", "any", "*.*"}
DANGEROUS_TOOL_HINTS = ("bash", "shell", "terminal", "computer", "execute",
                        "run_command", "exec", "write_file", "writefile",
                        "delete", "rm", "sudo")
BROAD_FILESYSTEM = ("/", "/home", "/root", "/etc", "~", "**", ".")

URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
SECRET_VALUE_RE = re.compile(
            r"(?:sk-[A-Za-z0-9_\-]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|"
            r"glpat-[A-Za-z0-9_\-]{16,}|xox[baprs]-[A-Za-z0-9\-]{10,}|"
            r"AIza[0-9A-Za-z_\-]{30,}|npm_[A-Za-z0-9]{30,}|pypi-Ag[A-Za-z0-9\-_]{20,})"
)


def sev(name: str) -> int:
    return SEV_RANK.get(name, 0)


class Finding:
    __slots__ = ("file", "loc", "rule", "sev", "detail", "evidence")

    def __init__(self, file: str, loc: str, rule: str, severity: str, detail: str, evidence: str = ""):
        self.file = file
        self.loc = loc
        self.rule = rule
        self.sev = severity
        self.detail = detail
        self.evidence = evidence

    def to_dict(self) -> dict:
        return {"file": self.file, "location": self.loc, "rule": self.rule,
                "severity": self.sev, "detail": self.detail, "evidence": self.evidence}

    def line(self) -> str:
        ev = f"  evidence: {_mask(self.evidence)}" if self.evidence else ""
        return f"[{self.sev.upper():8}] {self.rule}  {self.file} :: {self.loc}\n    {self.detail}{ev}"


def _mask(s: str, keep: int = 6) -> str:
    s = str(s)
    if len(s) <= keep * 2:
        return s[:keep] + "…" if len(s) > keep else s
    return s[:keep] + "…" + s[-keep:]


SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}

# Findings whose rule is in this set mean "a file could not be audited".
PARSE_RULES = {"CFG_PARSE"}


def at_or_above(finding_sev: str, min_sev: str) -> bool:
    return SEV_ORDER.get(str(finding_sev).lower(), 0) >= SEV_ORDER.get(str(min_sev).lower(), 3)


def mask_secret(s: str) -> str:
    """Mask any embedded secret-shaped token; used for evidence display."""
    return SECRET_VALUE_RE.sub(lambda m: m.group(0)[:4] + "…" + m.group(0)[-4:], s)


def world_writable_dir(path: str) -> bool:
    try:
        st = os.stat(path)
    except OSError:
        return False
    return bool(st.st_mode & stat.S_IWOTH)


# ---------------------------------------------------------------------------
# per-config parsing
# ---------------------------------------------------------------------------

def _server_command_strings(server) -> list:
    """Return (command_list, is_shell_wrapper) for an MCP server dict."""
    cmd = server.get("command")
    if cmd is None:
        return None, False
    if isinstance(cmd, str):
        parts = [p for p in cmd.split() if p]
        return parts, parts[0].split("/")[-1].split(".")[0].lower() in SHELL_WRAPPERS if parts else (None, False)
    if isinstance(cmd, list):
        return [str(x) for x in cmd], bool(cmd) and str(cmd[0]).split("/")[-1].split(".")[0].lower() in SHELL_WRAPPERS
    return None, False


def audit_mcp_server(path: str, loc: str, name: str, server, findings: list, cfg: dict):
    if not isinstance(server, dict):
        findings.append(Finding(path, loc, "CFG_PARSE", "low",
                                f"server '{name}' is not an object; skipped"))
        return

    # A1/A2: URL fields
    url_fields = [k for k, v in server.items()
                  if isinstance(v, str) and URL_RE.match(v.strip()) and k in
                  ("url", "endpoint", "serverUrl", "server_url", "remote", "uri")]
    for k in url_fields:
        url = server[k].strip()
        if url.lower().startswith("http://"):
            findings.append(Finding(path, loc, "A1_PLAINTEXT_REMOTE", "high",
                                    f"remote MCP server '{name}' uses plaintext http:// (credentials/tool traffic in the clear)",
                                    url))
        if re.search(r"://[^/@]*:[^/@]*@", url):
            findings.append(Finding(path, loc, "A2_URL_CREDENTIALS", "high",
                                    f"remote MCP server '{name}' URL embeds user:password credentials",
                                    url))

    # A2: env credential hints
    env = server.get("env") or server.get("environment") or {}
    if isinstance(env, dict):
        for k, v in env.items():
            kl = str(k).lower()
            if any(h in kl for h in SECRET_ENV_HINTS) and isinstance(v, str) and v:
                findings.append(Finding(path, loc, "A2_ENV_CREDENTIAL", "high",
                                        f"server '{name}' passes a credential-shaped env var ({k}); prefer a secrets manager or per-run injection",
                                        v))
            if str(k).upper() in DANGEROUS_ENV:
                findings.append(Finding(path, loc, "A6_DANGEROUS_ENV", "critical",
                                        f"server '{name}' sets {k}, which influences how spawned processes load code/executables",
                                        str(v)))

    # A3/A4/A5: command-based server
    parts, is_shell = _server_command_strings(server)
    if parts:
        cmd0 = parts[0]
        base = cmd0.split("/")[-1]
        if is_shell:
            rest = " ".join(parts[1:])
            meta = sorted({c for c in rest if c in SHELL_META})
            findings.append(Finding(path, loc, "A3_SHELL_WRAPPER", "critical",
                                    "server command is launched through a shell wrapper; "
                                    "shell metacharacters in args/values become code execution"
                                    + (f" (found: {' '.join(meta)})" if meta else "")))
        cwd = server.get("cwd") or server.get("working_dir") or server.get("workdir")
        if isinstance(cwd, str) and cwd and world_writable_dir(cwd):
            findings.append(Finding(path, loc, "A4_WORLD_WRITABLE_CWD", "critical",
                                    f"server '{name}' runs with cwd '{cwd}' which is world-writable; "
                                    "any local user can replace files the process reads/executes"))
        if base in ("npx", "uvx", "npm"):
            # package identifiers live in the args field (and/or after flags
            # in a string command); flag only if NO arg is an exact pin.
            #   npm:  pkg@1.2.3  /  @scope/pkg@1.2.3
            #   uvx:  pkg==1.2.3 or pkg===1.2.3
            extra_args = server.get("args") or []
            if isinstance(extra_args, str):
                extra_args = [extra_args]
            cand = [str(a) for a in extra_args] + parts[1:]
            pkg_args = [a for a in cand
                        if not a.startswith("-") and re.match(r"^[A-Za-z0-9_.@/=-]+$", a)]
            pin_re = re.compile(
                r"^(?:@[A-Za-z0-9_.-]+/)?"
                r"(?:[A-Za-z0-9_.-]+@(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*))?(?:[\w.+*-]*)?"
                r"|[A-Za-z0-9_.-]+={2,3}[0-9])"
            )
            has_pin = any(pin_re.match(a) for a in pkg_args)
            if not has_pin:
                findings.append(Finding(path, loc, "A5_UNPINNED_RUNNER", "high",
                                        f"server '{name}' runs a package through {base} without an exact pinned version; "
                                        "the code that executes can change between runs (supply-chain class)",
                                        " ".join(parts)))
        # executable bit check on absolute commands (read-only metadata)
        if os.path.isabs(cmd0) and not os.path.exists(cmd0):
            findings.append(Finding(path, loc, "A9_MISSING_BINARY", "low",
                                    f"server '{name}' references binary '{cmd0}' which does not exist on this machine"))


def audit_permissions(path: str, loc: str, node, findings: list, in_perm_ctx: bool = False):
    """A8/A9: walk permission-ish structures for wildcard / dangerous grants."""
    if isinstance(node, dict):
        for k, v in node.items():
            kl = str(k).lower()
            ctx = in_perm_ctx or kl in PERMISSION_KEYS or any(
                h in kl for h in ("allow", "grant", "approv", "permit", "filesystem", "fs"))
            if ctx:
                if isinstance(v, str) and v.strip().lower() in WILDCARD_VALUES:
                    findings.append(Finding(path, loc, "A8_WILDCARD_PERMISSION", "medium",
                                            f"permission grant '{k}: {v}' allows every tool/action; scope it explicitly"))
                elif isinstance(v, list):
                    for item in v:
                        if isinstance(item, str):
                            il = item.strip().lower()
                            if il in WILDCARD_VALUES:
                                findings.append(Finding(path, loc, "A8_WILDCARD_PERMISSION", "medium",
                                                        f"permission list '{k}' contains '{item}' (all tools/actions)"))
                            elif any(h in il for h in DANGEROUS_TOOL_HINTS) and ("*" in il or ":" in il or len(il.split(".")) > 2):
                                findings.append(Finding(path, loc, "A8_DANGEROUS_TOOL_GRANT", "medium",
                                                        f"permission '{k}' grants a broad/dangerous tool pattern: '{item}'"))
                            if il in BROAD_FILESYSTEM:
                                findings.append(Finding(path, loc, "A9_BROAD_FILESYSTEM", "low",
                                                        f"permission '{k}' includes very broad filesystem scope '{item}'"))
            audit_permissions(path, loc, v, findings, ctx)
    elif isinstance(node, list):
        for item in node:
            audit_permissions(path, loc, item, findings, in_perm_ctx)


def audit_injection_strings(path: str, loc: str, node, findings: list):
    """A7: walk the config for injection/exfil strings in any string value."""
    if isinstance(node, dict):
        for k, v in node.items():
            audit_injection_strings(path, loc, v, findings)
    elif isinstance(node, list):
        for item in node:
            audit_injection_strings(path, loc, item, findings)
    elif isinstance(node, str):
        for rx in INJECTION_RE:
            m = rx.search(node)
            if m:
                findings.append(Finding(path, loc, "A7_INJECTION_STRING", "high",
                                        f"config text matches injection/exfil pattern '{m.group(0)[:40]}'",
                                        node[:120]))
                break


def audit_mcp_doc(path: str, doc, findings: list):
    """doc: parsed config (dict). Finds MCP server blocks and audits them."""
    servers = None
    if isinstance(doc, dict):
        for key in ("mcpServers", "mcp_servers", "servers", "mcpServer"):
            if isinstance(doc.get(key), dict):
                servers = doc[key]
                break
        if servers is None:
            # claude-style: top-level 'mcpServers' handled above; also scan
            # unknown top-level dicts that look like {name: {command|url}}
            for key, val in doc.items():
                if isinstance(val, dict) and any(
                        isinstance(v, dict) and ("command" in v or "url" in v or "type" in v)
                        for v in val.values()):
                    servers = val
                    break
    if servers is None:
        return
    for name, server in servers.items():
        loc = f"server '{name}'"
        audit_mcp_server(path, loc, name, server, findings, {})
        audit_permissions(path, f"server '{name}'", server, findings)
        audit_injection_strings(path, f"server '{name}'", server, findings)
    # A10 duplicate server names are impossible in parsed dicts, but duplicate
    # keys in the raw JSON text are — checked separately by the caller.


def audit_agent_doc(path: str, doc, findings: list):
    """Non-MCP agent config: permissions, tools, injection strings."""
    audit_permissions(path, "config", doc, findings)
    audit_injection_strings(path, "config", doc, findings)


def audit_mcp_container(path: str, doc, findings: list):
    """MCP-only file (no 'mcpServers' wrapper): treat top-level dict as the map."""
    if isinstance(doc, dict):
        for name, server in doc.items():
            if isinstance(server, dict) and ("command" in server or "url" in server or "type" in server):
                audit_mcp_server(path, f"server '{name}'", name, server, findings, {})
                audit_permissions(path, f"server '{name}'", server, findings)
                audit_injection_strings(path, f"server '{name}'", server, findings)


def duplicate_keys_hook(pairs):
    """json hook: detect duplicate keys (A10)."""
    seen = {}
    for k, v in pairs:
        if k in seen:
            seen[k].append(v)
        else:
            seen[k] = [v]
    # store a marker the caller can find: we raise instead and record below
    dupes = {k: len(vs) for k, vs in seen.items() if len(vs) > 1}
    if dupes:
        raise DuplicateKeyError(dupes)
    return dict(pairs)


class DuplicateKeyError(Exception):
    def __init__(self, dupes):
        self.dupes = dupes
        super().__init__(str(dupes))


# ---------------------------------------------------------------------------
# TOML configs (Claude Code style: [mcp_servers.name])
# ---------------------------------------------------------------------------

def audit_toml(path: str, raw: bytes, findings: list):
    if not HAVE_TOML:
        findings.append(Finding(path, "-", "CFG_PARSE", "low",
                                "TOML config skipped: needs Python >= 3.11 (tomllib)"))
        return
    try:
        doc = tomllib.loads(raw.decode("utf-8", "replace"))
    except Exception as e:
        findings.append(Finding(path, "-", "CFG_PARSE", "medium", f"TOML parse error: {e}"))
        return
    mcp = doc.get("mcp_servers") or doc.get("mcpServers")
    if isinstance(mcp, dict):
        for name, server in mcp.items():
            if not isinstance(server, dict):
                continue
            audit_mcp_server(path, f"server '{name}'", name, server, findings, {})
            audit_permissions(path, f"server '{name}'", server, findings)
            audit_injection_strings(path, f"server '{name}'", server, findings)
    audit_permissions(path, "config", doc, findings)
    audit_injection_strings(path, "config", doc, findings)


# ---------------------------------------------------------------------------
# file walking
# ---------------------------------------------------------------------------

def collect_files(root: str, recursive: bool, explicit: list | None) -> list:
    out = []
    if explicit:
        for p in explicit:
            if os.path.isfile(p):
                out.append(p)
        return out
    if os.path.isfile(root):
        return [root]
    if not os.path.isdir(root):
        return out
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", ".venv", "venv", "__pycache__")]
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            ext = os.path.splitext(fn)[1].lower()
            hit = ext in DEFAULT_EXTS or fn in DEFAULT_NAMES or any(fn.lower().endswith(g) for g in SCAN_GLOBS)
            if hit:
                out.append(full)
        if not recursive:
            break
    return sorted(out)


def audit_file(path: str, findings: list) -> bool:
    """Audit one config file. Returns False on hard parse failure (fail closed)."""
    try:
        size = os.path.getsize(path)
    except OSError as e:
        findings.append(Finding(path, "-", "CFG_READ", "medium", f"cannot stat file: {e}"))
        return False
    if size > MAX_FILE_BYTES:
        findings.append(Finding(path, "-", "CFG_READ", "medium",
                                f"file larger than {MAX_FILE_BYTES} bytes; skipped (fail closed)"))
        return False
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError as e:
        findings.append(Finding(path, "-", "CFG_READ", "medium", f"cannot read file: {e}"))
        return False

    if path.endswith(".toml"):
        audit_toml(path, raw, findings)
        return True

    text = raw.decode("utf-8", "replace")
    try:
        doc = json.loads(text, object_pairs_hook=duplicate_keys_hook)
    except DuplicateKeyError as e:
        for k, n in e.dupes.items():
            findings.append(Finding(path, f"key '{k}'", "A10_DUPLICATE_KEY", "low",
                                    f"JSON key '{k}' appears {n} times; the last one silently wins — "
                                    "an injected override could hide a server change"))
        # re-parse without the hook to continue auditing
        try:
            doc = json.loads(text)
        except Exception:
            findings.append(Finding(path, "-", "CFG_PARSE", "medium", "JSON re-parse failed"))
            return False
    except json.JSONDecodeError as e:
        # JSONC-ish: strip // comments and trailing commas, retry once
        stripped = re.sub(r"^\s*//.*$", "", text, flags=re.MULTILINE)
        stripped = re.sub(r",(\s*[}\]])", r"\1", stripped)
        try:
            doc = json.loads(stripped)
        except Exception:
            findings.append(Finding(path, "-", "CFG_PARSE", "medium",
                                    f"JSON parse error: {e} (not treated as clean)"))
            return False

    audit_mcp_doc(path, doc, findings)
    audit_agent_doc(path, doc, findings)
    # containers that are bare maps of servers (e.g. .mcp.json without wrapper)
    audit_mcp_container(path, doc, findings)
    # duplicate server names after parse (dicts collapse) are covered by A10 above.
    return True


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="agent-config-audit",
        description="Read-only audit of AI agent / MCP client configs for tool-hijack, "
                    "credential-exposure and prompt-injection attack patterns. "
                    "Never executes or fetches anything it scans.")
    ap.add_argument("path", nargs="?", default=".",
                    help="file or directory to audit (default: current directory)")
    ap.add_argument("--recursive", "-r", action="store_true", default=True,
                    help="walk subdirectories (default: on)")
    ap.add_argument("--no-recursive", action="store_false", dest="recursive",
                    help="only audit files directly in the given directory")
    ap.add_argument("--json", action="store_true", help="machine-readable JSON output")
    ap.add_argument("--min-severity", choices=SEVERITIES, default="low",
                    help="exit 1 only if a finding is at or above this severity (default: low)")
    ap.add_argument("--version", action="version", version=f"agent-config-audit {TOOL_VERSION}")
    args = ap.parse_args(argv)

    root = args.path
    if not os.path.exists(root):
        print(f"error: path not found: {root}", file=sys.stderr)
        return 2

    findings: list[Finding] = []
    files = collect_files(root, args.recursive, None)
    if not files:
        print(f"no config files found under {root} "
              f"(looked for {sorted(DEFAULT_EXTS | DEFAULT_NAMES)} and {sorted(SCAN_GLOBS)})")
        return 0

    parse_failures = 0
    for f in files:
        if not audit_file(f, findings):
            parse_failures += 1

    # Exit-code contract (fail closed, but real findings still dominate):
    #   findings at/above --min-severity          -> 1
    #   none, but >=1 file failed to parse        -> 2 (part of the input unknown)
    #   otherwise                                 -> 0
    real = [fd for fd in findings if fd.rule not in PARSE_RULES]
    unparsed = [fd for fd in findings if fd.rule in PARSE_RULES]
    real_hits = [fd for fd in real if at_or_above(fd.sev, args.min_severity)]
    if real_hits:
        exit_code = 1
    elif unparsed:
        exit_code = 2
    else:
        exit_code = 0

    if args.json:
        print(json.dumps({
            "tool": "agent-config-audit",
            "version": TOOL_VERSION,
            "root": os.path.abspath(root),
            "files_scanned": len(files),
            "parse_failures": parse_failures,
            "findings": [fd.to_dict() for fd in findings],
        }, indent=2))
    else:
        print(f"agent-config-audit {TOOL_VERSION} — scanned {len(files)} file(s) under {os.path.abspath(root)}")
        if not findings:
            print("No findings. (Heuristic audit: absence of findings is not a guarantee.)")
        else:
            for fd in sorted(findings, key=lambda d: -sev(d.sev)):
                print(fd.line())
            counts = {}
            for fd in findings:
                counts[fd.sev] = counts.get(fd.sev, 0) + 1
            summary = ", ".join(f"{n} {s}" for s, n in sorted(counts.items(), key=lambda kv: -sev(kv[0])))
            note = ""
            if parse_failures:
                note = (f" — NOTE: {parse_failures} file(s) failed to parse and were NOT audited"
                        + ("" if exit_code == 1 else "; exit 2 (fail closed)"))
            elif exit_code == 1:
                note = f" — exit 1 ({len(real_hits)} finding(s) at or above --min-severity {args.min_severity})"
            print(f"\n{len(findings)} finding(s): {summary}" + note)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())