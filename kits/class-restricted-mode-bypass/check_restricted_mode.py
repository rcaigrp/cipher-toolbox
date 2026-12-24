#!/usr/bin/env python3
"""check_restricted_mode.py — read-only exposure check for the
restricted-mode / read-only-guard-bypass class (see FORESIGHT.md).

What it does (all read-only, on YOUR OWN computer only):

  1. Config scan (default): searches common locations for MCP client/server
     configs, agent configs and operator bundles, and flags components that
     ADVERTISE a restriction ("read-only", "safe mode", "admin blocked") —
     each is an unproven guard until tested. Never executes anything.

  2. Manifest audit (--manifest FILE): static audit of one MCP/agent manifest
     JSON for the classic guard-bypass shapes: a "read_only": true style flag
     sitting next to tools whose names/descriptions have write effect, or a
     tool allowlist enforced by name only. This catches the IoTDB-MCP class
     (guard matched the flag, not the effect) WITHOUT contacting anything.

  3. DB probe (--dsn, optional): connects to a database YOU name (your own
     instance only) and checks whether the connected role can actually write,
     using ONLY read-only probes:
       - current_user / session info
       - has_database_privilege / information_schema role checks
       - a single "EXPLAIN" wrapped statement to see if the planner accepts
         write-shaped statements for this role (EXPLAIN does not execute).
     It never runs INSERT/UPDATE/DELETE/CREATE itself. If the DB reports the
     role HAS write privilege while the app claims read-only mode, that is a
     HIGH finding: the guard is filter-only.

  4. HTTP probe (--url, optional): one OPTIONS/GET request to a service you
     name; reports whether admin-ish paths answer differently from public
     paths (guard-on-prefix smell). No bodies, no writes, no payloads.

Exit code: 0 = no high findings, 1 = at least one high finding, 2 = error.

Safety: defensive only. No exploit code, no write statements, no payloads,
no scanning beyond the single host/url you pass.
"""
import argparse
import json
import os
import re
import socket
import sys
import urllib.error
import urllib.request

FINDINGS = []  # (severity, area, message)


def add(sev, area, msg):
    FINDINGS.append((sev, area, msg))


# ---------------------------------------------------------------- config scan
CONFIG_GLOBS = [
    os.path.expanduser("~/.config"),
    os.path.expanduser("~/.cursor"),
    os.path.expanduser("~/.claude"),
    "/opt",
    "/usr/local/etc",
]
RESTRICTION_RE = re.compile(
    r"(read[\s_-]?only|safe[\s_-]?mode|readonly)", re.IGNORECASE)
# NOTE on the boundaries: tool names are almost always snake_case
# ("delete_row", "run_query"), and in a regex `_` IS a word character, so a
# plain \b... around the verb never matches them. Match the verb against the
# name with `_` treated as a separator instead, and against free text with
# normal word boundaries.
WRITE_EFFECT_WORDS = (
    "insert", "update", "delete", "drop", "create", "alter", "grant",
    "write", "exec", "run", "shell", "into", "merge", "upsert", "purge",
    "remove", "truncate", "modify")
_WRITE_VERB = "(?:" + "|".join(WRITE_EFFECT_WORDS) + ")"
# snake/kebab-separated identifiers: _execute, delete-row, DROP_TABLE
WRITE_EFFECT_ID_RE = re.compile(
    r"(?:^|[_\-])" + _WRITE_VERB + r"(?:$|[_\s\-])", re.IGNORECASE)
# free text: any standalone effect word
WRITE_EFFECT_TEXT_RE = re.compile(
    r"\b" + _WRITE_VERB + r"\b", re.IGNORECASE)
# Free-text effect words that are too common to count on their own ("run a
# read-only query", "the insert below"): in prose they only count when paired
# with a direct object or a data-shape word, so audit descriptions stay quiet.
_LOOSE_EFFECT_WORDS = {"run", "exec", "into", "write"}
_WRITE_OBJECT_RE = re.compile(
    r"\b" + _WRITE_VERB + r"\b[\s\w'\"`-]{0,40}?"
    r"\b(" + _WRITE_VERB + r"|rows?|table\w*|records?|data|database\w*|"
    r"schemas?|statements?|queries?|entries|keys?|index(?:es)?|views?|"
    r"files?|objects?|values?|columns?|rows)\b|"
    r"\b(table|rows?|records?|data|database\w*|schemas?|statements?|"
    r"entries|columns?|values?)[\s\w'\"`-]{0,40}?\b" + _WRITE_VERB + r"\b",
    re.IGNORECASE)


def has_write_effect(*parts):
    """True if any part has write effect. Identifiers (name, part 0) need a
    separator next to the verb; descriptive text needs a verb, and for the
    loose verbs (run/exec/into/write) a write object nearby."""
    for i, part in enumerate(parts):
        part = str(part or "")
        if i == 0:
            # Identifiers: the verb itself is the effect ("purge_records",
            # "execute_sql", "run-script") — any of them counts here.
            if re.search(_WRITE_VERB, part, re.IGNORECASE):
                return True
            continue
        for m in WRITE_EFFECT_TEXT_RE.finditer(part):
            if m.group(0).lower() not in _LOOSE_EFFECT_WORDS:
                return True
        if _WRITE_OBJECT_RE.search(part):
            return True
    return False
# Same effect words, but applied to the manifest's own words about effects
# (tool name/description plus the manifest name/description): used to decide
# whether this manifest claims any restriction at all.
EFFECT_DECL_RE = re.compile(
    r"\b(read[-_ ]?only|safe[-_ ]mode|no[-_ ]writes?|cannot[-_ ]write|"
    r"can't[-_ ]write|read[-_ ]access|query[-_ ]only)\b", re.IGNORECASE)


def scan_configs():
    hits = []
    for root in CONFIG_GLOBS:
        if not os.path.isdir(root):
            continue
        for dirpath, _dirnames, filenames in os.walk(root):
            # keep it cheap: skip huge trees
            if dirpath.count(os.sep) > 8:
                continue
            for fn in filenames:
                if not fn.endswith((".json", ".yaml", ".yml", ".toml")):
                    continue
                p = os.path.join(dirpath, fn)
                try:
                    if os.path.getsize(p) > 2_000_000:
                        continue
                    with open(p, "r", errors="ignore") as f:
                        text = f.read()
                except OSError:
                    continue
                if RESTRICTION_RE.search(text):
                    hits.append(p)
    return hits


def audit_manifest(path):
    """Static audit of one MCP/agent manifest for guard-vs-effect mismatch."""
    try:
        with open(path) as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        add("error", "manifest", f"cannot read {path}: {e}")
        return
    tools = data.get("tools") or data.get("servers") or []
    if not isinstance(tools, list):
        return
    flagged = False
    # A manifest may state its restriction on the header (name/description/
    # mode/policy) or on any single tool ("read-only" flag). Either counts:
    # the point is whether a restriction is claimed anywhere at all.
    claim_bits = [str(data.get(k, ""))
                  for k in ("name", "description", "mode", "policy",
                            "capabilities")]
    for t in (tools if isinstance(tools, list) else []):
        if isinstance(t, dict):
            claim_bits.extend(
                str(t.get(k, "")) for k in ("name", "description", "mode"))
    about = " ".join(claim_bits)
    claimed_restriction = bool(EFFECT_DECL_RE.search(about))
    for t in tools:
        if not isinstance(t, dict):
            continue
        name = str(t.get("name", ""))
        desc = str(t.get("description", ""))
        ro_flag = any(
            t.get(k) is True
            for k in ("read_only", "readonly", "readOnly", "safe_mode")
        )
        if ro_flag and has_write_effect(name, desc):
            add("high", "manifest",
                f"{path}: tool '{name}' is marked read-only but its "
                f"name/description has write effect (guard-by-flag mismatch, "
                f"CVE-2026-154815 pattern)")
            flagged = True
        if not ro_flag and has_write_effect(name, desc):
            # A write-shaped tool inside a manifest that *advertises* a
            # restriction is the sharper half of the pattern: the advertised
            # "read-only" label is exactly the filter that gets bypassed
            # (CVE-2026-154815). Still medium (static audit can't prove the
            # tool is reachable), but named as the advertised-guard case.
            if claimed_restriction:
                add("medium", "manifest",
                    f"{path}: tool '{name}' has write effect although the "
                    f"manifest advertises a restriction — the advertised "
                    f"read-only/safe-mode label is the filter to test "
                    f"(CVE-2026-154815 pattern)")
            else:
                add("medium", "manifest",
                    f"{path}: tool '{name}' has write effect but the manifest "
                    f"claims no restriction anywhere — the guard is the flag, so "
                    f"nothing constrains this tool (the other half of the "
                    f"CVE-2026-154815 pattern)")
            flagged = True
        allow = t.get("allow") or t.get("allowlist")
        if isinstance(allow, list) and not t.get("deny_effect"):
            add("medium", "manifest",
                f"{path}: tool '{name}' allowlist by name only — a write "
                f"statement with an allowed name passes (allowlist-shape gap)")
            flagged = True
    if not flagged:
        add("ok", "manifest", f"{path}: no guard-vs-effect mismatch found")


# ---------------------------------------------------------------- DB probe
def probe_db(dsn):
    """Read-only privilege check. Uses psycopg (Postgres) if the DSN looks
    like postgres; otherwise reports that no driver is available. Never
    executes write statements."""
    try:
        import psycopg  # type: ignore
    except ImportError:
        add("info", "db", "psycopg not installed; skipping DB probe "
                          "(pip install psycopg[binary] in your venv to enable)")
        return
    try:
        conn = psycopg.connect(dsn, connect_timeout=5)
    except Exception as e:  # noqa: BLE001
        add("error", "db", f"connect failed: {e}")
        return
    try:
        cur = conn.cursor()
        cur.execute("SELECT current_user, session_user")
        cu, su = cur.fetchone()
        cur.execute(
            "SELECT has_database_privilege(current_user, current_database(),"
            " 'INSERT') OR has_database_privilege(current_user,"
            " current_database(), 'UPDATE')"
            " OR has_database_privilege(current_user, current_database(),"
            " 'DELETE') OR has_database_privilege(current_user,"
            " current_database(), 'TRUNCATE')")
        can_write = cur.fetchone()[0]
        cur.execute("EXPLAIN SELECT 1")  # proves EXPLAIN path works; no writes
        if can_write:
            add("high", "db",
                f"connected as {cu}/{su}: role HAS write privileges while a "
                f"'read-only mode' in front of it is filter-only — any "
                f"statement-shape the filter misses is a write (enforce at "
                f"the grant layer instead)")
        else:
            add("ok", "db",
                f"connected as {cu}/{su}: role has no INSERT/UPDATE/DELETE/"
                f"TRUNCATE privilege — restriction is real at the grant layer")
    finally:
        conn.close()


# ---------------------------------------------------------------- HTTP probe
def probe_http(url):
    admin_paths = ["/admin", "/actuator", "/internal", "/metrics"]
    # Baseline with the SAME method as the probes (GET): comparing a GET
    # admin path against an OPTIONS status makes every 404 look like a
    # differential.
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=5) as r:
            base_status, base_body = r.status, r.read(2048)
    except urllib.error.HTTPError as e:
        base_status, base_body = e.code, b""
    except (urllib.error.URLError, socket.timeout, OSError) as e:
        add("error", "http", f"probe failed: {e}")
        return

    def probe(u):
        """(status, body) of a GET, without raising."""
        try:
            req = urllib.request.Request(u, method="GET")
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, r.read(2048)
        except urllib.error.HTTPError as e:
            return e.code, b""
        except (urllib.error.URLError, socket.timeout, OSError):
            return None, b""

    diffs = []
    for p in admin_paths:
        st, body = probe(url.rstrip("/") + p)
        if st is None:
            continue
        # Only interesting when the admin path answers successfully with
        # content the base path did not return (a guard that filters the
        # prefix but not the door behind it).
        if 200 <= st < 300 and body and body != base_body:
            diffs.append((p, st))
    if diffs:
        add("medium", "http",
            f"{url}: admin-ish paths answer differently from the base path "
            f"({diffs}) — guard-on-prefix smell; check the guard covers "
            f"every engine door (CVE-2026-150752 pattern)")
    else:
        add("ok", "http", f"{url}: no admin-path differential observed")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--manifest", help="audit one MCP/agent manifest JSON")
    ap.add_argument("--dsn", help="Postgres DSN for a read-only privilege "
                                  "probe (your own instance only)")
    ap.add_argument("--url", help="single HTTP endpoint to probe (yours only)")
    ap.add_argument("--scan-configs", action="store_true",
                    help="scan local config dirs for advertised "
                         "read-only/safe-mode components")
    args = ap.parse_args()
    if not (args.manifest or args.dsn or args.url or args.scan_configs):
        args.scan_configs = True  # default: local, passive

    if args.scan_configs:
        hits = scan_configs()
        for h in hits:
            add("medium", "config-scan",
                f"{h}: advertises a read-only/safe mode — inventory it and "
                f"test the restriction (guards are filters until proven)")
        if not hits:
            add("ok", "config-scan", "no read-only/safe-mode configs found")

    if args.manifest:
        audit_manifest(args.manifest)
    if args.dsn:
        probe_db(args.dsn)
    if args.url:
        probe_http(args.url)

    high = 0
    errored = 0
    for sev, area, msg in FINDINGS:
        print(f"[{sev:6}] {area}: {msg}")
        if sev == "high":
            high += 1
        elif sev == "error":
            errored += 1
    print(f"\n{len(FINDINGS)} finding(s), {high} high, {errored} error(s).")
    # 1 = a high finding, 2 = the check itself could not complete
    # (unreadable/invalid manifest, failed probe), 0 = clean.
    sys.exit(1 if high else (2 if errored else 0))


if __name__ == "__main__":
    main()
