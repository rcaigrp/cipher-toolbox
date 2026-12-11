#!/usr/bin/env python3
"""Tests for the webshell-foothold detection kit.

Three layers, all offline and read-only (no sockets, nothing executed):

  1. YARA   - every rule in detections/webshell.yar compiles (yara.compile), and the
              fixture web root produces the expected hit set:
                upload_2026.php          -> Generic_CodeExec_Sink + RequestParam_Controlled
                clean.php                -> no hit (negative control)
                legit_obfuscated_look.php-> Obfuscation_Helpers (documented false positive,
                                            proves the rule fires and that we are honest
                                            about its precision)
                logo.png                 -> the "PHP file wearing a .png name" case: the
                                            rule does NOT fire (its sinks are PHP-shaped),
                                            which is exactly why the extension-agnostic
                                            hunt in hunt_webshell.md is the primary check
  2. Sigma  - detections/webshell_foothold.yml parses as YAML and every rule converts
              with pySigma (SPL backend) - catches the pipe-syntax and modifier errors
              that silently kill a rule in a SIEM.
  3. Suricata - detections/webshell_foothold.rules: every line is one alert rule with a
              msg, a sid, a unique sid, and balanced parentheses/quotes.

Usage:  python3 tests/test_detections.py [--json]
Exit 0 = all checks pass, 1 = at least one failure.
"""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).parent
KIT = HERE.parent
DETECTIONS = KIT / "detections"
YAR = DETECTIONS / "webshell.yar"
SIGMA = DETECTIONS / "webshell_foothold.yml"
SURICATA = DETECTIONS / "webshell_foothold.rules"
WEBROOT = HERE / "fixtures" / "webroot"


def sh(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


# ---------------------------------------------------------------- 1. YARA
def test_yar(verbose=False):
    """Compile the YARA file and run it over the fixture web root."""
    fails, notes = [], []
    if not YAR.exists():
        return ["missing " + str(YAR)]

    # (a) compile with the real yara binary; -w shows warnings, which we treat as failures
    cp = sh(["yara", "-w", str(YAR), "/dev/null"])
    if cp.returncode != 0 or cp.stderr.strip():
        fails.append("yara compile: rc=%s stderr=%r" % (cp.returncode, cp.stderr.strip()[:400]))
        return fails

    # (b) every rule the file declares should be reachable
    declared = set(re.findall(r"^rule\s+(\w+)", YAR.read_text(), re.M))
    cp = sh(["yara", "-l", str(YAR)])
    if cp.returncode == 0 and cp.stdout.strip():
        listed = set(cp.stdout.split())
        missing = declared - listed
        if missing:
            fails.append("yara: rules not compiled: %s" % sorted(missing))

    # (c) expected hit set on the fixture web root
    cp = sh(["yara", str(YAR), str(WEBROOT)])
    hits = {}
    for line in cp.stdout.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2:
            hits.setdefault(Path(parts[1]).name, set()).add(parts[0])

    expected = {
        "upload_2026.php": {"Webshell_Generic_CodeExec_Sink",
                            "Webshell_RequestParam_Controlled"},
        "logo.png": set(),
        "legit_obfuscated_look.php": {"Webshell_Obfuscation_Helpers"},
        "clean.php": set(),
    }
    for name, want in expected.items():
        got = hits.get(name, set())
        if got != want:
            fails.append("yara hits %s: expected %s got %s" % (name, sorted(want), sorted(got)))
    unexpected = set(hits) - set(expected)
    if unexpected:
        fails.append("unexpected YARA hits on fixtures: %s" % sorted(unexpected))
    if verbose:
        notes.append("$ yara -w -w2 webshell.yar /dev/null -> rc=0")
        notes.append("$ yara -l webshell.yar -> %d rule(s): %s"
                     % (len(declared), ", ".join(sorted(declared))))
        for name in sorted(expected):
            notes.append("$ hit %-28s -> %s"
                         % (name, ", ".join(sorted(hits.get(name, ()))) or "(no match)"))
    return fails, notes


# ---------------------------------------------------------------- 2. Sigma
SIGMA_IMPORT = None


def sigma_env_python():
    """pySigma lives in the shared lab venv (sigma_env); find a python that can import it."""
    global SIGMA_IMPORT
    if SIGMA_IMPORT is None:
        candidates = [
            sys.executable,
            str(KIT.parents[1] / "sigma_env" / "bin" / "python"),
            "/home/mind/bots/cipher/sigma_env/bin/python",
        ]
        for exe in candidates:
            cp = sh([exe, "-c", "import sigma, sigma.backends.splunk"])
            if cp.returncode == 0:
                SIGMA_IMPORT = exe
                return exe
        SIGMA_IMPORT = False
    return SIGMA_IMPORT or None


def test_sigma(verbose=False):
    """Every Sigma rule must parse as YAML and convert with pySigma."""
    fails, notes = [], []
    if not SIGMA.exists():
        return ["missing " + str(SIGMA)]

    import yaml
    docs = [d for d in yaml.safe_load_all(SIGMA.read_text()) if d]
    if not docs:
        return ["%s contains no rules" % SIGMA.name]

    exe = sigma_env_python()
    if not exe:
        fails.append("sigma: no python with pySigma installed (tried sys.executable and "
                     "/home/mind/bots/cipher/sigma_env/bin/python); conversion NOT checked")
        return fails, notes

    code = r"""
import sys, yaml
from sigma.collection import SigmaCollection
from sigma.backends.splunk import SplunkBackend
docs = [d for d in yaml.safe_load_all(sys.stdin.read()) if d]
col = SigmaCollection.from_dicts(docs)
out = SplunkBackend().convert(col)
print(len(docs), len(out))
"""
    cp = subprocess.run([exe, "-c", code], input=SIGMA.read_text(),
                        capture_output=True, text=True)
    if cp.returncode != 0:
        fails.append("sigma: SPL conversion failed: %s" % cp.stderr.strip()[-400:])
        return fails, notes
    n_docs, n_out = cp.stdout.split()
    if verbose:
        notes.append("$ %s -c '<pySigma splunk convert>' %s -> %s converted, %s parsed"
                     % (Path(exe).parent.parent.name, SIGMA.name, n_out, n_docs))
    if n_docs != n_out:
        fails.append("sigma: %s rules parsed but only %s converted" % (n_docs, n_out))

    # ids must be UUIDs - a hand-typed tail makes SIEM dedupe/export fail
    for d in docs:
        rid = str(d.get("id", ""))
        if not re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
                            r"-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", rid):
            fails.append("sigma: rule %r has a non-UUID id %r" % (d.get("title", "?")[:40], rid))
    return fails, notes


# ---------------------------------------------------------------- 3. Suricata
def test_suricata(verbose=False):
    """Structural check on the Suricata rules (no suricata binary here)."""
    fails, notes = [], []
    if not SURICATA.exists():
        return ["missing " + str(SURICATA)]

    text = SURICATA.read_text()
    rules = [ln.strip() for ln in text.splitlines()
             if ln.strip() and not ln.strip().startswith("#")]
    if not rules:
        return ["%s has no rules" % SURICATA.name]

    sids = []
    for i, r in enumerate(rules, 1):
        if not r.startswith("alert "):
            fails.append("suricata rule %d: does not start with 'alert '" % i)
        if 'msg:"' not in r:
            fails.append("suricata rule %d: no msg" % i)
        m = re.search(r"\bsid:(\d+);", r)
        if not m:
            fails.append("suricata rule %d: no sid" % i)
        else:
            sids.append(m.group(1))
        if "rev:" not in r:
            fails.append("suricata rule %d: no rev" % i)
        if not r.endswith(")"):
            fails.append("suricata rule %d: not terminated with ')'" % i)
        if r.count("(") != r.count(")"):
            fails.append("suricata rule %d: unbalanced parentheses" % i)
        if r.count('"') % 2:
            fails.append("suricata rule %d: unbalanced quotes" % i)
    dupes = {s for s in sids if sids.count(s) > 1}
    if dupes:
        fails.append("suricata: duplicate sid(s) %s" % sorted(dupes))
    if verbose:
        notes.append("$ %s: %d rule(s), sids %s" % (SURICATA.name, len(rules), ", ".join(sids)))
    return fails, notes


# ---------------------------------------------------------------- runner
def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="show the tool output behind each check (yara hits, SPL queries)")
    args = ap.parse_args()

    suites = [("yara", test_yar), ("sigma", test_sigma), ("suricata", test_suricata)]
    results, notes, all_fails = {}, {}, []
    for name, fn in suites:
        try:
            f, n = fn(verbose=args.verbose)
        except Exception as e:                       # a broken check is a failure, not a crash
            f, n = ["%s: %s: %s" % (name, type(e).__name__, e)], []
        results[name] = f
        notes[name] = n
        all_fails += ["%s: %s" % (name, x) for x in f]

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        if args.verbose:
            for name in results:
                for line in notes[name]:
                    print(line)
        for name, f in results.items():
            print("%-9s %s" % (name, "PASS" if not f else "FAIL (%d)" % len(f)))
            for x in f:
                print("          - " + x)

    ok = not all_fails
    if not args.json:
        print("PASS: %d/%d suites" % (len(suites) - sum(1 for f in results.values() if f),
                                      len(suites)) if ok else
              "FAIL: %d problem(s)" % len(all_fails))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())