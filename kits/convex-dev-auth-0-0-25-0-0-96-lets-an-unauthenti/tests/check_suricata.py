import re
import sys

# Minimal Suricata/Snort rule sanity check (defensive lint, no network access).
# Catches the common syntax mistakes: missing action/headers, unbalanced
# parentheses/brackets, unterminated quotes, missing semicolon.

SID_RE = re.compile(r"sid:(\d+);")

def check_rule(line: str, lineno: int) -> list[str]:
    errs = []
    line = line.strip()
    if not line or line.startswith("#"):
        return errs
    if not re.match(r"^(alert|drop|pass|log)\s", line):
        errs.append("missing action at start of rule")
    if not line.rstrip().endswith(")"):
        errs.append("rule does not end with ')'")
    if line.count("(") != line.count(")"):
        errs.append("unbalanced parentheses")
    if line.count("[") != line.count("]"):
        errs.append("unbalanced brackets")
    # crude quote balance outside of content strings is not worth parsing;
    # just require an even number of double quotes per rule.
    if line.count('"') % 2 != 0:
        errs.append("unbalanced double quotes")
    if "msg:" not in line:
        errs.append("missing msg: option")
    if not SID_RE.search(line):
        errs.append("missing sid: option")
    if re.search(r"sid:(\d+);", line) and not line.rstrip().endswith(")"):
        errs.append("semicolon/sid placement suspicious")
    # header sanity: 5 whitespace-separated tokens before the options block
    m = re.match(r"^(alert|drop|pass|log)\s+(\S+)\s+(\S+)\s+(\S+)\s+(-\>|\x3c\x3e)\s+(\S+)\s+(\S+)\s+\(", line)
    if not m:
        errs.append("header malformed (expected: action src src_port direction dst dst_port options)")
    return [f"line {lineno}: {e}" for e in errs]

def check_file(path: str) -> list[str]:
    errs = []
    seen_sids = {}
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for lineno, line in enumerate(f, 1):
            errs.extend(check_rule(line, lineno))
            m = SID_RE.search(line)
            if m:
                sid = m.group(1)
                if sid in seen_sids:
                    errs.append(f"line {lineno}: duplicate sid {sid} (first on line {seen_sids[sid]})")
                else:
                    seen_sids[sid] = lineno
    return errs

def main() -> int:
    if len(sys.argv) < 2:
        print("usage: check_suricata.py FILE.rules [FILE.rules ...]", file=sys.stderr)
        return 2
    rc = 0
    for path in sys.argv[1:]:
        errs = check_file(path)
        if errs:
            rc = 1
            for e in errs:
                print(f"FAIL {path}: {e}")
        else:
            print(f"OK   {path}")
    return rc

if __name__ == "__main__":
    sys.exit(main())
