#!/usr/bin/env python3
"""Helper for mitigate.sh: YAML-safe edits to a compose file.

Usage:
  compose_py_helper.py <file> set-secure                    # add LETTA_SERVER_SECURE:"true" to each service's environment: block
  compose_py_helper.py <file> bind-localhost                # rewrite published 5432/8283 host bindings to 127.0.0.1
  compose_py_helper.py <file> rotate-creds <user> <pass>    # replace default letta creds + connection URIs
  compose_py_helper.py <file> --help                        # show this help

All edits are line/regex based and preserve the rest of the file byte-for-byte.

rotate-creds handles all three shapes the default creds appear in:
  * bare:          POSTGRES_USER: letta        /  POSTGRES_PASSWORD=letta
  * env default:   POSTGRES_PASSWORD=${POSTGRES_PASSWORD:-letta}  -> replaced
                   with a plain quoted literal (compose no longer falls back
                   to the insecure default)
  * connection URIs: postgresql://letta:letta@  -> rewritten with the new creds
A non-alphanumeric password is written quoted so compose parses it literally.
"""
import re
import sys


def _env_block_bounds(lines):
    """Yield (start, end) index ranges of 'environment:' mapping blocks.

    A block starts at a line matching '^\\s*environment:\\s*$' and extends over
    the following lines that are MORE indented than the 'environment:' key.
    """
    for i, line in enumerate(lines):
        m = re.match(r'^(\s*)environment:\s*$', line)
        if not m:
            continue
        base_indent = len(m.group(1))
        j = i + 1
        while j < len(lines):
            cur = lines[j]
            if cur.strip() == '':
                j += 1
                continue
            cur_indent = len(cur) - len(cur.lstrip())
            if cur_indent <= base_indent:
                break
            j += 1
        yield i, j  # block content is lines[i+1 : j]


def set_secure(path):
    lines = open(path).read().split('\n')
    if lines and lines[-1] == '':
        lines.pop()  # drop trailing empty from split
    out = []
    added = 0
    bounds = list(_env_block_bounds(lines))
    i = 0
    while i < len(lines):
        out.append(lines[i])
        # is this the 'environment:' key line?
        m = re.match(r'^(\s*)environment:\s*$', lines[i])
        if m:
            base_indent = len(m.group(1))
            # find block end
            j = i + 1
            while j < len(lines):
                cur = lines[j]
                if cur.strip() == '':
                    j += 1
                    continue
                if len(cur) - len(cur.lstrip()) <= base_indent:
                    break
                j += 1
            # copy existing block entries
            block = lines[i + 1:j]
            out.extend(block)
            # Only consider real KEY lines, not comments or values that
            # merely mention the key (e.g. a NOTE comment saying it is absent).
            key_re = re.compile(r'^\s*"?LETTA_SERVER_SECURE"?\s*[:=]')
            if not any(key_re.match(b) for b in block):
                indent = ' ' * (base_indent + 2)
                out.append(indent + '# added by mitigate.sh (CVE-2026-77936 hardening)')
                out.append(indent + 'LETTA_SERVER_SECURE: "true"')
                added += 1
            i = j
            continue
        i += 1
    open(path, 'w').write('\n'.join(out) + '\n')
    return added


def bind_localhost(path):
    """Rewrite published host bindings for 5432/8283 to loopback only.

    A published compose port is "HOST:CONTAINER" (HOST may be an env var or a
    bind address). Only the HOST side is changed: the CONTAINER port is always
    preserved, otherwise the service stops being reachable on the compose
    network at all.
    """
    t = open(path).read()
    orig = t

    # 1) env-var host binding: "${LETTA_PG_PORT:-5432}:5432" -> "127.0.0.1:5432:5432"
    #    (three-part form keeps the container port, so the DB stays reachable
    #    from the compose network)
    t = re.sub(r'"\$\{[A-Za-z_][A-Za-z0-9_]*:-5432\}:(?P<cp>5432)(?P<udp>/udp)?"',
               lambda m: f'"127.0.0.1:{m.group("cp")}{m.group("udp") or ""}:'
                         f'{m.group("cp")}{m.group("udp") or ""}"', t)

    # 2a) "PORT:PORT" with no bind address = compose shorthand for
    #     host==container (e.g. "8283:8283") -> loopback + container port kept:
    #     "127.0.0.1:8283:8283"
    t = re.sub(r'"(?P<cp>5432|8283)(?P<udp>/udp)?:(?P=cp)(?(udp)/udp)?"',
               lambda m: f'"127.0.0.1:{m.group("cp")}{m.group("udp") or ""}:'
                         f'{m.group("cp")}{m.group("udp") or ""}"', t)

    # 2a2) shorthand with /udp suffix: "5432:5432/udp" -> "127.0.0.1:5432:5432/udp"
    t = re.sub(r'"(?P<cp>5432|8283):(?P=cp)/udp"',
               lambda m: f'"127.0.0.1:{m.group("cp")}:{m.group("cp")}/udp"', t)

    # 2b) explicit bind address in three-part form: "0.0.0.0:5432:5432"
    t = re.sub(r'"(?P<ba>0\.0\.0\.0|\[::\]):(?P<cp>5432|8283)(?P<udp>/udp)?:'
               r'(?P=cp)(?(udp)/udp)?"',
               lambda m: f'"127.0.0.1:{m.group("cp")}{m.group("udp") or ""}:'
                         f'{m.group("cp")}{m.group("udp") or ""}"', t)

    open(path, 'w').write(t)
    return t != orig


def _quote_pw(pw):
    """Quote a password only if it holds compose-special characters."""
    return pw if pw.replace('-', '').replace('_', '').isalnum() else f'"{pw}"'


def rotate_creds(path, user, pw):
    t = open(path).read()
    upw = _quote_pw(pw)
    # 1) bare values: "POSTGRES_USER: letta" / "POSTGRES_PASSWORD=letta"
    t2 = re.sub(r'(POSTGRES_USER\s*[:=]\s*)["\']?letta\b', rf'\1{user}', t)
    t2 = re.sub(r'(POSTGRES_PASSWORD\s*[:=]\s*)["\']?letta\b', rf'\1{upw}', t2)
    # 2) "${VAR:-letta}" fallback defaults (common in .env files): the default
    #    IS the credential compose falls back to. Decide user-vs-password from
    #    the KEY on the line.
    out = []
    for line in t2.split('\n'):
        if ':-letta}' in line:
            upper = line.upper()
            if 'PASSWORD' in upper:
                repl = upw
            elif 'USER' in upper:
                repl = user
            else:
                repl = None
            if repl is not None:
                line = re.sub(r'\$\{[A-Za-z_][A-Za-z0-9_]*:-letta\}', repl, line)
        out.append(line)
    t2 = '\n'.join(out)
    # 3) connection URIs: "postgresql://letta:letta@"
    t2 = t2.replace('postgresql://letta:letta@', f'postgresql://{user}:{pw}@')
    open(path, 'w').write(t2)
    return t != t2


USAGE = __doc__.strip()

if __name__ == '__main__':
    if len(sys.argv) < 3 or sys.argv[1] in ('-h', '--help') or sys.argv[2] in ('-h', '--help'):
        print(USAGE)
        sys.exit(0 if len(sys.argv) > 2 else 2)
    path, cmd = sys.argv[1], sys.argv[2]
    if cmd == 'set-secure':
        n = set_secure(path)
        print(f'{n} environment block(s) updated')
    elif cmd == 'bind-localhost':
        print(bind_localhost(path))
    elif cmd == 'rotate-creds':
        if len(sys.argv) < 5:
            print('rotate-creds needs <user> <pass>', file=sys.stderr)
            sys.exit(2)
        print(rotate_creds(path, sys.argv[3], sys.argv[4]))
    else:
        print(f'unknown command: {cmd}\n\n{USAGE}', file=sys.stderr)
        sys.exit(2)