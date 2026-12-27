#!/usr/bin/env python3
"""
Tests for the compression-oracle (BREACH/CRIME) exposure kit.

Run:  python3 tests/test_kit.py
Self-contained: fixtures are built in a temporary directory and removed at the
end. The dependency-version check is exercised against fake dpkg/rpm output
supplied by the test itself (no real packages are required, none are installed).

Exits 0 when everything passes, 1 otherwise.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
KIT = os.path.dirname(HERE)
CHECK = os.path.join(KIT, "check_exposure.py")

PASS, FAIL = [], []


def check(name, cond, extra=""):
    (PASS if cond else FAIL).append(name)
    print(("  PASS  " if cond else "  FAIL  ") + name + (f"  [{extra}]" if extra and not cond else ""))


VULN_APP = """\
package MyApp::Controller;
my $CSRF_CACHE;
sub csrf_token {
    my ($self, $c) = @_;
    $CSRF_CACHE //= $c->session('csrf_token') //= random_token();
    return $CSRF_CACHE;
}
sub login_form {
    my ($self, $c) = @_;
    my $csrf = $self->csrf_token($c);
    my $next = $c->param('next');
    my $html = qq{<form action="/login"><input type="hidden" name="csrf_token" value="$csrf">};
    $html .= qq{<input name="next" value="$next"></form>};
    my $gz = Compress::Zlib::compress($html);
    $c->res->headers->content_encoding('gzip');
    return $c->render(data => $gz);
}
1;
"""

CLEAN_APP = """\
import secrets

def csrf_token(session, form_id):
    return secrets.token_urlsafe(32)

def login_page(session, request):
    token = csrf_token(session, "login")
    return f'<form method="post"><input name="csrf" value="{token}"></form>'
"""

BAD_NGINX = """\
http {
    gzip on;
    gzip_types text/plain application/json text/html;
    server {
        listen 8080;
        location / { proxy_pass http://app; }
    }
}
"""

GOOD_NGINX = """\
http {
    gzip on;
    gzip_types text/css application/javascript;
    server {
        listen 8080;
        location /login {
            gzip off;
            proxy_pass http://app;
        }
        location /password-reset {
            gzip off;
            proxy_pass http://app;
        }
    }
}
"""

BAD_APACHE = """\
LoadModule deflate_module modules/mod_deflate.so
<IfModule mod_deflate.c>
    AddOutputFilterByType DEFLATE text/html application/json
</IfModule>
"""

GOOD_APACHE = """\
LoadModule deflate_module modules/mod_deflate.so
<IfModule mod_deflate.c>
    AddOutputFilterByType DEFLATE text/css
    <Location /login>
        SetEnv no-gzip 1
    </Location>
</IfModule>
"""

BAD_HAPROXY = """\
frontend web
    bind :80
    compression algo gzip
    compression type text/html
    default_backend app
"""


def run(args, env=None, cwd=None):
    e = dict(os.environ)
    if env:
        e.update(env)
    p = subprocess.run([sys.executable, CHECK] + args, capture_output=True, text=True,
                       env=e, cwd=cwd or KIT, timeout=180)
    return p.returncode, p.stdout, p.stderr


def main():
    tmp = tempfile.mkdtemp(prefix="compression-oracle-test-")
    try:
        # ---------------- fixtures ----------------
        etc = os.path.join(tmp, "etc")
        vapp = os.path.join(tmp, "vulnerable")
        capp = os.path.join(tmp, "clean")
        os.makedirs(etc)
        os.makedirs(vapp)
        os.makedirs(capp)
        with open(os.path.join(vapp, "app.pm"), "w") as fh:
            fh.write(VULN_APP)
        with open(os.path.join(capp, "app.py"), "w") as fh:
            fh.write(CLEAN_APP)
        with open(os.path.join(etc, "bad-nginx.conf"), "w") as fh:
            fh.write(BAD_NGINX)
        with open(os.path.join(etc, "good-nginx.conf"), "w") as fh:
            fh.write(GOOD_NGINX)
        with open(os.path.join(etc, "bad-apache.conf"), "w") as fh:
            fh.write(BAD_APACHE)
        with open(os.path.join(etc, "good-apache.conf"), "w") as fh:
            fh.write(GOOD_APACHE)
        with open(os.path.join(etc, "bad-haproxy.cfg"), "w") as fh:
            fh.write(BAD_HAPROXY)

        # ---------------- 1. vulnerable nginx config ----------------
        etc_bad = os.path.join(tmp, "etc-bad")
        os.makedirs(etc_bad)
        shutil.copy(os.path.join(etc, "bad-nginx.conf"), os.path.join(etc_bad, "nginx.conf"))
        rc, out, err = run(["--config-dir", etc_bad, "--no-deps", "--json"])
        check("vulnerable nginx config -> exit 1", rc == 1, f"rc={rc} err={err[:200]}")
        data = json.loads(out) if rc in (0, 1) else {"findings": []}
        checks = {f["check"] for f in data.get("findings", [])}
        check("vulnerable nginx config -> web-tier-compression finding",
              "web-tier-compression" in checks, str(checks))

        # ---------------- 2. clean nginx config ----------------
        etc_good = os.path.join(tmp, "etc-good")
        os.makedirs(etc_good)
        shutil.copy(os.path.join(etc, "good-nginx.conf"), os.path.join(etc_good, "nginx.conf"))
        rc, out, err = run(["--config-dir", etc_good, "--no-deps", "--json"])
        data = json.loads(out) if rc in (0, 1) else {"findings": []}
        wt = [f for f in data.get("findings", []) if f["check"] == "web-tier-compression"]
        check("clean nginx config -> no MEDIUM+ web-tier finding",
              all(f["severity"] in ("INFO", "LOW") for f in wt), str(wt))

        # ---------------- 2b. same-line exemption regression ----------------
        # A first version tested `gzip off` before pushing the location frame,
        # so `location /login { gzip off; proxy_pass http://app; }` (the form
        # the README itself recommends) credited the enclosing block and the
        # config was reported MEDIUM "no secret-bearing route is exempted".
        for label, body in (
            ("one secret location",
             "http {\n    gzip on;\n    gzip_types text/html application/json;\n"
             "    server {\n"
             "        location /login { gzip off; proxy_pass http://app; }\n"
             "    }\n}\n"),
            ("secret location after a static one",
             "http {\n    gzip on;\n    gzip_types text/html;\n"
             "    server {\n"
             "        location /static { root /var/www; }\n"
             "        location /login { gzip off; proxy_pass http://app; }\n"
             "    }\n}\n"),
        ):
            etc_sl = os.path.join(tmp, "etc-sameline-" + label.split()[0])
            os.makedirs(etc_sl, exist_ok=True)
            with open(os.path.join(etc_sl, "nginx-sameline.conf"), "w") as fh:
                fh.write(body)
            rc, out, err = run(["--config-dir", etc_sl, "--no-deps", "--json"])
            data = json.loads(out) if rc in (0, 1) else {"findings": []}
            wt = [f for f in data.get("findings", [])
                  if f["check"] == "web-tier-compression"]
            check(f"same-line gzip off ({label}) -> seen, not MEDIUM",
                  all(f["severity"] in ("INFO", "LOW") for f in wt), str(wt))

        # And the guard against over-correcting: `gzip off` on a NON-secret
        # route must not make a secret route look exempt.
        etc_partial = os.path.join(tmp, "etc-partial")
        os.makedirs(etc_partial, exist_ok=True)
        with open(os.path.join(etc_partial, "nginx-partial.conf"), "w") as fh:
            fh.write("http {\n    gzip on;\n    gzip_types text/html;\n"
                     "    server {\n"
                     "        location /static { gzip off; }\n"
                     "        location /login { proxy_pass http://app; }\n"
                     "    }\n}\n")
        rc, out, err = run(["--config-dir", etc_partial, "--no-deps", "--json"])
        data = json.loads(out) if rc in (0, 1) else {"findings": []}
        wt = [f for f in data.get("findings", [])
              if f["check"] == "web-tier-compression"]
        check("gzip off only on non-secret route -> still MEDIUM",
              any(f["severity"] == "MEDIUM" for f in wt), str(wt))

        # ---------------- 3. apache: bad vs good ----------------
        etc_ap = os.path.join(tmp, "etc-apache")
        os.makedirs(etc_ap)
        shutil.copy(os.path.join(etc, "bad-apache.conf"), os.path.join(etc_ap, "apache.conf"))
        rc, out, err = run(["--config-dir", etc_ap, "--no-deps", "--json"])
        data = json.loads(out) if rc in (0, 1) else {"findings": []}
        check("bad apache deflate config -> finding",
              any(f["check"] == "web-tier-compression" for f in data.get("findings", [])),
              str([f['check'] for f in data.get('findings', [])]))

        shutil.copy(os.path.join(etc, "good-apache.conf"), os.path.join(etc_ap, "apache.conf"))
        rc, out, err = run(["--config-dir", etc_ap, "--no-deps", "--json"])
        data = json.loads(out) if rc in (0, 1) else {"findings": []}
        med = [f for f in data.get("findings", [])
               if f["check"] == "web-tier-compression" and f["severity"] != "INFO"]
        check("good apache config (no-gzip on /login) -> no MEDIUM finding", not med, str(med))

        # ---------------- 4. haproxy ----------------
        etc_hp = os.path.join(tmp, "etc-haproxy")
        os.makedirs(etc_hp)
        shutil.copy(os.path.join(etc, "bad-haproxy.cfg"), os.path.join(etc_hp, "haproxy.cfg"))
        rc, out, err = run(["--config-dir", etc_hp, "--no-deps", "--json"])
        data = json.loads(out) if rc in (0, 1) else {"findings": []}
        check("haproxy compression with no exemption -> finding",
              any(f["check"] == "web-tier-compression" for f in data.get("findings", [])))

        # ---------------- 5. source composition scan ----------------
        rc, out, err = run(["--config-dir", etc, "--no-deps", "--path", vapp, "--json"])
        data = json.loads(out) if rc in (0, 1) else {"findings": []}
        src = [f for f in data.get("findings", []) if f["check"] == "source-composition"]
        check("vulnerable source -> source-composition finding", bool(src), str(src))
        check("vulnerable source finding mentions the file",
              any("app.pm" in f["where"] for f in src), str(src))

        rc, out, err = run(["--config-dir", etc, "--no-deps", "--path", capp, "--json"])
        data = json.loads(out) if rc in (0, 1) else {"findings": []}
        src2 = [f for f in data.get("findings", []) if f["check"] == "source-composition"]
        check("clean source -> no source-composition finding", not src2, str(src2))

        # ---------------- 6. dependency check against fake dpkg ----------------
        fakebin = os.path.join(tmp, "fakebin")
        os.makedirs(fakebin)
        fake_dpkg = os.path.join(fakebin, "dpkg-query")
        with open(fake_dpkg, "w") as fh:
            fh.write("#!/bin/sh\n"
                     "printf 'libmojo-perl\\t9.30\\n'\n"
                     "printf 'libcatalyst-plugin-csrftoken-perl\\t1.100\\n'\n"
                     "printf 'perl-base\\t5.40.1-1\\n'\n")
        os.chmod(fake_dpkg, 0o755)
        rc, out, err = run(["--config-dir", etc, "--json"],
                           env={"PATH": fakebin + os.pathsep + os.environ["PATH"]})
        data = json.loads(out) if rc in (0, 1) else {"findings": []}
        deps = {f["where"]: f for f in data.get("findings", []) if f["check"] == "dependency-versions"}
        moj = [f for f in data.get("findings", [])
               if "libmojo-perl" in f.get("where", "")]
        check("fake dpkg libmojo-perl 9.30 -> HIGH finding (CVE-2026-15747)",
              any(f["severity"] == "HIGH" and "CVE-2026-15747" in f["detail"] for f in moj),
              str(moj))
        cat = [f for f in data.get("findings", [])
               if "csrftoken" in f.get("where", "")]
        check("fake dpkg csrftoken 1.100 -> not flagged HIGH",
              all(f["severity"] != "HIGH" for f in cat), str(cat))
        check("dependency check exits 1 when a HIGH finding exists", rc == 1, f"rc={rc}")

        # unparsable version -> UNKNOWN, never "safe"
        with open(fake_dpkg, "w") as fh:
            fh.write("#!/bin/sh\nprintf 'libmojo-perl\\t9.30-1ubuntu0.24.04.1+deb12u1~b\\n'\n")
        rc, out, err = run(["--config-dir", etc, "--json"],
                           env={"PATH": fakebin + os.pathsep + os.environ["PATH"]})
        data = json.loads(out) if rc in (0, 1) else {"findings": []}
        moj2 = [f for f in data.get("findings", []) if "libmojo-perl" in f.get("where", "")]
        # 9.30-1ubuntu0.24.04.1+deb12u1~b parses to 9.30 (pre-release suffixes
        # stripped) so it is still below 9.48 and must be flagged HIGH.
        check("version with distro suffix -> parsed, still flagged",
              any(f["severity"] == "HIGH" for f in moj2), str(moj2))

        # ---------------- 7. bad arguments ----------------
        rc, out, err = run(["--config-dir", os.path.join(tmp, "does-not-exist")])
        check("missing --config-dir -> exit 2", rc == 2, f"rc={rc}")
        rc, out, err = run(["--config-dir", etc, "--path", os.path.join(tmp, "nope")])
        check("missing --path -> exit 2", rc == 2, f"rc={rc}")

        # ---------------- 7b. no false positives on unrelated configs --------
        # A first version of the script collected every ".conf" under the scan
        # dir and reported /etc/vconsole.conf, /etc/snmp/snmpd.conf and
        # /etc/suricata/suricata.yaml as web-tier configs. Regression test:
        # unrelated files in the same tree must not be reported.
        etc_noise = os.path.join(tmp, "etc-noise")
        os.makedirs(os.path.join(etc_noise, "snmp"))
        with open(os.path.join(etc_noise, "sysctl.conf"), "w") as fh:
            fh.write("net.ipv4.ip_forward = 1\n")
        with open(os.path.join(etc_noise, "snmp", "snmpd.conf"), "w") as fh:
            fh.write("compress yes\n")          # snmp, not http compression
        with open(os.path.join(etc_noise, "suricata.yaml"), "w") as fh:
            fh.write("compression:\n  something: yes\n")
        rc, out, err = run(["--config-dir", etc_noise, "--no-deps", "--json"])
        data = json.loads(out) if rc in (0, 1) else {"findings": []}
        wt = [f for f in data.get("findings", []) if f["check"] == "web-tier-compression"]
        check("unrelated .conf/.yaml files are not reported as web tier", wt == [], str(wt))

        # ---------------- 8. detection rules are syntactically usable ----------------
        rules = os.path.join(KIT, "detection")
        sigma = os.path.join(rules, "breach-oracle.yml")
        try:
            import yaml
            with open(sigma) as fh:
                doc = yaml.safe_load(fh)
            check("sigma rule parses as YAML and has detection block",
                  isinstance(doc, dict) and "detection" in doc and "condition" in doc["detection"])
        except ImportError:
            with open(sigma) as fh:
                txt = fh.read()
            check("sigma rule file non-empty and has condition",
                  "detection:" in txt and "condition:" in txt, "yaml module unavailable")

        yara_bin = shutil.which("yara")
        if yara_bin:
            p = subprocess.run([yara_bin, os.path.join(rules, "breach-oracle.yar"),
                                os.path.join(vapp, "app.pm")],
                               capture_output=True, text=True, timeout=60)
            # `yara` exits 0 whether or not the rule matched, so rc==0 alone
            # cannot show the rule does anything: a rule with a string that
            # never occurs also exits 0. Assert on the match output.
            check("yara rule matches the vulnerable fixture",
                  p.returncode == 0 and "compression_oracle" in p.stdout,
                  f"rc={p.returncode} out={p.stdout[:200]!r} err={p.stderr[:200]}")
            p2 = subprocess.run([yara_bin, os.path.join(rules, "breach-oracle.yar"),
                                 os.path.join(capp, "app.py")],
                                capture_output=True, text=True, timeout=60)
            check("yara rule does not flag the clean fixture",
                  p2.stdout.strip() == "", f"matched: {p2.stdout[:200]}")
        else:
            check("yara binary present (skipped)", False, "yara not installed")

        # ---------------- 8b. suricata rules load ----------------
        suri = shutil.which("suricata")
        rules_file = os.path.join(rules, "breach-oracle.rules")
        conf = "/etc/suricata/suricata.yaml"
        if suri and os.path.isfile(conf):
            p = subprocess.run([suri, "-T", "-c", conf, "-S", rules_file],
                               capture_output=True, text=True, timeout=180)
            errs = [l for l in p.stdout.splitlines() if l.startswith("E:")]
            check("suricata rules load with no parse errors",
                  p.returncode == 0 and not errs,
                  f"rc={p.returncode} errs={errs[:2]}")
        else:
            print("  SKIP  suricata test (binary or config missing)")

        # ---------------- 9. read-only guarantee ----------------
        before = subprocess.run(["find", tmp, "-type", "f", "-printf", "%p\\n"],
                                capture_output=True, text=True).stdout
        run(["--config-dir", etc, "--path", vapp])
        after = subprocess.run(["find", tmp, "-type", "f", "-printf", "%p\\n"],
                               capture_output=True, text=True).stdout
        check("check_exposure.py creates/destroys no files", before == after)

        # ---------------- 10. no network in the script ----------------
        src_txt = open(CHECK).read()
        check("check_exposure.py imports no network library",
              not any(m in src_txt for m in ("import socket", "import urllib", "import requests",
                                             "import http.client", "socket.socket")))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
    if FAIL:
        print("failed: " + ", ".join(FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())