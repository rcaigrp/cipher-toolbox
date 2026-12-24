#!/usr/bin/env python3
"""scan.py — READ-ONLY exposure check for the checkout-skimmer class.

Scans web pages the operator points at (or pages archived in a local
directory) for the *preconditions* of a Magecart/formjacking skimmer:

  1. Third-party scripts with NO Subresource Integrity (SRI)
     -> a compromised tag manager / tag vendor / CDN can swap code silently.
  2. Checkout/payment pages loaded with an inline <script>
     -> attacker-injected code blends into the page and is invisible to SRI.
  3. No Content-Security-Policy (or a report-only / permissive one)
     -> nothing caps where code, form POSTs or beacons can go.
  4. Payment form handlers (action / JS submit) pointing off-origin
     -> card data can be POSTed to a third party.
  5. Payment fields (name="card", "cc-number", "cvv", etc.)
     -> confirms the page is a skimming target even if the skimmer is hidden.
  6. Heuristic indicators in script *content* (base64/eval-style obfuscation,
     form-field copying, keyloggers, hidden iframes, exfil hostnames)
     -> possible live skimmer. NOT definitive; heuristic only.

Only does GET requests / reads local files. Never modifies anything.
Never contains credentials. Usage:

  python3 scan.py --help
  python3 scan.py https://example.com/checkout            # fetch + scan
  python3 scan.py --dir tests/samples                     # scan local HTML files
  python3 scan.py --offline --json out.json URL...        # fetch, store, scan

Exit codes: 0 = no HIGH findings, 1 = at least one HIGH finding,
2 = usage/input error.
"""
import argparse
import hashlib
import ipaddress
import json
import re
import sys
import urllib.parse
import urllib.request
from html.parser import HTMLParser

DEFAULT_UA = "Mozilla/5.0 (compatible; exposure-check/1.0; read-only)"

PAY_FIELD_RE = re.compile(
    r"""(?:name|id)\s*=\s*["']([^"']*(?:card|cc-|ccnum|cvv|cvc|pan\b|cardnum|expiry|zip|cardcode)[^"']*)["']""",
    re.I,
)
PAY_ATTR_RE = re.compile(
    r"""["'](?:cardnumber|cc-number|card-number|cvv|cvc|cardcode)["']""", re.I)

EXFIL_HOST_RE = re.compile(
    r"""[a-z0-9.-]+\.(?:tk|ml|ga|cf|gq|top|xyz|icu|cc|biz|info)(?:/[a-z0-9._-]*)?""", re.I)
SUSPICIOUS_URL_RE = re.compile(
    r"""(?:https?:)?//[^\s"'<>]*(?:collect|telemetry|log(?:ger|s)?|beacon|ping|hook|exfil|upload)[^\s"'<>]*""", re.I)
OBFUSC_RE = re.compile(
    r"""(?:atob|fromCharCode|eval\s*\(|Function\s*\(|\\x[0-9a-f]{2}\\x[0-9a-f]{2}\\x[0-9a-f]{2})""", re.I)
COPYFIELD_RE = re.compile(
    r"""(?:getElementById|querySelector(?:All)?)\s*\([^)]*(?:card|cc|cvv|pan|zip|expiry|number)[^)]*\)""", re.I)
KEYLOG_RE = re.compile(
    r"""(?:addEventListener\s*\(\s*["\'](?:key|paste|input|change))""", re.I)
HIDDEN_IFRAME_RE = re.compile(
    r"""<iframe[^>]*(?:display\s*:\s*none|width\s*=\s*["']?0|height\s*=\s*["']?0|hidden)""", re.I)

CHECKOUT_PATH_RE = re.compile(r"checkout|payment|pay/|card|billing|donate", re.I)


class PageParser(HTMLParser):
    """Collect scripts, forms, links and raw text from one HTML document."""

    def __init__(self, base_url: str):
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.scripts = []        # dicts: src, integrity, crossorigin, inline_len
        self.forms = []          # dicts: action, target
        self.meta_csp = []       # content of meta http-equiv CSP
        self.text_parts = []
        self._cur_script = None
        self._script_depth = 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "script":
            if "src" in a:
                self._cur_script = {
                    "src": a["src"],
                    "integrity": a.get("integrity"),
                    "crossorigin": a.get("crossorigin"),
                    "inline_len": 0,
                }
            else:
                self._cur_script = {"src": None, "integrity": None,
                                    "crossorigin": None, "inline_len": 0}
        elif tag == "form":
            self.forms.append({"action": a.get("action") or self.base_url,
                               "target": a.get("target")})
        elif tag == "meta":
            if (a.get("http-equiv") or "").lower() == "content-security-policy":
                self.meta_csp.append(a.get("content") or "")

    def handle_endtag(self, tag):
        if tag == "script" and self._cur_script is not None:
            self.scripts.append(self._cur_script)
            self._cur_script = None

    def handle_data(self, data):
        if self._cur_script is not None:
            self._cur_script["inline_len"] += len(data)
        else:
            self.text_parts.append(data)


def parse_csp_directives(policy: str):
    """Return dict of directive -> list of source expressions."""
    out = {}
    for part in re.split(r";", policy):
        part = part.strip()
        if not part:
            continue
        bits = part.split()
        out[bits[0].lower()] = bits[1:]
    return out


def host_of(url_or_path: str, base_url: str = ""):
    """Return (host, scheme) for a possibly-relative URL, or (None, None)."""
    try:
        full = urllib.parse.urljoin(base_url, url_or_path) if base_url else url_or_path
        u = urllib.parse.urlparse(full)
        if not u.scheme or not u.netloc:
            return None, None
        return u.netloc.lower().split(":")[0], u.scheme
    except ValueError:
        return None, None


def is_private_host(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return host in ("localhost",) or host.endswith(".local")


def scan_page(url: str, html: str, csp_header: str | None,
              is_checkout: bool, base_url: str = "") -> dict:
    findings = []
    p = PageParser(base_url or url)
    try:
        p.feed(html)
    except Exception as e:  # malformed HTML: record, keep going
        findings.append({"severity": "INFO", "code": "PARSE-ERROR",
                         "detail": f"HTML parse stopped early: {e}"})

    page_host, page_scheme = host_of(base_url or url)
    script_host = page_host

    third_party = [s for s in p.scripts if s["src"]]
    for s in third_party:
        h, _ = host_of(s["src"], url)
        if h and page_host and h != page_host:
            script_host = h
        if not s["integrity"]:
            findings.append({
                "severity": "HIGH" if is_checkout else "MEDIUM",
                "code": "SCRIPT-NO-SRI",
                "detail": f"third-party script without SRI: {s['src']}"[:200],
            })

    inline_scripts = [s for s in p.scripts if not s["src"]]
    if inline_scripts:
        total = sum(s["inline_len"] for s in inline_scripts)
        if total > 0:
            findings.append({
                "severity": "HIGH" if is_checkout else "INFO",
                "code": "INLINE-SCRIPT-PRESENT",
                "detail": f"{len(inline_scripts)} inline script(s), {total} chars — "
                          "injected code here is invisible to SRI; pair with a strict "
                          "CSP (nonce/hash) to make inline injection detectable.",
            })

    # CSP
    csp_source = "header" if csp_header else ("meta" if p.meta_csp else None)
    csp_policy = csp_header if csp_header else (p.meta_csp[0] if p.meta_csp else None)
    if not csp_policy:
        findings.append({
            "severity": "HIGH" if is_checkout else "MEDIUM",
            "code": "NO-CSP",
            "detail": "no Content-Security-Policy (neither header nor meta) — nothing "
                      "limits where code can load, where forms can POST, where beacons go.",
        })
    else:
        d = parse_csp_directives(csp_policy)
        if "script-src" in d and "'unsafe-inline'" in " ".join(d["script-src"]):
            findings.append({"severity": "HIGH", "code": "CSP-UNSAFE-INLINE",
                             "detail": "script-src allows 'unsafe-inline': injected inline "
                                       "skimmer code would be allowed by policy."})
        if "script-src" in d and "*" in d["script-src"]:
            findings.append({"severity": "HIGH", "code": "CSP-WILDCARD",
                             "detail": "script-src contains '*': any host allowed."})
        if "default-src" in d and "*" in d["default-src"] and "script-src" not in d:
            findings.append({"severity": "HIGH", "code": "CSP-WILDCARD",
                             "detail": "default-src '*': any host allowed."})
        if "connect-src" not in d:
            findings.append({"severity": "MEDIUM", "code": "CSP-NO-CONNECT-SRC",
                             "detail": "no connect-src: XHR/beacon exfil to any host not "
                                       "blocked by script-src alone."})

    # Payment fields and form handlers
    pay_fields = sorted(set(m[1] for m in PAY_FIELD_RE.finditer(html)))
    if pay_fields or PAY_ATTR_RE.search(html):
        findings.append({
            "severity": "INFO", "code": "PAY-FIELDS-ON-PAGE",
            "detail": "payment-looking fields present: " + ", ".join(pay_fields[:8])[:200],
        })
        for f in p.forms:
            h, sch = host_of(f["action"], url)
            if h and page_host and h != page_host and sch in ("http", "https"):
                findings.append({
                    "severity": "HIGH", "code": "FORM-CROSS-ORIGIN",
                    "detail": f"form posts off-origin to {f['action']}"[:200],
                })
        js_posts = re.findall(r"""(?:\.action|location(?:\.href)?\s*=|fetch\s*\(|XMLHttpRequest|\.open\s*\()[^;\n]{0,120}""", html)
        for j in js_posts:
            for m in re.findall(r"""["'](https?://[^"']+)["']""", j):
                h, sch = host_of(m, url)
                if h and page_host and h != page_host and sch in ("http", "https"):
                    if is_checkout:
                        findings.append({
                            "severity": "MEDIUM", "code": "JS-CROSS-ORIGIN-POST-ON-CHECKOUT",
                            "detail": f"checkout page sends data off-origin in JS context: {m}"[:200],
                        })

    # Heuristics over inline script content and whole page
    text = html
    heur = {
        "HEUR-OBFUSCATION": OBFUSC_RE,
        "HEUR-FIELD-COPY": COPYFIELD_RE,
        "HEUR-KEYLOGGER": KEYLOG_RE,
        "HEUR-HIDDEN-IFRAME": HIDDEN_IFRAME_RE,
    }
    for code, rx in heur.items():
        m = rx.search(text)
        if m:
            findings.append({
                "severity": "HIGH", "code": code,
                "detail": "heuristic match (not definitive): " + m.group(0)[:120],
            })
    m = EXFIL_HOST_RE.search(text)
    if m:
        findings.append({"severity": "HIGH", "code": "HEUR-EXFIL-HOST-SHAPE",
                         "detail": "host with known exfil-registry TLD in page: " + m.group(0)[:120]})
    for m in list(SUSPICIOUS_URL_RE.finditer(text))[:3]:
        findings.append({"severity": "MEDIUM", "code": "HEUR-EXFIL-URL-SHAPE",
                         "detail": "exfil-shaped URL in page: " + m.group(0)[:160]})

    # Tag manager presence
    gtm = re.search(r"""googletagmanager\.com/gtm\.js""", html, re.I)
    if gtm:
        findings.append({"severity": "MEDIUM", "code": "TAG-MANAGER-PRESENT",
                         "detail": "Google Tag Manager found: container edits can inject "
                                   "JS into every page (QuickFetch/BN vector). Restrict "
                                   "custom HTML templates, monitor container versions."})

    return {
        "url": url,
        "looks_like_checkout": is_checkout,
        "page_host": page_host,
        "third_party_script_hosts": sorted({
            host_of(s["src"], url)[0] for s in third_party if host_of(s["src"], url)[0]}),
        "script_count": len(p.scripts),
        "scripts_without_sri": sum(1 for s in third_party if not s["integrity"]),
        "csp_source": csp_source,
        "csp_policy": (csp_policy or "")[:500],
        "pay_fields": pay_fields[:12],
        "findings": findings,
    }


def fetch(url: str, timeout: float = 20.0, ua: str = DEFAULT_UA):
    req = urllib.request.Request(url, headers={"User-Agent": ua, "Accept": "text/html,*/*"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        body = r.read()
        csp = r.headers.get("Content-Security-Policy")
    charset = r.headers.get_content_charset() or "utf-8"
    return body.decode(charset, errors="replace"), csp


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("urls", nargs="*", help="page URLs to fetch and scan")
    ap.add_argument("--dir", help="directory of local .html files to scan instead of URLs")
    ap.add_argument("--json", help="also write results to this JSON file")
    ap.add_argument("--offline", action="store_true",
                    help="with --dir: skip network; with URLs: refuse (no implicit network)")
    ap.add_argument("--timeout", type=float, default=20.0)
    args = ap.parse_args(argv)

    pages = []  # (url, html, csp_header)
    if args.dir:
        import os
        if not os.path.isdir(args.dir):
            print(f"error: --dir {args.dir!r} is not a directory", file=sys.stderr)
            return 2
        for name in sorted(os.listdir(args.dir)):
            if name.endswith((".html", ".htm")):
                with open(os.path.join(args.dir, name), "r", encoding="utf-8", errors="replace") as f:
                    pages.append((os.path.join(args.dir, name), f.read(), None))
        if not pages:
            print(f"error: no .html files in {args.dir}", file=sys.stderr)
            return 2
    elif args.urls:
        if args.offline:
            print("error: --offline given with URLs (network fetch is opt-in, not default)",
                  file=sys.stderr)
            return 2
        for u in args.urls:
            host, _ = host_of(u)
            if host and is_private_host(host):
                # allow localhost for self-testing; refuse everything else internal
                if host not in ("localhost", "127.0.0.1", "::1"):
                    print(f"error: refusing private/internal host {host}", file=sys.stderr)
                    return 2
            try:
                html, csp = fetch(u, timeout=args.timeout)
                pages.append((u, html, csp))
            except Exception as e:
                print(f"error: fetch failed for {u}: {e}", file=sys.stderr)
                return 2
    else:
        ap.print_help()
        return 2

    results = []
    for url, html, csp in pages:
        is_checkout = bool(CHECKOUT_PATH_RE.search(urllib.parse.urlparse(url).path)) \
            or bool(PAY_FIELD_RE.search(html))
        results.append(scan_page(url, html, csp, is_checkout))

    high = sum(1 for r in results for f in r["findings"] if f["severity"] == "HIGH")
    med = sum(1 for r in results for f in r["findings"] if f["severity"] == "MEDIUM")
    out = {"pages_scanned": len(results), "high": high, "medium": med, "pages": results}
    print(json.dumps(out, indent=2)[:20000])
    if args.json:
        with open(args.json, "w") as f:
            json.dump(out, f, indent=2)
    return 1 if high else 0


if __name__ == "__main__":
    sys.exit(main())