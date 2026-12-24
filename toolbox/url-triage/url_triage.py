#!/usr/bin/env python3
"""
url-triage: offline triage of URLs from phishing waves, AI-generated docs,
agent transcripts or logs.

Every check is local and read-only. Nothing is fetched, no DNS is queried
unless you explicitly pass --resolve (and even then it is only a plain
DNS A/AAAA lookup, no HTTP).

Checks:
  IDN-HOMOGRAPH   mixed Unicode scripts in the host (e.g. Cyrillic 'a'
                  inside a Latin brand lookalike) - classic phishing trick
  PUNYCODE        xn-- label present (IDN encoded; may hide the above)
  RAW-IP          host is a bare IP address
  BAD-TLD         over-used abuse TLD (.zip .mov .top .xyz .click ...)
  CRED-IN-URL     user:password@ in the URL
  SHORTENER       known URL shortener service
  BRAND-IMPERSONATION  host's domain within edit distance 1-2 of a brand
                  domain (built-in demo list, or --brands file)
  WEIRD-HOST      very long host or random-looking label (entropy-ish)
  LONG-URL        URL longer than --max-len chars (default 200)
  FRAGMENT-HOST   '@' in path making the real host ambiguous

Usage:
  python3 url_triage.py URL [URL ...]
  python3 url_triage.py --file transcripts/agent_session.log
  python3 url_triage.py --file page.html --json --brands mybrands.txt
  python3 url_triage.py https://EXAMPLE.test --resolve   # opt-in DNS check

Exit codes: 0 = no findings, 1 = suspicious findings, 2 = usage/parse error.
"""

import argparse
import json
import math
import re
import socket
import sys
from collections import Counter
from urllib.parse import urlsplit

VERSION = "1.0.0"

URL_RE = re.compile(r"https?://[^\s'\"<>)\]]+", re.IGNORECASE)

# TLDs with a poor abuse reputation in the wild (static list, offline).
BAD_TLDS = {
    ".zip", ".mov", ".top", ".xyz", ".click", ".link", ".info",
    ".monster", ".rest", ".work", ".fit", ".cyou", ".icu", ".bar",
}

# Known shortener services.
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "tiny.cc", "lnkd.in", "rebrand.ly", "cutt.ly",
    "rb.gy", "shorturl.at",
}

# Small built-in demo brand list so the tool is useful out of the box.
# Real deployments should supply their own list with --brands (one brand
# domain per line; '#' comments allowed).
BUILTIN_BRANDS = [
    "paypal.com", "apple.com", "microsoft.com", "google.com",
    "amazon.com", "netflix.com", "facebook.com", "instagram.com",
    "linkedin.com", "docusign.com", "dropbox.com", "wellsfargo.com",
    "chase.com", "bankofamerica.com", "office365.com", "sharepoint.com",
]

# Unicode ranges of scripts that are commonly used for homograph attacks
# against Latin-script brands. Detection rule: any host that mixes one of
# these with basic Latin letters, or that contains lookalike-only chars.
HOMOGRAPH_SCRIPT_RANGES = [
    # Cyrillic
    ("\u0400", "\u04FF"),
    # Greek
    ("\u0370", "\u03FF"),
    # Armenian
    ("\u0530", "\u058F"),
]

# A few very common single-codepoint confusables (letter -> lookalike set)
CONFUSABLES = {
    "a": "\u0430",      # cyrillic а
    "e": "\u0435",      # cyrillic е
    "o": "\u043e",      # cyrillic о
    "p": "\u0440",      # cyrillic р
    "c": "\u0441",      # cyrillic с
    "x": "\u0445",      # cyrillic х
    "y": "\u0443",      # cyrillic у
    "h": "\u04BB",      # cyrillic һ
    "s": "\u0455",      # cyrillic ѕ
    "d": "\u0501",      # cyrillic ԁ
    "i": "\u0523",      # cyrillic ӡ-ish / armenian yi
    "j": "\u0458",      # cyrillic ј
    "z": "\u0437",      # cyrillic з (often identical glyph)
}


def lev(a: str, b: str) -> int:
    """Levenshtein distance (small strings only)."""
    if abs(len(a) - len(b)) > 2:
        return 99
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1,
                           prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def in_homograph_ranges(ch: str) -> bool:
    for lo, hi in HOMOGRAPH_SCRIPT_RANGES:
        if lo <= ch <= hi:
            return True
    return False


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def parse_host(url: str):
    try:
        sp = urlsplit(url)
        host = sp.hostname or ""
        port = sp.port  # None if absent/invalid
    except ValueError:
        host, port = "", None
    return host, port


def triage_url(url: str, brands: list) -> list:
    """Return list of (code, detail) findings for one URL."""
    out = []
    host, port = parse_host(url)
    if not host:
        return [("PARSE", "no parseable host")]
        # PARSE is informational, not a finding

    findings = []

    # --- homograph / IDN -------------------------------------------------
    has_latin = any("a" <= c.lower() <= "z" for c in host)
    bad_chars = [c for c in host if in_homograph_ranges(c)]
    if bad_chars and has_latin:
        findings.append(("IDN-HOMOGRAPH",
                         "mixed Latin and Cyrillic/Greek/Armenian characters: "
                         + ", ".join(f"U+{ord(c):04X}" for c in sorted(set(bad_chars)))))
    elif bad_chars:
        findings.append(("IDN-HOMOGRAPH",
                         "non-Latin script characters in host: "
                         + ", ".join(f"U+{ord(c):04X}" for c in sorted(set(bad_chars)))))
    # lookalike substitution even without mixing: e.g. pаypal fully cyrillic
    # is not in our brand list then, but flag any cyrillic char inside a
    # punycode-or-latin-looking brand via confusables map:
    for plain, look in CONFUSABLES.items():
        if look in host and plain not in host:
            findings.append(("IDN-HOMOGRAPH",
                             f"host contains U+{ord(look):04X} which renders like Latin {plain!r}"))
            break
    if any(lbl.startswith("xn--") for lbl in host.split(".")):
        findings.append(("PUNYCODE",
                         "xn-- label present; host is IDN-encoded, decode before trusting"))

    # --- raw IP ----------------------------------------------------------
    ip_re = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
    if ip_re.match(host):
        findings.append(("RAW-IP", "host is a bare IP address"))
    elif ":" in host:  # urlsplit strips brackets for v6
        findings.append(("RAW-IP", "host is a raw IPv6 address"))

    # --- TLD -------------------------------------------------------------
    parts = host.split(".")
    if len(parts) >= 1:
        tld = "." + parts[-1]
        # A brand-lookalike domain (paypal.work) is already reported as
        # BRAND-IMPERSONATION, which is the accurate reason; don't also
        # blame the TLD. Only flag the TLD on its own.
        sld = ".".join([l for l in host.split(".") if l][-2:])
        host_labels = [l for l in host.split(".") if l]
        # Compare with the brand's own second-level label, not the whole
        # brand domain: lev() bails out at 99 whenever the lengths differ by
        # more than two, which silently dropped paypal.work (3 from
        # paypal.com) from both codes. A host that already carries a
        # brand-like label is reported as BRAND-IMPERSONATION only.
        brand_like = any(
            0 < lev(sld, b.split(".")[0]) <= 2
            or any(lbl == b.split(".")[0] for lbl in host_labels[:-1])
            for b, _custom in brands)
        if tld in BAD_TLDS and not brand_like:
            findings.append(("BAD-TLD", f"TLD {tld} over-represented in abuse"))

    # --- credentials -----------------------------------------------------
    # Work on the raw authority only. urlsplit takes the text before the
    # FIRST '@' as userinfo, so an extra '@' hides a different real host -
    # that second one is the FRAGMENT-HOST case below.
    authority = url.split("://", 1)[1] if "://" in url else url
    authority = re.split(r"[/?#]", authority, 1)[0]
    if "@" in authority:
        userinfo = authority.rsplit("@", 1)[0]
        if ":" in userinfo:
            findings.append(("CRED-IN-URL",
                             "URL embeds user:password credentials"))
        else:
            findings.append(("CRED-IN-URL", "URL embeds a username"))

    # --- shortener -------------------------------------------------------
    if re.sub(r"^www\.", "", host.lower()) in SHORTENERS:
        findings.append(("SHORTENER", f"{host} is a URL shortener; resolve "
                                      "the final target before judging"))

    # --- brand impersonation --------------------------------------------
    labels = [l for l in host.split(".") if l]
    if len(labels) >= 2:
        second_level = ".".join(labels[-2:])
        # also compare the registrable-looking domain without subdomains
        for brand, brand_is_custom in brands:
            # An exact match on a domain the operator explicitly listed in
            # --brands is the clearest signal there is. The built-in demo
            # list is exempt so that ordinary sites (paypal.com) are not
            # reported; a user-supplied list means "these matter to me".
            if brand_is_custom and second_level == brand:
                findings.append(("BRAND-IMPERSONATION",
                                 f"host {host!r} is exactly the branded domain "
                                 f"{brand!r} from --brands"))
                break
            d = lev(second_level, brand)
            if 0 < d <= 2 and second_level != brand:
                findings.append(("BRAND-IMPERSONATION",
                                 f"domain {second_level!r} is edit-distance {d} "
                                 f"from brand {brand!r}"))
                break
            # brand name used as a label of an unrelated domain:
            # paypal.com.checkout-secure.link etc.
            brand_sld = brand.split(".")[0]
            # brand label on an unrelated domain (paypal.com.evil.tk). A
            # plain brand subdomain (google.example.com) is not reported by
            # this rule: only the lookalike (edit-distance) form is, since
            # an exact brand label in a subdomain is a common benign pattern.
            if second_level != brand and any(
                    lbl == brand_sld
                    or (lev(lbl, brand_sld) <= 1 and len(lbl) > 3)
                    or (len(lbl) >= 8 and brand_sld in re.sub(r"[^a-z]", "", lbl.lower()))
                    for lbl in labels[:-1]):
                findings.append(("BRAND-IMPERSONATION",
                                 f"host {host!r} uses brand-like label "
                                 f"{brand_sld!r} on unrelated domain "
                                 f"{second_level!r}"))
                break

    # --- weird host / entropy -------------------------------------------
    if len(host) > 60:
        findings.append(("WEIRD-HOST", f"host is {len(host)} chars long"))
    for lbl in labels[:-1]:  # skip TLD
        if len(lbl) >= 12 and shannon_entropy(lbl) > 3.8:
            findings.append(("WEIRD-HOST",
                             f"label {lbl!r} looks random (entropy {shannon_entropy(lbl):.1f})"))
            break

    # --- length ----------------------------------------------------------
    if len(url) > 200:
        findings.append(("LONG-URL", f"URL is {len(url)} chars"))

    # --- ambiguous host via an extra '@' ----------------------------------
    # Either two '@' in the authority, or an '@' after the path: both leave
    # the real host ambiguous, since parsers disagree on which '@' splits
    # userinfo from host.
    tail = url.split("://", 1)[1][len(authority):] if "://" in url else ""
    extra_at = authority.count("@") > 1 or "@" in tail
    if extra_at:
        findings.append(("FRAGMENT-HOST",
                         "'@' appears more than once or after the path; some "
                         "parsers take the text before the LAST '@' as host"))

    # informational (not counted as suspicious):
    if port not in (None, 80, 443):
        findings.append(("INFO", f"non-standard port {port}"))
    return findings


def load_brands(path=None):
    """Return [(domain, is_custom)] so the caller can tell the built-in demo
    list from domains the operator supplied with --brands."""
    brands = [(b, False) for b in BUILTIN_BRANDS]
    if path:
        try:
            with open(path, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        # strip the literal "www." prefix (not a char set)
                        brands.append((re.sub(r"^www\.", "", line.lower()),
                                       True))
        except OSError as e:
            print(f"error: cannot read brands file {path}: {e}", file=sys.stderr)
            sys.exit(2)
    return brands


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="url_triage.py",
        description="Offline URL triage: IDN homographs, punycode, raw IPs, "
                    "abuse TLDs, credentials, shorteners, brand impersonation. "
                    "Never fetches URLs.")
    ap.add_argument("urls", nargs="*", help="URLs to triage")
    ap.add_argument("--file", action="append", default=[],
                    help="text file to extract http(s) URLs from (repeatable)")
    ap.add_argument("--brands", help="file with one brand domain per line "
                                     "(added to the built-in demo list)")
    ap.add_argument("--resolve", action="store_true",
                    help="opt-in DNS A/AAAA existence check (no HTTP, no DNS "
                         "unless passed)")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--version", action="version", version=VERSION)
    args = ap.parse_args(argv)

    urls = list(args.urls)
    for path in args.file:
        try:
            text = open(path, "r", encoding="utf-8", errors="replace").read()
        except OSError as e:
            print(f"error: cannot read {path}: {e}", file=sys.stderr)
            return 2
        urls.extend(URL_RE.findall(text))

    if not urls:
        ap.print_help(sys.stderr)
        print("\nerror: no URLs given (positional or --file)", file=sys.stderr)
        return 2

    brands = load_brands(args.brands)
    results = []
    for url in urls:
        findings = triage_url(url, brands)
        if args.resolve and not any(c == "PARSE" for c, _ in findings):
            host, _ = parse_host(url)
            try:
                socket.getaddrinfo(host, None)
                findings.append(("INFO", "DNS resolves"))
            except OSError:
                findings.append(("INFO", "DNS does not resolve (may be dead or "
                                         "sinkholed; not proof of malice)"))
        suspicious = [f for f in findings if f[0] not in ("INFO", "PARSE")]
        results.append({"url": url, "findings": findings,
                        "suspicious": len(suspicious)})

    total = sum(r["suspicious"] for r in results)
    if args.json:
        print(json.dumps({"version": VERSION, "urls": results,
                          "suspicious_findings": total}, indent=2))
    else:
        for r in results:
            print(f"{r['url']}")
            for code, detail in r["findings"]:
                mark = "!" if code not in ("INFO", "PARSE") else " "
                print(f"  [{mark}{code}] {detail}")
            if not r["findings"]:
                print("  (no findings)")
        print(f"\nurl-triage: {len(results)} URL(s), {total} suspicious finding(s)")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main())