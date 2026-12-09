#!/usr/bin/env python3
"""eml_triage.py — offline, read-only triage of suspicious .eml files.

Scores each message on phishing/impersonation signal classes (authentication
failures, sender/Reply-To mismatch, lookalike domains, malicious URL traits,
dangerous or double-extension attachments, urgency/lure wording, ClickFix-style
instructions) and prints a verdict with the evidence.

Standard library only. Never sends mail, never fetches URLs, never modifies
anything. Point it at YOUR OWN suspicious mail (a copy saved as .eml, a mailbox
export), not at anyone else's systems.

Usage:
  python3 eml_triage.py message.eml [more.eml ...]
  python3 eml_triage.py ./collected_emls --json
  python3 eml_triage.py message.eml --indicators iocs.txt
  python3 eml_triage.py --help
"""

import argparse
import email
import email.policy
import email.utils
import json
import os
import re
import sys
from html.parser import HTMLParser
from urllib.parse import urlparse, unquote

DANGEROUS_EXT = {
    ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".vbs", ".vbe", ".js",
    ".jse", ".wsf", ".wsh", ".msi", ".msp", ".hta", ".cpl", ".jar", ".lnk",
    ".iso", ".img", ".vhd", ".reg", ".ps1", ".psm1", ".chm", ".url",
    ".docm", ".xlsm", ".pptm", ".dotm", ".xlm", ".dll", ".sys", ".apk",
}
DOUBLE_EXT_RE = re.compile(
    r"\.(pdf|doc|docx|xls|xlsx|ppt|pptx|txt|csv|jpg|png|zip)\.(exe|scr|bat|cmd|js|vbs|jse|wsf|lnk|iso|img|hta|pif|com|msi|jar)$",
    re.IGNORECASE,
)
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rb.gy", "short.io", "cutt.ly", "rebrand.ly", "lnkd.in", "tiny.cc",
}
URGENCY_PATTERNS = [
    (r"\b(urgent|immediately|immediate action)\b", "urgency wording"),
    (r"\b(24|48|72)\s*(hours|hrs)\b", "time pressure (24/48/72 hours)"),
    (r"\b(suspend(ed)?|deactivat\w+|lock(ed)?|terminat\w+)\b", "account-threat wording"),
    (r"\bverify your (account|identity|password)\b", "credential-verify lure"),
    (r"\b(unusual|suspicious) (sign-?in|activity|login)\b", "fake sign-in alert lure"),
    (r"\b(wire transfer|gift ?card|bitcoin|crypto(currenc\w+)? payment)\b", "payment fraud lure"),
    (r"\b(refund|invoice|payment) (overdue|attached|required)\b", "invoice lure"),
]
CLICKFIX_PATTERNS = [
    (r"\bwin\s*\+\s*r\b", "ClickFix: Win+R instruction"),
    (r"\bpaste (this|the following|it) into\b", "ClickFix: paste-into-box instruction"),
    (r"powershell(\.exe)?\s+-(e|enc|encodedcommand|w|windowstyle\s+hidden)", "encoded/hidden PowerShell"),
    (r"\brundll32\b|\bmshta\b|\bcscript\b", "suspicious launcher wording"),
    (r"\b(ctrl|control)\s*\+\s*(c|v)\b.*\b(terminal|run|command)\b", "ClickFix: copy-paste-into-terminal"),
]
URL_RE = re.compile(r"""(?:href|src|action)\s*=\s*['"]?([^'"\s>]+)""", re.IGNORECASE)


class LinkCollector(HTMLParser):
    def __init__(self):
        super().__init__()
        self.urls = []

    def handle_starttag(self, tag, attrs):
        for k, v in attrs:
            if k in ("href", "src", "action") and v:
                self.urls.append((tag, k, v))


def read_msg(path):
    with open(path, "rb") as fh:
        return email.message_from_binary_file(fh, policy=email.policy.compat32)


def get_headers(msg):
    return [(k.lower(), v) for k, v in msg.items()]


def decode_mime_words(value):
    try:
        from email.header import decode_header, make_header
        return str(make_header(decode_header(value or "")))
    except Exception:
        return value or ""


def domain_of(addr):
    """Return lowercase domain from an address like 'Name <user@Domain>'."""
    name, addr = email.utils.parseaddr(addr or "")
    return addr.split("@")[-1].lower().strip() if addr else ""


def all_urls(msg):
    urls = []
    # HTML parts
    for part in msg.walk():
        ctype = part.get_content_type()
        if ctype == "text/html":
            try:
                payload = part.get_payload(decode=True)
                text = payload.decode("utf-8", "replace") if payload else ""
            except Exception:
                continue
            p = LinkCollector()
            try:
                p.feed(text)
            except Exception:
                pass
            for _, _, u in p.urls:
                urls.append(u)
            for m in URL_RE.findall(text):
                urls.append(m)
        elif ctype == "text/plain":
            try:
                payload = part.get_payload(decode=True)
                text = payload.decode("utf-8", "replace") if payload else ""
            except Exception:
                continue
            urls.extend(re.findall(r"https?://[^\s<>\"']+", text))
    return urls


def load_indicators(path):
    """Optional file of literal indicators (domains, URLs, IPs, substrings)."""
    items = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                if line.startswith("#"):
                    continue
            else:
                if ":" in line and line.split(":", 1)[0] in ("ip", "domain", "url", "hash", "text"):
                    line = line.split(":", 1)[1].strip()
                items.append(line.lower())
    return items


def triage(path, indicators=()):
    findings = []  # (severity, name, detail)

    def add(sev, name, detail):
        findings.append({"severity": sev, "signal": name, "detail": detail})

    msg = read_msg(path)
    headers = get_headers(msg)
    hdr_map = {}
    for k, v in headers:
        hdr_map.setdefault(k, []).append(v)

    from_hdr = decode_mime_words(hdr_map.get("from", [""])[0])
    to_hdr = decode_mime_words(hdr_map.get("to", [""])[0])
    subject = decode_mime_words(hdr_map.get("subject", [""])[0])
    reply_to = decode_mime_words(hdr_map.get("reply-to", [""])[0]) if "reply-to" in hdr_map else ""

    from_dom = domain_of(from_hdr)
    from_name = email.utils.parseaddr(from_hdr)[0]

    # 1. Authentication results (SPF / DKIM / DMARC)
    auth = " ".join(hdr_map.get("authentication-results", []))
    if auth:
        low = auth.lower()
        if "spf=fail" in low or "spf=softfail" in low:
            add("high", "spf_fail", "SPF check failed")
        if "dkim=fail" in low:
            add("high", "dkim_fail", "DKIM check failed")
        if re.search(r"dmarc=fail", low):
            add("high", "dmarc_fail", "DMARC check failed")
    else:
        add("medium", "no_auth_results", "No Authentication-Results header (unverified sender)")

    # 2. Received chain
    if len(hdr_map.get("received", [])) == 0:
        add("medium", "no_received", "No Received headers (missing routing trail)")

    # 3. Reply-To mismatch
    if reply_to:
        rt_dom = domain_of(reply_to)
        if rt_dom and from_dom and rt_dom != from_dom:
            add("high", "replyto_mismatch",
                f"From domain {from_dom} != Reply-To domain {rt_dom}")

    # 4. Display-name impersonation: name field contains an @ or a domain-looking string
    if "@" in from_name or re.search(r"[a-z0-9-]+\.(com|net|org|io|gov|edu|co|info|biz)\b",
                                     from_name.lower()):
        add("medium", "display_name_domain", f"Display name contains address/domain text: {from_name!r}")

    # 5. URLs
    urls = all_urls(msg)
    seen = set()
    for u in urls:
        u = u.strip().strip("'\"")
        if not u or u.startswith(("cid:", "mailto:", "data:")) or u in seen:
            continue
        seen.add(u)
        try:
            parsed = urlparse(u if "://" in u else "http://" + u)
            host = (parsed.hostname or "").lower()
        except Exception:
            host = ""
        if not host:
            continue
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
            add("high", "ip_literal_url", f"URL uses raw IP: {u[:100]}")
        if host.startswith("xn--") or ".xn--" in host:
            add("high", "idn_url", f"Internationalized (punycode) domain: {host}")
        if host in SHORTENERS or any(host.endswith("." + s) for s in SHORTENERS):
            add("medium", "shortener_url", f"URL shortener: {u[:100]}")
        decoded = unquote(u).lower()
        if decoded != u.lower():
            add("low", "percent_encoded_url", f"Percent-encoded URL: {u[:100]}")
        for ind in indicators:
            if ind and (ind in u.lower() or (host and ind == host)):
                add("high", "indicator_match", f"Matches indicator {ind!r}: {u[:100]}")
                break

    # 6. Attachments
    for part in msg.walk():
        if part.get_content_disposition() != "attachment" and not part.get_filename():
            continue
        fname = part.get_filename() or ""
        fname = decode_mime_words(fname)
        low = fname.lower()
        if any(low.endswith(ext) for ext in DANGEROUS_EXT):
            add("high", "dangerous_attachment", f"Executable-type attachment: {fname!r}")
        if DOUBLE_EXT_RE.search(low):
            add("high", "double_extension", f"Double-extension attachment: {fname!r}")
        if low.endswith((".html", ".htm", ".svg", ".xml")):
            add("medium", "scriptable_attachment", f"Script-capable attachment: {fname!r}")
        ctype = part.get_content_type()
        if ctype.startswith("text/") and not any(low.endswith(e) for e in (".txt", ".csv", ".log")):
            add("low", "text_attachment_type", f"{fname!r} has content-type {ctype}")

    # 7. Body lure wording
    body_parts = []
    for part in msg.walk():
        if part.get_content_maintype() == "text":
            try:
                payload = part.get_payload(decode=True)
                if payload:
                    body_parts.append(payload.decode("utf-8", "replace"))
            except Exception:
                pass
    body = " ".join(body_parts).lower()
    for pat, label in URGENCY_PATTERNS:
        if re.search(pat, body):
            add("medium", "lure_wording", label)
    for pat, label in CLICKFIX_PATTERNS:
        if re.search(pat, body, re.IGNORECASE):
            add("high", "clickfix_instruction", label)
    for ind in indicators:
        if ind and ind in body and not any(f["signal"] == "indicator_match" for f in findings):
            add("high", "indicator_match", f"Body matches indicator {ind!r}")
            break

    # Scoring
    weights = {"high": 5, "medium": 2, "low": 1}
    score = sum(weights[f["severity"]] for f in findings)
    n_high = sum(1 for f in findings if f["severity"] == "high")
    if score >= 8 or n_high >= 2:
        verdict = "SUSPICIOUS"
    elif score >= 3 or n_high >= 1:
        verdict = "REVIEW"
    elif score > 0:
        verdict = "LOW"
    else:
        verdict = "BENIGN"

    return {
        "file": path,
        "verdict": verdict,
        "score": score,
        "subject": subject,
        "from": from_hdr,
        "to": to_hdr,
        "date": hdr_map.get("date", [""])[0],
        "findings": findings,
    }


def render_text(r):
    lines = [
        f"== {r['file']} ==",
        f"Verdict: {r['verdict']} (score {r['score']})",
        f"Subject: {r['subject']}",
        f"From: {r['from']}",
        f"To: {r['to']}",
        f"Date: {r['date']}",
    ]
    if r["findings"]:
        lines.append("Findings:")
        for f in r["findings"]:
            lines.append(f"  [{f['severity'].upper():6}] {f['signal']}: {f['detail']}")
    else:
        lines.append("Findings: none")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="eml_triage.py",
        description="Offline read-only triage of suspicious .eml files for "
                    "phishing/impersonation signal classes. Never sends mail "
                    "or fetches URLs.",
    )
    ap.add_argument("paths", nargs="+", help=".eml file(s) or a directory of them")
    ap.add_argument("--indicators", metavar="FILE",
                    help="file of literal indicators (domains/URLs/IPs/substrings, one per line)")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--min-score", type=int, default=0,
                    help="exit 1 if any message scores at least this (default 0: exit 0 unless error)")
    args = ap.parse_args(argv)

    files = []
    for p in args.paths:
        if os.path.isdir(p):
            for name in sorted(os.listdir(p)):
                if name.lower().endswith((".eml", ".txt")):
                    files.append(os.path.join(p, name))
        elif os.path.isfile(p):
            files.append(p)
        else:
            print(f"error: no such file: {p}", file=sys.stderr)
            return 2

    indicators = []
    if args.indicators:
        try:
            indicators = load_indicators(args.indicators)
        except OSError as e:
            print(f"error: cannot read indicators: {e}", file=sys.stderr)
            return 2

    results = []
    for f in files:
        try:
            results.append(triage(f, indicators))
        except Exception as e:  # a malformed .eml must not kill the run
            results.append({"file": f, "verdict": "ERROR", "score": 0,
                            "subject": "", "from": "", "to": "", "date": "",
                            "findings": [{"severity": "medium", "signal": "parse_error",
                                          "detail": str(e)}]})

    if args.json:
        print(json.dumps(results, indent=2, ensure_ascii=False))
    else:
        print("\n\n".join(render_text(r) for r in results))
        verdicts = ", ".join(f"{r['file']}={r['verdict']}" for r in results)
        print(f"\nSummary: {len(results)} message(s): {verdicts}")

    if args.min_score and any(r["score"] >= args.min_score for r in results):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())