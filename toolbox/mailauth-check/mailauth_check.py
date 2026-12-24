#!/usr/bin/env python3
"""mailauth-check — read-only DNS audit of a domain's mail-authentication posture.

Answers the question every phishing/BEC response starts with: "could an
attacker send mail that looks like it came from our domain?" by reading
public DNS records only:

  * SPF   (TXT v=spf1 at the apex)      — presence, all-mechanism strength,
                                          multiple-record permerror, lookup budget
  * DMARC (TXT at _dmarc.<domain>)      — presence, policy p=, rua reporting
  * DKIM  (TXT at <selector>._domainkey)<domain> — under selectors you give
                                          (or a small common list; absence is
                                          NOT proof of no DKIM)
  * CAA / MX — informational inventory (does the domain take mail at all)

It never connects to a mail server, never sends mail, never scans hosts:
the only traffic is DNS queries (TXT/CAA/MX/A) to a resolver, exactly what
your own mail client does when it resolves a name.

Usage:
  mailauth_check.py DOMAIN [DOMAIN...]
  mailauth_check.py --domains-file domains.txt
  mailauth_check.py example.com --json
  mailauth_check.py example.com --resolver 1.1.1.1:53 --timeout 3

Exit codes (fail-closed):
  0 = posture good (SPF with -all, DMARC with p=reject/quarantine, no errors)
  1 = weaknesses found (any HIGH/MEDIUM finding)
  2 = could not complete the audit (DNS failure / bad input); unknown != safe
"""
import argparse
import json
import os
import random
import re
import socket
import struct
import sys

# ---------------------------------------------------------------------------
# Minimal DNS client (stdlib only): query builder, response parser, resolver.
# ---------------------------------------------------------------------------

QTYPE = {"A": 1, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257}
RCODE_NAMES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}
RCODE_SERVFAIL, RCODE_REFUSED = 2, 5


def encode_qname(name):
    """Domain name -> DNS wire format labels."""
    out = b""
    for label in name.strip(".").split("."):
        if not label:
            continue
        if len(label) > 63:
            raise ValueError("label too long: %r" % label)
        out += bytes([len(label)]) + label.encode("idna")
    return out + b"\x00"


def build_query(name, qtype, qid=None):
    """Build a standard DNS query packet."""
    if qid is None:
        qid = random.randint(0, 0xFFFF)
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)  # RD=1
    return header + encode_qname(name) + struct.pack(">HH", QTYPE[qtype], 1)


def _read_name(data, offset):
    """Read a (possibly compressed) DNS name. Returns (name, new_offset)."""
    labels = []
    jumped = False
    end = offset
    while True:
        if offset >= len(data):
            raise ValueError("truncated name")
        ln = data[offset]
        if ln & 0xC0 == 0xC0:  # compression pointer
            if offset + 1 >= len(data):
                raise ValueError("truncated pointer")
            ptr = ((ln & 0x3F) << 8) | data[offset + 1]
            if ptr >= len(data):
                raise ValueError("pointer out of range")
            if not jumped:
                end = offset + 2
            jumped = True
            offset = ptr
            continue
        if ln == 0:
            if not jumped:
                end = offset + 1
            break
        if offset + 1 + ln > len(data):
            raise ValueError("truncated label")
        labels.append(data[offset + 1:offset + 1 + ln].decode("idna"))
        offset += 1 + ln
    return ".".join(labels), end


def parse_response(data):
    """Parse a DNS response packet.

    Returns dict: rcode, answers=[{name, type, rdata}] where rdata is
    'str' for TXT (joined strings), 'CAA', 'MX', or raw hex for others.
    """
    if len(data) < 12:
        raise ValueError("response too short")
    qid, flags, qdcount, ancount, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
    rcode = flags & 0x0F
    off = 12
    for _ in range(qdcount):
        _name, off = _read_name(data, off)
        off += 4  # qtype + qclass
    answers = []
    for _ in range(ancount):
        name, off = _read_name(data, off)
        if off + 10 > len(data):
            raise ValueError("truncated record header")
        rtype, _rclass, _ttl, rdlength = struct.unpack(">HHIH", data[off:off + 10])
        off += 10
        rdata = data[off:off + rdlength]
        off += rdlength
        entry = {"name": name, "type": rtype}
        if rtype == QTYPE["TXT"]:
            strings, p = [], 0
            while p < len(rdata):
                slen = rdata[p]
                strings.append(rdata[p + 1:p + 1 + slen].decode("utf-8", "replace"))
                p += 1 + slen
            entry["rdata"] = " ".join(strings)
        elif rtype == QTYPE["CAA"]:
            flags_c, p = rdata[0], 1
            tlen = rdata[p]
            tag = rdata[p + 1:p + 1 + tlen].decode("utf-8", "replace")
            value = rdata[p + 1 + tlen:].decode("utf-8", "replace")
            entry["rdata"] = {"flags": flags_c, "tag": tag, "value": value}
        elif rtype == QTYPE["MX"]:
            pref = struct.unpack(">H", rdata[:2])[0]
            host, _ = _read_name(data, off - rdlength + 2)
            entry["rdata"] = {"preference": pref, "host": host}
        else:
            entry["rdata"] = rdata.hex()
        answers.append(entry)
    return {"id": qid, "rcode": rcode, "answers": answers}


def read_resolvers(explicit=None):
    """Resolver list: --resolver wins, else /etc/resolv.conf, else 1.1.1.1."""
    if explicit:
        host, _sep, port = explicit.rpartition(":")
        if not host:            # no ":" at all -> the whole string is the host
            host, port = explicit, "53"
        try:
            port = int(port)
        except ValueError:
            raise ValueError("bad --resolver %r: port must be a number" % explicit)
        if not 1 <= port <= 65535:
            raise ValueError("bad --resolver %r: port out of range" % explicit)
        return [(host, port)]
    resolvers = []
    try:
        with open("/etc/resolv.conf", "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.startswith("nameserver"):
                    parts = line.split()
                    if len(parts) >= 2 and re.match(r"^\d+\.\d+\.\d+\.\d+$", parts[1]):
                        resolvers.append((parts[1], 53))
    except OSError:
        pass
    return resolvers or [("1.1.1.1", 53)]


def dns_query(name, qtype, resolvers, timeout=4.0, sock=None):
    """Query `name` for `qtype` across resolvers. Returns parsed response or raises."""
    packet = build_query(name, qtype)
    udp = sock or socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if sock is None:
        udp.settimeout(timeout)
    qid = struct.unpack(">H", packet[:2])[0]
    last_err = None
    for host, port in resolvers:
        try:
            udp.sendto(packet, (host, port))
            data, _addr = udp.recvfrom(4096)
            resp = parse_response(data)
            if resp["id"] != qid:
                raise ValueError("DNS id mismatch (possible spoofing)")
            if resp["rcode"] in (RCODE_SERVFAIL, RCODE_REFUSED):
                # Resolver is reachable but could not answer; try the next one.
                last_err = ValueError("resolver %s returned %s" % (
                    host, RCODE_NAMES.get(resp["rcode"], resp["rcode"])))
                continue
            return resp
        except (socket.timeout, OSError, ValueError, struct.error) as exc:
            last_err = exc
    raise RuntimeError("DNS query %s %s failed on all %d resolver(s): %s"
                       % (qtype, name, len(resolvers), last_err))


# ---------------------------------------------------------------------------
# Posture evaluation (pure functions — easy to test offline)
# ---------------------------------------------------------------------------

HIGH, MED, LOW = "HIGH", "MEDIUM", "LOW"


def finding(severity, code, detail):
    return {"severity": severity, "code": code, "detail": detail}


def evaluate_spf(txt_records, spf_found_flag):
    """Evaluate root TXT records for SPF posture. Returns (findings, info)."""
    findings = []
    info = {"records": txt_records, "lookups_declared": 0, "all_mechanism": None}
    spf_records = [r for r in txt_records if re.search(r"v=spf1", r, re.I)]
    if not spf_records:
        return findings, info  # caller handles absence

    # RFC 7208 §4.6.4: include, a, mx, exists and redirect each count toward
    # the 10-lookup limit; 'ptr' does not (deprecated).
    lookup_count = 0
    for r in spf_records:
        for tok in r.split():
            base = re.split(r"[=:]", re.sub(r"^[~+?-]", "", tok.lower()))[0]
            if base in ("include", "a", "mx", "exists", "redirect"):
                lookup_count += 1
    info["lookups_declared"] = lookup_count

    if len(spf_records) > 1:
        findings.append(finding(
            HIGH, "SPF_MULTIPLE_RECORDS",
            "%d v=spf1 TXT records: RFC 7208 says receivers MUST permerror — "
            "SPF is effectively broken" % len(spf_records)))
    elif info["lookups_declared"] > 10:
        findings.append(finding(
            MED, "SPF_LOOKUP_BUDGET",
            "record declares %d DNS lookups (include/a/mx/exists/redirect); "
            "limit is 10 — receivers may soft-fail/ignore SPF" % info["lookups_declared"]))


    all_tokens = set()
    for r in spf_records:
        for tok in r.split():
            t = tok.lower()
            if t in ("all", "-all", "~all", "?all", "+all"):
                all_tokens.add(t)
                qual = t[0] if t[0] in "+-~?" else "+"
                if info["all_mechanism"] is None:
                    info["all_mechanism"] = qual + "all"
    if "+all" in all_tokens or "all" in all_tokens:
        findings.append(finding(
            HIGH, "SPF_ALLOW_ALL",
            "SPF ends in +all / bare 'all': explicitly authorizes ANY sender"))
    elif "-all" not in all_tokens and info["all_mechanism"] is not None:
        findings.append(finding(
            LOW, "SPF_SOFTFAIL_ONLY",
            "only a softfail (~all or ?all): most receivers treat it as weak — "
            "prefer -all once legitimate senders are enumerated"))

    return findings, info


def evaluate_dmarc(txt_records):
    findings, info = [], {"policy": None, "rua": None, "pct": None}
    if not txt_records:
        return findings, info
    rec = txt_records[0]
    pm = re.search(r"(?<![a-z0-9_])p\s*=\s*([a-z]+)", rec, re.I)
    info["policy"] = pm.group(1).lower() if pm else None
    rua = re.findall(r"rua\s*=\s*mailto:([^;\s]+)", rec, re.I)
    info["rua"] = rua[0] if rua else None
    pct = re.search(r"(?<![a-z0-9_])pct\s*=\s*(\d+)", rec, re.I)
    info["pct"] = int(pct.group(1)) if pct else None
    if info["policy"] is None:
        findings.append(finding(HIGH, "DMARC_NO_POLICY",
                                "DMARC record has no p= tag — policy undefined"))
    elif info["policy"] == "none":
        findings.append(finding(
            MED, "DMARC_POLICY_NONE",
            "p=none: monitoring only — spoofed mail still delivered; "
            "move to quarantine/reject once rua reports are clean"))
    if not info["rua"]:
        findings.append(finding(
            LOW, "DMARC_NO_RUA",
            "no rua= reporting address — you cannot see who fails your policy"))
    return findings, info


def evaluate_dkim(txt_records, selectors_checked):
    findings, info = [], {"selectors_checked": selectors_checked, "present": []}
    for rec in txt_records:
        if re.search(r"v=dkim1", rec, re.I):
            info["present"].append(rec[:64])
    if not info["present"]:
        findings.append(finding(
            LOW, "DKIM_NOT_FOUND_COMMON_SELECTORS",
            "no DKIM key under the %d selectors checked — NOT proof of "
            "absence; ask the mail vendor for its selector" % len(selectors_checked)))
    return findings, info


def evaluate_domain_result(domain, dns):
    """Combine resolver results into findings for one domain."""
    findings = []
    result = {
        "domain": domain, "spf": None, "dmarc": None, "dkim": None,
        "caa": None, "mx_count": 0, "findings": findings,
    }

    root_txt = dns["root_txt"]
    spf_records = [t for t in root_txt if re.search(r"v=spf1", t, re.I)]
    if spf_records:
        f, info = evaluate_spf(root_txt, True)
        result["spf"] = {"present": True, **info}
        findings.extend(f)
    else:
        result["spf"] = {"present": False}
        findings.append(finding(
            HIGH, "SPF_MISSING",
            "no SPF record: envelope-from senders are unauthenticated — "
            "anyone may claim the domain as bounce address"))

    if dns["dmarc_txt"]:
        f, info = evaluate_dmarc(dns["dmarc_txt"])
        result["dmarc"] = {"present": True, **info}
        findings.extend(f)
    else:
        result["dmarc"] = {"present": False}
        findings.append(finding(
            HIGH, "DMARC_MISSING",
            "no DMARC record: receivers get no policy on display-address "
            "spoofing and no failure reports"))

    f, info = evaluate_dkim(dns["dkim_txt"], dns["selectors_checked"])
    result["dkim"] = info
    findings.extend(f)

    result["caa"] = dns.get("caa")
    result["mx_count"] = dns.get("mx_count", 0)

    if result["spf"]["present"] is False and result["dmarc"]["present"] is False:
        # Compound: no SPF and no DMARC is the worst realistic posture.
        findings.append(finding(
            HIGH, "SPOOF_FULL_EXPOSURE",
            "no SPF AND no DMARC: both envelope and display address can be "
            "forged with nothing for receivers to enforce"))

    sev_order = {HIGH: 0, MED: 1, LOW: 2}
    findings.sort(key=lambda f: sev_order[f["severity"]])
    return result


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

DEFAULT_DKIM_SELECTORS = [
    "default", "google", "selector1", "selector2", "k1", "k2",
    "dkim", "mail", "email", "s1", "s2", "zoho", "mx",
]


def collect_dns(domain, resolvers, timeout, selectors):
    """Gather every record needed for one domain. Raises on total failure."""
    def q(name, qtype):
        try:
            return dns_query(name, qtype, resolvers, timeout)
        except RuntimeError as exc:
            sys.stderr.write("warn: %s\n" % exc)
            return None

    root = q(domain, "TXT")
    if root is None:
        raise RuntimeError("cannot reach DNS for %s" % domain)
    if root["rcode"] not in (0, 3):
        raise RuntimeError("DNS rcode %s for %s TXT" % (
            RCODE_NAMES.get(root["rcode"], root["rcode"]), domain))

    root_txt = [a["rdata"] for a in root["answers"]
                if a["type"] == QTYPE["TXT"] and isinstance(a["rdata"], str)]

    dmarc = q("_dmarc." + domain, "TXT")
    dmarc_txt = [a["rdata"] for a in (dmarc or {"answers": []})["answers"]
                 if a["type"] == QTYPE["TXT"] and isinstance(a["rdata"], str)]

    dkim_txt, selectors_checked = [], []
    for sel in selectors:
        resp = q("%s._domainkey.%s" % (sel, domain), "TXT")
        if resp is None:
            continue
        hits = [a["rdata"] for a in resp["answers"]
                if a["type"] == QTYPE["TXT"] and isinstance(a["rdata"], str)]
        if hits:
            selectors_checked.append(sel)
            dkim_txt.extend(hits)

    caa = q(domain, "CAA")
    caa_list = [a["rdata"] for a in (caa or {"answers": []})["answers"]
                if a["type"] == QTYPE["CAA"]]

    mx = q(domain, "MX")
    mx_count = len([a for a in (mx or {"answers": []})["answers"]
                    if a["type"] == QTYPE["MX"]])

    return {
        "root_txt": root_txt, "dmarc_txt": dmarc_txt,
        "dkim_txt": dkim_txt, "selectors_checked": selectors_checked,
        "caa": caa_list, "mx_count": mx_count,
    }


def posture_grade(result):
    """GOOD if SPF exists with -all, DMARC p=reject|quarantine, no HIGH/MEDIUM."""
    bad = any(f["severity"] in (HIGH, MED) for f in result["findings"])
    if bad:
        return "WEAK"
    if (result["spf"].get("all_mechanism") == "-all"
            and result["dmarc"].get("policy") in ("reject", "quarantine")):
        return "GOOD"
    return "ACCEPTABLE"


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="mailauth_check",
        description="Read-only DNS audit of SPF/DMARC/DKIM/CAA mail-auth posture. "
                    "Answers: can an attacker spoof mail from this domain? "
                    "Queries DNS only; never touches a mail server.")
    ap.add_argument("domains", nargs="*", help="domains to audit")
    ap.add_argument("--domains-file", help="file with one domain per line (# comments ok)")
    ap.add_argument("--dkim-selector", action="append", default=None,
                    help="DKIM selector to check (repeatable); default: small common list")
    ap.add_argument("--resolver", help="resolver host[:port] (default: /etc/resolv.conf)")
    ap.add_argument("--timeout", type=float, default=4.0, help="per-query timeout (s)")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    args = ap.parse_args(argv)

    domains = list(args.domains)
    if args.domains_file:
        try:
            with open(args.domains_file, "r", encoding="utf-8") as fh:
                for ln in fh:
                    ln = ln.split("#", 1)[0].strip()  # whole-line and trailing comments
                    if ln:
                        domains.append(ln)
        except OSError as exc:
            sys.stderr.write("error: cannot read domains file: %s\n" % exc)
            return 2
    if not domains:
        ap.print_help()
        return 2

    try:
        resolvers = read_resolvers(args.resolver)
    except ValueError as exc:
        sys.stderr.write("error: %s\n" % exc)
        return 2
    selectors = args.dkim_selector or DEFAULT_DKIM_SELECTORS

    results, errors = [], []
    for domain in domains:
        try:
            dns = collect_dns(domain, resolvers, args.timeout, selectors)
            result = evaluate_domain_result(domain, dns)
            result["posture"] = posture_grade(result)
            results.append(result)
        except (RuntimeError, ValueError) as exc:
            errors.append({"domain": domain, "error": str(exc)})
            results.append({"domain": domain, "posture": "ERROR",
                            "findings": [finding(HIGH, "AUDIT_FAILED", str(exc))]})

    if args.json:
        print(json.dumps({"results": results, "errors": errors}, indent=2))
    else:
        for r in results:
            print("\n== %s — posture: %s ==" % (r["domain"], r["posture"]))
            spf = r.get("spf") or {}
            dmarc = r.get("dmarc") or {}
            dkim = r.get("dkim") or {}
            print("  SPF:   %s%s" % (
                "present" if spf.get("present") else "MISSING",
                " (all=%s, %d lookups declared)" % (
                    spf.get("all_mechanism"), spf.get("lookups_declared", 0))
                if spf.get("present") else ""))
            print("  DMARC: %s%s" % (
                "present" if dmarc.get("present") else "MISSING",
                " (p=%s, pct=%s, rua=%s)" % (
                    dmarc.get("policy"), dmarc.get("pct"), dmarc.get("rua"))
                if dmarc.get("present") else ""))
            print("  DKIM:  %s" % (
                "key found under selectors: %s" % ", ".join(dkim.get("selectors_checked") or [])
                if dkim.get("present") else
                "no key under common selectors (inconclusive)"))
            print("  MX records: %d   CAA: %s" % (
                r.get("mx_count", 0),
                "present" if r.get("caa") else "none"))
            for f in r["findings"]:
                print("  [%-6s] %-28s %s" % (f["severity"], f["code"], f["detail"]))

    if errors:
        print("\n%d domain(s) could not be audited (exit 2: unknown != safe)" % len(errors),
              file=sys.stderr)
        return 2
    worst = max((len([f for f in r["findings"]
                      if f["severity"] in (HIGH, MED)]) for r in results), default=0)
    return 1 if worst else 0


if __name__ == "__main__":
    sys.exit(main())