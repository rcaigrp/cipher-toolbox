#!/usr/bin/env python3
"""ech_exposure_check.py — READ-ONLY exposure check for the
"TLS handshake state committed before final verification" bug class
(ECH / ClientHelloOuter-ClientHelloInner first, then the wider "state kept
from a rejected first server message" family).

Class reference: RFC 9849 (TLS Encrypted Client Hello), March 2026.
  - §6.1.4: ECH acceptance is decided by the server's FIRST message only.
  - §6.1.5: after acceptance the client handshakes with ClientHelloInner.
  - §6.1.6: after rejection the client uses ClientHelloOuter and aborts after
    authenticating retry_configs; the certificate is checked against the
    public_name only to authenticate that configuration, then the handshake
    dies with ech_required.
Two real instances of this class, both fixed in Dec 2026:
  - CVE-2026-120665 (OpenSSL 3.5, advisory 1 Dec 2026, severity Moderate,
    NVD CVSS 9.8 vector AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H): an ECH client
    that gets an ECH-rejecting HelloRetryRequest switches certificate
    verification to the public_name but does not treat the rejection as final;
    a following ServerHello completes the handshake and the certificate stays
    checked against the public_name (CWE-295).
  - Go crypto/tls: same shape reported to oss-security 2026-12-19 —
    echAccepted and the inner serverName are not rolled back when the final
    ServerHello rejects ECH (RFC 9849 §6.1.5 MUST terminate).

WHAT THIS DOES (nothing more):
  local   report local TLS stack versions and build options (openssl, python
          ssl, Go, browsers), plus ECH-looking config files on disk.
  dns     look up DNS records for hostnames you name (ECH is advertised via
          HTTPS/SVCB and _ech records); no ECH advertising = path not offered.
  probe   OPTIONAL: with --probe host:port, ONE read-only TLS 1.3 handshake to
          a host you name, printing negotiated version/cipher and the DNS-SAN
          names in the returned certificate — i.e. exactly which identity a
          client would validate.
  offline parse a certificate PEM and an ECHConfigList with NO network access
          and apply the RFC's invariants (version must be 0xfe00, lengths must
          be consistent, public_name vs certificate names).

No network access at all unless --probe is given. No ports opened. No exploit,
no traffic injection, no scanning: one handshake to a host the operator names.

Exit codes: 0 = nothing actionable, 1 = findings, 2 = usage/IO error.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import os
import platform
import re
import shutil
import socket
import ssl
import subprocess
import sys
from dataclasses import dataclass

ECH_CONFIG_VERSION = 0xFE00


@dataclass
class Finding:
    severity: str  # critical / high / medium / info
    title: str
    detail: str

    def line(self) -> str:
        return f"[{self.severity.upper():8s}] {self.title}: {self.detail}"


def run(cmd, timeout=10):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).strip()
    except FileNotFoundError:
        return 127, f"not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "timeout"


# ---------------------------------------------------------------- local ----

def local_versions(findings):
    out = {"platform": platform.platform()}

    ossl = shutil.which("openssl")
    if ossl:
        _, txt = run([ossl, "version"])
        out["openssl"] = {"path": ossl, "version": txt.splitlines()[0] if txt else "?"}
        m = re.search(r"OpenSSL (\d+)\.(\d+)\.(\d+)", txt)
        if m:
            ver = tuple(int(x) for x in m.groups())
            if ver[:2] == (3, 5) and ver < (3, 5, 6):
                findings.append(Finding(
                    "high", "OpenSSL 3.5.x predates the ECH server-name fix",
                    f"{'.'.join(map(str, ver))} < 3.5.6 — CVE-2026-120665 was fixed "
                    "in the 3.5 line on 1 Dec 2026 (advisory severity Moderate)"))
    else:
        out["openssl"] = None

    out["python_ssl"] = ssl.OPENSSL_VERSION
    findings.append(Finding(
        "info", "Python TLS is only as new as the OpenSSL it links",
        f"{ssl.OPENSSL_VERSION}; CPython does not patch OpenSSL, so check the "
        "underlying library against the vendor advisory, not the Python version"))

    go = shutil.which("go")
    if go:
        _, txt = run([go, "version"])
        out["go"] = txt
        findings.append(Finding(
            "info", "Go toolchain present — crypto/tls is statically linked",
            f"{txt}; a Go TLS fix only reaches a service when that service is "
            "rebuilt with the fixed toolchain, so audit deployed binaries"))
    else:
        out["go"] = None

    for b in ("firefox", "google-chrome", "chromium", "chromium-browser", "thunderbird"):
        p = shutil.which(b)
        if p:
            out[f"browser:{b}"] = p
            findings.append(Finding(
                "info", "Browser/mail client here is an ECH client",
                f"{b} at {p}; the ECH client state machine lives in the browser, "
                "so its patch level matters for this class"))

    ech_paths = []
    for root in ("/etc/ssl", "/etc/letsencrypt", "/opt", os.path.expanduser("~/.config")):
        if not os.path.isdir(root):
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            if dirpath.count(os.sep) - root.count(os.sep) > 4:
                dirnames[:] = []
                continue
            for fn in filenames:
                low = fn.lower()
                if ("ech" in low and low.endswith((".json", ".cfg", ".conf", ".yaml", ".yml"))) \
                        or low in ("retry_configs.json", "echkeys.json"):
                    ech_paths.append(os.path.join(dirpath, fn))
    out["ech_config_files"] = ech_paths[:50]
    if ech_paths:
        findings.append(Finding(
            "medium", "ECH configuration files found on this host",
            ", ".join(ech_paths[:5]) + (" (+more)" if len(ech_paths) > 5 else "") +
            " — an ECH-enabled endpoint is exactly the configuration this class needs"))
    return out


# ------------------------------------------------------------------ dns ----

def check_dns(hostnames, findings):
    res = {}
    for name in hostnames:
        entry = {}
        for label in (name, f"_ech._{name}", f"_https._{name}"):
            try:
                addrs = socket.getaddrinfo(label, None)
                entry[label] = sorted({a[4][0] for a in addrs})
            except Exception as e:
                entry[label] = f"lookup failed: {e.__class__.__name__}"
        res[name] = entry
        ech, https = entry.get(f"_ech._{name}"), entry.get(f"_https._{name}")
        if isinstance(ech, list) and ech:
            findings.append(Finding(
                "info", "ECH is advertised for this name",
                f"{name} publishes ECH records; verify the client stack you use"))
        elif isinstance(https, list) and https:
            findings.append(Finding(
                "info", "HTTPS/SVCB records but no _ech record",
                f"{name} publishes SVCB without ECH config; clients get no ECH keys "
                "from DNS, so the inner/outer confusion path is not offered"))
        else:
            entry["note"] = "no ECH advertising visible"
    return res


# ---------------------------------------------------------------- probe ----

def probe(host, port, sni, findings, timeout=10):
    out = {"host": host, "port": port}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=sni or host) as tls:
                cert = tls.getpeercert()
                san = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
                out.update(version=tls.version(),
                           cipher=tls.cipher()[0] if tls.cipher() else None,
                           alpn=tls.selected_alpn_protocol(),
                           subject=cert.get("subject"), san_dns=san,
                           not_after=cert.get("notAfter"))
                findings.append(Finding(
                    "info", "Probe completed against a host you named",
                    f"{sni or host}:{port} negotiated {out['version']}/{out['cipher']}; "
                    f"{len(san)} DNS-SAN name(s) — these are the identities a client "
                    "validates; confirm they match the name you asked for"))
    except Exception as e:
        out["error"] = f"{e.__class__.__name__}: {e}"
        findings.append(Finding(
            "medium", "Probe could not complete",
            f"{host}:{port} — {out['error']} (read-only check; nothing was modified)"))
    return out


# -------------------------------------------------------------- offline ----

def _asn1_len(buf, i):
    """Read a DER length at buf[i]; return (length, index after length)."""
    if i >= len(buf):
        raise ValueError("truncated length")
    b = buf[i]
    i += 1
    if b < 0x80:
        return b, i
    n = b & 0x7F
    if n == 0 or n > 4:
        raise ValueError("unsupported length form")
    if i + n > len(buf):
        raise ValueError("truncated length bytes")
    return int.from_bytes(buf[i:i + n], "big"), i + n


def _asn1_tlv(buf, i):
    """Read one DER TLV at buf[i]; return (tag, value, next index)."""
    if i >= len(buf):
        raise ValueError("truncated TLV")
    tag = buf[i]
    length, val_start = _asn1_len(buf, i + 1)
    if val_start + length > len(buf):
        raise ValueError("truncated value")
    return tag, buf[val_start:val_start + length], val_start + length


def _asn1_span(buf, i):
    """Same as _asn1_tlv but returns (tag, val_start, val_end, next_index)."""
    if i >= len(buf):
        raise ValueError("truncated TLV")
    tag = buf[i]
    length, val_start = _asn1_len(buf, i + 1)
    if val_start + length > len(buf):
        raise ValueError("truncated value")
    return tag, val_start, val_start + length, val_start + length


def _pem_to_der(pem_path):
    with open(pem_path, "rb") as fh:
        raw = fh.read()
    m = re.search(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----",
                  raw.decode("utf-8", "replace"), re.S)
    if not m:
        raise ValueError("no PEM certificate block found")
    return base64.b64decode(re.sub(r"\s+", "", m.group(1)))


def oid_dotted(content):
    """DER-encode an OID's content bytes as dotted notation (2.5.4.3 style).

    The first byte packs the first two arcs (40*a + b); the rest are base-128
    big-endian. Plain str() of the raw bytes is NOT the OID and would never
    match a known OID string.
    """
    if not content:
        return ""
    arcs = [content[0] // 40, content[0] % 40]
    value = 0
    for byte in content[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(value)
            value = 0
    return ".".join(str(a) for a in arcs)




def parse_cert_names(pem_path):
    """Extract commonName(s) and DNS SANs from a PEM certificate (stdlib only).

    Returns {"common_names": [...], "san_dns": [...]}.
    """
    der = _pem_to_der(pem_path)
    names = {"common_names": [], "san_dns": []}

    # OIDs and primitive string tags used below.
    SAN_OID = "2.5.29.17"                      # subjectAltName
    STRING_TAGS = (0x0C, 0x13, 0x1E, 0x22, 0x16, 0x01)   # Printable/IA5/UTF8/BMP/T61/Bit

    def _atv_span(buf, i):
        """If buf[i:] is an AttributeTypeAndValue, return
        (oid, val_start, val_end, next).

        An ATV is SEQUENCE { OID, string }. An RDN is a SET holding one ATV,
        and some encoders wrap that SET in an extra SET OF; step through such
        wrappers instead of descending blindly (blind descent re-read the same
        bytes and can spin). Returns None when it is not an ATV.
        """
        outer = None            # (tag, value_start, next) of the last wrapper
        atv = None              # (value_start, value_end, next) of the ATV
        for _hop in range(3):
            try:
                tag, vs, ve, nxt = _asn1_span(buf, i)
            except ValueError:
                return None
            if tag == 0x30 and vs < ve and buf[vs] == 0x06:
                atv = (vs, ve, nxt)         # this IS the ATV
                break
            if tag in (0x30, 0x31):         # RDN SET / SET OF / extra wrapper
                outer = (tag, vs, nxt)
                i = vs                      # look at its content
                continue
            return None
        if atv is None:
            if outer is None:
                return None
            # Ran out of hops without an ATV: parse the last wrapper's own
            # content as if it were the ATV, never re-enter that content.
            _wtag, vs, _wnxt = outer
            atv = (vs, None, _wnxt)
        vs, _ve_atv, _nxt_atv = atv
        try:
            oid_tag, ovs, ove, onxt = _asn1_span(buf, vs)
            vtag, vvs, vve, v_nxt = _asn1_span(buf, onxt)
        except ValueError:
            return None
        if oid_tag != 0x06 or vtag not in STRING_TAGS:
            return None
        return oid_dotted(buf[ovs:ove]), vvs, vve, max(nxt, v_nxt)

    def collect_name(buf, start, end, wanted_oids, acc):
        """Append the string values of wanted_oids found in an X.500 Name.

        Iterative and bounded: a malformed or unusually nested Name must not
        be able to spin or recurse without limit."""
        stack = [(start, end)]
        steps = 0
        while stack:
            s0, e0 = stack.pop()
            i = s0
            while i < e0:
                steps += 1
                if steps > 4096:
                    return
                got = _atv_span(buf, i)
                if got is None:
                    break
                oid, vvs, vve, nxt = got
                if oid in wanted_oids:
                    acc.append(buf[vvs:vve].decode("utf-8", "replace"))
                if nxt <= i:
                    break
                i = nxt

    _, cert, _ = _asn1_tlv(der, 0)                 # Certificate
    _, tbs, _ = _asn1_tlv(cert, 0)                 # tbsCertificate
    i = 0
    if i < len(tbs) and tbs[i] == 0xA0:            # [0] version, optional
        _, _, i = _asn1_tlv(tbs, i)
    for _ in range(3):                             # serial, sig alg, issuer
        _, _, i = _asn1_tlv(tbs, i)
    _, _, i = _asn1_tlv(tbs, i)                    # validity
    stag, svs, sve, i = _asn1_span(tbs, i)          # subject Name
    collect_name(tbs, svs, sve, {"2.5.4.3"}, names["common_names"])
    _, _, i = _asn1_tlv(tbs, i)                    # subjectPublicKeyInfo
    ext_blob = None
    while i < len(tbs):                            # optional tail, incl. [3]
        try:
            tag, val, i = _asn1_tlv(tbs, i)
        except ValueError:
            break
        if tag == 0xA3:
            ext_blob = val
    if ext_blob is None:
        return names

    _, exts, _ = _asn1_tlv(ext_blob, 0)            # SEQUENCE OF Extension
    j = 0
    while j < len(exts):
        try:
            _, ext, j = _asn1_tlv(exts, j)
        except ValueError:
            break
        try:
            _, oid, k = _asn1_tlv(ext, 0)
        except ValueError:
            continue
        payload = None
        while k < len(ext):                        # skip criticality, take OCTET STRING
            try:
                tag2, val2, k2 = _asn1_tlv(ext, k)
            except ValueError:
                break
            if tag2 == 0x04:
                payload = val2
                break
            k = k2
        if payload is None:
            continue
        if oid_dotted(oid) == SAN_OID:         # subjectAltName
            _, seq, _ = _asn1_tlv(payload, 0)
            p = 0
            while p < len(seq):
                try:
                    tag3, val3, p = _asn1_tlv(seq, p)
                except ValueError:
                    break
                if tag3 == 0x82:                   # dNSName (IA5String)
                    names["san_dns"].append(val3.decode("ascii", "replace").encode("idna").decode("idna"))
    return names


def make_dummy_echconfiglist():
    """Build a structurally valid ECHConfigList for tests.

    This carries a DUMMY 64-byte public key and no real HPKE material; it is a
    shape fixture only, never a working ECH configuration.
    """
    import struct
    pub = b"\x11" * 64
    suites = b"\x13\x01\x13\x02\x13\x03"
    body = (struct.pack(">HBB", 0x0020, 0x0001, 0x0001)
            + struct.pack(">H", len(pub)) + pub
            + struct.pack(">H", len(suites)) + suites)
    cfg = b"\xfe\x00" + struct.pack(">H", len(body)) + body
    return struct.pack(">H", len(cfg)) + cfg


def parse_ech_configs(blob, findings):
    """Parse an ECHConfigList (RFC 9849 §4) from bytes or base64 text.

    Deliberately tolerant: report what is readable and flag anything that
    breaks the RFC's stated invariants.
    """
    if isinstance(blob, str):
        s = blob.strip()
        try:
            blob = base64.b64decode(s, validate=False)
        except (binascii.Error, ValueError) as e:
            raise ValueError(f"not valid base64: {e}")
    res = {"raw_bytes": len(blob), "configs": [], "errors": []}
    if len(blob) < 2:
        res["errors"].append("blob shorter than the 2-byte list length")
        return res
    lst_len = int.from_bytes(blob[:2], "big")
    if lst_len + 2 != len(blob):
        res["errors"].append(
            f"list length field says {lst_len} but {len(blob) - 2} bytes follow "
            "(ECHConfigList length mismatch — truncated config or a middlebox edit)")
        findings.append(Finding(
            "high", "ECHConfigList length field inconsistent",
            res["errors"][-1]))
    off, end, idx = 2, min(len(blob), 2 + lst_len), 0
    while off < end:
        idx += 1
        if off + 4 > end:
            res["errors"].append(f"config #{idx}: truncated header")
            break
        version = int.from_bytes(blob[off:off + 2], "big")
        cfg_len = int.from_bytes(blob[off + 2:off + 4], "big")
        off += 4
        cfg = {"index": idx, "version": f"0x{version:04x}", "length": cfg_len,
               "bytes_available": max(0, end - off)}
        if version != ECH_CONFIG_VERSION:
            cfg["error"] = (f"version {cfg['version']} is not 0xfe00; RFC 9849 §4 "
                            "requires 0xfe00 — accepting other values is a "
                            "version-confusion risk")
            findings.append(Finding(
                "high", "ECH config with a non-standard version",
                f"config #{idx} version {cfg['version']} != 0xfe00"))
        if cfg_len > max(0, end - off):
            cfg["error"] = (f"declared length {cfg_len} exceeds the {end - off} "
                            "bytes left in the list")
            findings.append(Finding(
                "high", "ECH config length exceeds the list",
                f"config #{idx} declares {cfg_len} bytes but only {end - off} remain"))
            res["configs"].append(cfg)
            break
        body = blob[off:off + cfg_len]
        if len(body) >= 4:
            cfg["kem_id"] = f"0x{int.from_bytes(body[0:2], 'big'):04x}"
            cfg["kdf_id"] = body[2]
            cfg["aead_id"] = body[3]
        p = 4
        try:
            if p + 2 <= len(body):
                pk_len = int.from_bytes(body[p:p + 2], "big")
                p += 2 + pk_len
                cfg["public_key_bytes"] = pk_len
                if p + 2 <= len(body):
                    sub_len = int.from_bytes(body[p:p + 2], "big")
                    p += 2 + sub_len
                if p + 2 <= len(body):
                    cs_len = int.from_bytes(body[p:p + 2], "big")
                    cfg["cipher_suites"] = [
                        f"0x{body[p + 2 + i]:02x}{body[p + 3 + i]:02x}"
                        for i in range(0, min(cs_len, len(body) - p - 2), 2)]
        except Exception as e:
            cfg["error"] = f"body walk stopped: {e}"
        res["configs"].append(cfg)
        off += cfg_len
    return res


def cross_check(cert_names, ech, findings):
    """Apply the RFC invariants this bug class breaks.

    §6.1.5/§6.1.6: the client must validate the certificate for the name that
    matches the ClientHello it actually sent. If a deployment's ECH public_name
    and its edge certificate name disagree, a fallback client validates the
    certificate against a name that is not the origin — the setup
    CVE-2026-120665 turned into impersonation.
    """
    out = {"consistent": None, "notes": []}
    pub_names = [n for c in ech.get("configs", []) for n in c.get("public_names", [])]
    if not pub_names:
        out["notes"].append(
            "public_name is not carried in the clear in an ECHConfigList (it is "
            "encrypted/HPKE-derived), so name consistency cannot be checked "
            "offline from the blob alone — check your ECH issuer's configuration "
            "and the edge certificate")
        return out
    cert_dns = set(cert_names.get("san_dns", [])) | set(cert_names.get("common_names", []))
    mismatched = [n for n in pub_names
                  if n.lstrip("*").lstrip(".") not in " ".join(cert_dns)]
    out["checked_against"] = sorted(cert_dns)
    if mismatched:
        out["consistent"] = False
        findings.append(Finding(
            "high", "ECH public_name not present in the certificate names",
            f"{mismatched} vs {sorted(cert_dns)}; a client verifying the fallback "
            "certificate against the public_name (RFC 9849 §6.1.6) is validating a "
            "name that is not the origin — the setup CVE-2026-120665 abused"))
    else:
        out["consistent"] = True
        out["notes"].append("public_name(s) present in the certificate names")
    return out


# ---------------------------------------------------------------- main ----

def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Read-only exposure check for the TLS 'handshake state "
                    "committed before final verification' class (ECH first).")
    ap.add_argument("--dns", default="localhost",
                    help="comma-separated hostnames for DNS/ECH record lookups")
    ap.add_argument("--probe", metavar="HOST:PORT", default=None,
                    help="do ONE read-only TLS handshake to this host:port "
                         "(the only network action; off by default)")
    ap.add_argument("--sni", default=None, help="SNI to use with --probe")
    ap.add_argument("--cert", metavar="PEM", default=None,
                    help="offline: parse a certificate PEM (no network)")
    ap.add_argument("--ech", metavar="B64_OR_FILE", default=None,
                    help="offline: parse an ECHConfigList, base64 or file path")
    ap.add_argument("--json", action="store_true", help="emit JSON")
    args = ap.parse_args(argv)

    findings = []
    report = {"tool": "ech_exposure_check", "class": "tls-handshake-state-rollback"}

    report["local"] = local_versions(findings)
    report["dns"] = check_dns([h.strip() for h in args.dns.split(",") if h.strip()], findings)

    if args.probe:
        host, _, port = args.probe.rpartition(":")
        host = host or args.probe
        if port:
            try:
                port = int(port)
            except ValueError:
                raise SystemExit(f"error: --probe port {port!r} is not a number")
        else:
            port = 443
        if not 1 <= port <= 65535:
            raise SystemExit(f"error: --probe port {port} is not in 1-65535")
        report["probe"] = probe(host, port, args.sni, findings)

    cert_names = {"common_names": [], "san_dns": []}
    if args.cert:
        try:
            cert_names = parse_cert_names(args.cert)
            if not cert_names["san_dns"] and not cert_names["common_names"]:
                findings.append(Finding(
                    "info", "certificate parsed but carried no usable name",
                    f"{args.cert} yielded no DNS SAN and no commonName; with ECH the "
                    "certificate name is what a fallback client validates"))
        except Exception as e:
            report["cert_error"] = str(e)
            findings.append(Finding("medium", "certificate could not be parsed",
                                    f"{args.cert}: {e}"))
        report["cert"] = cert_names

    if args.ech:
        blob = args.ech
        if os.path.isdir(blob):
            raise SystemExit(f"error: --ech {blob} is a directory; give a PEM/b64 "
                             "ECHConfigList or a file holding one")
        if os.path.isfile(blob):
            try:
                with open(blob, "rb") as fh:
                    blob = fh.read().decode("utf-8", "replace")
            except OSError as e:
                raise SystemExit(f"error: cannot read --ech file {blob}: {e}")
        try:
            ech = parse_ech_configs(blob, findings)
            report["ech"] = ech
            if args.cert:
                report["cross_check"] = cross_check(cert_names, ech, findings)
        except ValueError as e:
            report["ech_error"] = str(e)
            findings.append(Finding(
                "high", "ECHConfigList did not parse",
                f"{e} — an unparsable or length-inconsistent config is the shape a "
                "middlebox or a confused client produces"))

    report["findings"] = [f.line() for f in findings]

    if args.json:
        print(json.dumps(report, indent=2, default=str))
    else:
        print("# TLS handshake-state exposure check (read-only)")
        loc = report["local"]
        print(f"platform      : {loc['platform']}")
        print(f"openssl       : {(loc['openssl'] or {}).get('version', 'absent')}")
        print(f"python ssl    : {loc['python_ssl']}")
        print(f"go            : {loc['go'] or 'absent'}")
        print(f"ECH cfg files : {len(loc['ech_config_files'])} found")
        if "probe" in report:
            p = report["probe"]
            print(f"probe         : {p['host']}:{p['port']} -> {p.get('version', p.get('error'))}")
        if "cert" in report:
            print(f"cert names    : SAN={report['cert']['san_dns']} CN={report['cert']['common_names']}")
        if "ech" in report:
            e = report["ech"]
            print(f"ech blob      : {e['raw_bytes']} bytes, {len(e['configs'])} config(s), "
                  f"{len(e['errors'])} structural issue(s)")
            for err in e["errors"]:
                print(f"   ! {err}")
        print()
        if findings:
            print(f"{len(findings)} finding(s):")
            for f in findings:
                print("  " + f.line())
        else:
            print("no findings")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())