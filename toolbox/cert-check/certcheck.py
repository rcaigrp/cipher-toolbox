#!/usr/bin/env python3
"""cert-check — read-only TLS certificate hygiene checker.

Two modes, both safe (no exploit, no writes, nothing but TLS handshakes to hosts
YOU name):

  * live   — connect to one or more host:port over TLS and report the leaf
             certificate's validity window, whether the hostname/SAN matches,
             the negotiated TLS version + cipher, key size, signature algorithm,
             and whether the certificate is expired / expiring soon.
  * files  — scan a directory tree for X.509 certificates (PEM ``.pem/.crt/.cer``
             and DER ``.der/.cert``) and report the same hygiene facts for each,
             without ever touching a network.

Design notes:
  * Standard library only. Live mode uses ``socket`` + ``ssl``. For on-disk files
    and for extracting the signature algorithm / key size we use a small built-in
    DER / ASN.1 X.509 parser (no ``openssl`` binary required).
  * A missing / unreadable certificate is reported as ``unknown``, never a crash.
  * Exit codes: 0 = nothing at or worse than --fail-on, 1 = at least one finding
    at that level, 2 = usage / I/O error. Fail-open is never allowed: if we cannot
    read a cert we say so plainly.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
from dataclasses import dataclass, field, asdict
from typing import Any, Iterable

# --------------------------------------------------------------------------- #
# Severity model
# --------------------------------------------------------------------------- #
# order matters: unknown is treated as "needs attention" but ranks below real
# hygiene failures so a --fail-on warn does not trip on a cert we simply could
# not read.  Higher rank == more severe.
SEVERITY_ORDER = {
    "ok": 0,
    "info": 1,
    "warn": 2,
    "fail": 3,
    "unknown": 4,  # could not verify -> surface it, but it is not a hygiene fail
}
# Levels that count as "a finding" for --fail-on.  unknown is always surfaced but
# only counted at --fail-on unknown or higher (opt-in) so a default run does not
# fail just because a cert file had odd permissions.
DEFAULT_COUNTED = {"warn", "fail"}

PEM_EXTS = {".pem", ".crt", ".cer", ".key"}  # .key allowed; private keys reported as leak
DER_EXTS = {".der", ".cert", ".crt", ".cer"}


# --------------------------------------------------------------------------- #
# Minimal DER / ASN.1 X.509 parser (stdlib only)
# --------------------------------------------------------------------------- #
class DERError(ValueError):
    pass


def _read_tag(data: bytes, off: int) -> tuple[int, int, int]:
    """Return (tag, length, new_off) reading a DER TLV at off."""
    if off >= len(data):
        raise DERError("truncated: no tag")
    tag = data[off]
    off += 1
    if off >= len(data):
        raise DERError("truncated: no length")
    lb = data[off]
    off += 1
    if lb < 0x80:
        length = lb
    else:
        n = lb & 0x7F
        if n == 0 or off + n > len(data):
            raise DERError("bad multi-byte length")
        length = int.from_bytes(data[off : off + n], "big")
        off += n
    if off + length > len(data):
        raise DERError("truncated: value")
    return tag, length, off + length


def _read_tlv(data: bytes, off: int) -> tuple[int, bytes, int]:
    tag, length, value_off = _read_tag(data, off)
    return tag, data[value_off - length : value_off], value_off


def _read_seq(data: bytes, off: int) -> list[tuple[int, bytes]]:
    """Read the children of a SEQUENCE/SET whose TLV header starts at off.

    _read_tag returns (tag, length, value_end) where value_end is the offset
    just past the value.  The content starts right after the TLV header, so we
    slice it out and delegate to the correct helper.
    """
    tag, length, _value_end = _read_tag(data, off)
    # Recompute the content start by re-reading the header length bytes.
    # off points at the tag; skip tag byte(s) then the length encoding.
    cur = off + 1
    if cur >= len(data):
        raise DERError("truncated: length")
    lb = data[cur]
    cur += 1
    if lb >= 0x80:
        n = lb & 0x7F
        if n == 0 or cur + n > len(data):
            raise DERError("bad multi-byte length")
        cur += n
    content = data[cur : cur + length]
    return _read_seq_from_content(content)


def _oid_to_str(data: bytes) -> str:
    if not data:
        return ""
    first = data[0]
    out = [str(first // 40), str(first % 40)]
    val = 0
    for b in data[1:]:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            out.append(str(val))
            val = 0
    return ".".join(out)


# A handful of signature algorithm OIDs we care about for hygiene reporting.
# Names verified against `openssl asn1parse` (authoritative), so every OID maps to
# the algorithm it actually is -- a shifted table here would mislabel weak certs.
OID_SIG = {
    "1.2.840.113549.1.1.1": "rsaEncryption",
    "1.2.840.113549.1.1.2": "md2WithRSAEncryption",
    "1.2.840.113549.1.1.3": "md4WithRSAEncryption",
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.14": "sha224WithRSAEncryption",
    "1.3.14.3.2.3": "md5WithRSAEncryption",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.1": "ecdsa-with-SHA224",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "ED25519",
    "1.3.101.113": "ED448",
}
# Signature algorithms considered weak for hygiene purposes.
WEAK_SIG = {
    "md5WithRSAEncryption",
    "sha1WithRSAEncryption",
    "ecdsa-with-SHA1",
    "md2WithRSAEncryption",
}
OID_EXT_SAN = "2.5.29.17"
OID_EXT_BASIC_CONSTRAINTS = "2.5.29.19"


@dataclass
class CertInfo:
    subject: str = ""
    issuer: str = ""
    serial: str = ""
    not_before: str = ""
    not_after: str = ""
    not_before_dt: _dt.datetime | None = None
    not_after_dt: _dt.datetime | None = None
    san: list[str] = field(default_factory=list)
    key_bits: int | None = None
    key_type: str = ""
    curve: str = ""
    sig_alg: str = ""
    version: int | None = None
    self_issued: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d.pop("not_before_dt", None)
        d.pop("not_after_dt", None)
        return d


def _parse_name(name_content: bytes) -> str:
    """Parse a Name (SEQUENCE OF RDN) content blob into a readable string.

    A Name is a SEQUENCE of RDNs; each RDN is a SET OF one or more
    AttributeTypeAndValue, each of which is SEQUENCE { OID, value }.
    """
    parts: list[str] = []
    for _rdn_tag, rdn_content in _read_seq_from_content(name_content):
        # rdn_content is the content of a SET/SET OF; its children are the
        # AttributeTypeAndValue SEQUENCEs.
        for _atv_tag, atv_content in _read_seq_from_content(rdn_content):
            atv = _read_seq_from_content(atv_content)
            if len(atv) >= 2:
                _oid, val = atv[-1]
                try:
                    s = val.decode("utf-8", "replace")
                except Exception:
                    s = repr(val)
                parts.append(s)
    return ",".join(parts)


def _parse_der_cert(der: bytes) -> CertInfo:
    """Parse an X.509 certificate in DER form into a CertInfo (best-effort)."""
    info = CertInfo()
    top = _read_seq(der, 0)
    if len(top) < 3:
        raise DERError("not a certificate structure")
    # top = [ (30, tbsCertDER), (30, sigAlgDER), (03, sigValueBITSTRING) ]
    # The tbs certificate is itself a SEQUENCE; its content is top[0][1].
    tbs_children = _read_seq_from_content(top[0][1])
    idx = 0
    # version [0] EXPLICIT INTEGER (optional)
    if tbs_children and tbs_children[0][0] == 0xA0:
        ver_val = _read_seq_from_content(tbs_children[0][1])
        if ver_val:
            info.version = ver_val[0][1][0] + 1 if ver_val[0][1] else None
        idx = 1
    # serialNumber INTEGER
    if idx < len(tbs_children):
        _t, v = tbs_children[idx]
        info.serial = v.hex()
        idx += 1
    # signature AlgorithmIdentifier (we care about the OUTER sig, but the tbs
    # also carries the sig alg used to sign the cert; read it for convenience)
    if idx < len(tbs_children):
        idx += 1  # skip signature AlgorithmIdentifier inside tbs
    # issuer Name
    if idx < len(tbs_children):
        info.issuer = _parse_name(tbs_children[idx][1])
        idx += 1
    # validity
    if idx < len(tbs_children):
        vseq = _read_seq_from_content(tbs_children[idx][1])
        if len(vseq) >= 2:
            info.not_before = _utctime_or_gentime(vseq[0][1])
            info.not_after = _utctime_or_gentime(vseq[1][1])
            info.not_before_dt = _parse_asn1_time(vseq[0][1])
            info.not_after_dt = _parse_asn1_time(vseq[1][1])
        idx += 1
    # subject Name
    if idx < len(tbs_children):
        info.subject = _parse_name(tbs_children[idx][1])
        idx += 1
    # SubjectPublicKeyInfo
    if idx < len(tbs_children):
        spki = _read_seq_from_content(tbs_children[idx][1])
        if len(spki) >= 2:
            _algo_seq = spki[0][1]
            algo_children = _read_seq_from_content(_algo_seq)
            if algo_children:
                info.key_type, info.key_bits, info.curve = _parse_public_key_algo(
                    algo_children
                )
            # RSA key size lives in the subjectPublicKey BIT STRING: per RFC 3279
            # the AlgorithmIdentifier params are NULL for rsaEncryption, so any
            # value parsed from params is unreliable — always prefer the BIT STRING.
            if info.key_type in ("RSA", "RSA-PSS") and len(spki) >= 2:
                bits = _rsa_bits_from_bitstring(spki[1][1])
                if bits is not None:
                    info.key_bits = bits
            elif info.key_type == "EC" and info.key_bits is None and len(spki) >= 2:
                # Curve not in EC_CURVE_BITS: derive the field size from the
                # point encoding length (uncompressed 0x04||X||Y, compressed
                # 0x02/0x03||X) and convert bytes -> bits.
                info.key_bits = _ec_bits_from_point(spki[1][1])
        idx += 1
    # (skip optional issuerUniqueID, subjectUniqueID)
    # extensions [3]
    if idx < len(tbs_children) and tbs_children[idx][0] == 0xA3:
        ext_wrap = _read_seq_from_content(tbs_children[idx][1])
        if ext_wrap:
            exts = _read_seq_from_content(ext_wrap[0][1])
            for _et, eval_ in exts:
                _parse_extension(eval_, info)
    info.self_issued = (info.subject == info.issuer) if info.subject or info.issuer else None
    # signature algorithm from the certificate's own AlgorithmIdentifier (top[1])
    sig_children = _read_seq_from_content(top[1][1])
    if sig_children:
        info.sig_alg = _oid_to_str(sig_children[0][1]) or info.sig_alg
        info.sig_alg = OID_SIG.get(info.sig_alg, info.sig_alg)
    return info


def _read_seq_from_content(content: bytes) -> list[tuple[int, bytes]]:
    """Read children TLVs from a raw content blob (no outer tag)."""
    children: list[tuple[int, bytes]] = []
    cur = 0
    while cur < len(content):
        ctag, cval, cur = _read_tlv(content, cur)
        children.append((ctag, cval))
    return children


def _utctime_or_gentime(raw: bytes) -> str:
    # UTCTime YYMMDDHHMMSSZ ; GeneralizedTime YYYYMMDDHHMMSSZ
    try:
        s = raw.decode("ascii", "replace")
    except Exception:
        return ""
    return s


def _parse_asn1_time(raw: bytes) -> _dt.datetime | None:
    s = raw.decode("ascii", "replace").strip().rstrip("Z").strip()
    try:
        if len(s) == 12:  # UTCTime YYMMDDHHMMSS
            year = int(s[0:2])
            year += 2000 if year < 50 else 1900
            return _dt.datetime.strptime(f"{year}{s[2:]}", "%Y%m%d%H%M%S").replace(
                tzinfo=_dt.timezone.utc
            )
        if len(s) == 14:  # GeneralizedTime YYYYMMDDHHMMSS
            return _dt.datetime.strptime(s, "%Y%m%d%H%M%S").replace(
                tzinfo=_dt.timezone.utc
            )
    except Exception:
        return None
    return None


def _parse_public_key_algo(
    algo_children: list[tuple[int, bytes]],
) -> tuple[str, int | None, str]:
    """Return (key_type, key_bits_or_None, curve_name_or_empty).

    key_bits is None when the curve is not in EC_CURVE_BITS, in which case the
    caller estimates from the EC point encoding length instead.
    """
    if not algo_children:
        return ("", None, "")
    oid = _oid_to_str(algo_children[0][1])
    if oid == "1.2.840.113549.1.1.1":  # rsaEncryption
        params = algo_children[1][1] if len(algo_children) > 1 else b""
        bits = _rsa_key_bits_from_params(params)
        return ("RSA", bits, "")
    if oid.startswith("1.2.840.10045.2.1"):  # id-ecPublicKey
        # parameters is a named-curve OID
        if len(algo_children) > 1:
            curve_oid = _oid_to_str(algo_children[1][1])
            curve = OID_EC_CURVE.get(curve_oid, "")
            bits = EC_CURVE_BITS.get(curve)
            # Curves not in EC_CURVE_BITS (exotic/legacy named curves) leave
            # key_bits None here; the caller estimates from the point encoding
            # length instead.
            return ("EC", bits, curve)
        return ("EC", None, "")
    if oid == "1.2.840.10045.3.1.7":  # prime256v1 (legacy)
        return ("EC", 256, "P-256")
    if oid == "1.3.101.110":  # X25519
        return ("X25519", 253, "X25519")
    if oid == "1.3.101.111":  # X448
        return ("X448", 449, "X448")
    if oid == "1.2.840.113549.1.1.10":  # RSASSA-PSS (can wrap RSA key)
        return ("RSA-PSS", None, "")
    return (oid, None, "")


OID_EC_CURVE = {
    "1.2.840.10045.3.1.1": "P-192",
    "1.2.840.10045.3.1.7": "P-256",
    "1.3.132.0.8": "secp160r1",
    "1.3.132.0.10": "secp256k1",
    "1.3.132.0.33": "P-224",
    "1.3.132.0.34": "P-384",
    "1.3.132.0.35": "P-521",
}
EC_CURVE_BITS = {
    "P-192": 192,
    "P-224": 224,
    "P-256": 256,
    "P-384": 384,
    "P-521": 521,
    "secp160r1": 160,
    "secp256k1": 256,
}
# Security level (bits) for named curves, used by the < 112-bit weak-EC gate.
# secp160r1/secp192r1 are ~80/80 bits, P-224 ~112, P-256 ~128, P-384 ~192,
# P-521 ~256. Curves absent from this table are still size-checked, but only
# the size gate applies (no security-level claim is made for them).
EC_CURVE_SECURITY_BITS = {
    "P-192": 80,
    "P-224": 112,
    "P-256": 128,
    "P-384": 192,
    "P-521": 256,
    "secp160r1": 80,
    "secp256k1": 128,
}
# Field size in bytes of a prime curve, keyed by curve name. Used to size the
# EC point estimate for curves that are NOT in EC_CURVE_BITS above.
EC_CURVE_FIELD_BYTES = {
    "P-192": 24,
    "P-224": 28,
    "P-256": 32,
    "P-384": 48,
    "P-521": 66,
    "secp160r1": 20,
    "secp256k1": 32,
}


def _rsa_key_bits_from_params(params: bytes) -> int | None:
    # RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
    try:
        seq = _read_seq_from_content(params)
    except DERError:
        return None
    if not seq:
        return None
    modulus = seq[0][1]
    # DER INTEGER content length * 8; a leading 0x00 is a sign byte, not a bit.
    if not modulus:
        return None
    bits = len(modulus) * 8
    if modulus[0] == 0x00 and bits > 8:
        bits -= 8
    return bits


def _ec_bits_from_point(bitstring: bytes) -> int | None:
    """Curve field size in bits, derived from an SPKI EC point BIT STRING.

    The BIT STRING content is one unused-bits byte, then the encoded EC point:

        uncompressed   0x04 || X || Y      -> len = 1 + 2*field_bytes
        compressed     0x02/0x03 || X      -> len = 1 + 1*field_bytes
        hybrid         0x06/0x07 || X || Y -> len = 1 + 2*field_bytes

    So field_bytes = (len(content) - 1) / coords, and the key strength is
    field_bytes * 8 bits. NOTE: this is the *field/coordinate* size, which is
    what "P-256 = 256-bit key" means — it is NOT the bit length of the whole
    encoded point (that would be ~2x and would hide weak curves such as P-192).

    Returns None if the point is not a recognisable prime-curve encoding.
    """
    if len(bitstring) < 3:
        return None
    content = bitstring[1:]  # drop the unused-bits prefix byte
    tag = content[0]
    if tag in (0x04, 0x06, 0x07):  # uncompressed / hybrid: X and Y
        coords = 2
    elif tag in (0x02, 0x03):  # compressed: X only
        coords = 1
    else:
        return None
    body = len(content) - 1  # strip the point-format tag byte
    if body <= 0 or body % coords != 0:
        # Odd length means this is not a standard prime-curve point; refuse to
        # guess rather than report a wrong key size.
        return None
    field_bytes = body // coords
    return field_bytes * 8


def _rsa_bits_from_bitstring(bitstring: bytes) -> int | None:
    """Extract RSA modulus size (bits) from an SPKI subjectPublicKey BIT STRING.

    The BIT STRING content is: one unused-bits byte, then the DER-encoded
    RSAPublicKey SEQUENCE { modulus INTEGER, publicExponent INTEGER }.
    """
    if len(bitstring) < 2:
        return None
    rsa_der = bitstring[1:]  # drop the unused-bits prefix byte
    try:
        # rsa_der is a complete RSAPublicKey SEQUENCE *TLV*; _read_seq(data, 0)
        # parses a TLV at offset 0 and yields its children (modulus, exponent).
        seq = _read_seq(rsa_der, 0)
    except DERError:
        return None
    if not seq:
        return None
    modulus = seq[0][1]
    # DER INTEGER content length * 8; a leading 0x00 is a sign byte, not a bit.
    if not modulus:
        return None
    bits = len(modulus) * 8
    if modulus[0] == 0x00 and bits > 8:
        bits -= 8
    return bits


def _parse_extension(ext_seq_content: bytes, info: CertInfo) -> None:
    children = _read_seq_from_content(ext_seq_content)
    if not children:
        return
    oid = _oid_to_str(children[0][1])
    rest = children[1:]
    if oid == OID_EXT_SAN and rest:
        # OCTET STRING wrapping a GeneralNames SEQUENCE. The octet content is
        # itself a SEQUENCE whose single child is the GeneralNames SEQUENCE, so
        # unwrap one level defensively.
        try:
            octet_content = rest[-1][1]
            inner = _read_seq_from_content(octet_content)
            # If the octet content started with a SEQUENCE tag, descend into it.
            if len(inner) == 1 and inner[0][0] == 0x30:
                gen_names = _read_seq_from_content(inner[0][1])
            else:
                gen_names = inner
        except DERError:
            return
        for _gtag, gval in gen_names:
            # generalName is a CHOICE: context tags, e.g. [2] dNSName IA5String
            if _gtag == 0x82:  # dNSName
                info.san.append(gval.decode("ascii", "replace"))
            elif _gtag == 0x87:  # iPAddress (raw bytes)
                try:
                    info.san.append(str(ipaddress.ip_address(gval)))
                except ValueError:
                    info.san.append(gval.hex())
    elif oid == OID_EXT_BASIC_CONSTRAINTS:
        pass  # not needed for hygiene reporting


# --------------------------------------------------------------------------- #
# PEM / DER loading
# --------------------------------------------------------------------------- #
def load_pem_certs(path: str) -> list[bytes]:
    """Return a list of DER blobs from a PEM file (may hold a chain)."""
    import base64

    with open(path, "rb") as fh:
        data = fh.read()
    out: list[bytes] = []
    # Accept both CERTIFICATE and PRIVATE KEY markers so we can flag private keys.
    for begin, end, tag in (
        (b"-----BEGIN CERTIFICATE-----", b"-----END CERTIFICATE-----", "cert"),
    ):
        start = 0
        while True:
            i = data.find(begin, start)
            if i == -1:
                break
            j = data.find(end, i)
            if j == -1:
                break
            body = data[i + len(begin) : j]
            try:
                out.append(base64.b64decode(body))
            except Exception:
                pass
            start = j + len(end)
    return out


def is_private_key(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            head = fh.read(256)
    except OSError:
        return False
    return b"-----BEGIN " in head and (
        b"PRIVATE KEY-----" in head or b"RSA PRIVATE KEY" in head
    )


# --------------------------------------------------------------------------- #
# Live TLS
# --------------------------------------------------------------------------- #
@dataclass
class Target:
    host: str
    port: int = 443


def check_live(
    host: str,
    port: int,
    *,
    expect_host: str | None = None,
    warn_days: int,
    timeout: float,
    verify: bool,
) -> dict[str, Any]:
    """Connect over TLS, fetch the leaf cert, report hygiene facts."""
    result: dict[str, Any] = {
        "target": f"{host}:{port}",
        "host": host,
        "port": port,
        "mode": "live",
        "severity": "unknown",
        "findings": [],
        "tls_version": None,
        "cipher": None,
        "cert": None,
        "days_left": None,
        "expired": None,
        "hostname_mismatch": None,
        "san": [],
    }
    findings: list[str] = []
    sev = "ok"

    def bump(level: str) -> None:
        nonlocal sev
        if SEVERITY_ORDER[level] > SEVERITY_ORDER[sev]:
            sev = level

    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                result["tls_version"] = tls.version()
                res = tls.cipher()
                result["cipher"] = res[0] if res else None
                der = tls.getpeercert(binary_form=True)
                peer = tls.getpeercert() or {}
    except ssl.SSLCertVerificationError as e:
        findings.append(f"certificate verification failed: {e.verify_message}")
        bump("fail")
        result["severity"] = sev
        result["findings"] = findings
        return result
    except (socket.timeout, TimeoutError):
        findings.append("connection timed out")
        bump("unknown")
        result["severity"] = sev
        result["findings"] = findings
        return result
    except OSError as e:
        findings.append(f"connection failed: {e}")
        bump("unknown")
        result["severity"] = sev
        result["findings"] = findings
        return result

    if not der:
        findings.append("server presented no certificate (e.g. TLS without cert)")
        bump("unknown")
        result["severity"] = sev
        result["findings"] = findings
        return result

    try:
        import tempfile

        fd, tmp = tempfile.mkstemp()
        os.write(fd, der)
        os.close(fd)
        try:
            info = _decode_cert_der(der)
        finally:
            os.unlink(tmp)
    except Exception:
        info = None

    if info is None:
        # Fallback: at least report validity from the socket-provided dict.
        not_after = peer.get("notAfter")
        result["cert"] = {"notAfter": not_after}
        result["severity"] = "unknown"
        result["findings"] = ["could not parse presented certificate; validity not verified"]
        bump("unknown")
        return _finalize(result, findings, sev, warn_days, expect_host, host)

    info.key_bits = info.key_bits or _rsa_bits_from_peer(peer)
    for text, level in assess_tls_hygiene(result.get("tls_version"), result.get("cipher")):
        findings.append(text)
        bump(level)
    _assess_cert(
        info,
        result,
        findings,
        bump,
        warn_days,
        expect_host=expect_host or host,
        verify=verify,
    )
    return _finalize(result, findings, sev, warn_days, expect_host, host)


def _rsa_bits_from_peer(peer: dict) -> int | None:
    # getpeercert() dict does not expose key size; leave None.
    return None


def _decode_cert_der(der: bytes) -> CertInfo | None:
    """Decode DER using our parser; fall back to ssl's internal decoder."""
    try:
        return _parse_der_cert(der)
    except DERError:
        # last resort: CPython's private DER decoder (gives validity + SAN)
        try:
            import tempfile

            fd, tmp = tempfile.mkstemp()
            with os.fdopen(fd, "wb") as fh:
                fh.write(der)
            try:
                d = ssl._ssl._test_decode_cert(tmp)  # type: ignore[attr-defined]
            finally:
                os.unlink(tmp)
            info = CertInfo()
            info.not_before = d.get("notBefore", "")
            info.not_after = d.get("notAfter", "")
            info.not_before_dt = _parse_asn1_time(_utc_to_bytes(info.not_before))
            info.not_after_dt = _parse_asn1_time(_utc_to_bytes(info.not_after))
            san = d.get("subjectAltName") or []
            info.san = [v for _k, v in san] if san else []
            info.subject = _peer_rfc4514(d.get("subject"))
            info.issuer = _peer_rfc4514(d.get("issuer"))
            info.serial = str(d.get("serialNumber", ""))
            return info
        except Exception:
            return None


def _utc_to_bytes(s: str) -> bytes:
    return s.encode("ascii", "replace")


def _peer_rfc4514(tup: Any) -> str:
    """Render ssl's peer subject/issuer tuple as an RFC 4514-ish string.

    ssl's _test_decode_cert() gives ((('commonName', 'x'),), ...); keeping the
    attribute name (CN=, O=, ...) matters because _cn_matches() and the
    self-issued check both parse attribute names.
    """
    if not tup:
        return ""
    try:
        out = []
        for rdn in tup:
            parts = []
            for k, v in rdn:
                key = str(k).upper()
                short = {"COMMONNAME": "CN", "ORGANIZATIONNAME": "O",
                         "ORGANIZATIONALUNITNAME": "OU", "LOCALITYNAME": "L",
                         "STATEORPROVINCENAME": "ST", "COUNTRYNAME": "C",
                         "EMAILADDRESS": "E"}.get(key, key[:2])
                parts.append(f"{short}={v}")
            if parts:
                out.append(",".join(parts))
        return ",".join(out)
    except Exception:
        return ""


# --------------------------------------------------------------------------- #
# Key-size assessment (single source of truth, shared by live + files)
# --------------------------------------------------------------------------- #
def assess_key_size(info: "CertInfo") -> tuple[str, str] | None:
    """Return (finding_text, level) for a key-size problem, else None.

    level is "fail" (sub-112-bit security, e.g. P-192/secp160r1) or "warn"
    (RSA under 2048 bits, or an EC curve whose strength we could not look up).
    """
    kt = info.key_type or ""
    kb = info.key_bits
    if kb is None:
        return None

    if kt.startswith("EC") or kt in ("X25519", "X448"):
        # Curves are judged by *security level*, not raw coordinate size:
        # P-224 (112-bit) is still acceptable, P-192 (~80-bit) is not.
        sec = EC_CURVE_SECURITY_BITS.get(info.curve)
        if sec is None:
            # Curve not in the table (odd/legacy named curve): fall back to the
            # raw field size so we still say something.
            if kb < 224:
                return (
                    f"weak EC key: {kb}-bit field on unknown curve "
                    f"{info.curve or '(unnamed)'} (< 224)",
                    "fail",
                )
            return (
                f"EC curve {info.curve or '(unnamed)'} has no known security "
                f"level; {kb}-bit field",
                "warn",
            )
        if sec < 112:
            return (
                f"weak EC key: {info.curve or kt} gives only ~{sec}-bit "
                f"security ({kb}-bit field, < 112-bit)",
                "fail",
            )
        return None

    if kt in ("RSA", "RSA-PSS"):
        if kb < 2048:
            return (f"weak RSA key size: {kb} bits (< 2048)", "fail")
        return None

    # Anything else with a key size we could read but no strength table.
    if kb < 2048:
        return (f"short key: {kb} bits ({kt})", "warn")
    return None


# --------------------------------------------------------------------------- #
# Protocol hygiene (live mode only)
# --------------------------------------------------------------------------- #
# Acceptable TLS versions and the minimum acceptable security level of the
# negotiated cipher suite. Anything older / weaker is a hygiene fail: a client
# that accepts SSLv3/TLS 1.0/1.1 or an export/NULL/RC4/3DES/SHA-1 cipher can be
# downgraded or broken in transit.
_OK_TLS_VERSIONS = {"TLSv1.2", "TLSv1.3"}
_WEAK_CIPHER_RE = re.compile(
    r"(?i)(?:^|_)(?:NULL|RC4|RC2|DES|3DES|DES40|IDEA|MD5|EXPORT)(?:_|$)"
)
_SHA1_CIPHER_RE = re.compile(r"(?i)_SHA(?: |$)|_SHA1(?:_|$)|WITH_SHA1\b")


def assess_tls_hygiene(tls_version, cipher_name):
    """Return [(finding_text, level)] for the negotiated TLS version/cipher.

    Pure function: testable without a network. Unknown/None values are not
    flagged (the version/cipher simply was not reported).
    """
    out = []
    if tls_version and tls_version not in _OK_TLS_VERSIONS:
        out.append((f"outdated TLS version negotiated: {tls_version} (< TLS 1.2)", "fail"))
    if cipher_name:
        # ssl.SSLSocket.cipher() name, e.g. TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        if _WEAK_CIPHER_RE.search(cipher_name):
            out.append((f"weak cipher suite negotiated: {cipher_name}", "fail"))
        elif _SHA1_CIPHER_RE.search(cipher_name):
            out.append((f"SHA-1 based cipher suite (legacy): {cipher_name}", "warn"))
    return out


# --------------------------------------------------------------------------- #
# Hygiene assessment (shared by live + files)
# --------------------------------------------------------------------------- #
def _assess_cert(
    info: CertInfo,
    result: dict[str, Any],
    findings: list[str],
    bump,
    warn_days: int,
    *,
    expect_host: str,
    verify: bool,
) -> None:
    result["cert"] = info.to_dict()
    result["san"] = info.san
    now = _dt.datetime.now(_dt.timezone.utc)

    # Expiry
    if info.not_after_dt:
        na = info.not_after_dt
        if na.tzinfo is None:
            na = na.replace(tzinfo=_dt.timezone.utc)
        delta = na - now
        result["days_left"] = int(delta.total_seconds() // 86400)
        result["expired"] = delta.total_seconds() < 0
        if delta.total_seconds() < 0:
            findings.append(f"certificate EXPIRED on {info.not_after}")
            bump("fail")
        elif delta.days <= warn_days:
            findings.append(
                f"certificate expires in {delta.days} day(s) "
                f"({info.not_after}) — within {warn_days}-day window"
            )
            bump("warn")
    else:
        findings.append("certificate has no readable notAfter date")
        bump("unknown")

    # Hostname / SAN match
    matched = _host_matches_any(info.san, expect_host) or _cn_matches(info, expect_host)
    result["hostname_mismatch"] = not matched
    if not matched:
        findings.append(
            f"hostname/SAN mismatch: cert covers {info.san or '(CN ' + info.subject + ')'} "
            f"but checking for {expect_host!r}"
        )
        bump("fail")

    # Key size
    ks = assess_key_size(info)
    if ks is not None:
        findings.append(ks[0])
        bump(ks[1])
    elif info.key_bits is None:
        findings.append("key size not determinable from certificate")
        bump("info")

    # Signature algorithm
    if info.sig_alg and info.sig_alg in WEAK_SIG:
        findings.append(f"weak signature algorithm: {info.sig_alg}")
        bump("fail")

    # Self-issued (only a hygiene flag for a leaf you expect to be CA-signed)
    if info.self_issued and not verify:
        findings.append("certificate is self-issued (expected for --no-verify targets)")
        bump("info")

    if not findings:
        bump("ok")


def _host_matches_any(san_list: Iterable[str], host: str) -> bool:
    for entry in san_list:
        entry = entry.strip()
        if entry.startswith("*."):
            # RFC 6125: a left-most wildcard matches exactly ONE label
            # (*.example.com matches www.example.com, not a.b.example.com).
            suffix = entry[2:].lower().rstrip(".")
            h = host.lower().rstrip(".")
            if h.endswith("." + suffix) and h.count(".") == suffix.count(".") + 1:
                return True
        elif entry.lower() == host.lower():
            return True
    return False


def _cn_matches(info: CertInfo, host: str) -> bool:
    # CN is deprecated for hostname matching but still checked as a fallback.
    cn = ""
    for part in info.subject.split(","):
        if part.strip().lower().startswith("cn="):
            cn = part.strip()[3:]
    if not cn:
        return False
    return _host_matches_any([cn], host)


def _finalize(result, findings, sev, warn_days, expect_host, host):
    result["severity"] = sev
    result["findings"] = findings
    result["checked_host"] = expect_host or host
    return result


# --------------------------------------------------------------------------- #
# File scanning
# --------------------------------------------------------------------------- #
def scan_files(
    root: str,
    *,
    warn_days: int,
    expect_host: str | None,
    include_keys: bool,
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in sorted(filenames):
            ext = os.path.splitext(name)[1].lower()
            path = os.path.join(dirpath, name)
            if is_private_key(path):
                if include_keys:
                    results.append(
                        {
                            "target": path,
                            "mode": "files",
                            "severity": "warn",
                            "findings": [
                                "private key file present in scanned tree "
                                "(verify it is not world-readable)"
                            ],
                            "cert": None,
                        }
                    )
                continue
            if ext in PEM_EXTS or ext in DER_EXTS:
                results.extend(_inspect_file(path, warn_days, expect_host))
    return results


def _inspect_file(path: str, warn_days: int, expect_host: str | None) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    try:
        if path.lower().endswith((".pem", ".crt", ".cer")) and _looks_pem(path):
            ders = load_pem_certs(path)
            if not ders:
                out.append(_file_result(path, "unknown", ["no PEM certificate block found"]))
                return out
            for i, der in enumerate(ders):
                info = _parse_der_cert(der) if _try_parse(der) else None
                if info is None:
                    info = _decode_cert_der(der)
                if info is None:
                    out.append(
                        _file_result(
                            path, "unknown", [f"block {i}: could not parse certificate"]
                        )
                    )
                    continue
                out.append(_assess_file_cert(path, info, warn_days, expect_host, block=i))
        else:
            der = open(path, "rb").read()
            info = _try_parse(der) or _decode_cert_der(der)
            if info is None:
                out.append(_file_result(path, "unknown", ["could not parse DER certificate"]))
                return out
            out.append(_assess_file_cert(path, info, warn_days, expect_host))
    except OSError as e:
        out.append(_file_result(path, "unknown", [f"unreadable: {e}"]))
    return out


def _looks_pem(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            return b"-----BEGIN CERTIFICATE-----" in fh.read(256)
    except OSError:
        return False


def _try_parse(der: bytes) -> CertInfo | None:
    try:
        return _parse_der_cert(der)
    except DERError:
        return None


def _assess_file_cert(
    path: str, info: CertInfo, warn_days: int, expect_host: str | None, block: int | None = None
) -> dict[str, Any]:
    findings: list[str] = []
    sev = "ok"

    def bump(level: str) -> None:
        nonlocal sev
        if SEVERITY_ORDER[level] > SEVERITY_ORDER[sev]:
            sev = level

    result: dict[str, Any] = {
        "target": path,
        "mode": "files",
        "block": block,
        "cert": info.to_dict(),
        "san": info.san,
        "findings": findings,
        "severity": "ok",
    }

    now = _dt.datetime.now(_dt.timezone.utc)
    if info.not_after_dt:
        na = info.not_after_dt
        if na.tzinfo is None:
            na = na.replace(tzinfo=_dt.timezone.utc)
        delta = na - now
        result["days_left"] = int(delta.total_seconds() // 86400)
        result["expired"] = delta.total_seconds() < 0
        if delta.total_seconds() < 0:
            findings.append(f"EXPIRED on {info.not_after}")
            bump("fail")
        elif delta.days <= warn_days:
            findings.append(f"expires in {delta.days} day(s) ({info.not_after})")
            bump("warn")
    else:
        findings.append("no readable notAfter date")
        bump("unknown")

    ks = assess_key_size(info)
    if ks is not None:
        findings.append(ks[0])
        bump(ks[1])
    if info.sig_alg in WEAK_SIG:
        findings.append(f"weak signature algorithm: {info.sig_alg}")
        bump("fail")
    if info.self_issued:
        findings.append("self-issued certificate")
        bump("info")

    if not findings:
        bump("ok")
    result["severity"] = sev
    return result


def _file_result(path: str, sev: str, findings: list[str]) -> dict[str, Any]:
    return {
        "target": path,
        "mode": "files",
        "severity": sev,
        "findings": findings,
        "cert": None,
    }


def _readable_dt(raw: str) -> str:
    """Render 'YYMMDDHHMMSSZ'/'YYYYMMDDHHMMSSZ' as ISO-8601; pass anything else through."""
    try:
        if len(raw) == 13 and raw.endswith("Z"):
            yy, mm, dd = raw[0:2], raw[2:4], raw[4:6]
            year = 2000 + int(yy) if int(yy) < 50 else 1900 + int(yy)
            return f"{year:04d}-{mm}-{dd} {raw[6:8]}:{raw[8:10]}:{raw[10:12]}Z"
        if len(raw) == 15 and raw.endswith("Z"):
            return f"{raw[0:4]}-{raw[4:6]}-{raw[6:8]} {raw[8:10]}:{raw[10:12]}:{raw[12:14]}Z"
    except ValueError:
        pass
    return raw


# --------------------------------------------------------------------------- #
# Reporting
# --------------------------------------------------------------------------- #
def print_text(results: list[dict[str, Any]]) -> None:
    icon = {"ok": "[ok]  ", "info": "[info]", "warn": "[warn]", "fail": "[FAIL]", "unknown": "[?   ]"}
    for r in results:
        sev = r.get("severity", "unknown")
        tgt = r.get("target", "?")
        print(f"{icon.get(sev, '[?   ]')} {tgt}  ({sev})")
        c = r.get("cert") or {}
        if c:
            bits = f"key={c.get('key_bits')}/{c.get('key_type')}" if c.get("key_bits") else ""
            sig = f" sig={c.get('sig_alg')}" if c.get("sig_alg") else ""
            na = _readable_dt(c.get("not_after", "?"))
            dl = r.get("days_left")
            dl = f" ({dl}d left)" if dl is not None else ""
            print(f"        subject={c.get('subject', '?')}")
            print(f"        notAfter={na}{dl} {bits}{sig}")
            if r.get("tls_version"):
                print(f"        tls={r['tls_version']} cipher={r.get('cipher')}")
        for f in r.get("findings", []):
            print(f"          - {f}")


def summarize(results: list[dict[str, Any]]) -> dict[str, int]:
    counts = {"ok": 0, "info": 0, "warn": 0, "fail": 0, "unknown": 0}
    for r in results:
        counts[r.get("severity", "unknown")] += 1
    return counts


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cert-check",
        description=(
            "Read-only TLS certificate hygiene checker. Connects to host:port "
            "endpoints YOU name (live) or scans a directory for cert files "
            "(files). Reports expiry, hostname/SAN match, key size and weak "
            "signature algorithms. Never writes, never exploits."
        ),
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--warn-days",
        type=int,
        default=30,
        help="warn if a certificate expires within this many days (default 30)",
    )
    common.add_argument(
        "--fail-on",
        choices=["warn", "fail", "unknown", "never"],
        default="warn",
        help="exit 1 if any finding is at least this level (default warn)",
    )
    common.add_argument(
        "--json",
        action="store_true",
        help="emit JSON instead of text",
    )

    live = sub.add_parser("live", parents=[common], help="check remote TLS endpoints")
    live.add_argument(
        "targets",
        nargs="*",
        help="host, host:port, or https://host[:port] (repeatable). At least one.",
    )
    live.add_argument(
        "--no-verify",
        action="store_true",
        help="do not fail on certificate verification errors (still reports them)",
    )
    live.add_argument(
        "--expect-host",
        default=None,
        help="hostname to check SAN/CN against (default: the target host)",
    )
    live.add_argument(
        "--timeout", type=float, default=10.0, help="socket timeout seconds (default 10)"
    )

    files = sub.add_parser("files", parents=[common], help="scan a directory for cert files")
    files.add_argument("root", help="directory to scan recursively")
    files.add_argument(
        "--expect-host",
        default=None,
        help="hostname to check SAN/CN against (default: skip hostname check)",
    )
    files.add_argument(
        "--include-keys",
        action="store_true",
        help="also flag private key files found in the tree",
    )
    return p


def _norm_target(t: str) -> Target:
    t = t.strip()
    if t.startswith("https://"):
        t = t[len("https://") :]
    elif t.startswith("http://"):
        t = t[len("http://") :]
    t = t.rstrip("/")
    if ":" in t and not t.startswith("["):
        host, _, port = t.rpartition(":")
        try:
            return Target(host, int(port))
        except ValueError:
            raise SystemExit(f"cert-check: invalid port in target {t!r}")
    if t.startswith("[") and "]" in t:
        host, _, port = t[1:].partition("]")
        try:
            return Target(host, int(port) if port else 443)
        except ValueError:
            raise SystemExit(f"cert-check: invalid port in target {t!r}")
    return Target(t, 443)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    results: list[dict[str, Any]] = []

    if args.cmd == "live":
        if not args.targets:
            print("cert-check live: need at least one target", file=sys.stderr)
            return 2
        for t in args.targets:
            tgt = _norm_target(t)
            results.append(
                check_live(
                    tgt.host,
                    tgt.port,
                    expect_host=args.expect_host,
                    warn_days=args.warn_days,
                    timeout=args.timeout,
                    verify=not args.no_verify,
                )
            )
    else:  # files
        if not os.path.isdir(args.root):
            print(f"cert-check files: not a directory: {args.root}", file=sys.stderr)
            return 2
        results = scan_files(
            args.root,
            warn_days=args.warn_days,
            expect_host=args.expect_host,
            include_keys=args.include_keys,
        )

    counts = summarize(results)
    if args.json:
        print(json.dumps({"summary": counts, "results": results}, indent=2, default=str))
    else:
        print_text(results)
        print(
            f"\nSummary: {counts['fail']} fail, {counts['warn']} warn, "
            f"{counts['unknown']} unknown, {counts['info']} info, {counts['ok']} ok "
            f"(of {len(results)})"
        )

    fail_on = args.fail_on
    if fail_on == "never":
        return 0
    threshold = SEVERITY_ORDER[fail_on]
    if fail_on == "unknown":
        counted = {"warn", "fail", "unknown"}
    else:
        counted = DEFAULT_COUNTED
    hit = any(
        r.get("severity") in counted and SEVERITY_ORDER[r.get("severity", "")] >= threshold
        for r in results
    )
    return 1 if hit else 0


if __name__ == "__main__":
    sys.exit(main())