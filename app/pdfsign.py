"""Assignment-3 PDF digital signatures.

Signing and verification logic is implemented HERE. We use:
  * hashlib (SHA-256) for hashing,
  * pycryptodome ONLY for RSA key material (import; raw `pow` for sign/verify),
  * pypdf ONLY to read/write PDF structure (never for signing).
No PDF-signing library, no PKCS#7 builder.

Design (see report/assignment3_signing_report.md):
  * Detached CMS/PKCS#7 `SignedData`, one signer, RSA PKCS#1 v1.5 + SHA-256
    (`sha256WithRSAEncryption`), signed attributes contentType=id-data,
    messageDigest, signingTime + signingCertificateV2 (PAdES-B-B).
  * A minimal self-signed X.509 v3 certificate (RSA, sha256WithRSAEncryption)
    is built by hand and embedded so third-party readers can verify.
  * PDF embedding: pypdf emits a clean base PDF; we append ONE PDF incremental
    update adding an invisible /Widget /FT /Sig, link it (/V) to a /Type /Sig
    /SubFilter /adbe.pkcs7.detached dictionary. /Contents reserved fixed-size
    hex; /ByteRange fixed-width; both patched in place, no length change.
    Signature covers everything except the /Contents value. Original bytes kept.
"""

from __future__ import annotations

import hashlib
import io
import re
import time
from dataclasses import dataclass

from Crypto.PublicKey import RSA

from pypdf import PdfReader, PdfWriter
from pypdf.generic import (
    ArrayObject,
    DictionaryObject,
    NameObject,
    NumberObject,
    TextStringObject,
)

OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_SHA256_RSA = "1.2.840.113549.1.1.11"  # sha256WithRSAEncryption
OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
OID_DATA = "1.2.840.113549.1.7.1"  # id-data
OID_SIGNED_DATA = "1.2.840.113549.1.7.2"  # id-signedData
OID_ATTR_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_ATTR_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_ATTR_SIGNING_TIME = "1.2.840.113549.1.9.5"
OID_ATTR_SIGNING_CERT_V2 = "1.2.840.113549.1.9.16.2.47"
OID_CN = "2.5.4.3"
OID_CN_BODY = bytes.fromhex("550403")

_SHA256_DER_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")

CONTENTS_HEX_LEN = 8192
_BR_WIDTH = 10


class PdfSignError(Exception):
    """Raised on signing failure (bad PDF, bad key, etc.)."""


# ---------------------------------------------------------------------------
# Minimal DER (definite length) encoder
# ---------------------------------------------------------------------------
def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _len(len(content)) + content


def der_int(n: int) -> bytes:
    if n < 0:
        raise ValueError("negative integer not supported")
    b = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return _tlv(0x02, b)


def _b128(v: int) -> bytes:
    out = bytearray([v & 0x7F])
    v >>= 7
    while v:
        out.insert(0, (v & 0x7F) | 0x80)
        v >>= 7
    return bytes(out)


def der_oid(oid: str) -> bytes:
    p = [int(x) for x in oid.split(".")]
    body = bytearray(_b128(40 * p[0] + p[1]))
    for part in p[2:]:
        body += _b128(part)
    return _tlv(0x06, bytes(body))


def der_null() -> bytes:
    return b"\x05\x00"


def der_octet(b: bytes) -> bytes:
    return _tlv(0x04, b)


def der_bitstring(b: bytes) -> bytes:
    return _tlv(0x03, b"\x00" + b)


def der_utf8(s: str) -> bytes:
    return _tlv(0x0C, s.encode("utf-8"))


def der_utctime(s: str) -> bytes:
    return _tlv(0x17, s.encode("ascii"))


def der_seq(content: bytes) -> bytes:
    return _tlv(0x30, content)


def der_set(content: bytes) -> bytes:
    return _tlv(0x31, content)


def der_explicit(num: int, content: bytes) -> bytes:
    return _tlv(0xA0 | num, content)


def _algid(oid: str, null: bool = True) -> bytes:
    return der_seq(der_oid(oid) + (der_null() if null else b""))


# ---------------------------------------------------------------------------
# Minimal DER reader (for verification)
# ---------------------------------------------------------------------------
def der_read(data: bytes, i: int = 0):
    """Return (tag, content, next_index, raw_tlv). Raises ValueError."""
    if i + 2 > len(data):
        raise ValueError("truncated DER")
    tag = data[i]
    j = i + 1
    first = data[j]
    j += 1
    if first < 0x80:
        length = first
    else:
        nbytes = first & 0x7F
        if nbytes == 0 or j + nbytes > len(data):
            raise ValueError("bad DER length")
        length = int.from_bytes(data[j : j + nbytes], "big")
        j += nbytes
    end = j + length
    if end > len(data):
        raise ValueError("DER length overruns buffer")
    return tag, data[j:end], end, data[i:end]


def der_children(content: bytes):
    out = []
    i = 0
    while i < len(content):
        tag, body, nxt, raw = der_read(content, i)
        out.append((tag, body, raw))
        i = nxt
    return out


def _oid_str(body: bytes) -> str:
    if not body:
        return ""
    first = body[0]
    parts = [first // 40, first % 40]
    val = 0
    for byte in body[1:]:
        val = (val << 7) | (byte & 0x7F)
        if not (byte & 0x80):
            parts.append(val)
            val = 0
    return ".".join(str(p) for p in parts)


def _consteq(x: bytes, y: bytes) -> bool:
    if len(x) != len(y):
        return False
    r = 0
    for a, b in zip(x, y):
        r |= a ^ b
    return r == 0


# ---------------------------------------------------------------------------
# RSA PKCS#1 v1.5 (ourselves, on pycryptodome key material)
# ---------------------------------------------------------------------------
def rsa_pkcs1v15_sign(key, digest32: bytes) -> bytes:
    n, d = key.n, key.d
    k = (n.bit_length() + 7) // 8
    t = _SHA256_DER_PREFIX + digest32
    if k < len(t) + 11:
        raise PdfSignError("RSA key too small for SHA-256 DigestInfo")
    ps = b"\xff" * (k - len(t) - 3)
    em = b"\x00\x01" + ps + b"\x00" + t
    s = pow(int.from_bytes(em, "big"), d, n)
    return s.to_bytes(k, "big")


def rsa_pkcs1v15_verify(n: int, e: int, digest32: bytes, sig: bytes) -> bool:
    k = (n.bit_length() + 7) // 8
    if len(sig) != k:
        return False
    try:
        m = pow(int.from_bytes(sig, "big"), e, n)
    except ValueError:
        return False
    em = m.to_bytes(k, "big")
    t = _SHA256_DER_PREFIX + digest32
    if not em.startswith(b"\x00\x01"):
        return False
    sep = em.find(b"\x00", 2)
    if sep < 10:
        return False
    ps = em[2:sep]
    if len(ps) < 8 or any(c != 0xFF for c in ps):
        return False
    if em[sep + 1 :] != t:
        return False
    return True


# ---------------------------------------------------------------------------
# X.509 self-signed certificate (RSA-SHA256), hand-built
# ---------------------------------------------------------------------------
def _name_cn(cn: str) -> bytes:
    return der_seq(der_set(der_seq(der_oid(OID_CN) + der_utf8(cn))))


def _rsa_public_key_info(n: int, e: int) -> bytes:
    return der_seq(_algid(OID_RSA_ENCRYPTION) + der_bitstring(der_seq(der_int(n) + der_int(e))))


def build_self_signed_cert(priv_pem: bytes, *, cn: str, serial: int = 1) -> bytes:
    key = RSA.import_key(priv_pem)
    name = _name_cn(cn)
    tbs = der_seq(
        der_explicit(0, der_int(2))  # v3
        + der_int(serial)
        + _algid(OID_SHA256_RSA)
        + name
        + der_seq(der_utctime("200101000000Z") + der_utctime("491231235959Z"))
        + name
        + _rsa_public_key_info(key.n, key.e)
    )
    sig = rsa_pkcs1v15_sign(key, hashlib.sha256(tbs).digest())
    return der_seq(tbs + _algid(OID_SHA256_RSA) + der_bitstring(sig))


def _tbs(cert_der: bytes):
    _, cert, _, _ = der_read(cert_der)
    kids = der_children(der_children(cert)[0][1])
    i = 1 if kids[0][0] == 0xA0 else 0  # skip optional version
    return kids, i


def x509_subject_cn(cert_der: bytes) -> str | None:
    try:
        kids, i = _tbs(cert_der)
        subject = kids[i + 4][1]  # serial,sig,issuer,validity -> subject
        for rdn in der_children(subject):
            for attr in der_children(rdn[1]):
                a = der_children(attr[1])
                if len(a) >= 2 and a[0][0] == 0x06 and a[0][1] == OID_CN_BODY:
                    return a[1][1].decode("utf-8", "replace")
    except Exception:
        return None
    return None


def x509_issuer_serial(cert_der: bytes):
    """Return (issuer_name_raw_tlv, serial_int) for sid. None on failure."""
    try:
        kids, i = _tbs(cert_der)
        serial = int.from_bytes(kids[i][1], "big")  # element right after version
        issuer_raw = kids[i + 2][2]  # after serial + sig
        return issuer_raw, serial
    except Exception:
        return None


def x509_public_key(cert_der: bytes):
    try:
        kids, i = _tbs(cert_der)
        spki = kids[i + 5][1]  # serial,sig,issuer,validity,subject -> spki
        sp = der_children(spki)
        bitstring = sp[1][1]
        if bitstring[0] != 0:
            return None
        _, rsapub, _, _ = der_read(bitstring[1:])
        nums = der_children(rsapub)
        return int.from_bytes(nums[0][1], "big"), int.from_bytes(nums[1][1], "big")
    except Exception:
        return None


# ---------------------------------------------------------------------------
# CMS / PKCS#7 SignedData (detached), hand-built
# ---------------------------------------------------------------------------
def _attr(oid: str, value_der: bytes) -> bytes:
    return der_seq(der_oid(oid) + der_set(value_der))


def _signing_cert_v2(cert_der: bytes) -> bytes:
    ess_cert_id = der_seq(der_octet(hashlib.sha256(cert_der).digest()))  # hashAlgorithm default sha256
    return _attr(OID_ATTR_SIGNING_CERT_V2, der_seq(der_seq(ess_cert_id)))


def build_cms_signed_data(content: bytes, priv_pem: bytes, cert_der: bytes, *, signing_time: str) -> bytes:
    key = RSA.import_key(priv_pem)
    digest = hashlib.sha256(content).digest()

    attrs = [
        _attr(OID_ATTR_CONTENT_TYPE, der_oid(OID_DATA)),
        _attr(OID_ATTR_MESSAGE_DIGEST, der_octet(digest)),
        _attr(OID_ATTR_SIGNING_TIME, der_utctime(signing_time)),
        _signing_cert_v2(cert_der),
    ]
    attrs.sort()  # DER SET OF ordering
    attrs_blob = b"".join(attrs)
    signature = rsa_pkcs1v15_sign(key, hashlib.sha256(der_set(attrs_blob)).digest())

    sid_info = x509_issuer_serial(cert_der)
    if sid_info is None:
        raise PdfSignError("cannot extract issuer/serial from certificate")
    issuer_raw, serial = sid_info
    sid = der_seq(issuer_raw + der_int(serial))

    signer_info = der_seq(
        der_int(1)
        + sid
        + _algid(OID_SHA256)
        + _tlv(0xA0, attrs_blob)  # [0] IMPLICIT signedAttrs
        + _algid(OID_SHA256_RSA)
        + der_octet(signature)
    )
    signed_data = der_seq(
        der_int(1)
        + der_set(_algid(OID_SHA256))
        + der_seq(der_oid(OID_DATA))  # encapContentInfo, no eContent
        + _tlv(0xA0, cert_der)  # [0] certificates
        + der_set(signer_info)
    )
    return der_seq(der_oid(OID_SIGNED_DATA) + der_explicit(0, signed_data))


def parse_cms_signed_data(der: bytes) -> dict:
    tag, ci, _, _ = der_read(der)
    if tag != 0x30:
        raise ValueError("not a ContentInfo SEQUENCE")
    parts = der_children(ci)
    if len(parts) < 2 or parts[0][0] != 0x06 or _oid_str(parts[0][1]) != OID_SIGNED_DATA:
        raise ValueError("not id-signedData")
    inner_tag, inner_body, _, _ = der_read(parts[1][1])  # [0] EXPLICIT
    sd = der_children(inner_body)
    cert_der = None
    signer_infos = None
    for el in sd:
        if el[0] == 0xA0 and cert_der is None:
            cc = der_children(el[1])
            cert_der = cc[0][2] if cc else None
        elif el[0] == 0x31:
            signer_infos = der_children(el[1])
    if not signer_infos:
        raise ValueError("no signerInfos")
    si = der_children(signer_infos[0][1])
    pos = 2  # version + sid
    digest_alg = si[pos][1]
    pos += 1
    signed_attrs_content = None
    signed_attrs_set_der = None
    if pos < len(si) and si[pos][0] == 0xA0:
        signed_attrs_content = si[pos][1]
        signed_attrs_set_der = der_set(signed_attrs_content)
        pos += 1
    signature_alg = si[pos][1]
    pos += 1
    signature = si[pos][1]

    attrs: dict[str, bytes] = {}
    if signed_attrs_content is not None:
        for a in der_children(signed_attrs_content):
            aparts = der_children(a[1])
            if len(aparts) >= 2 and aparts[0][0] == 0x06:
                vals = der_children(aparts[1][1])
                if vals:
                    attrs[_oid_str(aparts[0][1])] = vals[0][1]
    return {
        "cert_der": cert_der,
        "digest_alg_oid": _oid_str(der_children(digest_alg)[0][1]) if digest_alg else None,
        "signature_alg_oid": _oid_str(der_children(signature_alg)[0][1]) if signature_alg else None,
        "signature": signature,
        "signed_attrs_set_der": signed_attrs_set_der,
        "content_type": attrs.get(OID_ATTR_CONTENT_TYPE),
        "message_digest": attrs.get(OID_ATTR_MESSAGE_DIGEST),
        "signing_time": attrs.get(OID_ATTR_SIGNING_TIME),
    }


def _content_type_oid(raw_oid_body: bytes | None) -> str | None:
    if not raw_oid_body:
        return None
    return _oid_str(raw_oid_body)


# ---------------------------------------------------------------------------
# PDF signature field + incremental update
# ---------------------------------------------------------------------------
def _pdf_escape(s: str) -> str:
    out = s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    return out.replace("\r", " ").replace("\n", " ")


def _pdf_date(ts: str) -> str:
    if re.fullmatch(r"\d{12}Z", ts):
        yy = int(ts[0:2])
        year = 2000 + yy if yy < 50 else 1900 + yy
        return f"D:{year}{ts[2:12]}Z"
    return "D:20261201000000Z"


def _clean_base_pdf(pdf_bytes: bytes) -> tuple[bytes, int]:
    """Return (clean base PDF bytes, signature-field object number)."""
    try:
        reader = PdfReader(io.BytesIO(pdf_bytes))
        writer = PdfWriter()
        for page in reader.pages:
            writer.add_page(page)
        field = DictionaryObject()
        field[NameObject("/Type")] = NameObject("/Annot")
        field[NameObject("/Subtype")] = NameObject("/Widget")
        field[NameObject("/FT")] = NameObject("/Sig")
        field[NameObject("/T")] = TextStringObject("Signature1")
        field[NameObject("/Rect")] = ArrayObject(
            [NumberObject(0), NumberObject(0), NumberObject(0), NumberObject(0)]
        )
        field[NameObject("/F")] = NumberObject(132)
        field_ref = writer._add_object(field)
        page0 = writer.pages[0]
        annots = ArrayObject()
        existing = page0.get("/Annots")
        if existing is not None:
            try:
                annots.extend(existing.get_object())
            except Exception:
                pass
        annots.append(field_ref)
        page0[NameObject("/Annots")] = annots
        acro = DictionaryObject()
        acro[NameObject("/Fields")] = ArrayObject([field_ref])
        acro[NameObject("/SigFlags")] = NumberObject(3)
        writer.root_object[NameObject("/AcroForm")] = acro
        out = io.BytesIO()
        writer.write(out)
        return out.getvalue(), field_ref.idnum
    except Exception as e:
        raise PdfSignError(f"cannot read PDF: {e}") from None


def _orig_size(base: bytes) -> int:
    m = re.search(rb"/Size\s+(\d+)", base)
    if not m:
        raise PdfSignError("no /Size in base PDF")
    return int(m.group(1))


def _root_ref(base: bytes) -> str:
    m = re.search(rb"/Root\s+(\d+)\s+(\d+)\s+R", base)
    if not m:
        raise PdfSignError("no /Root in base PDF")
    return f"{m.group(1).decode()} {m.group(2).decode()} R"


def _prev_startxref(base: bytes) -> int:
    stripped = base.strip()
    m = re.search(rb"startxref\s+(\d+)\s*%%EOF\s*$", stripped)
    if m:
        return int(m.group(1))
    m2 = list(re.finditer(rb"startxref\s+(\d+)", base))
    if not m2:
        raise PdfSignError("no startxref in base PDF")
    return int(m2[-1].group(1))


def _id_entry(base: bytes) -> bytes:
    m = re.search(rb"/ID\s*\[(.*?)\]", base, re.S)
    return m.group(0) if m else b""


def sign_pdf(
    pdf_bytes: bytes,
    priv_pem: bytes,
    *,
    name: str,
    reason: str = "",
    location: str = "",
    contact: str = "",
    signing_time: str | None = None,
) -> bytes:
    """Return a new PDF with an embedded detached CMS signature. Original bytes preserved."""
    if not pdf_bytes.startswith(b"%PDF-"):
        raise PdfSignError("not a PDF file")
    try:
        RSA.import_key(priv_pem)
    except Exception:
        raise PdfSignError("invalid private key") from None

    ts = signing_time or time.strftime("%y%m%d%H%M%SZ", time.gmtime())
    cn = name or "unknown"
    cert_der = build_self_signed_cert(priv_pem, cn=cn)

    base, field_num = _clean_base_pdf(pdf_bytes)
    orig_size = _orig_size(base)
    root_ref = _root_ref(base)
    prev = _prev_startxref(base)
    id_entry = _id_entry(base)
    sig_num = orig_size
    size = orig_size + 1  # +sig object; field rewritten in place (same number)

    br_w = _BR_WIDTH
    br_placeholder = f"[{0:0{br_w}d} {0:0{br_w}d} {0:0{br_w}d} {0:0{br_w}d}]"
    contents_placeholder = "<" + ("0" * CONTENTS_HEX_LEN) + ">"

    sig_body = (
        "<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached"
        f" /Name ({_pdf_escape(cn)})"
        + (f" /Reason ({_pdf_escape(reason)})" if reason else "")
        + (f" /Location ({_pdf_escape(location)})" if location else "")
        + (f" /ContactInfo ({_pdf_escape(contact)})" if contact else "")
        + f" /M ({_pdf_date(ts)})"
        + f" /ByteRange {br_placeholder}"
        + f" /Contents {contents_placeholder}"
        + " >>"
    )
    field_body = (
        "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Signature1)"
        " /Rect [0 0 0 0] /F 132"
        f" /V {sig_num} 0 R >>"
    )

    # appended incremental update: rewritten field obj + new sig obj
    field_obj = f"{field_num} 0 obj\n".encode() + field_body.encode("latin-1") + b"\nendobj\n"
    sig_obj = f"{sig_num} 0 obj\n".encode() + sig_body.encode("latin-1") + b"\nendobj\n"

    lead = b"\n"
    start_len = len(base)
    field_off = start_len + len(lead)
    sig_off = field_off + len(field_obj)
    appended = lead + field_obj + sig_obj
    xref_pos = start_len + len(appended)

    # xref entries sorted by object number
    entries = sorted([(field_num, field_off), (sig_num, sig_off)])
    xref_parts = [b"xref\n"]
    # contiguous check -> simplest emit one subsection per entry
    for num, off in entries:
        xref_parts.append(f"{num} 1\n{off:010d} 00000 n \n".encode())
    xref = (
        b"".join(xref_parts)
        + b"trailer\n<< /Size "
        + str(size).encode()
        + b" /Root "
        + root_ref.encode()
        + b" /Prev "
        + str(prev).encode()
        + (b" " + id_entry if id_entry else b"")
        + b" >>\nstartxref\n"
        + str(xref_pos).encode()
        + b"\n%%EOF\n"
    )
    full = base + appended + xref

    # locate /ByteRange + /Contents
    br_pos = full.find(b"/ByteRange")
    contents_key = full.find(b"/Contents", br_pos)
    lt = full.find(b"<", contents_key)
    gt = full.find(b">", lt)
    c_start = lt
    c_end = gt + 1
    total_len = len(full)
    br_values = [0, c_start, c_end, total_len - c_end]
    br_str = (
        f"[{br_values[0]:0{br_w}d} {br_values[1]:0{br_w}d} "
        f"{br_values[2]:0{br_w}d} {br_values[3]:0{br_w}d}]"
    ).encode()
    br_val_start = full.find(b"[", br_pos)
    br_val_end = full.find(b"]", br_val_start) + 1
    if len(br_str) != br_val_end - br_val_start:
        raise PdfSignError("internal: ByteRange width mismatch")
    full = full[:br_val_start] + br_str + full[br_val_end:]

    signed_data = full[0:c_start] + full[c_end:]
    cms = build_cms_signed_data(signed_data, priv_pem, cert_der, signing_time=ts)
    cms_hex = cms.hex()
    if len(cms_hex) > CONTENTS_HEX_LEN:
        raise PdfSignError("CMS too large for reserved /Contents space")
    cms_hex_padded = cms_hex + "0" * (CONTENTS_HEX_LEN - len(cms_hex))
    full = full[: lt + 1] + cms_hex_padded.encode("ascii") + full[gt:]
    return full


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------
@dataclass
class VerificationResult:
    valid: bool
    covers_document: bool
    signer_name: str | None = None
    signing_time: str | None = None
    cert_der: bytes | None = None
    reason: str = ""


def _invalid(reason: str, covers: bool = False) -> VerificationResult:
    return VerificationResult(valid=False, covers_document=covers, reason=reason)


def verify_pdf(pdf_bytes: bytes) -> VerificationResult:
    """Verify an embedded detached CMS PDF signature. Never raises."""
    try:
        return _verify_pdf(pdf_bytes)
    except Exception as e:
        return _invalid(f"verification error: {e}")


def _verify_pdf(pdf_bytes: bytes) -> VerificationResult:
    if not pdf_bytes.startswith(b"%PDF-"):
        return _invalid("not a PDF file")

    br_pos = pdf_bytes.find(b"/ByteRange")
    if br_pos < 0:
        return _invalid("no /ByteRange (unsigned PDF)")
    lb = pdf_bytes.find(b"[", br_pos)
    rb = pdf_bytes.find(b"]", lb)
    try:
        nums = [int(x) for x in pdf_bytes[lb + 1 : rb].split()]
    except ValueError:
        return _invalid("malformed /ByteRange")
    if len(nums) != 4:
        return _invalid("malformed /ByteRange")
    a, b, c, d = nums

    contents_key = pdf_bytes.find(b"/Contents", rb)
    if contents_key < 0:
        return _invalid("no /Contents")
    lt = pdf_bytes.find(b"<", contents_key)
    gt = pdf_bytes.find(b">", lt)
    if lt < 0 or gt < 0:
        return _invalid("malformed /Contents")
    c_start = lt
    c_end = gt + 1
    total_len = len(pdf_bytes)

    # full-coverage: signed range is everything except the /Contents value
    covers = (
        a == 0
        and b == c_start
        and c == c_end
        and d == total_len - c_end
        and b >= 0
        and c_end >= c_start
        and c_end <= total_len
    )
    if not covers:
        return _invalid("signature does not cover whole document", covers=False)

    hex_str = re.sub(rb"\s", b"", pdf_bytes[lt + 1 : gt])
    try:
        raw = bytes.fromhex(hex_str.decode("ascii"))
    except ValueError:
        return _invalid("non-hex /Contents", covers=covers)
    try:
        _, _, der_end, _ = der_read(raw)
        cms_der = raw[:der_end]
    except ValueError as e:
        return _invalid(f"malformed CMS: {e}", covers=covers)

    signed_data = pdf_bytes[0:b] + pdf_bytes[c : c + d]

    try:
        info = parse_cms_signed_data(cms_der)
    except Exception as e:
        return _invalid(f"cannot parse CMS SignedData: {e}", covers=covers)

    cert_der = info["cert_der"]
    if not cert_der:
        return _invalid("no signer certificate", covers=covers)

    digest = hashlib.sha256(signed_data).digest()
    if info["message_digest"] is None or not _consteq(info["message_digest"], digest):
        return _invalid("messageDigest does not match document", covers=covers)

    ct = _content_type_oid(info["content_type"])
    if ct is not None and ct != OID_DATA:
        return _invalid("contentType is not id-data", covers=covers)
    if info["digest_alg_oid"] != OID_SHA256:
        return _invalid("digest algorithm is not SHA-256", covers=covers)
    if info["signature_alg_oid"] != OID_SHA256_RSA:
        return _invalid("signature algorithm is not sha256WithRSAEncryption", covers=covers)

    sattrs = info["signed_attrs_set_der"]
    if sattrs is None:
        return _invalid("no signed attributes", covers=covers)
    pub = x509_public_key(cert_der)
    if pub is None:
        return _invalid("cannot read signer public key", covers=covers)
    n, e = pub
    if not rsa_pkcs1v15_verify(n, e, hashlib.sha256(sattrs).digest(), info["signature"]):
        return _invalid("RSA signature verification failed", covers=covers)

    st = info["signing_time"]
    signing_time = st.decode("ascii", "replace") if isinstance(st, bytes) else None
    return VerificationResult(
        valid=True,
        covers_document=True,
        signer_name=x509_subject_cn(cert_der),
        signing_time=signing_time,
        cert_der=cert_der,
    )
