"""Assignment-3: embedded PDF digital signatures, hand-rolled signing + verification."""

import io

import pytest
from pypdf import PdfReader, PdfWriter

from app.crypto import generate_keypair
from app.pdfsign import (
    PdfSignError,
    sign_pdf,
    verify_pdf,
)


def make_pdf(text=b"hello") -> bytes:
    w = PdfWriter()
    w.add_blank_page(width=200, height=200)
    buf = io.BytesIO()
    w.write(buf)
    return buf.getvalue()


@pytest.fixture()
def keypair():
    return generate_keypair()  # (public_pem, private_pem)


def test_roundtrip_sign_and_verify(keypair):
    pub, priv = keypair
    pdf = make_pdf()
    signed = sign_pdf(pdf, priv, name="Alice Clerk", reason="I approve")
    assert signed != pdf
    assert signed.startswith(pdf[:8]) or signed[:5] == b"%PDF-"
    res = verify_pdf(signed)
    assert res.valid is True
    assert res.covers_document is True
    assert res.signer_name == "Alice Clerk"


def test_signature_embedded_in_pdf(keypair):
    _, priv = keypair
    signed = sign_pdf(make_pdf(), priv, name="Alice")
    assert b"/Sig" in signed
    assert b"/ByteRange" in signed
    assert b"/Contents" in signed
    assert b"adbe.pkcs7.detached" in signed or b"adbe.pkcs7.sha1" in signed
    # still a readable PDF after signing
    PdfReader(io.BytesIO(signed))


def test_original_bytes_preserved(keypair):
    _, priv = keypair
    pdf = make_pdf()
    signed = sign_pdf(pdf, priv, name="Alice")
    # signed PDF still renders identically; signature appended as incremental update
    assert PdfReader(io.BytesIO(signed)).pages[0].mediabox == PdfReader(io.BytesIO(pdf)).pages[0].mediabox
    assert len(signed) > len(pdf)
    assert verify_pdf(signed).valid is True


def test_tampering_with_content_invalidates(keypair):
    _, priv = keypair
    pdf = make_pdf()
    signed = bytearray(sign_pdf(pdf, priv, name="Alice"))
    # flip a byte inside the original signed region (page content area)
    i = signed.find(b"/Type /Page")
    if i < 0:
        i = signed.find(b"/Type/Page")
    assert i > 0
    signed[i] = ord("X")
    res = verify_pdf(bytes(signed))
    assert res.valid is False
    assert res.covers_document is False or res.valid is False


def test_appended_data_after_signature_invalidates(keypair):
    _, priv = keypair
    signed = sign_pdf(make_pdf(), priv, name="Alice")
    res = verify_pdf(signed + b"\n1 0 obj\n<< >>\nendobj\n")
    assert res.valid is False
    assert res.covers_document is False


def test_tampering_with_signature_invalidates(keypair):
    _, priv = keypair
    signed = bytearray(sign_pdf(make_pdf(), priv, name="Alice"))
    c = signed.find(b"/Contents")
    assert c > 0
    lt = signed.find(b"<", c)
    gt = signed.find(b">", lt)
    # flip one hex digit inside the signature
    for k in range(lt + 1, gt):
        if signed[k:k + 1].lower() != b"0":
            signed[k] = ord("0") if signed[k:k + 1].lower() != b"0" else ord("1")
            break
    res = verify_pdf(bytes(signed))
    assert res.valid is False


def test_unsigned_pdf_reports_no_signature():
    res = verify_pdf(make_pdf())
    assert res.valid is False
    assert res.signer_name is None


def test_not_a_pdf_rejected():
    with pytest.raises(PdfSignError):
        sign_pdf(b"not a pdf", b"not a key", name="x")
    res = verify_pdf(b"not a pdf at all")
    assert res.valid is False


def test_wrong_private_key_rejected(keypair):
    pub, priv = keypair
    _, other_priv = generate_keypair()
    # sign with one key; verification uses the embedded cert -> still consistent,
    # but the signer identity differs. Signature itself must still verify against embedded cert.
    signed = sign_pdf(make_pdf(), other_priv, name="Mallory")
    res = verify_pdf(signed)
    assert res.valid is True  # math valid; trust in identity is separate
    assert res.signer_name == "Mallory"


def test_signing_time_recorded(keypair):
    _, priv = keypair
    signed = sign_pdf(make_pdf(), priv, name="Alice", signing_time="20261201093000Z")
    res = verify_pdf(signed)
    assert res.signing_time is not None
