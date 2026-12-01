"""Assignment-3 routes: sign + verify, auth/CSRF/owner checks."""

import io
import os
import re

import pytest
from pypdf import PdfWriter

from app import create_app
from app.models import create_tables
from db import get_db

USER = "clerk"
PASSWORD = "correct horse battery staple"


def make_pdf() -> bytes:
    w = PdfWriter()
    w.add_blank_page(width=200, height=200)
    buf = io.BytesIO()
    w.write(buf)
    return buf.getvalue()


def make_app(tmp_path, csrf=False):
    app = create_app(
        {
            "DATABASE": str(tmp_path / "vault.db"),
            "UPLOAD_FOLDER": str(tmp_path / "uploads"),
            "SHARED_FOLDER": str(tmp_path / "shared"),
            "SECRET_KEY": "unit-test-secret",
            "MASTER_KEY": os.urandom(32).hex(),
            "TESTING": True,
            "WTF_CSRF_ENABLED": csrf,
        }
    )
    with app.app_context():
        create_tables(get_db())
    return app


@pytest.fixture()
def app(tmp_path):
    return make_app(tmp_path)


def register_login(client, username=USER, password=PASSWORD):
    client.post("/register", data={"username": username, "password": password})
    client.post("/login", data={"username": username, "password": password})


def first_file_id(app):
    with app.app_context():
        return get_db().execute("SELECT id FROM files").fetchone()[0]


def upload_pdf(client, name="scan.pdf", data=None):
    return client.post(
        "/upload", data={"file": (io.BytesIO(data or make_pdf()), name)}
    )


def test_sign_requires_login(app):
    c = app.test_client()
    assert c.post("/sign/whatever").status_code in (302, 401, 403, 404)


def test_sign_generates_keypair_and_returns_signed_pdf(app):
    c = app.test_client()
    register_login(c)
    upload_pdf(c)
    fid = first_file_id(app)
    # user has no keypair yet
    with app.app_context():
        before = get_db().execute("SELECT pubkey_pem FROM users WHERE username=?", (USER,)).fetchone()[0]
    r = c.post(f"/sign/{fid}")
    assert r.status_code == 200
    assert r.mimetype == "application/pdf"
    assert r.data.startswith(b"%PDF-")
    assert b"/Sig" in r.data
    with app.app_context():
        after = get_db().execute("SELECT pubkey_pem FROM users WHERE username=?", (USER,)).fetchone()[0]
    assert after is not None  # keypair generated on first use


def test_signed_pdf_verifies(app):
    c = app.test_client()
    register_login(c)
    upload_pdf(c)
    fid = first_file_id(app)
    signed = c.post(f"/sign/{fid}").data
    v = c.post("/verify", data={"file": (io.BytesIO(signed), "signed.pdf")})
    assert v.status_code == 200
    assert b"Signature is Valid" in v.data


def test_sign_only_owner(app):
    owner = app.test_client()
    other = app.test_client()
    register_login(owner, "owner")
    register_login(other, "other")
    upload_pdf(owner)
    fid = first_file_id(app)
    assert other.post(f"/sign/{fid}").status_code == 404
    assert owner.post(f"/sign/{fid}").status_code == 200


def test_sign_unknown_file_404(app):
    c = app.test_client()
    register_login(c)
    assert c.post("/sign/does-not-exist").status_code == 404


def test_sign_only_pdf(app):
    c = app.test_client()
    register_login(c)
    upload_pdf(c, name="notes.txt", data=b"hello not pdf")
    fid = first_file_id(app)
    assert c.post(f"/sign/{fid}").status_code in (400, 404)


def _csrf(client, url):
    html = client.get(url).data.decode()
    return re.search(r'name="csrf_token"[^>]*value="([^"]+)"', html).group(1)


def test_sign_csrf_required(tmp_path):
    app = make_app(tmp_path, csrf=True)
    c = app.test_client()
    tok = _csrf(c, "/register")
    c.post("/register", data={"username": USER, "password": PASSWORD, "csrf_token": tok})
    tok = _csrf(c, "/login")
    c.post("/login", data={"username": USER, "password": PASSWORD, "csrf_token": tok})
    tok = _csrf(c, "/dashboard")
    c.post("/upload", data={"file": (io.BytesIO(make_pdf()), "scan.pdf"), "csrf_token": tok})
    fid = first_file_id(app)
    r = c.post(f"/sign/{fid}")  # no CSRF token
    assert r.status_code == 400


def test_verify_tampered_pdf_invalid(app):
    c = app.test_client()
    register_login(c)
    upload_pdf(c)
    fid = first_file_id(app)
    signed = bytearray(c.post(f"/sign/{fid}").data)
    i = signed.find(b"/Type /Page")
    signed[i] = ord("X")
    v = c.post("/verify", data={"file": (io.BytesIO(bytes(signed)), "tampered.pdf")})
    assert b"Signature is Valid" not in v.data


def test_verify_get_form(app):
    c = app.test_client()
    register_login(c)
    assert c.get("/verify").status_code == 200
