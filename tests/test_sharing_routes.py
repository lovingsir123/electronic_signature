"""Assignment-2 HTTP routes: request -> approve -> artifact -> download -> revoke."""

import io
import os

import pytest

from app import create_app
from app.models import create_tables
from db import get_db

USER = "clerk"
PASSWORD = "correct horse battery staple"
PLAINTEXT = b"TOP-SECRET-CLIENT-DATA"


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


def register_login(client, username, password=PASSWORD):
    client.post("/register", data={"username": username, "password": password})
    client.post("/login", data={"username": username, "password": password})


def first_file_id(app):
    with app.app_context():
        return get_db().execute("SELECT id FROM files").fetchone()[0]


def only_share_id(app):
    with app.app_context():
        return get_db().execute("SELECT id FROM shares").fetchone()[0]


def test_full_flow_two_users(app):
    owner = app.test_client()
    requester = app.test_client()
    register_login(owner, "owner")
    register_login(requester, "requester")

    r = owner.post("/upload", data={"file": (io.BytesIO(PLAINTEXT), "scan.pdf")})
    assert r.status_code in (200, 302)
    fid = first_file_id(app)

    # request access to another user's private data
    r = requester.post("/share/request", data={"owner_username": "owner", "note": "need scan"})
    assert r.status_code in (200, 302)
    assert requester.post("/share/request", data={"owner_username": "requester"}).status_code in (200, 302)  # self rejected silently

    with app.app_context():
        rid = get_db().execute("SELECT id FROM share_requests WHERE requester_id != owner_id").fetchone()[0]

    # only owner can see inbox / approve
    assert b"need scan" in owner.get("/shared").data
    assert requester.post(f"/share/approve/{rid}", data={"file_id": fid}).status_code == 404

    # owner approves + picks file
    r = owner.post(f"/share/approve/{rid}", data={"file_id": fid})
    assert r.status_code in (200, 302)
    sid = only_share_id(app)

    # artifact page + raw artifact: out-of-band blob, no plaintext key
    page = requester.get(f"/share/artifact/{sid}")
    assert page.status_code == 200
    assert PLAINTEXT not in page.data
    art = requester.get(f"/share/artifact/{sid}.txt")
    assert art.status_code == 200 and len(art.data) > 0
    assert PLAINTEXT not in art.data
    assert owner.get(f"/share/artifact/{sid}").status_code == 200  # owner too
    with app.app_context():
        row = get_db().execute("SELECT * FROM shares WHERE id=?", (sid,)).fetchone()
        assert row["wrapped_key"] and row["asym_blob"]
        assert art.data.strip() == __import__("base64").b64encode(row["asym_blob"]).strip()

    # requester downloads shared copy (original + image/doc types both work: pdf here)
    d = requester.get(f"/shared/download/{sid}")
    assert d.status_code == 200 and d.data == PLAINTEXT
    assert owner.get(f"/shared/download/{sid}").status_code == 404  # not the requester

    # requester cannot revoke; owner revokes -> 404 + blob gone
    assert requester.post(f"/share/revoke/{sid}").status_code == 404
    assert owner.post(f"/share/revoke/{sid}").status_code in (200, 302)
    assert requester.get(f"/shared/download/{sid}").status_code == 404
    assert not os.path.exists(app.config["SHARED_FOLDER"] + "/" + sid + ".bin")


def test_deny_flow(app):
    owner = app.test_client()
    requester = app.test_client()
    register_login(owner, "owner")
    register_login(requester, "requester")
    requester.post("/share/request", data={"owner_username": "owner"})
    with app.app_context():
        rid = get_db().execute("SELECT id FROM share_requests").fetchone()[0]
    assert owner.post(f"/share/deny/{rid}").status_code in (200, 302)
    assert owner.post(f"/share/approve/{rid}", data={"file_id": "x"}).status_code == 404
    with app.app_context():
        assert get_db().execute("SELECT COUNT(*) FROM shares").fetchone()[0] == 0


def test_login_required(app):
    c = app.test_client()
    assert c.get("/shared").status_code in (302, 401)
    assert c.post("/share/request", data={}).status_code in (302, 400, 401)
    assert c.get("/shared/download/x").status_code in (302, 401)


def test_own_private_key_download(app):
    c = app.test_client()
    register_login(c, "owner")
    r = c.get("/account/key.pem")
    assert r.status_code == 200 and b"PRIVATE KEY" in r.data
    assert r.headers.get("Cache-Control") == "no-store"


def test_csrf_required_on_new_posts(tmp_path):
    app = make_app(tmp_path, csrf=True)
    c = app.test_client()
    # no token -> 400, same as assignment-1 upload CSRF behavior
    assert c.post("/share/request", data={"owner_username": "x"}).status_code == 400
    assert c.post("/share/revoke/x").status_code == 400


def test_delete_original_after_sharing_keeps_snapshot(app):
    owner = app.test_client()
    requester = app.test_client()
    register_login(owner, "owner")
    register_login(requester, "requester")
    owner.post("/upload", data={"file": (io.BytesIO(PLAINTEXT), "a.txt")})
    fid = first_file_id(app)
    requester.post("/share/request", data={"owner_username": "owner"})
    with app.app_context():
        rid = get_db().execute("SELECT id FROM share_requests").fetchone()[0]
    owner.post(f"/share/approve/{rid}", data={"file_id": fid})
    sid = only_share_id(app)
    # deleting the original must not be blocked by the share FK; snapshot survives
    r = owner.post(f"/delete/{fid}")
    assert r.status_code in (200, 302)
    assert requester.get(f"/shared/download/{sid}").status_code == 200
    assert requester.get(f"/shared/download/{sid}").data == PLAINTEXT
