"""Assignment-2 sharing orchestration: request -> approve -> share -> open -> revoke."""

import os

import pytest

from app import create_app, sharing, storage
from app.models import create_tables, insert_user
from db import get_db

MASTER = os.urandom(32)
PASSWORD = "correct horse battery staple"
PLAINTEXT = b"PRIVATE-CLIENT-SCAN-BYTES"
FILENAME = "client scan.png"


@pytest.fixture()
def app(tmp_path):
    app = create_app(
        {
            "DATABASE": str(tmp_path / "vault.db"),
            "UPLOAD_FOLDER": str(tmp_path / "uploads"),
            "SHARED_FOLDER": str(tmp_path / "shared"),
            "SECRET_KEY": "unit-test-secret",
            "MASTER_KEY": MASTER.hex(),
            "TESTING": True,
            "WTF_CSRF_ENABLED": False,
        }
    )
    with app.app_context():
        create_tables(get_db())
        yield app


def setup_users_and_file(app):
    db = get_db()
    owner = insert_user(db, "owner", "x")
    requester = insert_user(db, "requester", "x")
    db.commit()
    row = storage.save_upload(
        app.config["UPLOAD_FOLDER"], PLAINTEXT, user_id=owner,
        filename=FILENAME, mime="image/png", master=app.config["MASTER_KEY_BYTES"],
    )
    return owner, requester, row["id"]


def test_full_share_flow(app, tmp_path):
    db = get_db()
    owner, requester, file_id = setup_users_and_file(app)
    shared_dir = app.config["SHARED_FOLDER"]
    master = app.config["MASTER_KEY_BYTES"]

    sharing.ensure_user_keys(db, requester, master)
    db.commit()

    rid = sharing.create_request(db, owner_name="owner", requester_id=requester, note="need it")
    assert rid is not None
    db.commit()

    share = sharing.approve(db, rid, owner_id=owner, file_id=file_id, master=master, shared_dir=shared_dir)
    db.commit()
    assert share is not None
    share_id = share["id"]
    assert os.path.exists(os.path.join(shared_dir, share_id + ".bin"))
    assert sharing.get_request_status(db, rid) == "approved"

    # K_share stored securely: not plaintext anywhere in DB; artifact is asymmetric.
    raw = open(os.path.join(app.config["DATABASE"]), "rb").read()
    k_share = sharing.unwrap_k_share(master, share)
    assert k_share not in raw
    assert share["wrapped_key"] != k_share and share["asym_blob"] != k_share
    assert sharing.artifact_for(share) == share["asym_blob"]

    # Requester can recover K_share from the out-of-band artifact with own private key.
    priv = sharing.requester_private_key(db, requester, master)
    from app import crypto
    assert crypto.rsa_unwrap(priv, sharing.artifact_for(share)) == k_share

    # Requester opens shared data; owner-only file unaffected.
    result = sharing.open_shared(db, share_id, requester_id=requester, master=master, shared_dir=shared_dir)
    assert result is not None
    plaintext, meta = result
    assert plaintext == PLAINTEXT and meta["filename"] == FILENAME
    assert sharing.open_shared(db, share_id, requester_id=owner, master=master, shared_dir=shared_dir) is None

    # Revoke: shared copy removed + access blocked.
    assert sharing.revoke(db, share_id, owner_id=owner, shared_dir=shared_dir) is True
    db.commit()
    assert not os.path.exists(os.path.join(shared_dir, share_id + ".bin"))
    assert sharing.open_shared(db, share_id, requester_id=requester, master=master, shared_dir=shared_dir) is None


def test_approve_requires_owner_and_pending(app):
    db = get_db()
    owner, requester, file_id = setup_users_and_file(app)
    master = app.config["MASTER_KEY_BYTES"]
    shared_dir = app.config["SHARED_FOLDER"]
    rid = sharing.create_request(db, owner_name="owner", requester_id=requester, note="")
    db.commit()
    # requester (not owner) cannot approve
    assert sharing.approve(db, rid, owner_id=requester, file_id=file_id, master=master, shared_dir=shared_dir) is None
    # unknown file
    assert sharing.approve(db, rid, owner_id=owner, file_id="nope", master=master, shared_dir=shared_dir) is None
    # unknown request
    assert sharing.approve(db, 9999, owner_id=owner, file_id=file_id, master=master, shared_dir=shared_dir) is None
    # deny path
    assert sharing.deny(db, rid, owner_id=owner) is True
    db.commit()
    assert sharing.get_request_status(db, rid) == "denied"
    # cannot approve after denial
    assert sharing.approve(db, rid, owner_id=owner, file_id=file_id, master=master, shared_dir=shared_dir) is None
    # nothing was created
    assert db.execute("SELECT COUNT(*) FROM shares").fetchone()[0] == 0


def test_create_request_rejects_self_and_unknown(app):
    db = get_db()
    owner, requester, file_id = setup_users_and_file(app)
    assert sharing.create_request(db, owner_name="owner", requester_id=owner, note="") is None
    assert sharing.create_request(db, owner_name="nobody", requester_id=requester, note="") is None


def test_tampered_wrapped_key_blocks_access(app):
    db = get_db()
    owner, requester, file_id = setup_users_and_file(app)
    master = app.config["MASTER_KEY_BYTES"]
    shared_dir = app.config["SHARED_FOLDER"]
    rid = sharing.create_request(db, owner_name="owner", requester_id=requester, note="")
    share = sharing.approve(db, rid, owner_id=owner, file_id=file_id, master=master, shared_dir=shared_dir)
    db.execute("UPDATE shares SET wrapped_key = ? WHERE id = ?", (b"\x00" * 48, share["id"]))
    db.commit()
    assert sharing.open_shared(db, share["id"], requester_id=requester, master=master, shared_dir=shared_dir) is None


def test_tampered_shared_blob_blocks_access(app):
    db = get_db()
    owner, requester, file_id = setup_users_and_file(app)
    master = app.config["MASTER_KEY_BYTES"]
    shared_dir = app.config["SHARED_FOLDER"]
    rid = sharing.create_request(db, owner_name="owner", requester_id=requester, note="")
    share = sharing.approve(db, rid, owner_id=owner, file_id=file_id, master=master, shared_dir=shared_dir)
    db.commit()
    path = os.path.join(shared_dir, share["id"] + ".bin")
    blob = bytearray(open(path, "rb").read())
    blob[-1] ^= 1
    open(path, "wb").write(bytes(blob))
    assert sharing.open_shared(db, share["id"], requester_id=requester, master=master, shared_dir=shared_dir) is None
