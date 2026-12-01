"""Assignment-2 additive schema: share_requests, shares, users key columns."""

import sqlite3

import pytest

from app import models


def fresh_db():
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    models.create_tables(db)
    db.execute(
        "INSERT INTO users (id, username, password_hash) VALUES (1, 'owner', 'x')"
    )
    db.execute(
        "INSERT INTO users (id, username, password_hash) VALUES (2, 'req', 'x')"
    )
    db.execute(
        "INSERT INTO files (id, owner_id, enc_size, sha256, public_token) "
        "VALUES ('f1', 1, 10, '', 'tok')"
    )
    return db


def test_additive_schema_creates_sharing_tables():
    db = fresh_db()
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"share_requests", "shares"} <= tables
    user_cols = {r[1] for r in db.execute("PRAGMA table_info(users)")}
    assert {"pubkey_pem", "privkey_wrapped", "privkey_nonce"} <= user_cols
    share_cols = {r[1] for r in db.execute("PRAGMA table_info(shares)")}
    assert {"wrapped_key", "key_nonce", "asym_blob", "revoked"} <= share_cols


def test_share_request_lifecycle():
    db = fresh_db()
    rid = models.insert_share_request(db, owner_id=1, requester_id=2, note="please")
    assert isinstance(rid, int)
    row = models.get_share_request(db, rid)
    assert row["status"] == "pending" and row["owner_id"] == 1 and row["requester_id"] == 2
    assert [r["id"] for r in models.list_pending_for_owner(db, 1)] == [rid]
    assert [r["id"] for r in models.list_requests_for_requester(db, 2)] == [rid]
    assert models.set_request_status(db, rid, "approved") is True
    assert models.get_share_request(db, rid)["status"] == "approved"
    assert models.list_pending_for_owner(db, 1) == []


def test_share_lifecycle_and_revoke():
    db = fresh_db()
    rid = models.insert_share_request(db, owner_id=1, requester_id=2, note="")
    sid = models.insert_share(
        db, share_id="s1", request_id=rid, file_id="f1", owner_id=1,
        requester_id=2, wrapped_key=b"w", key_nonce=b"n", asym_blob=b"a",
    )
    assert sid == "s1"
    row = models.get_share(db, "s1")
    assert row["wrapped_key"] == b"w" and row["key_nonce"] == b"n" and row["asym_blob"] == b"a"
    assert row["revoked"] == 0
    assert [r["id"] for r in models.list_shares_for_requester(db, 2)] == ["s1"]
    assert [r["id"] for r in models.list_shares_for_owner(db, 1)] == ["s1"]
    assert models.revoke_share(db, "s1", 1) is True
    assert models.get_share(db, "s1")["revoked"] == 1
    assert models.revoke_share(db, "s1", 2) is False  # only owner revokes


def test_set_user_keys():
    db = fresh_db()
    models.set_user_keys(db, 2, pubkey_pem=b"PUB", privkey_wrapped=b"W", privkey_nonce=b"N")
    row = db.execute("SELECT * FROM users WHERE id=2").fetchone()
    assert row["pubkey_pem"] == b"PUB" and row["privkey_wrapped"] == b"W" and row["privkey_nonce"] == b"N"


def test_migration_from_assignment1_schema():
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.executescript(
        """CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT,
             username TEXT UNIQUE NOT NULL COLLATE NOCASE, password_hash TEXT NOT NULL,
             failed_logins INTEGER NOT NULL DEFAULT 0, locked_until TEXT,
             created_at TEXT DEFAULT CURRENT_TIMESTAMP);
           CREATE TABLE files (id TEXT PRIMARY KEY, owner_id INTEGER NOT NULL,
             enc_size INTEGER NOT NULL, sha256 TEXT NOT NULL, public_token TEXT UNIQUE NOT NULL,
             created_at TEXT DEFAULT CURRENT_TIMESTAMP);"""
    )
    models.create_tables(db)  # must not raise; additive
    user_cols = {r[1] for r in db.execute("PRAGMA table_info(users)")}
    assert {"pubkey_pem", "privkey_wrapped", "privkey_nonce"} <= user_cols
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"share_requests", "shares"} <= tables
