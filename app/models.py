"""Schema DDL and row helpers for the users and files tables.

db.py stays the low-level connection layer; this module owns the schema and
row SQL. Plaintext filename and mime live ONLY inside the encrypted META of
each blob -- the DB stores no plaintext file metadata beyond these columns.
"""

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    failed_logins INTEGER NOT NULL DEFAULT 0,   -- consecutive failed logins
    locked_until TEXT,                          -- UTC ISO timestamp, nullable
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS files (
    id TEXT PRIMARY KEY,        -- uuid4 hex, internal
    owner_id INTEGER NOT NULL REFERENCES users(id),
    enc_size INTEGER NOT NULL,
    sha256 TEXT NOT NULL,       -- plaintext digest, verified at decrypt
    public_token TEXT UNIQUE NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS share_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id INTEGER NOT NULL REFERENCES users(id),
    requester_id INTEGER NOT NULL REFERENCES users(id),
    note TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',  -- pending | approved | denied
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS shares (
    id TEXT PRIMARY KEY,        -- uuid4 hex, internal
    request_id INTEGER REFERENCES share_requests(id),
    file_id TEXT NOT NULL,      -- original file id (audit); shared copy is an independent snapshot, no FK
    owner_id INTEGER NOT NULL REFERENCES users(id),
    requester_id INTEGER NOT NULL REFERENCES users(id),
    wrapped_key BLOB NOT NULL,  -- K_share AES-GCM wrapped under HKDF(master, share-key-wrap)
    key_nonce BLOB NOT NULL,    -- 12-byte nonce for wrapped_key
    asym_blob BLOB NOT NULL,    -- RSA-OAEP-SHA256 K_share to requester pubkey (out-of-band artifact)
    revoked INTEGER NOT NULL DEFAULT 0,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
"""


def create_tables(db) -> None:
    """Apply the schema to an open connection.

    Existing databases get a stamped migration: prior schemas had no
    ``files.sha256`` (those rows keep an empty digest — their blobs still
    verify through the META copy inside the envelope).
    """
    db.executescript(SCHEMA)
    cols = {r[1] for r in db.execute("PRAGMA table_info(files)")}
    if "sha256" not in cols:
        db.execute("ALTER TABLE files ADD COLUMN sha256 TEXT NOT NULL DEFAULT ''")
    # Additive migration: assignment-1 databases gain per-user key columns.
    user_cols = {r[1] for r in db.execute("PRAGMA table_info(users)")}
    if "pubkey_pem" not in user_cols:
        db.execute("ALTER TABLE users ADD COLUMN pubkey_pem BLOB")
    if "privkey_wrapped" not in user_cols:
        db.execute("ALTER TABLE users ADD COLUMN privkey_wrapped BLOB")
    if "privkey_nonce" not in user_cols:
        db.execute("ALTER TABLE users ADD COLUMN privkey_nonce BLOB")


def insert_user(db, username: str, password_hash: str) -> int:
    """Insert a user row and return its id."""
    cur = db.execute(
        "INSERT INTO users (username, password_hash) VALUES (?, ?)",
        (username, password_hash),
    )
    return cur.lastrowid


def get_user_by_name(db, username: str):
    """Return the user row with the given username (NOCASE), or None."""
    return db.execute(
        "SELECT * FROM users WHERE username = ?", (username,)
    ).fetchone()


def insert_file(db, *, file_id: str, owner_id: int, enc_size: int, sha256: str,
                public_token: str) -> None:
    """Insert one file row (owner_id comes from the authenticated caller)."""
    db.execute(
        "INSERT INTO files (id, owner_id, enc_size, sha256, public_token) "
        "VALUES (?, ?, ?, ?, ?)",
        (file_id, owner_id, enc_size, sha256, public_token),
    )


def get_file(db, file_id: str, owner_id: int):
    """Return the file row for an owned file, or None (not found / not owner)."""
    return db.execute(
        "SELECT * FROM files WHERE id = ? AND owner_id = ?",
        (file_id, owner_id),
    ).fetchone()


def get_file_by_id(db, file_id: str):
    """Return the file row for any owner (internal use after own insert)."""
    return db.execute(
        "SELECT * FROM files WHERE id = ?", (file_id,)
    ).fetchone()


def delete_file(db, file_id: str, owner_id: int) -> bool:
    """Delete an owned file row; False when not found or not owner."""
    cur = db.execute(
        "DELETE FROM files WHERE id = ? AND owner_id = ?", (file_id, owner_id)
    )
    return cur.rowcount == 1


def list_files_for_owner(db, owner_id: int):
    """Dashboard listing: id, size, hash, date only.

    Deliberately does NOT include any plaintext filename/mime: those live
    only inside the encrypted META, so a list that showed names would have
    to decrypt every file on every visit. The SHA-256 digest is included so
    the owner can verify integrity against an independent record by hand.
    """
    return db.execute(
        "SELECT id, enc_size, sha256, created_at FROM files "
        "WHERE owner_id = ? ORDER BY created_at DESC, id DESC",
        (owner_id,),
    ).fetchall()


# --- assignment-2 sharing -----------------------------------------------------


def insert_share_request(db, *, owner_id: int, requester_id: int, note: str = "") -> int:
    """Insert a pending share request; returns its id. Caller enforces requester != owner."""
    cur = db.execute(
        "INSERT INTO share_requests (owner_id, requester_id, note, status) "
        "VALUES (?, ?, ?, 'pending')",
        (owner_id, requester_id, note),
    )
    return cur.lastrowid


def get_share_request(db, request_id: int):
    """Return one share_requests row, or None."""
    return db.execute(
        "SELECT * FROM share_requests WHERE id = ?", (request_id,)
    ).fetchone()


def list_pending_for_owner(db, owner_id: int):
    """Pending requests addressed to this owner (approval inbox)."""
    return db.execute(
        "SELECT * FROM share_requests WHERE owner_id = ? AND status = 'pending' "
        "ORDER BY created_at DESC, id DESC",
        (owner_id,),
    ).fetchall()


def list_requests_for_requester(db, requester_id: int):
    """Requests this user has sent, any status."""
    return db.execute(
        "SELECT * FROM share_requests WHERE requester_id = ? "
        "ORDER BY created_at DESC, id DESC",
        (requester_id,),
    ).fetchall()


def set_request_status(db, request_id: int, status: str) -> bool:
    """Set request status; caller enforces owner + currently pending."""
    cur = db.execute(
        "UPDATE share_requests SET status = ? WHERE id = ?", (status, request_id)
    )
    return cur.rowcount == 1


def insert_share(db, *, share_id: str, request_id: int | None, file_id: str,
                 owner_id: int, requester_id: int, wrapped_key: bytes,
                 key_nonce: bytes, asym_blob: bytes) -> str:
    """Insert one share row; returns share_id."""
    db.execute(
        "INSERT INTO shares (id, request_id, file_id, owner_id, requester_id, "
        "wrapped_key, key_nonce, asym_blob) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (share_id, request_id, file_id, owner_id, requester_id,
         wrapped_key, key_nonce, asym_blob),
    )
    return share_id


def get_share(db, share_id: str):
    """Return one shares row, or None."""
    return db.execute("SELECT * FROM shares WHERE id = ?", (share_id,)).fetchone()


def list_shares_for_requester(db, requester_id: int):
    """Shares addressed to this requester (incl. revoked; caller filters)."""
    return db.execute(
        "SELECT * FROM shares WHERE requester_id = ? ORDER BY created_at DESC, id DESC",
        (requester_id,),
    ).fetchall()


def list_shares_for_owner(db, owner_id: int):
    """Shares this owner created (incl. revoked; caller filters)."""
    return db.execute(
        "SELECT * FROM shares WHERE owner_id = ? ORDER BY created_at DESC, id DESC",
        (owner_id,),
    ).fetchall()


def revoke_share(db, share_id: str, owner_id: int) -> bool:
    """Mark revoked; only the owner can revoke; returns True if a row changed."""
    cur = db.execute(
        "UPDATE shares SET revoked = 1 WHERE id = ? AND owner_id = ? AND revoked = 0",
        (share_id, owner_id),
    )
    return cur.rowcount == 1


def set_user_keys(db, user_id: int, *, pubkey_pem: bytes, privkey_wrapped: bytes,
                  privkey_nonce: bytes) -> None:
    """Set this user's RSA public key + wrapped private key."""
    db.execute(
        "UPDATE users SET pubkey_pem = ?, privkey_wrapped = ?, privkey_nonce = ? "
        "WHERE id = ?",
        (pubkey_pem, privkey_wrapped, privkey_nonce, user_id),
    )
