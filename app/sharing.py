"""Assignment-2 sharing orchestration (Approach A).

Request access -> owner approves -> fresh random K_share (32 bytes) generated ->
data re-encrypted into a separate shared blob with the UNCHANGED
crypto.encrypt_file using K_share as master -> K_share stored AES-256-GCM
wrapped under HKDF(master, share-key-wrap) -> RSA-OAEP-SHA256 artifact to the
requester's registered public key produced for out-of-band delivery.

Snapshot semantics: shared copy is made at approval; later changes/deletion of
the original do not alter it; owner revokes explicitly. Authorization is
re-checked on every call; any failure returns None (callers render generic 404).
"""

import os
import uuid

from . import crypto, storage
from .crypto import CryptoError
from .models import (
    get_share,
    get_share_request,
    get_user_by_name,
    insert_share,
    insert_share_request,
    revoke_share,
    set_request_status,
    set_user_keys,
)

_K_SHARE_LEN = 32


def _blob_path(shared_dir: str, share_id: str) -> str:
    return os.path.join(shared_dir, share_id + ".bin")


def ensure_user_keys(db, user_id: int, master: bytes) -> None:
    """Idempotently create this user's RSA-2048 keypair; private key stored wrapped."""
    row = db.execute(
        "SELECT pubkey_pem FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    if row is None or row["pubkey_pem"] is not None:
        return
    pub_pem, priv_pem = crypto.generate_keypair()
    nonce, wrapped = crypto.wrap_user_key(master, user_id, priv_pem)
    set_user_keys(
        db, user_id, pubkey_pem=pub_pem, privkey_wrapped=wrapped, privkey_nonce=nonce
    )


def _requester_public_key(db, requester_id: int) -> bytes | None:
    row = db.execute(
        "SELECT pubkey_pem FROM users WHERE id = ?", (requester_id,)
    ).fetchone()
    return row["pubkey_pem"] if row and row["pubkey_pem"] is not None else None


def create_request(db, *, owner_name: str, requester_id: int, note: str = "") -> int | None:
    """Create a pending request; None if owner unknown or requester == owner."""
    owner = get_user_by_name(db, (owner_name or "").strip())
    if owner is None or owner["id"] == requester_id:
        return None
    return insert_share_request(
        db, owner_id=owner["id"], requester_id=requester_id, note=note or ""
    )


def approve(db, request_id: int, *, owner_id: int, file_id: str, master: bytes,
            shared_dir: str) -> dict | None:
    """Owner approves + picks file: generate K_share, make shared copy, wrap key.

    Returns the shares row dict, or None on any failure. No share row on failure.
    """
    req = get_share_request(db, request_id)
    if (
        req is None
        or req["owner_id"] != owner_id
        or req["status"] != "pending"
    ):
        return None
    requester_id = req["requester_id"]

    ensure_user_keys(db, requester_id, master)
    pub_pem = _requester_public_key(db, requester_id)
    if pub_pem is None:
        return None

    # Ownership re-checked inside load_user_file; owner original is untouched.
    loaded = storage.load_user_file(owner_id, file_id, master=master)
    if loaded is None:
        return None
    plaintext, meta = loaded
    filename = meta.get("filename") or "file"
    mime = meta.get("mime") or "application/octet-stream"

    share_id = uuid.uuid4().hex
    k_share = os.urandom(_K_SHARE_LEN)  # fresh per share; never reused

    try:
        shared_blob = crypto.encrypt_file(
            plaintext, master=k_share, owner_id=owner_id, file_id=share_id,
            filename=filename, mime=mime,
        )
    except CryptoError:
        return None

    key_nonce, wrapped_key = crypto.wrap_share_key(master, share_id, k_share)
    asym_blob = crypto.rsa_wrap(pub_pem, k_share)

    os.makedirs(shared_dir, exist_ok=True)
    final_path = _blob_path(shared_dir, share_id)
    tmp_path = final_path + ".part"
    try:
        with open(tmp_path, "wb") as fh:
            fh.write(shared_blob)
        os.replace(tmp_path, final_path)
    except OSError:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        return None

    try:
        insert_share(
            db, share_id=share_id, request_id=request_id, file_id=file_id,
            owner_id=owner_id, requester_id=requester_id, wrapped_key=wrapped_key,
            key_nonce=key_nonce, asym_blob=asym_blob,
        )
        set_request_status(db, request_id, "approved")
    except Exception:
        try:
            os.unlink(final_path)
        except OSError:
            pass
        raise

    return dict(get_share(db, share_id))


def deny(db, request_id: int, *, owner_id: int) -> bool:
    """Owner denies a pending request; only owner + pending."""
    req = get_share_request(db, request_id)
    if req is None or req["owner_id"] != owner_id or req["status"] != "pending":
        return False
    return set_request_status(db, request_id, "denied")


def revoke(db, share_id: str, *, owner_id: int, shared_dir: str) -> bool:
    """Owner revokes: mark revoked + remove shared copy; can't retract what requester kept."""
    share = get_share(db, share_id)
    if share is None or share["owner_id"] != owner_id:
        return False
    if not revoke_share(db, share_id, owner_id):
        return False
    try:
        os.unlink(_blob_path(shared_dir, share_id))
    except OSError:
        pass
    return True


def open_shared(db, share_id: str, *, requester_id: int, master: bytes,
                shared_dir: str):
    """Requester opens shared copy; (plaintext, meta) or None on any failure."""
    share = get_share(db, share_id)
    if share is None or share["requester_id"] != requester_id or share["revoked"]:
        return None
    k_share = unwrap_k_share(master, share)
    if k_share is None:
        return None
    try:
        with open(_blob_path(shared_dir, share_id), "rb") as fh:
            blob = fh.read()
    except OSError:
        return None
    try:
        return crypto.decrypt_file(
            blob, master=k_share, expect_owner=share["owner_id"],
            expect_file_id=share_id,
        )
    except CryptoError:
        return None


def unwrap_k_share(master: bytes, share_row) -> bytes | None:
    """Unwrap stored K_share from a shares row; None on any failure."""
    try:
        return crypto.unwrap_share_key(
            master, share_row["id"], share_row["key_nonce"], share_row["wrapped_key"]
        )
    except CryptoError:
        return None


def artifact_for(share_row) -> bytes:
    """The out-of-band artifact bytes (RSA-OAEP K_share to requester)."""
    return share_row["asym_blob"]


def requester_private_key(db, user_id: int, master: bytes) -> bytes | None:
    """This user's own RSA private-key PEM (unwrapped); None if not set."""
    row = db.execute(
        "SELECT privkey_wrapped, privkey_nonce FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    if row is None or row["privkey_wrapped"] is None:
        return None
    try:
        return crypto.unwrap_user_key(
            master, user_id, row["privkey_nonce"], row["privkey_wrapped"]
        )
    except CryptoError:
        return None


def get_request_status(db, request_id: int) -> str | None:
    """Current status string of a request, or None."""
    req = get_share_request(db, request_id)
    return req["status"] if req else None
