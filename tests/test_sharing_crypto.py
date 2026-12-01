"""Assignment-2 crypto primitives: key wrapping + RSA-OAEP + K_share reuse."""

import pytest

from app import crypto

MASTER = b"\x11" * 32


def test_wrap_unwrap_roundtrip():
    nonce, blob = crypto.wrap_secret(MASTER, "share-key-wrap", b"share-1", b"K" * 32)
    assert len(nonce) == 12 and b"K" * 32 not in blob
    assert crypto.unwrap_secret(MASTER, "share-key-wrap", b"share-1", nonce, blob) == b"K" * 32


def test_unwrap_wrong_master_label_context_nonce_fails():
    nonce, blob = crypto.wrap_secret(MASTER, "share-key-wrap", b"share-1", b"secret")
    with pytest.raises(crypto.CryptoError):
        crypto.unwrap_secret(b"\x22" * 32, "share-key-wrap", b"share-1", nonce, blob)
    with pytest.raises(crypto.CryptoError):
        crypto.unwrap_secret(MASTER, "user-privkey-wrap", b"share-1", nonce, blob)
    with pytest.raises(crypto.CryptoError):
        crypto.unwrap_secret(MASTER, "share-key-wrap", b"share-2", nonce, blob)
    with pytest.raises(crypto.CryptoError):
        crypto.unwrap_secret(MASTER, "share-key-wrap", b"share-1", b"\x00" * 12, blob)


def test_unwrap_tampered_blob_fails():
    nonce, blob = crypto.wrap_secret(MASTER, "share-key-wrap", b"share-1", b"secret")
    bad = bytearray(blob)
    bad[-1] ^= 1
    with pytest.raises(crypto.CryptoError):
        crypto.unwrap_secret(MASTER, "share-key-wrap", b"share-1", nonce, bytes(bad))


def test_share_key_wrap_helpers():
    k = b"S" * 32
    nonce, blob = crypto.wrap_share_key(MASTER, "sid", k)
    assert crypto.unwrap_share_key(MASTER, "sid", nonce, blob) == k


def test_user_key_wrap_helpers():
    nonce, blob = crypto.wrap_user_key(MASTER, 7, b"PEM")
    assert crypto.unwrap_user_key(MASTER, 7, nonce, blob) == b"PEM"
    with pytest.raises(crypto.CryptoError):
        crypto.unwrap_user_key(MASTER, 8, nonce, blob)


def test_generate_keypair_and_rsa_oaep_roundtrip():
    pub, priv = crypto.generate_keypair()
    assert b"PUBLIC KEY" in pub and b"PRIVATE KEY" in priv
    k = b"K" * 32
    artifact = crypto.rsa_wrap(pub, k)
    assert k not in artifact
    assert crypto.rsa_unwrap(priv, artifact) == k


def test_rsa_wrong_key_and_tamper_fail():
    pub, priv = crypto.generate_keypair()
    pub2, priv2 = crypto.generate_keypair()
    artifact = crypto.rsa_wrap(pub, b"k" * 32)
    with pytest.raises(crypto.CryptoError):
        crypto.rsa_unwrap(priv2, artifact)
    bad = bytearray(artifact)
    bad[0] ^= 1
    with pytest.raises(crypto.CryptoError):
        crypto.rsa_unwrap(priv, bytes(bad))
    with pytest.raises(crypto.CryptoError):
        crypto.rsa_wrap(pub2, b"x" * 1000)  # too big for RSA-2048 OAEP


def test_k_share_drives_assignment1_envelope():
    """K_share itself is a valid master key for the unchanged A1 pipeline."""
    k_share = b"\x5a" * 32
    blob = crypto.encrypt_file(
        b"hello", master=k_share, owner_id=1, file_id="s1",
        filename="a.txt", mime="text/plain",
    )
    pt, meta = crypto.decrypt_file(blob, master=k_share, expect_owner=1, expect_file_id="s1")
    assert pt == b"hello" and meta["filename"] == "a.txt"
