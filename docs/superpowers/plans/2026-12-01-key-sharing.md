# Key Sharing Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans (user chose inline execution). Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add user-to-user sharing to Assignment 1: request access; recipient generates a symmetric key; key delivered out-of-band asymmetric-encrypted; key stored securely in-system.

**Architecture:** Approach A. Recipient-approval creates a fresh random 32-byte `K_share`; data is re-encrypted into a separate shared blob with the *existing* `crypto.encrypt_file` using `K_share` as the master key; `K_share` is stored AES-256-GCM-wrapped under an HKDF(master) subkey; an RSA-OAEP-SHA256 artifact to the requester's registered public key is produced for out-of-band forwarding; app-mediated access re-checks authorization. Assignment-1 tables/routes/functions are untouched (additive only).

**Tech Stack:** Python 3.14, Flask, Flask-Login, Flask-WTF, PyCryptodome, SQLite; uv venv `information-security`. No new dependency.

**Spec:** conversation Assignment-2 requirements + approved Approach-A design (this plan argues from it).

## Global Constraints

- Approach A only; no Approach B/C; no external recipients; no group sharing; no re-share chaining; no revocation of already-downloaded plaintext; no email/WhatsApp integration; no audit log; no key rotation infra.
- Assignment-1 `app/crypto.py` `encrypt_file`/`decrypt_file`/`derive_keys` unchanged; A1 tables `users`/`files` columns unchanged (additive `ALTER TABLE` only); A1 routes unchanged; 90 existing tests must stay green unmodified.
- `K_share` = `Crypto.Random.get_random_bytes(32)`; never in DB plaintext, logs, URLs, templates; stored AES-256-GCM wrapped, key = HKDF-SHA256(master, 32, salt, context=b"share-key-wrap"), AAD = share_id bytes, 12-byte nonce stored alongside.
- Requester keypair RSA-2048; public key PEM `users.pubkey_pem`; private key stored wrapped AES-256-GCM under HKDF(master, context=b"user-privkey-wrap"), AAD = user id; `register_user` signature unchanged; keypair created lazily/idempotently by `ensure_user_keys`.
- Asymmetric artifact = `Crypto.Cipher.PKCS1_OAEP.new(pubkey, hashAlgo=Crypto.Hash.SHA256).encrypt(K_share)`; base64 for transport; artifact shown to owner once for out-of-band forwarding AND stored (`shares.asym_blob`); re-showable behind auth; readable offline with requester's private key.
- Shared blob = `crypto.encrypt_file(plaintext, master=K_share, owner_id=owner_id, file_id=share_id, filename=..., mime=...)`, stored `<SHARED_FOLDER>/<share_id>.bin`; `SHARED_FOLDER=<instance>/shared`; `decrypt_file(..., master=K_share_unwrapped, expect_owner=owner_id, expect_file_id=share_id)`.
- Authorization re-checked server-side per request; requester != owner; owner picks file at approval (requester need not know file id); only requester can download shared; owner revokes; revoked/missing/not-yours/tamper → one generic 404; `login_required` + CSRF `FlaskForm.hidden_tag()` on every new POST; shared filename/mime rebuilt via `SAFE_MIMES`; `as_attachment=True`; `K_share` in no response body except the artifact route; own-private-key route returns only the caller's own key.
- Request `status` `pending|approved|denied`; share `revoked` 0/1. Generic fixed flash strings. No schema `DROP`; additive `CREATE TABLE IF NOT EXISTS` + `PRAGMA table_info` + `ALTER TABLE` migration like `files.sha256`.
- Snapshot semantics: shared copy made at approval; later changes/deletion of the original do not alter or revoke the shared copy; owner revokes explicitly. No re-key.
- uv `information-security`; `requirements.txt` unchanged; `information-security/` gitignored; never commit `.env`; no secrets in code; no network on app path.

## Review Focus

- Requester tries to approve/deny/revoke/download artifacts for shares not addressed to them → generic 404/no-op. 
- Requester == owner on request creation → rejected. 
- Revoked share download → generic 404, shared blob removed. 
- Tampered `wrapped_key`/`asym_blob`/shared blob → `CryptoError`→generic 404, no plaintext released. 
- Requester never receives `K_share`/artifact for a denied or pending request; pending request reveals nothing about files. 
- Deleting the original file after sharing leaves the snapshot intact; only revoke stops access. 

---

### Task 1: Repo rename + uv environment + baseline

**Files:** `.gitignore`. (env: `information-security/`, requirements unchanged)

- [x] rename working dir + `origin` → `https://github.com/lovingsir123/key_sharing.git`
- [x] `uv venv information-security`; `uv pip install --python information-security/bin/python -r requirements.txt`
- [x] `information-security/` gitignored
- [x] baseline `python -m pytest -q` → 90 passed (existing suite unmodified)

### Task 2: Additive schema + model helpers

**Files:** Modify `app/models.py`. Test: `tests/test_sharing_schema.py`.

**Produces:** `share_requests`, `shares` tables; `users.pubkey_pem`,`users.privkey_wrapped`,`users.privkey_nonce`; `insert_share_request`, `get_share_request`, `list_pending_for_owner`, `list_requests_for_requester`, `set_request_status`, `insert_share`, `get_share`, `list_shares_for_requester`, `list_shares_for_owner`, `revoke_share`, `set_user_keys`; `SHARED_FOLDER` in `app/config.py`; `db.register` makedirs shared.

- [ ] Step 1 failing test: fresh `create_tables` → tables + columns exist; insert share_request + share; revoke; migration on pre-existing DB without new tables.
- [ ] Step 2 run → FAIL. 
- [ ] Step 3 minimal additive schema + helpers. 
- [ ] Step 4 run → PASS; full suite green. 
- [ ] Step 5 commit `feat(sharing): additive schema + model helpers`.

### Task 3: Crypto primitives

**Files:** Modify `app/crypto.py`. Test: `tests/test_sharing_crypto.py`.

**Produces:** `wrap_secret(master: bytes, label: str, context: bytes, secret: bytes) -> tuple[bytes, bytes]` (nonce, blob); `unwrap_secret(master, label, context, nonce, blob) -> bytes`; `wrap_share_key(master, share_id, k_share)`, `unwrap_share_key(master, share_id, nonce, blob)`; `wrap_user_key(master, user_id, pem)`, `unwrap_user_key(...)`; `generate_keypair() -> tuple[bytes, bytes]` (pub_pem, priv_pem); `rsa_wrap(pub_pem, secret)->bytes`, `rsa_unwrap(priv_pem, blob)->bytes`. `CryptoError` on any failure.

- [ ] Step 1 failing tests: wrap/unwrap roundtrip; wrong master/label/context/nonce → CryptoError; tamper → CryptoError; `K_share`→`encrypt_file(master=k_share)`→`decrypt_file` roundtrip; RSA-OAEP roundtrip; RSA tamper → CryptoError. 
- [ ] Step 2 run → FAIL. 
- [ ] Step 3 minimal additions; A1 functions untouched. 
- [ ] Step 4 run → PASS; full suite green. 
- [ ] Step 5 commit `feat(sharing): key wrapping + RSA-OAEP primitives`.

### Task 4: Sharing orchestration

**Files:** Create `app/sharing.py`. Test: `tests/test_sharing.py`.

**Consumes:** Task 2 helpers, Task 3 crypto, `storage.load_user_file`, `models`, `current_app` `MASTER_KEY_BYTES` + `SHARED_FOLDER`.

**Produces:** `ensure_user_keys(db, user_id, master) -> None`; `create_request(db, *, owner_name, requester_id, note) -> int|None`; `approve(db, request_id, owner_id, file_id, master, shared_dir) -> share dict|None`; `deny(db, request_id, owner_id) -> bool`; `revoke(db, share_id, owner_id, shared_dir) -> bool`; `open_shared(db, share_id, requester_id, master, shared_dir) -> (plaintext, meta)|None`; `artifact_for(share_row) -> bytes`; `requester_private_key(db, user_id, master) -> bytes|None`.

Ruling (recorded): shared snapshot; deleting original does not revoke; owner revokes. Approve re-derives plaintext via `storage.load_user_file(owner_id, file_id)`; shared copy written atomically; on any failure no share row. Revoke removes blob + marks revoked. `open_shared` re-checks requester + not revoked; generic None.

- [ ] Step 1 failing end-to-end test at module level. 
- [ ] Step 2 FAIL. 
- [ ] Step 3 minimal. 
- [ ] Step 4 PASS + suite. 
- [ ] Step 5 commit `feat(sharing): sharing orchestration`.

### Task 5: Routes + forms + templates

**Files:** Modify `app/routes.py`, `app/__init__.py`, `templates/base.html`, `templates/dashboard.html`; create `templates/shared.html`, `templates/share_artifact.html`. Test: `tests/test_sharing_routes.py`.

Routes (all `@login_required`, CSRF, generic msgs, one generic 404):
`POST /share/request`, `GET /shared`, `POST /share/approve/<id>`, `POST /share/deny/<id>`, `POST /share/revoke/<id>`, `GET /share/artifact/<share_id>`, `GET /share/artifact/<share_id>.txt`, `GET /shared/download/<share_id>`, `GET /account/key.pem`. `shared` page lists owned files + pending inbox + sent requests + active shares + shared-with-me + out-of-band instructions. `POST /share/approve` takes `file_id`. Reuse `SAFE_MIMES`. 

- [ ] Step 1 failing route tests: full request→approve→artifact→download→revoke flow; CSRF enforced; authz (non-owner approve→404; non-requester download→404; self-request rejected; revoked→404; denied→no artifact); nothing sensitive in body; unknown route→404. 
- [ ] Step 2 FAIL. 
- [ ] Step 3 minimal. 
- [ ] Step 4 PASS + suite. 
- [ ] Step 5 commit `feat(sharing): routes, forms, templates`.

### Task 6: Docs + scenario analysis

**Files:** Modify `README.md`, `AI_USAGE.md`; create `report/key_sharing_report.md` (2-page analysis source for separate submission; not code). Fold setup `uv`, rename, sharing usage, honest limits. 

- [ ] no test; verify suite green. 
- [ ] commit `docs: sharing design, usage, 2-page analysis`.

---

## Self-review (writing-plans checklist)

1. Spec coverage: req1→T4/T5 request; req2→T4 approve `K_share`; req3→T3 RSA-OAEP + artifact + out-of-band + `GET /account/key.pem`, NOTE app must not transmit; req4→wrapped `K_share` + wrapped privkey + `PRAGMA`; "images and documents"→existing `ALLOWED_EXTENSIONS`+`SAFE_MIMES`, snapshot bytes, no type restriction added. 
2. Steps are RED→GREEN; no body-only steps. 
3. Type/name consistency: `share_id`, `wrapped_key`,`key_nonce`,`asym_blob`,`pubkey_pem`,`privkey_wrapped`,`privkey_nonce`,`share-key-wrap`,`user-privkey-wrap`,`SHARED_FOLDER`,`K_share` consistent T2→T5. 
4. Review Focus each pinned to a task test. 
5. Proportion: concise; no transcript.
