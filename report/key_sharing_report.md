# Assignment 2 — User-to-User Data Sharing: Design & Security Analysis

*(Separate from Assignment 1. Target ≤ 2 A4 pages. Scenario unchanged: a small
legal-aid clinic storing client identity documents, case files, scans, images.)*

## 1. Why sharing is needed in this scenario

Assignment 1 isolates every file to one owner, which fits confidentiality but
not real clinic work. A legal-aid team is a *single legal entity with multiple
accounts*: a lawyer handling a case often needs a named colleague (co-counsel,
paralegal, investigator, clinic administrator) to read a specific client
document or scan, e.g. to co-sign a pleading, prepare a referral, or cover
during leave. A client-side document a client uploaded for *one* staff member
may need to reach the *one* colleague actually assigned to the matter. Sharing
must therefore be **selective, per-document, purpose-limited, revocable**, and
must **not weaken** the at-rest protection of the original: a stolen disk still
yields ciphertext only. It also must not silently broadcast: sharing is an
explicit act by the data owner on a specific file, and legal duties
(confidentiality, UU PDP need-to-know, client consent) favour least exposure.
We share **within the application between registered users**, read-only
snapshots, not with outside parties.

**How users use it.** A user (requester) opens *Sharing* and requests access to
another user's private data naming the owner (requests need not know file ids —
Assignment-1 keeps filenames encrypted inside blobs; the owner stays blind to
requester files). The owner sees pending requests, picks **which** owned
document/image to share, and approves, or denies. On approval the app produces
a **key artifact** which the owner sends to the requester **through an external
channel (email/WhatsApp), outside the app**; the requester (and/or owner) can
download it. The requester then opens/downloads the shared copy in-app, or can
independently recover the symmetric key from the artifact and decrypt the
shared blob. The owner can **revoke** at any time. Requester can no longer fetch
it afterwards.

## 2. Mechanism (Approach A) and justification of every decision

Requirement mapping: *(i)* request access → `share_requests(pending)`; *(ii)*
recipient generates symmetric key → fresh `K_share = os.urandom(32)` per share,
at approval; *(iii)* key sent out-of-band + asymmetric → artifact
`RSA-OAEP-SHA256(K_share, requester_public_key)`, app does **not** transmit it,
owner forwards outside; *(iv)* symmetric key stored securely in-system →
`K_share` stored **AES-256-GCM-wrapped** under `HKDF-SHA256(master,32,salt=share_id,context="share-key-wrap")`, 12-byte nonce, AAD=share_id, **never plaintext**, master key in env, never in DB/logs/URLs.

**Decisions, justified.**
- **Re-encrypted separate snapshot blob; original untouched.** Sharing can't
  work in A1 because per-file keys are *derived* from master+salt and never
  stored; re-encrypting a copy is simpler and safer than retrofitting key
  storage. Reuse the **unchanged** A1 `encrypt_file`/`decrypt_file`, but with
  `K_share` as the `master` argument (it's exactly 32 random bytes): shared
  data inherits A1's integrity (META GCM + layer MACs + sha256 + owner/file
  binding) for free; no new cipher, **no obsolete-layer regression for the
  shared copy**, no invented format. Snapshot = later edits/deletion of the
  original don't change access; owner revokes explicitly. Scope-minimal
  (read-only, no re-share, no live link). 
- **Why both out-of-band AND in-system key?** Requirements mandate both.
  Out-of-band asymmetric delivery protects `K_share` in transit on an
  untrusted external channel and proves the owner reached the intended
  requester; in-system wrapped storage satisfies (iv) and enables app-mediated
  access + audit/revocation. (Honestly, see §3: it is redundant for app-served
  copies.)
- **RSA-2048-OAEP-SHA256, not raw `K_share`, for the artifact.** Confidentiality
  on the external channel; tiny 32-byte payload; no new dependency; requester's
  public key registered in-app; private key never transmitted by the app; key
  transport and data encryption stay separate (hybrid: asymmetric wraps a
  strong symmetric key, symmetric encrypts data — data is never RSA-encrypted).
- **Requester keypair; server-held private key wrapped under master; own-key
  download.** Simplest complete design; requester can read artifacts offline
  via `GET /account/key.pem`; no client-side JS crypto in A1's style. We say
  plainly this doesn't reduce server-compromise risk (§3); hardening variant
  noted.
- **Fresh `K_share` per share; no reuse; per-requester; no re-key; revoke =
  mark revoked + delete shared copy.** Bounds blast radius; revocation can't
  retract already-downloaded plaintext or a key already sent out-of-band.
- **Server-mediated download; requester can't pull raw blob+unwrap itself
  via app.** Simplest; app re-checks authz each time. We *also* ship the
  artifact so a determined requester can verify/decrypt independently.
- **Same trust boundaries as A1.** `login_required`, CSRF on every POST,
  requester≠owner, owner-only approve/deny/revoke, requester-only download,
  `file_id`/`share_id` opaque ids, one generic 404, `SAFE_MIMES` rebuilt +
  `as_attachment`, no key in any response except artifact + own-key routes,
  no-store on key routes, additive schema (existing 90 tests intact). Owner
  picks the file; pending requests reveal no file metadata. No network on the
  app path; **no new dependency**.

## 3. Security analysis — what can go wrong, what we checked, what remains

Appropriate analyses for this scenario (and why): a **threat model across
mutually distrusting users + server + external channel + DB-theft + master-key
loss**, because sharing adds a *second* access path to previously single-owner
data; **authorization/access-control** (who can request/approve/revoke/
download); **key management** (generation, transport, storage, revocation,
retention); **confidentiality/integrity/authenticity** of shared data in
transit and at rest; **non-repudiation/auditability**; **revocation semantics**;
**metadata leakage**; **availability**; **lifecycle** (snapshot staleness,
original deletion); **compliance** (UU PDP/GDPR purpose limitation,
confidentiality, retention).

**Findings / honest limits.**
- **What holds.** `K_share` never stored/transmitted in clear by the app;
  artifact is RSA-OAEP; shared copy AES-256-GCM + A1 integrity; DB-theft
  without master key yields wrapped keys + ciphertext; requester can't reach
  unshared data; revoked/not-yours→404; CSRF+authz; no metadata newly exposed;
  owner original unaffected; fresh keys; existing 90-test suite still green.
- **Wrong-public-key substitution.** If an attacker can set a requester's
  public key in the DB, `K_share` is wrapped to *them*. The out-of-band channel
  can't help unless requester verifies artifact decrypts with *their* private
  key. Mitigation outside scope: authenticate key registration, pin/verify
  fingerprints out-of-band. RSA-OAEP prevents *forgery*, not *wrong-key
  encryption*.
- **Server compromise defeats requirements 3 & 4.** We store requester private
  keys (wrapped under master) and `K_share` (wrapped under master); master key
  protects at-rest, not a live server. Requirement-3's out-of-band artifact is
  then *redundant* for app-mediated access. Honest hardening (not minimal
  scope): Approach B variant — requester-held private key, store only
  requester-wrapped `K_share`, don't retain `K_share` for app use, don't share
  `K_share` with app; `K_share` rotation. We are explicit this is not in scope.
- **App sees plaintext (confused deputy).** A1 encrypts at rest, but approve
  decrypts original + re-encrypts; sharing must; trust the server. 
- **Out-of-band channel isn't end-to-end.** Email/WhatsApp can snoop/leak
  metadata; artifact is unreadable without private key, but recipient + channel
  are trusted; channel choice is outside app. Artifact + app copy are two
  paths; if both leak + private key + revocation not pulled → data exposure.
- **Revocation can't retract.** Already-downloaded plaintext, saved artifact,
  known `K_share`, or messages can't be unsent. Revoke blocks *future app
  access* + deletes shared copy; a leaked `K_share`+copy can't be recalled;
  re-share = new `K_share`. 
- **Snapshot staleness.** Shared copy made at approval; original edits/deletion
  don't update it; owner revokes. 
- **Authorization/enumeration.** Requester can't see owner files; owner picks;
  generic 404; self-request rejected; approve checks owner+pending+file
  ownership (re-checked in `load_user_file`); requester-only download; only
  owner revokes. Note: no sharing **audit log** (A1 has none) — purpose/
  accountability (UU PDP) would need one; not minimal scope. Request spam /
  social-engineering an owner to approve is a residual human risk; no explicit
  rate-limit on `/share/request` beyond auth. 
- **Replay.** Old artifacts can't create access (authz checked on stored
  share, revocation); artifact replay yields `K_share` only if share still
  active + requester key known. 
- **Inherited A1 weakness.** Originals remain A1 AES→**DES-CBC→RC4**
  (obsolete, weakest-link ~56-bit); shared copies are stronger but the
  original still isn't; **assignment-only, never real client data** (unchanged
  warning). 
- **Not analyzed/out of scope.** External (non-app) recipients, group sharing,
  re-share chaining, key rotation infra, audit log, forward secrecy, formal
  proofs, timing/side-channel beyond `hmac.compare_digest`+constant-time RSA
  verify inherited, and the out-of-band messenger's own security. 

**Conclusion.** Minimal, additive Approach A satisfies all four requirements
with no new primitive and no weakening of A1, while being honest that
server-held keys + mandated in-system key storage mean it does **not** achieve
pure end-to-end confidentiality against server compromise; that trade is forced
by the requirements and named as the hardening path.
