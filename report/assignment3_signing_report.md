# Assignment 3 — Electronic Signature for Uploaded PDFs (Legal-Aid Vault)

Separate from Assignments 1–2. Scope: an authenticated owner can **digitally sign
an uploaded PDF**; the **signature is embedded in the PDF**; the app **verifies**
it; a **keypair is generated** if the user has none. **Signing and verification
logic is implemented by us**; libraries are used only for key generation, SHA-256,
raw RSA key material, and PDF reading/writing. Scenario unchanged (legal-aid
clinic, sensitive client documents).

## 1. Why digital signatures are needed; who signs and verifies what

Assignment 1 encrypts data **at rest** (confidentiality); Assignment 2 lets users
**share** copies (confidentiality of transit). Neither proves **origin** or that a
document was **not altered after a named clinician approved it**. A client contract
or signed legal notice needs **integrity + attributable origin**: a court, a clinic
partner, or another user must check that *this exact PDF* was signed by *this owner*
and *not modified afterwards*. A digital signature (not just a hash) binds content
to a key only the signer controls, detects any byte change, and is **non-repudiable**
under key security.

- **Who signs:** the **file owner** (`@login_required`, owner-only `storage.load_user_file`,
  CSRF, generic 404), with **their own RSA private key**; only **PDFs** are signed.
- **Who verifies:** the app (`POST /verify`, re-upload) **and any third party**
  (Adobe, `pdfsig`, `openssl smime -verify`) using only the PDF; verification needs
  no app account and **no secret**. Verifying a signature ≠ trusting the signer's
  identity (trust policy in §3).
- **Keypair:** per-user **RSA-2048**, reused from Assignment 2 `ensure_user_keys`
  (lazy/idempotent); **generated on first signing** if none exists; public key at
  `GET /account/key.pem`; private key **wrapped AES-256-GCM under `MASTER_KEY`**,
  never returned/logged. (Requirement satisfied.)

## 2. Design decisions (justified)

- **Embedded, not detached-external:** signature inside the PDF (no sidecar).
- **PAdES-style, `/SubFilter /adbe.pkcs7.detached`, `/Filter /Adobe.PPKLite`,**
  `/Type /Sig`, invisible `/Widget /FT /Sig`, `/AcroForm /SigFlags 3`, **PDF
  incremental update** (append-only; nothing already written is modified). **Bonus
  third-party verification works** (tested `pdfsig` → *Signature is Valid*; `openssl
  smime -verify` → *Verification successful*).
- **CMS/PKCS#7 `SignedData`, detached content**, one signer. Hand-built DER; we
  write **signed attributes** `contentType=id-data`, `messageDigest=SHA-256`,
  `signingTime`, **`signingCertificateV2`** (PAdES-B-B); DER SET-OF ordering.
- **RSA PKCS#1 v1.5 + SHA-256 (`sha256WithRSAEncryption`)** — safest PAdES
  interoperability; **implemented ourselves** (`pow(m,d,n)`/`pow(s,e,n)` + DigestInfo
  + **strict** `00 01 FF…FF 00 ‖ DigestInfo` check, `len(PS)≥8`, no trailing bytes,
  exact signature length). PSS is not used. PyCryptodome **only** for key
  import/generation; SHA-256 `hashlib`; **no PKCS#7/signing library**.
- **Minimal self-signed X.509 v3** (RSA, sha256WithRSAEncryption, CN=signer name,
  wide validity), **hand-built**, embedded in CMS `[0]`. Needed for third-party
  verification; no `cryptography`, no CA. (§3 limits.)
- **ByteRange correctness:** fixed-width `/ByteRange`, reserved fixed-size
  `/Contents`, **patch in place (no length change)**; sign `pdf[0:cStart] ∪
  pdf[cEnd:end]`. **Verification requires full coverage `[0,cStart,cEnd,L-cEnd]`,
  `cStart=b`, `cEnd=c`, `d=L-cEnd`, `cEnd=L`, `a=0`, `/Contents` excluded**,
  recomputes SHA-256, checks `messageDigest`, `contentType`, algorithms, strict RSA.
- **PDF I/O only via `pypdf`** (read/re-emit clean base); **original content
  preserved**; we add no PDF-active content; **no rendering / no PDF JS executed**.
  One pure-Python dependency added (`pypdf`); **no new crypto library**.
- **Non-destructive:** `POST /sign/<file_id>` returns a **download `*.signed.pdf`**;
  originals untouched; nothing networked; no schema change.
- **We reject** malformed PDFs/CMS, **appended data / incremental update after
  signing**, **ByteRange shrinkage**, `messageDigest` mismatch, wrong algorithms,
  tampered `/Contents`, bad RSA, unknown/no cert.

## 3. Security analysis

**Boundary:** lower-trust = any logged-in user + any uploaded PDF. Protect =
**private signing keys** + **signature integrity/origin**. We verify the *signature
math* separately from *identity trust*.

**What could go wrong & mitigation (chosen analyses, appropriate because they hit
this boundary):**
- *Private-key compromise/theft:* keys wrapped under `MASTER_KEY`, never in
  DB-plaintext/logs/output; owner-only; **MASTER_KEY** is now critical (current
  app's ephemeral dev fallback is **not** safe for real signing — documented
  prototype limit). **Key separation:** we reuse one RSA key for A2 RSA-OAEP
  *and* signing; safest practice is a **separate signing key** (we say it; minimal
  reuse chosen). Honest limit.
- *Unauthorized signing / IDOR:* `@login_required`, `load_user_file(owner…)`
  double ownership check, CSRF, generic 404, PDF-only.
- *Forgery / verification bypass:* own **strict** RSA verify + `messageDigest` +
  `contentType` + `signingCertificateV2`; **no lenient PKCS#1v1.5**; reject malformed.
- **ByteRange / appended-update attacks (PDF-specific):** full-coverage check;
  anything appended after signing invalidates; **no reliance on PDF readers'
  "signed revision"** for validity.
- *Tampering:* any covered byte → `messageDigest`/RSA fail. *Replay/re-binding:*
  signature binds exact bytes + `signingTime`, but **no nonce/freshness** — a
  validly signed file stays valid; **can't retract** a signed copy; revocation out
  of scope.
- *Malformed input / parser safety:* bounded DER; no JS/render; reject.
- *Trust / identity:* **self-signed ⇒ `pdfsig` "certificate issuer unknown"**;
  signature validity ≠ CA-attested identity; **no CRL/OCSP/revocation**; **no
  trusted timestamp (PAdES-T/LT not required)**; **no TSA**; server-held keys ⇒
  **not end-to-end vs server breach**; storage keeps obsolete DES+RC4 (A1) —
  irrelevant to signature validity but inherits prototype caveats.

**Residual:** not a full PKI; no revocation; no long-term archival; key rotation
doesn't invalidate past signatures; prototype, **not** for real client data.

## 4. Tests & honest status

`pytest` 133 passed (113 baseline + Assignment-3): round-trip; embedded fields;
tamper-content/signature; appended-data rejection; unsigned; not-PDF; wrong key
(math vs trust); signing-time; keypair auto-gen; **owner-only; CSRF; 404;
PDF-only**. **Third-party proven** externally with `pdfsig` + `openssl`. **Not**
re-run a sandboxed full security audit; not run in production; third-party
*trust* (CA chain) intentionally not established.
