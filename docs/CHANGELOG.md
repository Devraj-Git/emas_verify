# Changelog — Dsigner Verify API

## 1.2.0 — 2026-12-31

### Verifying without an uploaded p7b
- Automatic fallback on `/api/v1/verify/text/` and `/api/v1/verify/pdf/`: when no public
  key is registered for the signing certificate, the certificate carried in the signature
  is used instead. No flag, no extra field - the call is unchanged.
- It is accepted **only** when its chain reaches a trust root. The CAs live in code in
  `verification/trust_store.py` (`NepalRootCA-2025` root + the issuing CA, each with its
  expiry date) so renewing a root is a one-file edit; `VERIFY_TRUST_ROOT_FILES` /
  `VERIFY_TRUST_ROOT_DIR` add extra anchors if needed. A self-signed certificate, or one
  under a different root, fails `cert_ok`.
- Issuing CAs are passed to the verifier as chain material, so a signer CMS that carries
  only the leaf certificate still validates up to the root.
- Such a verdict carries `registered: false`, `owner: null`, `self: false` (no owner data).
- A revoked key is never accepted this way (`409 public_key_revoked`). `404` now only
  means the signature carries no certificate to fall back to, and `500
  trust_roots_not_configured` only when the trust store is empty.
- New additive fields: `registered` on text verdicts and on each PDF signature entry.

## 1.1.0 — 2026-12-31

### Text verification
- Accepts **raw SHA256withRSA signatures** (no CMS wrapper, as produced by the
  DSigner desktop `signRaw` action). Send the signing certificate's `serial` along with
  the signature — a raw signature carries no certificate of its own.
- `serial` may also be sent with a CMS signature; it is then checked against the
  certificate inside the signature (`400 serial_mismatch` when they differ).
- New additive response field: `signature_format` (`cms` or `raw`).
- The signing certificate is now taken from the CMS signer identifier
  (`SignerInfo.sid`) instead of guessing from certificate order, so signatures that
  carry an intermediate CA resolve to the right serial.

### PDF verification
- Signatures are read in `/ByteRange` order (document order) and paired with their own
  result, so a multi-signed PDF no longer mixes serials and verdicts.
- Signatures nested under `/Kids` are found; previously only top-level AcroForm fields
  were read.
- Partial verdicts: a signature whose key is unknown or revoked is reported with
  `verifiable: false`, `owner: null` and `error_code` while the remaining signatures
  are still verified. `404` / `409` is returned only when nothing can be verified.

### Verification core
- Updated the vendored verifier with the signer's SHA-256 raw-signature support.
- An expired signer certificate no longer overrides a failed chain check; expiry is
  tolerated only when `VERIFY_ALLOW_EXPIRED_SIGNER_CERTS` allows it and the key is not
  revoked. Expiry and revocation are now evaluated per signing certificate.
- A trust bundle is picked as its end-entity certificate (BasicConstraints `CA:FALSE`)
  rather than the longest subject name; PEM bundles are accepted as well as DER.

## 1.0.0 — 2026-12-30

### Developer portal
- New homepage: hero, capabilities, quick start with copy buttons, API reference
  summary, authentication guide, verdicts, code samples (cURL / Python / JavaScript /
  PHP / C#), security, changelog, status and support sections.
- Light and dark themes (honours `prefers-color-scheme`, toggle remembers choice).
- Responsive navigation with a mobile menu; skip-link and visible focus states.

### API
- `Authorization: Bearer <key>` accepted as an alias for `Authorization: Token <key>`.
- Verification responses gained additive fields: `verification_id`, `verified_at`, `kind`.
  (Existing fields unchanged — backward compatible.)
- `GET /api/v1/health/ready/` — readiness probe (database check), 200 / 503.
- `GET /api/postman.json` — downloadable Postman collection.
- OpenAPI tags regrouped into: Authentication & API Tokens, User Management,
  Public Key Management, PDF Verification, Text/CMS Verification,
  Verification Results, System Health.

### Documentation
- Branded Swagger UI and ReDoc templates.
- Requests and responses documented per endpoint; ReDoc themed.
- `docs/CHANGELOG.md` (this file).
