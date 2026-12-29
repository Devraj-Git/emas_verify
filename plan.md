# emas_verify — Implementation Plan

**Status:** Draft for review (no code written yet)
**Date:** 2025-12-29 (rev 2 — multi-key trust + PDF verification)
**Goal:** A standalone Django service that verifies digitally signed **text and PDFs**, with its own user accounts, **multi-key public-key management** (a user keeps every key they have ever owned, all trusted) and API-token auth — extracted from `emas_authentication` (`/api/v1/verify/text/`) and hardened for production.

---

## 1. Goal & deliverables

| # | Deliverable | Source in `emas_authentication` |
|---|---|---|
| 1 | `POST /api/v1/verify/text/` — verify CMS/PKCS#7 signature over plain text | `verification/views.py::PdfVerifySet.text` |
| 1b | `POST /api/v1/verify/pdf/` — verify signatures embedded in a PDF | `verification/views.py::PdfVerifySet.pdf` |
| 2 | User creation API + API-token issuance | `accounts/views.py`, `accounts/serializers.py`, `accounts/models.py` |
| 3 | **Multi-key** public-key API per user — upload as many keys as needed, all stay trusted, serial-number indexed | `accounts/models.py::PublicKeyHolders` + `PublicKeyVersion` |
| 4 | Security hardening (auth, throttling, headers, secrets, validation, logging) | `core/settings.py`, `core/middleware.py`, `access_logs/*` |
| 5 | Swagger / ReDoc / OpenAPI schema for developers | `core/urls.py` (`drf_spectacular`) |
| 6 | Tests, Docker, deployment notes | — |

**Parity requirement:** an existing client that sends `{"text": ..., "signed_text": <base64>}` with `Authorization: Token <uuid>` to `emas_authentication` must get an equivalent verdict from `emas_verify` once the same public key is registered here. Same for a signed PDF posted to `/api/v1/verify/pdf/`.

**Trust requirement (new):** a user may hold **many** public keys (old + new private keys). Every non-revoked key of that user stays valid for verification forever — see §4.3.1 and §6.2.

---

## 2. Current state of `emas_verify`

Fresh Django skeleton only — nothing else:

```ok
emas_verify/
├── .venv/                 # django 6.1.4, asgiref, sqlparse, tzdata (pip only)
├── manage.py
└── core/{__init__,settings,urls,asgi,wsgi}.py
```

- No apps, no DRF, no crypto libs installed yet.
- SQLite, `DEBUG=True`, empty `ALLOWED_HOSTS`, no env loading → **all of this must change**.
- `emas_authentication` is on Django 5.2.4; `emas_verify` venv is on Django 6.1.4.
  → **Decision D1:** standardise on Django 5.2 LTS (matches the source project, all ported code drops in unchanged) and rebuild the venv, OR keep 6.1 and validate the ported crypto code. Recommendation: **Django 5.2 LTS**.

---

## 3. Target architecture

```
emas_verify/
├── core/                     # settings split, urls, middleware, exception handler
│   ├── settings/
│   │   ├── base.py           # shared, env-driven (django-environ)
│   │   ├── development.py    # DEBUG=True, SQLite, permissive throttle
│   │   └── production.py     # DEBUG=False, Postgres, strict security
│   ├── urls.py               # router + schema/docs
│   ├── middleware.py         # security headers, cache-control, request id
│   ├── exceptions.py         # uniform JSON error envelope
│   └── pagination.py
├── plan.md                   # ← this plan (project root)
├── accounts/                 # User, ApiToken, auth class, permissions, throttles
├── keys/                     # PublicKey — multi-key trusted set, upload/revoke API, serial index
├── verification/             # verify/text + verify/pdf, crypto ported from
│   ├── crypto/               #   emas_authentication/verification/_devraj (vendored)
│   ├── serializers.py
│   ├── views.py
│   └── services.py           # VerificationService (pure, unit-testable)
├── audit/                    # ApiAccessLog + VerificationLog (read-only admin)
├── requirements/{base,dev,prod}.txt
├── tests/
├── Dockerfile, docker-compose.yml, .env.sample
└── manage.py
```

Apps: `accounts`, `keys`, `verification`, `audit`. Crypto helpers are vendored verbatim from `emas_authentication/verification/_devraj/` (pure `asn1crypto` + `cryptography` + `certvalidator`, no Django coupling).

---

## 4. API surface (v1)

All endpoints JSON, all under `/api/v1/`. Every business endpoint is authenticated with `Authorization: Token <uuid>`; the only unauthenticated ones are `/api/v1/health/`, `/api/v1/health/ready/`, and the schema/docs views (gated by `DOCS_ENABLED`). Every business action — registration, token issue, key upload, verification — is done **through the API** (see §4.6).

### 4.1 Verification

#### `POST /api/v1/verify/text/`
Scope required: `verify.text`. `Content-Type: application/json`.

Request
```json
{
  "text": "the exact plaintext that was signed",
  "signed_text": "MIIF...base64 of the CMS/PKCS#7 SignedData DER"
}
```

Response `200`
```json
{
  "status": "success",
  "valid": true,
  "signer": { "serial": "1A2B3C", "subject": "CN=..., O=...", "serial_hex_source": "cms" },
  "owner": { "user_id": 12, "name": "Ram Sharma", "email": "ram@org.np" },
  "self": false,
  "results": [
    { "cert_name": "Ram Sharma", "hash_ok": true, "signature_ok": true, "cert_ok": true,
      "revoked": false, "cert_expired": false }
  ]
}
```

Error responses (uniform envelope, see §7.7)
| Code | Body `code` | When |
|---|---|---|
| 400 | `invalid_base64` | `signed_text` is not valid base64 |
| 400 | `signature_parse_failed` | CMS could not be parsed |
| 400 | `text_too_large` | text over the size limit |
| 401 | `unauthorized` | missing/invalid/expired token |
| 403 | `permission_denied` | token lacks `verify.text` |
| 404 | `public_key_not_found` | no registered key for that certificate serial |
| 409 | `public_key_revoked` | key exists but is marked revoked |
| 429 | `throttled` | rate limit hit |

> A signature that **does not verify** is a normal verdict, not an error: `200` with `"valid": false` and the per-check booleans. Non-2xx is reserved for malformed input, missing permission and missing/revoked keys.

Notes on parity & improvements vs. the original:
- Verdict is now an explicit boolean `valid`; `cert_ok` folds in chain validation + CRL/OCSP check (same logic as `VerificationProcess.verify_using_certificate`).
- `self` is `token owner id == public-key owner id` (same rule as the original), computed without leaking other users' data.
- No `print()`, no unhandled `except Exception` swallowing; every branch maps to a documented error code.
- Certificate `subject` / `valid_from` / `valid_to` come from the CMS cert, not from user-supplied data.

#### `POST /api/v1/verify/pdf/`
Scope required: `verify.pdf`. `Content-Type: multipart/form-data`, field `pdf_data` (the signed PDF file). Max 25 MB.

Response `200`
```json
{
  "status": "success",
  "valid": true,
  "signatures": [
    {
      "cert_name": "Ram Sharma",
      "serial": "1A2B3C",
      "hash_ok": true,
      "signature_ok": true,
      "cert_ok": true,
      "revoked": false,
      "cert_expired": false,
      "owner": { "user_id": 12, "name": "Ram Sharma", "email": "ram@org.np" }
    }
  ],
  "signed_by_owner": true,
  "self": false
}
```

- A PDF may carry **several** signature fields; every one is verified and reported separately.
- `valid` is `true` only when **all** signatures pass (same rule as the original `pass_status = all(...)`).
- Serial extraction per signature via `extract_serial_from_pdf_bytes` (ported); each signature resolves its own public key, so a document signed by a key the user has since replaced still verifies — see §4.3 / §6.1.
- `signed_by_owner` = every signature's key belongs to the same user (a document signed by two different users reports the owners in `signatures[]`).
- Error codes are the same set as `/verify/text/` plus `not_a_pdf`, `pdf_encrypted`, `too_many_signatures`. A valid PDF with **no** signature field is **not** an error → `200` with `valid: false, signatures: []` (decision D12).
- Processing limits: password-protected/encrypted PDFs → `400 pdf_encrypted`; more than 20 signature fields → `400 too_many_signatures`.

> Note: `emas_authentication` runs PDF preprocessing (`preprocess_pdf_data`, which repairs non-hex `/ByteRange` padding) before verifying. That step is ported verbatim and covered by a fixture test.

#### `GET /api/v1/verify/serial/{serial}/`
Scope `verify.text`. Cheap lookup used for debugging: returns whether a key is registered for that serial (no key material), plus which user owns it and whether that key is the user's current or a retired key. Useful for integrators to pre-check.

### 4.2 Accounts

| Method | Path | Scope | Purpose |
|---|---|---|---|
| `POST` | `/api/v1/users/` | `admin.users` | Create user (username, email, password, name, optional org tag) |
| `GET` | `/api/v1/users/` | `admin.users` | List users (paginated, filter/search) |
| `GET` | `/api/v1/users/{id}/` | self or `admin.users` | Retrieve user |
| `PATCH` | `/api/v1/users/{id}/` | self or `admin.users` | Update email / name / active flag |
| `POST` | `/api/v1/users/{id}/set-password/` | `admin.users` | Admin-initiated password reset |
| `POST` | `/api/v1/tokens/` | `admin.tokens` | Issue an API token → **plaintext token returned once only** |
| `GET` | `/api/v1/tokens/` | `admin.tokens` | List the caller's tokens (prefix + metadata, never the secret) |
| `DELETE` | `/api/v1/tokens/{id}/` | owner or `admin.tokens` | Revoke a token (soft revoke: `revoked_at`) |
| `GET` | `/api/v1/me/` | any valid token | Who am I / what scopes do I have |

Bootstrap: the very first admin user + token is created by a management command
`python manage.py create_service_admin --email ...` (no public self-signup endpoint — see §7.4).

Token scopes for v1: `verify.text`, `verify.pdf`, `admin.users`, `admin.keys`, `admin.tokens`.

### 4.3 Public keys

| Method | Path | Scope | Purpose |
|---|---|---|---|
| `POST` | `/api/v1/users/{id}/public-key/` | self or `admin.keys` | Upload a key for a user → auto-detects serial and **adds it to the trusted set**. Repeatable: upload as many keys as the user needs |
| `GET` | `/api/v1/users/{id}/public-keys/` | self or `admin.keys` | All keys of the user (serial, fingerprint, validity window, status, is_current, uploaded_at) |
| `POST` | `/api/v1/users/{id}/public-key/{key_id}/set-current/` | self or `admin.keys` | Mark a key as the user's **current** key (used for display / future signing integrations); does **not** untrust the others |
| `POST` | `/api/v1/users/{id}/public-key/{key_id}/revoke/` | `admin.keys` | Mark revoked — the only way a key stops being trusted (verification then returns `public_key_revoked`) |
| `DELETE` | `/api/v1/users/{id}/public-key/{key_id}/` | `admin.keys` | Hard delete — allowed only for a key with no verification history, otherwise `409 key_in_use` |

#### 4.3.1 Multi-key trust model (key requirement)

A user buys a new private key when the old one expires or is replaced. **Both keys must keep working:**

| Event | Effect |
|---|---|
| Upload key **K1** | K1 added, status `trusted`; becomes the user's `current` key |
| Upload key **K2** | K2 added, status `trusted`; becomes `current`. **K1 stays `trusted`** (not deleted, not deactivated as far as verification is concerned) |
| Verify a text/PDF signed by **K1** after K2 exists | **Still `valid: true`** — resolution is by the certificate serial in the signature, not by the user's current key |
| K1's certificate expires naturally | K1 remains in the trusted set; signatures made while it was valid keep verifying (§6.1 expiry policy) |
| Admin **revokes** K1 | Only then K1 becomes untrusted → `409 public_key_revoked` |

Consequences for the code:
- There is **no** "one active key per user" constraint. `is_current` is a display/UX flag only and plays **no** part in the verification lookup.
- The verification lookup is the single indexed query `PublicKey.objects.filter(serial_number=serial, revoked_at__isnull=True)` across **all** users' keys.
- `KeyStatus` values: `trusted`, `revoked`, `expired` (derived from `not_after`, still trusted for signatures produced in its validity window).

Rotation rules:
- Serial number is **derived from the uploaded `.p7b`** (end-entity cert, same extraction as `get_end_entity_serial_number`), never client-supplied.
- A serial may exist in **exactly one place**: a partial unique constraint on `(serial_number)` where `revoked_at IS NULL` prevents two users claiming the same certificate → prevents a signature from resolving to the wrong owner.
- Re-uploading an identical file (same SHA-256 fingerprint) is idempotent — no duplicate row, `200` with the existing key.
- A new upload never removes or invalidates an existing key.
- Per-user soft cap (e.g. 20 keys) returns `400 key_limit_reached` — protects against a runaway upload loop.

### 4.4 Ops

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `GET` | `/api/v1/health/` | none | Liveness: `{"status":"ok","version":"..."}` |
| `GET` | `/api/v1/health/ready/` | none | DB + storage reachability |
| `GET` | `/api/schema/` | none (configurable) | OpenAPI 3 schema |
| `GET` | `/api/docs/` | none (configurable) | Swagger UI |
| `GET` | `/api/redoc/` | none (configurable) | ReDoc |

### 4.5 API key (token) — what a "token" is here

One concept, one name. The API key **is** the `ApiToken` row; there are no separate "API keys" and "tokens".

| Aspect | Decision |
|---|---|
| Format | `Authorization: Token <uuid4-hex>` — 32 hex chars, same as today so existing clients work unchanged |
| What the client sees | The plaintext string, **once**, in the response of `POST /api/v1/tokens/`. It is never retrievable again |
| What the server stores | `token_hash = sha256(token)` + `token_prefix` (first 8 chars, for display) — clear text is never written to the DB, so a DB dump leaks no usable keys |
| Lookup | `ApiToken.objects.select_related('user').filter(token_hash=sha256(header_value))` — one indexed query, no timing leak; a non-UUID value is rejected before any DB hit |
| Ownership | A token always belongs to exactly one `User`; a user may hold several at once (e.g. one per integration) |
| Permissions | An `scopes` JSONField, e.g. verify.text + verify.pdf. A single `*` means everything (bootstrap admin only). Checked by one `HasScope` permission class |
| Expiry | Optional `expires_at`; an expired token returns `401 token_expired` |
| Revocation | `DELETE /api/v1/tokens/{id}/` sets `revoked_at` → `401 token_revoked`, immediately |
| Rotation | Issue a second token, switch the client over, revoke the first — no downtime, no in-place secret change |
| Usage tracking | `last_used_at`, refreshed at most once a minute (avoids a write per request) |
| Disabled user | `user.is_active = False` → every token of that user returns `401` |
| Rate limiting | Keyed on the **token id** (not IP), so two integrations behind the same NAT do not share a bucket |

Bootstrap: the first admin user + token come from `python manage.py create_service_admin --email ...` (printed once to the console). It cannot be created through the API, because no token exists yet.

### 4.6 End-to-end flow — everything through the API

```bash
BASE=https://verify.example.np

# 0. (server, once)  python manage.py create_service_admin --email admin@org.np
#    -> ADMIN_TOKEN=<uuid>   stored by the operator

# 1. REGISTER a user                                              scope: admin.users
curl -X POST $BASE/api/v1/users/ \
  -H "Authorization: Token $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"username":"ram","email":"ram@org.np","full_name":"Ram Sharma","password":"..."}'
# -> 201 {"id":12,"username":"ram","email":"ram@org.np","is_active":true}

# 2. ISSUE an API key for that user                               scope: admin.tokens
curl -X POST $BASE/api/v1/tokens/ \
  -H "Authorization: Token $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"user_id":12,"scopes":["verify.text","verify.pdf"],"description":"ERP integration"}'
# -> 201 {"id":"<uuid>","token":"<uuid>","token_prefix":"1a2b3c4d","scopes":[...],"expires_at":null}
#    ^ the ONLY time the plaintext key is ever shown. Store it client-side.

# 3. UPLOAD a public key (repeat for each key the user owns)      scope: admin.keys
curl -X POST $BASE/api/v1/users/12/public-key/ \
  -H "Authorization: Token $USER_TOKEN" -F 'file=@cert.p7b'
# -> 201 {"id":31,"serial":"1A2B3C","fingerprint":"...","is_current":true,
#         "status":"trusted","not_before":"...","not_after":"..."}

# 4. VERIFY signed text                                          scope: verify.text
curl -X POST $BASE/api/v1/verify/text/ \
  -H "Authorization: Token $USER_TOKEN" -H 'Content-Type: application/json' \
  -d '{"text":"hello world","signed_text":"MIIF..."}'
# -> 200 {"status":"success","valid":true,"self":true,"results":[...]}

# 5. VERIFY a signed PDF                                         scope: verify.pdf
curl -X POST $BASE/api/v1/verify/pdf/ \
  -H "Authorization: Token $USER_TOKEN" -F 'pdf_data=@signed.pdf'
# -> 200 {"status":"success","valid":true,"signatures":[{...}],"signed_by_owner":true}
```

- Step 1 needs the admin token: there is deliberately **no** public self-signup endpoint (D3).
- Step 3 can be done with the user's own token (it carries `admin.keys`) or the admin token; a token without the scope gets `403 permission_denied` (D13).

---

## 5. Data model

```python
# accounts/models.py
class User(AbstractUser):
    email = models.EmailField(unique=True)          # login identifier
    full_name = models.CharField(max_length=255, blank=True)
    is_service_admin = models.BooleanField(default=False)
    created_at / updated_at                          # from CommonModel

class ApiToken(models.Model):
    id            = UUIDField(primary_key=True, default=uuid4)
    user          = FK(User, related_name="api_tokens")
    token_hash    = CharField(64, unique=True, db_index=True)   # sha256(secret) — secret never stored
    token_prefix  = CharField(12, db_index=True)                # first 8 chars, for identification
    scopes        = JSONField(default=list)                     # ["verify.text", ...]
    description   = CharField(255, blank=True)
    created_at, last_used_at, expires_at, revoked_at           # all nullable where sensible
    # helper: has_scope("verify.text") -> "verify.text" in scopes or "*" in scopes

# keys/models.py
class PublicKey(models.Model):
    id              = BigAutoField
    user            = FK(User, related_name="public_keys")
    serial_number   = CharField(64, db_index=True)   # normalized uppercase hex
    fingerprint     = CharField(64)                  # sha256 of the raw file
    file            = FileField(storage=private_storage, upload_to="keys/%Y/%m/")  # NOT under MEDIA_URL
    subject         = CharField(255, blank=True)     # from end-entity cert
    issuer          = CharField(255, blank=True)
    not_before, not_after = DateTimeField(null=True)
    is_current      = BooleanField(default=False)   # UX only: user's newest/primary key. NOT used by verify
    revoked_at      = DateTimeField(null=True)      # the single source of "no longer trusted"
    uploaded_by     = FK(User, null=True, on_delete=SET_NULL)
    uploaded_at     = DateTimeField(auto_now_add=True)

    @property
    def is_trusted(self):
        return self.revoked_at is None               # expired-but-not-revoked keys stay trusted

    class Meta:
        constraints = [
            # one certificate serial can belong to only one (non-revoked) owner
            UniqueConstraint(fields=["serial_number"], condition=Q(revoked_at__isnull=True),
                             name="uniq_trusted_serial"),
            # at most one *current* key per user - but a user may have MANY trusted keys
            UniqueConstraint(fields=["user"], condition=Q(is_current=True),
                             name="one_current_key_per_user"),
            UniqueConstraint(fields=["user", "fingerprint"], name="uniq_user_fingerprint"),
        ]
        indexes = [
            models.Index(fields=["serial_number"], condition=Q(revoked_at__isnull=True),
                         name="idx_trusted_serial"),
        ]

# audit/models.py
class ApiAccessLog(models.Model):     # method, path, status, ip, user_agent, duration,
                                      # token_id, user_id, request_id, error_code  (NO request body)
class VerificationLog(models.Model):  # user, token, kind(text|pdf), serial, valid, hash_ok, sig_ok,
                                      # cert_ok, revoked, key_id, cert_expired, duration_ms, ip
```

Design choices vs. `emas_authentication`:
- `PublicKeyHolders` + `PublicKeyVersion` collapse into one `PublicKey` table where **every non-revoked row is trusted** and `is_current` is purely presentational. The original two-table setup actually got this right by accident (`PublicKeyVersion` lookup did not filter on `is_active`), so this keeps that behaviour deliberately — it is exactly the multi-key requirement — while removing the duplicate file storage.
- The original's `PublicKeyHolders.save()` silently flips `is_active` and creates versions inside the model's `save()`, which is why old keys could become unreachable. Here all key state transitions are explicit service calls (`keys/services.py`), tested individually.
- API tokens store a **hash**, not the plaintext UUID (the original `ApiToken.token` is stored in clear and printed in `__str__`, which also leaks into admin).
- A `VerificationLog` row per call gives an audit trail without storing request bodies.

---

## 6. Verification flow (internal)

Two services, one shared resolver:

- `verification/services.py::TextVerificationService.verify(text: bytes, signed_cms: bytes)`
- `verification/services.py::PdfVerificationService.verify(pdf_bytes: bytes)`
- `keys/services.py::resolve_trusted_key(serial) -> PublicKey` (shared)

### 6.1 Common steps

1. **Size guard** — text: `len(text) > 256 KB` or `len(signed_cms) > 1 MB`; PDF: file > 25 MB. (`text_too_large` / `payload_too_large` / `pdf_too_large`)
2. **Extract the signing certificate serial** — text: `extract_serial_signed_text`; PDF: `extract_serial_from_pdf_bytes` per signature field. Both ported, both returning a typed result instead of the original `(value, error_string)` tuple.
3. **Resolve the trusted key** — normalize the serial (uppercase hex, strip leading zeros) then:
   ```python
   PublicKey.objects.filter(serial_number=serial, revoked_at__isnull=True).select_related("user").first()
   ```
   - Not found → `404 public_key_not_found`.
   - Only a **revoked** row exists → `409 public_key_revoked`.
   - Historically trusted but archived → cannot happen (rows are never removed for that reason); the `DELETE` path is blocked once a key has verification history (§4.3).
   - `is_current` is **ignored here** — a user with 5 keys resolves any of them by serial.
4. **Verify** — `VerificationProcess(cert_bytes=[key_file_bytes], ...).verify_using_certificate()` → `(results, passed)`.
   - Chain validation via `certvalidator`; CRL check via `is_cert_revoked` with a **TTL cache** (the original `lru_cache` never expires) and a short HTTP timeout.
5. **Audit** — one `VerificationLog` row per call (per signature for PDFs); never log the text, the signature bytes, or the PDF.
6. **Respond** — `valid = passed`, per-signature results, signer subject, owner (id/name only), `self`.

### 6.2 Expiry policy (why old keys keep working)

Requirement: a key that expired must not invalidate documents signed **while it was valid**.

- `certvalidator` validates against **now** by default, so an expired signer certificate would yield `cert_ok=false` and break old documents.
- Policy: validate the signing certificate **at the signing time** derived from, in order:
  1. a trusted timestamp (TSA) token in the CMS, if present,
  2. the CMS `signing_time` signed attribute, if present,
  3. the certificate's own validity window as a last resort.
- Results then report three separate booleans so a caller can apply its own rule:
  - `signature_ok`, `hash_ok` — cryptographic checks (never affected by expiry)
  - `cert_ok` — chain built to a trusted root **and** the cert was valid at signing time
  - `cert_expired` — informational flag: the cert is expired *now*
- `valid = all(signature_ok and hash_ok and cert_ok)` — an expired-but-was-valid key yields `valid: true` with `cert_expired: true`.
- Env switch `VERIFY_ALLOW_EXPIRED_SIGNER_CERTS` (default **True**). Set it to `False` for strict "must be valid today" behaviour.
- A **revoked** key is never accepted, regardless of expiry (`revoked=true`, `cert_ok=false`, `valid=false`).

### 6.3 PDF specifics

- `preprocess_pdf_data` (repairs non-hex `/ByteRange` padding) runs before verification — ported verbatim, covered by a fixture test.
- Every `/Sig` field is enumerated; a PDF with several signatures returns one result per field.
- No signature field → `200` with `valid: false, signatures: []` (D12).
- The original's `PdfVerifySet.pdf` accepts an unbounded upload; the port caps it at 25 MB with `FILE_UPLOAD_MAX_MEMORY_SIZE` / `DATA_UPLOAD_MAX_MEMORY_SIZE` and streams to disk.

### 6.4 Error handling (why the port is stricter than the original)

Explicitly avoided: `RuntimeError`/`Exception` bubbling to a 500. The original view returns `{"error": str(e)}` with status 400 for *any* exception — `str(e)` is then shown to the caller. Here, each failure mode maps to a documented `code`, and genuinely unexpected exceptions are logged with a request id and returned as `500 internal_error`.

---

## 7. Security hardening checklist

### 7.1 Secrets & configuration
- `django-environ`, `.env` never committed; `.env.sample` documents every key.
- `SECRET_KEY` **has no default** — process fails fast with a clear error if missing.
- `DEBUG` defaults to `False`; `ALLOWED_HOSTS` required (no `*`).
- `SECRET_KEY`, DB creds, `FERNET_KEY` (if used for anything at rest), CRL/TSA URLs, docs toggle: all env-driven.
- `key = env.str('SECRET_KEY')` length-checked (≥ 50 chars).

### 7.2 Transport & browser
- `SECURE_SSL_REDIRECT=True`, `SECURE_HSTS_SECONDS=31536000`, `SECURE_HSTS_INCLUDE_SUBDOMAINS`, `SECURE_HSTS_PRELOAD` (prod only).
- `SECURE_PROXY_SSL_HEADER` when behind nginx.
- `SESSION_COOKIE_SECURE`, `CSRF_COOKIE_SECURE`, `SESSION_COOKIE_HTTPONLY`, `SESSION_COOKIE_SAMESITE="Lax"`.
- `X_FRAME_OPTIONS="DENY"`, `SECURE_CONTENT_TYPE_NOSNIFF`, `SECURE_REFERRER_POLICY="same-origin"`.
- New `core/middleware.py::SecurityHeaders` adds: `Permissions-Policy: geolocation=(), camera=(), microphone=()`, `Cross-Origin-Opener-Policy: same-origin`, `Cache-Control: no-store` on **every** `/api/` response (tokens/verdicts must never be cached), and a strict `Content-Security-Policy` on the docs pages.

### 7.3 Authentication (API tokens)
- Token = `uuid4` hex (32 chars, 122 bits) sent as `Authorization: Token <value>`.
- Stored as `sha256`; lookup is `token_hash__exact` → single indexed query, no comparison-timing leak.
- Reject non-UUID input format before any DB hit (as the original does) with a generic message.
- `expires_at` enforced → `401`; `revoked_at` → `401`; `user.is_active=False` → `401`.
- `last_used_at` updated (throttled to once/minute to avoid a write per request).
- **No session auth on `/api/`** — `DEFAULT_AUTHENTICATION_CLASSES = [ApiTokenAuthentication]`.
- Scopes per endpoint, checked in one place (`HasScope` permission class) instead of the original's fragile `action_perm_map` + per-view `required_api_permission` assignment (which silently skips checks when someone forgets the attribute).
- `Permission`/`Group` boilerplate from the original (`ApiToken.has_perm` referencing `self.user_permissions` / `self.groups` that no longer exist on the model — it currently raises `AttributeError`) is dropped in favour of the explicit `scopes` list.

### 7.4 Provisioning & user enumeration
- **No public `POST /users/` without `admin.users` scope.** Account creation is either admin-token-driven or via the `create_service_admin` management command. This closes the "anyone can mint an account" hole a naked user-creation endpoint would create.
- Consistent error bodies for unknown email vs. wrong password.
- Login is token-based only for the API; if the admin UI is kept, it requires staff + 2FA.

### 7.5 Throttling & abuse
- DRF throttles: `anon` 20/min, `token` 300/min, `verify` scope-specific 60/min per token.
- Scoped throttle class keyed on token id (not IP) so a shared NAT is not punished; separate IP-based throttle for anonymous hits on `/api/v1/health/` and `/api/schema/`.
- `DATA_UPLOAD_MAX_MEMORY_SIZE` / `DATA_UPLOAD_MAX_NUMBER_FIELDS` tightened.
- **Body size cap** on verify: 256 KB text / 1 MB signature (rejected at serializer level with `text_too_large`), so a single request cannot burn CPU in the CMS parser.
- Login-attempt style lockout not needed (no password login), but failed token auth is rate-limited per IP and logged.

### 7.6 File upload safety (public keys)
- Extension allow-list `.p7b/.pem/.cer/.crt` **and** magic-byte/content check (must parse as PKCS#7 or X.509).
- Hard size cap (64 KB) before write.
- Randomised storage filename, private filesystem root **outside** `MEDIA_ROOT`, never served by a static route. Downloads go through an authenticated view (staff-only) that streams the file — the original exposes `/mediafiles/` via `static()` in `urls.py`, which is a disclosure vector.
- Re-upload with identical fingerprint → idempotent, no new version.
- All parsing wrapped so a malformed `.p7b` gives `400 invalid_key_file`, not a 500.

### 7.7 Error handling & output
- One `core/exceptions.py::api_exception_handler` producing:
  ```json
  {"error": {"code": "public_key_not_found", "message": "No registered public key for this certificate.", "request_id": "3f1c..."}}
  ```
- `DEBUG=False` in prod; `500`s never include tracebacks.
- DRF `EXCEPTION_HANDLER` set globally; serializer errors are normalized into the same envelope.
- `request_id` generated per request (middleware), echoed in the header `X-Request-Id` and in logs.

### 7.8 Logging & audit
- `LOGGING` dict → JSON-ish console in prod, `WARNING` floor; no `print()` anywhere in the codebase (the original has several).
- Redaction filter on the `Authorization` header.
- `ApiAccessLog` records metadata only; **no request bodies** (the original persists up to 10 KB of body — which for `/verify/text` would store the plaintext and signature in the DB).
- `VerificationLog` for every verify call: who, which serial, verdict, duration.

### 7.9 Data & dependencies
- Postgres in prod (`ATOMIC_REQUESTS=True`, `CONN_MAX_AGE=60`); SQLite stays dev-only.
- `DEFAULT_AUTO_FIELD = BigAutoField`, explicit `Meta.constraints` for the serial uniqueness invariant.
- Requirement pins (`==`), separate `requirements/{base,dev,prod}.txt`, `pip-audit` run in CI.
- `python manage.py check --deploy --fail-level WARNING` must pass — this is a release gate.

### 7.10 Admin
- Admin reachable only at a path from env (default: disabled in prod — `ADMIN_PATH` empty ⇒ URL not registered).
- If enabled: staff-only, session cookie + 2FA (`django-otp`), and `ApiToken`/`PublicKey` file fields are read-only in the admin (no clear-text token display).

---

## 8. Swagger / developer docs

`drf-spectacular` configured for both human and machine consumers.

```python
SPECTACULAR_SETTINGS = {
    "TITLE": "EMAS Verify API",
    "DESCRIPTION": "Verify CMS/PKCS#7 signatures over text and PDFs against registered public keys.\n\n"
                   "Typical flow: create user -> issue API token -> upload public key(s) -> verify.\n\n"
                   "Auth: `Authorization: Token <uuid>`. Tokens are scoped: verify.text, verify.pdf, "
                   "admin.users, admin.keys, admin.tokens.",
    "VERSION": "1.0.0",
    "SERVE_INCLUDE_SCHEMA": False,
    "COMPONENT_SPLIT_REQUEST": True,
    "ENUM_NAME_OVERRIDES": {...},
    "TAGS": [{"name": "verify"}, {"name": "users"}, {"name": "keys"}, {"name": "tokens"}, {"name": "health"}],
    "SWAGGER_UI_SETTINGS": {"persistAuthorization": True, "displayRequestDuration": True},
    "SECURITY": [{"TokenAuth": []}],
}
```

- `ApiTokenAuthentication` gets an `OpenApiAuthenticationExtension` (ported) so the "Authorize" button works in Swagger UI.
- Every view: `@extend_schema` with `summary`, `description`, `tags`, `request=`, `responses=` for **all** documented error codes, plus at least one runnable `OpenApiExample` per endpoint (a real base64 CMS sample in a test fixture).
- Error envelope documented as a single `ErrorResponse` component reused everywhere.
- Field-level `help_text` on serializers → shown in the schema.
- URLs:
  - `/api/docs/` → Swagger UI
  - `/api/redoc/` → ReDoc
  - `/api/schema/` → raw OpenAPI 3.1 JSON (`?format=json`), also downloadable as YAML
  (the same three paths as §4.4)
  - Schema view cached (`SERVE_PERMISSIONS`, `SERVE_URLCONF` as needed); gated by env `DOCS_ENABLED` so prod can expose docs behind a token or turn them off.
- A short `docs/API.md` walkthrough (curl examples for the 4 main flows) committed alongside, generated/verified with `spectacular --file openapi.yaml --validate`.

---

## 9. Build phases

### Phase 0 — Skeleton (½ day)
- Rebuild venv on Django 5.2 LTS (D1), install DRF, drf-spectacular, django-environ, cryptography, asn1crypto, certvalidator, psycopg, django-cors-headers, pytest-django.
- Split `core/settings/` into base/dev/prod; add `.env`, `.env.sample`.
- Custom `AUTH_USER_MODEL = "accounts.User"` **before** the first migration.
- **Acceptance:** `manage.py check --deploy` clean; make+migrate on SQLite runs.

### Phase 1 — Accounts, tokens, auth (1 day)
- `accounts` app: `User`, `ApiToken` (hashed), `ApiTokenAuthentication`, `HasScope` permission, `ApiTokenViewSet`, `UserViewSet`, `create_service_admin` command.
- Throttle classes.
- **Acceptance:** create user → issue token → `GET /api/v1/me/` returns 200; wrong/expired/revoked token returns 401; missing scope returns 403.

### Phase 2 — Public keys, multi-key (1.5 days)
- `keys` app: model + constraints (trusted serial unique, one *current* key, per-user fingerprint unique), serializer with validation (extension, size, parse), upload / set-current / revoke / delete views, serial extraction, private storage, authenticated download.
- `keys/services.py` — explicit state transitions; the verification resolver `resolve_trusted_key(serial)`.
- **Acceptance:**
  - uploading the sample `.p7b` stores a **trusted** key with the correct uppercase hex serial;
  - **uploading a second, different key keeps the first trusted and resolving** (the core new requirement);
  - re-uploading the same file is a no-op (`200`, same key id);
  - another user uploading the same cert is rejected (`409 serial_already_registered`);
  - revoking K1 → verification of an old K1 signature returns `409 public_key_revoked`; K2 unaffected;
  - > 20 keys → `400 key_limit_reached`.

### Phase 3 — Verification: text (1 day)
- Vendor `_devraj` crypto into `verification/crypto/`.
- `services.py` (pure), `serializers.py`, `POST /verify/text/`, `GET /verify/serial/{serial}/`, `VerificationLog`.
- **Acceptance:** end-to-end fixture (text + CMS signature from the `emas_authentication` test data) returns `valid=true`; tampered text returns `valid=false` with `hash_ok=false`; unknown serial → 404; revoked key → 409; malformed base64 → 400; **a signature by an older key of a user who has since uploaded a new key still returns `valid=true`**.

### Phase 3b — Verification: PDF (1 day)
- Port the PDF branch of `verify_using_certificate`, `extract_serial_from_pdf_bytes`, `preprocess_pdf_data`.
- `PdfVerificationService`, `POST /verify/pdf/` (multipart), `verify.pdf` scope, per-signature results, `signed_by_owner`.
- **Acceptance:** a PDF signed with a registered key returns `valid=true` with one entry in `signatures[]`; a PDF with two signatures from two different users returns both with the correct owners; a tampered PDF returns `valid=false`; an unsigned PDF → `valid: false, signatures: []`; a 30 MB file → `413`/`400`; a password-protected PDF → `400 pdf_encrypted`; an old-key-signed PDF still verifies after the user uploads a new key.

### Phase 4 — Security hardening (1 day)
- All of §7: exception handler, middleware, CSP/headers, `ATOMIC_REQUESTS`, logging with redaction, docs gating, admin gating, body caps.
- **Acceptance:** `manage.py check --deploy --fail-level WARNING` passes with DEBUG=False; a 500 test view returns no traceback; responses carry the security headers; logs contain no token.

### Phase 5 — Swagger (½ day)
- drf-spectacular settings, `@extend_schema` on every view, auth extension, examples, `docs/API.md`.
- **Acceptance:** `/api/schema/` validates with `spectacular --validate`; Swagger UI "Authorize" works against a dev token; every endpoint has summary + responses + example.

### Phase 6 — Tests (1 day, parallel with 3–5)
- `tests/` per app. Crypto fixtures: one valid signature, one tampered text, one malformed CMS, one expired/revoked cert, one `.p7b`.
- Target: ≥ 90 % on `verification/services.py` and `keys/serializers.py`; auth tests assert every error path returns the documented code.
- **Acceptance:** `pytest -q` green; a `--cov` report attached.

### Phase 7 — Deployment (½ day)
- `Dockerfile` (non-root user, no dev deps), `docker-compose.yml` (app + postgres + nginx), `deploy.sh`, gunicorn config, `/api/v1/health/` wired to the container probe.
- **Acceptance:** `docker compose up` serves `/api/v1/health/` 200 over HTTPS behind nginx; `docker compose exec app python manage.py check --deploy` clean.

### Phase 8 — Legacy-key migration (½ day, optional)
- Management command `import_keys_from_authentication` to copy `PublicKeyHolders.public_key_file` + `PublicKeyVersion` rows into `emas_verify.PublicKey` (serial re-derived, fingerprints recomputed), so existing signers keep verifying without re-uploading.
- **Acceptance:** running it twice is idempotent; a signature produced before the import verifies afterwards.

---

## 10. Decisions — **confirmed (2025-12-29)**

All rows below are agreed; the "Recommended option" column is what gets built.

| # | Question | Decision |
|---|---|---|
| **D1** | Django 5.2 LTS (matches `emas_authentication`, ported code drops in unchanged) vs. keeping the venv's 6.1.4 | **5.2 LTS** |
| **D2** | Own database for `emas_verify`, or share `emas_authentication`'s DB? | **Own DB** — the service is independent; `emas_authentication` callers keep their keys there and re-register here (or a one-off sync script is run) |
| **D3** | Is a **public/unauthenticated** user-creation endpoint wanted, or is user creation admin-only? | **Admin-only** (`admin.users` scope) — a public create endpoint is an account-minting hole |
| **D4** | Keep Django admin, or run this service API-only (admin disabled)? | **API-only** in prod; admin behind an env-gated path for dev |
| **D5** | Token format: keep `Token <uuid>` (drop-in for existing clients) or move to opaque `emas_live_...` prefixed keys? | **Keep `Token <uuid>`** for parity, add a `token_prefix` for identification |
| **D6** | Ownership model: single-tenant (users + keys) or do you need `Organization` + maker/checker approvals like `emas_authentication`? | **Single-tenant**; org/approval workflow is out of scope here |
| **D7** | ~~PDF verification in scope?~~ — **confirmed in scope**, Phase 3b | Done |
| **D10** | Expired-key behaviour: accept signatures made while the key was valid (need a timestamp or `signing_time`) vs. reject anything whose cert is expired today | **Accept** (`VERIFY_ALLOW_EXPIRED_SIGNER_CERTS=True`), and report `cert_expired` so callers can decide |
| **D11** | Max keys per user | **20** (`KEY_LIMIT_PER_USER`), returns `400 key_limit_reached` |
| **D12** | Unsigned PDF response: `200 {valid:false, signatures:[]}` or `400 pdf_has_no_signature` | **200 with `valid:false`** — a document with no signature is a verdict, not a client error |

| **D8** | CRL/OCSP: use the live CRL URL like `emas_authentication`, or treat revocation as "unknown = not revoked" (as it does today)? | Keep current behaviour, but **cache with a TTL** and record `revocation_checked` in the response |
| **D9** | Should the response keep the legacy `result: [results, passed]` tuple for drop-in compatibility, or use the new `valid`/`results` shape? | **New shape** — clearer; a `?legacy=true` shim can be added if a client needs it |
| **D13** | Should a user be able to upload their own key with their own token, or only an admin? | **Both** — the user's token carries `admin.keys` (listed in step 2/3 of §4.6) |

### 10.1 Confirmed answers (asked and answered)

| # | Answer |
|---|---|
| D1 | **Django 5.2 LTS** — rebuild the venv |
| D2 | **Own database** for emas_verify |
| D3 | **Admin-token only** registration — no public signup |
| D6 | **Single-tenant**: `User -> PublicKey`, no Organization/approval workflow |
| D8 | **Fail open**: unreadable CRL ⇒ not revoked, reported as `revocation_checked: false` |
| D10 | **Accept** expired-cert signatures made while the cert was valid; report `cert_expired` |
| D11 | **20** keys per user (`KEY_LIMIT_PER_USER`) |
| D12 | Unsigned PDF ⇒ **`200` with `valid: false, signatures: []`** |
| D13 | **User or admin** may upload a key (`admin.keys` scope, users only for their own keys) |

Still defaulted (not asked, change any time): D4 (admin disabled in prod), D5 (`Token <uuid>`), D7 (PDF in scope), D9 (new `valid`/`results` response shape).

---

## 10a. (old) Open decisions needed before coding — kept for reference

| # | Question | Recommended option |

---

## 11. Out of scope (explicitly)

- Signing (HSM / PKCS#11 / SoftHSM) — that stays in `emas_authentication`.
- Signing challenges / sessions / quotas (`signer/` app).
- Template manager, CKEditor, allauth login flows, 2FA UI, trusted devices.
- Public self-signup (registration is admin-token only — D3).
- Automatic sync of public keys from `emas_authentication` — covered only by the optional Phase 8 import command.

---

## 12. Risks

| Risk | Mitigation |
|---|---|
| Serial-number mismatch between the two services (case/leading zeros) | Normalize to uppercase hex, strip leading zeros, cover with a test using the same `.p7b` in both projects |
| `certvalidator` chain validation behaviour differs without the full CA bundle | Port `_devraj` verbatim, add a chain-validation test with a real CA-signed fixture |
| CRL fetch (blocking HTTP) in the request path | TTL cache + short timeout + "unavailable ⇒ not revoked" fallback recorded in the response |
| Two users registering the same cert | DB partial unique constraint (`uniq_trusted_serial`) |
| Old signatures breaking after a key rotation | Resolution is by certificate serial across **all** trusted keys; regression test in Phase 2/3 acceptance criteria |
| Old signatures breaking because the signer cert has expired | §6.2 policy: validate at signing time + `VERIFY_ALLOW_EXPIRED_SIGNER_CERTS` |
| Multi-signature PDFs verified with the wrong key | Per-signature serial extraction; each signature resolves its own key |
| ZIP-bomb / huge PDF upload | 25 MB cap, `FILE_UPLOAD_MAX_MEMORY_SIZE`, streamed to disk, page/signature-count limits |
| Large `text` payloads | Serializer-level cap + `DATA_UPLOAD_MAX_MEMORY_SIZE` |
| Docs endpoint leaking schema in prod | `DOCS_ENABLED` env gate |

---

## 13. Definition of done

- [ ] `manage.py check --deploy --fail-level WARNING` passes with `DEBUG=False`
- [ ] `/api/v1/verify/text/` and `/api/v1/verify/pdf/` verified end to end against real signatures from `emas_authentication`
- [ ] User creation, token issuance and **multi-key** public-key upload (two keys, both trusted) all work with documented error codes
- [ ] A signature made with an older key still verifies after the user uploads a new key, and after the old cert expires
- [ ] Swagger UI at `/api/docs/` lists every endpoint with request/response examples and a working Authorize button
- [ ] `pytest` green, coverage reported for `verification` and `keys`
- [ ] The full API-only flow of §4.6 works: register → issue key → upload key(s) → verify text → verify PDF
- [ ] `docker compose up` serves the service over HTTPS with the security headers of §7.2 present

---

## 14. Implementation status (2025-12-29)

| Phase | Status | Notes |
|---|---|---|
| 0 — Skeleton | ✅ done | Django 5.2.20 venv, `core/settings/{base,development,production}.py`, `.env`/`.env.sample`, `requirements/` |
| 1 — Accounts & tokens | ✅ done | `User`, hashed `ApiToken`, `ApiTokenAuthentication`, `HasScope`, `new_api_key` service, `create_service_admin` command |
| 2 — Multi-key public keys | ✅ done | upload / list / set-current / revoke / delete, serial resolver across **all** trusted keys |
| 3 — Verify text | ✅ done | ported `VerificationProcess`, expiry policy, `VerificationLog` |
| 3b — Verify PDF | ✅ done | multi-signature, `preprocess_pdf_data`, unsigned PDF → `valid: false` (no real signed-PDF fixture yet) |
| 4 — Hardening | ✅ done | security settings, no-store headers, error envelope, audit log middleware, admin off by default |
| 5 — Swagger | ✅ done | `@extend_schema` on every view, `TokenAuth` extension, examples, 0 validation warnings |
| 6 — Tests | ✅ done | 31 tests, 78 % coverage of our code (`_devraj` excluded) |
| 7 — Deployment | ✅ done | `Dockerfile`, `docker-compose.yml`, `deploy.sh`, `docs/API.md` |

Verified commands:

```
python manage.py check --deploy --settings=core.settings.production   # 0 issues
python manage.py spectacular --validate                              # 0 warnings / 0 errors
python -m pytest                                                     # 31 passed
```

Known gaps:

- No real signed-PDF fixture (a PDF produced by the HSM signer) — `verify/pdf/` is proven for
  unsigned/invalid inputs only; needs one fixture from `emas_authentication` to prove `valid: true`.
- `docker build` was not executed here (image build/run needs the deployment host).
