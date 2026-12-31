# Dsigner Verify — API quickstart

Base URL: `https://verify.example.np`. Everything is JSON except the PDF and key uploads,
which are `multipart/form-data`.

Auth: `Authorization: Token <uuid>` (scope per endpoint). Interactive docs:
**`/api/docs/`** (Swagger UI) · `/api/redoc/` · raw schema at `/api/schema/`.

Scopes: `verify.text`, `verify.pdf`, `admin.users`, `admin.keys`, `admin.tokens`, `*` (bootstrap).

---

## 1. Bootstrap (server, once)

```bash
python manage.py create_service_admin --email admin@org.np
# prints:  Authorization: Token <uuid>   <- store it now
```

## 2. Register a user

```bash
curl -X POST $BASE/api/v1/users/ \
  -H "Authorization: Token $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"username":"ram","email":"ram@org.np","full_name":"Ram Sharma","password":"S3curePass!"}'
# 201 {"id":12,"username":"ram","email":"ram@org.np","full_name":"Ram Sharma", ...}
```

## 3. Issue an API key for that user

```bash
curl -X POST $BASE/api/v1/tokens/ \
  -H "Authorization: Token $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"user_id":12,"scopes":["verify.text","verify.pdf"],"description":"ERP integration"}'
# 201 {"id":"...","token":"<uuid>","token_prefix":"...","scopes":[...], ...}
```

The plaintext `token` is returned **only** in this response. `GET /api/v1/tokens/` shows
prefix + metadata only.

## 4. Upload the user's public key(s)

Repeat for every key the user owns — a new key never invalidates an old one.

```bash
curl -X POST $BASE/api/v1/users/12/public-key/ \
  -H "Authorization: Token $USER_TOKEN" -F 'file=@cert.p7b'
# 201 {"id":31,"serial_number":"1A2B3C","is_current":true,"status":"trusted", ...}
```

Other key endpoints:

| Method | Path | Notes |
|---|---|---|
| GET | `/api/v1/users/{id}/public-keys/` | all keys of the user (trusted, current, revoked) |
| POST | `/api/v1/users/{id}/public-key/{key_id}/set-current/` | display only — others stay trusted |
| POST | `/api/v1/users/{id}/public-key/{key_id}/revoke/` | the only way a key stops being trusted |
| DELETE | `/api/v1/users/{id}/public-key/{key_id}/` | only if the key has no verification history |

## 5. Verify signed text

```bash
curl -X POST $BASE/api/v1/verify/text/ \
  -H "Authorization: Token $USER_TOKEN" -H 'Content-Type: application/json' \
  -d '{"text":"Hello world","signed_text":"MIIF...base64..."}'
```

Two signature formats are accepted in `signed_text`:

| Format | What the client sends | How the signing key is found |
|---|---|---|
| `cms` — CMS/PKCS#7 SignedData | `text`, `signed_text` (base64) | the certificate serial inside the signature |
| `raw` — bare SHA256withRSA signature | `text`, `signed_text` (base64), **`serial`** | the `serial` you send |

A raw signature carries no certificate, so `serial` (hex, the signing certificate's serial)
is required with it; omitting it is a `400 signature_parse_failed`. When `serial` is sent
with a CMS signature it must match the certificate inside, otherwise `400 serial_mismatch`.

### Verifying a key that was never uploaded

Nothing extra to send: when the signing certificate has no p7b registered here, the
certificate carried inside the signature is used automatically. It is accepted **only
when its chain reaches a trust root** — the CAs shipped in
`verification/trust_store.py` (NepalRootCA-2025, plus the issuing CA), or extra files
from `VERIFY_TRUST_ROOT_FILES` / `VERIFY_TRUST_ROOT_DIR`. A self-signed certificate, or
one under a different root, never passes (`cert_ok: false`). The verdict carries no
owner:

```json
{"status": "success", "valid": true, "signature_format": "cms", "registered": false,
 "signer": {"serial": "1A2B3C", "subject": "CN=Ram Sharma"},
 "owner": null, "self": false, "results": [{"cert_ok": true, ...}]}
```

`registered: false` + `owner: null` means *signature is cryptographically valid and rooted,
but this service does not know who signed it*. A registered but **revoked** key is still
`409 public_key_revoked`, and if the trust store is emptied `500 trust_roots_not_configured`
is returned instead.

```bash
# raw signature
curl -X POST $BASE/api/v1/verify/text/ \
  -H "Authorization: Token $USER_TOKEN" -H 'Content-Type: application/json' \
  -d '{"text":"Hello world","signed_text":"base64...","serial":"1A2B3C"}'
```

`200` body:

```json
{
  "status": "success",
  "valid": true,
  "signature_format": "cms",
  "signer": {"serial": "1A2B3C", "subject": "CN=Ram Sharma"},
  "owner": {"user_id": 12, "username": "ram", "email": "ram@org.np", "full_name": "Ram Sharma"},
  "self": true,
  "results": [{"cert_name": "Ram Sharma", "hash_ok": true, "signature_ok": true,
               "cert_ok": true, "revoked": false, "cert_expired": false}]
}
```

A bad signature is a **verdict**, not an error: `200` with `valid: false`.
Non-2xx means the request itself was wrong:

| Code | `error.code` | Meaning |
|---|---|---|
| 400 | `invalid_base64`, `signature_parse_failed`, `serial_mismatch`, `text_too_large`, `payload_too_large` | malformed input |
| 401 | `unauthorized` | missing / invalid / expired / revoked token |
| 403 | `permission_denied` | token lacks the scope |
| 404 | `public_key_not_found` | no key registered **and** the signature carries no certificate to fall back to |
| 409 | `public_key_revoked` | key exists but is revoked |
| 429 | `throttled` | rate limit hit |
| 500 | `trust_roots_not_configured` | the built-in trust store is empty (no CA to fall back to) |

## 6. Verify a signed PDF

```bash
curl -X POST $BASE/api/v1/verify/pdf/ \
  -H "Authorization: Token $USER_TOKEN" -F 'pdf_data=@signed.pdf'
```

```json
{
  "status": "success",
  "valid": true,
  "signatures": [{"cert_name": "Ram Sharma", "serial": "1A2B3C", "hash_ok": true,
                  "signature_ok": true, "cert_ok": true, "revoked": false,
                  "cert_expired": false, "owner": {"user_id": 12, ...}}],
  "signed_by_owner": true,
  "self": true
}
```

Every signature is verified separately and reported in document order; `valid` is true only
if all pass. An unsigned PDF returns `200` with `valid: false, signatures: []`.

If one signature cannot be attributed to a registered key, its entry comes back with
`verifiable: false`, `owner: null` and the reason in `error_code`
(`public_key_not_found` or `public_key_revoked`); the other signatures are still
reported and `valid` is `false`. When no signature at all can be attributed, the request
itself answers `404 public_key_not_found` / `409 public_key_revoked` as before.

Every signature entry also carries `registered` (false when no p7b is stored for that
certificate). Such a signature is verified from the certificate inside the PDF instead,
and must chain to a trust root; the entry then reports
`registered: false, verifiable: true, owner: null`. A revoked key is never verified that way.

## 7. Handy checks

```bash
curl $BASE/api/v1/me/ -H "Authorization: Token $USER_TOKEN"          # who am I / my scopes
curl $BASE/api/v1/verify/serial/1A2B3C/ -H "Authorization: Token $USER_TOKEN"  # is a key registered?
curl $BASE/api/v1/health/                                            # liveness (no auth)
```

## 8. Token lifecycle

- expiry: set `expires_at` at creation → `401` after it passes
- rotate: issue a new token, switch the client over, `DELETE /api/v1/tokens/{id}/`
- the revert is instant (`revoked_at`), no restart needed
