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

`200` body:

```json
{
  "status": "success",
  "valid": true,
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
| 400 | `invalid_base64`, `signature_parse_failed`, `text_too_large`, `payload_too_large` | malformed input |
| 401 | `unauthorized` | missing / invalid / expired / revoked token |
| 403 | `permission_denied` | token lacks the scope |
| 404 | `public_key_not_found` | no key registered for that certificate serial |
| 409 | `public_key_revoked` | key exists but is revoked |
| 429 | `throttled` | rate limit hit |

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

Every signature field is verified separately; `valid` is true only if all pass.
An unsigned PDF returns `200` with `valid: false, signatures: []`.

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
