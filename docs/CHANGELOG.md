# Changelog — Dsigner Verify API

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
