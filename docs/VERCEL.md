# Deploying Dsigner Verify on Vercel

Vercel runs Django as a serverless function: the filesystem is ephemeral, so the two things
that had to change were **the database** (Postgres, never SQLite) and **public key storage**
(key bytes now live in the database instead of `privatefiles/`).

## What is already prepared

| Item | State |
|---|---|
| `requirements.txt` (repo root) | Vercel installs from here — done |
| `manage.py` + `WSGI_APPLICATION` | Vercel auto-detects the Django entrypoint — done |
| `core/settings/production.py` | reads `DATABASE_URL` (Neon/Supabase/Vercel Postgres), adds `VERCEL_URL` to `ALLOWED_HOSTS`, HTTPS/HSTS/cookies on — done |
| `PublicKey.key_data` | key bytes stored in Postgres (`BinaryField`) — done, migration `keys/0002` |
| `.vercelignore` | excludes `.venv`, `db.sqlite3`, `.env`, local media — done |
| `vercel.json` | function memory/time limit — done |

## 1. Create the database

Create a free Postgres (Neon, Supabase or Vercel Postgres) and copy its connection string:

```
postgresql://USER:PASSWORD@HOST:5432/DBNAME?sslmode=require
```

## 2. Run migrations from your machine (one-off)

Vercel functions should not run migrations at build time. Run them locally against the hosted DB:

```bash
cd emas_verify
export DATABASE_URL='postgresql://…'
export DJANGO_SETTINGS_MODULE=core.settings.production
export SECRET_KEY='<50+ random chars>'
export ALLOWED_HOSTS='.vercel.app,your-domain.np'

.venv/Scripts/python.exe manage.py migrate
```

Then create the first service admin + token (prints the token once):

```bash
.venv/Scripts/python.exe manage.py create_service_admin --email admin@org.np
```

## 3. Set environment variables in Vercel

Project → Settings → Environment Variables (Production):

| Name | Value | Notes |
|---|---|---|
| `DJANGO_SETTINGS_MODULE` | `core.settings.production` | required — `manage.py` defaults to development |
| `SECRET_KEY` | 50+ random chars | `python -c "from django.core.management.utils import get_random_secret_key as g;print(g())"` |
| `DEBUG` | `False` | |
| `ALLOWED_HOSTS` | `your-app.vercel.app,your-domain.np` | comma separated; `VERCEL_URL` is added automatically |
| `DATABASE_URL` | `postgresql://…` | required |
| `DOCS_ENABLED` | `True` or `False` | Swagger at `/api/docs/` |
| `CRL_URL` | optional | CRL endpoint |
| `VERIFY_ALLOW_EXPIRED_SIGNER_CERTS` | `True` | default |
| `KEY_LIMIT_PER_USER` | `20` | default |
| `CSRF_TRUSTED_ORIGINS` | `https://your-app.vercel.app` | only if you use the admin |

Do **not** set `ADMIN_PATH` unless you want the Django admin reachable.

## 4. Deploy

From the repo root:

```bash
npm i -g vercel      # once
cd emas_verify
vercel --prod
```

or connect the GitHub repo in the Vercel dashboard (framework preset: **Python / Django**).
No build command is required; Vercel detects `manage.py` and `WSGI_APPLICATION`.

## 5. Verify

```bash
curl https://your-app.vercel.app/api/v1/health/     # {"status":"ok"}
curl https://your-app.vercel.app/api/v1/me/ -H "Authorization: Token <ADMIN_TOKEN>"
```

Then the flow from `docs/API.md`: create user → issue token → upload key → verify.

## Notes / limits

- Serverless timeout: a signed-PDF check is CPU work; `vercel.json` allows up to 30 s
  (Vercel caps at 60 s on Pro). A 25 MB PDF normally verifies in well under a second.
- Cold starts: the first request after idle reloads the app (~1 s).
- No persistent disk: never write files from the app — that is why keys are in Postgres.
- Local `runserver` still works unchanged: `core.settings.development`, SQLite.
