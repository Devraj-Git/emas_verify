"""Production settings — strict, HTTPS-only, Postgres, no DEBUG leakage."""
import os

import dj_database_url

from .base import *  # noqa: F401,F403

DEBUG = False

if SECRET_KEY_IS_PLACEHOLDER:  # noqa: F405
    raise RuntimeError(
        "SECRET_KEY must be set in the environment (50+ random characters) for production."
    )

# Vercel sets VERCEL_URL to the deployment hostname (no scheme).
_vercel_url = os.environ.get("VERCEL_URL")
if _vercel_url:
    ALLOWED_HOSTS.append(_vercel_url)  # noqa: F405
if os.environ.get("VERCEL_PROJECT_PRODUCTION_URL"):
    ALLOWED_HOSTS.append(os.environ["VERCEL_PROJECT_PRODUCTION_URL"])  # noqa: F405

# Any *.vercel.app host (production alias + preview deployments).
if ".vercel.app" not in ALLOWED_HOSTS:  # noqa: F405
    ALLOWED_HOSTS.append(".vercel.app")  # noqa: F405

if not ALLOWED_HOSTS:  # noqa: F405
    raise RuntimeError("ALLOWED_HOSTS must be set in production.")

# --- Database (Postgres) -------------------------------------------------
# Serverless: prefer a single DATABASE_URL (Neon / Supabase / Vercel Postgres).
DATABASE_URL = os.environ.get("DATABASE_URL")
if not DATABASE_URL and not os.environ.get("DB_NAME"):
    raise RuntimeError(
        "Set DATABASE_URL (preferred) or the DB_* variables for production."
    )
if DATABASE_URL:
    DATABASES = {
        "default": dj_database_url.parse(
            DATABASE_URL,
            conn_max_age=0,          # serverless: do not hold connections
            conn_health_checks=True,
        )
    }
else:
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.postgresql",
            "NAME": os.environ["DB_NAME"],
            "USER": os.environ["DB_USER"],
            "PASSWORD": os.environ["DB_PASS"],
            "HOST": os.environ.get("DB_HOST", "127.0.0.1"),
            "PORT": os.environ.get("DB_PORT", "5432"),
            "CONN_MAX_AGE": 60,
        }
    }
ATOMIC_REQUESTS = True

# --- HTTPS / browser security --------------------------------------------
SECURE_SSL_REDIRECT = True
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
SECURE_HSTS_SECONDS = 31536000
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_HSTS_PRELOAD = True

SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SECURE = True
CSRF_COOKIE_HTTPONLY = True
CSRF_TRUSTED_ORIGINS = [o for o in os.environ.get("CSRF_TRUSTED_ORIGINS", "").split(",") if o]

X_FRAME_OPTIONS = "DENY"
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "same-origin"
SECURE_CROSS_ORIGIN_OPENER_POLICY = "same-origin"

# --- Logging -------------------------------------------------------------
LOGGING = {**LOGGING, "root": {**LOGGING["root"], "level": os.environ.get("LOG_LEVEL", "WARNING")}}  # noqa: F405
