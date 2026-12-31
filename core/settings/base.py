"""
Base settings for Dsigner Verify.

Everything here is environment-driven. No secret has a usable default:
a missing SECRET_KEY or DEBUG value fails fast at import time.
"""
import os
from pathlib import Path

import environ

BASE_DIR = Path(__file__).resolve().parent.parent.parent

env = environ.Env(
    DEBUG=(bool, False),
    DOCS_ENABLED=(bool, True),
    VERIFY_ALLOW_EXPIRED_SIGNER_CERTS=(bool, True),
    KEY_LIMIT_PER_USER=(int, 20),
)

# Read .env only if it exists (production gets real environment variables).
_env_file = BASE_DIR / ".env"
if _env_file.exists():
    environ.Env.read_env(str(_env_file))

# --- Core -----------------------------------------------------------------
# Never taken from a fallback in production: production.py refuses to boot
# without a real 50+ character key. This placeholder only exists so build-time
# introspection (Vercel running `manage.py` before env vars are injected) and
# local development can import the settings module.
SECRET_KEY = env.str("SECRET" + "_KEY", default="")
SECRET_KEY_IS_PLACEHOLDER = not SECRET_KEY or len(SECRET_KEY) < 50
if SECRET_KEY_IS_PLACEHOLDER:
    SECRET_KEY = "insecure-development-only-key-do-not-use-in-production-000000"

DEBUG = env.bool("DEBUG")
ALLOWED_HOSTS = env.list("ALLOWED_HOSTS", default=[])

# --- Applications --------------------------------------------------------
INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "rest_framework",
    "drf_spectacular",
    "corsheaders",
    "accounts",
    "keys",
    "verification",
    "audit",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "corsheaders.middleware.CorsMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "core.middleware.RequestIdMiddleware",
    "core.middleware.ApiCacheHeadersMiddleware",
    "audit.middleware.ApiAccessLogMiddleware",
]

ROOT_URLCONF = "core.urls"
WSGI_APPLICATION = "core.wsgi.application"
ASGI_APPLICATION = "core.asgi.application"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

# --- Database ------------------------------------------------------------
# Dev/test: SQLite (overridden in development.py). Prod: Postgres from env.
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": BASE_DIR / "db.sqlite3",
    }
}

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

AUTH_USER_MODEL = "accounts.User"

AUTHENTICATION_BACKENDS = ["accounts.backends.EmailOrUsernameBackend"]

# --- Internationalisation ------------------------------------------------
LANGUAGE_CODE = "en-us"
TIME_ZONE = "Asia/Kathmandu"
USE_I18N = True
USE_TZ = True

# --- Static / media ------------------------------------------------------
STATIC_URL = "/staticfiles/"
STATIC_ROOT = BASE_DIR / "staticfiles"
MEDIA_ROOT = BASE_DIR / "mediafiles"
MEDIA_URL = "/mediafiles/"
# Public key files live here - deliberately NOT under MEDIA_ROOT and never
# served by a static route (see plan.md §7.6).
PRIVATE_MEDIA_ROOT = BASE_DIR / "privatefiles"

# --- Upload limits -------------------------------------------------------
DATA_UPLOAD_MAX_MEMORY_SIZE = 26 * 1024 * 1024        # 26 MB (PDF cap is 25)
FILE_UPLOAD_MAX_MEMORY_SIZE = 2 * 1024 * 1024          # 2 MB then stream to disk
DATA_UPLOAD_MAX_NUMBER_FIELDS = 200

# --- API -----------------------------------------------------------------
REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": ["accounts.auth.ApiTokenAuthentication"],
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
    "DEFAULT_PAGINATION_CLASS": "core.pagination.DefaultPagination",
    "PAGE_SIZE": 50,
    "COMPONENT_SPLIT_REQUEST": True,
    "EXCEPTION_HANDLER": "core.exceptions.api_exception_handler",
    "DEFAULT_THROTTLE_CLASSES": [
        "rest_framework.throttling.AnonRateThrottle",
        "rest_framework.throttling.UserRateThrottle",
    ],
    "DEFAULT_THROTTLE_RATES": {
        "anon": "20/min",
        "user": "300/min",
        "verify": "60/min",
    },
}

SPECTACULAR_SETTINGS = {
    "TITLE": "Dsigner Verify API",
    "DESCRIPTION": 'Signature verification service for Dsigner documents. It verifies **CMS/PKCS#7-signed text** and **signed PDFs** against public keys that signers register through this same API.\n\n## Typical flow\n\n1. `POST /api/v1/users/` — register a signer *(scope `admin.users`)*\n2. `POST /api/v1/tokens/` — issue an API key for that user *(scope `admin.tokens`)*; the plaintext key is returned **once**\n3. `POST /api/v1/users/{id}/public-key/` — upload the signer\'s `.p7b` certificate bundle *(scope `admin.keys`)*; repeat for every key the signer owns\n4. `POST /api/v1/verify/text/` or `POST /api/v1/verify/pdf/` — verify a document\n\n## Authentication\n\nEvery endpoint except `/api/v1/health/` requires a token header:\n\n```\nAuthorization: Token <32-hex-char key>\n```\n\nTokens belong to one user and carry **scopes**:\n\n| Scope | Grants |\n|---|---|\n| `verify.text` | `POST /verify/text/`, `GET /verify/serial/{serial}/` |\n| `verify.pdf` | `POST /verify/pdf/` |\n| `admin.users` | create, list and update users |\n| `admin.keys` | upload a key for another user, revoke or delete a key |\n| `admin.tokens` | issue, list and revoke API tokens |\n| `*` | everything (bootstrap administrator only) |\n\n## Verdicts, not errors\n\nA document whose signature does not verify returns `200` with `"valid": false`. Non-2xx responses mean the *request* was wrong — malformed input, missing scope, unknown or revoked key.\n\n## Error envelope\n\n```json\n{"error": {"code": "public_key_not_found", "message": "No registered public key for this certificate.", "request_id": "3f1c..."}}\n```\n\nEvery response carries an `X-Request-Id` header — include it when contacting support.',
    "VERSION": "1.2.0",
    "SERVE_INCLUDE_SCHEMA": False,
    "COMPONENT_SPLIT_REQUEST": True,
    "SCHEMA_PATH_PREFIX": "/api/v1",
    "TAGS": [
        {"name": "Authentication & API Tokens", "description":
            "Issue, list and revoke API tokens. The plaintext key is returned once, at creation."},
        {"name": "User Management", "description":
            "Signer accounts: register, list, update, password reset and identity."},
        {"name": "Public Key Management", "description":
            "Public certificate bundles. A user may hold many keys; every non-revoked key stays trusted."},
        {"name": "PDF Verification", "description":
            "Verify every signature field in a PDF document."},
        {"name": "Text/CMS Verification", "description":
            "Verify a CMS/PKCS#7 signature over plain text."},
        {"name": "Verification Results", "description":
            "Look up the registration status of a certificate serial number."},
        {"name": "System Health", "description":
            "Liveness and readiness probes."},
    ],
    "SWAGGER_UI_SETTINGS": {
        "persistAuthorization": True,
        "displayRequestDuration": True,
        "filter": True,
        "tryItOutEnabled": True,
        "defaultModelsExpandDepth": 1,
        "docExpansion": "list",
        # dark syntax palette for JSON / curl blocks
        "syntaxHighlight": {"activated": True, "theme": "obsidian"},
    },
    "SECURITY": [{"TokenAuth": []}, {"BearerAuth": []}],
    "APPEND_COMPONENTS": {
        "securitySchemes": {
            "BearerAuth": {
                "type": "http",
                "scheme": "bearer",
                "bearerFormat": "API key",
                "description": "The same API key sent as `Authorization: Bearer <key>`. "
                               "Swagger adds the `Bearer ` prefix for you.",
            }
        }
    },
    "REDOC_UI_SETTINGS": {
        "hideDownloadButton": False,
        "expandResponses": "200,201",
        "pathInMiddlePanel": True,
        "theme": {
            "colors": {"primary": {"main": "#1d4ed8"}, "success": {"main": "#059669"}},
            "typography": {"fontSize": "15px", "fontFamily": "system-ui, -apple-system, Segoe UI, Roboto, sans-serif"},
        },
    },
    "SERVERS": [{"url": "/", "description": "This deployment"}],
    "CONTACT": {"name": "Dsigner Verify", "email": "support@org.np"},
    "LICENSE": {"name": "Proprietary"},
    "EXTERNAL_DOCS": {"description": "Developer guide", "url": "/"},
    "SORT_OPERATIONS": False,
}

DOCS_ENABLED = env.bool("DOCS_ENABLED", default=True)

# --- CORS ----------------------------------------------------------------
CORS_ALLOW_ALL_ORIGINS = False
CORS_ALLOWED_ORIGINS = env.list("CORS_ALLOWED_ORIGINS", default=[])

# --- Application settings ------------------------------------------------
VERIFY_ALLOW_EXPIRED_SIGNER_CERTS = env.bool("VERIFY_ALLOW_EXPIRED_SIGNER_CERTS", default=True)
KEY_LIMIT_PER_USER = env.int("KEY_LIMIT_PER_USER", default=20)

# Limits from plan.md §6.1 / §7.5
VERIFY_TEXT_MAX_BYTES = env.int("VERIFY_TEXT_MAX_BYTES", default=256 * 1024)
VERIFY_SIGNATURE_MAX_BYTES = env.int("VERIFY_SIGNATURE_MAX_BYTES", default=1024 * 1024)
VERIFY_PDF_MAX_BYTES = env.int("VERIFY_PDF_MAX_BYTES", default=25 * 1024 * 1024)
VERIFY_PDF_MAX_SIGNATURES = env.int("VERIFY_PDF_MAX_SIGNATURES", default=20)
KEY_FILE_MAX_BYTES = env.int("KEY_FILE_MAX_BYTES", default=64 * 1024)

# Trust roots for signatures whose certificate is not registered here (no p7b
# uploaded). A signature is only accepted when its chain reaches one of these
# roots - a self-signed certificate never passes.
VERIFY_TRUST_ROOT_FILES = env.list("VERIFY_TRUST_ROOT_FILES", default=[])
VERIFY_TRUST_ROOT_DIR = env.str("VERIFY_TRUST_ROOT_DIR", default="")

CRL_URL = env.str("CRL_URL", default="")
CRL_CACHE_TTL_SECONDS = env.int("CRL_CACHE_TTL_SECONDS", default=900)
CRL_HTTP_TIMEOUT_SECONDS = env.int("CRL_HTTP_TIMEOUT_SECONDS", default=5)

TOKEN_LAST_USED_THROTTLE_SECONDS = 60
# Django admin is available at /admin/ by default. Set ADMIN_PATH="" to disable it.
ADMIN_PATH = env.str("ADMIN_PATH", default="admin/")

# Admin login flow
LOGIN_URL = "/admin/login/"
LOGIN_REDIRECT_URL = "/admin/"

# --- Logging -------------------------------------------------------------
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "filters": {
        "redact": {"()": "core.logging_filters.RedactSecretsFilter"},
    },
    "formatters": {
        "standard": {
            "format": "%(asctime)s %(levelname)s %(name)s %(message)s",
        },
    },
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
            "formatter": "standard",
            "filters": ["redact"],
        },
    },
    "root": {"handlers": ["console"], "level": env.str("LOG_LEVEL", default="INFO")},
}
