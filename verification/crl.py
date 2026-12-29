"""CRL (revocation) checking with a TTL cache and fail-open behaviour."""
import threading
import time

import requests
from cryptography import x509

from django.conf import settings

_lock = threading.Lock()
_cache = {"fetched_at": 0.0, "revoked": set(), "ok": False}


def _download_crl():
    url = getattr(settings, "CRL_URL", "")
    if not url:
        return None
    try:
        resp = requests.get(url, timeout=settings.CRL_HTTP_TIMEOUT_SECONDS)
        resp.raise_for_status()
        return x509.load_der_x509_crl(resp.content)
    except Exception:
        return None


def _revoked_serials():
    """Return (set_of_revoked_serials, crl_available)."""
    ttl = getattr(settings, "CRL_CACHE_TTL_SECONDS", 900)
    with _lock:
        fresh = (
            _cache["ok"]
            and _cache["revoked"] is not None
            and (time.monotonic() - _cache["fetched_at"]) < ttl
        )
        if fresh:
            return _cache["revoked"], True

        crl = _download_crl()
        if crl is None:
            _cache["ok"] = False
            # fail open: cannot prove revocation -> treat as not revoked
            return set(), False

        serials = {r.serial_number for r in crl}
        _cache.update(fetched_at=time.monotonic(), revoked=serials, ok=True)
        return serials, True


def is_cert_revoked(cert):
    """Return (revoked: bool, checked: bool) for a cryptography x509 cert."""
    serials, checked = _revoked_serials()
    if not checked:
        return False, False
    return cert.serial_number in serials, True
