"""Hardened runtime configuration for VectraGrid Control Plane."""

from __future__ import annotations

import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
BACKEND_DIR = Path(__file__).resolve().parent
FRONTEND_DIR = BASE_DIR / "frontend"
DATA_DIR = BACKEND_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


# Ephemeral CSPRNG secrets are generated if env vars are absent so no secret is ever hardcoded.
# For multi-worker production deployments, set all secrets explicitly via Vault/KMS/env.
ENVIRONMENT: str = os.getenv("VG_ENV", "development").strip().lower()
IS_PRODUCTION: bool = ENVIRONMENT == "production"

JWT_SECRET: str = os.getenv("VG_JWT_SECRET") or secrets.token_urlsafe(48)
FLAG_HMAC_SECRET: str = os.getenv("VG_FLAG_SECRET") or secrets.token_urlsafe(48)
EMAIL_HMAC_SECRET: str = os.getenv("VG_EMAIL_SECRET") or secrets.token_urlsafe(48)

HOST: str = os.getenv("VG_HOST", "127.0.0.1")
PORT: int = _env_int("VG_PORT", 8080)
DB_PATH: Path = Path(os.getenv("VG_DB_PATH", str(DATA_DIR / "vectragrid.db")))

# Security policies
COOKIE_NAME: str = "vg_session"
COOKIE_SECURE: bool = _env_bool("VG_COOKIE_SECURE", IS_PRODUCTION)
TRUST_PROXY: bool = _env_bool("VG_TRUST_PROXY", False)
ACCESS_TOKEN_TTL_SEC: int = _env_int("VG_TOKEN_TTL_SEC", 3600 * 4)
MAX_BODY_BYTES: int = _env_int("VG_MAX_BODY_BYTES", 256 * 1024)  # 256 KB strict cap
LAB_SESSION_TTL_SEC: int = _env_int("VG_LAB_TTL_SEC", 3600)  # 60 min default
MAX_CONCURRENT_LABS_PER_USER: int = _env_int("VG_MAX_LABS_PER_USER", 2)
REQUIRE_STAFF_MFA: bool = _env_bool("VG_REQUIRE_STAFF_MFA", True)
ENFORCE_STAFF_MFA: bool = _env_bool("VG_ENFORCE_STAFF_MFA", IS_PRODUCTION)

# Strict CORS allowlist (never '*' with credentials)
_default_origins = f"http://127.0.0.1:{PORT},http://localhost:{PORT}"
ALLOWED_ORIGINS: frozenset[str] = frozenset(
    origin.strip().rstrip("/")
    for origin in os.getenv("VG_ALLOWED_ORIGINS", _default_origins).split(",")
    if origin.strip()
)

# Rate limiting defaults (requests per window seconds)
RATE_LIMITS: dict[str, tuple[int, int]] = {
    "auth": (_env_int("VG_RL_AUTH_MAX", 15), 60),
    "submit": (_env_int("VG_RL_SUBMIT_MAX", 12), 60),
    "terminal": (_env_int("VG_RL_TERM_MAX", 60), 60),
    "api": (_env_int("VG_RL_API_MAX", 180), 60),
}

# Account lockout after consecutive failed logins
LOCKOUT_MAX_ATTEMPTS: int = _env_int("VG_LOCKOUT_MAX", 6)
LOCKOUT_WINDOW_SEC: int = _env_int("VG_LOCKOUT_WINDOW_SEC", 300)

# Content Security Policy — zero external CDN scripts/styles (strict supply-chain hardening)
CSP_POLICY: str = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'; "
    "form-action 'self'"
)

SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": CSP_POLICY,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "X-XSS-Protection": "0",
    "Cache-Control": "no-store",
}
if IS_PRODUCTION:
    SECURITY_HEADERS["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"

# Level progression order & thresholds (from PRD)
LEVEL_ORDER: tuple[str, ...] = ("beginner", "intermediate", "advanced", "expert")
LEVEL_LABELS: dict[str, dict[str, str]] = {
    "beginner": {"fr": "Débutant", "en": "Beginner"},
    "intermediate": {"fr": "Intermédiaire", "en": "Intermediate"},
    "advanced": {"fr": "Avancé", "en": "Advanced"},
    "expert": {"fr": "Expert", "en": "Expert"},
}
REQUIRED_PRACTICAL_RATIO: float = 0.80  # >= 80% of mandatory practical labs + 100% critical + capstone
