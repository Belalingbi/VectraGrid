"""Cryptographic primitives, authentication, TOTP MFA, rate-limiting & anomaly detection."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import struct
import threading
import time
from collections import defaultdict, deque
from typing import Any

from backend import config

# ---- Email & GDPR minimization ----

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,190}\.[A-Za-z]{2,24}$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_\-]{2,31}$")
MODULE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9\-]{2,63}$")
SAFE_CODE_RE = re.compile(r"^[0-9]{6}$")

# Lightweight attack-signature detector for SecOps telemetry (non-blocking false-positive-safe check)
SUSPICIOUS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("SQLI_PROBE", re.compile(r"(\bunion\s+select\b|'\s*or\s+'?1'?\s*=\s*'?1|--\s*$|;\s*drop\s+table)", re.IGNORECASE)),
    ("XSS_PROBE", re.compile(r"(<\s*script\b|javascript:|onerror\s*=|onload\s*=)", re.IGNORECASE)),
    ("PATH_TRAVERSAL", re.compile(r"(\.\./|\.\.\\|%2e%2e%2f|/etc/passwd|c:\\windows\\system32)", re.IGNORECASE)),
    ("SSRF_METADATA", re.compile(r"(169\.254\.169\.254|metadata\.google\.internal)", re.IGNORECASE)),
    ("CMD_INJECTION", re.compile(r"(\$\([^)]{1,80}\)|`[^`]{1,80}`|;\s*(rm\s+-rf|curl\s+|wget\s+|nc\s+))", re.IGNORECASE)),
)


def normalize_email(email: str) -> str:
    return email.strip().lower()


def validate_email(email: str) -> bool:
    return len(email) <= 254 and bool(EMAIL_RE.match(email.strip()))


def validate_username(username: str) -> bool:
    return bool(USERNAME_RE.match(username.strip()))


def validate_password_strength(password: str) -> tuple[bool, str]:
    if len(password) < 10:
        return False, "Password must be at least 10 characters."
    if len(password) > 128:
        return False, "Password must not exceed 128 characters."
    classes = sum(
        bool(re.search(pat, password))
        for pat in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]")
    )
    if classes < 3:
        return False, "Password must include at least 3 of: lowercase, uppercase, digit, symbol."
    return True, ""


def hash_email(email: str) -> str:
    """GDPR-friendly keyed HMAC-SHA256 email fingerprint."""
    norm = normalize_email(email).encode("utf-8")
    return hmac.new(config.EMAIL_HMAC_SECRET.encode("utf-8"), norm, hashlib.sha256).hexdigest()


def mask_email(email: str) -> str:
    norm = normalize_email(email)
    if "@" not in norm:
        return "***"
    local, domain = norm.split("@", 1)
    prefix = local[:2] if len(local) > 2 else local[:1]
    return f"{prefix}***@{domain}"


# ---- Password Hashing (memory-hard scrypt, built into stdlib) ----

_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
    )
    return (
        f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}$"
        f"{base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"
    )


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n_s, r_s, p_s, salt_b64, dk_b64 = stored.split("$", 5)
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        computed = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_s),
            r=int(r_s),
            p=int(p_s),
            dklen=len(expected),
        )
        return hmac.compare_digest(computed, expected)
    except Exception:
        return False


# ---- JWT (HS256, minimal hardened implementation with JTI revocation support) ----

def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode((data + padding).encode("ascii"))


def create_access_token(
    user_id: str,
    role: str,
    mfa_verified: bool = False,
    ttl_sec: int | None = None,
) -> tuple[str, str, int]:
    now = int(time.time())
    exp = now + (ttl_sec if ttl_sec is not None else config.ACCESS_TOKEN_TTL_SEC)
    jti = secrets.token_urlsafe(16)
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": user_id,
        "role": role,
        "mfa": bool(mfa_verified),
        "jti": jti,
        "iat": now,
        "exp": exp,
        "iss": "vectragrid-cyberanonymat",
    }
    h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = hmac.new(config.JWT_SECRET.encode("utf-8"), signing_input, hashlib.sha256).digest()
    token = f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"
    return token, jti, exp


def decode_access_token(token: str) -> dict[str, Any] | None:
    if not token or len(token) > 2048:
        return None
    parts = token.split(".")
    if len(parts) != 3:
        return None
    h_b64, p_b64, s_b64 = parts
    try:
        header = json.loads(_b64url_decode(h_b64).decode("utf-8"))
        # Prevent 'alg: none' and algorithm confusion attacks
        if header.get("alg") != "HS256" or header.get("typ") != "JWT":
            return None
        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        expected_sig = hmac.new(
            config.JWT_SECRET.encode("utf-8"), signing_input, hashlib.sha256
        ).digest()
        provided_sig = _b64url_decode(s_b64)
        if not hmac.compare_digest(expected_sig, provided_sig):
            return None
        payload = json.loads(_b64url_decode(p_b64).decode("utf-8"))
        if payload.get("iss") != "vectragrid-cyberanonymat":
            return None
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return payload
    except Exception:
        return None


# ---- TOTP MFA (RFC 6238) ----

def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def totp_at(secret_b32: str, counter: int, digits: int = 6) -> str:
    pad = "=" * ((8 - len(secret_b32) % 8) % 8)
    key = base64.b32decode((secret_b32 + pad).upper(), casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return str(code).zfill(digits)


def verify_totp(secret_b32: str, code: str, window: int = 1) -> bool:
    code = code.strip()
    if not SAFE_CODE_RE.match(code):
        return False
    now_counter = int(time.time()) // 30
    for delta in range(-window, window + 1):
        candidate = totp_at(secret_b32, now_counter + delta)
        if hmac.compare_digest(candidate, code):
            return True
    return False


def build_otpauth_uri(secret_b32: str, account_label: str, issuer: str = "VectraGrid") -> str:
    return f"otpauth://totp/{issuer}:{account_label}?secret={secret_b32}&issuer={issuer}&algorithm=SHA1&digits=6&period=30"


def generate_recovery_codes(count: int = 6) -> list[str]:
    return [f"{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}" for _ in range(count)]


def hash_artifact(value: str) -> str:
    return hmac.new(
        config.FLAG_HMAC_SECRET.encode("utf-8"),
        value.strip().encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


# ---- Per-User / Per-Session Dynamic Flag Engine (Anti-Cheat) ----

def derive_session_flag(user_id: str, module_id: str, session_id: str) -> str:
    """Derives an unguessable, non-shareable VG{...} flag scoped to user + module + session."""
    msg = f"vectragrid:flag:v1:{user_id}:{module_id}:{session_id}".encode("utf-8")
    digest = hmac.new(config.FLAG_HMAC_SECRET.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return f"VG{{{module_id.replace('-', '_')}_{digest[:16]}}}"


def verify_flag_constant_time(submitted: str, expected: str) -> bool:
    sub_hash = hash_artifact(submitted.strip())
    exp_hash = hash_artifact(expected.strip())
    return hmac.compare_digest(sub_hash, exp_hash)


def sign_certificate(user_id: str, level: str, unlocked_at: str) -> str:
    msg = f"vectragrid:cert:v1:{user_id}:{level}:{unlocked_at}".encode("utf-8")
    digest = hmac.new(config.FLAG_HMAC_SECRET.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return f"VG-CERT-{level[:3].upper()}-{digest[:12].upper()}"


# ---- Anomaly & Scan Detection ----

def inspect_payload_threats(text: str) -> list[str]:
    """Detects common attack signatures in API payloads for SecOps alerting."""
    if not text:
        return []
    hits: list[str] = []
    sample = text[:4096]
    for label, pattern in SUSPICIOUS_PATTERNS:
        if pattern.search(sample):
            hits.append(label)
    return hits


def anonymize_ip(ip: str) -> str:
    """Anonymizes client IP for GDPR-compliant audit logs."""
    if not ip:
        return "anon"
    if "." in ip:
        parts = ip.split(".")
        if len(parts) == 4:
            return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    if ":" in ip:
        parts = ip.split(":")
        return ":".join(parts[:3]) + "::/48"
    return hashlib.sha256(ip.encode("utf-8")).hexdigest()[:12]


# ---- Thread-safe Sliding Window Rate Limiter & Lockout Manager ----

class SlidingWindowRateLimiter:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._failed_logins: dict[str, deque[float]] = defaultdict(deque)
        self._not_found_hits: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str, max_requests: int, window_sec: int) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - window_sec
        with self._lock:
            dq = self._buckets[key]
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= max_requests:
                retry_after = max(1, int(dq[0] + window_sec - now))
                return False, retry_after
            dq.append(now)
            return True, 0

    def record_login_failure(self, key: str) -> int:
        now = time.monotonic()
        cutoff = now - config.LOCKOUT_WINDOW_SEC
        with self._lock:
            dq = self._failed_logins[key]
            while dq and dq[0] <= cutoff:
                dq.popleft()
            dq.append(now)
            return len(dq)

    def is_locked_out(self, key: str) -> bool:
        now = time.monotonic()
        cutoff = now - config.LOCKOUT_WINDOW_SEC
        with self._lock:
            dq = self._failed_logins[key]
            while dq and dq[0] <= cutoff:
                dq.popleft()
            return len(dq) >= config.LOCKOUT_MAX_ATTEMPTS

    def clear_login_failures(self, key: str) -> None:
        with self._lock:
            self._failed_logins.pop(key, None)

    def record_404(self, ip_key: str) -> int:
        now = time.monotonic()
        cutoff = now - 60
        with self._lock:
            dq = self._not_found_hits[ip_key]
            while dq and dq[0] <= cutoff:
                dq.popleft()
            dq.append(now)
            return len(dq)

    def reset_all(self) -> None:
        with self._lock:
            self._buckets.clear()
            self._failed_logins.clear()
            self._not_found_hits.clear()


rate_limiter = SlidingWindowRateLimiter()
