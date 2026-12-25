"""Hardened HTTP Control Plane & SPA server for VectraGrid (by CyberAnonymat).

Zero external dependencies required — runs directly on Python 3.11+ stdlib.
Run with:
    python -m backend.server
"""

from __future__ import annotations

import json
import mimetypes
import re
import signal
import sys
import uuid
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from backend import __version__, config, db, security
from backend.curriculum import STANDARDS_SEED, run_sandboxed_command
from backend.ingestion import ingest_standards_records
from backend.openapi import OPENAPI_SPEC

FRONTEND_ROOT = config.FRONTEND_DIR.resolve()
ALLOWED_STATIC_EXTS = {
    ".html", ".css", ".js", ".mjs", ".svg", ".png", ".jpg", ".jpeg", ".webp", ".ico", ".json", ".txt", ".woff2"
}

mimetypes.add_type("application/javascript", ".js")
mimetypes.add_type("application/javascript", ".mjs")
mimetypes.add_type("image/svg+xml", ".svg")


def _extract_token(handler: BaseHTTPRequestHandler) -> str | None:
    auth_header = handler.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        tok = auth_header[7:].strip()
        if tok:
            return tok
    cookie_header = handler.headers.get("Cookie", "")
    if cookie_header:
        cookie = SimpleCookie()
        try:
            cookie.load(cookie_header)
            if config.COOKIE_NAME in cookie:
                return cookie[config.COOKIE_NAME].value
        except Exception:
            return None
    return None


class VectraGridHandler(BaseHTTPRequestHandler):
    server_version = "VectraGrid"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Minimal structured anonymized logging (avoid leaking PII/tokens)
        pass

    # ---- Helpers ----

    def _client_ip(self) -> str:
        forwarded = self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        if forwarded and config.TRUST_PROXY:
            return forwarded
        return self.client_address[0] if self.client_address else "unknown"

    def _ip_anon(self) -> str:
        return security.anonymize_ip(self._client_ip())

    def _apply_common_headers(self, content_type: str | None = None, extra: dict[str, str] | None = None) -> None:
        if content_type:
            self.send_header("Content-Type", content_type)
        for key, value in config.SECURITY_HEADERS.items():
            self.send_header(key, value)
        origin = self.headers.get("Origin", "").rstrip("/")
        if origin and origin in config.ALLOWED_ORIGINS:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-CSRF-Check")
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)

    def _send_json(
        self,
        payload: dict[str, Any] | list[Any],
        status: int = 200,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self._apply_common_headers("application/json; charset=utf-8", extra_headers)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_error_json(self, message: str, status: int, code: str = "ERROR", retry_after: int | None = None) -> None:
        extra = {"Retry-After": str(retry_after)} if retry_after else None
        self._send_json({"error": {"code": code, "message": message}}, status=status, extra_headers=extra)

    def _read_json_body(self) -> dict[str, Any] | None:
        raw_len = self.headers.get("Content-Length")
        if not raw_len:
            return {}
        try:
            length = int(raw_len)
        except ValueError:
            self._send_error_json("Invalid Content-Length header.", 400, "BAD_REQUEST")
            return None
        if length < 0 or length > config.MAX_BODY_BYTES:
            self._send_error_json("Payload exceeds maximum allowed size.", 413, "PAYLOAD_TOO_LARGE")
            return None
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            self._send_error_json("Invalid UTF-8 body.", 400, "BAD_REQUEST")
            return None
        # Threat signature inspection for SecOps telemetry
        hits = security.inspect_payload_threats(text)
        if hits:
            conn = db.get_conn()
            try:
                db.log_audit_event(
                    conn,
                    event_type="THREAT_PROBE_DETECTED",
                    severity="warning",
                    ip_anon=self._ip_anon(),
                    detail={"signatures": hits, "path": urlparse(self.path).path},
                )
                conn.commit()
            finally:
                conn.close()
        try:
            data = json.loads(text)
            if not isinstance(data, dict):
                self._send_error_json("JSON body must be an object.", 400, "BAD_REQUEST")
                return None
            return data
        except json.JSONDecodeError:
            self._send_error_json("Malformed JSON payload.", 400, "BAD_JSON")
            return None

    def _check_csrf_origin(self) -> bool:
        origin = self.headers.get("Origin", "").rstrip("/")
        if origin and origin not in config.ALLOWED_ORIGINS:
            self._send_error_json("Cross-origin request blocked by CSRF policy.", 403, "CSRF_ORIGIN_DENIED")
            return False
        if not self.headers.get("Authorization", "").startswith("Bearer "):
            cookie_header = self.headers.get("Cookie", "")
            if config.COOKIE_NAME in cookie_header and self.headers.get("X-CSRF-Check") != "1":
                self._send_error_json("Missing CSRF verification header.", 403, "CSRF_HEADER_REQUIRED")
                return False
        return True

    def _check_rate_limit(self, bucket: str, suffix: str = "") -> bool:
        limit, window = config.RATE_LIMITS[bucket]
        key = f"{bucket}:{self._client_ip()}:{suffix}"
        allowed, retry = security.rate_limiter.check(key, limit, window)
        if not allowed:
            conn = db.get_conn()
            try:
                db.log_audit_event(
                    conn,
                    event_type="RATE_LIMIT_TRIGGERED",
                    severity="warning",
                    ip_anon=self._ip_anon(),
                    detail={"bucket": bucket, "path": urlparse(self.path).path},
                )
                conn.commit()
            finally:
                conn.close()
            self._send_error_json(
                f"Rate limit exceeded for '{bucket}'. Retry in {retry}s.",
                429,
                "RATE_LIMITED",
                retry_after=retry,
            )
            return False
        return True

    def _set_session_cookie_header(self, token: str, max_age: int) -> str:
        parts = [
            f"{config.COOKIE_NAME}={token}",
            "Path=/",
            "HttpOnly",
            "SameSite=Lax",
            f"Max-Age={max_age}",
        ]
        if config.COOKIE_SECURE:
            parts.append("Secure")
        return "; ".join(parts)

    def _clear_session_cookie_header(self) -> str:
        parts = [
            f"{config.COOKIE_NAME}=",
            "Path=/",
            "HttpOnly",
            "SameSite=Lax",
            "Max-Age=0",
        ]
        if config.COOKIE_SECURE:
            parts.append("Secure")
        return "; ".join(parts)

    def _get_auth_user(self, conn: Any) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        token = _extract_token(self)
        if not token:
            return None, None
        payload = security.decode_access_token(token)
        if not payload:
            return None, None
        jti = str(payload.get("jti", ""))
        if not jti or db.is_token_revoked(conn, jti):
            return None, None
        row = conn.execute(
            "SELECT id, username, email_masked, role, current_level, xp, mfa_enabled, created_at FROM users WHERE id = ?",
            (payload.get("sub"),),
        ).fetchone()
        if not row:
            return None, None
        return dict(row), payload

    def _require_auth(self, conn: Any, roles: tuple[str, ...] | None = None) -> tuple[dict[str, Any], dict[str, Any]] | None:
        user, payload = self._get_auth_user(conn)
        if not user or not payload:
            self._send_error_json("Authentication required.", 401, "UNAUTHORIZED")
            return None
        if roles and user["role"] not in roles:
            db.log_audit_event(
                conn,
                event_type="RBAC_DENIED",
                severity="warning",
                actor_user_id=user["id"],
                ip_anon=self._ip_anon(),
                detail={"path": urlparse(self.path).path, "role": user["role"], "required": list(roles)},
            )
            conn.commit()
            self._send_error_json("Insufficient permissions.", 403, "FORBIDDEN")
            return None
        if roles and config.ENFORCE_STAFF_MFA and any(r in {"admin", "creator"} for r in roles):
            if not payload.get("mfa"):
                self._send_error_json("MFA verification required for staff operations.", 403, "MFA_REQUIRED")
                return None
        return user, payload

    # ---- HTTP Verb Dispatch ----

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(HTTPStatus.NO_CONTENT)
        self._apply_common_headers()
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        qs = parse_qs(parsed.query)

        if path == "/openapi.json":
            self._send_json(OPENAPI_SPEC)
            return

        if path.startswith("/api/"):
            if not self._check_rate_limit("api"):
                return
            self._route_api_get(path, qs)
            return

        self._serve_static(path)

    def do_POST(self) -> None:  # noqa: N802
        if not self._check_csrf_origin():
            return
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/")
        if not path.startswith("/api/"):
            self._send_error_json("Method not allowed.", 405, "METHOD_NOT_ALLOWED")
            return
        self._route_api_post(path)

    def do_PUT(self) -> None:  # noqa: N802
        if not self._check_csrf_origin():
            return
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/")
        m = re.match(r"^/api/v1/modules/([a-z0-9\-]+)/writeup$", path)
        if m:
            if not self._check_rate_limit("api"):
                return
            self._handle_save_writeup(m.group(1))
            return
        self._send_error_json("Route not found.", 404, "NOT_FOUND")

    def do_DELETE(self) -> None:  # noqa: N802
        if not self._check_csrf_origin():
            return
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/")
        if not self._check_rate_limit("api"):
            return
        m = re.match(r"^/api/v1/sessions/([a-zA-Z0-9\-]+)$", path)
        if m:
            self._handle_stop_session(m.group(1))
            return
        if path == "/api/v1/users/me":
            self._handle_delete_me()
            return
        self._send_error_json("Route not found.", 404, "NOT_FOUND")

    # ---- GET Routes ----

    def _route_api_get(self, path: str, qs: dict[str, list[str]]) -> None:
        if path == "/api/v1/health":
            self._send_json(
                {
                    "status": "ok",
                    "service": "VectraGrid Control Plane",
                    "brand": "CyberAnonymat",
                    "version": __version__,
                    "environment": config.ENVIRONMENT,
                    "hardening": {
                        "csp": "strict-self",
                        "kdf": "scrypt",
                        "mfa": "totp-rfc6238",
                        "flag_mode": "session-hmac-sha256",
                        "egress_policy": "DENY_ALL",
                    },
                }
            )
            return

        if path == "/api/v1/auth/me":
            conn = db.get_conn()
            try:
                user, payload = self._get_auth_user(conn)
                if not user or not payload:
                    self._send_json({"authenticated": False, "user": None})
                    return
                self._send_json(
                    {
                        "authenticated": True,
                        "mfa_verified": bool(payload.get("mfa", False)),
                        "staff_mfa_recommended": user["role"] in {"admin", "creator"} and not user["mfa_enabled"],
                        "user": user,
                    }
                )
            finally:
                conn.close()
            return

        if path == "/api/v1/catalog":
            self._handle_catalog(qs)
            return

        m = re.match(r"^/api/v1/modules/([a-z0-9\-]+)$", path)
        if m:
            self._handle_module_detail(m.group(1))
            return

        if path == "/api/v1/standards":
            self._handle_standards(qs)
            return

        if path == "/api/v1/users/me/progress":
            self._handle_progress()
            return

        if path == "/api/v1/users/me/export":
            self._handle_export_me()
            return

        m_cert = re.match(r"^/api/v1/certificates/verify/([A-Za-z0-9\-]+)$", path)
        if m_cert:
            self._handle_verify_certificate(m_cert.group(1))
            return

        if path == "/api/v1/admin/overview":
            self._handle_admin_overview()
            return

        if path == "/api/v1/admin/audit":
            self._handle_admin_audit()
            return

        # Scan detection for excessive 404 probes
        hits = security.rate_limiter.record_404(self._client_ip())
        if hits in {15, 30, 60}:
            conn = db.get_conn()
            try:
                db.log_audit_event(
                    conn,
                    event_type="SCAN_DETECTED",
                    severity="warning",
                    ip_anon=self._ip_anon(),
                    detail={"hits_60s": hits, "last_path": path},
                )
                conn.commit()
            finally:
                conn.close()
        self._send_error_json("API endpoint not found.", 404, "NOT_FOUND")

    # ---- POST Routes ----

    def _route_api_post(self, path: str) -> None:
        if path == "/api/v1/auth/register":
            if not self._check_rate_limit("auth", "register"):
                return
            self._handle_register()
            return
        if path == "/api/v1/auth/login":
            if not self._check_rate_limit("auth", "login"):
                return
            self._handle_login()
            return
        if path == "/api/v1/auth/logout":
            self._handle_logout()
            return
        if path == "/api/v1/auth/mfa/setup":
            if not self._check_rate_limit("auth", "mfa_setup"):
                return
            self._handle_mfa_setup()
            return
        if path == "/api/v1/auth/mfa/enable":
            if not self._check_rate_limit("auth", "mfa_enable"):
                return
            self._handle_mfa_enable()
            return

        m_start = re.match(r"^/api/v1/labs/([a-z0-9\-]+)/sessions$", path)
        if m_start:
            if not self._check_rate_limit("api"):
                return
            self._handle_start_session(m_start.group(1))
            return

        m_exec = re.match(r"^/api/v1/sessions/([a-zA-Z0-9\-]+)/exec$", path)
        if m_exec:
            if not self._check_rate_limit("terminal"):
                return
            self._handle_exec_terminal(m_exec.group(1))
            return

        m_sub = re.match(r"^/api/v1/labs/([a-z0-9\-]+)/submissions$", path)
        if m_sub:
            if not self._check_rate_limit("submit", m_sub.group(1)):
                return
            self._handle_submission(m_sub.group(1))
            return

        if path == "/api/v1/studio/modules":
            if not self._check_rate_limit("api"):
                return
            self._handle_studio_create_module()
            return

        if path == "/api/v1/admin/kill-switch":
            if not self._check_rate_limit("api"):
                return
            self._handle_kill_switch()
            return

        if path == "/api/v1/admin/standards/ingest":
            if not self._check_rate_limit("api"):
                return
            self._handle_admin_ingest()
            return

        self._send_error_json("API endpoint not found.", 404, "NOT_FOUND")

    # ---- Auth & MFA Handlers ----

    def _handle_register(self) -> None:
        data = self._read_json_body()
        if data is None:
            return
        username = str(data.get("username", "")).strip()
        email = str(data.get("email", "")).strip()
        password = str(data.get("password", ""))

        if not security.validate_username(username):
            self._send_error_json("Username must be 3-32 alphanumeric chars (-, _ allowed).", 400, "INVALID_USERNAME")
            return
        if not security.validate_email(email):
            self._send_error_json("Invalid email address.", 400, "INVALID_EMAIL")
            return
        ok_pw, reason = security.validate_password_strength(password)
        if not ok_pw:
            self._send_error_json(reason, 400, "WEAK_PASSWORD")
            return

        email_h = security.hash_email(email)
        now = db.iso_now()
        user_id = str(uuid.uuid4())
        conn = db.get_conn()
        try:
            exists = conn.execute(
                "SELECT id FROM users WHERE username = ? OR email_hash = ?",
                (username, email_h),
            ).fetchone()
            if exists:
                self._send_error_json("Account already exists.", 409, "ACCOUNT_EXISTS")
                return
            conn.execute(
                """
                INSERT INTO users (
                    id, username, email_hash, email_masked, password_hash,
                    role, current_level, xp, mfa_enabled, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 'learner', 'beginner', 0, 0, ?, ?)
                """,
                (user_id, username, email_h, security.mask_email(email), security.hash_password(password), now, now),
            )
            db.log_audit_event(
                conn,
                event_type="USER_REGISTERED",
                severity="info",
                actor_user_id=user_id,
                ip_anon=self._ip_anon(),
                detail={"username": username, "role": "learner"},
            )
            conn.commit()
            token, _, _ = security.create_access_token(user_id, "learner", mfa_verified=False)
            self._send_json(
                {
                    "user": {
                        "id": user_id,
                        "username": username,
                        "email_masked": security.mask_email(email),
                        "role": "learner",
                        "current_level": "beginner",
                        "xp": 0,
                        "mfa_enabled": 0,
                    },
                    "token": token,
                },
                status=201,
                extra_headers={"Set-Cookie": self._set_session_cookie_header(token, config.ACCESS_TOKEN_TTL_SEC)},
            )
        finally:
            conn.close()

    def _handle_login(self) -> None:
        data = self._read_json_body()
        if data is None:
            return
        identifier = str(data.get("identifier") or data.get("username") or data.get("email") or "").strip()
        password = str(data.get("password", ""))
        totp_code = str(data.get("totp_code", "")).strip()

        if not identifier or not password:
            self._send_error_json("Identifier and password are required.", 400, "MISSING_CREDENTIALS")
            return

        lock_key = f"{self._client_ip()}:{identifier.lower()}"
        if security.rate_limiter.is_locked_out(lock_key):
            self._send_error_json("Account temporarily locked due to failed attempts. Try later.", 423, "LOCKED_OUT")
            return

        conn = db.get_conn()
        try:
            if "@" in identifier:
                email_h = security.hash_email(identifier)
                user = conn.execute("SELECT * FROM users WHERE email_hash = ?", (email_h,)).fetchone()
            else:
                user = conn.execute("SELECT * FROM users WHERE username = ?", (identifier,)).fetchone()

            if not user or not security.verify_password(password, user["password_hash"]):
                attempts = security.rate_limiter.record_login_failure(lock_key)
                db.log_audit_event(
                    conn,
                    event_type="LOGIN_FAILED",
                    severity="warning" if attempts >= 3 else "info",
                    actor_user_id=user["id"] if user else None,
                    ip_anon=self._ip_anon(),
                    detail={"attempts": attempts},
                )
                conn.commit()
                self._send_error_json("Invalid credentials.", 401, "INVALID_CREDENTIALS")
                return

            mfa_verified = False
            if user["mfa_enabled"] and user["mfa_secret"]:
                if not totp_code:
                    self._send_json(
                        {"mfa_required": True, "message": "Enter your 6-digit TOTP authenticator code."},
                        status=200,
                    )
                    return
                ok_totp = security.verify_totp(user["mfa_secret"], totp_code)
                if not ok_totp:
                    # Check one-time recovery codes
                    recovery_hashes: list[str] = json.loads(user["recovery_hashes"] or "[]")
                    cand_hash = security.hash_artifact(totp_code.upper())
                    if cand_hash in recovery_hashes:
                        recovery_hashes.remove(cand_hash)
                        conn.execute(
                            "UPDATE users SET recovery_hashes = ?, updated_at = ? WHERE id = ?",
                            (json.dumps(recovery_hashes), db.iso_now(), user["id"]),
                        )
                        mfa_verified = True
                    else:
                        security.rate_limiter.record_login_failure(lock_key)
                        db.log_audit_event(
                            conn,
                            event_type="MFA_FAILED",
                            severity="warning",
                            actor_user_id=user["id"],
                            ip_anon=self._ip_anon(),
                        )
                        conn.commit()
                        self._send_error_json("Invalid MFA code.", 401, "INVALID_MFA")
                        return
                else:
                    mfa_verified = True

            security.rate_limiter.clear_login_failures(lock_key)
            token, _, _ = security.create_access_token(user["id"], user["role"], mfa_verified=mfa_verified)
            db.log_audit_event(
                conn,
                event_type="LOGIN_SUCCESS",
                severity="info",
                actor_user_id=user["id"],
                ip_anon=self._ip_anon(),
                detail={"mfa_verified": mfa_verified, "role": user["role"]},
            )
            conn.commit()

            safe_user = {
                "id": user["id"],
                "username": user["username"],
                "email_masked": user["email_masked"],
                "role": user["role"],
                "current_level": user["current_level"],
                "xp": user["xp"],
                "mfa_enabled": user["mfa_enabled"],
            }
            self._send_json(
                {
                    "user": safe_user,
                    "token": token,
                    "mfa_verified": mfa_verified,
                    "staff_mfa_recommended": user["role"] in {"admin", "creator"} and not user["mfa_enabled"],
                },
                extra_headers={"Set-Cookie": self._set_session_cookie_header(token, config.ACCESS_TOKEN_TTL_SEC)},
            )
        finally:
            conn.close()

    def _handle_logout(self) -> None:
        token = _extract_token(self)
        if token:
            payload = security.decode_access_token(token)
            if payload and payload.get("jti"):
                conn = db.get_conn()
                try:
                    db.revoke_token(conn, str(payload["jti"]), int(payload.get("exp", 0)))
                finally:
                    conn.close()
        self._send_json(
            {"status": "logged_out"},
            extra_headers={"Set-Cookie": self._clear_session_cookie_header()},
        )

    def _handle_mfa_setup(self) -> None:
        conn = db.get_conn()
        try:
            auth = self._require_auth(conn)
            if not auth:
                return
            user, _ = auth
            secret = security.generate_totp_secret()
            recovery = security.generate_recovery_codes(6)
            recovery_hashes = [security.hash_artifact(code) for code in recovery]
            conn.execute(
                "UPDATE users SET mfa_secret = ?, recovery_hashes = ?, updated_at = ? WHERE id = ?",
                (secret, json.dumps(recovery_hashes), db.iso_now(), user["id"]),
            )
            conn.commit()
            self._send_json(
                {
                    "secret": secret,
                    "otpauth_uri": security.build_otpauth_uri(secret, user["username"]),
                    "recovery_codes": recovery,
                    "note": "Verify a 6-digit TOTP code at /api/v1/auth/mfa/enable to activate MFA.",
                }
            )
        finally:
            conn.close()

    def _handle_mfa_enable(self) -> None:
        data = self._read_json_body()
        if data is None:
            return
        code = str(data.get("totp_code", "")).strip()
        conn = db.get_conn()
        try:
            auth = self._require_auth(conn)
            if not auth:
                return
            user, _ = auth
            row = conn.execute("SELECT mfa_secret FROM users WHERE id = ?", (user["id"],)).fetchone()
            if not row or not row["mfa_secret"]:
                self._send_error_json("Call /api/v1/auth/mfa/setup first.", 400, "MFA_NOT_INITIALIZED")
                return
            if not security.verify_totp(row["mfa_secret"], code):
                self._send_error_json("Invalid TOTP code.", 400, "INVALID_MFA_CODE")
                return
            conn.execute(
                "UPDATE users SET mfa_enabled = 1, updated_at = ? WHERE id = ?",
                (db.iso_now(), user["id"]),
            )
            db.log_audit_event(
                conn,
                event_type="MFA_ENABLED",
                severity="info",
                actor_user_id=user["id"],
                ip_anon=self._ip_anon(),
            )
            conn.commit()
            new_token, _, _ = security.create_access_token(user["id"], user["role"], mfa_verified=True)
            self._send_json(
                {"mfa_enabled": True, "token": new_token},
                extra_headers={"Set-Cookie": self._set_session_cookie_header(new_token, config.ACCESS_TOKEN_TTL_SEC)},
            )
        finally:
            conn.close()

    # ---- Catalog & Modules ----

    def _handle_catalog(self, qs: dict[str, list[str]]) -> None:
        domain = (qs.get("domain", [""])[0] or "").strip().lower()
        level = (qs.get("level", [""])[0] or "").strip().lower()
        kind = (qs.get("kind", [""])[0] or "").strip().lower()
        search = (qs.get("q", [""])[0] or "").strip().lower()[:80]

        clauses: list[str] = []
        params: list[Any] = []
        if domain in {"cyber", "netcom", "ai"}:
            clauses.append("domain = ?")
            params.append(domain)
        if level in config.LEVEL_ORDER:
            clauses.append("level_key = ?")
            params.append(level)
        if kind in {"theory", "lab", "ctf", "appsec"}:
            clauses.append("kind = ?")
            params.append(kind)
        if search:
            like = f"%{search}%"
            clauses.append("(LOWER(title_fr) LIKE ? OR LOWER(title_en) LIKE ? OR LOWER(standards_csv) LIKE ? OR LOWER(summary_fr) LIKE ?)")
            params.extend([like, like, like, like])

        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        conn = db.get_conn()
        try:
            user, _ = self._get_auth_user(conn)
            passed_ids: set[str] = set()
            unlocked_idx = 0
            if user:
                unlocked_idx = config.LEVEL_ORDER.index(user["current_level"])
                rows_p = conn.execute(
                    "SELECT DISTINCT module_id FROM submissions WHERE user_id = ? AND passed = 1",
                    (user["id"],),
                ).fetchall()
                passed_ids = {r["module_id"] for r in rows_p}

            rows = conn.execute(
                f"""
                SELECT id, domain, level_key, level_order, kind, title_fr, title_en,
                       summary_fr, summary_en, is_mandatory, is_critical, is_capstone,
                       xp_reward, estimated_min, standards_csv, image_digest
                FROM modules {where}
                ORDER BY level_order ASC, is_capstone ASC, kind DESC, id ASC
                """,
                params,
            ).fetchall()

            items = []
            for r in rows:
                lvl_idx = config.LEVEL_ORDER.index(r["level_key"])
                is_locked = bool(user and lvl_idx > unlocked_idx and user["role"] == "learner")
                items.append(
                    {
                        "id": r["id"],
                        "domain": r["domain"],
                        "level_key": r["level_key"],
                        "level_order": r["level_order"],
                        "kind": r["kind"],
                        "title_fr": r["title_fr"],
                        "title_en": r["title_en"],
                        "summary_fr": r["summary_fr"],
                        "summary_en": r["summary_en"],
                        "is_mandatory": bool(r["is_mandatory"]),
                        "is_critical": bool(r["is_critical"]),
                        "is_capstone": bool(r["is_capstone"]),
                        "xp_reward": r["xp_reward"],
                        "estimated_min": r["estimated_min"],
                        "standards": [s for s in r["standards_csv"].split(",") if s],
                        "image_digest": r["image_digest"],
                        "completed": r["id"] in passed_ids,
                        "locked": is_locked,
                    }
                )
            self._send_json({"count": len(items), "modules": items})
        finally:
            conn.close()

    def _handle_module_detail(self, module_id: str) -> None:
        if not security.MODULE_ID_RE.match(module_id):
            self._send_error_json("Invalid module identifier.", 400, "BAD_ID")
            return
        conn = db.get_conn()
        try:
            db.expire_stale_sessions(conn)
            r = conn.execute("SELECT * FROM modules WHERE id = ?", (module_id,)).fetchone()
            if not r:
                self._send_error_json("Module not found.", 404, "NOT_FOUND")
                return

            user, _ = self._get_auth_user(conn)
            completed = False
            locked = False
            active_session = None
            writeup = ""

            if user:
                lvl_idx = config.LEVEL_ORDER.index(r["level_key"])
                u_idx = config.LEVEL_ORDER.index(user["current_level"])
                locked = lvl_idx > u_idx and user["role"] == "learner"
                sub = conn.execute(
                    "SELECT id FROM submissions WHERE user_id = ? AND module_id = ? AND passed = 1 LIMIT 1",
                    (user["id"], module_id),
                ).fetchone()
                completed = sub is not None
                sess = conn.execute(
                    """
                    SELECT id, status, virtual_ip, egress_policy, expires_at, created_at
                    FROM lab_sessions
                    WHERE user_id = ? AND module_id = ? AND status = 'running'
                    ORDER BY created_at DESC LIMIT 1
                    """,
                    (user["id"], module_id),
                ).fetchone()
                if sess:
                    active_session = dict(sess)
                wp = conn.execute(
                    "SELECT content_md FROM writeups WHERE user_id = ? AND module_id = ?",
                    (user["id"], module_id),
                ).fetchone()
                if wp:
                    writeup = wp["content_md"]

            # Never expose quiz answer to client!
            quiz_public = None
            if r["quiz_json"]:
                raw_q = json.loads(r["quiz_json"])
                quiz_public = {
                    "question_fr": raw_q["question_fr"],
                    "question_en": raw_q["question_en"],
                    "options": raw_q["options"],
                }

            self._send_json(
                {
                    "module": {
                        "id": r["id"],
                        "domain": r["domain"],
                        "level_key": r["level_key"],
                        "level_order": r["level_order"],
                        "kind": r["kind"],
                        "title_fr": r["title_fr"],
                        "title_en": r["title_en"],
                        "summary_fr": r["summary_fr"],
                        "summary_en": r["summary_en"],
                        "lesson_fr": r["lesson_fr"],
                        "lesson_en": r["lesson_en"],
                        "objective_fr": r["objective_fr"],
                        "objective_en": r["objective_en"],
                        "hints_fr": json.loads(r["hints_fr"] or "[]"),
                        "hints_en": json.loads(r["hints_en"] or "[]"),
                        "quiz": quiz_public,
                        "is_mandatory": bool(r["is_mandatory"]),
                        "is_critical": bool(r["is_critical"]),
                        "is_capstone": bool(r["is_capstone"]),
                        "xp_reward": r["xp_reward"],
                        "estimated_min": r["estimated_min"],
                        "standards": [s for s in r["standards_csv"].split(",") if s],
                        "image_digest": r["image_digest"],
                        "completed": completed,
                        "locked": locked,
                    },
                    "active_session": active_session,
                    "writeup": writeup,
                }
            )
        finally:
            conn.close()

    # ---- Isolated Lab Sessions & Terminal ----

    def _handle_start_session(self, module_id: str) -> None:
        conn = db.get_conn()
        try:
            auth = self._require_auth(conn)
            if not auth:
                return
            user, _ = auth
            db.expire_stale_sessions(conn)

            mod = conn.execute("SELECT id, kind, level_key FROM modules WHERE id = ?", (module_id,)).fetchone()
            if not mod:
                self._send_error_json("Lab not found.", 404, "NOT_FOUND")
                return
            if mod["kind"] == "theory":
                self._send_error_json("Theory modules do not require a lab container.", 400, "NOT_A_LAB")
                return

            if user["role"] == "learner":
                if config.LEVEL_ORDER.index(mod["level_key"]) > config.LEVEL_ORDER.index(user["current_level"]):
                    self._send_error_json("Unlock the previous level first.", 403, "LEVEL_LOCKED")
                    return

            # Check existing running session for same lab
            existing = conn.execute(
                """
                SELECT id, status, virtual_ip, egress_policy, expires_at, created_at
                FROM lab_sessions
                WHERE user_id = ? AND module_id = ? AND status = 'running'
                LIMIT 1
                """,
                (user["id"], module_id),
            ).fetchone()
            if existing:
                self._send_json({"session": dict(existing), "reused": True})
                return

            # Enforce concurrency quota
            running_count = conn.execute(
                "SELECT COUNT(*) AS c FROM lab_sessions WHERE user_id = ? AND status = 'running'",
                (user["id"],),
            ).fetchone()["c"]
            if running_count >= config.MAX_CONCURRENT_LABS_PER_USER:
                self._send_error_json(
                    f"Quota reached: max {config.MAX_CONCURRENT_LABS_PER_USER} concurrent isolated labs.",
                    429,
                    "SESSION_QUOTA",
                )
                return

            session_id = str(uuid.uuid4())
            vip = db.allocate_virtual_ip(conn)
            now = db.iso_now()
            expires = db.make_session_expiry()
            conn.execute(
                """
                INSERT INTO lab_sessions (id, user_id, module_id, status, virtual_ip, egress_policy, expires_at, created_at)
                VALUES (?, ?, ?, 'running', ?, 'DENY_ALL', ?, ?)
                """,
                (session_id, user["id"], module_id, vip, expires, now),
            )
            db.log_audit_event(
                conn,
                event_type="LAB_SESSION_STARTED",
                severity="info",
                actor_user_id=user["id"],
                ip_anon=self._ip_anon(),
                detail={"module_id": module_id, "virtual_ip": vip, "egress": "DENY_ALL"},
            )
            conn.commit()
            self._send_json(
                {
                    "session": {
                        "id": session_id,
                        "module_id": module_id,
                        "status": "running",
                        "virtual_ip": vip,
                        "egress_policy": "DENY_ALL",
                        "expires_at": expires,
                        "created_at": now,
                        "quotas": {"cpu": "500m", "memory": "512Mi", "pids": 128, "rootfs": "read-only"},
                    }
                },
                status=201,
            )
        finally:
            conn.close()

    def _handle_stop_session(self, session_id: str) -> None:
        conn = db.get_conn()
        try:
            auth = self._require_auth(conn)
            if not auth:
                return
            user, _ = auth
            sess = conn.execute(
                "SELECT id, user_id, status FROM lab_sessions WHERE id = ?", (session_id,)
            ).fetchone()
            if not sess:
                self._send_error_json("Session not found.", 404, "NOT_FOUND")
                return
            # Prevent IDOR: only owner or admin can terminate
            if sess["user_id"] != user["id"] and user["role"] != "admin":
                self._send_error_json("Cannot stop another user's session.", 403, "FORBIDDEN")
                return
            conn.execute("UPDATE lab_sessions SET status = 'stopped' WHERE id = ?", (session_id,))
            db.log_audit_event(
                conn,
                event_type="LAB_SESSION_STOPPED",
                severity="info",
                actor_user_id=user["id"],
                ip_anon=self._ip_anon(),
                detail={"session_id": session_id},
            )
            conn.commit()
            self._send_json({"session_id": session_id, "status": "stopped"})
        finally:
            conn.close()

    def _handle_exec_terminal(self, session_id: str) -> None:
        data = self._read_json_body()
        if data is None:
            return
        cmd = str(data.get("command", ""))
        conn = db.get_conn()
        try:
            auth = self._require_auth(conn)
            if not auth:
                return
            user, _ = auth
            db.expire_stale_sessions(conn)
            sess = conn.execute(
                "SELECT id, user_id, module_id, status, virtual_ip FROM lab_sessions WHERE id = ?",
                (session_id,),
            ).fetchone()
            if not sess:
                self._send_error_json("Session not found.", 404, "NOT_FOUND")
                return
            if sess["user_id"] != user["id"]:
                self._send_error_json("Access denied to this isolated lab session.", 403, "FORBIDDEN")
                return
            if sess["status"] != "running":
                self._send_error_json("Lab session is no longer running.", 409, "SESSION_INACTIVE")
                return

            session_flag = security.derive_session_flag(user["id"], sess["module_id"], sess["id"])
            result = run_sandboxed_command(sess["module_id"], cmd, session_flag, sess["virtual_ip"])
            if result["blocked"]:
                db.log_audit_event(
                    conn,
                    event_type="SANDBOX_POLICY_BLOCK",
                    severity="warning",
                    actor_user_id=user["id"],
                    ip_anon=self._ip_anon(),
                    detail={"module_id": sess["module_id"], "command_preview": cmd[:64]},
                )
                conn.commit()
            self._send_json(
                {
                    "command": cmd,
                    "output": result["output"],
                    "blocked": result["blocked"],
                }
            )
        finally:
            conn.close()

    # ---- Server-Side Grading & Automatic LEVEL_UNLOCKED ----

    def _handle_submission(self, module_id: str) -> None:
        data = self._read_json_body()
        if data is None:
            return
        conn = db.get_conn()
        try:
            auth = self._require_auth(conn)
            if not auth:
                return
            user, _ = auth
            db.expire_stale_sessions(conn)

            mod = conn.execute("SELECT * FROM modules WHERE id = ?", (module_id,)).fetchone()
            if not mod:
                self._send_error_json("Module not found.", 404, "NOT_FOUND")
                return

            if user["role"] == "learner":
                if config.LEVEL_ORDER.index(mod["level_key"]) > config.LEVEL_ORDER.index(user["current_level"]):
                    self._send_error_json("Level is locked.", 403, "LEVEL_LOCKED")
                    return

            passed = False
            score = 0
            artifact_raw = ""
            session_id: str | None = None

            if mod["kind"] == "theory":
                answer = str(data.get("answer", "")).strip().lower()
                quiz = json.loads(mod["quiz_json"] or "{}")
                expected = str(quiz.get("answer", "")).strip().lower()
                artifact_raw = f"quiz:{answer}"
                if expected and answer == expected:
                    passed = True
                    score = 100
            else:
                flag = str(data.get("flag", "")).strip()
                if not flag:
                    self._send_error_json("Flag submission is required.", 400, "MISSING_FLAG")
                    return
                artifact_raw = flag
                sess = conn.execute(
                    """
                    SELECT id, status FROM lab_sessions
                    WHERE user_id = ? AND module_id = ? AND status = 'running'
                    ORDER BY created_at DESC LIMIT 1
                    """,
                    (user["id"], module_id),
                ).fetchone()
                if not sess:
                    self._send_error_json(
                        "Start an active isolated lab session before submitting its session-scoped flag.",
                        409,
                        "NO_ACTIVE_SESSION",
                    )
                    return
                session_id = sess["id"]
                expected_flag = security.derive_session_flag(user["id"], module_id, session_id)
                if security.verify_flag_constant_time(flag, expected_flag):
                    passed = True
                    score = 100

            with db.get_tx_lock():
                already_passed = conn.execute(
                    "SELECT 1 FROM submissions WHERE user_id = ? AND module_id = ? AND passed = 1 LIMIT 1",
                    (user["id"], module_id),
                ).fetchone() is not None

                sub_id = str(uuid.uuid4())
                conn.execute(
                    """
                    INSERT INTO submissions (id, user_id, module_id, session_id, artifact_hash, score, passed, evaluated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        sub_id,
                        user["id"],
                        module_id,
                        session_id,
                        security.hash_artifact(artifact_raw),
                        score,
                        1 if passed else 0,
                        db.iso_now(),
                    ),
                )

                xp_awarded = 0
                unlocked_event = None
                if passed:
                    if not already_passed:
                        xp_awarded = int(mod["xp_reward"])
                        conn.execute(
                            "UPDATE users SET xp = xp + ?, updated_at = ? WHERE id = ?",
                            (xp_awarded, db.iso_now(), user["id"]),
                        )
                    unlocked_event = db.evaluate_and_unlock_level(
                        conn, user["id"], sub_id, ip_anon=self._ip_anon()
                    )
                else:
                    db.log_audit_event(
                        conn,
                        event_type="SUBMISSION_FAILED",
                        severity="info",
                        actor_user_id=user["id"],
                        ip_anon=self._ip_anon(),
                        detail={"module_id": module_id},
                    )
                conn.commit()

            level_status = db.compute_level_status(conn, user["id"], mod["level_key"])
            self._send_json(
                {
                    "submission_id": sub_id,
                    "passed": passed,
                    "score": score,
                    "already_completed": already_passed,
                    "xp_awarded": xp_awarded,
                    "level_unlocked": unlocked_event,
                    "level_status": level_status,
                }
            )
        finally:
            conn.close()

    # ---- Writeups & Progress ----

    def _handle_save_writeup(self, module_id: str) -> None:
        data = self._read_json_body()
        if data is None:
            return
        content = str(data.get("content_md", ""))[:20000]
        conn = db.get_conn()
        try:
            auth = self._require_auth(conn)
            if not auth:
                return
            user, _ = auth
            if not conn.execute("SELECT 1 FROM modules WHERE id = ?", (module_id,)).fetchone():
                self._send_error_json("Module not found.", 404, "NOT_FOUND")
                return
            conn.execute(
                """
                INSERT INTO writeups (user_id, module_id, content_md, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(user_id, module_id) DO UPDATE SET
                    content_md = excluded.content_md,
                    updated_at = excluded.updated_at
                """,
                (user["id"], module_id, content, db.iso_now()),
            )
            conn.commit()
            self._send_json({"saved": True, "length": len(content)})
        finally:
            conn.close()

    def _handle_progress(self) -> None:
        conn = db.get_conn()
        try:
            auth = self._require_auth(conn)
            if not auth:
                return
            user, _ = auth
            db.expire_stale_sessions(conn)

            levels = [db.compute_level_status(conn, user["id"], lvl) for lvl in config.LEVEL_ORDER]
            domain_stats = {}
            for dom in ("cyber", "netcom", "ai"):
                tot = conn.execute("SELECT COUNT(*) AS c FROM modules WHERE domain = ?", (dom,)).fetchone()["c"]
                done = conn.execute(
                    """
                    SELECT COUNT(DISTINCT s.module_id) AS c
                    FROM submissions s
                    JOIN modules m ON m.id = s.module_id
                    WHERE s.user_id = ? AND s.passed = 1 AND m.domain = ?
                    """,
                    (user["id"], dom),
                ).fetchone()["c"]
                domain_stats[dom] = {"completed": done, "total": tot}

            unlocks = [
                dict(r)
                for r in conn.execute(
                    "SELECT from_level, to_level, certificate_code, unlocked_at FROM level_unlocks WHERE user_id = ? ORDER BY unlocked_at ASC",
                    (user["id"],),
                ).fetchall()
            ]
            active_sessions = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT ls.id, ls.module_id, m.title_fr, m.title_en, ls.virtual_ip, ls.egress_policy, ls.expires_at
                    FROM lab_sessions ls
                    JOIN modules m ON m.id = ls.module_id
                    WHERE ls.user_id = ? AND ls.status = 'running'
                    ORDER BY ls.created_at DESC
                    """,
                    (user["id"],),
                ).fetchall()
            ]
            self._send_json(
                {
                    "user": user,
                    "levels": levels,
                    "domains": domain_stats,
                    "unlocks": unlocks,
                    "active_sessions": active_sessions,
                }
            )
        finally:
            conn.close()

    def _handle_export_me(self) -> None:
        conn = db.get_conn()
        try:
            auth = self._require_auth(conn)
            if not auth:
                return
            user, _ = auth
            subs = [
                dict(r)
                for r in conn.execute(
                    "SELECT module_id, score, passed, evaluated_at FROM submissions WHERE user_id = ? ORDER BY evaluated_at DESC",
                    (user["id"],),
                ).fetchall()
            ]
            unlocks = [
                dict(r)
                for r in conn.execute(
                    "SELECT from_level, to_level, certificate_code, unlocked_at FROM level_unlocks WHERE user_id = ?",
                    (user["id"],),
                ).fetchall()
            ]
            writeups = [
                dict(r)
                for r in conn.execute(
                    "SELECT module_id, content_md, updated_at FROM writeups WHERE user_id = ?",
                    (user["id"],),
                ).fetchall()
            ]
            self._send_json(
                {
                    "gdpr_export_at": db.iso_now(),
                    "profile": user,
                    "submissions": subs,
                    "level_unlocks": unlocks,
                    "writeups": writeups,
                }
            )
        finally:
            conn.close()

    def _handle_delete_me(self) -> None:
        conn = db.get_conn()
        try:
            auth = self._require_auth(conn)
            if not auth:
                return
            user, _ = auth
            if user["role"] == "admin":
                self._send_error_json("Admin accounts cannot self-delete via this endpoint.", 403, "PROTECTED_ACCOUNT")
                return
            conn.execute("DELETE FROM users WHERE id = ?", (user["id"],))
            db.log_audit_event(
                conn,
                event_type="GDPR_ACCOUNT_DELETED",
                severity="info",
                actor_user_id=None,
                ip_anon=self._ip_anon(),
                detail={"role": user["role"]},
            )
            conn.commit()
            self._send_json(
                {"deleted": True},
                extra_headers={"Set-Cookie": self._clear_session_cookie_header()},
            )
        finally:
            conn.close()

    # ---- Standards & Certificates ----

    def _handle_standards(self, qs: dict[str, list[str]]) -> None:
        domain = (qs.get("domain", [""])[0] or "").strip().lower()
        source = (qs.get("source", [""])[0] or "").strip().upper()
        search = (qs.get("q", [""])[0] or "").strip().lower()[:80]
        clauses: list[str] = []
        params: list[Any] = []
        if domain in {"cyber", "netcom", "ai"}:
            clauses.append("domain = ?")
            params.append(domain)
        if source:
            clauses.append("source = ?")
            params.append(source)
        if search:
            like = f"%{search}%"
            clauses.append("(LOWER(external_id) LIKE ? OR LOWER(title) LIKE ? OR LOWER(summary_fr) LIKE ? OR LOWER(summary_en) LIKE ?)")
            params.extend([like, like, like, like])
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        conn = db.get_conn()
        try:
            rows = conn.execute(
                f"""
                SELECT source, external_id, domain, title, severity, summary_fr, summary_en, checksum, version, updated_at
                FROM standards_refs {where}
                ORDER BY domain ASC, source ASC, external_id ASC
                """,
                params,
            ).fetchall()
            self._send_json({"count": len(rows), "standards": [dict(r) for r in rows]})
        finally:
            conn.close()

    def _handle_verify_certificate(self, code: str) -> None:
        conn = db.get_conn()
        try:
            row = conn.execute(
                """
                SELECT lu.from_level, lu.to_level, lu.certificate_code, lu.unlocked_at, u.username
                FROM level_unlocks lu
                JOIN users u ON u.id = lu.user_id
                WHERE lu.certificate_code = ?
                """,
                (code.strip().upper(),),
            ).fetchone()
            if not row:
                self._send_json({"valid": False, "code": code}, status=404)
                return
            self._send_json({"valid": True, "certificate": dict(row)})
        finally:
            conn.close()

    # ---- Creator Studio ----

    def _handle_studio_create_module(self) -> None:
        data = self._read_json_body()
        if data is None:
            return
        conn = db.get_conn()
        try:
            auth = self._require_auth(conn, roles=("creator", "admin"))
            if not auth:
                return
            user, _ = auth
            mod_id = str(data.get("id", "")).strip().lower()
            domain = str(data.get("domain", "")).strip().lower()
            level_key = str(data.get("level_key", "")).strip().lower()
            kind = str(data.get("kind", "lab")).strip().lower()
            title_fr = str(data.get("title_fr", "")).strip()[:140]
            title_en = str(data.get("title_en", title_fr)).strip()[:140]
            summary_fr = str(data.get("summary_fr", "")).strip()[:400]
            summary_en = str(data.get("summary_en", summary_fr)).strip()[:400]
            standards = str(data.get("standards", "")).strip()[:200]

            if not security.MODULE_ID_RE.match(mod_id):
                self._send_error_json("Module ID must be lowercase alphanumeric with hyphens.", 400, "BAD_ID")
                return
            if domain not in {"cyber", "netcom", "ai"} or level_key not in config.LEVEL_ORDER or kind not in {"theory", "lab", "ctf", "appsec"}:
                self._send_error_json("Invalid domain, level_key, or kind.", 400, "INVALID_ENUM")
                return
            if not title_fr or not summary_fr:
                self._send_error_json("Title and summary are required.", 400, "MISSING_FIELDS")
                return

            if conn.execute("SELECT 1 FROM modules WHERE id = ?", (mod_id,)).fetchone():
                self._send_error_json("Module ID already exists.", 409, "DUPLICATE_ID")
                return

            lvl_order = config.LEVEL_ORDER.index(level_key) + 1
            conn.execute(
                """
                INSERT INTO modules (
                    id, domain, level_key, level_order, kind, title_fr, title_en,
                    summary_fr, summary_en, objective_fr, objective_en, is_mandatory,
                    xp_reward, estimated_min, standards_csv, image_digest, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 150, 20, ?, ?, ?)
                """,
                (
                    mod_id, domain, level_key, lvl_order, kind, title_fr, title_en,
                    summary_fr, summary_en, summary_fr, summary_en, standards,
                    "ghcr.io/cyberanonymat/vg-custom@sha256:pending", db.iso_now(),
                ),
            )
            db.log_audit_event(
                conn,
                event_type="MODULE_CREATED",
                severity="info",
                actor_user_id=user["id"],
                ip_anon=self._ip_anon(),
                detail={"module_id": mod_id, "domain": domain, "level": level_key},
            )
            conn.commit()
            self._send_json({"created": True, "id": mod_id}, status=201)
        finally:
            conn.close()

    # ---- SecOps Admin Control Center ----

    def _handle_admin_overview(self) -> None:
        conn = db.get_conn()
        try:
            auth = self._require_auth(conn, roles=("admin",))
            if not auth:
                return
            db.expire_stale_sessions(conn)
            users_count = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
            modules_count = conn.execute("SELECT COUNT(*) AS c FROM modules").fetchone()["c"]
            standards_count = conn.execute("SELECT COUNT(*) AS c FROM standards_refs").fetchone()["c"]
            running_sessions = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT ls.id, u.username, ls.module_id, ls.virtual_ip, ls.egress_policy, ls.expires_at
                    FROM lab_sessions ls JOIN users u ON u.id = ls.user_id
                    WHERE ls.status = 'running'
                    ORDER BY ls.created_at DESC
                    """
                ).fetchall()
            ]
            unlocks_count = conn.execute("SELECT COUNT(*) AS c FROM level_unlocks").fetchone()["c"]
            warnings_24h = conn.execute(
                "SELECT COUNT(*) AS c FROM audit_events WHERE severity IN ('warning', 'critical')"
            ).fetchone()["c"]
            events = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT event_type, severity, ip_anon, detail_json, created_at
                    FROM audit_events
                    ORDER BY created_at DESC LIMIT 40
                    """
                ).fetchall()
            ]
            self._send_json(
                {
                    "metrics": {
                        "users": users_count,
                        "modules": modules_count,
                        "standards": standards_count,
                        "running_labs": len(running_sessions),
                        "level_unlocks": unlocks_count,
                        "security_alerts": warnings_24h,
                    },
                    "running_sessions": running_sessions,
                    "audit_events": events,
                }
            )
        finally:
            conn.close()

    def _handle_admin_audit(self) -> None:
        conn = db.get_conn()
        try:
            auth = self._require_auth(conn, roles=("admin",))
            if not auth:
                return
            events = [
                dict(r)
                for r in conn.execute(
                    "SELECT event_type, severity, ip_anon, detail_json, created_at FROM audit_events ORDER BY created_at DESC LIMIT 100"
                ).fetchall()
            ]
            self._send_json({"events": events})
        finally:
            conn.close()

    def _handle_kill_switch(self) -> None:
        conn = db.get_conn()
        try:
            auth = self._require_auth(conn, roles=("admin",))
            if not auth:
                return
            user, _ = auth
            cur = conn.execute(
                "UPDATE lab_sessions SET status = 'killed' WHERE status = 'running'"
            )
            killed = cur.rowcount
            db.log_audit_event(
                conn,
                event_type="EMERGENCY_KILL_SWITCH",
                severity="critical",
                actor_user_id=user["id"],
                ip_anon=self._ip_anon(),
                detail={"sessions_killed": killed},
            )
            conn.commit()
            self._send_json({"kill_switch": "executed", "sessions_killed": killed})
        finally:
            conn.close()

    def _handle_admin_ingest(self) -> None:
        conn = db.get_conn()
        try:
            auth = self._require_auth(conn, roles=("admin",))
            if not auth:
                return
            user, _ = auth
            summary = ingest_standards_records(conn, STANDARDS_SEED, actor_user_id=user["id"], ip_anon=self._ip_anon())
            self._send_json({"ingestion": summary})
        finally:
            conn.close()

    # ---- Hardened Static SPA Server ----

    def _serve_static(self, raw_path: str) -> None:
        # Strict path normalization & traversal protection
        if "\x00" in raw_path or ".." in raw_path or "\\" in raw_path:
            self._send_error_json("Forbidden path.", 403, "PATH_TRAVERSAL_BLOCKED")
            return
        rel = raw_path.lstrip("/")
        if not rel or rel == "/":
            target = FRONTEND_ROOT / "index.html"
        else:
            candidate = (FRONTEND_ROOT / rel).resolve()
            public_root = (FRONTEND_ROOT / "public").resolve()
            public_candidate = (public_root / rel).resolve()
            try:
                candidate.relative_to(FRONTEND_ROOT)
                public_candidate.relative_to(public_root)
            except ValueError:
                self._send_error_json("Forbidden path.", 403, "PATH_TRAVERSAL_BLOCKED")
                return
            if candidate.is_file() and candidate.suffix.lower() in ALLOWED_STATIC_EXTS:
                target = candidate
            elif public_candidate.is_file() and public_candidate.suffix.lower() in ALLOWED_STATIC_EXTS:
                target = public_candidate
            elif "." not in Path(rel).name:
                target = FRONTEND_ROOT / "index.html"
            else:
                self._send_error_json("Asset not found.", 404, "NOT_FOUND")
                return

        if not target.is_file():
            self._send_error_json("Frontend index missing.", 404, "NOT_FOUND")
            return

        content_type, _ = mimetypes.guess_type(str(target))
        content_type = content_type or "application/octet-stream"
        if content_type.startswith("text/") or content_type == "application/javascript":
            content_type += "; charset=utf-8"

        data = target.read_bytes()
        self.send_response(HTTPStatus.OK)
        self._apply_common_headers(content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def run_server() -> None:
    db.init_db(seed_demo_users=True)
    server = ThreadingHTTPServer((config.HOST, config.PORT), VectraGridHandler)
    server.daemon_threads = True

    def _shutdown(signum: int, frame: Any) -> None:  # noqa: ARG001
        server.shutdown()

    signal.signal(signal.SIGINT, _shutdown)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _shutdown)

    print(
        f"[VectraGrid v{__version__}] Control Plane running on http://{config.HOST}:{config.PORT} "
        f"(env={config.ENVIRONMENT}, egress_policy=DENY_ALL, csp=strict-self)",
        flush=True,
    )
    server.serve_forever()


if __name__ == "__main__":
    run_server()
