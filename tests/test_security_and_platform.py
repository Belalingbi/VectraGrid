"""Comprehensive security & functional test suite for VectraGrid (zero external dependencies).

Run with:
    python -m unittest discover -s tests -v
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from backend import config, db, security
from backend.server import VectraGridHandler


class VectraGridSecurityAndPlatformTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmpdir = tempfile.TemporaryDirectory()
        cls._orig_db_path = config.DB_PATH
        config.DB_PATH = Path(cls._tmpdir.name) / "test_vectragrid.db"
        security.rate_limiter.reset_all()
        db.init_db(seed_demo_users=True)

        cls._server = ThreadingHTTPServer(("127.0.0.1", 0), VectraGridHandler)
        cls._port = cls._server.server_address[1]
        cls._base = f"http://127.0.0.1:{cls._port}"
        cls._thread = threading.Thread(target=cls._server.serve_forever, daemon=True)
        cls._thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._server.shutdown()
        cls._server.server_close()
        config.DB_PATH = cls._orig_db_path
        cls._tmpdir.cleanup()

    def setUp(self) -> None:
        security.rate_limiter.reset_all()

    def _request(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], dict | str]:
        url = f"{self._base}{path}"
        hdrs = dict(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                raw = resp.read().decode("utf-8")
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                try:
                    return resp.status, resp_headers, json.loads(raw)
                except json.JSONDecodeError:
                    return resp.status, resp_headers, raw
        except urllib.error.HTTPError as err:
            with err:
                raw = err.read().decode("utf-8")
                resp_headers = {k.lower(): v for k, v in err.headers.items()}
            try:
                return err.code, resp_headers, json.loads(raw)
            except json.JSONDecodeError:
                return err.code, resp_headers, raw

    # ---- 1. Security Headers, Health & OpenAPI ----

    def test_health_and_security_headers(self) -> None:
        status, headers, data = self._request("GET", "/api/v1/health")
        self.assertEqual(status, 200)
        self.assertEqual(data["status"], "ok")
        self.assertEqual(headers.get("x-frame-options"), "DENY")
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")
        self.assertIn("default-src 'self'", headers.get("content-security-policy", ""))
        self.assertEqual(headers.get("cross-origin-opener-policy"), "same-origin")

        status_oapi, _, spec = self._request("GET", "/openapi.json")
        self.assertEqual(status_oapi, 200)
        self.assertEqual(spec["openapi"], "3.1.0")

    # ---- 2. Path Traversal & CSRF Hardening ----

    def test_path_traversal_blocked(self) -> None:
        for bad_path in ("/../../etc/passwd", "/..%2f..%2fbackend/config.py", "/assets/..\\..\\config.py"):
            status, _, _ = self._request("GET", bad_path)
            self.assertIn(status, (403, 404))

    def test_static_logo_assets_served(self) -> None:
        for asset_path in ("/assets/logo-hero.jpeg", "/assets/vectragrid-icon.svg"):
            url = f"{self._base}{asset_path}"
            with urllib.request.urlopen(url, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                self.assertGreater(len(resp.read()), 100)

    def test_csrf_cross_origin_and_cookie_header_blocked(self) -> None:
        status, _, data = self._request(
            "POST",
            "/api/v1/auth/login",
            body={"identifier": "learner_demo", "password": "wrong"},
            headers={"Origin": "https://evil-attacker.example"},
        )
        self.assertEqual(status, 403)
        self.assertEqual(data["error"]["code"], "CSRF_ORIGIN_DENIED")

        # Cookie-authenticated POST without X-CSRF-Check: 1 must be blocked
        status2, _, data2 = self._request(
            "POST",
            "/api/v1/auth/logout",
            headers={"Cookie": f"{config.COOKIE_NAME}=dummy.token.value"},
        )
        self.assertEqual(status2, 403)
        self.assertEqual(data2["error"]["code"], "CSRF_HEADER_REQUIRED")

    # ---- 3. Cryptography, JWT & TOTP RFC 6238 ----

    def test_jwt_tampering_and_alg_none_rejected(self) -> None:
        tok, jti, exp = security.create_access_token("user-1", "learner", mfa_verified=False)
        payload = security.decode_access_token(tok)
        self.assertIsNotNone(payload)
        self.assertEqual(payload["sub"], "user-1")

        # Tamper payload
        parts = tok.split(".")
        tampered = f"{parts[0]}.{parts[1]}x.{parts[2]}"
        self.assertIsNone(security.decode_access_token(tampered))

        # alg: none attack
        import base64
        none_hdr = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').rstrip(b"=").decode()
        none_tok = f"{none_hdr}.{parts[1]}."
        self.assertIsNone(security.decode_access_token(none_tok))

    def test_totp_rfc6238_verification(self) -> None:
        secret = security.generate_totp_secret()
        counter = int(time.time()) // 30
        code = security.totp_at(secret, counter)
        self.assertTrue(security.verify_totp(secret, code))
        self.assertFalse(security.verify_totp(secret, "000000" if code != "000000" else "999999"))

    # ---- 4. Auth, Lockout, Token Revocation & RBAC ----

    def test_register_login_logout_revocation_and_rbac(self) -> None:
        # Weak password rejected
        status, _, _ = self._request(
            "POST",
            "/api/v1/auth/register",
            body={"username": "weakuser", "email": "weak@example.com", "password": "123"},
        )
        self.assertEqual(status, 400)

        # Strong registration succeeds
        status, _, reg = self._request(
            "POST",
            "/api/v1/auth/register",
            body={
                "username": "alice_sec",
                "email": "alice@vectragrid.local",
                "password": "Strong!Password2026",
            },
        )
        self.assertEqual(status, 201)
        token = reg["token"]
        auth_hdr = {"Authorization": f"Bearer {token}"}

        # Learner cannot access Admin Kill-Switch or Overview
        status_admin, _, err_admin = self._request("GET", "/api/v1/admin/overview", headers=auth_hdr)
        self.assertEqual(status_admin, 403)
        self.assertEqual(err_admin["error"]["code"], "FORBIDDEN")

        # Logout revokes JTI
        status_out, _, _ = self._request("POST", "/api/v1/auth/logout", headers=auth_hdr)
        self.assertEqual(status_out, 200)

        status_me, _, me_data = self._request("GET", "/api/v1/auth/me", headers=auth_hdr)
        self.assertEqual(status_me, 200)
        self.assertFalse(me_data["authenticated"])

    def test_brute_force_lockout(self) -> None:
        for _ in range(config.LOCKOUT_MAX_ATTEMPTS):
            status, _, _ = self._request(
                "POST",
                "/api/v1/auth/login",
                body={"identifier": "learner_demo", "password": "WrongPassword!99"},
            )
            self.assertEqual(status, 401)
        status_locked, _, data_locked = self._request(
            "POST",
            "/api/v1/auth/login",
            body={"identifier": "learner_demo", "password": "WrongPassword!99"},
        )
        self.assertEqual(status_locked, 423)
        self.assertEqual(data_locked["error"]["code"], "LOCKED_OUT")

    # ---- 5. Threat Probe Detection & Audit Trail ----

    def test_threat_probe_logged_for_secops(self) -> None:
        # Send SQLi probe in JSON body
        self._request(
            "POST",
            "/api/v1/auth/login",
            body={"identifier": "' OR '1'='1", "password": "Strong!Password2026"},
        )
        # Login as admin_secops to inspect audit events
        admin_pass = os.getenv("VG_DEMO_ADMIN_PASS", "Vectra!SecOps2026")
        status, _, login_data = self._request(
            "POST",
            "/api/v1/auth/login",
            body={"identifier": "admin_secops", "password": admin_pass},
        )
        self.assertEqual(status, 200)
        admin_hdr = {"Authorization": f"Bearer {login_data['token']}"}

        status_ov, _, ov = self._request("GET", "/api/v1/admin/overview", headers=admin_hdr)
        self.assertEqual(status_ov, 200)
        event_types = [e["event_type"] for e in ov["audit_events"]]
        self.assertIn("THREAT_PROBE_DETECTED", event_types)

    # ---- 6. Isolated Lab Session, Dynamic Anti-Cheat Flag & Kill-Switch ----

    def test_lab_session_anti_cheat_flag_and_kill_switch(self) -> None:
        learner_pass = os.getenv("VG_DEMO_LEARNER_PASS", "Vectra!Learn2026")
        st_l, _, l_data = self._request(
            "POST",
            "/api/v1/auth/login",
            body={"identifier": "learner_demo", "password": learner_pass},
        )
        self.assertEqual(st_l, 200)
        l_hdr = {"Authorization": f"Bearer {l_data['token']}"}

        # Start a beginner lab
        st_s, _, s_data = self._request("POST", "/api/v1/labs/m-beg-lab-recon/sessions", headers=l_hdr)
        self.assertIn(st_s, (200, 201))
        session_id = s_data["session"]["id"]
        self.assertEqual(s_data["session"]["egress_policy"], "DENY_ALL")

        # Execute command in sandboxed terminal
        st_exec, _, exec_data = self._request(
            "POST",
            f"/api/v1/sessions/{session_id}/exec",
            body={"command": "whoami"},
            headers=l_hdr,
        )
        self.assertEqual(st_exec, 200)
        self.assertIn("output", exec_data)

        # Anti-cheat: a forged/other-user flag must fail
        st_bad, _, bad_sub = self._request(
            "POST",
            "/api/v1/labs/m-beg-lab-recon/submissions",
            body={"flag": "VG{forged_flag_0000000000000000}"},
            headers=l_hdr,
        )
        self.assertEqual(st_bad, 200)
        self.assertFalse(bad_sub["passed"])

        # Correct session-scoped flag succeeds
        expected_flag = security.derive_session_flag(l_data["user"]["id"], "m-beg-lab-recon", session_id)
        st_ok, _, ok_sub = self._request(
            "POST",
            "/api/v1/labs/m-beg-lab-recon/submissions",
            body={"flag": expected_flag},
            headers=l_hdr,
        )
        self.assertEqual(st_ok, 200)
        self.assertTrue(ok_sub["passed"])

        # Admin Kill-Switch terminates any active sessions
        admin_pass = os.getenv("VG_DEMO_ADMIN_PASS", "Vectra!SecOps2026")
        _, _, a_data = self._request(
            "POST",
            "/api/v1/auth/login",
            body={"identifier": "admin_secops", "password": admin_pass},
        )
        a_hdr = {"Authorization": f"Bearer {a_data['token']}"}
        st_ks, _, ks_data = self._request("POST", "/api/v1/admin/kill-switch", headers=a_hdr)
        self.assertEqual(st_ks, 200)
        self.assertEqual(ks_data["kill_switch"], "executed")
        self.assertGreaterEqual(ks_data["sessions_killed"], 1)


if __name__ == "__main__":
    unittest.main()
