"""OpenAPI 3.1.0 specification generator for VectraGrid Control Plane."""

from __future__ import annotations

from typing import Any

OPENAPI_SPEC: dict[str, Any] = {
    "openapi": "3.1.0",
    "info": {
        "title": "VectraGrid Control Plane API (by CyberAnonymat)",
        "version": "1.0.0",
        "description": (
            "Hardened universal learning platform API for Cybersecurity, Networks & Telecommunications, "
            "and Artificial Intelligence. Features server-side HMAC flag grading, RFC 6238 TOTP MFA, "
            "automatic LEVEL_UNLOCKED progression, and SecOps Kill-Switch."
        ),
    },
    "paths": {
        "/api/v1/health": {
            "get": {"summary": "Health & hardening posture check", "responses": {"200": {"description": "OK"}}}
        },
        "/api/v1/auth/register": {
            "post": {"summary": "Register learner account", "responses": {"201": {"description": "Created"}}}
        },
        "/api/v1/auth/login": {
            "post": {"summary": "Authenticate user (supports TOTP MFA)", "responses": {"200": {"description": "Authenticated"}}}
        },
        "/api/v1/auth/logout": {
            "post": {"summary": "Revoke token & clear HttpOnly cookie", "responses": {"200": {"description": "Logged out"}}}
        },
        "/api/v1/auth/mfa/setup": {
            "post": {"summary": "Generate TOTP RFC 6238 secret & recovery codes", "responses": {"200": {"description": "MFA secret generated"}}}
        },
        "/api/v1/auth/mfa/enable": {
            "post": {"summary": "Verify TOTP code and enable MFA", "responses": {"200": {"description": "MFA enabled"}}}
        },
        "/api/v1/catalog": {
            "get": {"summary": "Filterable curriculum catalog (domain, level, kind, q)", "responses": {"200": {"description": "Module list"}}}
        },
        "/api/v1/modules/{module_id}": {
            "get": {"summary": "Module/lab details, theory content & active session state", "responses": {"200": {"description": "Module details"}}}
        },
        "/api/v1/labs/{module_id}/sessions": {
            "post": {"summary": "Provision isolated lab session with dynamic virtual IP", "responses": {"201": {"description": "Session running"}}}
        },
        "/api/v1/sessions/{session_id}": {
            "delete": {"summary": "Terminate isolated lab session", "responses": {"200": {"description": "Session stopped"}}}
        },
        "/api/v1/sessions/{session_id}/exec": {
            "post": {"summary": "Execute command in deterministic sandboxed lab terminal", "responses": {"200": {"description": "Command output"}}}
        },
        "/api/v1/labs/{module_id}/submissions": {
            "post": {"summary": "Server-side grading (HMAC flag or quiz) + LEVEL_UNLOCKED", "responses": {"200": {"description": "Grading result"}}}
        },
        "/api/v1/modules/{module_id}/writeup": {
            "put": {"summary": "Save learner markdown writeup", "responses": {"200": {"description": "Saved"}}}
        },
        "/api/v1/users/me/progress": {
            "get": {"summary": "Learner progression matrix, XP, badges & certificates", "responses": {"200": {"description": "Progress report"}}}
        },
        "/api/v1/users/me/export": {
            "get": {"summary": "GDPR personal data export", "responses": {"200": {"description": "JSON export"}}}
        },
        "/api/v1/users/me": {
            "delete": {"summary": "GDPR account deletion", "responses": {"200": {"description": "Deleted"}}}
        },
        "/api/v1/standards": {
            "get": {"summary": "Search normalized international standards refs", "responses": {"200": {"description": "Standards list"}}}
        },
        "/api/v1/certificates/verify/{code}": {
            "get": {"summary": "Cryptographically verify issued VectraGrid certificate", "responses": {"200": {"description": "Verification status"}}}
        },
        "/api/v1/studio/modules": {
            "post": {"summary": "Create new curriculum module (creator/admin RBAC)", "responses": {"201": {"description": "Created"}}}
        },
        "/api/v1/admin/overview": {
            "get": {"summary": "SecOps dashboard metrics & audit feed (admin RBAC)", "responses": {"200": {"description": "Overview"}}}
        },
        "/api/v1/admin/kill-switch": {
            "post": {"summary": "Emergency terminate all running lab sessions (admin RBAC)", "responses": {"200": {"description": "Killed"}}}
        },
        "/api/v1/admin/standards/ingest": {
            "post": {"summary": "Run idempotent standards ingestion worker (admin RBAC)", "responses": {"200": {"description": "Summary"}}}
        },
    },
}
