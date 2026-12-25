"""Hardened SQLite WAL storage layer & transactional LEVEL_UNLOCKED engine."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from backend import config, security
from backend.curriculum import MODULES_SEED, STANDARDS_SEED

_TX_LOCK = threading.Lock()


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso_now() -> str:
    return utc_now().isoformat(timespec="seconds")


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(str(config.DB_PATH), timeout=10.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    return conn


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id              TEXT PRIMARY KEY,
    username        TEXT UNIQUE NOT NULL,
    email_hash      TEXT UNIQUE NOT NULL,
    email_masked    TEXT NOT NULL,
    password_hash   TEXT NOT NULL,
    role            TEXT NOT NULL CHECK (role IN ('learner', 'creator', 'admin')),
    current_level   TEXT NOT NULL DEFAULT 'beginner'
                    CHECK (current_level IN ('beginner', 'intermediate', 'advanced', 'expert')),
    xp              INTEGER NOT NULL DEFAULT 0,
    mfa_enabled     INTEGER NOT NULL DEFAULT 0,
    mfa_secret      TEXT,
    recovery_hashes TEXT NOT NULL DEFAULT '[]',
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS revoked_tokens (
    jti        TEXT PRIMARY KEY,
    expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS standards_refs (
    id          TEXT PRIMARY KEY,
    source      TEXT NOT NULL,
    external_id TEXT NOT NULL,
    domain      TEXT NOT NULL CHECK (domain IN ('cyber', 'netcom', 'ai')),
    title       TEXT NOT NULL,
    severity    TEXT NOT NULL,
    summary_fr  TEXT NOT NULL,
    summary_en  TEXT NOT NULL,
    checksum    TEXT NOT NULL,
    version     INTEGER NOT NULL DEFAULT 1,
    raw_json    TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    UNIQUE (source, external_id)
);

CREATE TABLE IF NOT EXISTS modules (
    id            TEXT PRIMARY KEY,
    domain        TEXT NOT NULL CHECK (domain IN ('cyber', 'netcom', 'ai')),
    level_key     TEXT NOT NULL CHECK (level_key IN ('beginner', 'intermediate', 'advanced', 'expert')),
    level_order   INTEGER NOT NULL,
    kind          TEXT NOT NULL CHECK (kind IN ('theory', 'lab', 'ctf', 'appsec')),
    title_fr      TEXT NOT NULL,
    title_en      TEXT NOT NULL,
    summary_fr    TEXT NOT NULL,
    summary_en    TEXT NOT NULL,
    lesson_fr     TEXT NOT NULL DEFAULT '',
    lesson_en     TEXT NOT NULL DEFAULT '',
    objective_fr  TEXT NOT NULL DEFAULT '',
    objective_en  TEXT NOT NULL DEFAULT '',
    hints_fr      TEXT NOT NULL DEFAULT '[]',
    hints_en      TEXT NOT NULL DEFAULT '[]',
    quiz_json     TEXT,
    is_mandatory  INTEGER NOT NULL DEFAULT 1,
    is_critical   INTEGER NOT NULL DEFAULT 0,
    is_capstone   INTEGER NOT NULL DEFAULT 0,
    passing_score INTEGER NOT NULL DEFAULT 100,
    xp_reward     INTEGER NOT NULL DEFAULT 100,
    estimated_min INTEGER NOT NULL DEFAULT 15,
    standards_csv TEXT NOT NULL DEFAULT '',
    image_digest  TEXT NOT NULL DEFAULT '',
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS lab_sessions (
    id            TEXT PRIMARY KEY,
    user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    module_id     TEXT NOT NULL REFERENCES modules(id) ON DELETE CASCADE,
    status        TEXT NOT NULL CHECK (status IN ('running', 'stopped', 'expired', 'killed')),
    virtual_ip    TEXT NOT NULL,
    egress_policy TEXT NOT NULL DEFAULT 'DENY_ALL',
    expires_at    TEXT NOT NULL,
    created_at    TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_lab_sessions_user_status ON lab_sessions(user_id, status);

CREATE TABLE IF NOT EXISTS submissions (
    id            TEXT PRIMARY KEY,
    user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    module_id     TEXT NOT NULL REFERENCES modules(id) ON DELETE CASCADE,
    session_id    TEXT REFERENCES lab_sessions(id) ON DELETE SET NULL,
    artifact_hash TEXT NOT NULL,
    score         INTEGER NOT NULL,
    passed        INTEGER NOT NULL,
    evaluated_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_submissions_user_module ON submissions(user_id, module_id, passed);

CREATE TABLE IF NOT EXISTS level_unlocks (
    id                    TEXT PRIMARY KEY,
    user_id               TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    from_level            TEXT NOT NULL,
    to_level              TEXT NOT NULL,
    certificate_code      TEXT UNIQUE NOT NULL,
    trigger_submission_id TEXT REFERENCES submissions(id) ON DELETE SET NULL,
    unlocked_at           TEXT NOT NULL,
    UNIQUE (user_id, from_level, to_level)
);

CREATE TABLE IF NOT EXISTS writeups (
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    module_id  TEXT NOT NULL REFERENCES modules(id) ON DELETE CASCADE,
    content_md TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    PRIMARY KEY (user_id, module_id)
);

CREATE TABLE IF NOT EXISTS audit_events (
    id            TEXT PRIMARY KEY,
    actor_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    event_type    TEXT NOT NULL,
    severity      TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
    ip_anon       TEXT NOT NULL,
    detail_json   TEXT NOT NULL DEFAULT '{}',
    created_at    TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_events_created ON audit_events(created_at DESC);
"""


def init_db(seed_demo_users: bool = True) -> None:
    from backend.ingestion import ingest_standards_records

    with _TX_LOCK:
        conn = get_conn()
        try:
            conn.executescript(SCHEMA_SQL)
            now = iso_now()

            # Idempotently seed modules & labs
            for m in MODULES_SEED:
                conn.execute(
                    """
                    INSERT INTO modules (
                        id, domain, level_key, level_order, kind, title_fr, title_en,
                        summary_fr, summary_en, lesson_fr, lesson_en, objective_fr, objective_en,
                        hints_fr, hints_en, quiz_json, is_mandatory, is_critical, is_capstone,
                        passing_score, xp_reward, estimated_min, standards_csv, image_digest, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        title_fr = excluded.title_fr,
                        title_en = excluded.title_en,
                        summary_fr = excluded.summary_fr,
                        summary_en = excluded.summary_en,
                        lesson_fr = excluded.lesson_fr,
                        lesson_en = excluded.lesson_en,
                        objective_fr = excluded.objective_fr,
                        objective_en = excluded.objective_en,
                        hints_fr = excluded.hints_fr,
                        hints_en = excluded.hints_en,
                        quiz_json = excluded.quiz_json,
                        standards_csv = excluded.standards_csv,
                        image_digest = excluded.image_digest
                    """,
                    (
                        m["id"],
                        m["domain"],
                        m["level_key"],
                        m["level_order"],
                        m["kind"],
                        m["title_fr"],
                        m["title_en"],
                        m["summary_fr"],
                        m["summary_en"],
                        m.get("lesson_fr", ""),
                        m.get("lesson_en", ""),
                        m.get("objective_fr", ""),
                        m.get("objective_en", ""),
                        json.dumps(m.get("hints_fr", [])),
                        json.dumps(m.get("hints_en", [])),
                        json.dumps(m["quiz"]) if m.get("quiz") else None,
                        1 if m.get("is_mandatory", True) else 0,
                        1 if m.get("is_critical", False) else 0,
                        1 if m.get("is_capstone", False) else 0,
                        m.get("passing_score", 100),
                        m.get("xp_reward", 100),
                        m.get("estimated_min", 15),
                        ",".join(m.get("standards", [])),
                        m.get("image_digest", ""),
                        now,
                    ),
                )
            conn.commit()

            # Idempotently ingest normalized standards
            ingest_standards_records(conn, STANDARDS_SEED, actor_user_id=None, ip_anon="system")

            # Seed demo learner/admin/creator only in non-production unless opted in via env
            allow_seed = seed_demo_users and (
                not config.IS_PRODUCTION or os.getenv("VG_SEED_DEMO", "false").lower() == "true"
            )
            if allow_seed:
                _seed_demo_accounts(conn, now)
        finally:
            conn.close()


def _seed_demo_accounts(conn: sqlite3.Connection, now: str) -> None:
    """Seeds safe local demo accounts (passwords sourced from env or strong local defaults)."""
    demo_accounts = [
        (
            "learner_demo",
            "learner@vectragrid.local",
            os.getenv("VG_DEMO_LEARNER_PASS", "Vectra!Learn2026"),
            "learner",
            0,
            None,
        ),
        (
            "creator_demo",
            "creator@vectragrid.local",
            os.getenv("VG_DEMO_CREATOR_PASS", "Vectra!Create2026"),
            "creator",
            0,
            None,
        ),
        (
            "admin_secops",
            "secops@vectragrid.local",
            os.getenv("VG_DEMO_ADMIN_PASS", "Vectra!SecOps2026"),
            "admin",
            0,
            None,
        ),
    ]
    for username, email, password, role, mfa_enabled, mfa_secret in demo_accounts:
        email_h = security.hash_email(email)
        exists = conn.execute(
            "SELECT id FROM users WHERE username = ? OR email_hash = ?",
            (username, email_h),
        ).fetchone()
        if exists:
            continue
        conn.execute(
            """
            INSERT INTO users (
                id, username, email_hash, email_masked, password_hash,
                role, current_level, xp, mfa_enabled, mfa_secret, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, 'beginner', 0, ?, ?, ?, ?)
            """,
            (
                str(uuid.uuid4()),
                username,
                email_h,
                security.mask_email(email),
                security.hash_password(password),
                role,
                mfa_enabled,
                mfa_secret,
                now,
                now,
            ),
        )
    conn.commit()


def log_audit_event(
    conn: sqlite3.Connection,
    event_type: str,
    severity: str = "info",
    actor_user_id: str | None = None,
    ip_anon: str = "anon",
    detail: dict[str, Any] | None = None,
) -> None:
    conn.execute(
        """
        INSERT INTO audit_events (id, actor_user_id, event_type, severity, ip_anon, detail_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            str(uuid.uuid4()),
            actor_user_id,
            event_type,
            severity if severity in {"info", "warning", "critical"} else "info",
            ip_anon,
            json.dumps(detail or {}, ensure_ascii=False),
            iso_now(),
        ),
    )


def revoke_token(conn: sqlite3.Connection, jti: str, exp: int) -> None:
    conn.execute(
        "INSERT OR REPLACE INTO revoked_tokens (jti, expires_at) VALUES (?, ?)",
        (jti, int(exp)),
    )
    # Opportunistic cleanup of expired entries
    conn.execute("DELETE FROM revoked_tokens WHERE expires_at < ?", (int(time.time()),))
    conn.commit()


def is_token_revoked(conn: sqlite3.Connection, jti: str) -> bool:
    row = conn.execute("SELECT 1 FROM revoked_tokens WHERE jti = ?", (jti,)).fetchone()
    return row is not None


def expire_stale_sessions(conn: sqlite3.Connection) -> int:
    now = iso_now()
    cur = conn.execute(
        "UPDATE lab_sessions SET status = 'expired' WHERE status = 'running' AND expires_at <= ?",
        (now,),
    )
    if cur.rowcount:
        conn.commit()
    return cur.rowcount


def compute_level_status(conn: sqlite3.Connection, user_id: str, level_key: str) -> dict[str, Any]:
    rows = conn.execute(
        """
        SELECT id, kind, is_mandatory, is_critical, is_capstone
        FROM modules
        WHERE level_key = ?
        """,
        (level_key,),
    ).fetchall()
    passed_rows = conn.execute(
        "SELECT DISTINCT module_id FROM submissions WHERE user_id = ? AND passed = 1",
        (user_id,),
    ).fetchall()
    passed_ids = {r["module_id"] for r in passed_rows}

    theory_total = [r["id"] for r in rows if r["kind"] == "theory" and r["is_mandatory"]]
    theory_done = [mid for mid in theory_total if mid in passed_ids]

    practical_total = [
        r["id"]
        for r in rows
        if r["kind"] != "theory" and r["is_mandatory"] and not r["is_capstone"]
    ]
    practical_done = [mid for mid in practical_total if mid in passed_ids]

    critical_total = [r["id"] for r in rows if r["is_critical"] and not r["is_capstone"]]
    critical_done = [mid for mid in critical_total if mid in passed_ids]

    capstone_total = [r["id"] for r in rows if r["is_capstone"]]
    capstone_done = [mid for mid in capstone_total if mid in passed_ids]

    theory_ok = len(theory_done) == len(theory_total)
    practical_ratio = (len(practical_done) / len(practical_total)) if practical_total else 1.0
    practical_ok = practical_ratio >= config.REQUIRED_PRACTICAL_RATIO
    critical_ok = len(critical_done) == len(critical_total)
    capstone_ok = len(capstone_done) == len(capstone_total)

    all_passed = len([r["id"] for r in rows if r["id"] in passed_ids])
    eligible = theory_ok and practical_ok and critical_ok and capstone_ok

    return {
        "level_key": level_key,
        "modules_total": len(rows),
        "modules_passed": all_passed,
        "theory_done": len(theory_done),
        "theory_total": len(theory_total),
        "theory_ok": theory_ok,
        "practical_done": len(practical_done),
        "practical_total": len(practical_total),
        "practical_ratio": round(practical_ratio * 100, 1),
        "practical_ok": practical_ok,
        "critical_done": len(critical_done),
        "critical_total": len(critical_total),
        "critical_ok": critical_ok,
        "capstone_done": len(capstone_done),
        "capstone_total": len(capstone_total),
        "capstone_ok": capstone_ok,
        "eligible_to_unlock": eligible,
    }


def evaluate_and_unlock_level(
    conn: sqlite3.Connection,
    user_id: str,
    trigger_submission_id: str,
    ip_anon: str = "anon",
) -> dict[str, Any] | None:
    """Transactional automatic level progression engine (PRD Section 4 / TRD Section 4)."""
    user = conn.execute(
        "SELECT id, current_level FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    if not user:
        return None

    current_level = user["current_level"]
    status = compute_level_status(conn, user_id, current_level)
    if not status["eligible_to_unlock"]:
        return None

    idx = config.LEVEL_ORDER.index(current_level)
    to_level = (
        config.LEVEL_ORDER[idx + 1] if idx + 1 < len(config.LEVEL_ORDER) else "expert_certified"
    )

    existing = conn.execute(
        "SELECT id FROM level_unlocks WHERE user_id = ? AND from_level = ? AND to_level = ?",
        (user_id, current_level, to_level),
    ).fetchone()
    if existing:
        return None

    now = iso_now()
    cert_code = security.sign_certificate(user_id, current_level, now)
    unlock_id = str(uuid.uuid4())
    conn.execute(
        """
        INSERT INTO level_unlocks (id, user_id, from_level, to_level, certificate_code, trigger_submission_id, unlocked_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (unlock_id, user_id, current_level, to_level, cert_code, trigger_submission_id, now),
    )

    if to_level in config.LEVEL_ORDER:
        conn.execute(
            "UPDATE users SET current_level = ?, updated_at = ? WHERE id = ?",
            (to_level, now, user_id),
        )

    event_payload = {
        "event": "LEVEL_UNLOCKED",
        "from_level": current_level,
        "to_level": to_level,
        "certificate_code": cert_code,
        "unlocked_at": now,
    }
    log_audit_event(
        conn,
        event_type="LEVEL_UNLOCKED",
        severity="info",
        actor_user_id=user_id,
        ip_anon=ip_anon,
        detail=event_payload,
    )
    return event_payload


def allocate_virtual_ip(conn: sqlite3.Connection) -> str:
    """Assigns a unique isolated virtual WireGuard IP inside 10.200.X.Y."""
    count_row = conn.execute("SELECT COUNT(*) AS c FROM lab_sessions").fetchone()
    idx = (int(count_row["c"]) % 60000) + 1
    third = 1 + (idx // 250) % 240
    fourth = 10 + (idx % 240)
    return f"10.200.{third}.{fourth}"


def make_session_expiry(ttl_sec: int | None = None) -> str:
    seconds = ttl_sec if ttl_sec is not None else config.LAB_SESSION_TTL_SEC
    return (utc_now() + timedelta(seconds=seconds)).isoformat(timespec="seconds")


def get_tx_lock() -> threading.Lock:
    return _TX_LOCK
