"""Idempotent open-standards ingestion worker with SHA-256 checksum & version history.

Normalizes references from:
- MITRE ATT&CK, CWE, CVE (educational), OWASP Top 10/ASVS, NIST SP 800
- IETF RFCs, 3GPP 5G/NR pedagogical summaries
- MITRE ATLAS, OWASP Top 10 for LLM Applications
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any


def compute_record_checksum(record: dict[str, Any]) -> str:
    canonical = json.dumps(record, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def ingest_standards_records(
    conn: sqlite3.Connection,
    records: list[dict[str, Any]],
    actor_user_id: str | None = None,
    ip_anon: str = "system",
) -> dict[str, int]:
    """Upserts standards idempotently, bumping version only when checksum changes."""
    from backend.db import log_audit_event

    inserted = 0
    updated = 0
    unchanged = 0
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")

    for rec in records:
        checksum = compute_record_checksum(rec)
        existing = conn.execute(
            "SELECT id, checksum, version FROM standards_refs WHERE source = ? AND external_id = ?",
            (rec["source"], rec["external_id"]),
        ).fetchone()

        raw_json = json.dumps(rec, ensure_ascii=False)
        if existing is None:
            conn.execute(
                """
                INSERT INTO standards_refs (
                    id, source, external_id, domain, title, severity,
                    summary_fr, summary_en, checksum, version, raw_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                """,
                (
                    str(uuid.uuid4()),
                    rec["source"],
                    rec["external_id"],
                    rec["domain"],
                    rec["title"],
                    rec["severity"],
                    rec["summary_fr"],
                    rec["summary_en"],
                    checksum,
                    raw_json,
                    now,
                ),
            )
            inserted += 1
        elif existing["checksum"] != checksum:
            conn.execute(
                """
                UPDATE standards_refs
                SET domain = ?, title = ?, severity = ?, summary_fr = ?, summary_en = ?,
                    checksum = ?, version = ?, raw_json = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    rec["domain"],
                    rec["title"],
                    rec["severity"],
                    rec["summary_fr"],
                    rec["summary_en"],
                    checksum,
                    int(existing["version"]) + 1,
                    raw_json,
                    now,
                    existing["id"],
                ),
            )
            updated += 1
        else:
            unchanged += 1

    log_audit_event(
        conn,
        event_type="STANDARDS_INGESTION",
        severity="info",
        actor_user_id=actor_user_id,
        ip_anon=ip_anon,
        detail={"inserted": inserted, "updated": updated, "unchanged": unchanged},
    )
    conn.commit()
    return {"inserted": inserted, "updated": updated, "unchanged": unchanged, "total": len(records)}
