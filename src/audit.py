"""SQLite audit logging for security triage decisions and human-in-the-loop reviews.

Uses Python's built-in ``sqlite3`` module. Database location defaults to
``data/audit_log.db`` and can be overridden via ``AUDIT_DB_PATH`` env var.
"""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_AUDIT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "audit_log.db"

_CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS triage_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_utc TEXT NOT NULL,
    case_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    model_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    is_certin_reportable INTEGER NOT NULL,
    schema_valid INTEGER NOT NULL,
    used_fallback INTEGER NOT NULL,
    fallback_reason TEXT,
    retry_count INTEGER NOT NULL DEFAULT 0,
    latency_ms REAL NOT NULL DEFAULT 0.0,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL NOT NULL DEFAULT 0.0,
    needs_human_review INTEGER NOT NULL DEFAULT 0,
    review_status TEXT NOT NULL DEFAULT 'PENDING',
    override_severity TEXT,
    reviewer_comment TEXT NOT NULL DEFAULT '',
    decision_json TEXT NOT NULL
)
"""


def get_audit_db_path(db_path: str | Path | None = None) -> Path:
    """Resolve the active SQLite audit DB path (supports AUDIT_DB_PATH override)."""
    if db_path is not None:
        return Path(db_path)
    env_path = os.getenv("AUDIT_DB_PATH", "").strip()
    return Path(env_path) if env_path else DEFAULT_AUDIT_DB_PATH


def _connect(db_path: str | Path | None = None) -> sqlite3.Connection:
    resolved = get_audit_db_path(db_path)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(resolved), timeout=10.0)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: str | Path | None = None) -> Path:
    """Create the SQLite database and ``triage_audit`` table if missing."""
    resolved = get_audit_db_path(db_path)
    conn = _connect(resolved)
    try:
        with conn:
            conn.execute(_CREATE_TABLE_SQL)
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_triage_audit_status ON triage_audit(review_status)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_triage_audit_fallback ON triage_audit(used_fallback)"
            )
    finally:
        conn.close()
    return resolved


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    data = dict(row)
    for bool_col in (
        "is_certin_reportable",
        "schema_valid",
        "used_fallback",
        "needs_human_review",
    ):
        data[bool_col] = bool(data.get(bool_col))
    return data


def log_decision(
    *,
    case_id: str,
    provider: str,
    model_id: str,
    severity: str,
    is_certin_reportable: bool,
    schema_valid: bool,
    used_fallback: bool,
    fallback_reason: str | None = None,
    retry_count: int = 0,
    latency_ms: float = 0.0,
    input_tokens: int = 0,
    output_tokens: int = 0,
    cost_usd: float = 0.0,
    needs_human_review: bool = False,
    review_status: str = "PENDING",
    override_severity: str | None = None,
    reviewer_comment: str = "",
    decision_json: str | dict[str, Any] = "{}",
    timestamp_utc: str | None = None,
    db_path: str | Path | None = None,
) -> int:
    """Insert a triage decision record into ``triage_audit`` and return its ID."""
    init_db(db_path)
    ts = timestamp_utc or datetime.now(timezone.utc).isoformat()
    payload_str = (
        decision_json
        if isinstance(decision_json, str)
        else json.dumps(decision_json, ensure_ascii=False)
    )

    conn = _connect(db_path)
    try:
        with conn:
            cur = conn.execute(
                """
                INSERT INTO triage_audit (
                    timestamp_utc,
                    case_id,
                    provider,
                    model_id,
                    severity,
                    is_certin_reportable,
                    schema_valid,
                    used_fallback,
                    fallback_reason,
                    retry_count,
                    latency_ms,
                    input_tokens,
                    output_tokens,
                    cost_usd,
                    needs_human_review,
                    review_status,
                    override_severity,
                    reviewer_comment,
                    decision_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    case_id,
                    provider,
                    model_id,
                    severity,
                    1 if is_certin_reportable else 0,
                    1 if schema_valid else 0,
                    1 if used_fallback else 0,
                    fallback_reason,
                    int(retry_count),
                    float(latency_ms),
                    int(input_tokens),
                    int(output_tokens),
                    float(cost_usd),
                    1 if needs_human_review else 0,
                    review_status,
                    override_severity,
                    reviewer_comment,
                    payload_str,
                ),
            )
            return int(cur.lastrowid or 0)
    finally:
        conn.close()


def get_audit_history(
    limit: int = 200,
    status_filter: str | None = None,
    db_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Fetch recent audit rows, optionally filtered by status or fallbacks only."""
    init_db(db_path)
    safe_limit = max(1, min(int(limit), 5000))
    filt = (status_filter or "").strip()

    conn = _connect(db_path)
    try:
        if not filt or filt.upper() == "ALL":
            rows = conn.execute(
                "SELECT * FROM triage_audit ORDER BY id DESC LIMIT ?",
                (safe_limit,),
            ).fetchall()
        elif filt.lower() in ("fallbacks only", "fallbacks_only", "fallback"):
            rows = conn.execute(
                "SELECT * FROM triage_audit WHERE used_fallback = 1 ORDER BY id DESC LIMIT ?",
                (safe_limit,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM triage_audit WHERE review_status = ? ORDER BY id DESC LIMIT ?",
                (filt.upper(), safe_limit),
            ).fetchall()
        return [_row_to_dict(r) for r in rows]
    finally:
        conn.close()


def get_decision_by_id(
    record_id: int,
    db_path: str | Path | None = None,
) -> dict[str, Any] | None:
    """Fetch a single audit row by primary key ID, or ``None`` if absent."""
    init_db(db_path)
    conn = _connect(db_path)
    try:
        row = conn.execute(
            "SELECT * FROM triage_audit WHERE id = ?",
            (int(record_id),),
        ).fetchone()
        return _row_to_dict(row) if row else None
    finally:
        conn.close()
