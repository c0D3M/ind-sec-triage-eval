"""Append-only SQLite audit logging for triage decisions and human review events.

Both ``triage_audit`` and ``review_events`` are strictly immutable at the database
layer via SQLite ``BEFORE UPDATE`` and ``BEFORE DELETE`` triggers. Every human
approval or override appends a new row to ``review_events`` so prior reviewer
identities, severities, comments, and timestamps can never be overwritten.
"""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.llm_client import redact_sensitive_text

DEFAULT_AUDIT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "audit_log.db"

_CREATE_TRIAGE_AUDIT_SQL = """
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

_CREATE_REVIEW_EVENTS_SQL = """
CREATE TABLE IF NOT EXISTS review_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_id INTEGER NOT NULL,
    timestamp_utc TEXT NOT NULL,
    reviewer_id TEXT NOT NULL,
    previous_status TEXT NOT NULL,
    new_status TEXT NOT NULL CHECK (new_status IN ('APPROVED', 'OVERRIDDEN')),
    previous_severity TEXT NOT NULL,
    new_severity TEXT NOT NULL,
    comment TEXT NOT NULL DEFAULT '',
    FOREIGN KEY (audit_id) REFERENCES triage_audit(id)
)
"""

_IMMUTABILITY_TRIGGERS_SQL = (
    """
    CREATE TRIGGER IF NOT EXISTS trg_triage_audit_no_update
    BEFORE UPDATE ON triage_audit
    BEGIN
        SELECT RAISE(ABORT, 'triage_audit is append-only; UPDATE is forbidden');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_triage_audit_no_delete
    BEFORE DELETE ON triage_audit
    BEGIN
        SELECT RAISE(ABORT, 'triage_audit is append-only; DELETE is forbidden');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_review_events_no_update
    BEFORE UPDATE ON review_events
    BEGIN
        SELECT RAISE(ABORT, 'review_events is append-only; UPDATE is forbidden');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_review_events_no_delete
    BEFORE DELETE ON review_events
    BEGIN
        SELECT RAISE(ABORT, 'review_events is append-only; DELETE is forbidden');
    END
    """,
)

_DEFAULT_STATUS_EXPR = (
    "COALESCE(lr.new_status, CASE WHEN ta.needs_human_review = 1 "
    "THEN 'PENDING' ELSE 'NO_REVIEW_REQUIRED' END)"
)

_DERIVED_AUDIT_SELECT = f"""
WITH latest_review AS (
    SELECT
        re.audit_id,
        re.new_status,
        re.new_severity,
        re.reviewer_id,
        re.timestamp_utc,
        re.comment,
        counts.review_count
    FROM review_events re
    INNER JOIN (
        SELECT audit_id, MAX(event_id) AS max_event_id, COUNT(*) AS review_count
        FROM review_events
        GROUP BY audit_id
    ) counts
      ON re.audit_id = counts.audit_id AND re.event_id = counts.max_event_id
)
SELECT
    ta.*,
    {_DEFAULT_STATUS_EXPR} AS current_status,
    COALESCE(lr.new_severity, ta.severity) AS current_severity,
    lr.reviewer_id AS latest_reviewer,
    lr.timestamp_utc AS latest_review_timestamp,
    COALESCE(lr.comment, '') AS latest_comment,
    COALESCE(lr.review_count, 0) AS review_count
FROM triage_audit ta
LEFT JOIN latest_review lr ON lr.audit_id = ta.id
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
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(db_path: str | Path | None = None) -> Path:
    """Create ``triage_audit``, ``review_events``, indexes, and immutability triggers."""
    resolved = get_audit_db_path(db_path)
    conn = _connect(resolved)
    try:
        with conn:
            conn.execute(_CREATE_TRIAGE_AUDIT_SQL)
            conn.execute(_CREATE_REVIEW_EVENTS_SQL)
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_triage_audit_fallback ON triage_audit(used_fallback)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_review_events_audit_id ON review_events(audit_id)"
            )
            for trigger_sql in _IMMUTABILITY_TRIGGERS_SQL:
                conn.execute(trigger_sql)
    finally:
        conn.close()
    return resolved


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    data = dict(row)
    if "is_certin_reportable" in data:
        raw_rep = data.get("is_certin_reportable")
        if raw_rep is None or raw_rep == -1:
            data["is_certin_reportable"] = None
        else:
            data["is_certin_reportable"] = bool(raw_rep)
    for bool_col in (
        "schema_valid",
        "used_fallback",
        "needs_human_review",
    ):
        if bool_col in data:
            data[bool_col] = bool(data.get(bool_col))
    if "current_status" in data:
        # Mirror derived latest state onto legacy aliases for compatibility
        data["review_status"] = data["current_status"]
        data["override_severity"] = (
            data["current_severity"] if data["current_status"] == "OVERRIDDEN" else None
        )
        data["reviewer_comment"] = data.get("latest_comment", "")
    return data


def _sanitise_json_value(value: Any) -> Any:
    """Recursively redact sensitive tokens inside decision_json string leaves."""
    if isinstance(value, str):
        return redact_sensitive_text(value, max_len=2000)
    if isinstance(value, list):
        return [_sanitise_json_value(item) for item in value]
    if isinstance(value, dict):
        return {k: _sanitise_json_value(v) for k, v in value.items()}
    return value


def log_decision(
    *,
    case_id: str,
    provider: str,
    model_id: str,
    severity: str,
    is_certin_reportable: bool | None,
    schema_valid: bool,
    used_fallback: bool,
    fallback_reason: str | None = None,
    retry_count: int = 0,
    latency_ms: float = 0.0,
    input_tokens: int = 0,
    output_tokens: int = 0,
    cost_usd: float = 0.0,
    needs_human_review: bool = False,
    review_status: str | None = None,
    override_severity: str | None = None,
    reviewer_comment: str = "",
    decision_json: str | dict[str, Any] = "{}",
    timestamp_utc: str | None = None,
    db_path: str | Path | None = None,
) -> int:
    """Insert an immutable triage decision row into ``triage_audit`` and return its ID."""
    init_db(db_path)
    ts = timestamp_utc or datetime.now(timezone.utc).isoformat()
    safe_fallback_reason = (
        redact_sensitive_text(fallback_reason, max_len=160)
        if fallback_reason is not None
        else None
    )
    if isinstance(decision_json, str):
        try:
            parsed = json.loads(decision_json)
            payload_str = json.dumps(_sanitise_json_value(parsed), ensure_ascii=False)
        except Exception:
            payload_str = redact_sensitive_text(decision_json, max_len=2000)
    else:
        payload_str = json.dumps(_sanitise_json_value(decision_json), ensure_ascii=False)

    if review_status is None or (review_status == "PENDING" and not needs_human_review):
        initial_status = "PENDING" if needs_human_review else "NO_REVIEW_REQUIRED"
    else:
        initial_status = str(review_status).strip().upper()

    safe_comment = redact_sensitive_text(reviewer_comment, max_len=500) if reviewer_comment else ""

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
                    -1 if is_certin_reportable is None else (1 if is_certin_reportable else 0),
                    1 if schema_valid else 0,
                    1 if used_fallback else 0,
                    safe_fallback_reason,
                    int(retry_count),
                    float(latency_ms),
                    int(input_tokens),
                    int(output_tokens),
                    float(cost_usd),
                    1 if needs_human_review else 0,
                    initial_status,
                    override_severity,
                    safe_comment,
                    payload_str,
                ),
            )
            return int(cur.lastrowid or 0)
    finally:
        conn.close()


def append_review_event(
    audit_id: int,
    reviewer_id: str,
    new_status: str,
    new_severity: str,
    comment: str = "",
    *,
    timestamp_utc: str | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Append an immutable human review event linked to ``triage_audit(id)``."""
    clean_reviewer = (reviewer_id or "").strip()
    if not clean_reviewer:
        raise ValueError("A non-empty reviewer_id is required.")

    clean_status = (new_status or "").strip().upper()
    if clean_status not in ("APPROVED", "OVERRIDDEN"):
        raise ValueError("new_status must be 'APPROVED' or 'OVERRIDDEN'.")

    clean_severity = (new_severity or "").strip().upper()
    clean_comment = (comment or "").strip()
    ts = timestamp_utc or datetime.now(timezone.utc).isoformat()

    init_db(db_path)
    conn = _connect(db_path)
    try:
        with conn:
            current = conn.execute(
                f"{_DERIVED_AUDIT_SELECT} WHERE ta.id = ?",
                (int(audit_id),),
            ).fetchone()
            if current is None:
                raise LookupError(f"Audit record id={audit_id} not found.")

            prev_status = str(current["current_status"])
            prev_severity = str(current["current_severity"])

            cur = conn.execute(
                """
                INSERT INTO review_events (
                    audit_id,
                    timestamp_utc,
                    reviewer_id,
                    previous_status,
                    new_status,
                    previous_severity,
                    new_severity,
                    comment
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    int(audit_id),
                    ts,
                    clean_reviewer,
                    prev_status,
                    clean_status,
                    prev_severity,
                    clean_severity,
                    clean_comment,
                ),
            )
            event_row = conn.execute(
                "SELECT * FROM review_events WHERE event_id = ?",
                (int(cur.lastrowid or 0),),
            ).fetchone()
            return dict(event_row)
    finally:
        conn.close()


def get_review_history(
    audit_id: int,
    db_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Return all immutable review events for ``audit_id`` in chronological order."""
    init_db(db_path)
    conn = _connect(db_path)
    try:
        rows = conn.execute(
            "SELECT * FROM review_events WHERE audit_id = ? ORDER BY event_id ASC",
            (int(audit_id),),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_audit_history(
    limit: int = 200,
    status_filter: str | None = None,
    db_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Fetch recent audit rows joined with their latest derived review state."""
    init_db(db_path)
    safe_limit = max(1, min(int(limit), 5000))
    filt = (status_filter or "").strip()

    conn = _connect(db_path)
    try:
        if not filt or filt.upper() == "ALL":
            rows = conn.execute(
                f"{_DERIVED_AUDIT_SELECT} ORDER BY ta.id DESC LIMIT ?",
                (safe_limit,),
            ).fetchall()
        elif filt.lower() in ("fallbacks only", "fallbacks_only", "fallback"):
            rows = conn.execute(
                f"{_DERIVED_AUDIT_SELECT} WHERE ta.used_fallback = 1 ORDER BY ta.id DESC LIMIT ?",
                (safe_limit,),
            ).fetchall()
        else:
            rows = conn.execute(
                f"{_DERIVED_AUDIT_SELECT} WHERE {_DEFAULT_STATUS_EXPR} = ? ORDER BY ta.id DESC LIMIT ?",
                (filt.upper(), safe_limit),
            ).fetchall()
        return [_row_to_dict(r) for r in rows]
    finally:
        conn.close()


def get_decision_by_id(
    record_id: int,
    db_path: str | Path | None = None,
) -> dict[str, Any] | None:
    """Fetch a single audit row with derived latest review state, or ``None``."""
    init_db(db_path)
    conn = _connect(db_path)
    try:
        row = conn.execute(
            f"{_DERIVED_AUDIT_SELECT} WHERE ta.id = ?",
            (int(record_id),),
        ).fetchone()
        return _row_to_dict(row) if row else None
    finally:
        conn.close()
