"""Human-in-the-loop review workflow (approve, override severity, comments).

Updates ``triage_audit`` rows safely using parameterized SQLite queries.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from src.audit import _connect, get_decision_by_id, init_db

ALLOWED_SEVERITIES: tuple[str, ...] = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


def approve_decision(
    record_id: int,
    comment: str = "",
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Mark an audited triage decision as ``APPROVED`` with optional comment."""
    init_db(db_path)
    existing = get_decision_by_id(record_id, db_path=db_path)
    if existing is None:
        raise LookupError(f"Audit record id={record_id} not found.")

    clean_comment = (comment or "").strip()
    conn = _connect(db_path)
    try:
        with conn:
            conn.execute(
                """
                UPDATE triage_audit
                SET review_status = 'APPROVED',
                    override_severity = NULL,
                    reviewer_comment = ?
                WHERE id = ?
                """,
                (clean_comment, int(record_id)),
            )
    finally:
        conn.close()

    updated = get_decision_by_id(record_id, db_path=db_path)
    assert updated is not None
    return updated


def override_decision(
    record_id: int,
    new_severity: str,
    comment: str,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Override an audited decision's severity and record a mandatory rationale."""
    sev = (new_severity or "").strip().upper()
    if sev not in ALLOWED_SEVERITIES:
        raise ValueError(
            f"Invalid severity {new_severity!r}. Must be one of: {', '.join(ALLOWED_SEVERITIES)}."
        )

    clean_comment = (comment or "").strip()
    if not clean_comment:
        raise ValueError("A non-empty reviewer comment is required when overriding a decision.")

    init_db(db_path)
    existing = get_decision_by_id(record_id, db_path=db_path)
    if existing is None:
        raise LookupError(f"Audit record id={record_id} not found.")

    conn = _connect(db_path)
    try:
        with conn:
            conn.execute(
                """
                UPDATE triage_audit
                SET review_status = 'OVERRIDDEN',
                    override_severity = ?,
                    reviewer_comment = ?
                WHERE id = ?
                """,
                (sev, clean_comment, int(record_id)),
            )
    finally:
        conn.close()

    updated = get_decision_by_id(record_id, db_path=db_path)
    assert updated is not None
    return updated
