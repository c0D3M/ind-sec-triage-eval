"""Append-only human-in-the-loop review workflow (approve, override, comments).

Every review decision appends a new immutable event to ``review_events`` via
``src.audit.append_review_event``. Previous reviewer identities, severities,
comments, and timestamps are never overwritten.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from src.audit import append_review_event, get_decision_by_id, init_db

ALLOWED_SEVERITIES: tuple[str, ...] = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


def approve_decision(
    audit_id: int,
    reviewer_id: str,
    comment: str = "",
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Append an ``APPROVED`` event preserving the current effective severity."""
    clean_reviewer = (reviewer_id or "").strip()
    if not clean_reviewer:
        raise ValueError("A non-empty reviewer_id is required to approve a decision.")

    init_db(db_path)
    existing = get_decision_by_id(audit_id, db_path=db_path)
    if existing is None:
        raise LookupError(f"Audit record id={audit_id} not found.")

    append_review_event(
        audit_id=int(audit_id),
        reviewer_id=clean_reviewer,
        new_status="APPROVED",
        new_severity=str(existing["current_severity"]),
        comment=(comment or "").strip(),
        db_path=db_path,
    )
    updated = get_decision_by_id(audit_id, db_path=db_path)
    assert updated is not None
    return updated


def override_decision(
    audit_id: int,
    new_severity: str,
    reviewer_id: str,
    comment: str,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Append an ``OVERRIDDEN`` event with validated severity and mandatory rationale."""
    clean_reviewer = (reviewer_id or "").strip()
    if not clean_reviewer:
        raise ValueError("A non-empty reviewer_id is required to override a decision.")

    sev = (new_severity or "").strip().upper()
    if sev not in ALLOWED_SEVERITIES:
        raise ValueError(
            f"Invalid severity {new_severity!r}. Must be one of: {', '.join(ALLOWED_SEVERITIES)}."
        )

    clean_comment = (comment or "").strip()
    if not clean_comment:
        raise ValueError("A non-empty reviewer comment is required when overriding a decision.")

    init_db(db_path)
    existing = get_decision_by_id(audit_id, db_path=db_path)
    if existing is None:
        raise LookupError(f"Audit record id={audit_id} not found.")

    append_review_event(
        audit_id=int(audit_id),
        reviewer_id=clean_reviewer,
        new_status="OVERRIDDEN",
        new_severity=sev,
        comment=clean_comment,
        db_path=db_path,
    )
    updated = get_decision_by_id(audit_id, db_path=db_path)
    assert updated is not None
    return updated
