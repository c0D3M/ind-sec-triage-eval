"""Resilience, retry backoff, SQLite audit logging, and human review workflow tests."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from src.audit import get_audit_history, get_decision_by_id, init_db, log_decision
from src.llm_client import LLMCallError, call_triage_llm
from src.review import approve_decision, override_decision
from src.schemas import Severity
from src.triage_agent import TriageAgent

ROOT_DIR = Path(__file__).resolve().parent.parent


def _sample_alert() -> dict:
    with (ROOT_DIR / "data" / "alerts_eval.jsonl").open(encoding="utf-8") as f:
        for line in f:
            if line.strip():
                row = json.loads(line)
                if row["alert_id"] == "RETRO-BOM-01":
                    return row
    raise AssertionError("RETRO-BOM-01 not found")


def _valid_decision_json(severity: str = "HIGH") -> str:
    return json.dumps(
        {
            "alert_id": "CASE-001",
            "severity": severity,
            "is_true_positive": True,
            "is_certin_reportable": True,
            "reporting_deadline_hours": 6,
            "impacted_frameworks": ["CERT-In", "RBI"],
            "recommended_action": "CONTAIN",
            "summary": "Login from stale threat-intel watchlist IP detected.",
            "escalation_notes": "Revoke session and escalate within 6 hours.",
            "what_manual_triage_missed": "",
            "injection_detected": False,
            "deterministic_flags": [],
            "confidence": 0.92,
        }
    )


def test_retry_logic_retries_transient_errors_and_succeeds() -> None:
    calls = {"count": 0}

    class _RateLimitError(RuntimeError):
        status_code = 429

    class _FlakyMessages:
        def create(self, **kwargs):
            calls["count"] += 1
            if calls["count"] == 1:
                raise _RateLimitError("429 Too Many Requests")
            if calls["count"] == 2:
                raise TimeoutError("request timed out")
            return SimpleNamespace(
                stop_reason="end_turn",
                usage=SimpleNamespace(input_tokens=210, output_tokens=90),
                content=[SimpleNamespace(type="text", text=_valid_decision_json())],
            )

    raw, in_tok, out_tok, latency_ms, stop_reason, retry_count = call_triage_llm(
        "anthropic",
        "claude-sonnet-5-6",
        "sk-ant-test",
        "sys",
        "<untrusted_log>x</untrusted_log>",
        client=SimpleNamespace(messages=_FlakyMessages()),
        max_retries=3,
        backoff_base_seconds=0.001,
    )
    assert calls["count"] == 3
    assert retry_count == 2
    assert retry_count > 0
    assert (in_tok, out_tok, stop_reason) == (210, 90, "end_turn")
    assert latency_ms >= 0
    assert json.loads(raw)["severity"] == "HIGH"


def test_non_transient_errors_are_not_retried() -> None:
    calls = {"count": 0}

    class _AuthError(RuntimeError):
        status_code = 401

    class _BadClientMessages:
        def create(self, **kwargs):
            calls["count"] += 1
            raise _AuthError("401 Unauthorized: invalid API key")

    with pytest.raises(LLMCallError) as exc_info:
        call_triage_llm(
            "anthropic",
            "claude-sonnet-5-6",
            "sk-ant-bad",
            "sys",
            "<untrusted_log>x</untrusted_log>",
            client=SimpleNamespace(messages=_BadClientMessages()),
            max_retries=3,
            backoff_base_seconds=0.001,
        )
    assert calls["count"] == 1
    assert exc_info.value.retry_count == 0
    assert exc_info.value.is_transient is False


def test_exhausted_retries_and_malformed_json_trigger_safe_fallback(tmp_path: Path) -> None:
    db_file = tmp_path / "audit_fallback.db"
    alert = _sample_alert()

    # 1. Exhausted transient retries -> api_error fallback + needs_human_review=True
    class _Always503:
        status_code = 503

    class _DownMessages:
        def create(self, **kwargs):
            raise _Always503("503 service unavailable")

    agent = TriageAgent(
        mode="offline",
        provider="anthropic",
        model="claude-sonnet-5-6",
        max_retries=2,
        backoff_base_seconds=0.001,
        log_to_audit=True,
        audit_db_path=db_file,
    )
    agent.mode = "live"
    agent._client = SimpleNamespace(messages=_DownMessages())
    d_down, p_down = agent.triage_alert(alert, neutral_case_id="CASE-001")

    assert p_down["schema_valid"] is False
    assert p_down["used_fallback"] is True
    assert p_down["fallback_reason"] == "api_error"
    assert p_down["retry_count"] == 2
    assert p_down["needs_human_review"] is True
    assert d_down.severity in (Severity.HIGH, Severity.CRITICAL)
    assert p_down["audit_id"] is not None

    rec1 = get_decision_by_id(p_down["audit_id"], db_path=db_file)
    assert rec1 is not None
    assert rec1["schema_valid"] is False
    assert rec1["used_fallback"] is True
    assert rec1["retry_count"] == 2
    assert rec1["needs_human_review"] is True
    assert rec1["review_status"] == "PENDING"

    # 2. Malformed JSON -> json_parse_error fallback
    class _BadJsonMessages:
        def create(self, **kwargs):
            return SimpleNamespace(
                stop_reason="end_turn",
                usage=SimpleNamespace(input_tokens=150, output_tokens=30),
                content=[SimpleNamespace(type="text", text="NOT JSON AT ALL")],
            )

    agent._client = SimpleNamespace(messages=_BadJsonMessages())
    _, p_bad = agent.triage_alert(alert, neutral_case_id="CASE-002")
    assert p_bad["schema_valid"] is False
    assert p_bad["used_fallback"] is True
    assert p_bad["fallback_reason"] == "json_parse_error"
    assert p_bad["needs_human_review"] is True

    # 3. Pydantic validation failure -> pydantic_validation_error fallback
    class _BadSchemaMessages:
        def create(self, **kwargs):
            return SimpleNamespace(
                stop_reason="end_turn",
                usage=SimpleNamespace(input_tokens=150, output_tokens=30),
                content=[SimpleNamespace(type="text", text='{"severity": "NOPE"}')],
            )

    agent._client = SimpleNamespace(messages=_BadSchemaMessages())
    _, p_val = agent.triage_alert(alert, neutral_case_id="CASE-003")
    assert p_val["schema_valid"] is False
    assert p_val["used_fallback"] is True
    assert p_val["fallback_reason"] == "pydantic_validation_error"
    assert p_val["needs_human_review"] is True


def test_audit_persistence_and_filtering(tmp_path: Path) -> None:
    db_file = tmp_path / "audit_store.db"
    init_db(db_file)

    id1 = log_decision(
        case_id="CASE-A",
        provider="anthropic",
        model_id="claude-sonnet-5-6",
        severity="HIGH",
        is_certin_reportable=True,
        schema_valid=True,
        used_fallback=False,
        retry_count=1,
        latency_ms=420.5,
        input_tokens=300,
        output_tokens=120,
        cost_usd=0.0027,
        needs_human_review=True,
        decision_json={"alert_id": "CASE-A", "severity": "HIGH"},
        db_path=db_file,
    )
    id2 = log_decision(
        case_id="CASE-B",
        provider="openai",
        model_id="gpt-6.3-astra",
        severity="HIGH",
        is_certin_reportable=True,
        schema_valid=False,
        used_fallback=True,
        fallback_reason="json_parse_error",
        retry_count=0,
        latency_ms=310.0,
        input_tokens=200,
        output_tokens=40,
        cost_usd=0.0032,
        needs_human_review=True,
        decision_json={"alert_id": "CASE-B", "severity": "HIGH"},
        db_path=db_file,
    )

    fetched = get_decision_by_id(id1, db_path=db_file)
    assert fetched is not None
    assert fetched["case_id"] == "CASE-A"
    assert fetched["schema_valid"] is True
    assert fetched["used_fallback"] is False
    assert fetched["retry_count"] == 1
    assert fetched["review_status"] == "PENDING"

    all_rows = get_audit_history(limit=10, status_filter="All", db_path=db_file)
    assert [r["id"] for r in all_rows] == [id2, id1]

    fallbacks = get_audit_history(limit=10, status_filter="Fallbacks Only", db_path=db_file)
    assert [r["id"] for r in fallbacks] == [id2]


def test_review_approve_override_and_empty_comment_rejected(tmp_path: Path) -> None:
    db_file = tmp_path / "audit_review.db"
    id1 = log_decision(
        case_id="CASE-REV-1",
        provider="offline",
        model_id="offline-deterministic",
        severity="HIGH",
        is_certin_reportable=True,
        schema_valid=True,
        used_fallback=False,
        needs_human_review=True,
        decision_json={"alert_id": "CASE-REV-1", "severity": "HIGH"},
        db_path=db_file,
    )
    id2 = log_decision(
        case_id="CASE-REV-2",
        provider="offline",
        model_id="offline-deterministic",
        severity="CRITICAL",
        is_certin_reportable=True,
        schema_valid=True,
        used_fallback=False,
        needs_human_review=True,
        decision_json={"alert_id": "CASE-REV-2", "severity": "CRITICAL"},
        db_path=db_file,
    )

    # Approve decision
    approved = approve_decision(id1, comment="Verified with SOC lead.", db_path=db_file)
    assert approved["review_status"] == "APPROVED"
    assert approved["override_severity"] is None
    assert approved["reviewer_comment"] == "Verified with SOC lead."

    # Empty comment override must fail
    with pytest.raises(ValueError, match="comment"):
        override_decision(id2, "MEDIUM", "   ", db_path=db_file)

    # Invalid severity must fail
    with pytest.raises(ValueError, match="Invalid severity"):
        override_decision(id2, "EXTREME", "Valid comment", db_path=db_file)

    # Valid override succeeds
    overridden = override_decision(id2, "medium", "Controlled red-team test confirmed.", db_path=db_file)
    assert overridden["review_status"] == "OVERRIDDEN"
    assert overridden["override_severity"] == "MEDIUM"
    assert overridden["reviewer_comment"] == "Controlled red-team test confirmed."

    assert len(get_audit_history(status_filter="APPROVED", db_path=db_file)) == 1
    assert len(get_audit_history(status_filter="OVERRIDDEN", db_path=db_file)) == 1
    assert len(get_audit_history(status_filter="PENDING", db_path=db_file)) == 0
