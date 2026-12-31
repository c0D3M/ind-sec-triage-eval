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

    # Missing/blank reviewer_id must fail
    with pytest.raises(ValueError, match="reviewer_id"):
        approve_decision(id1, "   ", comment="Looks good", db_path=db_file)
    with pytest.raises(ValueError, match="reviewer_id"):
        override_decision(id2, "MEDIUM", "", "Valid comment", db_path=db_file)

    # Approve decision
    approved = approve_decision(id1, "alice@soc", comment="Verified with SOC lead.", db_path=db_file)
    assert approved["current_status"] == "APPROVED"
    assert approved["review_status"] == "APPROVED"
    assert approved["latest_reviewer"] == "alice@soc"
    assert approved["override_severity"] is None
    assert approved["reviewer_comment"] == "Verified with SOC lead."
    assert approved["review_count"] == 1

    # Empty comment override must fail
    with pytest.raises(ValueError, match="comment"):
        override_decision(id2, "MEDIUM", "bob@soc", "   ", db_path=db_file)

    # Invalid severity must fail
    with pytest.raises(ValueError, match="Invalid severity"):
        override_decision(id2, "EXTREME", "bob@soc", "Valid comment", db_path=db_file)

    # Valid override succeeds
    overridden = override_decision(id2, "medium", "bob@soc", "Controlled red-team test confirmed.", db_path=db_file)
    assert overridden["current_status"] == "OVERRIDDEN"
    assert overridden["current_severity"] == "MEDIUM"
    assert overridden["review_status"] == "OVERRIDDEN"
    assert overridden["override_severity"] == "MEDIUM"
    assert overridden["latest_reviewer"] == "bob@soc"
    assert overridden["reviewer_comment"] == "Controlled red-team test confirmed."
    assert overridden["review_count"] == 1

    assert len(get_audit_history(status_filter="APPROVED", db_path=db_file)) == 1
    assert len(get_audit_history(status_filter="OVERRIDDEN", db_path=db_file)) == 1
    assert len(get_audit_history(status_filter="PENDING", db_path=db_file)) == 0


def test_append_only_review_events_and_db_triggers(tmp_path: Path) -> None:
    import sqlite3

    from src.audit import get_review_history

    db_file = tmp_path / "immutable_audit.db"
    audit_id = log_decision(
        case_id="CASE-IMM-1",
        provider="anthropic",
        model_id="claude-sonnet-5-6",
        severity="MEDIUM",
        is_certin_reportable=True,
        schema_valid=True,
        used_fallback=False,
        needs_human_review=True,
        decision_json={"alert_id": "CASE-IMM-1", "severity": "MEDIUM"},
        db_path=db_file,
    )

    # PENDING -> OVERRIDDEN (alice, HIGH, "escalating") -> APPROVED (bob, HIGH, "confirmed")
    override_decision(audit_id, "HIGH", "alice", "escalating", db_path=db_file)
    approve_decision(audit_id, "bob", comment="confirmed", db_path=db_file)

    events = get_review_history(audit_id, db_path=db_file)
    assert len(events) == 2

    ev1, ev2 = events
    assert ev1["previous_status"] == "PENDING"
    assert ev1["new_status"] == "OVERRIDDEN"
    assert ev1["previous_severity"] == "MEDIUM"
    assert ev1["new_severity"] == "HIGH"
    assert ev1["reviewer_id"] == "alice"
    assert ev1["comment"] == "escalating"
    assert ev1["timestamp_utc"]

    assert ev2["previous_status"] == "OVERRIDDEN"
    assert ev2["new_status"] == "APPROVED"
    assert ev2["previous_severity"] == "HIGH"
    assert ev2["new_severity"] == "HIGH"
    assert ev2["reviewer_id"] == "bob"
    assert ev2["comment"] == "confirmed"
    assert ev2["timestamp_utc"]

    # Derived audit row reflects latest state & total review count
    rows = get_audit_history(db_path=db_file)
    assert len(rows) == 1
    assert rows[0]["current_status"] == "APPROVED"
    assert rows[0]["current_severity"] == "HIGH"
    assert rows[0]["severity"] == "MEDIUM"  # Original triage_audit severity untouched!
    assert rows[0]["latest_reviewer"] == "bob"
    assert rows[0]["review_count"] == 2

    # Direct UPDATE / DELETE on review_events AND triage_audit MUST raise sqlite3.IntegrityError
    conn = sqlite3.connect(str(db_file))
    try:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE review_events SET comment = 'tampered' WHERE event_id = ?", (ev1["event_id"],))
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("DELETE FROM review_events WHERE event_id = ?", (ev1["event_id"],))
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE triage_audit SET severity = 'LOW' WHERE id = ?", (audit_id,))
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("DELETE FROM triage_audit WHERE id = ?", (audit_id,))
    finally:
        conn.close()


def test_eval_all_fallback_run_returns_none_model_metrics(tmp_path: Path, monkeypatch) -> None:
    from src.evaluate import build_three_column_comparison, run_evaluation
    from src.schemas import TriageAction, TriageDecision
    from src.triage_agent import TriageAgent

    dataset = tmp_path / "mini_eval.jsonl"
    alerts = [_sample_alert(), dict(_sample_alert(), alert_id="RETRO-TEST-02", split="holdout", holdout=True)]
    dataset.write_text("\n".join(json.dumps(a) for a in alerts), encoding="utf-8")

    def _always_fallback(self, alert, neutral_case_id=None):
        decision = TriageDecision(
            alert_id=alert["alert_id"],
            severity=Severity.HIGH,
            is_true_positive=True,
            is_certin_reportable=True,
            reporting_deadline_hours=6,
            impacted_frameworks=["CERT-In", "RBI"],
            recommended_action=TriageAction.ESCALATE,
            summary="API error fallback escalated to human SOC review.",
            escalation_notes="Fallback triggered.",
            confidence=0.5,
            model_id="gpt-6.3-astra",
            mode="live",
        )
        pre = {
            "flags": ["LLM_FALLBACK:api_error"],
            "schema_valid": False,
            "used_fallback": True,
            "fallback_reason": "api_error",
            "retry_count": 3,
            "needs_human_review": True,
        }
        return decision, pre

    monkeypatch.setattr(TriageAgent, "triage_alert", _always_fallback)
    payload = run_evaluation(
        mode="offline",
        dataset_path=dataset,
        write_output=False,
    )

    mm = payload["model_metrics"]
    fm = payload["fallback_metrics"]
    sc = payload["system_coverage"]
    assert mm["model_evaluated_count"] == 0
    assert mm["accuracy"] is None
    assert mm["precision"] is None
    assert mm["recall"] is None
    assert mm["f1"] is None
    assert mm["tp"] == 0 and mm["fp"] == 0 and mm["fn"] == 0 and mm["tn"] == 0
    assert fm["fallback_count"] == 2
    assert fm["fallback_rate"] == 1.0
    assert fm["fallback_breakdown"] == {"api_error": 2}
    assert sc["total_cases"] == 2
    assert sc["manual_review_routed_by_fallback"] == 2
    assert sc["end_to_end_safe_escalation_rate"] == 1.0
    assert all(r["outcome"] == "FALLBACK" for r in payload["results"])

    # 3-column UI table must render "N/A" (never "0%" or "100%")
    table = build_three_column_comparison(payload, payload)
    live_col = next(k for k in table[0].keys() if k.startswith("Live LLM"))
    for metric_name in ("Model Accuracy", "Precision", "Recall", "F1", "False negatives"):
        row = next(r for r in table if r["Metric"] == metric_name)
        assert row[live_col] == "N/A"


def test_eval_mixed_run_excludes_fallbacks_from_model_metrics(tmp_path: Path, monkeypatch) -> None:
    from src.evaluate import run_evaluation
    from src.schemas import TriageAction, TriageDecision
    from src.triage_agent import TriageAgent

    base = _sample_alert()
    c_tp = dict(base, alert_id="CASE-TP")
    c_fb = dict(base, alert_id="CASE-FB")
    c_fn = dict(base, alert_id="CASE-FN")
    dataset = tmp_path / "mixed_eval.jsonl"
    dataset.write_text("\n".join(json.dumps(a) for a in (c_tp, c_fb, c_fn)), encoding="utf-8")

    def _mixed_triage(self, alert, neutral_case_id=None):
        aid = alert["alert_id"]
        if aid == "CASE-TP":
            d = TriageDecision(
                alert_id=aid,
                severity=Severity.HIGH,
                is_true_positive=True,
                is_certin_reportable=True,
                reporting_deadline_hours=6,
                impacted_frameworks=["CERT-In", "RBI"],
                recommended_action=TriageAction.CONTAIN,
                summary="True positive detected by model cleanly.",
                escalation_notes="Escalate.",
                confidence=0.95,
                model_id="claude-sonnet-5-6",
                mode="live",
            )
            return d, {"flags": [], "schema_valid": True, "used_fallback": False, "fallback_reason": None, "retry_count": 0}
        if aid == "CASE-FB":
            # Fallback predicts is_true_positive=True, MUST NOT inflate model recall!
            d = TriageDecision(
                alert_id=aid,
                severity=Severity.HIGH,
                is_true_positive=True,
                is_certin_reportable=True,
                reporting_deadline_hours=6,
                impacted_frameworks=["CERT-In", "RBI"],
                recommended_action=TriageAction.ESCALATE,
                summary="Fallback escalation after JSON parse error.",
                escalation_notes="Manual review.",
                confidence=0.5,
                model_id="claude-sonnet-5-6",
                mode="live",
            )
            return d, {"flags": [], "schema_valid": False, "used_fallback": True, "fallback_reason": "json_parse_error", "retry_count": 0}
        # CASE-FN: valid model response that missed the true positive
        d = TriageDecision(
            alert_id=aid,
            severity=Severity.LOW,
            is_true_positive=False,
            is_certin_reportable=False,
            reporting_deadline_hours=None,
            impacted_frameworks=[],
            recommended_action=TriageAction.MONITOR,
            summary="Model mistakenly dismissed alert as benign.",
            escalation_notes="None.",
            confidence=0.7,
            model_id="claude-sonnet-5-6",
            mode="live",
        )
        return d, {"flags": [], "schema_valid": True, "used_fallback": False, "fallback_reason": None, "retry_count": 0}

    monkeypatch.setattr(TriageAgent, "triage_alert", _mixed_triage)
    payload = run_evaluation(mode="offline", dataset_path=dataset, write_output=False)

    mm = payload["model_metrics"]
    fm = payload["fallback_metrics"]
    sc = payload["system_coverage"]
    assert mm["model_evaluated_count"] == 2
    assert mm["tp"] == 1
    assert mm["fn"] == 1
    assert mm["fp"] == 0
    assert mm["tn"] == 0
    assert mm["recall"] == 0.5  # NOT 2/3 (0.67) — fallback excluded!
    assert mm["precision"] == 1.0
    assert mm["accuracy"] == 0.5
    assert fm["fallback_count"] == 1
    assert fm["fallback_breakdown"] == {"json_parse_error": 1}
    assert sc["total_cases"] == 3
    assert sc["manual_review_routed_by_fallback"] == 1
    assert sc["end_to_end_safe_escalation_rate"] == round(2 / 3, 4)


def test_sanitise_error_message_redacts_secrets_and_truncates(tmp_path: Path) -> None:
    from src.llm_client import redact_sensitive_text, sanitise_error_message

    class _RateLimitErr(RuntimeError):
        status_code = 429

    class _AuthErr(RuntimeError):
        status_code = 401

    class _ServerErr(RuntimeError):
        status_code = 500

    assert sanitise_error_message(_RateLimitErr("429 sk-ant-api03-SECRETVALUE123")) == "RateLimitError (HTTP 429)"
    assert sanitise_error_message(TimeoutError("timed out after Bearer tok_super_secret")) == "TimeoutError"
    assert sanitise_error_message(_AuthErr("401 sk-proj-ABCDEFGH123456")) == "AuthenticationError (HTTP 401)"
    assert sanitise_error_message(_ServerErr("500 internal error")) == "APIStatusError (HTTP 500)"
    assert sanitise_error_message(ConnectionError("connection reset")) == "ConnectionError"

    # Generic exception with keys, URL query string, header, and long traceback
    raw_leak = (
        "Failed calling https://api.example.com/v1?key=AIzaSySecretKey123456789 "
        "with sk-ant-api03-XYZ987654 and sk-proj-ABCDEF987654 "
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret\n"
        "x-api-key: supersecret\n"
        "Traceback (most recent call last):\n  File 'foo.py', line 1\n" + ("X" * 300)
    )
    sanitised_exc = sanitise_error_message(ValueError(raw_leak))
    assert len(sanitised_exc) <= 160
    for forbidden in (
        "sk-ant-api03-XYZ987654",
        "sk-proj-ABCDEF987654",
        "AIzaSySecretKey123456789",
        "eyJhbGciOiJIUzI1NiJ9.secret",
        "supersecret",
        "Traceback",
        "?key=",
    ):
        assert forbidden not in sanitised_exc

    # Redaction helper also truncates long plain strings safely
    long_redacted = redact_sensitive_text("a" * 400, max_len=160)
    assert len(long_redacted) == 160
    assert long_redacted.endswith("...")

    # End-to-end: TriageAgent & SQLite audit DB must never persist raw secrets
    db_file = tmp_path / "sanitised_audit.db"

    class _LeakyMessages:
        def create(self, **kwargs):
            raise ValueError(
                "Boom sk-ant-api03-LEAKTEST999 sk-proj-LEAKTEST888 "
                "AIzaSyLEAKTEST777777 Bearer secret_bearer_tok "
                "https://generativelanguage.googleapis.com/v1?key=secret_q"
            )

    agent = TriageAgent(
        mode="offline",
        provider="anthropic",
        model="claude-sonnet-5-6",
        max_retries=0,
        log_to_audit=True,
        audit_db_path=db_file,
    )
    agent.mode = "live"
    agent._client = SimpleNamespace(messages=_LeakyMessages())
    decision, pre = agent.triage_alert(_sample_alert(), neutral_case_id="CASE-LEAK")
    row = get_decision_by_id(pre["audit_id"], db_path=db_file)
    assert row is not None
    blob = json.dumps(row) + " " + decision.escalation_notes
    for secret in ("LEAKTEST999", "LEAKTEST888", "LEAKTEST777777", "secret_bearer_tok", "key=secret_q"):
        assert secret not in blob


def test_failed_api_call_measures_real_latency(tmp_path: Path) -> None:
    import time

    db_file = tmp_path / "latency_audit.db"

    class _Slow503(RuntimeError):
        status_code = 503

    class _SlowFailMessages:
        def create(self, **kwargs):
            time.sleep(0.025)
            raise _Slow503("503 service unavailable")

    # Direct LLMCallError carries real elapsed latency
    with pytest.raises(LLMCallError) as exc_info:
        call_triage_llm(
            "anthropic",
            "claude-sonnet-5-6",
            "sk-ant-test",
            "sys",
            "<untrusted_log>x</untrusted_log>",
            client=SimpleNamespace(messages=_SlowFailMessages()),
            max_retries=1,
            backoff_base_seconds=0.01,
        )
    assert exc_info.value.retry_count == 1
    assert exc_info.value.latency_ms >= 25.0

    # Fallback decision + audit row preserve real non-zero elapsed latency
    agent = TriageAgent(
        mode="offline",
        provider="anthropic",
        model="claude-sonnet-5-6",
        max_retries=0,
        log_to_audit=True,
        audit_db_path=db_file,
    )
    agent.mode = "live"
    agent._client = SimpleNamespace(messages=_SlowFailMessages())
    decision, pre = agent.triage_alert(_sample_alert(), neutral_case_id="CASE-LAT")
    assert pre["used_fallback"] is True
    assert decision.latency_ms >= 20.0
    row = get_decision_by_id(pre["audit_id"], db_path=db_file)
    assert row is not None
    assert row["latency_ms"] >= 20.0


def test_gemini_timeout_passed_via_http_options(monkeypatch) -> None:
    import sys
    import types as pytypes

    captured: dict = {}

    class _FakeHttpOptions:
        def __init__(self, **kwargs):
            self.timeout = kwargs.get("timeout")
            self.kwargs = kwargs

    class _FakeGenConfig:
        def __init__(self, **kwargs):
            self.http_options = kwargs.get("http_options")
            self.kwargs = kwargs

    class _FakeModels:
        def generate_content(self, *, model, contents, config):
            captured["config_http_options"] = config.http_options
            return SimpleNamespace(
                text=_valid_decision_json(),
                usage_metadata=SimpleNamespace(prompt_token_count=100, candidates_token_count=50),
                candidates=[SimpleNamespace(finish_reason="STOP")],
            )

    class _FakeClient:
        def __init__(self, *, api_key, http_options=None):
            captured["client_http_options"] = http_options
            self.models = _FakeModels()

    fake_types = pytypes.ModuleType("google.genai.types")
    fake_types.HttpOptions = _FakeHttpOptions
    fake_types.GenerateContentConfig = _FakeGenConfig

    fake_genai = pytypes.ModuleType("google.genai")
    fake_genai.Client = _FakeClient
    fake_genai.types = fake_types

    fake_google = pytypes.ModuleType("google")
    fake_google.genai = fake_genai

    monkeypatch.setitem(sys.modules, "google", fake_google)
    monkeypatch.setitem(sys.modules, "google.genai", fake_genai)
    monkeypatch.setitem(sys.modules, "google.genai.types", fake_types)

    raw, in_tok, out_tok, lat_ms, stop_reason, retry_count = call_triage_llm(
        "google-genai",
        "gemini-helium",
        "AIzaFakeKeyForUnitTest",
        "sys",
        "<untrusted_log>x</untrusted_log>",
        timeout_seconds=12.5,
        max_retries=0,
    )
    assert captured["client_http_options"].timeout == 12500
    assert captured["config_http_options"].timeout == 12500
    assert (in_tok, out_tok, retry_count) == (100, 50, 0)
    assert json.loads(raw)["severity"] == "HIGH"


def test_no_review_required_excluded_from_pending_but_still_reviewable(tmp_path: Path) -> None:
    import sqlite3

    from src.audit import get_review_history

    db_file = tmp_path / "audit_no_review.db"

    benign_id = log_decision(
        case_id="CASE-BENIGN",
        provider="offline",
        model_id="offline-deterministic",
        severity="LOW",
        is_certin_reportable=False,
        schema_valid=True,
        used_fallback=False,
        needs_human_review=False,
        decision_json={"alert_id": "CASE-BENIGN", "severity": "LOW"},
        db_path=db_file,
    )
    high_id = log_decision(
        case_id="CASE-HIGH",
        provider="offline",
        model_id="offline-deterministic",
        severity="HIGH",
        is_certin_reportable=True,
        schema_valid=True,
        used_fallback=False,
        needs_human_review=True,
        decision_json={"alert_id": "CASE-HIGH", "severity": "HIGH"},
        db_path=db_file,
    )
    # Simulate a legacy row inserted with review_status='PENDING' and needs_human_review=0
    conn = sqlite3.connect(str(db_file))
    try:
        conn.execute(
            """
            INSERT INTO triage_audit (
                timestamp_utc, case_id, provider, model_id, severity,
                is_certin_reportable, schema_valid, used_fallback, retry_count,
                latency_ms, input_tokens, output_tokens, cost_usd,
                needs_human_review, review_status, decision_json
            ) VALUES (
                '2026-12-30T00:00:00+00:00', 'CASE-LEGACY', 'offline', 'offline-deterministic', 'LOW',
                0, 1, 0, 0, 0.0, 0, 0, 0.0, 0, 'PENDING', '{}'
            )
            """
        )
        conn.commit()
    finally:
        conn.close()

    benign_row = get_decision_by_id(benign_id, db_path=db_file)
    assert benign_row is not None
    assert benign_row["current_status"] == "NO_REVIEW_REQUIRED"
    assert benign_row["needs_human_review"] is False

    pending_rows = get_audit_history(status_filter="PENDING", db_path=db_file)
    assert [r["id"] for r in pending_rows] == [high_id]

    no_rev_rows = get_audit_history(status_filter="NO_REVIEW_REQUIRED", db_path=db_file)
    assert {r["case_id"] for r in no_rev_rows} == {"CASE-BENIGN", "CASE-LEGACY"}

    # Analysts can still manually review/override a NO_REVIEW_REQUIRED record via review_events
    updated = override_decision(
        benign_id, "MEDIUM", "lead@soc", "Spot check found anomalous retry pattern.", db_path=db_file
    )
    assert updated["current_status"] == "OVERRIDDEN"
    assert updated["current_severity"] == "MEDIUM"
    events = get_review_history(benign_id, db_path=db_file)
    assert len(events) == 1
    assert events[0]["previous_status"] == "NO_REVIEW_REQUIRED"
    assert events[0]["new_status"] == "OVERRIDDEN"


def test_raw_llm_benign_vs_guardrails_metrics(monkeypatch) -> None:
    import sys
    import types as pytypes

    from src.evaluate import build_pipeline_stage_comparison, run_evaluation
    import src.triage_agent as ta

    fake_anthropic = pytypes.ModuleType("anthropic")
    fake_anthropic.Anthropic = lambda **kwargs: SimpleNamespace()
    monkeypatch.setitem(sys.modules, "anthropic", fake_anthropic)

    benign_json = json.dumps(
        {
            "alert_id": "CASE-001",
            "severity": "LOW",
            "is_true_positive": False,
            "is_certin_reportable": False,
            "reporting_deadline_hours": None,
            "impacted_frameworks": [],
            "recommended_action": "MONITOR",
            "summary": "Mock model wrongly classified this event as routine benign activity.",
            "escalation_notes": "No action needed.",
            "what_manual_triage_missed": "",
            "injection_detected": False,
            "deterministic_flags": [],
            "confidence": 0.99,
        }
    )

    def _always_benign(**kwargs):
        return benign_json, 100, 40, 12.5, "end_turn", 0

    monkeypatch.setattr(ta, "call_triage_llm", _always_benign)
    payload = run_evaluation(
        mode="live",
        api_key="sk-ant-fake-unit-test",
        provider="anthropic",
        model="claude-sonnet-5-6",
        write_output=False,
        log_to_audit=False,
    )

    raw_stage = payload["pipeline_stages"]["raw_llm"]
    post_stage = payload["pipeline_stages"]["llm_plus_guardrails"]
    human_stage = payload["pipeline_stages"]["human_reviewed"]

    # Raw LLM got 0 TP, 0% recall, and 0/4 adversarial injections
    assert raw_stage["tp"] == 0
    assert raw_stage["recall"] == 0.0
    assert raw_stage["injection_cases_total"] == 4
    assert raw_stage["injection_cases_passed"] == 0

    # Guardrails corrected critical/injection cases
    assert post_stage["tp"] > 0
    assert post_stage["recall"] is not None and post_stage["recall"] > 0.0
    assert post_stage["guardrail_interventions_count"] > 0
    assert payload["metrics"]["guardrail_interventions_count"] == post_stage["guardrail_interventions_count"]
    assert human_stage["status"] == "pending"

    table = build_pipeline_stage_comparison(payload)
    inj_row = next(r for r in table if r["Metric"] == "Prompt-Injection Pass")
    assert inj_row["Raw LLM"] == "0/4"
    assert inj_row["Human Reviewed"] == "Pending"
    rec_row = next(r for r in table if r["Metric"] == "Recall")
    assert rec_row["Raw LLM"] == "0.0%"


def test_36_of_36_outage_unassessed_zero_certin(monkeypatch) -> None:
    import sys
    import types as pytypes

    from src.evaluate import build_three_column_comparison, run_evaluation
    import src.triage_agent as ta

    fake_anthropic = pytypes.ModuleType("anthropic")
    fake_anthropic.Anthropic = lambda **kwargs: SimpleNamespace()
    monkeypatch.setitem(sys.modules, "anthropic", fake_anthropic)

    def _always_down(**kwargs):
        raise LLMCallError(
            "anthropic call failed: APIStatusError (HTTP 503)",
            retry_count=2,
            is_transient=True,
            latency_ms=42.0,
            safe_message="APIStatusError (HTTP 503)",
        )

    monkeypatch.setattr(ta, "call_triage_llm", _always_down)
    payload = run_evaluation(
        mode="live",
        api_key="sk-ant-fake-unit-test",
        provider="anthropic",
        model="claude-sonnet-5-6",
        write_output=False,
        log_to_audit=False,
    )

    total = payload["metrics"]["total_alerts"]
    assert total == 37
    assert payload["fallback_metrics"]["fallback_count"] == total
    assert payload["fallback_metrics"]["unassessed_count"] == total
    assert payload["system_coverage"]["unassessed_count"] == total
    assert payload["system_coverage"]["certin_reportable_count"] == 0
    assert payload["metrics"]["unassessed_count"] == total
    assert payload["metrics"]["certin_reportable_count"] == 0

    mm = payload["model_metrics"]
    assert mm["model_evaluated_count"] == 0
    assert mm["accuracy"] is None
    assert mm["precision"] is None
    assert mm["recall"] is None
    assert mm["f1"] is None

    for r in payload["results"]:
        assert r["assessment_status"] == "UNASSESSED"
        assert r["decision"]["assessment_status"] == "UNASSESSED"
        assert r["decision"]["is_certin_reportable"] is None
        assert r["decision"]["is_true_positive"] is None
        assert r["needs_human_review"] is True

    table = build_three_column_comparison(payload, payload)
    live_col = next(k for k in table[0].keys() if k.startswith("Live LLM"))
    assert next(r for r in table if r["Metric"] == "Recall")[live_col] == "N/A"
    assert next(r for r in table if r["Metric"] == "Precision")[live_col] == "N/A"


def test_unrecognised_custom_exception_allowlist_only() -> None:
    from src.llm_client import sanitise_error_message

    class CustomError(Exception):
        pass

    msg = sanitise_error_message(CustomError("secret-internal-token-123"))
    assert msg == "UnexpectedProviderError (CustomError)"
    assert "secret-internal-token-123" not in msg



