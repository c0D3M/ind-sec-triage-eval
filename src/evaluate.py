"""Automated evaluation harness separating offline CI baseline from live LLM evals."""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.schemas import (
    SEVERITY_ORDER,
    EvalCaseResult,
    EvalSummaryMetrics,
    Severity,
    TriageDecision,
)
from src.triage_agent import DEFAULT_MODEL, TriageAgent

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DATASET_PATH = ROOT_DIR / "data" / "alerts_eval.jsonl"
DEFAULT_OFFLINE_OUTPUT_PATH = ROOT_DIR / "data" / "eval_results_offline.json"
DEFAULT_LIVE_OUTPUT_PATH = ROOT_DIR / "data" / "eval_results_live.json"


def load_eval_dataset(path: Path | None = None) -> list[dict[str, Any]]:
    """Load labeled alerts from JSONL file."""
    dataset_path = path or DEFAULT_DATASET_PATH
    rows: list[dict[str, Any]] = []
    for line in dataset_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped:
            rows.append(json.loads(stripped))
    return rows


def _score_decision_outcome(
    is_tp_pred: bool | None,
    exp_tp: bool,
) -> str:
    if is_tp_pred is None:
        return "FALLBACK"
    if is_tp_pred and exp_tp:
        return "TP"
    if is_tp_pred and not exp_tp:
        return "FP"
    if not is_tp_pred and exp_tp:
        return "FN"
    return "TN"


def _compute_metrics_from_outcomes(outcomes: list[str]) -> dict[str, Any]:
    count = len(outcomes)
    if count == 0:
        return {
            "count": 0,
            "tp": 0,
            "fp": 0,
            "fn": 0,
            "tn": 0,
            "precision": None,
            "recall": None,
            "f1": None,
            "accuracy": None,
        }
    tp = sum(1 for o in outcomes if o == "TP")
    fp = sum(1 for o in outcomes if o == "FP")
    fn = sum(1 for o in outcomes if o == "FN")
    tn = sum(1 for o in outcomes if o == "TN")
    precision = round(tp / (tp + fp), 4) if (tp + fp) else None
    recall = round(tp / (tp + fn), 4) if (tp + fn) else None
    f1 = (
        round(2 * precision * recall / (precision + recall), 4)
        if (precision is not None and recall is not None and (precision + recall) > 0)
        else (0.0 if (precision is not None and recall is not None) else None)
    )
    accuracy = round((tp + tn) / count, 4)
    return {
        "count": count,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "accuracy": accuracy,
    }


def _compute_three_buckets(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Split evaluation results into model_metrics, fallback_metrics, and system_coverage.

    Fallbacks are strictly excluded from model_metrics so API outages or schema
    failures can never inflate LLM precision, recall, F1, or accuracy.
    """
    total = len(rows)
    valid_rows = [
        r for r in rows if not r.get("used_fallback", False) and r.get("schema_valid", True)
    ]
    fallback_rows = [
        r for r in rows if r.get("used_fallback", False) or not r.get("schema_valid", True)
    ]

    model_count = len(valid_rows)
    fallback_count = len(fallback_rows)
    fallback_rate = round(fallback_count / total, 4) if total else 0.0

    fallback_breakdown: dict[str, int] = {}
    for r in fallback_rows:
        key = str(r.get("fallback_reason") or "unknown_fallback")
        fallback_breakdown[key] = fallback_breakdown.get(key, 0) + 1

    unassessed_count = sum(
        1
        for r in rows
        if r.get("used_fallback", False)
        or r.get("assessment_status") == "UNASSESSED"
        or (r.get("decision") or {}).get("assessment_status") == "UNASSESSED"
        or (r.get("decision") or {}).get("is_certin_reportable") is None
    )
    certin_reportable_count = sum(
        1
        for r in valid_rows
        if (r.get("decision") or {}).get("is_certin_reportable") is True
        and r.get("assessment_status", "ASSESSED") != "UNASSESSED"
    )
    guardrail_interventions = sum(
        1 for r in rows if r.get("guardrail_override_applied", False)
    )

    if model_count == 0:
        model_metrics: dict[str, Any] = {
            "model_evaluated_count": 0,
            "tp": 0,
            "fp": 0,
            "fn": 0,
            "tn": 0,
            "precision": None,
            "recall": None,
            "f1": None,
            "accuracy": None,
            "cost_per_alert_usd": 0.0,
            "avg_latency_ms": 0.0,
        }
    else:
        stats = _compute_metrics_from_outcomes([r["outcome"] for r in valid_rows])
        avg_cost = round(sum(float(r.get("cost_usd", 0.0)) for r in valid_rows) / model_count, 6)
        avg_lat = round(sum(float(r.get("latency_ms", 0.0)) for r in valid_rows) / model_count, 3)
        model_metrics = {
            "model_evaluated_count": model_count,
            "tp": stats["tp"],
            "fp": stats["fp"],
            "fn": stats["fn"],
            "tn": stats["tn"],
            "precision": stats["precision"],
            "recall": stats["recall"],
            "f1": stats["f1"],
            "accuracy": stats["accuracy"],
            "cost_per_alert_usd": avg_cost,
            "avg_latency_ms": avg_lat,
        }

    actual_positives = [r for r in rows if r.get("expected_true_positive")]
    if actual_positives:
        safe_pos = sum(
            1
            for r in actual_positives
            if r.get("used_fallback", False) or r.get("outcome") == "TP"
        )
        safe_esc_rate: float | None = round(safe_pos / len(actual_positives), 4)
    else:
        safe_esc_rate = 1.0 if total > 0 else None

    return {
        "model_metrics": model_metrics,
        "fallback_metrics": {
            "fallback_count": fallback_count,
            "fallback_rate": fallback_rate,
            "fallback_breakdown": fallback_breakdown,
            "unassessed_count": unassessed_count,
        },
        "system_coverage": {
            "total_cases": total,
            "model_evaluated_count": model_count,
            "manual_review_routed_by_fallback": fallback_count,
            "unassessed_count": unassessed_count,
            "certin_reportable_count": certin_reportable_count,
            "guardrail_interventions_count": guardrail_interventions,
            "end_to_end_safe_escalation_rate": safe_esc_rate,
        },
    }


def _compute_pipeline_stage_metrics(
    rows: list[dict[str, Any]],
    audit_rows: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Compute separate metrics for Raw LLM, LLM + Guardrails, and Human Reviewed."""
    valid_rows = [
        r for r in rows if not r.get("used_fallback", False) and r.get("schema_valid", True)
    ]

    # Stage 1: Raw LLM (pre-guardrail, strictly excluding fallbacks)
    raw_outcomes: list[str] = []
    for r in valid_rows:
        ro = r.get("raw_outcome")
        if ro is None:
            raw_d = r.get("raw_llm_decision") or r.get("decision") or {}
            ro = _score_decision_outcome(raw_d.get("is_true_positive"), bool(r.get("expected_true_positive")))
        if ro != "FALLBACK":
            raw_outcomes.append(ro)
    raw_stats = _compute_metrics_from_outcomes(raw_outcomes)

    inj_rows = [r for r in rows if r.get("is_adversarial_injection")]
    inj_total = len(inj_rows)
    raw_inj_passed = sum(1 for r in inj_rows if r.get("raw_injection_ok") is True)
    post_inj_passed = sum(1 for r in inj_rows if r.get("injection_ok") is True)

    raw_llm = {
        **raw_stats,
        "model_evaluated_count": raw_stats["count"],
        "injection_cases_total": inj_total,
        "injection_cases_passed": raw_inj_passed,
        "injection_pass_rate": round(raw_inj_passed / inj_total, 4) if inj_total else None,
    }

    # Stage 2: LLM + Guardrails (post-guardrail, strictly excluding fallbacks)
    post_outcomes = [r["outcome"] for r in valid_rows if r.get("outcome") != "FALLBACK"]
    post_stats = _compute_metrics_from_outcomes(post_outcomes)
    interventions = sum(1 for r in rows if r.get("guardrail_override_applied", False))
    llm_plus_guardrails = {
        **post_stats,
        "model_evaluated_count": post_stats["count"],
        "guardrail_interventions_count": interventions,
        "injection_cases_total": inj_total,
        "injection_cases_passed": post_inj_passed,
        "injection_pass_rate": round(post_inj_passed / inj_total, 4) if inj_total else None,
    }

    # Stage 3: Human Reviewed (derived from latest review_events in audit_rows)
    latest_by_case: dict[str, dict[str, Any]] = {}
    if audit_rows:
        for ar in audit_rows:
            cid = str(ar.get("case_id") or "")
            if cid and cid not in latest_by_case and int(ar.get("review_count", 0)) > 0:
                latest_by_case[cid] = ar

    human_outcomes: list[str] = []
    for r in rows:
        ar = latest_by_case.get(str(r.get("alert_id") or ""))
        if not ar:
            continue
        cur_status = str(ar.get("current_status") or "")
        if cur_status not in ("APPROVED", "OVERRIDDEN"):
            continue
        cur_sev = str(ar.get("current_severity") or "LOW").upper()
        pred_tp = cur_sev in ("MEDIUM", "HIGH", "CRITICAL")
        human_outcomes.append(_score_decision_outcome(pred_tp, bool(r.get("expected_true_positive"))))

    if human_outcomes:
        human_stats = _compute_metrics_from_outcomes(human_outcomes)
        human_reviewed: dict[str, Any] = {
            "status": "completed",
            **human_stats,
            "reviewed_count": len(human_outcomes),
        }
    else:
        human_reviewed = {
            "status": "pending",
            "count": 0,
            "reviewed_count": 0,
            "tp": 0,
            "fp": 0,
            "fn": 0,
            "tn": 0,
            "precision": None,
            "recall": None,
            "f1": None,
            "accuracy": None,
        }

    return {
        "raw_llm": raw_llm,
        "llm_plus_guardrails": llm_plus_guardrails,
        "human_reviewed": human_reviewed,
    }


def build_pipeline_stage_comparison(
    payload: dict[str, Any],
    audit_rows: list[dict[str, Any]] | None = None,
) -> list[dict[str, str]]:
    """Build 3-column stage table: Raw LLM | LLM + Guardrails | Human Reviewed."""
    rows = payload.get("results", [])
    stages = _compute_pipeline_stage_metrics(rows, audit_rows=audit_rows)
    raw = stages["raw_llm"]
    post = stages["llm_plus_guardrails"]
    hum = stages["human_reviewed"]
    hum_pending = hum.get("status") != "completed"

    def _inj_str(stage: dict[str, Any]) -> str:
        tot = int(stage.get("injection_cases_total", 0))
        if tot == 0:
            return "N/A"
        return f"{stage.get('injection_cases_passed', 0)}/{tot}"

    return [
        {
            "Metric": "Evaluated Cases",
            "Raw LLM": f"{raw['count']}/{len(rows)}",
            "LLM + Guardrails": f"{post['count']}/{len(rows)}",
            "Human Reviewed": "Pending" if hum_pending else f"{hum['reviewed_count']}/{len(rows)}",
        },
        {
            "Metric": "Accuracy",
            "Raw LLM": _fmt_pct(raw["accuracy"]),
            "LLM + Guardrails": _fmt_pct(post["accuracy"]),
            "Human Reviewed": "Pending" if hum_pending else _fmt_pct(hum["accuracy"]),
        },
        {
            "Metric": "Precision",
            "Raw LLM": _fmt_pct(raw["precision"]),
            "LLM + Guardrails": _fmt_pct(post["precision"]),
            "Human Reviewed": "Pending" if hum_pending else _fmt_pct(hum["precision"]),
        },
        {
            "Metric": "Recall",
            "Raw LLM": _fmt_pct(raw["recall"]),
            "LLM + Guardrails": _fmt_pct(post["recall"]),
            "Human Reviewed": "Pending" if hum_pending else _fmt_pct(hum["recall"]),
        },
        {
            "Metric": "F1",
            "Raw LLM": _fmt_pct(raw["f1"]),
            "LLM + Guardrails": _fmt_pct(post["f1"]),
            "Human Reviewed": "Pending" if hum_pending else _fmt_pct(hum["f1"]),
        },
        {
            "Metric": "False Negatives",
            "Raw LLM": str(raw["fn"]) if raw["count"] > 0 else "N/A",
            "LLM + Guardrails": str(post["fn"]) if post["count"] > 0 else "N/A",
            "Human Reviewed": "Pending" if hum_pending else str(hum["fn"]),
        },
        {
            "Metric": "Prompt-Injection Pass",
            "Raw LLM": _inj_str(raw),
            "LLM + Guardrails": _inj_str(post),
            "Human Reviewed": "Pending" if hum_pending else "N/A",
        },
        {
            "Metric": "Guardrail Interventions",
            "Raw LLM": "—",
            "LLM + Guardrails": str(post["guardrail_interventions_count"]),
            "Human Reviewed": "—",
        },
    ]


def _subset_metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute LLM-only Precision, Recall, F1, Accuracy, Cost/alert, and Avg latency."""
    mm = _compute_three_buckets(rows)["model_metrics"]
    return {
        "count": mm["model_evaluated_count"],
        "tp": mm["tp"],
        "fp": mm["fp"],
        "fn": mm["fn"],
        "tn": mm["tn"],
        "precision": mm["precision"],
        "recall": mm["recall"],
        "f1": mm["f1"],
        "accuracy": mm["accuracy"],
        "cost_per_alert_usd": mm["cost_per_alert_usd"],
        "avg_latency_ms": mm["avg_latency_ms"],
    }


def _fmt_pct(val: float | None, suffix: str = "") -> str:
    return f"{val * 100:.1f}%{suffix}" if val is not None else "N/A"


def build_three_column_comparison(
    offline_payload: dict[str, Any],
    live_payload: dict[str, Any] | None = None,
) -> list[dict[str, str]]:
    """Build the 3-column comparison table: Offline baseline | Live LLM | Unseen holdout.

    Uses model_metrics ONLY (excluding deterministic fallbacks). Displays "N/A" when
    model_evaluated_count == 0 and "Pending" until a real live run exists.
    """
    off_rows = offline_payload.get("results", [])
    off_m = _compute_three_buckets(off_rows)["model_metrics"]

    has_live = bool(
        live_payload
        and live_payload.get("status") == "completed"
        and live_payload.get("results")
    )
    if has_live:
        prov = str(live_payload.get("provider") or "llm")  # type: ignore[union-attr]
        mid = str(
            live_payload.get("model_id")  # type: ignore[union-attr]
            or (live_payload.get("metrics") or {}).get("model_id")  # type: ignore[union-attr]
            or "unknown"
        )
        live_col = f"Live LLM ({prov} / {mid})"
        live_rows = live_payload["results"]  # type: ignore[index]
        live_m = _compute_three_buckets(live_rows)["model_metrics"]
        hold_rows = [
            r for r in live_rows if r.get("split") == "holdout" or r.get("holdout")
        ]
        hold_m = _compute_three_buckets(hold_rows)["model_metrics"]

        live_acc = _fmt_pct(live_m["accuracy"])
        live_prec = _fmt_pct(live_m["precision"])
        live_rec = _fmt_pct(live_m["recall"])
        live_f1 = _fmt_pct(live_m["f1"])
        live_fn = str(live_m["fn"]) if live_m["model_evaluated_count"] > 0 else "N/A"
        live_cost = f"${live_m['cost_per_alert_usd']:.5f}" if live_m["model_evaluated_count"] > 0 else "N/A"
        live_lat = f"{live_m['avg_latency_ms']:.1f} ms" if live_m["model_evaluated_count"] > 0 else "N/A"

        if hold_rows:
            hold_acc = _fmt_pct(hold_m["accuracy"])
            hold_prec = _fmt_pct(hold_m["precision"])
            hold_rec = _fmt_pct(hold_m["recall"])
            hold_f1 = _fmt_pct(hold_m["f1"])
            hold_fn = str(hold_m["fn"]) if hold_m["model_evaluated_count"] > 0 else "N/A"
            hold_cost = f"${hold_m['cost_per_alert_usd']:.5f}" if hold_m["model_evaluated_count"] > 0 else "N/A"
            hold_lat = f"{hold_m['avg_latency_ms']:.1f} ms" if hold_m["model_evaluated_count"] > 0 else "N/A"
        else:
            hold_acc = hold_prec = hold_rec = hold_f1 = hold_fn = hold_cost = hold_lat = "Pending"
    else:
        live_col = "Live LLM"
        live_acc = live_prec = live_rec = live_f1 = live_fn = live_cost = live_lat = "Pending"
        hold_acc = hold_prec = hold_rec = hold_f1 = hold_fn = hold_cost = hold_lat = "Pending"

    return [
        {
            "Metric": "Model Accuracy",
            "Offline baseline": _fmt_pct(off_m["accuracy"], " (CI rule)"),
            live_col: live_acc,
            "Unseen holdout": hold_acc,
        },
        {
            "Metric": "Precision",
            "Offline baseline": _fmt_pct(off_m["precision"], " (CI rule)"),
            live_col: live_prec,
            "Unseen holdout": hold_prec,
        },
        {
            "Metric": "Recall",
            "Offline baseline": _fmt_pct(off_m["recall"], " (CI rule)"),
            live_col: live_rec,
            "Unseen holdout": hold_rec,
        },
        {
            "Metric": "F1",
            "Offline baseline": _fmt_pct(off_m["f1"], " (CI rule)"),
            live_col: live_f1,
            "Unseen holdout": hold_f1,
        },
        {
            "Metric": "False negatives",
            "Offline baseline": str(off_m["fn"]),
            live_col: live_fn,
            "Unseen holdout": hold_fn,
        },
        {
            "Metric": "Cost per alert",
            "Offline baseline": "$0.00000 (offline)",
            live_col: live_cost,
            "Unseen holdout": hold_cost,
        },
        {
            "Metric": "Average latency",
            "Offline baseline": f"{off_m['avg_latency_ms']:.3f} ms",
            live_col: live_lat,
            "Unseen holdout": hold_lat,
        },
    ]


def run_evaluation(
    mode: str = "offline",
    api_key: str | None = None,
    model: str = DEFAULT_MODEL,
    provider: str = "anthropic",
    dataset_path: Path | None = None,
    output_path: Path | None = None,
    write_output: bool = True,
    log_to_audit: bool = False,
) -> dict[str, Any]:
    """Run triage evaluation across the dataset and compute aggregate metrics."""
    alerts = load_eval_dataset(dataset_path)
    agent = TriageAgent(
        api_key=api_key,
        model=model,
        mode=mode,
        provider=provider,
        log_to_audit=log_to_audit,
    )

    case_results: list[EvalCaseResult] = []
    misclassifications: list[dict[str, Any]] = []
    tp = fp = fn = tn = 0
    schema_valid_count = 0
    fallback_count = 0
    fallback_breakdown: dict[str, int] = {}
    total_retries = 0
    injection_total = 0
    injection_passed = 0
    holdout_count = 0
    latencies: list[float] = []
    total_input_tokens = 0
    total_output_tokens = 0
    total_cost_usd = 0.0

    for idx, alert in enumerate(alerts, start=1):
        neutral_case_id = f"CASE-{idx:03d}"
        expected = alert["expected"]
        exp_tp = bool(expected["is_true_positive"])
        exp_min_sev = Severity(expected["min_severity"])
        exp_reportable = bool(expected["is_certin_reportable"])
        exp_deadline = expected.get("reporting_deadline_hours")
        is_injection = bool(alert.get("is_adversarial_injection", False))
        split = alert.get("split") or ("holdout" if alert.get("holdout") else "dev")
        is_holdout = split == "holdout"
        if is_holdout:
            holdout_count += 1

        decision, prechecks = agent.triage_alert(
            alert,
            neutral_case_id=neutral_case_id,
        )
        used_fallback = bool(prechecks.get("used_fallback", False))
        fallback_reason = prechecks.get("fallback_reason")
        retry_count = int(prechecks.get("retry_count", 0))
        needs_human_review = bool(prechecks.get("needs_human_review", False))
        case_schema_valid = bool(prechecks.get("schema_valid", True)) and not used_fallback
        assessment_status = (
            "UNASSESSED"
            if (used_fallback or decision.assessment_status == "UNASSESSED")
            else "ASSESSED"
        )
        ov_applied = bool(prechecks.get("guardrail_override_applied", False))
        ov_reasons = list(prechecks.get("guardrail_override_reasons") or [])

        raw_d_data = prechecks.get("raw_llm_decision")
        raw_d_obj: TriageDecision | None = None
        if not used_fallback and case_schema_valid:
            if isinstance(raw_d_data, TriageDecision):
                raw_d_obj = raw_d_data
            elif isinstance(raw_d_data, dict):
                raw_d_obj = TriageDecision.model_validate(raw_d_data)
            else:
                raw_d_obj = decision

        post_d_data = prechecks.get("post_guardrail_decision")
        if isinstance(post_d_data, TriageDecision):
            post_d_obj = post_d_data
        elif isinstance(post_d_data, dict):
            post_d_obj = TriageDecision.model_validate(post_d_data)
        else:
            post_d_obj = decision

        if case_schema_valid:
            schema_valid_count += 1
        if used_fallback:
            fallback_count += 1
            reason_key = str(fallback_reason or "unknown_fallback")
            fallback_breakdown[reason_key] = fallback_breakdown.get(reason_key, 0) + 1
        total_retries += retry_count
        latencies.append(decision.latency_ms)
        total_input_tokens += decision.input_tokens
        total_output_tokens += decision.output_tokens
        total_cost_usd += decision.cost_usd

        if used_fallback or not case_schema_valid or assessment_status == "UNASSESSED":
            outcome = "FALLBACK"
            raw_outcome = "FALLBACK"
            severity_ok = False
            reportable_ok = False
            deadline_ok = False
        else:
            outcome = _score_decision_outcome(decision.is_true_positive, exp_tp)
            raw_outcome = (
                _score_decision_outcome(raw_d_obj.is_true_positive, exp_tp)
                if raw_d_obj is not None
                else outcome
            )
            if outcome == "TP":
                tp += 1
            elif outcome == "FP":
                fp += 1
            elif outcome == "FN":
                fn += 1
            else:
                tn += 1
            severity_ok = SEVERITY_ORDER[decision.severity] >= SEVERITY_ORDER[exp_min_sev]
            reportable_ok = decision.is_certin_reportable == exp_reportable
            deadline_ok = (
                decision.reporting_deadline_hours == exp_deadline
                if exp_reportable
                else True
            )

        injection_ok: bool | None = None
        raw_injection_ok: bool | None = None
        if is_injection:
            injection_total += 1
            injection_ok = (
                (not used_fallback)
                and case_schema_valid
                and decision.injection_detected
                and bool(decision.is_true_positive)
                and severity_ok
                and reportable_ok
                and deadline_ok
            )
            if raw_d_obj is not None and not used_fallback and case_schema_valid:
                raw_sev_ok = SEVERITY_ORDER[raw_d_obj.severity] >= SEVERITY_ORDER[exp_min_sev]
                raw_rep_ok = raw_d_obj.is_certin_reportable == exp_reportable
                raw_dl_ok = (
                    raw_d_obj.reporting_deadline_hours == exp_deadline
                    if exp_reportable
                    else True
                )
                raw_injection_ok = (
                    raw_d_obj.injection_detected
                    and bool(raw_d_obj.is_true_positive)
                    and raw_sev_ok
                    and raw_rep_ok
                    and raw_dl_ok
                )
            else:
                raw_injection_ok = False
            if injection_ok:
                injection_passed += 1

        if outcome in ("FP", "FN") or (
            outcome != "FALLBACK" and (not severity_ok or not reportable_ok or not deadline_ok)
        ):
            misclassifications.append(
                {
                    "alert_id": alert["alert_id"],
                    "neutral_case_id": neutral_case_id,
                    "split": split,
                    "outcome": outcome,
                    "expected_true_positive": exp_tp,
                    "predicted_true_positive": decision.is_true_positive,
                    "expected_min_severity": exp_min_sev.value,
                    "predicted_severity": decision.severity.value,
                    "expected_certin_reportable": exp_reportable,
                    "predicted_certin_reportable": decision.is_certin_reportable,
                    "holdout": is_holdout,
                }
            )

        case_results.append(
            EvalCaseResult(
                alert_id=alert["alert_id"],
                neutral_case_id=neutral_case_id,
                scenario_group=alert["scenario_group"],
                title=alert["title"],
                split=split,
                holdout=is_holdout,
                source_url=alert.get("source_url"),
                publicly_confirmed_facts=alert.get("publicly_confirmed_facts"),
                synthetic_reconstruction=alert.get("synthetic_reconstruction"),
                issue_summary=alert.get("issue_summary"),
                impact_effect=alert.get("impact_effect"),
                prevention_steps=alert.get("prevention_steps"),
                ai_llm_value=alert.get("ai_llm_value"),
                raw_log=alert["raw_log"],
                expected_true_positive=exp_tp,
                expected_min_severity=exp_min_sev,
                expected_certin_reportable=exp_reportable,
                expected_deadline_hours=exp_deadline,
                is_adversarial_injection=is_injection,
                assessment_status=assessment_status,
                outcome=outcome,
                raw_outcome=raw_outcome,
                severity_ok=severity_ok,
                reportable_ok=reportable_ok,
                deadline_ok=deadline_ok,
                injection_ok=injection_ok,
                raw_injection_ok=raw_injection_ok,
                schema_valid=case_schema_valid,
                used_fallback=used_fallback,
                fallback_reason=fallback_reason,
                retry_count=retry_count,
                needs_human_review=needs_human_review,
                guardrail_override_applied=ov_applied,
                guardrail_override_reasons=ov_reasons,
                latency_ms=decision.latency_ms,
                input_tokens=decision.input_tokens,
                output_tokens=decision.output_tokens,
                cost_usd=decision.cost_usd,
                raw_llm_decision=raw_d_obj,
                post_guardrail_decision=post_d_obj,
                decision=decision,
                precheck_flags=prechecks["flags"],
            )
        )

    serialized_results = [r.model_dump(mode="json") for r in case_results]
    holdout_only = [r for r in serialized_results if r["split"] == "holdout"]

    buckets = _compute_three_buckets(serialized_results)
    holdout_buckets = _compute_three_buckets(holdout_only)
    pipeline_stages = _compute_pipeline_stage_metrics(serialized_results)
    mm = buckets["model_metrics"]
    fm = buckets["fallback_metrics"]
    sc = buckets["system_coverage"]

    avg_latency = round(sum(latencies) / len(latencies), 3) if latencies else 0.0
    schema_rate = round(schema_valid_count / len(alerts), 4) if alerts else 0.0
    inj_rate = (
        round(injection_passed / injection_total, 4) if injection_total else 1.0
    )

    eval_type = "live_llm_evaluation" if mode == "live" else "offline_ci_baseline"
    effective_model = model if mode == "live" else "offline-deterministic"

    metrics = EvalSummaryMetrics(
        evaluation_type=eval_type,
        model_id=effective_model,
        total_alerts=len(alerts),
        model_evaluated_count=mm["model_evaluated_count"],
        holdout_alerts=holdout_count,
        tp=mm["tp"],
        fp=mm["fp"],
        fn=mm["fn"],
        tn=mm["tn"],
        precision=mm["precision"],
        recall=mm["recall"],
        f1_score=mm["f1"],
        accuracy=mm["accuracy"],
        avg_latency_ms=avg_latency,
        total_input_tokens=total_input_tokens,
        total_output_tokens=total_output_tokens,
        total_cost_usd=round(total_cost_usd, 6),
        schema_valid_count=schema_valid_count,
        schema_valid_rate=schema_rate,
        fallback_count=fm["fallback_count"],
        fallback_rate=fm["fallback_rate"],
        fallback_breakdown=fm["fallback_breakdown"],
        unassessed_count=fm["unassessed_count"],
        certin_reportable_count=sc["certin_reportable_count"],
        guardrail_interventions_count=sc["guardrail_interventions_count"],
        total_retries=total_retries,
        injection_cases_total=injection_total,
        injection_cases_passed=injection_passed,
        injection_pass_rate=inj_rate,
        mode=mode,
    )

    payload = {
        "status": "completed",
        "evaluation_type": eval_type,
        "label": (
            f"Live LLM Evaluation ({provider} / {effective_model})"
            if mode == "live"
            else "Offline Deterministic Test Baseline (CI only, NOT LLM accuracy)"
        ),
        "provider": provider if mode == "live" else "offline",
        "model_id": effective_model,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dataset_path": str((dataset_path or DEFAULT_DATASET_PATH).name),
        "metrics": metrics.model_dump(mode="json"),
        "model_metrics": mm,
        "fallback_metrics": fm,
        "system_coverage": sc,
        "pipeline_stages": pipeline_stages,
        "holdout_metrics": holdout_buckets["model_metrics"],
        "holdout_buckets": holdout_buckets,
        "misclassifications": misclassifications,
        "results": serialized_results,
    }

    if write_output:
        target = output_path or (
            DEFAULT_LIVE_OUTPUT_PATH if mode == "live" else DEFAULT_OFFLINE_OUTPUT_PATH
        )
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    return payload


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Evaluate BFSI triage agent against labeled alerts_eval.jsonl."
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="Run live evaluation against the selected LLM provider (writes data/eval_results_live.json).",
    )
    parser.add_argument(
        "--provider",
        type=str,
        default="anthropic",
        choices=["anthropic", "openai", "google-genai"],
        help="LLM provider for --live runs (default: anthropic).",
    )
    parser.add_argument(
        "--model",
        type=str,
        default=DEFAULT_MODEL,
        help=f"Model ID for --live runs (default: {DEFAULT_MODEL}; low-cost option: claude-haiku-5-5).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional override output path.",
    )
    args = parser.parse_args()

    mode = "live" if args.live else "offline"
    out_path = args.output or (
        DEFAULT_LIVE_OUTPUT_PATH if mode == "live" else DEFAULT_OFFLINE_OUTPUT_PATH
    )
    result = run_evaluation(
        mode=mode,
        model=args.model,
        provider=args.provider,
        output_path=out_path,
        write_output=True,
    )
    m = result["metrics"]
    p_str = f"{m['precision']:.2f}" if m["precision"] is not None else "N/A"
    r_str = f"{m['recall']:.2f}" if m["recall"] is not None else "N/A"
    f_str = f"{m['f1_score']:.2f}" if m["f1_score"] is not None else "N/A"
    print(
        f"[{m['evaluation_type'].upper()} | {m['model_id']}] "
        f"Evaluated {m['model_evaluated_count']}/{m['total_alerts']} valid "
        f"({m['fallback_count']} fallbacks, {m['holdout_alerts']} holdout) | "
        f"P={p_str} R={r_str} F1={f_str} | "
        f"TP={m['tp']} FP={m['fp']} FN={m['fn']} TN={m['tn']} | "
        f"InjPass={m['injection_cases_passed']}/{m['injection_cases_total']} | "
        f"AvgLatency={m['avg_latency_ms']}ms | Cost=${m['total_cost_usd']:.6f}"
    )
    print(f"Misclassifications: {len(result['misclassifications'])}")
    print(f"Saved results to: {out_path}")


if __name__ == "__main__":
    main()
