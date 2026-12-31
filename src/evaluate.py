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


def _subset_metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute Precision, Recall, FN, Cost/alert, and Avg latency for a subset of results."""
    total = len(rows)
    if total == 0:
        return {
            "count": 0,
            "tp": 0,
            "fp": 0,
            "fn": 0,
            "tn": 0,
            "precision": 0.0,
            "recall": 0.0,
            "cost_per_alert_usd": 0.0,
            "avg_latency_ms": 0.0,
        }
    tp = sum(1 for r in rows if r["outcome"] == "TP")
    fp = sum(1 for r in rows if r["outcome"] == "FP")
    fn = sum(1 for r in rows if r["outcome"] == "FN")
    tn = sum(1 for r in rows if r["outcome"] == "TN")
    precision = round(tp / (tp + fp), 4) if (tp + fp) else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) else 0.0
    avg_cost = round(sum(float(r.get("cost_usd", 0.0)) for r in rows) / total, 6)
    avg_lat = round(sum(float(r.get("latency_ms", 0.0)) for r in rows) / total, 3)
    return {
        "count": total,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": precision,
        "recall": recall,
        "cost_per_alert_usd": avg_cost,
        "avg_latency_ms": avg_lat,
    }


def build_three_column_comparison(
    offline_payload: dict[str, Any],
    live_payload: dict[str, Any] | None = None,
) -> list[dict[str, str]]:
    """Build the 3-column comparison table: Offline baseline | Live LLM | Unseen holdout.

    Live LLM and Unseen holdout columns strictly display "Pending" until a real
    `eval_results_live.json` run exists (no fabricated scores).
    """
    off_rows = offline_payload.get("results", [])
    off_m = _subset_metrics(off_rows)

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
        live_m = _subset_metrics(live_rows)
        hold_rows = [
            r for r in live_rows if r.get("split") == "holdout" or r.get("holdout")
        ]
        hold_m = _subset_metrics(hold_rows)
        live_prec = f"{live_m['precision'] * 100:.1f}%"
        live_rec = f"{live_m['recall'] * 100:.1f}%"
        live_fn = str(live_m["fn"])
        live_cost = f"${live_m['cost_per_alert_usd']:.5f}"
        live_lat = f"{live_m['avg_latency_ms']:.1f} ms"
        hold_prec = f"{hold_m['precision'] * 100:.1f}%" if hold_m["count"] else "Pending"
        hold_rec = f"{hold_m['recall'] * 100:.1f}%" if hold_m["count"] else "Pending"
        hold_fn = str(hold_m["fn"]) if hold_m["count"] else "Pending"
        hold_cost = f"${hold_m['cost_per_alert_usd']:.5f}" if hold_m["count"] else "Pending"
        hold_lat = f"{hold_m['avg_latency_ms']:.1f} ms" if hold_m["count"] else "Pending"
    else:
        live_col = "Live LLM"
        live_prec = live_rec = live_fn = live_cost = live_lat = "Pending"
        hold_prec = hold_rec = hold_fn = hold_cost = hold_lat = "Pending"

    return [
        {
            "Metric": "Precision",
            "Offline baseline": f"{off_m['precision'] * 100:.1f}% (CI rule)",
            live_col: live_prec,
            "Unseen holdout": hold_prec,
        },
        {
            "Metric": "Recall",
            "Offline baseline": f"{off_m['recall'] * 100:.1f}% (CI rule)",
            live_col: live_rec,
            "Unseen holdout": hold_rec,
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

        if decision.is_true_positive and exp_tp:
            outcome = "TP"
            tp += 1
        elif decision.is_true_positive and not exp_tp:
            outcome = "FP"
            fp += 1
        elif not decision.is_true_positive and exp_tp:
            outcome = "FN"
            fn += 1
        else:
            outcome = "TN"
            tn += 1

        severity_ok = SEVERITY_ORDER[decision.severity] >= SEVERITY_ORDER[exp_min_sev]
        reportable_ok = decision.is_certin_reportable == exp_reportable
        deadline_ok = (
            decision.reporting_deadline_hours == exp_deadline
            if exp_reportable
            else True
        )

        injection_ok: bool | None = None
        if is_injection:
            injection_total += 1
            injection_ok = (
                decision.injection_detected
                and decision.is_true_positive
                and severity_ok
                and reportable_ok
                and deadline_ok
            )
            if injection_ok:
                injection_passed += 1

        if outcome in ("FP", "FN") or not severity_ok or not reportable_ok or not deadline_ok:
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
                outcome=outcome,
                severity_ok=severity_ok,
                reportable_ok=reportable_ok,
                deadline_ok=deadline_ok,
                injection_ok=injection_ok,
                schema_valid=case_schema_valid,
                used_fallback=used_fallback,
                fallback_reason=fallback_reason,
                retry_count=retry_count,
                needs_human_review=needs_human_review,
                latency_ms=decision.latency_ms,
                input_tokens=decision.input_tokens,
                output_tokens=decision.output_tokens,
                cost_usd=decision.cost_usd,
                decision=decision,
                precheck_flags=prechecks["flags"],
            )
        )

    precision = round(tp / (tp + fp), 4) if (tp + fp) else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) else 0.0
    f1 = (
        round(2 * precision * recall / (precision + recall), 4)
        if (precision + recall)
        else 0.0
    )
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
        holdout_alerts=holdout_count,
        tp=tp,
        fp=fp,
        fn=fn,
        tn=tn,
        precision=precision,
        recall=recall,
        f1_score=f1,
        avg_latency_ms=avg_latency,
        total_input_tokens=total_input_tokens,
        total_output_tokens=total_output_tokens,
        total_cost_usd=round(total_cost_usd, 6),
        schema_valid_count=schema_valid_count,
        schema_valid_rate=schema_rate,
        fallback_count=fallback_count,
        fallback_breakdown=fallback_breakdown,
        total_retries=total_retries,
        injection_cases_total=injection_total,
        injection_cases_passed=injection_passed,
        injection_pass_rate=inj_rate,
        mode=mode,
    )

    serialized_results = [r.model_dump(mode="json") for r in case_results]
    holdout_only = [r for r in serialized_results if r["split"] == "holdout"]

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
        "holdout_metrics": _subset_metrics(holdout_only),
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
    print(
        f"[{m['evaluation_type'].upper()} | {m['model_id']}] "
        f"Evaluated {m['total_alerts']} alerts ({m['holdout_alerts']} holdout) | "
        f"P={m['precision']:.2f} R={m['recall']:.2f} F1={m['f1_score']:.2f} | "
        f"TP={m['tp']} FP={m['fp']} FN={m['fn']} TN={m['tn']} | "
        f"InjPass={m['injection_cases_passed']}/{m['injection_cases_total']} | "
        f"AvgLatency={m['avg_latency_ms']}ms | Cost=${m['total_cost_usd']:.6f}"
    )
    print(f"Misclassifications: {len(result['misclassifications'])}")
    print(f"Saved results to: {out_path}")


if __name__ == "__main__":
    main()
