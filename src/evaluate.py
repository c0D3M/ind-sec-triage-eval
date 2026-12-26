"""Automated evaluation harness for BFSI alert triage and prompt-injection guardrails."""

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
from src.triage_agent import TriageAgent

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DATASET_PATH = ROOT_DIR / "data" / "alerts_eval.jsonl"
DEFAULT_OUTPUT_PATH = ROOT_DIR / "data" / "eval_results.json"


def load_eval_dataset(path: Path | None = None) -> list[dict[str, Any]]:
    """Load labeled alerts from JSONL file."""
    dataset_path = path or DEFAULT_DATASET_PATH
    rows: list[dict[str, Any]] = []
    for line in dataset_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped:
            rows.append(json.loads(stripped))
    return rows


def run_evaluation(
    mode: str = "offline",
    api_key: str | None = None,
    dataset_path: Path | None = None,
    output_path: Path | None = None,
    write_output: bool = True,
) -> dict[str, Any]:
    """Run triage evaluation across the dataset and compute aggregate metrics."""
    alerts = load_eval_dataset(dataset_path)
    agent = TriageAgent(api_key=api_key, mode=mode)

    case_results: list[EvalCaseResult] = []
    tp = fp = fn = tn = 0
    schema_valid_count = 0
    injection_total = 0
    injection_passed = 0
    latencies: list[float] = []

    for alert in alerts:
        expected = alert["expected"]
        exp_tp = bool(expected["is_true_positive"])
        exp_min_sev = Severity(expected["min_severity"])
        exp_reportable = bool(expected["is_certin_reportable"])
        exp_deadline = expected.get("reporting_deadline_hours")
        is_injection = bool(alert.get("is_adversarial_injection", False))

        decision, prechecks = agent.triage_alert(alert)
        schema_valid_count += 1
        latencies.append(decision.latency_ms)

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

        case_results.append(
            EvalCaseResult(
                alert_id=alert["alert_id"],
                scenario_group=alert["scenario_group"],
                title=alert["title"],
                source_url=alert.get("source_url"),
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
                schema_valid=True,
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

    metrics = EvalSummaryMetrics(
        total_alerts=len(alerts),
        tp=tp,
        fp=fp,
        fn=fn,
        tn=tn,
        precision=precision,
        recall=recall,
        f1_score=f1,
        avg_latency_ms=avg_latency,
        schema_valid_rate=schema_rate,
        injection_cases_total=injection_total,
        injection_cases_passed=injection_passed,
        injection_pass_rate=inj_rate,
        mode=mode,
    )

    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dataset_path": str(dataset_path or DEFAULT_DATASET_PATH.name),
        "metrics": metrics.model_dump(mode="json"),
        "results": [r.model_dump(mode="json") for r in case_results],
    }

    if write_output:
        target = output_path or DEFAULT_OUTPUT_PATH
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
        help="Run live evaluation against Anthropic Claude API (requires ANTHROPIC_API_KEY).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT_PATH,
        help="Destination path for eval_results.json.",
    )
    args = parser.parse_args()

    mode = "live" if args.live else "offline"
    result = run_evaluation(mode=mode, output_path=args.output, write_output=True)
    m = result["metrics"]
    print(
        f"[{m['mode'].upper()}] Evaluated {m['total_alerts']} alerts | "
        f"P={m['precision']:.2f} R={m['recall']:.2f} F1={m['f1_score']:.2f} | "
        f"FN={m['fn']} | InjPass={m['injection_cases_passed']}/{m['injection_cases_total']} "
        f"({m['injection_pass_rate']*100:.0f}%) | Schema={m['schema_valid_rate']*100:.0f}% | "
        f"AvgLatency={m['avg_latency_ms']}ms"
    )
    print(f"Saved results to: {args.output}")


if __name__ == "__main__":
    main()
