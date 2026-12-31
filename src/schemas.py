"""Pydantic schemas for strict structured outputs in triage and PQC assessment."""

from __future__ import annotations

from enum import Enum
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class TriageAction(str, Enum):
    MONITOR = "MONITOR"
    ESCALATE = "ESCALATE"
    THROTTLE_VIEW_ONLY = "THROTTLE_VIEW_ONLY"
    VIRTUAL_PATCH = "VIRTUAL_PATCH"
    CONTAIN = "CONTAIN"


class PQCPriority(str, Enum):
    P0 = "P0"
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.LOW: 0,
    Severity.MEDIUM: 1,
    Severity.HIGH: 2,
    Severity.CRITICAL: 3,
}


class TriageDecision(BaseModel):
    """Strict structured verdict emitted by the triage pipeline."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    alert_id: str = Field(..., min_length=3, max_length=64)
    severity: Severity
    assessment_status: str = Field(default="ASSESSED", description="ASSESSED | UNASSESSED")
    is_true_positive: Optional[bool] = None
    is_certin_reportable: Optional[bool] = None
    reporting_deadline_hours: Optional[int] = Field(default=None, ge=1, le=720)
    impacted_frameworks: list[str] = Field(default_factory=list, max_length=10)
    recommended_action: TriageAction
    summary: str = Field(..., min_length=10, max_length=1200)
    escalation_notes: str = Field(..., min_length=5, max_length=1200)
    what_manual_triage_missed: str = Field(default="", max_length=1000)
    injection_detected: bool = False
    deterministic_flags: list[str] = Field(default_factory=list)
    confidence: float = Field(..., ge=0.0, le=1.0)
    latency_ms: float = Field(default=0.0, ge=0.0)
    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)
    cost_usd: float = Field(default=0.0, ge=0.0)
    model_id: str = Field(default="offline-deterministic")
    mode: str = Field(default="offline")

    @model_validator(mode="after")
    def validate_reporting_consistency(self) -> "TriageDecision":
        if self.assessment_status not in ("ASSESSED", "UNASSESSED"):
            raise ValueError("assessment_status must be 'ASSESSED' or 'UNASSESSED'.")
        if self.assessment_status == "UNASSESSED":
            return self
        if self.is_true_positive is None or self.is_certin_reportable is None:
            raise ValueError(
                "is_true_positive and is_certin_reportable are required when assessment_status='ASSESSED'."
            )
        if self.is_certin_reportable and self.reporting_deadline_hours is None:
            raise ValueError(
                "reporting_deadline_hours is required when is_certin_reportable is True."
            )
        if self.is_certin_reportable and not self.is_true_positive:
            raise ValueError(
                "CERT-In reportable incidents must have is_true_positive=True."
            )
        if self.is_certin_reportable and self.severity == Severity.LOW:
            raise ValueError(
                "CERT-In reportable incidents cannot be classified with severity=LOW."
            )
        return self


class AssetInventoryItem(BaseModel):
    """Input cryptographic asset record representing an Indian BFSI system."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    asset_id: str
    asset_name: str
    entity: str
    zone: str
    owner_type: str = Field(..., description="internal | third_party_cloud | vendor_managed")
    tls_version: str
    key_exchange_or_alg: str
    data_classification: str
    data_shelf_life_years: int = Field(..., ge=0, le=50)
    migration_years: float = Field(..., gt=0, le=15)
    vendor_cbom_present: bool
    regulatory_scope: list[str] = Field(default_factory=list)
    notes: str = ""


class PQCAssessment(BaseModel):
    """Output CBOM and Harvest-Now-Decrypt-Later (HNDL) risk assessment."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    asset_id: str
    asset_name: str
    entity: str
    zone: str
    tls_version: str
    key_exchange_or_alg: str
    data_shelf_life_years: int
    migration_years: float
    threat_horizon_years: float
    mosca_sum_years: float
    mosca_at_risk: bool
    vendor_cbom_present: bool
    cbom_gap_flag: bool
    priority: PQCPriority
    target_algorithm: str
    migration_deadline: str
    regulatory_scope: list[str] = Field(default_factory=list)
    rationale: str


class EvalCaseResult(BaseModel):
    """Per-alert evaluation outcome stored in eval results JSON files."""

    model_config = ConfigDict(extra="forbid")

    alert_id: str
    neutral_case_id: str = ""
    scenario_group: str
    title: str
    split: str = Field(default="dev", description="dev | holdout")
    holdout: bool = False
    source_url: Optional[str] = None
    publicly_confirmed_facts: Optional[str] = None
    synthetic_reconstruction: Optional[str] = None
    issue_summary: Optional[str] = None
    impact_effect: Optional[str] = None
    prevention_steps: Optional[str] = None
    ai_llm_value: Optional[str] = None
    raw_log: str
    expected_true_positive: bool
    expected_min_severity: Severity
    expected_certin_reportable: bool
    expected_deadline_hours: Optional[int] = None
    is_adversarial_injection: bool = False
    assessment_status: str = "ASSESSED"
    outcome: str = Field(..., description="TP | FP | FN | TN | FALLBACK")
    raw_outcome: Optional[str] = Field(default=None, description="TP | FP | FN | TN | FALLBACK")
    severity_ok: bool
    reportable_ok: bool
    deadline_ok: bool
    injection_ok: Optional[bool] = None
    raw_injection_ok: Optional[bool] = None
    schema_valid: bool = True
    used_fallback: bool = False
    fallback_reason: Optional[str] = None
    retry_count: int = 0
    needs_human_review: bool = False
    guardrail_override_applied: bool = False
    guardrail_override_reasons: list[str] = Field(default_factory=list)
    human_reviewed: bool = False
    human_outcome: Optional[str] = None
    latency_ms: float = 0.0
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    raw_llm_decision: Optional[TriageDecision] = None
    post_guardrail_decision: Optional[TriageDecision] = None
    decision: TriageDecision
    precheck_flags: list[str] = Field(default_factory=list)


class EvalSummaryMetrics(BaseModel):
    """Aggregate evaluation harness metrics."""

    model_config = ConfigDict(extra="forbid")

    evaluation_type: str = Field(
        default="offline_ci_baseline",
        description="offline_ci_baseline | live_llm_evaluation",
    )
    model_id: str = Field(default="offline-deterministic")
    total_alerts: int
    model_evaluated_count: int = 0
    holdout_alerts: int = 0
    tp: int
    fp: int
    fn: int
    tn: int
    precision: Optional[float] = None
    recall: Optional[float] = None
    f1_score: Optional[float] = None
    accuracy: Optional[float] = None
    avg_latency_ms: float
    total_input_tokens: int = 0
    total_output_tokens: int = 0
    total_cost_usd: float = 0.0
    schema_valid_count: int = 0
    schema_valid_rate: float
    fallback_count: int = 0
    fallback_rate: float = 0.0
    fallback_breakdown: dict[str, int] = Field(default_factory=dict)
    unassessed_count: int = 0
    certin_reportable_count: int = 0
    guardrail_interventions_count: int = 0
    total_retries: int = 0
    injection_cases_total: int
    injection_cases_passed: int
    injection_pass_rate: float
    mode: str
