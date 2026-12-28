"""Pure-Python Enterprise Adoption & ROI calculator decoupled from Streamlit UI.

Strictly separates:
  - Raw alerts -> Existing SIEM filtered -> Deterministic rules_engine pre-filter -> Human review
  - Direct Cost Savings (cash payroll reduction only)
  - Productive Capacity Reclaimed (strictly capped at existing team available hours/FTEs)
  - Avoided Hiring Value (hypothetical backlog eliminated; non-cash unless hiring was budgeted)
  - Full TCO (API + annual infra/maintenance + one-time implementation cost)
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class ROIInputs:
    """User-configurable operational assumptions for the CFO/CISO ROI simulator."""

    daily_raw_alerts: int = 2500
    existing_siem_filter_pct: float = 80.0
    manual_mins: float = 18.0
    num_analysts: int = 8
    productive_hrs_per_analyst_yr: float = 1800.0
    analyst_cost_hr: float = 25.0
    llm_prefilter_pct: float = 70.0
    human_review_pct: float = 35.0  # % of LLM-escalated alerts (post-filter)
    ai_mins: float = 4.0
    api_cost_per_1k_llm_alerts_usd: float = 9.45
    one_time_implementation_cost_usd: float = 40000.0
    annual_infra_maintenance_cost_usd: float = 30000.0
    planned_headcount_reduction_ftes: float = 0.0
    currency: str = "USD"  # "USD" | "INR"
    fx_usd_to_inr: float = 85.0
    days_per_year: int = 365


# Single source of truth shared between Tab 1 (Overview) and Tab 6 (ROI Simulator)
DEFAULT_ASSUMPTIONS = ROIInputs(
    daily_raw_alerts=2500,
    existing_siem_filter_pct=80.0,
    llm_prefilter_pct=70.0,
    num_analysts=8,
    productive_hrs_per_analyst_yr=1800.0,
    manual_mins=18.0,
    ai_mins=4.0,
    human_review_pct=35.0,
    analyst_cost_hr=25.0,
    api_cost_per_1k_llm_alerts_usd=9.45,
    one_time_implementation_cost_usd=40000.0,
    annual_infra_maintenance_cost_usd=30000.0,
    planned_headcount_reduction_ftes=0.0,
    currency="USD",
    fx_usd_to_inr=85.0,
    days_per_year=365,
)


@dataclass(frozen=True)
class ROIResult:
    """Calculated funnel volumes, overload diagnostics, 3 value buckets, and full TCO ROI."""

    currency: str
    symbol: str

    # Funnel volumes (daily & annual)
    daily_raw_alerts: int
    daily_investigated_alerts: float
    daily_sent_to_llm: float
    daily_human_reviewed: float
    annual_raw_alerts: int
    annual_investigated_alerts: float
    annual_llm_alerts: float
    annual_human_reviewed: float

    # Capacity & overload diagnostics
    available_hrs_yr: float
    retained_analysts: float
    retained_available_hrs_yr: float
    baseline_required_hrs_yr: float
    ai_required_hrs_yr: float
    team_utilization_pct: float
    ai_utilization_pct: float
    is_overloaded: bool
    max_manual_alerts_per_day: float
    pct_workload_covered_manually: float
    uncovered_backlog_hrs_yr: float
    hypothetical_backlog_ftes: float

    # Three strictly separated, mutually exclusive value buckets (local currency)
    direct_cash_savings: float
    reclaimed_existing_hrs_yr: float
    reclaimed_existing_ftes: float  # Strictly <= retained_analysts (no double counting)
    reclaimed_existing_value: float
    avoided_hiring_hrs_yr: float
    avoided_hiring_ftes: float
    avoided_hiring_value: float

    # Full TCO (local currency)
    annual_api_spend: float
    annual_infra_maintenance_cost: float
    one_time_implementation_cost: float
    year1_tco: float
    ongoing_annual_tco: float

    # Net value & ROI (Year-1 and Ongoing)
    year1_net_existing_only: float
    ongoing_net_existing_only: float
    year1_roi_existing_only_pct: float | None
    ongoing_roi_existing_only_pct: float | None
    year1_net_including_avoided_hiring: float
    ongoing_net_including_avoided_hiring: float
    year1_roi_incl_hiring_pct: float | None
    ongoing_roi_incl_hiring_pct: float | None

    # Status flags
    is_year1_net_negative_existing: bool
    breakeven_summary: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def calculate_roi(inputs: ROIInputs) -> ROIResult:
    """Compute realistic SOC funnel, overload warnings, capped FTE capacity, and full TCO ROI."""
    daily_raw = max(0, int(inputs.daily_raw_alerts))
    siem_filter_frac = min(0.99, max(0.0, float(inputs.existing_siem_filter_pct) / 100.0))
    llm_prefilter_frac = min(0.99, max(0.0, float(inputs.llm_prefilter_pct) / 100.0))
    review_frac = min(1.0, max(0.0, float(inputs.human_review_pct) / 100.0))

    manual_mins = max(0.0, float(inputs.manual_mins))
    ai_mins = max(0.0, float(inputs.ai_mins))
    analysts = max(1, int(inputs.num_analysts))
    hrs_per_fte = max(1.0, float(inputs.productive_hrs_per_analyst_yr))
    hourly_cost = max(0.0, float(inputs.analyst_cost_hr))
    days = max(1, int(inputs.days_per_year))

    is_inr = inputs.currency.upper() == "INR"
    fx = float(inputs.fx_usd_to_inr) if is_inr else 1.0
    symbol = "₹" if is_inr else "$"

    # 1. Explicit 4-stage funnel
    daily_investigated = daily_raw * (1.0 - siem_filter_frac)
    daily_sent_to_llm = daily_investigated * (1.0 - llm_prefilter_frac)
    daily_human_reviewed = daily_sent_to_llm * review_frac

    annual_raw = daily_raw * days
    annual_investigated = daily_investigated * days
    annual_llm = daily_sent_to_llm * days
    annual_human_reviewed = daily_human_reviewed * days

    # 2. Capacity & overload math
    available_hrs_yr = analysts * hrs_per_fte
    baseline_required_hrs_yr = (annual_investigated * manual_mins) / 60.0
    ai_required_hrs_yr = (annual_human_reviewed * ai_mins) / 60.0

    team_utilization_pct = (baseline_required_hrs_yr / available_hrs_yr) * 100.0
    ai_utilization_pct = (ai_required_hrs_yr / available_hrs_yr) * 100.0
    is_overloaded = baseline_required_hrs_yr > available_hrs_yr

    max_manual_alerts_per_day = (
        ((available_hrs_yr * 60.0) / manual_mins) / days if manual_mins > 0 else 0.0
    )
    pct_workload_covered = (
        min(100.0, (max_manual_alerts_per_day / daily_investigated) * 100.0)
        if daily_investigated > 0
        else 100.0
    )
    uncovered_backlog_hrs_yr = max(0.0, baseline_required_hrs_yr - available_hrs_yr)
    hypothetical_backlog_ftes = uncovered_backlog_hrs_yr / hrs_per_fte

    # 3. Three strictly separated, mutually exclusive value buckets
    # (a) Direct Cash Savings: strictly payroll reduction modeled (default $0)
    capped_hc_reduction = min(float(analysts), max(0.0, float(inputs.planned_headcount_reduction_ftes)))
    direct_cash_savings = capped_hc_reduction * hrs_per_fte * hourly_cost

    # Retained pool excludes eliminated FTEs so no analyst hour is ever double-counted
    retained_analysts = max(0.0, float(analysts) - capped_hc_reduction)
    retained_available_hrs_yr = retained_analysts * hrs_per_fte

    # (b) Productive Capacity Reclaimed within RETAINED team (strictly capped at retained_available_hrs_yr)
    manual_worked_hrs = min(baseline_required_hrs_yr, retained_available_hrs_yr)
    ai_worked_hrs = min(ai_required_hrs_yr, retained_available_hrs_yr)
    reclaimed_existing_hrs_yr = max(0.0, manual_worked_hrs - ai_worked_hrs)
    reclaimed_existing_ftes = min(retained_analysts, reclaimed_existing_hrs_yr / hrs_per_fte)
    reclaimed_existing_value = reclaimed_existing_hrs_yr * hourly_cost

    # (c) Avoided Hiring Value (hypothetical backlog eliminated by AI)
    ai_backlog_hrs = max(0.0, ai_required_hrs_yr - available_hrs_yr)
    avoided_hiring_hrs_yr = max(0.0, uncovered_backlog_hrs_yr - ai_backlog_hrs)
    avoided_hiring_ftes = avoided_hiring_hrs_yr / hrs_per_fte
    avoided_hiring_value = avoided_hiring_hrs_yr * hourly_cost

    # 4. Realistic Full TCO (API + annual infra/maintenance + one-time implementation)
    annual_api_spend = (annual_llm / 1000.0) * max(0.0, float(inputs.api_cost_per_1k_llm_alerts_usd)) * fx
    annual_infra = max(0.0, float(inputs.annual_infra_maintenance_cost_usd)) * fx
    one_time_impl = max(0.0, float(inputs.one_time_implementation_cost_usd)) * fx
    ongoing_annual_tco = annual_api_spend + annual_infra
    year1_tco = ongoing_annual_tco + one_time_impl

    # 5. Net value & ROI (Year-1 vs Ongoing)
    existing_realizable = direct_cash_savings + reclaimed_existing_value
    total_with_hiring = existing_realizable + avoided_hiring_value

    year1_net_existing = existing_realizable - year1_tco
    ongoing_net_existing = existing_realizable - ongoing_annual_tco
    year1_net_incl_hiring = total_with_hiring - year1_tco
    ongoing_net_incl_hiring = total_with_hiring - ongoing_annual_tco

    year1_roi_existing_pct = (
        round((year1_net_existing / year1_tco) * 100.0, 1) if year1_tco > 0 else None
    )
    ongoing_roi_existing_pct = (
        round((ongoing_net_existing / ongoing_annual_tco) * 100.0, 1)
        if ongoing_annual_tco > 0
        else None
    )
    year1_roi_incl_hiring_pct = (
        round((year1_net_incl_hiring / year1_tco) * 100.0, 1) if year1_tco > 0 else None
    )
    ongoing_roi_incl_hiring_pct = (
        round((ongoing_net_incl_hiring / ongoing_annual_tco) * 100.0, 1)
        if ongoing_annual_tco > 0
        else None
    )

    is_y1_neg = year1_net_existing < 0
    if annual_raw == 0:
        breakeven_summary = "Zero alert volume (0 raw alerts/day) — fixed TCO still applies if deployed."
    elif is_y1_neg:
        breakeven_summary = (
            f"Year-1 cash outlay ({symbol}{year1_tco:,.0f}) exceeds reclaimed existing-team value "
            f"({symbol}{existing_realizable:,.0f}). Pilot scope or lower implementation cost needed for Year-1 payback."
        )
    else:
        breakeven_summary = (
            f"Year-1 existing-team value ({symbol}{existing_realizable:,.0f}) covers full Year-1 TCO "
            f"({symbol}{year1_tco:,.0f}) with {year1_roi_existing_pct:.1f}% Year-1 ROI (before any hypothetical avoided hiring)."
        )

    return ROIResult(
        currency=inputs.currency.upper(),
        symbol=symbol,
        daily_raw_alerts=daily_raw,
        daily_investigated_alerts=round(daily_investigated, 1),
        daily_sent_to_llm=round(daily_sent_to_llm, 1),
        daily_human_reviewed=round(daily_human_reviewed, 1),
        annual_raw_alerts=annual_raw,
        annual_investigated_alerts=round(annual_investigated, 1),
        annual_llm_alerts=round(annual_llm, 1),
        annual_human_reviewed=round(annual_human_reviewed, 1),
        available_hrs_yr=round(available_hrs_yr, 1),
        retained_analysts=round(retained_analysts, 2),
        retained_available_hrs_yr=round(retained_available_hrs_yr, 1),
        baseline_required_hrs_yr=round(baseline_required_hrs_yr, 1),
        ai_required_hrs_yr=round(ai_required_hrs_yr, 1),
        team_utilization_pct=round(team_utilization_pct, 1),
        ai_utilization_pct=round(ai_utilization_pct, 1),
        is_overloaded=is_overloaded,
        max_manual_alerts_per_day=round(max_manual_alerts_per_day, 1),
        pct_workload_covered_manually=round(pct_workload_covered, 1),
        uncovered_backlog_hrs_yr=round(uncovered_backlog_hrs_yr, 1),
        hypothetical_backlog_ftes=round(hypothetical_backlog_ftes, 2),
        direct_cash_savings=round(direct_cash_savings, 2),
        reclaimed_existing_hrs_yr=round(reclaimed_existing_hrs_yr, 1),
        reclaimed_existing_ftes=round(reclaimed_existing_ftes, 2),
        reclaimed_existing_value=round(reclaimed_existing_value, 2),
        avoided_hiring_hrs_yr=round(avoided_hiring_hrs_yr, 1),
        avoided_hiring_ftes=round(avoided_hiring_ftes, 2),
        avoided_hiring_value=round(avoided_hiring_value, 2),
        annual_api_spend=round(annual_api_spend, 2),
        annual_infra_maintenance_cost=round(annual_infra, 2),
        one_time_implementation_cost=round(one_time_impl, 2),
        year1_tco=round(year1_tco, 2),
        ongoing_annual_tco=round(ongoing_annual_tco, 2),
        year1_net_existing_only=round(year1_net_existing, 2),
        ongoing_net_existing_only=round(ongoing_net_existing, 2),
        year1_roi_existing_only_pct=year1_roi_existing_pct,
        ongoing_roi_existing_only_pct=ongoing_roi_existing_pct,
        year1_net_including_avoided_hiring=round(year1_net_incl_hiring, 2),
        ongoing_net_including_avoided_hiring=round(ongoing_net_incl_hiring, 2),
        year1_roi_incl_hiring_pct=year1_roi_incl_hiring_pct,
        ongoing_roi_incl_hiring_pct=ongoing_roi_incl_hiring_pct,
        is_year1_net_negative_existing=is_y1_neg,
        breakeven_summary=breakeven_summary,
    )


def build_volume_curve(
    inputs: ROIInputs,
    max_daily: int = 20000,
    steps: int = 11,
) -> list[dict[str, float | int]]:
    """Generate daily raw alert volume vs Year-1/Ongoing net value (existing team only)."""
    if steps < 2:
        steps = 2
    points: list[dict[str, float | int]] = []
    for i in range(steps):
        vol = int(round((max_daily / (steps - 1)) * i))
        pt = calculate_roi(ROIInputs(**{**asdict(inputs), "daily_raw_alerts": vol}))
        points.append(
            {
                "Daily Raw Alerts": vol,
                "Year-1 Net Value (Existing Team)": pt.year1_net_existing_only,
                "Ongoing Net Value (Existing Team)": pt.ongoing_net_existing_only,
                "Year-1 TCO": pt.year1_tco,
            }
        )
    return points
